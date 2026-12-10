//! `ChunkedUploadsController`: `start` -> `chunks` (repeated) -> `complete`, all JSON.
//!
//! These endpoints are only reachable with an `X-CSRF-Token` header (multipart bodies without it
//! are rejected by `SessionCsrfLayer` before reaching here).

use futures_util::stream::{self, StreamExt, TryStreamExt};
use serde_json::json;
use tokio_util::io::ReaderStream;
use topcoat::{
    Result as TopcoatResult,
    context::{Cx, context},
    router::{StatusCode, content::multipart::Multipart, path_param, response::Response, route},
};

use crate::{
    AppState,
    db::shared_files::NumericInput,
    error::AppError,
    i18n::{format_human_size, resolve_plain, t},
    middleware::require_user,
    routes::{internal_error, json_response, shared_file_error_messages, uploads},
    services::{
        chunked_upload_store::{ChunkError, ChunkedUpload, StartParams, StoreError},
        upload_streams::{
            StreamedBlob, TEXT_FIELD_CAP, drain, read_capped_text, stream_into_blob,
            stream_into_file,
        },
    },
};

path_param!(chunked_id);

fn chunk_error_message(cx: &Cx, err: &ChunkError, max_upload: u64) -> String {
    match err {
        ChunkError::EmptyFile => resolve_plain(&t!(uploads_chunked_errors_empty_file), cx),
        ChunkError::TooLarge => resolve_plain(
            &t!(uploads_chunked_errors_too_large, size: format_human_size(max_upload)),
            cx,
        ),
        ChunkError::QuotaExceeded => resolve_plain(&t!(uploads_chunked_errors_quota_exceeded), cx),
        ChunkError::InvalidSize => resolve_plain(&t!(uploads_chunked_errors_invalid_size), cx),
        ChunkError::InvalidUpload => resolve_plain(&t!(uploads_chunked_errors_invalid_upload), cx),
        ChunkError::NotFound => resolve_plain(&t!(uploads_chunked_errors_not_found), cx),
        ChunkError::InvalidChunk => resolve_plain(&t!(uploads_chunked_errors_invalid_chunk), cx),
        ChunkError::MissingChunk => resolve_plain(&t!(uploads_chunked_errors_missing_chunk), cx),
        ChunkError::ChunkSizeMismatch => {
            resolve_plain(&t!(uploads_chunked_errors_chunk_size_mismatch), cx)
        }
        ChunkError::TooManyPending => {
            resolve_plain(&t!(uploads_chunked_errors_too_many_pending), cx)
        }
        ChunkError::PendingQuotaExceeded => {
            resolve_plain(&t!(uploads_chunked_errors_pending_quota_exceeded), cx)
        }
        ChunkError::Incomplete { missing } => {
            resolve_plain(&t!(uploads_chunked_errors_incomplete, count: *missing), cx)
        }
        ChunkError::SizeMismatch => resolve_plain(&t!(uploads_chunked_errors_size_mismatch), cx),
    }
}

fn errors_json(messages: Vec<String>) -> Response {
    json_response(
        StatusCode::UNPROCESSABLE_ENTITY,
        &json!({ "errors": messages }),
    )
}

fn chunk_error_response(cx: &Cx, err: &ChunkError) -> Response {
    let max = context::<AppState>(cx).config.max_upload_size_bytes;
    errors_json(vec![chunk_error_message(cx, err, max)])
}

/// `ActionController::ParameterMissing` for a JSON request.
fn parameter_missing() -> Response {
    json_response(
        StatusCode::BAD_REQUEST,
        &json!({ "status": 400, "error": "Bad Request" }),
    )
}

/// Reads every field of a small multipart (or absent) body as text, discarding file contents.
async fn read_text_fields(multipart: Option<Multipart>) -> TopcoatResult<Vec<(String, String)>> {
    let mut out = Vec::new();
    let Some(mut multipart) = multipart else {
        return Ok(out);
    };
    while let Some(mut field) = multipart.next_field().await? {
        let name = field.name().unwrap_or_default().to_owned();
        if field.file_name().is_some() {
            drain(&mut field).await.map_err(internal_error)?;
            continue;
        }
        let value = read_capped_text(&mut field, TEXT_FIELD_CAP)
            .await
            .map_err(internal_error)?;
        out.push((name, value));
    }
    Ok(out)
}

fn field<'a>(fields: &'a [(String, String)], name: &str) -> Option<&'a str> {
    fields
        .iter()
        .rev()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

#[route(POST "/uploads/chunked/start")]
pub async fn chunked_start(cx: &Cx, multipart: Option<Multipart>) -> TopcoatResult<Response> {
    let auth = require_user(cx).await?;
    let state = context::<AppState>(cx);
    let fields = read_text_fields(multipart).await?;

    let has_shared_file = fields.iter().any(|(k, _)| k.starts_with("shared_file["));
    if !has_shared_file {
        return Ok(parameter_missing());
    }

    let params = StartParams {
        filename: field(&fields, "filename").unwrap_or_default(),
        byte_size: field(&fields, "byte_size"),
        content_type: field(&fields, "content_type").unwrap_or_default(),
        max_downloads: field(&fields, "shared_file[max_downloads]"),
        ttl_hours: field(&fields, "shared_file[ttl_hours]"),
    };

    match state
        .chunked_uploads
        .create(&state.db, &state.config, auth.user.id, params)
        .await
    {
        Ok(upload) => Ok(json_response(
            StatusCode::CREATED,
            &json!({
                "upload_id": upload.id,
                "chunk_size": state.config.upload_chunk_size_bytes,
                "total_chunks": upload.total_chunks(),
            }),
        )),
        Err(StoreError::Chunk(e)) => Ok(chunk_error_response(cx, &e)),
        Err(StoreError::App(e)) => Err(internal_error(e)),
    }
}

#[route(POST "/uploads/chunked/{chunked_id}/chunks")]
pub async fn chunked_chunk(cx: &Cx, multipart: Option<Multipart>) -> TopcoatResult<Response> {
    let auth = require_user(cx).await?;
    let state = context::<AppState>(cx);
    let upload = match state
        .chunked_uploads
        .find(chunked_id(cx), auth.user.id)
        .await
    {
        Ok(u) => u,
        Err(e) => return Ok(chunk_error_response(cx, &e)),
    };

    let mut index_raw: Option<String> = None;
    let mut received: Option<(std::path::PathBuf, u64)> = None;
    let max_chunk = upload.metadata.chunk_size;

    if let Some(mut multipart) = multipart {
        let read: TopcoatResult<()> = async {
            while let Some(mut f) = multipart.next_field().await? {
                match f.name().unwrap_or_default() {
                    "index" => {
                        index_raw = Some(
                            read_capped_text(&mut f, TEXT_FIELD_CAP)
                                .await
                                .map_err(internal_error)?,
                        );
                    }
                    "chunk" if f.file_name().is_some() && received.is_none() => {
                        let tmp = upload.incoming_chunk_path();
                        let n = stream_into_file(&tmp, &mut f, max_chunk)
                            .await
                            .map_err(internal_error)?;
                        received = Some((tmp, n));
                        if n > max_chunk {
                            // Oversized chunk: stop reading; the size check below rejects it.
                            break;
                        }
                    }
                    _ => drain(&mut f).await.map_err(internal_error)?,
                }
            }
            Ok(())
        }
        .await;
        if let Err(e) = read {
            if let Some((tmp, _)) = received.take() {
                let _ = tokio::fs::remove_file(tmp).await;
            }
            return Err(e);
        }
    }

    let result = store_chunk(&upload, index_raw.as_deref(), received.as_ref()).await;
    if let Some((tmp, _)) = &received {
        let _ = tokio::fs::remove_file(tmp).await;
    }
    match result {
        Ok(()) => Ok(json_response(StatusCode::OK, &json!({ "ok": true }))),
        Err(StoreError::Chunk(e)) => Ok(chunk_error_response(cx, &e)),
        Err(StoreError::App(e)) => Err(internal_error(e)),
    }
}

/// `ChunkedUpload#write_chunk!` checks in Rails order, then atomically moves the chunk into place.
async fn store_chunk(
    upload: &ChunkedUpload,
    index_raw: Option<&str>,
    received: Option<&(std::path::PathBuf, u64)>,
) -> Result<(), StoreError> {
    let index = upload.parse_index(index_raw)?;
    let Some((tmp, size)) = received else {
        return Err(ChunkError::MissingChunk.into());
    };
    if *size != upload.expected_chunk_size(index) {
        return Err(ChunkError::ChunkSizeMismatch.into());
    }
    tokio::fs::create_dir_all(upload.dir.join("chunks")).await?;
    tokio::fs::rename(tmp, upload.chunk_path(index)).await?;
    Ok(())
}

#[route(POST "/uploads/chunked/{chunked_id}/complete")]
pub async fn chunked_complete(cx: &Cx) -> TopcoatResult<Response> {
    let auth = require_user(cx).await?;
    let state = context::<AppState>(cx);
    let upload = match state
        .chunked_uploads
        .find(chunked_id(cx), auth.user.id)
        .await
    {
        Ok(u) => u,
        Err(e) => return Ok(chunk_error_response(cx, &e)),
    };
    let Some(_completing) = upload.begin_completion() else {
        return Ok(chunk_error_response(cx, &ChunkError::NotFound));
    };

    let paths = match upload.complete_chunk_paths().await {
        Ok(p) => p,
        Err(StoreError::Chunk(e)) => return Ok(chunk_error_response(cx, &e)),
        Err(StoreError::App(e)) => return Err(internal_error(e)),
    };

    // Concatenate chunks straight into the Active Storage blob (one copy, bounded memory).
    let merged = stream::iter(paths)
        .then(|p| async move { tokio::fs::File::open(p).await.map(ReaderStream::new) })
        .try_flatten();
    let byte_size = upload.metadata.byte_size;
    let stored = stream_into_blob(&state.storage_disk, Box::pin(merged), byte_size)
        .await
        .map_err(internal_error)?;
    let StreamedBlob::Stored { key, blob } = stored else {
        return Ok(chunk_error_response(cx, &ChunkError::SizeMismatch));
    };
    if blob.byte_size != byte_size {
        let _ = state.storage_disk.unlink(&key).await;
        return Ok(chunk_error_response(cx, &ChunkError::SizeMismatch));
    }

    let max_downloads = NumericInput::parse(upload.metadata.max_downloads_raw().as_deref());
    let ttl_hours = NumericInput::parse(upload.metadata.ttl_hours_raw().as_deref());
    match uploads::persist_blob_as_shared_file(
        state,
        auth.user.id,
        &key,
        blob.byte_size,
        &blob.checksum_md5_b64,
        &upload.metadata.filename,
        max_downloads,
        ttl_hours,
    )
    .await
    {
        Ok(file) => {
            upload.cleanup().await;
            Ok(json_response(
                StatusCode::CREATED,
                &json!({ "redirect_url": format!("/uploads/{}", file.id) }),
            ))
        }
        Err(AppError::SharedFileInvalid(violations)) => {
            Ok(errors_json(shared_file_error_messages(cx, &violations)))
        }
        Err(e) => Err(internal_error(e)),
    }
}
