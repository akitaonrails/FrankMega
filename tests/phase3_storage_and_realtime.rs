//! Phase 3 (Gate 3): uploads, chunked uploads, downloads/previews, invalid-hash bans, SSE, jobs.

use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use frank_mega::{
    db::{active_storage, bans, sessions, shared_files, timestamp::SqliteTimestamp, users},
    jobs,
};
use futures_util::StreamExt;
use md5::{Digest, Md5};
use topcoat::router::{Body, Method, StatusCode};

mod common;
use common::*;

const PASSWORD: &str = "correct-horse-battery";
const PNG_1X1: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
    0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00,
    0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE,
    0x42, 0x60, 0x82,
];

async fn make_user(h: &TestHarness, email: &str, role: &str, quota: Option<i64>) -> i64 {
    users::create_user_direct(h.state.db.pool(), email, PASSWORD, role, quota)
        .await
        .expect("create user")
        .id
}

fn blob_files(h: &TestHarness) -> Vec<std::path::PathBuf> {
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, out);
            } else {
                out.push(p);
            }
        }
    }
    let mut out = Vec::new();
    walk(h.state.storage_disk.root(), &mut out);
    out
}

async fn direct_upload(
    client: &mut TestClient<'_>,
    csrf: &str,
    filename: &str,
    data: &[u8],
    max_downloads: &str,
) -> TestResponse {
    client
        .post_multipart(
            "/uploads",
            None,
            &[
                ("authenticity_token", None, csrf.as_bytes()),
                ("file", Some(filename), data),
                ("shared_file[max_downloads]", None, max_downloads.as_bytes()),
                ("shared_file[ttl_hours]", None, b"2"),
                ("commit", None, b"Upload & Share"),
            ],
        )
        .await
}

fn uploaded_id(resp: &TestResponse) -> i64 {
    assert_eq!(
        resp.status,
        StatusCode::FOUND,
        "upload failed: {}",
        resp.text()
    );
    resp.location()
        .and_then(|l| l.strip_prefix("/uploads/"))
        .and_then(|id| id.parse().ok())
        .expect("redirect to /uploads/:id")
}

#[tokio::test]
async fn direct_upload_verifies_csrf_before_reading_file_bytes() {
    let h = TestHarness::new().await;
    make_user(&h, "owner@example.com", "admin", None).await;
    let mut c = h.client("203.0.113.10");
    login(&mut c, "owner@example.com", PASSWORD).await;
    let csrf = c.fetch_csrf_from("/uploads/new").await;

    // File part before the token: rejected without storing anything.
    let resp = c
        .post_multipart(
            "/uploads",
            None,
            &[
                ("file", Some("a.png"), PNG_1X1),
                ("authenticity_token", None, csrf.as_bytes()),
                ("shared_file[max_downloads]", None, b"5"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(resp.text().contains("The change you wanted was rejected"));

    // Wrong token.
    let resp = direct_upload(&mut c, "forged-token", "a.png", PNG_1X1, "5").await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        blob_files(&h).is_empty(),
        "no bytes may hit disk before CSRF passes"
    );

    // Multipart without a token at all, to a path other than /uploads, is rejected by the layer.
    let resp = c
        .post_multipart("/uploads/chunked/start", None, &[("filename", None, b"x")])
        .await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);

    // Valid token but logged out -> login redirect, nothing stored.
    let mut anon = h.client("203.0.113.11");
    let anon_csrf = anon.fetch_csrf_from("/session/new").await;
    let resp = direct_upload(&mut anon, &anon_csrf, "a.png", PNG_1X1, "5").await;
    assert_eq!(resp.status, StatusCode::FOUND);
    assert_eq!(resp.location(), Some("/session/new"));
    assert_eq!(blob_files(&h), [] as [std::path::PathBuf; 0]);
}

#[tokio::test]
async fn direct_upload_happy_path_show_and_destroy() {
    let h = TestHarness::new().await;
    let owner = make_user(&h, "owner@example.com", "admin", None).await;
    make_user(&h, "other@example.com", "user", None).await;
    let mut c = h.client("203.0.113.20");
    login(&mut c, "owner@example.com", PASSWORD).await;
    let csrf = c.fetch_csrf_from("/").await;

    let resp = direct_upload(&mut c, &csrf, "../../etc/My Photo.png", PNG_1X1, "3").await;
    let id = uploaded_id(&resp);

    let row = shared_files::find_by_id_for_user(h.state.db.pool(), id, owner)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.original_filename, "My Photo.png");
    assert_eq!(row.content_type, "image/png");
    assert_eq!(row.max_downloads, 3);
    assert_eq!(row.ttl_hours, 2);
    assert_eq!(row.file_size, i64::try_from(PNG_1X1.len()).unwrap());

    let blob = active_storage::find_blob_for_shared_file(h.state.db.pool(), id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(blob.key.len(), 28);
    let on_disk = std::fs::read(h.state.storage_disk.path_for(&blob.key).unwrap()).unwrap();
    assert_eq!(on_disk, PNG_1X1);
    assert_eq!(
        blob.checksum.as_deref(),
        Some(STANDARD.encode(Md5::digest(PNG_1X1)).as_str())
    );

    let show = c.get(&format!("/uploads/{id}")).await;
    assert_eq!(show.status, StatusCode::OK);
    let html = show.text();
    assert!(html.contains(&format!("https://mega.akitando.io/d/{}", row.download_hash)));
    assert!(html.contains("<svg"), "QR code rendered");
    assert!(html.contains("3/3") || html.contains("0/3"));

    let dash = c.get("/").await;
    assert_eq!(dash.status, StatusCode::OK);
    let dash_html = dash.text();
    assert!(dash_html.contains(&format!("id=\"shared_file_{id}\"")));
    assert!(dash_html.contains("data-upload-chunk-start-url-value=\"/uploads/chunked/start\""));
    assert!(dash_html.contains("accept=\""));

    // Other users cannot see or delete it.
    let mut other = h.client("203.0.113.21");
    login(&mut other, "other@example.com", PASSWORD).await;
    let resp = other.get(&format!("/uploads/{id}")).await;
    assert_eq!(resp.status, StatusCode::NOT_FOUND);
    assert_eq!(
        resp.header("content-type"),
        Some("text/html; charset=utf-8")
    );
    let other_csrf = other.fetch_csrf_from("/").await;
    let resp = other
        .delete_with_csrf(&format!("/uploads/{id}"), &other_csrf)
        .await;
    assert_eq!(resp.status, StatusCode::NOT_FOUND);
    assert_eq!(
        c.get("/uploads/not-a-number").await.status,
        StatusCode::NOT_FOUND
    );

    let resp = c
        .post_form(
            &format!("/uploads/{id}"),
            &[("_method", "delete"), ("authenticity_token", &csrf)],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FOUND);
    assert_eq!(resp.location(), Some("/uploads/new"));
    assert!(blob_files(&h).is_empty(), "blob unlinked on delete");
    let page = c.get("/uploads/new").await.text();
    assert!(page.contains("File deleted."));
    assert_eq!(
        c.delete_with_csrf(&format!("/uploads/{id}"), &csrf)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn direct_upload_validation_errors_and_mime_spoofing() {
    let h = TestHarness::new().await;
    make_user(&h, "owner@example.com", "admin", Some(1024)).await;
    let mut c = h.client("203.0.113.30");
    login(&mut c, "owner@example.com", PASSWORD).await;
    let csrf = c.fetch_csrf_from("/").await;

    // HTML renamed to .png is sniffed as text/html, which is not allowed.
    let spoof = b"<!DOCTYPE html><html><script>alert(1)</script></html>";
    let resp = direct_upload(&mut c, &csrf, "innocent.png", spoof, "5").await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        resp.text()
            .contains("Content type text/html is not an allowed file type"),
        "{}",
        resp.text()
    );
    assert!(blob_files(&h).is_empty(), "rejected blob removed");

    let resp = direct_upload(&mut c, &csrf, "x.png", PNG_1X1, "11").await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(resp.text().contains("Max downloads must be in 1..10"));

    let resp = direct_upload(&mut c, &csrf, "x.png", b"", "5").await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(resp.text().contains("File size must be greater than 0"));

    let resp = c
        .post_multipart(
            "/uploads",
            None,
            &[
                ("authenticity_token", None, csrf.as_bytes()),
                ("file", Some(""), b""),
                ("shared_file[max_downloads]", None, b""),
                ("shared_file[ttl_hours]", None, b"24"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    let text = resp.text();
    for msg in [
        "Max downloads can&#39;t be blank",
        "Max downloads is not a number",
        "File must be attached",
    ] {
        assert!(
            text.contains(msg) || text.contains(&msg.replace("&#39;", "'")),
            "missing {msg}"
        );
    }

    // Quota: 1 KiB quota + 100 MiB grace accepts 2 KiB; set grace to 0 via a tiny quota user.
    let big = vec![b'a'; 4096];
    let resp = direct_upload(&mut c, &csrf, "notes.txt", &big, "5").await;
    uploaded_id(&resp);

    // Missing `shared_file[...]` params -> 400 (ParameterMissing).
    let resp = c
        .post_multipart(
            "/uploads",
            None,
            &[
                ("authenticity_token", None, csrf.as_bytes()),
                ("file", Some("x.png"), PNG_1X1),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        blob_files(&h).len(),
        1,
        "only the accepted notes.txt remains"
    );
}

#[tokio::test]
async fn direct_upload_enforces_max_size_and_quota_grace() {
    let h = TestHarness::new_with(|cfg| {
        cfg.max_upload_size_bytes = 64;
        cfg.disk_quota_grace_bytes = 10;
    })
    .await;
    make_user(&h, "owner@example.com", "admin", Some(100)).await;
    let mut c = h.client("203.0.113.40");
    login(&mut c, "owner@example.com", PASSWORD).await;
    let csrf = c.fetch_csrf_from("/").await;

    let resp = direct_upload(&mut c, &csrf, "big.txt", &[b'x'; 65], "5").await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        resp.text()
            .contains("File size must be less than or equal to 64")
    );
    assert_eq!(blob_files(&h), [] as [std::path::PathBuf; 0]);

    uploaded_id(&direct_upload(&mut c, &csrf, "a.txt", &[b'x'; 60], "5").await);
    // 60 + 50 = 110 <= 100 + 10 grace.
    uploaded_id(&direct_upload(&mut c, &csrf, "b.txt", &[b'y'; 50], "5").await);
    let resp = direct_upload(&mut c, &csrf, "c.txt", &[b'z'; 1], "5").await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        resp.text()
            .contains("Upload would exceed your storage quota (100 Bytes limit)")
    );
}

async fn chunk_start(
    c: &mut TestClient<'_>,
    csrf: &str,
    filename: &str,
    size: usize,
) -> TestResponse {
    let size_s = size.to_string();
    c.post_multipart(
        "/uploads/chunked/start",
        Some(csrf),
        &[
            ("authenticity_token", None, csrf.as_bytes()),
            ("shared_file[max_downloads]", None, b"5"),
            ("shared_file[ttl_hours]", None, b"24"),
            ("filename", None, filename.as_bytes()),
            ("byte_size", None, size_s.as_bytes()),
            ("content_type", None, b"text/plain"),
        ],
    )
    .await
}

async fn send_chunk(
    c: &mut TestClient<'_>,
    csrf: &str,
    id: &str,
    index: usize,
    data: &[u8],
) -> TestResponse {
    let idx = index.to_string();
    c.post_multipart(
        &format!("/uploads/chunked/{id}/chunks"),
        Some(csrf),
        &[
            ("index", None, idx.as_bytes()),
            ("chunk", Some("blob"), data),
        ],
    )
    .await
}

#[tokio::test]
async fn chunked_upload_start_chunks_complete_and_error_paths() {
    let h = TestHarness::new_with(|cfg| cfg.upload_chunk_size_bytes = 10).await;
    make_user(&h, "owner@example.com", "admin", None).await;
    make_user(&h, "other@example.com", "user", None).await;
    let mut c = h.client("203.0.113.50");
    login(&mut c, "owner@example.com", PASSWORD).await;
    let csrf = c.fetch_csrf_from("/").await;

    let data: Vec<u8> = b"0123456789abcdefghij-tail".to_vec(); // 25 bytes -> 3 chunks
    let resp = chunk_start(&mut c, &csrf, "report.txt", data.len()).await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.text());
    let body = resp.json();
    assert_eq!(body["chunk_size"], 10);
    assert_eq!(body["total_chunks"], 3);
    let id = body["upload_id"].as_str().unwrap().to_owned();
    assert_eq!(id.len(), 32);

    // Error paths.
    let resp = send_chunk(&mut c, &csrf, &id, 0, b"short").await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        resp.json()["errors"][0],
        "Upload chunk size does not match the expected size."
    );
    let resp = send_chunk(&mut c, &csrf, &id, 3, &data[..10]).await;
    assert_eq!(resp.json()["errors"][0], "Invalid upload chunk.");
    let resp = c
        .post_multipart(
            &format!("/uploads/chunked/{id}/chunks"),
            Some(&csrf),
            &[("index", None, b"0")],
        )
        .await;
    assert_eq!(resp.json()["errors"][0], "Upload chunk is missing.");
    let resp = send_chunk(&mut c, &csrf, "bad.id", 0, &data[..10]).await;
    assert_eq!(resp.json()["errors"][0], "Invalid upload.");

    let resp = send_chunk(&mut c, &csrf, &id, 0, &data[..10]).await;
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.json(), serde_json::json!({ "ok": true }));

    let complete_uri = format!("/uploads/chunked/{id}/complete");
    let resp = c.post_multipart(&complete_uri, Some(&csrf), &[]).await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        resp.json()["errors"][0],
        "Upload is incomplete (2 chunks missing)."
    );

    // Another user cannot touch this upload.
    let mut other = h.client("203.0.113.51");
    login(&mut other, "other@example.com", PASSWORD).await;
    let other_csrf = other.fetch_csrf_from("/").await;
    let resp = send_chunk(&mut other, &other_csrf, &id, 1, &data[10..20]).await;
    assert_eq!(
        resp.json()["errors"][0],
        "Upload session was not found or has expired."
    );

    assert_eq!(
        send_chunk(&mut c, &csrf, &id, 1, &data[10..20])
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        send_chunk(&mut c, &csrf, &id, 2, &data[20..]).await.status,
        StatusCode::OK
    );

    let resp = c.post_multipart(&complete_uri, Some(&csrf), &[]).await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.text());
    let redirect = resp.json()["redirect_url"].as_str().unwrap().to_owned();
    let file_id: i64 = redirect.strip_prefix("/uploads/").unwrap().parse().unwrap();
    let blob = active_storage::find_blob_for_shared_file(h.state.db.pool(), file_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        std::fs::read(h.state.storage_disk.path_for(&blob.key).unwrap()).unwrap(),
        data
    );
    assert!(
        !h.state.chunked_uploads.root().join(&id).exists(),
        "chunk dir cleaned up after completion"
    );
    let resp = c.post_multipart(&complete_uri, Some(&csrf), &[]).await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn chunked_upload_limits_spoofing_and_validation() {
    let h = TestHarness::new_with(|cfg| {
        cfg.upload_chunk_size_bytes = 8;
        cfg.max_upload_size_bytes = 1000;
        cfg.disk_quota_grace_bytes = 0;
    })
    .await;
    make_user(&h, "owner@example.com", "admin", Some(500)).await;
    let mut c = h.client("203.0.113.60");
    login(&mut c, "owner@example.com", PASSWORD).await;
    let csrf = c.fetch_csrf_from("/").await;

    for (size, msg) in [
        ("0", "File is empty."),
        ("abc", "Invalid file size."),
        ("1001", "File exceeds the maximum size of 1000 Bytes."),
        ("501", "File exceeds your remaining storage quota."),
    ] {
        let resp = c
            .post_multipart(
                "/uploads/chunked/start",
                Some(&csrf),
                &[
                    ("shared_file[max_downloads]", None, b"5"),
                    ("shared_file[ttl_hours]", None, b"24"),
                    ("filename", None, b"f.txt"),
                    ("byte_size", None, size.as_bytes()),
                ],
            )
            .await;
        assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY, "{size}");
        assert_eq!(resp.json()["errors"][0], msg, "{size}");
    }

    // Pending uploads count against quota: 5 x 100 = 500 fills it.
    for _ in 0..5 {
        assert_eq!(
            chunk_start(&mut c, &csrf, "p.txt", 100).await.status,
            StatusCode::CREATED
        );
    }
    let resp = chunk_start(&mut c, &csrf, "p.txt", 1).await;
    assert_eq!(resp.json()["errors"][0], "Too many pending uploads.");
    for entry in std::fs::read_dir(h.state.chunked_uploads.root()).unwrap() {
        std::fs::remove_dir_all(entry.unwrap().path()).unwrap();
    }
    for _ in 0..4 {
        chunk_start(&mut c, &csrf, "p.txt", 120).await;
    }
    let resp = chunk_start(&mut c, &csrf, "p.txt", 30).await;
    assert_eq!(
        resp.json()["errors"][0],
        "Pending uploads exceed your remaining storage quota."
    );
    for entry in std::fs::read_dir(h.state.chunked_uploads.root()).unwrap() {
        std::fs::remove_dir_all(entry.unwrap().path()).unwrap();
    }

    // MIME spoofing through the chunked path: declared text/plain, bytes are HTML.
    let html = b"<html><body>hi</body></html>!!!"; // 32 bytes -> 4 chunks
    let resp = chunk_start(&mut c, &csrf, "safe.txt", html.len()).await;
    let id = resp.json()["upload_id"].as_str().unwrap().to_owned();
    for (i, chunk) in html.chunks(8).enumerate() {
        assert_eq!(
            send_chunk(&mut c, &csrf, &id, i, chunk).await.status,
            StatusCode::OK
        );
    }
    let resp = c
        .post_multipart(&format!("/uploads/chunked/{id}/complete"), Some(&csrf), &[])
        .await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        resp.json()["errors"][0],
        "Content type text/html is not an allowed file type"
    );
    assert!(blob_files(&h).is_empty(), "rejected merged blob removed");

    // Missing shared_file params -> 400.
    let resp = c
        .post_multipart(
            "/uploads/chunked/start",
            Some(&csrf),
            &[("filename", None, b"f.txt"), ("byte_size", None, b"5")],
        )
        .await;
    assert_eq!(resp.status, StatusCode::BAD_REQUEST);
}

async fn upload_file(
    h: &TestHarness,
    c: &mut TestClient<'_>,
    name: &str,
    data: &[u8],
    max: &str,
) -> shared_files::SharedFileRow {
    let csrf = c.fetch_csrf_from("/").await;
    let id = uploaded_id(&direct_upload(c, &csrf, name, data, max).await);
    shared_files::find_by_id(h.state.db.pool(), id)
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn downloads_show_file_preview_claims_and_expiry() {
    let h = TestHarness::new().await;
    let owner = make_user(&h, "owner@example.com", "admin", None).await;
    let mut c = h.client("203.0.113.70");
    login(&mut c, "owner@example.com", PASSWORD).await;
    let png = upload_file(&h, &mut c, "pic.png", PNG_1X1, "2").await;
    let pdf = upload_file(&h, &mut c, "doc.pdf", b"%PDF-1.4\n%%EOF\n", "1").await;

    let mut visitor = h.client("198.51.100.5");
    let page = visitor.get(&format!("/d/{}", png.download_hash)).await;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    assert!(html.contains(&format!("src=\"/d/{}/preview\"", png.download_hash)));
    assert!(html.contains("max-w-2xl"));
    assert!(!html.contains("<nav"), "no navbar for anonymous visitors");

    // Preview consumes one download, then is free for 5 minutes in this session.
    for _ in 0..3 {
        let resp = visitor
            .get(&format!("/d/{}/preview", png.download_hash))
            .await;
        assert_eq!(resp.status, StatusCode::OK);
        assert_eq!(resp.body_bytes, PNG_1X1);
        assert_eq!(resp.header("content-type"), Some("image/png"));
        assert_eq!(
            resp.header("content-disposition"),
            Some("inline; filename=\"pic.png\"; filename*=UTF-8''pic.png")
        );
    }
    let row = shared_files::find_by_id(h.state.db.pool(), png.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.download_count, 1);

    // Download via POST with CSRF.
    let csrf = visitor
        .fetch_csrf_from(&format!("/d/{}", png.download_hash))
        .await;
    let file_uri = format!("/d/{}/file", png.download_hash);
    let resp = visitor
        .post_form(&file_uri, &[("authenticity_token", &csrf)])
        .await;
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.body_bytes, PNG_1X1);
    assert_eq!(
        resp.header("content-disposition"),
        Some("attachment; filename=\"pic.png\"; filename*=UTF-8''pic.png")
    );
    assert_eq!(
        resp.header("content-length"),
        Some(PNG_1X1.len().to_string().as_str())
    );

    // Exhausted (2/2): page and file are gone, but the claimed preview still works.
    assert_eq!(
        visitor
            .get(&format!("/d/{}", png.download_hash))
            .await
            .status,
        StatusCode::GONE
    );
    let resp = visitor
        .post_form(&file_uri, &[("authenticity_token", &csrf)])
        .await;
    assert_eq!(resp.status, StatusCode::GONE);
    assert!(resp.text().contains("Link Expired"));
    let mut fresh = h.client("198.51.100.6");
    assert_eq!(
        fresh
            .get(&format!("/d/{}/preview", png.download_hash))
            .await
            .status,
        StatusCode::GONE
    );
    assert_eq!(
        visitor
            .get(&format!("/d/{}/preview", png.download_hash))
            .await
            .status,
        StatusCode::OK
    );

    // Non-previewable types: preview is an empty 404, the page has no preview.
    let resp = fresh
        .get(&format!("/d/{}/preview", pdf.download_hash))
        .await;
    assert_eq!(resp.status, StatusCode::NOT_FOUND);
    assert_eq!(resp.body_bytes, [] as [u8; 0]);
    let page = fresh.get(&format!("/d/{}", pdf.download_hash)).await.text();
    assert!(page.contains("max-w-md") && !page.contains("/preview"));

    // CSRF still required for the download POST.
    let resp = fresh
        .post_form(&format!("/d/{}/file", pdf.download_hash), &[])
        .await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);

    // Banned owner -> 410 everywhere.
    users::ban_user(&h.state.db, owner).await.ok();
    sqlx_ban(&h, owner).await;
    for uri in [
        format!("/d/{}", pdf.download_hash),
        format!("/d/{}/preview", pdf.download_hash),
    ] {
        assert_eq!(fresh.get(&uri).await.status, StatusCode::GONE, "{uri}");
    }

    // Expired file -> 410.
    sqlx_unban(&h, owner).await;
    sqlx_expire(&h, pdf.id).await;
    assert_eq!(
        fresh.get(&format!("/d/{}", pdf.download_hash)).await.status,
        StatusCode::GONE
    );
    assert_eq!(
        fresh
            .get(&format!("/d/{}/preview", pdf.download_hash))
            .await
            .status,
        StatusCode::GONE
    );
}

async fn sqlx_ban(h: &TestHarness, user_id: i64) {
    sqlx_exec(h, "UPDATE users SET banned = 1 WHERE id = ?", user_id).await;
}

async fn sqlx_unban(h: &TestHarness, user_id: i64) {
    sqlx_exec(h, "UPDATE users SET banned = 0 WHERE id = ?", user_id).await;
}

async fn sqlx_expire(h: &TestHarness, file_id: i64) {
    sqlx_exec(
        h,
        "UPDATE shared_files SET expires_at = '2000-01-01 00:00:00' WHERE id = ?",
        file_id,
    )
    .await;
}

async fn sqlx_exec(h: &TestHarness, sql: &'static str, id: i64) {
    sqlx::query(sql)
        .bind(id)
        .execute(h.state.db.pool())
        .await
        .unwrap();
}

#[tokio::test]
async fn concurrent_downloads_never_exceed_max_downloads() {
    let h = TestHarness::new().await;
    make_user(&h, "owner@example.com", "admin", None).await;
    let mut c = h.client("203.0.113.80");
    login(&mut c, "owner@example.com", PASSWORD).await;
    let file = upload_file(&h, &mut c, "race.txt", b"race condition payload", "3").await;

    let mut clients: Vec<_> = (0..24)
        .map(|i| h.client(&format!("198.51.100.{}", 100 + i)))
        .collect();
    let mut tokens = Vec::new();
    for cl in &mut clients {
        tokens.push(
            cl.fetch_csrf_from(&format!("/d/{}", file.download_hash))
                .await,
        );
    }
    let uri = format!("/d/{}/file", file.download_hash);
    let results = futures_util::future::join_all(clients.iter_mut().zip(tokens.iter()).map(
        |(cl, tok)| async {
            let pairs = [("authenticity_token", tok.as_str())];
            cl.post_form(&uri, &pairs).await
        },
    ))
    .await;
    let ok = results
        .iter()
        .filter(|r| r.status == StatusCode::OK)
        .count();
    let gone = results
        .iter()
        .filter(|r| r.status == StatusCode::GONE)
        .count();
    assert_eq!((ok, gone), (3, 21));
    let row = shared_files::find_by_id(h.state.db.pool(), file.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.download_count, 3);
}

#[tokio::test]
async fn invalid_hash_access_bans_ip_after_threshold() {
    let h = TestHarness::new_with(|cfg| {
        cfg.enable_banning = true;
        cfg.max_invalid_hash_attempts = 3;
    })
    .await;
    make_user(&h, "owner@example.com", "admin", None).await;
    let mut attacker = h.client("192.0.2.66");

    for i in 0..3 {
        let resp = attacker.get(&format!("/d/nonexistent-{i}")).await;
        assert_eq!(resp.status, StatusCode::NOT_FOUND);
        assert!(resp.text().contains("Link Not Found"));
    }
    // The ban is recorded asynchronously. Poll the same cached check the middleware uses: the
    // database row lands before the job updates the cache.
    let mut banned = false;
    for _ in 0..50 {
        if h.state
            .rate_limiter
            .is_ip_banned(&h.state, "192.0.2.66")
            .await
        {
            banned = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(banned, "third invalid hash access bans the IP");
    assert_eq!(
        attacker.get("/d/whatever").await.status,
        StatusCode::FORBIDDEN
    );

    let resp = h.client("192.0.2.67").get("/d/missing/preview").await;
    assert_eq!(resp.status, StatusCode::NOT_FOUND);
    assert_eq!(resp.body_bytes, [] as [u8; 0]);
}

async fn next_sse_frame(body: &mut topcoat::router::BodyDataStream) -> String {
    loop {
        let frame = tokio::time::timeout(Duration::from_secs(5), body.next())
            .await
            .expect("SSE frame within 5s")
            .expect("stream open")
            .expect("frame ok");
        let text = String::from_utf8_lossy(&frame).into_owned();
        if text.trim_start().starts_with(':') {
            continue; // keep-alive comment
        }
        return text;
    }
}

#[tokio::test]
async fn sse_pushes_download_card_and_toast_then_disconnects_on_ban() {
    let h = TestHarness::new().await;
    make_user(&h, "root@example.com", "admin", None).await;
    let owner = make_user(&h, "owner@example.com", "user", None).await;
    let mut c = h.client("203.0.113.90");
    login(&mut c, "owner@example.com", PASSWORD).await;
    let file = upload_file(
        &h,
        &mut c,
        "song.mp3",
        b"ID3\x03\x00\x00\x00\x00\x00\x00tag",
        "5",
    )
    .await;

    let resp = c
        .send_raw(
            Method::GET,
            "/notifications/stream",
            None,
            &[],
            Body::empty(),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        resp.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/event-stream")
    );
    let mut body = resp.into_body().into_data_stream();

    let mut visitor = h.client("198.51.100.200");
    let csrf = visitor
        .fetch_csrf_from(&format!("/d/{}", file.download_hash))
        .await;
    let dl = visitor
        .post_form(
            &format!("/d/{}/file", file.download_hash),
            &[("authenticity_token", &csrf)],
        )
        .await;
    assert_eq!(dl.status, StatusCode::OK);

    let frame = next_sse_frame(&mut body).await;
    assert!(frame.starts_with("event: download"), "{frame}");
    let data_line = frame
        .lines()
        .find_map(|l| l.strip_prefix("data: "))
        .unwrap();
    let payload: serde_json::Value = serde_json::from_str(data_line).unwrap();
    assert_eq!(payload["file_id"], file.id);
    let card = payload["card_html"].as_str().unwrap();
    assert!(card.contains(&format!("id=\"shared_file_{}\"", file.id)));
    assert!(card.contains("1/5"));
    assert!(
        payload["toast_html"]
            .as_str()
            .unwrap()
            .contains("data-controller=\"notification\"")
    );

    // Admin bans the owner: the open stream gets `disconnect` and ends.
    users::ban_user(&h.state.db, owner).await.unwrap();
    h.state.notifications.disconnect_user(owner);
    let frame = next_sse_frame(&mut body).await;
    assert!(frame.starts_with("event: disconnect"), "{frame}");
    let end = tokio::time::timeout(Duration::from_secs(5), body.next())
        .await
        .expect("stream ends");
    assert!(end.is_none());

    // Anonymous clients are redirected to login.
    let resp = h
        .client("198.51.100.201")
        .get("/notifications/stream")
        .await;
    assert_eq!(resp.status, StatusCode::FOUND);
}

#[tokio::test]
async fn recurring_jobs_purge_expired_files_bans_and_stale_chunks() {
    let h = TestHarness::new_with(|cfg| cfg.upload_chunk_size_bytes = 4).await;
    make_user(&h, "owner@example.com", "admin", None).await;
    let mut c = h.client("203.0.113.95");
    login(&mut c, "owner@example.com", PASSWORD).await;
    let keep = upload_file(&h, &mut c, "keep.txt", b"keep me", "5").await;
    let gone = upload_file(&h, &mut c, "gone.txt", b"expire me", "5").await;
    sqlx_expire(&h, gone.id).await;
    assert_eq!(blob_files(&h).len(), 2);

    assert_eq!(jobs::cleanup_expired_files(&h.state).await, 1);
    assert!(
        shared_files::find_by_id(h.state.db.pool(), gone.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        shared_files::find_by_id(h.state.db.pool(), keep.id)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(blob_files(&h).len(), 1);

    bans::ban_ip(
        h.state.db.pool(),
        "192.0.2.1",
        None,
        Duration::from_secs(1),
        SqliteTimestamp::now().add_seconds(-10),
    )
    .await
    .unwrap();
    assert_eq!(jobs::cleanup_expired_bans(&h.state).await, 1);

    let csrf = c.fetch_csrf_from("/").await;
    let resp = chunk_start(&mut c, &csrf, "stale.txt", 8).await;
    let id = resp.json()["upload_id"].as_str().unwrap().to_owned();
    assert_eq!(jobs::cleanup_chunked_uploads(&h.state).await, 0);
    let meta_path = h
        .state
        .chunked_uploads
        .root()
        .join(&id)
        .join("metadata.json");
    let mut meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&meta_path).unwrap()).unwrap();
    meta["created_at"] = "2000-01-01T00:00:00Z".into();
    std::fs::write(&meta_path, meta.to_string()).unwrap();
    assert_eq!(jobs::cleanup_chunked_uploads(&h.state).await, 1);

    // Sessions are untouched by the jobs.
    assert!(
        !sessions::list_for_user(h.state.db.pool(), keep.user_id)
            .await
            .unwrap()
            .is_empty()
    );
}
