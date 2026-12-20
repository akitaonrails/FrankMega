//! Content-based MIME sniffing backed by `file-format` (including ZIP/OOXML/APK, CFB/MSI,
//! XML/SVG, PDF, MP4, `WebM`, PE/ELF readers) with XSS/script-spoofing protection.

use std::path::Path;

use file_format::FileFormat;
use tokio::io::AsyncReadExt;

use crate::error::AppResult;

const SPOOF_CHECK_BYTES: usize = 4096;

/// Sniffs MIME type from a file on disk using `file-format` magic/container readers,
/// guarding against disguised HTML/script XSS uploads before falling back to text/binary extensions.
pub async fn sniff_file(path: &Path, filename: Option<&str>) -> AppResult<String> {
    let mut head = Vec::with_capacity(SPOOF_CHECK_BYTES);
    let file = tokio::fs::File::open(path).await?;
    file.take(SPOOF_CHECK_BYTES as u64)
        .read_to_end(&mut head)
        .await?;

    if head.is_empty() {
        return Ok(extension_fallback_mime(filename, true));
    }

    if let Some(script_or_markup) = detect_markup_or_script_magic(&head) {
        return Ok(script_or_markup.to_owned());
    }

    let path_buf = path.to_path_buf();
    let detected = tokio::task::spawn_blocking(move || FileFormat::from_file(&path_buf))
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))??;

    Ok(resolve_detected_format(detected, &head, filename))
}

/// Sniffs MIME type from an in-memory byte slice + optional filename hint.
pub fn sniff_bytes(sample: &[u8], filename: Option<&str>) -> String {
    if sample.is_empty() {
        return extension_fallback_mime(filename, true);
    }
    if let Some(script_or_markup) = detect_markup_or_script_magic(sample) {
        return script_or_markup.to_owned();
    }
    let detected = FileFormat::from_bytes(sample);
    resolve_detected_format(detected, sample, filename)
}

fn resolve_detected_format(detected: FileFormat, head: &[u8], filename: Option<&str>) -> String {
    match detected.media_type() {
        "text/plain" => extension_fallback_mime(filename, true),
        "application/octet-stream" => extension_fallback_mime(filename, looks_like_utf8_text(head)),
        "audio/opus" => "audio/ogg".to_owned(),
        "application/x-id3v2" => "audio/mpeg".to_owned(),
        "application/vnd.rar" => "application/x-rar-compressed".to_owned(),
        "application/x-msdownload" | "application/vnd.microsoft.portable-executable" => {
            "application/x-dosexec".to_owned()
        }
        "application/vnd.debian.binary-package" => "application/x-debian-package".to_owned(),
        "application/x-cfb" | "application/x-ole-storage" if has_extension(filename, "msi") => {
            "application/x-ms-installer".to_owned()
        }
        other => other.to_owned(),
    }
}

/// Detects HTML, `<script>`, `<iframe>`, `<svg>`, XML, and `#!` shebang scripts at the start of
/// a file so XSS payloads renamed to `.txt` or `.png` are never misclassified as `text/plain`.
fn detect_markup_or_script_magic(head: &[u8]) -> Option<&'static str> {
    const HTML_TAGS: &[&[u8]] = &[
        b"<!doctype html",
        b"<html",
        b"<head",
        b"<title",
        b"<body",
        b"<script",
        b"<iframe",
    ];

    let without_bom = head.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(head);
    if without_bom.starts_with(b"#!") {
        return Some("application/x-sh");
    }

    let trimmed = without_bom.trim_ascii_start();
    let window = &trimmed[..trimmed.len().min(2048)];

    if HTML_TAGS
        .iter()
        .any(|t| window.len() >= t.len() && window[..t.len()].eq_ignore_ascii_case(t))
    {
        return Some("text/html");
    }
    if window.len() >= 4 && window[..4].eq_ignore_ascii_case(b"<svg") {
        return Some("image/svg+xml");
    }
    if window.starts_with(b"<!--") {
        if HTML_TAGS.iter().any(|t| contains_ascii_case(window, t)) {
            return Some("text/html");
        }
        if contains_ascii_case(window, b"<svg") {
            return Some("image/svg+xml");
        }
    }
    if window.len() >= 5 && window[..5].eq_ignore_ascii_case(b"<?xml") {
        return if contains_ascii_case(window, b"<svg") {
            Some("image/svg+xml")
        } else {
            Some("application/xml")
        };
    }
    None
}

fn extension_fallback_mime(filename: Option<&str>, looks_text: bool) -> String {
    let ext = filename
        .and_then(|n| n.rsplit_once('.'))
        .map(|(_, e)| e.to_ascii_lowercase());

    if looks_text {
        return match ext.as_deref() {
            Some("json") => "application/json".to_owned(),
            Some("csv") => "text/csv".to_owned(),
            Some("html" | "htm") => "text/html".to_owned(),
            Some("svg") => "image/svg+xml".to_owned(),
            Some("xml") => "application/xml".to_owned(),
            Some("css") => "text/css".to_owned(),
            Some("js" | "mjs") => "application/javascript".to_owned(),
            Some("sh") => "application/x-sh".to_owned(),
            _ => "text/plain".to_owned(),
        };
    }

    match ext.as_deref() {
        Some("dmg") => "application/x-apple-diskimage".to_owned(),
        Some("iso") => "application/x-iso9660-image".to_owned(),
        Some("msi") => "application/x-ms-installer".to_owned(),
        _ => "application/octet-stream".to_owned(),
    }
}

fn looks_like_utf8_text(sample: &[u8]) -> bool {
    if sample.contains(&0) {
        return false;
    }
    let check_slice = &sample[..sample.len().min(SPOOF_CHECK_BYTES)];
    match std::str::from_utf8(check_slice) {
        Ok(s) => !s
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r' | '\x0C')),
        Err(err) => err.error_len().is_none() && err.valid_up_to() + 4 >= check_slice.len(),
    }
}

fn has_extension(filename: Option<&str>, expected_ext: &str) -> bool {
    filename
        .and_then(|n| n.rsplit_once('.'))
        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case(expected_ext))
}

fn contains_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn blocks_html_xml_and_script_spoofing_while_allowing_true_svg() {
        assert_eq!(
            sniff_bytes(
                b"<!DOCTYPE html><html><script>alert(1)</script></html>",
                Some("safe.txt")
            ),
            "text/html"
        );
        assert_eq!(
            sniff_bytes(b"<script>fetch('/steal')</script>", Some("image.png")),
            "text/html"
        );
        assert_eq!(
            sniff_bytes(b"<!-- comment --><html></html>", Some("notes.txt")),
            "text/html"
        );
        assert_eq!(
            sniff_bytes(b"#!/bin/bash\nrm -rf /", Some("readme.txt")),
            "application/x-sh"
        );
        assert_eq!(
            sniff_bytes(
                b"<?xml version=\"1.0\"?><svg xmlns=\"http://www.w3.org/2000/svg\"></svg>",
                Some("icon.svg")
            ),
            "image/svg+xml"
        );
        assert_eq!(
            sniff_bytes(b"<?xml version=\"1.0\"?><root><a/></root>", Some("doc.txt")),
            "application/xml"
        );
    }

    #[tokio::test]
    async fn detects_binary_magic_and_text_extensions_from_bytes_and_files() {
        assert_eq!(
            sniff_bytes(b"%PDF-1.7\n%%EOF\n", Some("file.bin")),
            "application/pdf"
        );
        assert_eq!(
            sniff_bytes(
                b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89",
                Some("fake.txt")
            ),
            "image/png"
        );
        assert_eq!(
            sniff_bytes(b"Rar!\x1A\x07\x01\x00\x00\x00", Some("archive.rar")),
            "application/x-rar-compressed"
        );
        assert_eq!(
            sniff_bytes(b"{\"hello\":\"world\"}", Some("data.json")),
            "application/json"
        );
        assert_eq!(
            sniff_bytes(b"id,name\n1,alice\n", Some("users.csv")),
            "text/csv"
        );
        assert_eq!(
            sniff_bytes(b"hello plain text", Some("notes.txt")),
            "text/plain"
        );
        assert_eq!(
            sniff_bytes(b"\x00\x01\x02\x99\xffbinary", Some("blob.bin")),
            "application/octet-stream"
        );

        let dir = TempDir::new().unwrap();
        let pdf_path = dir.path().join("sample.bin");
        tokio::fs::write(&pdf_path, b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n")
            .await
            .unwrap();
        assert_eq!(
            sniff_file(&pdf_path, Some("sample.bin")).await.unwrap(),
            "application/pdf"
        );
    }
}
