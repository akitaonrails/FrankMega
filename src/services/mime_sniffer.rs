use std::{io::SeekFrom, path::Path};

use tokio::io::{AsyncReadExt, AsyncSeekExt};

use crate::error::AppResult;

const SNIFF_HEAD_BYTES: usize = 64 * 1024;
const SNIFF_TAIL_BYTES: usize = 64 * 1024;

/// Sniffs MIME type from a file on disk (`Marcel::MimeType.for(io, name: filename)` parity),
/// reading only up to the first 64 KiB (plus the last 64 KiB when the file is a large ZIP container
/// so the ZIP Central Directory at EOF identifies `.docx`, `.xlsx`, `.pptx`, and `.apk` in O(1) RAM).
pub async fn sniff_file(path: &Path, filename: Option<&str>) -> AppResult<String> {
    let mut file = tokio::fs::File::open(path).await?;
    let meta = file.metadata().await?;
    let total_len = meta.len();

    let head_cap =
        usize::try_from(total_len.min(SNIFF_HEAD_BYTES as u64)).unwrap_or(SNIFF_HEAD_BYTES);
    let mut head = vec![0_u8; head_cap];
    file.read_exact(&mut head).await?;

    let tail = if is_zip_magic(&head) && total_len > SNIFF_HEAD_BYTES as u64 {
        let tail_len = total_len.min(SNIFF_TAIL_BYTES as u64);
        let tail_offset = i64::try_from(tail_len).unwrap_or(i64::MAX);
        file.seek(SeekFrom::End(-tail_offset)).await?;
        let mut buf = vec![0_u8; usize::try_from(tail_len).unwrap_or(SNIFF_TAIL_BYTES)];
        file.read_exact(&mut buf).await?;
        Some(buf)
    } else {
        None
    };

    Ok(sniff_bytes_with_optional_tail(
        &head,
        tail.as_deref(),
        filename,
    ))
}

/// Sniffs MIME type from an in-memory byte slice + optional filename hint.
pub fn sniff_bytes(sample: &[u8], filename: Option<&str>) -> String {
    sniff_bytes_with_optional_tail(sample, None, filename)
}

fn sniff_bytes_with_optional_tail(
    head: &[u8],
    tail: Option<&[u8]>,
    filename: Option<&str>,
) -> String {
    if head.is_empty() {
        return extension_fallback_mime(filename, true);
    }

    // 1. ZIP-container inspection (PK\x03\x04 local headers + PK\x01\x02 central directory)
    if is_zip_magic(head) {
        if let Some(container_mime) = detect_zip_container_mime(head, tail) {
            return container_mime.to_owned();
        }
        return "application/zip".to_owned();
    }

    // 2. HTML / SVG / XML / Shebang script spoofing detection BEFORE extension fallback!
    // Prevents an attacker from uploading an XSS HTML/script file renamed to `innocent.txt` or `doc.bin`.
    if let Some(script_or_markup) = detect_markup_or_script_magic(head) {
        return script_or_markup.to_owned();
    }

    // 3. Explicit binary magic signatures where Marcel's canonical MIME differs from or extends `infer`
    if let Some(special_magic) = detect_special_binary_magic(head, filename) {
        return special_magic.to_owned();
    }

    // 4. General `infer` magic-byte inspection with Marcel MIME canonicalization
    if let Some(kind) = infer::get(head) {
        return canonicalize_infer_mime(kind.mime_type(), filename);
    }

    // 5. Text vs binary heuristic + filename extension fallback (`mime_guess`)
    let looks_text = looks_like_utf8_text(head);
    extension_fallback_mime(filename, looks_text)
}

fn is_zip_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x07\x08")
}

/// Scans uncompressed filenames inside ZIP Local File Headers (`PK\x03\x04`) and Central Directory
/// File Headers (`PK\x01\x02`) without decompressing any payload (immune to ZIP bombs!).
fn detect_zip_container_mime(head: &[u8], tail: Option<&[u8]>) -> Option<&'static str> {
    let mut entry_names = Vec::new();
    collect_zip_local_header_names(head, &mut entry_names);
    collect_zip_central_dir_names(head, &mut entry_names);
    if let Some(t) = tail {
        collect_zip_central_dir_names(t, &mut entry_names);
    }

    let mut has_word = false;
    let mut has_xl = false;
    let mut has_ppt = false;
    let mut has_apk = false;

    for &name in &entry_names {
        if name == "word/document.xml" || name.starts_with("word/") {
            has_word = true;
        } else if name == "xl/workbook.xml" || name.starts_with("xl/") {
            has_xl = true;
        } else if name == "ppt/presentation.xml" || name.starts_with("ppt/") {
            has_ppt = true;
        } else if name == "AndroidManifest.xml" || name == "classes.dex" {
            has_apk = true;
        }
    }

    if has_word {
        return Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document");
    }
    if has_xl {
        return Some("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet");
    }
    if has_ppt {
        return Some("application/vnd.openxmlformats-officedocument.presentationml.presentation");
    }
    if has_apk {
        return Some("application/vnd.android.package-archive");
    }

    // OpenDocument / EPUB uncompressed `mimetype` first entry check (`PK\x03\x04` with method 0)
    if head.len() >= 38 && &head[..4] == b"PK\x03\x04" {
        let comp_method = u16::from_le_bytes([head[8], head[9]]);
        let name_len = usize::from(u16::from_le_bytes([head[26], head[27]]));
        let extra_len = usize::from(u16::from_le_bytes([head[28], head[29]]));
        let data_start = 30 + name_len + extra_len;
        if comp_method == 0 && name_len == 8 && head.get(30..38) == Some(b"mimetype") {
            let comp_size =
                usize::try_from(u32::from_le_bytes([head[18], head[19], head[20], head[21]]))
                    .unwrap_or(0);
            if let Some(mime_bytes) = head.get(data_start..data_start.saturating_add(comp_size)) {
                if mime_bytes == b"application/epub+zip" {
                    return Some("application/epub+zip");
                }
                if mime_bytes == b"application/vnd.oasis.opendocument.text" {
                    return Some("application/vnd.oasis.opendocument.text");
                }
            }
        }
    }

    None
}

fn collect_zip_local_header_names<'a>(buf: &'a [u8], out: &mut Vec<&'a str>) {
    // Local file header: signature `PK\x03\x04` (4), fixed fields up to byte 30,
    // filename length at [26..28], extra field length at [28..30].
    let mut i = 0;
    while i + 30 <= buf.len() {
        if &buf[i..i + 4] == b"PK\x03\x04" {
            let name_len = usize::from(u16::from_le_bytes([buf[i + 26], buf[i + 27]]));
            let extra_len = usize::from(u16::from_le_bytes([buf[i + 28], buf[i + 29]]));
            let name_start = i + 30;
            let name_end = name_start.saturating_add(name_len);
            if name_len > 0
                && name_len <= 512
                && let Some(raw_name) = buf.get(name_start..name_end)
                && let Ok(s) = std::str::from_utf8(raw_name)
            {
                out.push(s);
            }
            let comp_size = usize::try_from(u32::from_le_bytes([
                buf[i + 18],
                buf[i + 19],
                buf[i + 20],
                buf[i + 21],
            ]))
            .unwrap_or(0);
            let flags = u16::from_le_bytes([buf[i + 6], buf[i + 7]]);
            // If data descriptor bit (bit 3) is clear and comp_size > 0, jump directly to next header;
            // otherwise scan forward byte-by-byte for the next `PK\x03\x04`.
            if (flags & 0x0008) == 0 && comp_size > 0 {
                let next = name_end.saturating_add(extra_len).saturating_add(comp_size);
                if next > i {
                    i = next;
                    continue;
                }
            }
            i = name_end.saturating_add(extra_len).max(i + 4);
        } else {
            i += 1;
        }
    }
}

fn collect_zip_central_dir_names<'a>(buf: &'a [u8], out: &mut Vec<&'a str>) {
    // Central directory header: signature `PK\x01\x02` (4), fixed 46 bytes,
    // filename length at [28..30], extra len at [30..32], comment len at [32..34].
    let mut i = 0;
    while i + 46 <= buf.len() {
        if &buf[i..i + 4] == b"PK\x01\x02" {
            let name_len = usize::from(u16::from_le_bytes([buf[i + 28], buf[i + 29]]));
            let extra_len = usize::from(u16::from_le_bytes([buf[i + 30], buf[i + 31]]));
            let comment_len = usize::from(u16::from_le_bytes([buf[i + 32], buf[i + 33]]));
            let name_start = i + 46;
            let name_end = name_start.saturating_add(name_len);
            if name_len > 0
                && name_len <= 512
                && let Some(raw_name) = buf.get(name_start..name_end)
                && let Ok(s) = std::str::from_utf8(raw_name)
            {
                out.push(s);
            }
            i = name_end
                .saturating_add(extra_len)
                .saturating_add(comment_len)
                .max(i + 4);
        } else {
            i += 1;
        }
    }
}

fn detect_markup_or_script_magic(head: &[u8]) -> Option<&'static str> {
    // Strip optional UTF-8 BOM and leading ASCII whitespace
    let without_bom = head.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(head);

    // Shebang `#!` must appear at offset 0 (after optional BOM)
    if without_bom.starts_with(b"#!") {
        return Some("application/x-sh");
    }

    let trimmed = trim_leading_ascii_ws(without_bom);
    let window = &trimmed[..trimmed.len().min(2048)];

    if starts_with_ignore_ascii_case(window, b"<!doctype html")
        || starts_with_ignore_ascii_case(window, b"<html")
        || starts_with_ignore_ascii_case(window, b"<head")
        || starts_with_ignore_ascii_case(window, b"<title")
        || starts_with_ignore_ascii_case(window, b"<body")
        || starts_with_ignore_ascii_case(window, b"<script")
        || starts_with_ignore_ascii_case(window, b"<iframe")
    {
        return Some("text/html");
    }

    if starts_with_ignore_ascii_case(window, b"<svg") {
        return Some("image/svg+xml");
    }

    if starts_with_ignore_ascii_case(window, b"<!--") {
        if contains_subslice_ignore_ascii_case(window, b"<!doctype")
            || contains_subslice_ignore_ascii_case(window, b"<html")
            || contains_subslice_ignore_ascii_case(window, b"<head")
            || contains_subslice_ignore_ascii_case(window, b"<title")
            || contains_subslice_ignore_ascii_case(window, b"<body")
            || contains_subslice_ignore_ascii_case(window, b"<script")
            || contains_subslice_ignore_ascii_case(window, b"<iframe")
        {
            return Some("text/html");
        }
        if contains_subslice_ignore_ascii_case(window, b"<svg") {
            return Some("image/svg+xml");
        }
    }

    if starts_with_ignore_ascii_case(window, b"<?xml") {
        // Distinguish `<?xml ...?><svg ...>` (which IS in AllowedMimeType) from generic XML (not allowed by default)
        if contains_subslice_ignore_ascii_case(window, b"<svg") {
            return Some("image/svg+xml");
        }
        return Some("application/xml");
    }

    None
}

fn detect_special_binary_magic(head: &[u8], filename: Option<&str>) -> Option<&'static str> {
    // Debian `.deb` (`!<arch>\ndebian-binary`)
    if head.starts_with(b"!<arch>\ndebian-binary") {
        return Some("application/x-debian-package");
    }

    // RPM package (`\xED\xAB\xEE\xDB`)
    if head.starts_with(&[0xED, 0xAB, 0xEE, 0xDB]) {
        return Some("application/x-rpm");
    }

    // OLE2 Compound File Binary (`D0 CF 11 E0 A1 B1 1A E1`) -> `.msi` vs legacy MS Office
    if head.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        if has_extension(filename, "msi") {
            return Some("application/x-ms-installer");
        }
        if has_extension(filename, "doc") {
            return Some("application/msword");
        }
        if has_extension(filename, "xls") {
            return Some("application/vnd.ms-excel");
        }
        if has_extension(filename, "ppt") {
            return Some("application/vnd.ms-powerpoint");
        }
    }

    // ISO-9660 CD001 signature at 0x8001 (32769)
    if head.len() >= 0x8006 && &head[0x8001..0x8006] == b"CD001" {
        return Some("application/x-iso9660-image");
    }

    // Zlib stream header (`0x78` followed by `0x01`, `0x5E`, `0x9C`, or `0xDA`, where `(cmf*256 + flg) % 31 == 0`)
    if head.len() >= 2
        && head[0] == 0x78
        && matches!(head[1], 0x01 | 0x5E | 0x9C | 0xDA)
        && ((u16::from(head[0]) << 8) | u16::from(head[1])).is_multiple_of(31)
        && looks_binary(&head[2..])
    {
        return Some("application/zlib");
    }

    None
}

fn canonicalize_infer_mime(infer_mime: &str, filename: Option<&str>) -> String {
    match infer_mime {
        // Align `infer` MIME names with Rails `Marcel` / `AllowedMimeType` seed list
        "audio/opus" => "audio/ogg".to_owned(),
        "application/vnd.rar" => "application/x-rar-compressed".to_owned(),
        "application/vnd.microsoft.portable-executable" => "application/x-dosexec".to_owned(),
        "application/vnd.debian.binary-package" => "application/x-debian-package".to_owned(),
        "application/x-cfb" | "application/x-ole-storage" if has_extension(filename, "msi") => {
            "application/x-ms-installer".to_owned()
        }
        other => other.to_owned(),
    }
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
    // Check up to 4096 bytes trimming off up to 3 trailing incomplete UTF-8 continuation bytes at slice boundary
    let check_slice = &sample[..sample.len().min(4096)];
    match std::str::from_utf8(check_slice) {
        Ok(s) => !s
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r' | '\x0C')),
        Err(err) => {
            // Allow an incomplete multi-byte UTF-8 sequence ONLY right at the 4096-byte truncation boundary
            err.error_len().is_none() && err.valid_up_to() + 4 >= check_slice.len()
        }
    }
}

fn looks_binary(sample: &[u8]) -> bool {
    sample.is_empty() || !looks_like_utf8_text(sample)
}

fn has_extension(filename: Option<&str>, expected_ext: &str) -> bool {
    filename
        .and_then(|n| n.rsplit_once('.'))
        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case(expected_ext))
}

fn trim_leading_ascii_ws(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

fn contains_subslice_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    fn fake_zip_with_entry(entry_name: &str, payload: &[u8]) -> Vec<u8> {
        let name_bytes = entry_name.as_bytes();
        let name_len = u16::try_from(name_bytes.len()).unwrap();
        let data_len = u32::try_from(payload.len()).unwrap();

        let mut buf = Vec::new();
        buf.extend_from_slice(b"PK\x03\x04");
        buf.extend_from_slice(&20_u16.to_le_bytes()); // version needed
        buf.extend_from_slice(&0_u16.to_le_bytes()); // flags
        buf.extend_from_slice(&0_u16.to_le_bytes()); // method = store
        buf.extend_from_slice(&0_u16.to_le_bytes()); // mod time
        buf.extend_from_slice(&0_u16.to_le_bytes()); // mod date
        buf.extend_from_slice(&0_u32.to_le_bytes()); // crc32
        buf.extend_from_slice(&data_len.to_le_bytes()); // compressed size
        buf.extend_from_slice(&data_len.to_le_bytes()); // uncompressed size
        buf.extend_from_slice(&name_len.to_le_bytes()); // file name len
        buf.extend_from_slice(&0_u16.to_le_bytes()); // extra len
        buf.extend_from_slice(name_bytes);
        buf.extend_from_slice(payload);
        buf
    }

    #[test]
    fn detects_zip_containers_docx_xlsx_pptx_apk_and_plain_zip() {
        let docx = fake_zip_with_entry("word/document.xml", b"<w:document/>");
        assert_eq!(
            sniff_bytes(&docx, Some("renamed.zip")),
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        );

        let xlsx = fake_zip_with_entry("xl/workbook.xml", b"<workbook/>");
        assert_eq!(
            sniff_bytes(&xlsx, Some("sheet.bin")),
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        );

        let pptx = fake_zip_with_entry("ppt/presentation.xml", b"<p:presentation/>");
        assert_eq!(
            sniff_bytes(&pptx, Some("slides.pptx")),
            "application/vnd.openxmlformats-officedocument.presentationml.presentation"
        );

        let apk = fake_zip_with_entry("AndroidManifest.xml", b"\x03\x00\x08\x00");
        assert_eq!(
            sniff_bytes(&apk, Some("app.apk")),
            "application/vnd.android.package-archive"
        );

        let plain_zip = fake_zip_with_entry("readme.txt", b"hello zip");
        assert_eq!(
            sniff_bytes(&plain_zip, Some("archive.zip")),
            "application/zip"
        );
    }

    #[test]
    fn blocks_html_xml_and_script_spoofing_while_allowing_true_svg() {
        // HTML disguised as .txt or .pdf -> detected as text/html!
        assert_eq!(
            sniff_bytes(
                b"  <!DOCTYPE html><html><body><script>alert(1)</script>",
                Some("notes.txt")
            ),
            "text/html"
        );
        assert_eq!(
            sniff_bytes(b"<script>fetch('/steal')</script>", Some("image.png")),
            "text/html"
        );
        // Shell script disguised as .txt -> detected as application/x-sh!
        assert_eq!(
            sniff_bytes(b"#!/bin/bash\nrm -rf /", Some("readme.txt")),
            "application/x-sh"
        );
        // Generic XML disguised as .txt -> application/xml
        assert_eq!(
            sniff_bytes(
                b"<?xml version=\"1.0\"?><root><item/></root>",
                Some("data.txt")
            ),
            "application/xml"
        );
        // Valid XML-prefixed SVG -> image/svg+xml
        assert_eq!(
            sniff_bytes(
                b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>",
                Some("icon.svg")
            ),
            "image/svg+xml"
        );
        // <title> and leading <!-- comment --> before HTML/script/SVG
        assert_eq!(
            sniff_bytes(b"<title>Phish</title><p>hi</p>", Some("readme.txt")),
            "text/html"
        );
        assert_eq!(
            sniff_bytes(
                b"<!-- harmless comment -->\n<script>alert(1)</script>",
                Some("data.csv")
            ),
            "text/html"
        );
        assert_eq!(
            sniff_bytes(
                b"<!-- exported by inkscape -->\n<svg viewBox=\"0 0 10 10\"></svg>",
                Some("graphic.txt")
            ),
            "image/svg+xml"
        );
        // Ogg Opus magic (`OggS` ... `OpusHead`) canonicalized from `audio/opus` -> `audio/ogg`
        let mut ogg_opus = vec![0_u8; 64];
        ogg_opus[..4].copy_from_slice(b"OggS");
        ogg_opus[28..36].copy_from_slice(b"OpusHead");
        assert_eq!(sniff_bytes(&ogg_opus, Some("voice.opus")), "audio/ogg");
    }

    #[test]
    fn detects_magic_bytes_and_marcel_aliases_and_text_extensions() {
        assert_eq!(
            sniff_bytes(b"%PDF-1.7\n...", Some("file.bin")),
            "application/pdf"
        );
        assert_eq!(
            sniff_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", Some("fake.txt")),
            "image/png"
        );
        // RAR magic -> application/x-rar-compressed (not application/vnd.rar)
        assert_eq!(
            sniff_bytes(b"Rar!\x1A\x07\x01\x00\x00\x00", Some("archive.rar")),
            "application/x-rar-compressed"
        );
        // Debian .deb magic
        assert_eq!(
            sniff_bytes(b"!<arch>\ndebian-binary   ", Some("pkg.deb")),
            "application/x-debian-package"
        );
        // Text fallbacks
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
        // Arbitrary binary fallback
        assert_eq!(
            sniff_bytes(b"\x00\x01\x02\x99\xffbinary", Some("blob.bin")),
            "application/octet-stream"
        );
    }

    #[tokio::test]
    async fn sniff_file_inspects_tail_central_directory_for_large_ooxml_files() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("large.docx");

        // Head has a generic media entry > 64 KiB, while Central Directory at EOF has `word/document.xml`!
        let mut content = fake_zip_with_entry("media/image1.bin", &vec![0x42_u8; 70 * 1024]);
        // Append a ZIP Central Directory header (`PK\x01\x02`) naming `word/document.xml`
        let cd_name = b"word/document.xml";
        content.extend_from_slice(b"PK\x01\x02");
        content.extend_from_slice(&[0_u8; 24]); // version..uncompressed_size
        content.extend_from_slice(&u16::try_from(cd_name.len()).unwrap().to_le_bytes()); // offset 28..30
        content.extend_from_slice(&0_u16.to_le_bytes()); // extra len
        content.extend_from_slice(&0_u16.to_le_bytes()); // comment len
        content.extend_from_slice(&[0_u8; 12]); // disk..offset (total 46 bytes)
        content.extend_from_slice(cd_name);

        tokio::fs::write(&path, &content).await.unwrap();
        let mime = sniff_file(&path, Some("large.bin")).await.unwrap();
        assert_eq!(
            mime,
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        );
    }

    const DOCX: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
    const XLSX: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
    const PPTX: &str = "application/vnd.openxmlformats-officedocument.presentationml.presentation";

    fn central_dir_entry(name: &str) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"PK\x01\x02");
        buf.extend_from_slice(&[0_u8; 24]);
        buf.extend_from_slice(&u16::try_from(name.len()).unwrap().to_le_bytes());
        buf.extend_from_slice(&[0_u8; 4]); // extra len + comment len
        buf.extend_from_slice(&[0_u8; 12]);
        buf.extend_from_slice(name.as_bytes());
        buf
    }

    #[test]
    fn zip_prefix_entries_and_priority_between_containers() {
        assert_eq!(
            sniff_bytes(&fake_zip_with_entry("word/styles.xml", b"x"), None),
            DOCX
        );
        assert_eq!(
            sniff_bytes(&fake_zip_with_entry("xl/sharedStrings.xml", b"x"), None),
            XLSX
        );
        assert_eq!(
            sniff_bytes(&fake_zip_with_entry("ppt/slides/slide1.xml", b"x"), None),
            PPTX
        );
        assert_eq!(
            sniff_bytes(&fake_zip_with_entry("classes.dex", b"dex\n"), None),
            "application/vnd.android.package-archive"
        );

        // Word wins over xl and ppt when several are present.
        let mut multi = fake_zip_with_entry("xl/workbook.xml", b"x");
        multi.extend(fake_zip_with_entry("word/document.xml", b"x"));
        assert_eq!(sniff_bytes(&multi, None), DOCX);
        // xl wins over ppt, ppt wins over apk.
        let mut multi = fake_zip_with_entry("AndroidManifest.xml", b"x");
        multi.extend(fake_zip_with_entry("ppt/presentation.xml", b"x"));
        assert_eq!(sniff_bytes(&multi, None), PPTX);
        let mut multi = fake_zip_with_entry("ppt/presentation.xml", b"x");
        multi.extend(fake_zip_with_entry("xl/workbook.xml", b"x"));
        assert_eq!(sniff_bytes(&multi, None), XLSX);
    }

    #[test]
    fn zip_empty_archive_and_alternate_magics_are_plain_zip() {
        for magic in [b"PK\x05\x06", b"PK\x07\x08", b"PK\x03\x04"] {
            let mut buf = magic.to_vec();
            buf.extend_from_slice(&[0_u8; 18]);
            assert_eq!(sniff_bytes(&buf, Some("x.docx")), "application/zip");
        }
    }

    #[test]
    fn zip_central_directory_in_head_is_inspected() {
        let mut buf = fake_zip_with_entry("media/a.bin", b"abc");
        buf.extend(central_dir_entry("xl/workbook.xml"));
        assert_eq!(sniff_bytes(&buf, None), XLSX);

        // Several central directory records in sequence.
        let mut buf = fake_zip_with_entry("media/a.bin", b"abc");
        buf.extend(central_dir_entry("docProps/app.xml"));
        buf.extend(central_dir_entry("ppt/presentation.xml"));
        assert_eq!(sniff_bytes(&buf, None), PPTX);
    }

    #[test]
    fn zip_data_descriptor_entries_are_scanned_forward() {
        // First entry has bit 3 set and no sizes, so the scanner must walk bytes to the next header.
        let mut first = fake_zip_with_entry("media/a.bin", b"payload-bytes");
        first[6] = 0x08;
        first[18..22].copy_from_slice(&0_u32.to_le_bytes());
        let mut buf = first;
        buf.extend(fake_zip_with_entry("ppt/presentation.xml", b"x"));
        assert_eq!(sniff_bytes(&buf, None), PPTX);
    }

    #[test]
    fn zip_ignores_oversized_and_non_utf8_entry_names() {
        let long_name = format!("word/{}", "a".repeat(600));
        assert_eq!(
            sniff_bytes(&fake_zip_with_entry(&long_name, b"x"), None),
            "application/zip"
        );

        let mut bad = fake_zip_with_entry("word/document.xml", b"x");
        bad[30] = 0xFF;
        assert_eq!(sniff_bytes(&bad, None), "application/zip");

        let mut zero = fake_zip_with_entry("word/document.xml", b"x");
        zero[26..28].copy_from_slice(&0_u16.to_le_bytes());
        assert_eq!(sniff_bytes(&zero, None), "application/zip");

        // Truncated name (header claims more bytes than present).
        let mut trunc = fake_zip_with_entry("word/document.xml", b"");
        trunc.truncate(40);
        assert_eq!(sniff_bytes(&trunc, None), "application/zip");
    }

    #[test]
    fn zip_mimetype_entries_identify_epub_and_opendocument() {
        assert_eq!(
            sniff_bytes(
                &fake_zip_with_entry("mimetype", b"application/epub+zip"),
                None
            ),
            "application/epub+zip"
        );
        assert_eq!(
            sniff_bytes(
                &fake_zip_with_entry("mimetype", b"application/vnd.oasis.opendocument.text"),
                None
            ),
            "application/vnd.oasis.opendocument.text"
        );
        assert_eq!(
            sniff_bytes(
                &fake_zip_with_entry("mimetype", b"application/something-else"),
                None
            ),
            "application/zip"
        );
        // Declared payload extends past the sample: cannot be verified, so plain zip.
        let mut short = fake_zip_with_entry("mimetype", b"application/epub+zip");
        short.truncate(45);
        assert_eq!(sniff_bytes(&short, None), "application/zip");
        // A compressed (non-stored) mimetype entry is not trusted.
        let mut deflated = fake_zip_with_entry("mimetype", b"application/epub+zip");
        deflated[8] = 8;
        assert_eq!(sniff_bytes(&deflated, None), "application/zip");
    }

    #[test]
    fn markup_detection_covers_all_html_tags_case_insensitively() {
        for tag in [
            "<!DOCTYPE html>",
            "<HTML>",
            "<head>",
            "<Title>",
            "<BODY>",
            "<script>",
            "<iframe src=x>",
        ] {
            assert_eq!(
                sniff_bytes(tag.as_bytes(), Some("a.txt")),
                "text/html",
                "{tag}"
            );
            let commented = format!("<!-- c -->{tag}");
            assert_eq!(
                sniff_bytes(commented.as_bytes(), Some("a.txt")),
                "text/html",
                "{commented}"
            );
        }
        assert_eq!(sniff_bytes(b"<svg></svg>", Some("a.txt")), "image/svg+xml");
        assert_eq!(sniff_bytes(b"<SVG/>", None), "image/svg+xml");
    }

    #[test]
    fn markup_detection_handles_bom_whitespace_and_shebang_position() {
        assert_eq!(
            sniff_bytes(b"\xEF\xBB\xBF<html></html>", Some("a.txt")),
            "text/html"
        );
        assert_eq!(
            sniff_bytes(b"\xEF\xBB\xBF#!/bin/sh\n", Some("a.txt")),
            "application/x-sh"
        );
        assert_eq!(
            sniff_bytes(b"\n\t <?xml version=\"1.0\"?><a/>", Some("a.txt")),
            "application/xml"
        );
        // Whitespace before `#!` means it is not a shebang.
        assert_eq!(sniff_bytes(b"\n#!/bin/sh\n", Some("a.txt")), "text/plain");
        // A leading HTML comment is conservatively treated as HTML (via `infer`) even without tags.
        assert_eq!(
            sniff_bytes(b"<!-- just a note -->\nhello", Some("a.txt")),
            "text/html"
        );
    }

    #[test]
    fn special_binary_magics_are_recognized() {
        assert_eq!(
            sniff_bytes(&[0xED, 0xAB, 0xEE, 0xDB, 0x03, 0x00], Some("p.rpm")),
            "application/x-rpm"
        );

        let ole = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, 0, 0, 0, 0];
        assert_eq!(
            sniff_bytes(&ole, Some("setup.MSI")),
            "application/x-ms-installer"
        );
        assert_eq!(sniff_bytes(&ole, Some("a.doc")), "application/msword");
        assert_eq!(sniff_bytes(&ole, Some("a.xls")), "application/vnd.ms-excel");
        assert_eq!(
            sniff_bytes(&ole, Some("a.ppt")),
            "application/vnd.ms-powerpoint"
        );
        let other = sniff_bytes(&ole, Some("a.dat"));
        assert!(!matches!(
            other.as_str(),
            "application/msword"
                | "application/vnd.ms-excel"
                | "application/vnd.ms-powerpoint"
                | "application/x-ms-installer"
        ));

        let mut iso = vec![0_u8; 0x8006];
        iso[0x8001..0x8006].copy_from_slice(b"CD001");
        assert_eq!(sniff_bytes(&iso, None), "application/x-iso9660-image");
    }

    #[test]
    fn zlib_streams_require_valid_header_and_binary_body() {
        for second in [0x01_u8, 0x5E, 0x9C, 0xDA] {
            let sample = [0x78, second, 0x00, 0x01, 0x02, 0xFF];
            assert_eq!(
                sniff_bytes(&sample, None),
                "application/zlib",
                "{second:#x}"
            );
        }
        // 0x78 0x02 fails the (cmf*256+flg) % 31 check.
        assert_ne!(
            sniff_bytes(&[0x78, 0x02, 0x00, 0x01], None),
            "application/zlib"
        );
        // Text body after a zlib-looking header is not zlib.
        assert_ne!(
            sniff_bytes(b"\x78\x9chello world", None),
            "application/zlib"
        );
        // Header with an empty body is binary.
        assert_eq!(sniff_bytes(&[0x78, 0x9C], None), "application/zlib");
    }

    #[test]
    fn infer_mime_canonicalization_aliases() {
        assert_eq!(canonicalize_infer_mime("audio/opus", None), "audio/ogg");
        assert_eq!(
            canonicalize_infer_mime("application/vnd.rar", None),
            "application/x-rar-compressed"
        );
        assert_eq!(
            canonicalize_infer_mime("application/vnd.microsoft.portable-executable", None),
            "application/x-dosexec"
        );
        assert_eq!(
            canonicalize_infer_mime("application/vnd.debian.binary-package", None),
            "application/x-debian-package"
        );
        assert_eq!(
            canonicalize_infer_mime("application/x-cfb", Some("a.msi")),
            "application/x-ms-installer"
        );
        assert_eq!(
            canonicalize_infer_mime("application/x-ole-storage", Some("a.MSI")),
            "application/x-ms-installer"
        );
        assert_eq!(
            canonicalize_infer_mime("application/x-cfb", Some("a.bin")),
            "application/x-cfb"
        );
        assert_eq!(canonicalize_infer_mime("image/png", None), "image/png");
    }

    #[test]
    fn text_extension_fallbacks() {
        let cases = [
            ("a.json", "application/json"),
            ("a.csv", "text/csv"),
            ("a.html", "text/html"),
            ("a.HTM", "text/html"),
            ("a.svg", "image/svg+xml"),
            ("a.xml", "application/xml"),
            ("a.css", "text/css"),
            ("a.js", "application/javascript"),
            ("a.mjs", "application/javascript"),
            ("a.sh", "application/x-sh"),
            ("a.unknown", "text/plain"),
            ("noext", "text/plain"),
        ];
        for (name, mime) in cases {
            assert_eq!(sniff_bytes(b"plain words here", Some(name)), mime, "{name}");
        }
        assert_eq!(sniff_bytes(b"plain words here", None), "text/plain");
    }

    #[test]
    fn binary_extension_fallbacks() {
        let blob = [0x00_u8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
        assert_eq!(
            sniff_bytes(&blob, Some("a.dmg")),
            "application/x-apple-diskimage"
        );
        assert_eq!(
            sniff_bytes(&blob, Some("a.ISO")),
            "application/x-iso9660-image"
        );
        assert_eq!(
            sniff_bytes(&blob, Some("a.msi")),
            "application/x-ms-installer"
        );
        assert_eq!(
            sniff_bytes(&blob, Some("a.json")),
            "application/octet-stream"
        );
        assert_eq!(sniff_bytes(&blob, None), "application/octet-stream");
    }

    #[test]
    fn empty_sample_falls_back_by_extension_as_text() {
        assert_eq!(sniff_bytes(b"", None), "text/plain");
        assert_eq!(sniff_bytes(b"", Some("data.csv")), "text/csv");
    }

    #[test]
    fn utf8_text_heuristic_edge_cases() {
        assert!(looks_like_utf8_text(b"tabs\tand\r\nnewlines\x0C"));
        assert!(looks_like_utf8_text("caf\u{e9} \u{1F680}".as_bytes()));
        assert!(!looks_like_utf8_text(b"has\x00nul"));
        assert!(!looks_like_utf8_text(b"bell\x07char"));
        assert!(!looks_like_utf8_text(b"ab\xffcd"));

        // Incomplete multibyte sequence right at the 4096-byte boundary is tolerated.
        let mut boundary = vec![b'a'; 4095];
        boundary.push(0xC3);
        boundary.extend_from_slice(&[0xA9; 10]);
        assert!(looks_like_utf8_text(&boundary));

        // Invalid byte far from the end is rejected.
        let mut bad = vec![b'a'; 100];
        bad.push(0xFF);
        bad.extend_from_slice(&[b'a'; 100]);
        assert!(!looks_like_utf8_text(&bad));

        assert!(looks_binary(b""));
        assert!(looks_binary(b"\x00"));
        assert!(!looks_binary(b"text"));
    }

    #[test]
    fn helper_predicates() {
        assert!(has_extension(Some("a.MSI"), "msi"));
        assert!(!has_extension(Some("msi"), "msi"));
        assert!(!has_extension(None, "msi"));
        assert_eq!(trim_leading_ascii_ws(b" \t\r\n x "), b"x ");
        assert_eq!(trim_leading_ascii_ws(b"   "), b"");
        assert!(starts_with_ignore_ascii_case(b"<HTML>", b"<html"));
        assert!(!starts_with_ignore_ascii_case(b"<h", b"<html"));
        assert!(contains_subslice_ignore_ascii_case(
            b"xx<SCRIPT",
            b"<script"
        ));
        assert!(!contains_subslice_ignore_ascii_case(b"xx", b"<script"));
        assert!(!contains_subslice_ignore_ascii_case(b"xx", b""));
    }

    #[tokio::test]
    async fn sniff_file_reads_small_files_and_reports_missing_ones() {
        let dir = TempDir::new().unwrap();

        let pdf = dir.path().join("a.bin");
        tokio::fs::write(&pdf, b"%PDF-1.4 test").await.unwrap();
        assert_eq!(
            sniff_file(&pdf, Some("a.bin")).await.unwrap(),
            "application/pdf"
        );

        let empty = dir.path().join("empty.csv");
        tokio::fs::write(&empty, b"").await.unwrap();
        assert_eq!(
            sniff_file(&empty, Some("empty.csv")).await.unwrap(),
            "text/csv"
        );

        let missing = dir.path().join("missing");
        assert!(sniff_file(&missing, None).await.is_err());
    }

    #[tokio::test]
    async fn sniff_file_large_non_zip_only_uses_head() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("big.txt");
        let mut content = vec![b'a'; 200 * 1024];
        content.extend_from_slice(b"PK\x01\x02");
        tokio::fs::write(&path, &content).await.unwrap();
        assert_eq!(
            sniff_file(&path, Some("big.txt")).await.unwrap(),
            "text/plain"
        );
    }

    #[tokio::test]
    async fn sniff_file_large_plain_zip_without_office_entries_stays_zip() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("big.zip");
        let mut content = fake_zip_with_entry("media/blob.bin", &vec![0x42_u8; 70 * 1024]);
        content.extend(central_dir_entry("media/blob.bin"));
        tokio::fs::write(&path, &content).await.unwrap();
        assert_eq!(
            sniff_file(&path, Some("big.zip")).await.unwrap(),
            "application/zip"
        );
    }
}
