//! Exact 9-step port of `app/services/upload_filename_sanitizer.rb` (`UploadFilenameSanitizer.call`).

pub const KNOWN_EXTENSIONS: &[&str] = &[
    "jpg", "jpeg", "png", "gif", "webp", "bmp", "tiff", "tif", "svg", "ico", "pdf", "doc", "docx",
    "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp", "rtf", "zip", "gz", "bz2", "xz", "tar",
    "rar", "7z", "mp3", "mp4", "m4a", "m4v", "avi", "mov", "mkv", "wmv", "flv", "webm", "wav",
    "flac", "ogg", "aac", "txt", "csv", "json", "xml", "yaml", "yml", "html", "htm", "css", "js",
    "rb", "py", "sh", "md",
];

pub const MAX_FILENAME_BYTES: usize = 255;
pub const FALLBACK_FILENAME: &str = "unnamed_file";

/// Sanitizes a raw byte-slice filename (Step 2 strips invalid UTF-8 bytes with `""` rather than `\u{FFFD}`,
/// matching Ruby's `encode("UTF-8", invalid: :replace, undef: :replace, replace: "")`).
pub fn sanitize_filename_bytes(raw_name: &[u8], content_type: Option<&str>) -> String {
    let cleaned_utf8 = strip_invalid_utf8(raw_name);
    sanitize_filename_valid_utf8(&cleaned_utf8, content_type)
}

/// Sanitizes a UTF-8 filename string (`UploadFilenameSanitizer.call(name, content_type)`).
/// Also strips `\u{FFFD}` in case a caller used `from_utf8_lossy` beforehand.
pub fn sanitize_filename(name: &str, content_type: Option<&str>) -> String {
    if name.contains('\u{FFFD}') {
        let stripped: String = name.chars().filter(|&c| c != '\u{FFFD}').collect();
        sanitize_filename_valid_utf8(&stripped, content_type)
    } else {
        sanitize_filename_valid_utf8(name, content_type)
    }
}

fn sanitize_filename_valid_utf8(name: &str, content_type: Option<&str>) -> String {
    // Step 1: Ruby `File.basename(name.to_s)` on POSIX (splits on `/`, trimming trailing `/` first)
    let base = posix_file_basename(name);

    // Step 2: Invalid UTF-8 already stripped to "" by caller.

    // Step 3: Strip control chars, path/shell chars, bidi overrides/isolates, BOM, zero-width chars
    let mut sanitized: String = base.chars().filter(|&c| !is_forbidden_char(c)).collect();

    // Step 4: Strip all leading dots (`sub(/\A\.+/, "")`)
    let non_dot_start = sanitized.trim_start_matches('.').to_owned();
    sanitized = non_dot_start;

    // Step 5: Collapse whitespace runs to a single ASCII space and trim ends (`gsub(/\s+/, " ").strip`)
    sanitized = collapse_and_trim_whitespace(&sanitized);

    // Step 6: Windows reserved device name check (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`)
    let base_without_ext = match sanitized.rfind('.') {
        Some(idx) => &sanitized[..idx],
        None => sanitized.as_str(),
    };
    if is_windows_reserved_device_name(base_without_ext) {
        sanitized.insert(0, '_');
    }

    // Step 7: Strip social/CDN extension junk (`/\A(.+?)\.(#{KNOWN_EXTENSIONS})[_,+]/i`)
    sanitized = strip_extension_junk(&sanitized, content_type);

    // Step 8: UTF-8 safe 255-byte truncation preserving extension
    sanitized = truncate_filename(&sanitized, MAX_FILENAME_BYTES);

    // Step 9: Fallback to `"unnamed_file"` if empty
    if sanitized.is_empty() {
        FALLBACK_FILENAME.to_owned()
    } else {
        sanitized
    }
}

fn strip_invalid_utf8(mut input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len());
    loop {
        match std::str::from_utf8(input) {
            Ok(valid) => {
                out.push_str(valid);
                break;
            }
            Err(err) => {
                let (valid, after_valid) = input.split_at(err.valid_up_to());
                if let Ok(s) = std::str::from_utf8(valid) {
                    out.push_str(s);
                }
                if let Some(error_len) = err.error_len() {
                    input = &after_valid[error_len..];
                } else {
                    break;
                }
            }
        }
    }
    out
}

fn posix_file_basename(path: &str) -> &str {
    if path.is_empty() {
        return "";
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/";
    }
    match trimmed.rfind('/') {
        Some(idx) => &trimmed[idx + 1..],
        None => trimmed,
    }
}

fn is_forbidden_char(c: char) -> bool {
    matches!(
        c,
        '\u{0000}'..='\u{001F}'
            | '\u{007F}'
            | '/'
            | '\\'
            | ':'
            | '*'
            | '?'
            | '"'
            | '<'
            | '>'
            | '|'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{200B}'..='\u{200D}'
    )
}

fn collapse_and_trim_whitespace(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_ws = false;
    for ch in input.chars() {
        if ch.is_whitespace() {
            if !out.is_empty() {
                in_ws = true;
            }
        } else {
            if in_ws {
                out.push(' ');
                in_ws = false;
            }
            out.push(ch);
        }
    }
    out
}

fn is_windows_reserved_device_name(name: &str) -> bool {
    if name.eq_ignore_ascii_case("CON")
        || name.eq_ignore_ascii_case("PRN")
        || name.eq_ignore_ascii_case("AUX")
        || name.eq_ignore_ascii_case("NUL")
    {
        return true;
    }
    // Compare bytes: a 4-byte name may hold a multibyte char (`oké`), so `&name[..3]` could panic.
    if let [a, b, c, digit] = name.as_bytes() {
        let prefix = [*a, *b, *c];
        let digit = *digit;
        if (prefix.eq_ignore_ascii_case(b"COM") || prefix.eq_ignore_ascii_case(b"LPT"))
            && matches!(digit, b'1'..=b'9')
        {
            return true;
        }
    }
    false
}

fn strip_extension_junk(name: &str, content_type: Option<&str>) -> String {
    // Non-greedy `/\A(.+?)\.(#{KNOWN_EXTENSIONS})[_,+]/i`:
    // Find the earliest `.` at index >= 1 followed by `<known_ext>` and then `_`, `,`, or `+`.
    let bytes = name.as_bytes();
    let mut found: Option<(&str, &str)> = None;

    for (idx, &b) in bytes.iter().enumerate().skip(1) {
        if b != b'.' {
            continue;
        }
        let after_dot = &name[idx + 1..];
        for &known in KNOWN_EXTENSIONS {
            if after_dot.len() > known.len()
                && after_dot.is_char_boundary(known.len())
                && after_dot[..known.len()].eq_ignore_ascii_case(known)
            {
                let next_byte = after_dot.as_bytes()[known.len()];
                if matches!(next_byte, b'_' | b',' | b'+') {
                    found = Some((&name[..idx], &after_dot[..known.len()]));
                    break;
                }
            }
        }
        if found.is_some() {
            break;
        }
    }

    let Some((stem, matched_ext)) = found else {
        return name.to_owned();
    };

    let mut clean_name = format!("{stem}.{matched_ext}");
    if let Some(ct) = content_type
        && let Some(correct_ext) = canonical_extension_for_mime(ct)
    {
        let expected_suffix = format!(".{}", correct_ext.to_ascii_lowercase());
        if !clean_name.to_ascii_lowercase().ends_with(&expected_suffix) {
            clean_name = format!("{stem}.{correct_ext}");
        }
    }
    clean_name
}

/// Canonical extension lookup matching Rails `MiniMime.lookup_by_content_type(ct)&.extension`,
/// with `mime_guess` fallback.
fn canonical_extension_for_mime(content_type: &str) -> Option<&'static str> {
    let ct = content_type
        .split(';')
        .next()
        .unwrap_or(content_type)
        .trim();
    match ct {
        "text/plain" => Some("txt"),
        "text/csv" => Some("csv"),
        "text/html" => Some("html"),
        "text/css" => Some("css"),
        "application/json" => Some("json"),
        "application/pdf" => Some("pdf"),
        "application/zip" => Some("zip"),
        "application/gzip" => Some("gz"),
        "application/x-bzip2" => Some("bz2"),
        "application/x-xz" => Some("xz"),
        "application/x-tar" => Some("tar"),
        "application/x-7z-compressed" => Some("7z"),
        "application/x-rar-compressed" => Some("rar"),
        "image/jpeg" => Some("jpeg"),
        "image/png" => Some("png"),
        "image/gif" => Some("gif"),
        "image/webp" => Some("webp"),
        "image/svg+xml" => Some("svg"),
        "video/mp4" => Some("mp4"),
        "video/webm" => Some("webm"),
        "audio/mpeg" => Some("mp3"),
        "audio/ogg" => Some("ogg"),
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document" => Some("docx"),
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" => Some("xlsx"),
        "application/vnd.openxmlformats-officedocument.presentationml.presentation" => Some("pptx"),
        "application/vnd.android.package-archive" => Some("apk"),
        _ => mime_guess::get_mime_extensions_str(ct).and_then(|exts| exts.first().copied()),
    }
}

fn truncate_filename(name: &str, max_bytes: usize) -> String {
    if name.len() <= max_bytes {
        return name.to_owned();
    }

    // Ruby `File.extname(name)`: returns `""` when there is no `.`, when `.` is at index 0,
    // or when `.` is the final character (`"foo."` -> `""`).
    let (base, ext) = match name.rfind('.') {
        Some(dot_idx) if dot_idx > 0 && dot_idx + 1 < name.len() => {
            (&name[..dot_idx], &name[dot_idx..])
        }
        _ => (name, ""),
    };

    if ext.len() >= max_bytes {
        return valid_utf8_byteslice(ext, max_bytes).to_owned();
    }

    let max_base = max_bytes - ext.len();
    let truncated_base = valid_utf8_byteslice(base, max_base);
    format!("{truncated_base}{ext}")
}

fn valid_utf8_byteslice(value: &str, max_bytes: usize) -> &str {
    if value.len() <= max_bytes {
        return value;
    }
    let mut end = max_bytes;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

#[cfg(test)]
mod tests {
    #[test]
    fn four_byte_stem_with_multibyte_char_does_not_panic() {
        assert_eq!(super::sanitize_filename("oké.txt", None), "oké.txt");
        assert_eq!(super::sanitize_filename("COM1.txt", None), "_COM1.txt");
        assert_eq!(super::sanitize_filename("lpt9", None), "_lpt9");
    }

    use super::*;

    #[test]
    fn strips_path_traversal_and_backslashes() {
        assert_eq!(sanitize_filename("../../etc/passwd", None), "passwd");
        assert_eq!(
            sanitize_filename("/var/log/nginx/access.log", None),
            "access.log"
        );
        assert_eq!(
            sanitize_filename("C:\\Users\\admin\\secret.txt", None),
            "CUsersadminsecret.txt"
        );
    }

    #[test]
    fn strips_control_bidi_bom_and_zero_width_characters() {
        assert_eq!(
            sanitize_filename("file\x00\x01\x02\x1f\x7fname.txt", None),
            "filename.txt"
        );
        // Right-to-left override attack (e.g. `gpj.exe` disguised via U+202E)
        assert_eq!(
            sanitize_filename("photo\u{202E}gpj.exe", None),
            "photogpj.exe"
        );
        // Zero-width & BOM & bidi isolates
        assert_eq!(
            sanitize_filename("\u{FEFF}re\u{200B}po\u{200D}rt\u{2066}.pdf\u{2069}", None),
            "report.pdf"
        );
    }

    #[test]
    fn strips_invalid_utf8_bytes_without_replacement_char() {
        let raw = b"hello\xff\xfeworld.txt";
        assert_eq!(sanitize_filename_bytes(raw, None), "helloworld.txt");
    }

    #[test]
    fn strips_leading_dots_and_collapses_whitespace() {
        assert_eq!(sanitize_filename(".hidden", None), "hidden");
        assert_eq!(sanitize_filename("...env", None), "env");
        assert_eq!(
            sanitize_filename("   my    quarterly   report.pdf  ", None),
            "my quarterly report.pdf"
        );
    }

    #[test]
    fn prefixes_windows_reserved_device_names_case_insensitively() {
        assert_eq!(sanitize_filename("CON.txt", None), "_CON.txt");
        assert_eq!(sanitize_filename("con", None), "_con");
        assert_eq!(sanitize_filename("prn.pdf", None), "_prn.pdf");
        assert_eq!(sanitize_filename("AUX.log", None), "_AUX.log");
        assert_eq!(sanitize_filename("nul.json", None), "_nul.json");
        assert_eq!(sanitize_filename("COM1.txt", None), "_COM1.txt");
        assert_eq!(sanitize_filename("lpt9.dat", None), "_lpt9.dat");
        // COM0 and CONSOLE are not Windows reserved device names
        assert_eq!(sanitize_filename("COM0.txt", None), "COM0.txt");
        assert_eq!(sanitize_filename("CONSOLE.txt", None), "CONSOLE.txt");
    }

    #[test]
    fn strips_social_cdn_extension_junk_and_reconciles_mime_extension() {
        assert_eq!(
            sanitize_filename("image.png_0,0,2140,2000+stuff.jpeg", None),
            "image.png"
        );
        assert_eq!(
            sanitize_filename("image.png_0,0,2140,2000+stuff.jpeg", Some("text/plain")),
            "image.txt"
        );
        assert_eq!(
            sanitize_filename("photo.jpg,width=1200,quality=85", Some("image/jpeg")),
            "photo.jpeg"
        );
        // Preserves normal multi-dot filenames
        assert_eq!(
            sanitize_filename("report.final.2024.txt", Some("text/plain")),
            "report.final.2024.txt"
        );
    }

    #[test]
    #[allow(clippy::case_sensitive_file_extension_comparisons)] // exact-case extension is the Rails behavior under test
    fn truncates_to_255_utf8_bytes_preserving_extension_and_multibyte_boundaries() {
        let long_ascii = format!("{}.txt", "a".repeat(300));
        let out = sanitize_filename(&long_ascii, None);
        assert_eq!(out.len(), 255);
        assert!(out.ends_with(".txt"));

        // Multi-byte UTF-8 (`á` = 2 bytes, `🚀` = 4 bytes) never splits a codepoint
        let long_emoji = format!("{}.pdf", "🚀".repeat(80)); // 320 + 4 bytes
        let out_emoji = sanitize_filename(&long_emoji, None);
        assert!(out_emoji.len() <= 255);
        assert!(out_emoji.ends_with(".pdf"));
        // 255 - 4 (.pdf) = 251 -> 62 emojis * 4 = 248 bytes + 4 = 252 bytes
        assert_eq!(out_emoji.len(), 252);
    }

    #[test]
    fn falls_back_to_unnamed_file_when_empty_after_sanitization() {
        assert_eq!(sanitize_filename("", None), "unnamed_file");
        assert_eq!(sanitize_filename("...", None), "unnamed_file");
        assert_eq!(sanitize_filename("///", None), "unnamed_file");
        assert_eq!(sanitize_filename("?:*<>|", None), "unnamed_file");
    }

    #[test]
    fn strips_replacement_characters_from_lossy_decoded_names() {
        assert_eq!(
            sanitize_filename("re\u{FFFD}port\u{FFFD}.pdf", None),
            "report.pdf"
        );
        assert_eq!(sanitize_filename("\u{FFFD}\u{FFFD}", None), "unnamed_file");
    }

    #[test]
    fn invalid_utf8_edge_cases_in_byte_input() {
        // Truncated multibyte sequence at the very end is dropped.
        assert_eq!(sanitize_filename_bytes(b"abc\xe2\x82", None), "abc");
        assert_eq!(sanitize_filename_bytes(b"\xff\xfe", None), "unnamed_file");
        assert_eq!(
            sanitize_filename_bytes("long\u{e9}.txt".as_bytes(), None),
            "long\u{e9}.txt"
        );
    }

    #[test]
    fn basename_edge_cases() {
        assert_eq!(posix_file_basename(""), "");
        assert_eq!(posix_file_basename("/"), "/");
        assert_eq!(posix_file_basename("///"), "/");
        assert_eq!(posix_file_basename("a/b/"), "b");
        assert_eq!(posix_file_basename("plain"), "plain");
        assert_eq!(sanitize_filename("dir/sub/file.txt/", None), "file.txt");
    }

    #[test]
    fn whitespace_handling_covers_unicode_and_inner_runs() {
        assert_eq!(sanitize_filename("a\t\n b\u{00A0}c.txt", None), "a b c.txt");
        assert_eq!(sanitize_filename("   ", None), "unnamed_file");
        assert_eq!(sanitize_filename("a  ", None), "a");
    }

    #[test]
    fn reserved_names_only_match_exact_stems() {
        assert!(is_windows_reserved_device_name("Con"));
        assert!(is_windows_reserved_device_name("COM9"));
        assert!(is_windows_reserved_device_name("lpt1"));
        assert!(!is_windows_reserved_device_name("COM10"));
        assert!(!is_windows_reserved_device_name("LPT0"));
        assert!(!is_windows_reserved_device_name("ABC1"));
        assert!(!is_windows_reserved_device_name(""));
        // Only the final extension is stripped when checking the stem.
        assert_eq!(sanitize_filename("nul.tar.gz", None), "nul.tar.gz");
        assert_eq!(sanitize_filename("con.tar", None), "_con.tar");
    }

    #[test]
    fn canonical_extension_table_is_applied_to_mismatched_junk_names() {
        let cases = [
            ("text/plain", "txt"),
            ("text/csv", "csv"),
            ("text/html", "html"),
            ("text/css", "css"),
            ("application/json", "json"),
            ("application/pdf", "pdf"),
            ("application/zip", "zip"),
            ("application/gzip", "gz"),
            ("application/x-bzip2", "bz2"),
            ("application/x-xz", "xz"),
            ("application/x-tar", "tar"),
            ("application/x-7z-compressed", "7z"),
            ("application/x-rar-compressed", "rar"),
            ("image/jpeg", "jpeg"),
            ("image/png", "png"),
            ("image/gif", "gif"),
            ("image/webp", "webp"),
            ("image/svg+xml", "svg"),
            ("video/mp4", "mp4"),
            ("video/webm", "webm"),
            ("audio/mpeg", "mp3"),
            ("audio/ogg", "ogg"),
            (
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                "docx",
            ),
            (
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                "xlsx",
            ),
            (
                "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                "pptx",
            ),
            ("application/vnd.android.package-archive", "apk"),
        ];
        for (ct, ext) in cases {
            assert_eq!(canonical_extension_for_mime(ct), Some(ext), "{ct}");
            assert_eq!(
                sanitize_filename("doc.md_junk", Some(ct)),
                format!("doc.{ext}"),
                "{ct}"
            );
        }
    }

    #[test]
    fn canonical_extension_handles_params_fallback_and_unknown_types() {
        assert_eq!(
            canonical_extension_for_mime("text/plain; charset=utf-8"),
            Some("txt")
        );
        assert_eq!(canonical_extension_for_mime("  image/png  "), Some("png"));
        assert!(canonical_extension_for_mime("image/bmp").is_some());
        assert_eq!(
            canonical_extension_for_mime("application/x-nonexistent-zzz"),
            None
        );
        // Unknown content type leaves the matched extension untouched.
        assert_eq!(
            sanitize_filename("pic.png_1", Some("application/x-nonexistent-zzz")),
            "pic.png"
        );
        // Matching extension (case-insensitive) is kept as-is.
        assert_eq!(sanitize_filename("Pic.PNG_1", Some("image/png")), "Pic.PNG");
    }

    #[test]
    fn extension_junk_requires_known_extension_and_separator() {
        // Unknown extension: untouched.
        assert_eq!(sanitize_filename("a.xyz_1", None), "a.xyz_1");
        // Known extension but no trailing separator character.
        assert_eq!(sanitize_filename("a.png", None), "a.png");
        assert_eq!(sanitize_filename("a.png-1", None), "a.png-1");
        // Leading-dot stem (index 0) is never treated as a match; dots stripped first anyway.
        assert_eq!(sanitize_filename("a.PNG+b", None), "a.PNG");
        // Multibyte text right after a dot does not panic.
        assert_eq!(
            sanitize_filename("a.\u{e9}\u{e9}\u{e9}", None),
            "a.\u{e9}\u{e9}\u{e9}"
        );
        // First junk candidate wins.
        assert_eq!(sanitize_filename("a.js_b.png_c", None), "a.js");
    }

    #[test]
    fn truncation_handles_long_extensions_and_no_extension() {
        let no_ext = "b".repeat(400);
        assert_eq!(sanitize_filename(&no_ext, None).len(), 255);

        // Extension itself longer than the limit is truncated on its own.
        let long_ext = format!("x.{}", "e".repeat(300));
        let out = sanitize_filename(&long_ext, None);
        assert_eq!(out.len(), 255);
        assert!(out.starts_with(".e"));

        // Trailing dot is not an extension.
        let trailing = format!("{}.", "c".repeat(300));
        let out = sanitize_filename(&trailing, None);
        assert_eq!(out.len(), 255);

        // Short names are untouched.
        assert_eq!(truncate_filename("short.txt", 255), "short.txt");
    }

    #[test]
    fn valid_utf8_byteslice_never_splits_codepoints() {
        assert_eq!(valid_utf8_byteslice("abc", 10), "abc");
        assert_eq!(valid_utf8_byteslice("abc", 2), "ab");
        assert_eq!(valid_utf8_byteslice("\u{e9}\u{e9}", 3), "\u{e9}");
        assert_eq!(valid_utf8_byteslice("\u{1F680}", 3), "");
    }
}
