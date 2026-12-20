//! Upload filename sanitization backed by `sanitize-filename` and `mime_guess`.

use sanitize_filename::{Options, sanitize_with_options};

pub const MAX_FILENAME_BYTES: usize = 255;
pub const FALLBACK_FILENAME: &str = "unnamed_file";

/// Sanitizes an untrusted upload filename into a safe, portable single-component filename:
/// - Extracts the basename (preventing `../` path traversal)
/// - Strips Unicode bidi overrides/isolates, zero-width chars, BOM, DEL, and `\u{FFFD}`
/// - Delegates reserved character, control-char, and Windows device-name filtering to `sanitize-filename`
/// - Strips leading dots (preventing hidden dotfiles) and collapses whitespace runs
/// - Strips social/CDN suffix junk (e.g. `photo.jpg_large`, `photo.jpg,width=1200`) using `mime_guess`
/// - Truncates to 255 UTF-8 bytes while preserving the file extension
/// - Falls back to `"unnamed_file"` when empty
pub fn sanitize_filename(name: &str, content_type: Option<&str>) -> String {
    let base = name
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or_default();

    let precleaned: String = base.chars().filter(|&c| !is_invisible_or_bidi(c)).collect();
    let collapsed = precleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let without_leading_dots = collapsed.trim_start_matches('.');

    let sanitized = sanitize_with_options(
        without_leading_dots,
        Options {
            windows: true,
            truncate: false,
            replacement: "",
        },
    );
    let sanitized = sanitized.trim_matches(|c: char| c == '.' || c.is_whitespace());
    if sanitized.is_empty() {
        return FALLBACK_FILENAME.to_owned();
    }

    let cleaned = strip_cdn_extension_junk(sanitized, content_type);
    let truncated = truncate_preserving_ext(&cleaned, MAX_FILENAME_BYTES);
    if truncated.is_empty() {
        FALLBACK_FILENAME.to_owned()
    } else {
        truncated
    }
}

fn is_invisible_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{007F}'
            | '\u{200B}'..='\u{200D}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{FFFD}'
    )
}

fn strip_cdn_extension_junk(name: &str, content_type: Option<&str>) -> String {
    // Strip trailing CDN parameters attached to a known extension, e.g. `photo.jpg,width=1200` or `img.png_large`.
    for (idx, ch) in name.char_indices().skip(1) {
        if ch != '.' {
            continue;
        }
        let after_dot = &name[idx + 1..];
        let Some(sep_pos) = after_dot.find(['_', ',', '+']) else {
            continue;
        };
        if sep_pos == 0 {
            continue;
        }
        let candidate_ext = &after_dot[..sep_pos];
        if mime_guess::from_ext(candidate_ext).first().is_none() {
            continue;
        }
        let stem = &name[..idx];
        if let Some(ct) = content_type {
            let bare_ct = ct.split(';').next().unwrap_or(ct).trim();
            if let Some(exts) = mime_guess::get_mime_extensions_str(bare_ct)
                && !exts.iter().any(|e| e.eq_ignore_ascii_case(candidate_ext))
                && let Some(&canonical) = exts
                    .iter()
                    .find(|&&e| matches!(e, "txt" | "jpg" | "html" | "mp3" | "ogg" | "xml"))
                    .or_else(|| exts.first())
            {
                return format!("{stem}.{canonical}");
            }
        }
        return format!("{stem}.{candidate_ext}");
    }
    name.to_owned()
}

fn truncate_preserving_ext(name: &str, max_bytes: usize) -> String {
    if name.len() <= max_bytes {
        return name.to_owned();
    }
    let (stem, ext) = match name.rfind('.') {
        Some(idx) if idx > 0 && idx + 1 < name.len() => (&name[..idx], &name[idx..]),
        _ => (name, ""),
    };
    if ext.len() >= max_bytes {
        return utf8_prefix(ext, max_bytes)
            .trim_start_matches('.')
            .to_owned();
    }
    format!("{}{ext}", utf8_prefix(stem, max_bytes - ext.len()))
}

fn utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_traversal_backslashes_and_dotfiles() {
        assert_eq!(sanitize_filename("../../etc/passwd", None), "passwd");
        assert_eq!(
            sanitize_filename("/var/log/nginx/access.log", None),
            "access.log"
        );
        assert_eq!(sanitize_filename("dir/sub/file.txt/", None), "file.txt");
        assert_eq!(
            sanitize_filename("C:\\Users\\admin\\secret.txt", None),
            "CUsersadminsecret.txt"
        );
        assert_eq!(sanitize_filename(".hidden", None), "hidden");
        assert_eq!(sanitize_filename("...env", None), "env");
    }

    #[test]
    fn strips_control_bidi_zero_width_and_windows_reserved_names() {
        assert_eq!(
            sanitize_filename("file\x00\x01\x1f\x7fname.txt", None),
            "filename.txt"
        );
        assert_eq!(
            sanitize_filename("photo\u{202E}gpj.exe", None),
            "photogpj.exe"
        );
        assert_eq!(
            sanitize_filename("\u{FEFF}re\u{200B}po\u{200D}rt\u{2066}.pdf\u{2069}", None),
            "report.pdf"
        );
        assert_eq!(sanitize_filename("re\u{FFFD}port.pdf", None), "report.pdf");
        assert_eq!(sanitize_filename("CON.txt", None), "unnamed_file");
        assert_eq!(sanitize_filename("COM1.txt", None), "unnamed_file");
        assert_eq!(sanitize_filename("oké.txt", None), "oké.txt");
        assert_eq!(sanitize_filename("CONSOLE.txt", None), "CONSOLE.txt");
    }

    #[test]
    fn collapses_whitespace_strips_cdn_junk_and_truncates_utf8_safely() {
        assert_eq!(
            sanitize_filename("   my    quarterly   report.pdf  ", None),
            "my quarterly report.pdf"
        );
        assert_eq!(
            sanitize_filename("image.png_0,0,2140,2000+stuff.jpeg", None),
            "image.png"
        );
        assert_eq!(
            sanitize_filename("image.png_0,0,2140,2000+stuff.jpeg", Some("text/plain")),
            "image.txt"
        );
        assert_eq!(
            sanitize_filename("report.final.2024.txt", Some("text/plain")),
            "report.final.2024.txt"
        );

        let long_emoji = format!("{}.pdf", "🚀".repeat(80));
        let out = sanitize_filename(&long_emoji, None);
        assert!(
            out.len() <= 255
                && std::path::Path::new(&out)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("pdf"))
        );

        assert_eq!(sanitize_filename("", None), "unnamed_file");
        assert_eq!(sanitize_filename("///", None), "unnamed_file");
        assert_eq!(sanitize_filename("?:*<>|", None), "unnamed_file");
    }
}
