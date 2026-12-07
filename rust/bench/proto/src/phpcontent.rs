//! internal/checks/phpcontent.go: heuristics that tell legitimate PHP files
//! of uploads from planted code, and the allow-list .htaccess of malware.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use memchr::memmem;

use crate::re::Res;

/// maxClassifySize bounds how much of a PHP file is read to classify it.
pub const MAX_CLASSIFY_SIZE: u64 = 1 << 20;

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    memmem::find(hay, needle).is_some()
}

/// Reads at most limit bytes of a file (io.ReadAll(io.LimitReader(f, limit))).
pub fn read_limited(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let f = File::open(path)?;
    let mut data = Vec::new();
    f.take(limit).read_to_end(&mut data)?;
    Ok(data)
}

/// startsWithExit.
fn starts_with_exit(r: &Res, data: &[u8]) -> bool {
    let mut head = &data[..data.len().min(4096)];
    if let Some(end) = memmem::find(head, b"?>") {
        head = &head[..end + 2];
    }
    match strip_comments(head) {
        None => r.exit_first.is_match(data),
        Some(code) => r.exit_first.is_match(&code),
    }
}

/// benignPHP.
pub fn benign_php(r: &Res, path: &Path) -> io::Result<bool> {
    let data = read_limited(path, MAX_CLASSIFY_SIZE + 1)?;
    if starts_with_exit(r, &data) {
        return Ok(true);
    }
    if data.len() as u64 > MAX_CLASSIFY_SIZE {
        return Ok(false);
    }
    if !contains(&data, b"<?") {
        return Ok(true);
    }
    if is_guard_stub(r, &data) {
        return Ok(true);
    }
    if contains_dangerous(r, &data) {
        return Ok(false);
    }
    Ok(is_twig_cache(r, path, &data) || is_redux_stub(r, path, &data) || is_data_only(r, &data))
}

/// containsDangerous.
pub fn contains_dangerous(r: &Res, data: &[u8]) -> bool {
    match strip_comments(data) {
        None => true,
        Some(code) => r.dangerous_php.is_match(&code),
    }
}

/// stripComments: removes PHP comments while respecting strings.
pub fn strip_comments(src: &[u8]) -> Option<Vec<u8>> {
    if contains(src, b"<<<") {
        return None;
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < src.len() {
        let c = src[i];
        if c == b'\'' || c == b'"' {
            let mut j = i + 1;
            while j < src.len() && src[j] != c {
                if src[j] == b'\\' {
                    j += 1;
                }
                j += 1;
            }
            if j >= src.len() {
                return None;
            }
            out.extend_from_slice(&src[i..=j]);
            i = j;
        } else if c == b'/' && i + 1 < src.len() && src[i + 1] == b'*' {
            let end = memmem::find(&src[i + 2..], b"*/")?;
            i += 2 + end + 1;
            out.push(b' ');
        } else if (c == b'#' && !(i + 1 < src.len() && src[i + 1] == b'['))
            || (c == b'/' && i + 1 < src.len() && src[i + 1] == b'/')
        {
            let mut j = i;
            while j < src.len()
                && src[j] != b'\n'
                && !(src[j] == b'?' && j + 1 < src.len() && src[j + 1] == b'>')
            {
                j += 1;
            }
            // Go: i = j - 1, then the loop's i++. j > i here.
            i = j;
            continue;
        } else {
            out.push(c);
        }
        i += 1;
    }
    Some(out)
}

/// isGuardStub.
fn is_guard_stub(r: &Res, data: &[u8]) -> bool {
    if data.len() > 2048 {
        return false;
    }
    let Some(code) = strip_comments(data) else {
        return false;
    };
    let no_tags = r.php_tags.replace_all(&code, &b""[..]);
    let compact = r.whitespace.replace_all(&no_tags, &b""[..]);
    r.guard_statements.is_match(&compact)
}

/// isTwigCache.
fn is_twig_cache(r: &Res, path: &Path, data: &[u8]) -> bool {
    path.to_string_lossy().to_lowercase().contains("twig") && r.twig_class.is_match(data)
}

/// isReduxStub.
fn is_redux_stub(r: &Res, path: &Path, data: &[u8]) -> bool {
    path.to_string_lossy().contains("/uploads/redux/") && r.redux_class.is_match(data)
}

const DATA_KEYWORDS: &[&str] = &["array", "true", "false", "null"];

/// isDataOnly.
fn is_data_only(r: &Res, data: &[u8]) -> bool {
    let Some(code) = strip_comments(data) else {
        return false;
    };
    let Some(skeleton) = strip_strings(&r.php_tags.replace_all(&code, &b""[..])) else {
        return false;
    };
    if skeleton.trim_ascii().is_empty()
        || !r.allowed_chars.is_match(&skeleton)
        || contains(&skeleton, b"->")
    {
        return false;
    }
    for m in r.words.find_iter(&skeleton) {
        let w = m.as_bytes();
        if w[0] == b'$' || w == b"S" {
            continue;
        }
        let lw = String::from_utf8_lossy(w).to_lowercase();
        if !DATA_KEYWORDS.contains(&lw.as_str()) {
            return false;
        }
    }
    // Every "(" must belong to array(.
    for (i, &c) in skeleton.iter().enumerate() {
        if c != b'(' {
            continue;
        }
        let before = trim_right_ws(&skeleton[..i]);
        if !before.to_ascii_lowercase().ends_with(b"array") {
            return false;
        }
    }
    true
}

/// bytes.TrimRight(s, " \t\r\n").
fn trim_right_ws(s: &[u8]) -> &[u8] {
    let mut end = s.len();
    while end > 0 && matches!(s[end - 1], b' ' | b'\t' | b'\r' | b'\n') {
        end -= 1;
    }
    &s[..end]
}

/// stripStrings replaces quoted strings with "S".
fn strip_strings(src: &[u8]) -> Option<Vec<u8>> {
    if contains(src, b"<<<") {
        return None;
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < src.len() {
        let c = src[i];
        if c != b'\'' && c != b'"' {
            out.push(c);
            i += 1;
            continue;
        }
        let quote = c;
        let mut j = i + 1;
        while j < src.len() {
            if src[j] == b'\\' {
                j += 2;
                continue;
            }
            if quote == b'"' && src[j] == b'$' {
                return None;
            }
            if src[j] == quote {
                break;
            }
            j += 1;
        }
        if j >= src.len() {
            return None;
        }
        out.push(b'S');
        i = j + 1;
    }
    Some(out)
}

const ARCHIVE_MAGIC: &[&[u8]] = &[
    b"PK\x03\x04",
    b"PK\x05\x06",
    b"PK\x07\x08",
    &[0x1f, 0x8b],
    b"BZh",
    &[0xfd, b'7', b'z', b'X', b'Z', 0x00],
    &[b'7', b'z', 0xbc, 0xaf, 0x27, 0x1c],
    b"Rar!\x1a\x07",
    &[0x28, 0xb5, 0x2f, 0xfd],
    b"%PDF-",
];

/// isArchive.
pub fn is_archive(head: &[u8]) -> bool {
    if ARCHIVE_MAGIC.iter().any(|m| head.starts_with(m)) {
        return true;
    }
    head.len() >= 262 && &head[257..262] == b"ustar"
}

/// malwareAllowList: the allowed names of the .htaccess that some malware
/// writes in every directory, or None.
pub fn malware_allow_list(r: &Res, data: &[u8]) -> Option<Vec<String>> {
    if !r.deny_php.is_match(data) {
        return None;
    }
    let mut names = Vec::new();
    for caps in r.allow_list.captures_iter(data) {
        let Some(m) = caps.get(1) else { continue };
        for e in r.allowed_entry.find_iter(m.as_bytes()) {
            names.push(String::from_utf8_lossy(e.as_bytes()).into_owned());
        }
    }
    if names.len() < 15 {
        return None;
    }
    Some(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip() {
        assert_eq!(
            strip_comments(b"a /* x */ b // c\nd # e ?>f '//' #[A]").as_deref(),
            Some(&b"a   b \nd ?>f '//' #[A]"[..])
        );
        assert_eq!(strip_comments(b"'abc"), None);
        assert_eq!(
            strip_strings(b"$a = 'x';").as_deref(),
            Some(&b"$a = S;"[..])
        );
        assert_eq!(strip_strings(b"$a = \"$x\";"), None);
    }

    #[test]
    fn guards() {
        let r = Res::new();
        assert!(is_guard_stub(&r, b"<?php // Silence is golden.\n"));
        assert!(is_guard_stub(
            &r,
            b"<?php if ( ! defined( 'ABSPATH' ) ) { exit; }"
        ));
        assert!(is_data_only(
            &r,
            b"<?php $a = array( 'x' => 1, 'y' => true );"
        ));
        assert!(!is_data_only(&r, b"<?php $a = foo();"));
    }
}
