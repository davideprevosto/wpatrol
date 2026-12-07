//! internal/checks/uploads.go: executable code in the uploads directory.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use crate::discovery::Site;
use crate::phpcontent::{
    MAX_CLASSIFY_SIZE, benign_php, contains_dangerous, is_archive, malware_allow_list, read_limited,
};
use crate::re::Res;
use crate::{CRITICAL, Finding, HIGH, INFO, MEDIUM, cap_findings, display, is_php, lower_name};

const ID: &str = "uploads-php";

/// sniffBytes is how much of each non-PHP file is inspected for PHP code.
const SNIFF_BYTES: usize = 1024;

pub fn run(r: &Res, site: &Site) -> (Vec<Finding>, Option<String>) {
    let Some(content) = &site.content_dir else {
        return (
            vec![],
            Some("content directory unknown: uploads not checked".into()),
        );
    };
    let dir = content.join("uploads");
    if let Err(e) = fs::metadata(&dir)
        && e.kind() == io::ErrorKind::NotFound
    {
        return (vec![], None);
    }
    // WalkDir does not follow a link, not even as its root: resolve it.
    let dir = resolve_dir(&dir);

    let add = |sev: &'static str, path: &Path, msg: String| Finding {
        severity: sev,
        check: ID,
        site: display(&site.web_root),
        path: display(path),
        message: msg,
    };
    let mut php_files = Vec::new();
    let mut hidden = Vec::new();
    let mut disguised = Vec::new();
    let mut infos = Vec::new();
    let mut malware_htaccess: Vec<PathBuf> = Vec::new();
    let mut unreadable = 0;

    let walk = WalkDir::new(&dir)
        .follow_links(false)
        .follow_root_links(false)
        .sort_by_file_name();
    for entry in walk {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => {
                unreadable += 1;
                continue;
            }
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let name = lower_name(entry.file_name());
        if is_php(&name) {
            match benign_php(r, path) {
                Err(_) => unreadable += 1,
                Ok(true) => {}
                Ok(false) => {
                    if let Some(desc) = known_uploads_file(path) {
                        match file_contains_dangerous(r, path) {
                            Err(_) => unreadable += 1,
                            Ok(true) => php_files.push(add(
                                HIGH,
                                path,
                                format!(
                                    "{desc} containing suspicious code (eval, system, base64_decode...)"
                                ),
                            )),
                            Ok(false) => infos.push(add(
                                INFO,
                                path,
                                format!("{desc}: custom code by design, review it now and then"),
                            )),
                        }
                    } else {
                        php_files.push(add(HIGH, path, "PHP file in the uploads directory".into()));
                    }
                }
            }
        } else if name == ".user.ini" || name == "php.ini" {
            php_files.push(add(
                HIGH,
                path,
                "PHP configuration file in uploads: it can load code on every request (auto_prepend_file)"
                    .into(),
            ));
        } else if name == ".htaccess" {
            let enables = htaccess_enables_php(r, path);
            if let Ok(Some(data)) = read_small(path, 256 << 10)
                && malware_allow_list(r, &data).is_some()
            {
                malware_htaccess.push(path.to_path_buf());
                continue;
            }
            match enables {
                Err(_) => unreadable += 1,
                Ok(true) => php_files.push(add(
                    HIGH,
                    path,
                    ".htaccess in uploads makes the web server execute PHP".into(),
                )),
                Ok(false) => {}
            }
        } else if name.contains(".php.") {
            hidden.push(add(MEDIUM, path, "file name hides a PHP extension".into()));
        } else {
            match starts_with_php(r, path) {
                Err(_) => unreadable += 1,
                Ok(true) => disguised.push(add(
                    CRITICAL,
                    path,
                    "PHP code hidden in a file with a non-PHP extension".into(),
                )),
                Ok(false) => {}
            }
        }
    }

    let mut out = Vec::new();
    match malware_htaccess.len() {
        0 => {}
        1 => out.push(add(
            CRITICAL,
            &malware_htaccess[0],
            ".htaccess allows only a list of PHP files: the signature of known malware".into(),
        )),
        n => {
            malware_htaccess.sort_by(|a, b| a.as_os_str().cmp(b.as_os_str()));
            out.push(add(
                CRITICAL,
                &malware_htaccess[0],
                format!(
                    "{n} .htaccess files in uploads allow only a list of PHP files: the signature of known malware"
                ),
            ));
        }
    }
    out.extend(cap_findings(
        disguised,
        add(CRITICAL, &dir, String::new()),
        "more files with hidden PHP code in uploads",
    ));
    out.extend(cap_findings(
        php_files,
        add(HIGH, &dir, String::new()),
        "more PHP files in uploads",
    ));
    out.extend(cap_findings(
        hidden,
        add(MEDIUM, &dir, String::new()),
        "more files hiding a PHP extension in uploads",
    ));
    out.extend(infos);

    let err = (unreadable > 0)
        .then(|| format!("{unreadable} files or directories in uploads could not be read"));
    (out, err)
}

/// htaccessEnablesPHP.
fn htaccess_enables_php(r: &Res, path: &Path) -> io::Result<bool> {
    let data = read_limited(path, 64 << 10)?;
    Ok(r.enable_php.is_match(&data))
}

/// startsWithPHP: the first sniffBytes of a file contain PHP code.
fn starts_with_php(r: &Res, path: &Path) -> io::Result<bool> {
    let mut f = File::open(path)?;
    let mut buf = [0u8; SNIFF_BYTES];
    let mut n = 0;
    // io.ReadFull: read until the buffer is full or the end of the file.
    while n < buf.len() {
        match f.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let head = &buf[..n];
    if is_archive(head) {
        return Ok(false);
    }
    if r.guard_header.is_match(head) {
        return Ok(false);
    }
    Ok(r.php_at_start.is_match(head) || r.php_anywhere.is_match(head))
}

const KNOWN_UPLOADS_PHP: &[(&str, &str)] = &[(
    "wpallimport/functions.php",
    "WP All Import custom functions file",
)];

fn known_uploads_file(path: &Path) -> Option<&'static str> {
    let slash = path.to_string_lossy();
    KNOWN_UPLOADS_PHP
        .iter()
        .find(|(suffix, _)| slash.ends_with(&format!("/uploads/{suffix}")))
        .map(|(_, desc)| *desc)
}

fn file_contains_dangerous(r: &Res, path: &Path) -> io::Result<bool> {
    let data = read_limited(path, MAX_CLASSIFY_SIZE)?;
    Ok(contains_dangerous(r, &data))
}

/// readSmall reads a file up to limit bytes; None for larger files.
pub fn read_small(path: &Path, limit: u64) -> io::Result<Option<Vec<u8>>> {
    let data = read_limited(path, limit + 1)?;
    if data.len() as u64 > limit {
        return Ok(None);
    }
    Ok(Some(data))
}

/// resolveDir: the target of dir when it is a symbolic link.
fn resolve_dir(dir: &Path) -> PathBuf {
    fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf())
}
