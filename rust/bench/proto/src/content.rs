//! internal/checks/content.go: known malware in themes, plugins, mu-plugins
//! and the other files of the content directory.
//!
//! Go caches results per file between runs; the benchmark removes that cache
//! before every run, so every file is read: this prototype has no cache.
//! Go also stats every file for the cache key (d.Info()); so does this.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use crate::discovery::Site;
use crate::phpcontent::malware_allow_list;
use crate::re::Res;
use crate::signatures::Signatures;
use crate::{CRITICAL, Finding, cap_findings, display, is_php, lower_name};

const ID: &str = "content-malware";

const SKIP_CONTENT_DIRS: &[&str] = &[
    "cache",
    "wflogs",
    "upgrade",
    "upgrade-temp-backup",
    "node_modules",
    ".git",
    "updraft",
    "ai1wm-backups",
];

const SECURITY_PLUGINS: &[&str] = &[
    "wordfence",
    "sucuri-scanner",
    "gotmls",
    "ninjafirewall",
    "malcare-security",
    "all-in-one-wp-security-and-firewall",
    "wp-cerber",
    "security-malware-firewall",
    "anti-malware",
    "wpscan",
    "defender-security",
];

/// Files up to MAX_WHOLE_FILE are read entirely; larger ones only at the
/// beginning and at the end.
const MAX_WHOLE_FILE: u64 = 2 << 20;
const EDGE_BYTES: usize = 256 << 10;

/// `list`, when set, receives every file read and its result, one
/// "path<TAB>result" line each (to check the file selection against the
/// per-file cache Go writes; off in the timed runs).
pub fn run(
    r: &Res,
    sigs: &Signatures,
    site: &Site,
    list: &mut Option<impl Write>,
) -> (Vec<Finding>, Option<String>) {
    let Some(content) = &site.content_dir else {
        return (
            vec![],
            Some("content directory unknown: themes and plugins not checked".into()),
        );
    };
    let uploads = content.join("uploads");
    let plugins = content.join("plugins");
    let mut hits: Vec<Finding> = Vec::new();
    let mut unreadable = 0;

    for root in scan_roots(site, content) {
        let mut it = WalkDir::new(&root)
            .follow_links(false)
            .follow_root_links(false)
            .sort_by_file_name()
            .into_iter();
        while let Some(entry) = it.next() {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => {
                    unreadable += 1;
                    continue;
                }
            };
            let path = entry.path();
            let ft = entry.file_type();
            if ft.is_dir() {
                let dname = entry.file_name().to_string_lossy();
                if path == uploads
                    || SKIP_CONTENT_DIRS.contains(&dname.as_ref())
                    || (path.parent() == Some(plugins.as_path())
                        && SECURITY_PLUGINS.contains(&dname.as_ref()))
                {
                    it.skip_current_dir();
                }
                continue;
            }
            let name = lower_name(entry.file_name());
            let is_js = name.ends_with(".js") || name.ends_with(".mjs");
            if !ft.is_file() || !(is_php(&name) || is_js || name == ".htaccess") {
                continue;
            }
            // d.Info(): an lstat, for the cache key and the size.
            let size = match entry.metadata() {
                Ok(m) => m.len(),
                Err(_) => {
                    unreadable += 1;
                    continue;
                }
            };
            let data = match read_head_tail(path, size) {
                Ok(d) => d,
                Err(_) => {
                    unreadable += 1;
                    continue;
                }
            };
            let result = if name == ".htaccess" {
                if malware_allow_list(r, &data).is_some() {
                    "an .htaccess that allows only a list of PHP files (known malware)"
                } else {
                    ""
                }
            } else if is_js {
                sigs.match_js_file(&data)
            } else {
                sigs.match_php_file(&data)
            };
            if let Some(w) = list {
                // A failed write only spoils the list, never the scan.
                let _ = writeln!(w, "{}\t{result}", path.display());
            }
            if !result.is_empty() {
                hits.push(Finding {
                    severity: sigs.severity(result),
                    check: ID,
                    site: display(&site.web_root),
                    path: display(path),
                    message: format!("malware signature: {result}"),
                });
            }
        }
    }

    hits.sort_by(|a, b| a.path.cmp(&b.path));
    let out = group_htaccess(hits);
    let out = cap_findings(
        out,
        Finding {
            severity: CRITICAL,
            check: ID,
            site: display(&site.web_root),
            path: display(content),
            message: String::new(),
        },
        "more files with malware signatures",
    );
    let err =
        (unreadable > 0).then(|| format!("{unreadable} files or directories could not be read"));
    (out, err)
}

/// groupHtaccess merges the allow-list .htaccess files into one finding.
fn group_htaccess(hits: Vec<Finding>) -> Vec<Finding> {
    let (mut ht, mut out): (Vec<Finding>, Vec<Finding>) = hits.into_iter().partition(|h| {
        Path::new(&h.path)
            .file_name()
            .is_some_and(|n| n == ".htaccess")
    });
    match ht.len() {
        0 => {}
        1 => out.append(&mut ht),
        n => {
            let mut g = ht.swap_remove(0);
            g.message =
                format!("{n} .htaccess files allow only a list of PHP files (known malware)");
            out.push(g);
        }
    }
    out
}

/// readHeadTail reads a whole file, or its first and last EDGE_BYTES when it
/// is larger than MAX_WHOLE_FILE.
fn read_head_tail(path: &Path, size: u64) -> io::Result<Vec<u8>> {
    let mut f = File::open(path)?;
    if size <= MAX_WHOLE_FILE {
        let mut data = Vec::with_capacity(size as usize);
        (&mut f).take(MAX_WHOLE_FILE).read_to_end(&mut data)?;
        return Ok(data);
    }
    let mut buf = vec![0u8; 2 * EDGE_BYTES + 1];
    f.read_exact(&mut buf[..EDGE_BYTES])?;
    buf[EDGE_BYTES] = b'\n';
    // ReadAt: a short read at the end of the file is not an error.
    let mut off = 0;
    let tail = &mut buf[EDGE_BYTES + 1..];
    let start = size - EDGE_BYTES as u64;
    while off < tail.len() {
        match f.read_at(&mut tail[off..], start + off as u64) {
            Ok(0) => break,
            Ok(n) => off += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(buf)
}

const PROJECT_DIRS: &[&str] = &[
    "app",
    "config",
    "resources",
    "routes",
    "bootstrap",
    "vendor",
];

/// scanRoots lists the directories content-malware walks for a site.
fn scan_roots(site: &Site, content: &Path) -> Vec<PathBuf> {
    let mut roots = vec![content.to_path_buf()];
    if site.project_root == site.web_root {
        return roots;
    }
    for d in PROJECT_DIRS {
        let dir = site.project_root.join(d);
        if dir == content {
            continue;
        }
        if fs::metadata(&dir).is_ok_and(|m| m.is_dir()) {
            roots.push(dir);
        }
    }
    roots
}
