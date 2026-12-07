//! internal/discovery: the WordPress installations under the roots, as much
//! of it as the checks need (no owner, platform or warnings).

use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use crate::phpcontent::read_limited;
use crate::re::Res;

pub struct Site {
    pub project_root: PathBuf,
    pub web_root: PathBuf,
    pub core_dir: PathBuf,
    pub content_dir: Option<PathBuf>,
    pub layout: &'static str,
    pub version: String,
    pub locale: String,
}

pub const DEFAULT_MAX_DEPTH: usize = 8;

const SKIP_NAMES: &[&str] = &[
    ".git",
    ".svn",
    ".hg",
    "node_modules",
    "vendor",
    "wp-admin",
    "wp-includes",
];

/// Find walks the roots and returns the installations, sorted by web root.
pub fn find(r: &Res, roots: &[PathBuf]) -> Vec<Site> {
    let mut sites = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for root in roots {
        if fs::metadata(root).is_err() {
            continue;
        }
        let mut it = WalkDir::new(root)
            .follow_links(false)
            .follow_root_links(false)
            .sort_by_file_name()
            .into_iter();
        while let Some(entry) = it.next() {
            let Ok(entry) = entry else { continue };
            if !entry.file_type().is_dir() {
                continue;
            }
            let path = entry.path();
            if entry.depth() > 0 {
                let name = entry.file_name().to_string_lossy();
                if SKIP_NAMES.contains(&name.as_ref()) || entry.depth() > DEFAULT_MAX_DEPTH {
                    it.skip_current_dir();
                    continue;
                }
            }
            if is_content_dir(path) {
                it.skip_current_dir();
                continue;
            }
            if is_core_dir(path) && seen.insert(path.to_path_buf()) {
                sites.push(describe(r, path));
            }
        }
    }
    let mut sites = drop_old_releases(sites);
    sites.sort_by(|a, b| {
        a.web_root
            .as_os_str()
            .as_bytes()
            .cmp(b.web_root.as_os_str().as_bytes())
    });
    sites
}

fn file_exists(p: &Path) -> bool {
    fs::metadata(p).is_ok_and(|m| m.is_file())
}

fn dir_exists(p: &Path) -> bool {
    fs::metadata(p).is_ok_and(|m| m.is_dir())
}

fn is_core_dir(dir: &Path) -> bool {
    file_exists(&dir.join("wp-includes").join("version.php"))
        && file_exists(&dir.join("wp-settings.php"))
}

fn is_content_dir(dir: &Path) -> bool {
    dir_exists(&dir.join("plugins")) && dir_exists(&dir.join("themes"))
}

const CONTENT_CANDIDATES: &[&str] = &["app", "content", "wp-content"];

fn describe(r: &Res, core: &Path) -> Site {
    let (version, locale) = read_version(r, core);
    let parent = core.parent().unwrap_or(core).to_path_buf();
    let mut s = Site {
        project_root: core.to_path_buf(),
        web_root: core.to_path_buf(),
        core_dir: core.to_path_buf(),
        content_dir: None,
        layout: "classic",
        version,
        locale,
    };
    if dir_exists(&core.join("wp-content")) {
        s.content_dir = Some(core.join("wp-content"));
    } else if let Some(content) = sibling_content(&parent, core) {
        s.web_root = parent.clone();
        s.content_dir = Some(content);
        s.project_root = project_root(&parent);
        s.layout = composer_flavor(&s.project_root, &s.web_root);
    }
    s
}

fn sibling_content(parent: &Path, core: &Path) -> Option<PathBuf> {
    CONTENT_CANDIDATES
        .iter()
        .map(|n| parent.join(n))
        .find(|d| d != core && is_content_dir(d))
}

fn project_root(web_root: &Path) -> PathBuf {
    if let Some(up) = web_root.parent()
        && file_exists(&up.join("composer.json"))
    {
        return up.to_path_buf();
    }
    web_root.to_path_buf()
}

fn composer_flavor(project_root: &Path, web_root: &Path) -> &'static str {
    if file_exists(&project_root.join("bedrock").join("application.php"))
        || (web_root.file_name().is_some_and(|n| n == "public")
            && composer_requires(project_root, "roots/acorn"))
    {
        "radicle"
    } else if file_exists(&project_root.join("config").join("application.php")) {
        "bedrock"
    } else {
        "composer"
    }
}

fn composer_requires(project_root: &Path, pkg: &str) -> bool {
    let Ok(data) = read_limited(&project_root.join("composer.json"), 1 << 20) else {
        return false;
    };
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&data) else {
        return false;
    };
    v.get("require").and_then(|r| r.get(pkg)).is_some()
}

/// readVersion parses wp-includes/version.php as text.
fn read_version(r: &Res, core: &Path) -> (String, String) {
    let Ok(data) = read_limited(&core.join("wp-includes").join("version.php"), 64 << 10) else {
        return (String::new(), String::new());
    };
    let get = |re: &regex::bytes::Regex| {
        re.captures(&data)
            .and_then(|c| c.get(1))
            .map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned())
            .unwrap_or_default()
    };
    (get(&r.wp_version), get(&r.wp_locale))
}

/// dropOldReleases keeps only the live release of sites deployed in
/// <app>/releases/<n> with <app>/current pointing to it.
fn drop_old_releases(sites: Vec<Site>) -> Vec<Site> {
    sites
        .into_iter()
        .filter(|s| {
            let Some((release, base)) = release_dir(&s.web_root) else {
                return true;
            };
            let Ok(live) = fs::canonicalize(base.join("current")) else {
                return true;
            };
            fs::canonicalize(&release).is_ok_and(|real| real == live)
        })
        .collect()
}

fn release_dir(path: &Path) -> Option<(PathBuf, PathBuf)> {
    let s = path.to_string_lossy();
    let parts: Vec<&str> = s.split('/').collect();
    for i in (1..parts.len().saturating_sub(1)).rev() {
        if parts[i] == "releases" {
            return Some((
                PathBuf::from(parts[..i + 2].join("/")),
                PathBuf::from(parts[..i].join("/")),
            ));
        }
    }
    None
}
