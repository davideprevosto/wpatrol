//! internal/checks/core.go: the core files against the official checksums.
//!
//! Go downloads the checksums once per version and locale and keeps them in
//! memory; the benchmark serves them from files saved by the warm-up
//! (docker/mirror.py). This prototype reads the same files directly, once per
//! version and locale.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use md5::{Digest, Md5};
use walkdir::WalkDir;

use crate::discovery::Site;
use crate::phpcontent::{contains_dangerous, malware_allow_list, strip_comments};
use crate::re::Res;
use crate::uploads::read_small;
use crate::{
    CRITICAL, Finding, HIGH, INFO, LOW, MAX_DETAILED, MEDIUM, cap_findings, display, is_php,
};

const ID: &str = "core-integrity";

const IGNORED_EXTRAS: &[&str] = &["error_log", "php_errorlog", ".DS_Store"];

type Sums = HashMap<String, String>;

pub struct CoreIntegrity {
    /// Directory of core-checksums-<version>-<locale>.json.
    dir: PathBuf,
    /// "version|locale" -> path -> md5 (None: no checksums for them).
    cache: HashMap<String, Option<Rc<Sums>>>,
}

impl CoreIntegrity {
    pub fn new(dir: PathBuf) -> CoreIntegrity {
        CoreIntegrity {
            dir,
            cache: HashMap::new(),
        }
    }

    /// checksums: Go's download, replaced by the file the mirror serves. A
    /// missing file is the mirror's 404, an error; `"checksums": false` is
    /// "no checksums" (None).
    fn checksums(&mut self, version: &str, locale: &str) -> Result<Option<Rc<Sums>>, String> {
        let key = format!("{version}|{locale}");
        if let Some(s) = self.cache.get(&key) {
            return Ok(s.clone());
        }
        let path = self
            .dir
            .join(format!("core-checksums-{version}-{locale}.json"));
        let body = fs::read(&path)
            .map_err(|_| "could not download core checksums: HTTP 404".to_string())?;
        let v: serde_json::Value =
            serde_json::from_slice(&body).map_err(|e| format!("invalid checksum response: {e}"))?;
        let sums = match v.get("checksums") {
            Some(serde_json::Value::Object(m)) => {
                let mut s = Sums::with_capacity(m.len());
                for (k, v) in m {
                    let serde_json::Value::String(h) = v else {
                        return Err("invalid checksum response".into());
                    };
                    s.insert(k.clone(), h.clone());
                }
                Some(Rc::new(s))
            }
            _ => None,
        };
        self.cache.insert(key, sums.clone());
        Ok(sums)
    }

    pub fn run(&mut self, r: &Res, site: &Site) -> (Vec<Finding>, Option<String>) {
        if site.version.is_empty() {
            return (
                vec![],
                Some("WordPress version unknown: core files not verified".into()),
            );
        }
        let locale = if site.locale.is_empty() {
            "en_US"
        } else {
            site.locale.as_str()
        };
        let mut sums = match self.checksums(&site.version, locale) {
            Ok(s) => s,
            Err(e) => return (vec![], Some(e)),
        };
        let mut fallback = false;
        if sums.is_none() && locale != "en_US" {
            fallback = true;
            sums = match self.checksums(&site.version, "en_US") {
                Ok(s) => s,
                Err(e) => return (vec![], Some(e)),
            };
        }
        let Some(sums) = sums else {
            return (
                vec![],
                Some(format!(
                    "wordpress.org has no checksums for version {}: core files not verified",
                    site.version
                )),
            );
        };
        check(r, site, &sums, fallback)
    }
}

fn check(r: &Res, site: &Site, sums: &Sums, fallback: bool) -> (Vec<Finding>, Option<String>) {
    let add = |sev: &'static str, path: &str, msg: String| Finding {
        severity: sev,
        check: ID,
        site: display(&site.web_root),
        path: path.to_string(),
        message: msg,
    };
    let mut out = Vec::new();
    let mut modified = Vec::new();
    let mut missing: Vec<PathBuf> = Vec::new();
    let mut unreadable = 0;

    for (rel, want) in sums {
        if rel.starts_with("wp-content/") {
            continue;
        }
        if fallback && rel == "wp-includes/version.php" {
            continue;
        }
        let full = site.core_dir.join(rel);
        match md5_file(&full) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if in_core_subdir(rel) && !rel.to_lowercase().ends_with(".txt") {
                    missing.push(full);
                }
            }
            Err(_) => unreadable += 1,
            Ok(got) if got != *want && rel == "wp-config-sample.php" => {
                match read_limited_dangerous(r, &full) {
                    Err(_) => unreadable += 1,
                    Ok(true) => modified.push(add(
                        CRITICAL,
                        &display(&full),
                        "wp-config-sample.php was modified and contains suspicious code (eval, system, base64_decode...)".into(),
                    )),
                    Ok(false) => modified.push(add(
                        LOW,
                        &display(&full),
                        "wp-config-sample.php was edited (WordPress never loads it)".into(),
                    )),
                }
            }
            Ok(got) if got != *want => modified.push(add(
                modified_severity(rel),
                &display(&full),
                format!(
                    "core file differs from the official WordPress {} release",
                    site.version
                ),
            )),
            Ok(_) => {}
        }
    }

    modified.sort_by(|a, b| a.path.cmp(&b.path));
    out.extend(cap_findings(
        modified,
        add(CRITICAL, "", String::new()),
        "more core files differ from the official release",
    ));

    let (extras, mut truncated, err) = extra_files(r, site, sums);
    if err {
        unreadable += 1;
    }

    missing.sort_by(|a, b| a.as_os_str().cmp(b.as_os_str()));
    let has_truncation = !truncated.is_empty();
    let mut plain = Vec::new();
    let mut cut = Vec::new();
    for p in missing {
        let rel = p.strip_prefix(&site.core_dir).unwrap_or(&p);
        let has_copy = truncated.contains_key(&p);
        if has_copy || (has_truncation && format!("wordpress/{}", rel.display()).len() > 100) {
            truncated.remove(&p);
            cut.push(p);
            continue;
        }
        plain.push(p);
    }
    let hint = format!(
        "Typical of \"wp core download\" (WP-CLI up to 2.12): reinstall the core with \"wp core update --force --version={}\", which uses the .zip and works with any WP-CLI, then delete the truncated copies",
        site.version
    );
    match cut.len() {
        0 => {}
        1 => out.push(add(
            MEDIUM,
            &display(&cut[0]),
            format!("core file is missing: its name was cut at 100 characters when the WordPress archive was extracted. {hint}"),
        )),
        n => out.push(add(
            MEDIUM,
            &display(&common_dir(&cut)),
            format!("{n} core files are missing: their names were cut at 100 characters when the WordPress archive was extracted. {hint}"),
        )),
    }
    for (i, p) in plain.iter().enumerate() {
        if i == MAX_DETAILED {
            out.push(add(
                MEDIUM,
                "",
                format!("{} more core files are missing", plain.len() - MAX_DETAILED),
            ));
            break;
        }
        out.push(add(MEDIUM, &display(p), "core file is missing".into()));
    }

    let mut copies: Vec<PathBuf> = truncated.into_values().collect();
    copies.sort_by(|a, b| a.as_os_str().cmp(b.as_os_str()));
    match copies.len() {
        0 => {}
        1 => out.push(add(
            LOW,
            &display(&copies[0]),
            "truncated copy of a core file, left by an incomplete extraction of the WordPress archive: safe to delete".into(),
        )),
        n => out.push(add(
            LOW,
            &display(&common_dir(&copies)),
            format!("{n} truncated copies of core files, left by an incomplete extraction of the WordPress archive: safe to delete"),
        )),
    }
    out.extend(extras);

    let err = (unreadable > 0).then(|| format!("{unreadable} core files could not be read"));
    (out, err)
}

fn read_limited_dangerous(r: &Res, path: &Path) -> io::Result<bool> {
    let data = crate::phpcontent::read_limited(path, crate::phpcontent::MAX_CLASSIFY_SIZE)?;
    Ok(contains_dangerous(r, &data))
}

const KNOWN_MALWARE_NAMES: &[(&str, &str)] = &[
    (
        "wp-vcd.php",
        "WP-VCD, spread by pirated themes and plugins; check functions.php of every theme",
    ),
    (
        "wp-tmp.php",
        "WP-VCD, spread by pirated themes and plugins; check functions.php of every theme",
    ),
    (
        "wp-feed.php",
        "WP-VCD, spread by pirated themes and plugins; check functions.php of every theme",
    ),
    (
        "class.wp.php",
        "WP-VCD, spread by pirated themes and plugins; check functions.php of every theme",
    ),
];

fn known_malware_name(name: &str) -> Option<&'static str> {
    KNOWN_MALWARE_NAMES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, d)| *d)
}

/// extraFiles: files that are not part of the official release, and the
/// truncated copies of core files keyed by the file they are a copy of. The
/// bool is Go's walkErr != nil.
fn extra_files(
    r: &Res,
    site: &Site,
    sums: &Sums,
) -> (Vec<Finding>, HashMap<PathBuf, PathBuf>, bool) {
    let add = |sev: &'static str, path: &Path, msg: String| Finding {
        severity: sev,
        check: ID,
        site: display(&site.web_root),
        path: display(path),
        message: msg,
    };
    let mut extra_php = Vec::new();
    let mut extra_other = Vec::new();
    let mut truncated: HashMap<PathBuf, PathBuf> = HashMap::new();
    let mut htaccess: Vec<PathBuf> = Vec::new();
    let mut listings = 0;
    let mut walk_err = false;

    for sub in ["wp-admin", "wp-includes"] {
        let walk = WalkDir::new(site.core_dir.join(sub))
            .follow_links(false)
            .follow_root_links(false)
            .sort_by_file_name();
        for entry in walk {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    if e.io_error().map(|e| e.kind()) != Some(io::ErrorKind::NotFound) {
                        walk_err = true;
                    }
                    continue;
                }
            };
            let fname = entry.file_name().to_string_lossy();
            if entry.file_type().is_dir() || IGNORED_EXTRAS.contains(&fname.as_ref()) {
                continue;
            }
            let path = entry.path();
            let rel = path
                .strip_prefix(&site.core_dir)
                .unwrap_or(path)
                .to_string_lossy();
            if sums.contains_key(rel.as_ref()) {
                continue;
            }
            let name = fname.to_lowercase();
            if let Some(desc) = known_malware_name(&name) {
                extra_php.push(add(
                    CRITICAL,
                    path,
                    format!("file name used by known malware ({desc})"),
                ));
            } else if is_php(&name) {
                extra_php.push(add(
                    HIGH,
                    path,
                    "PHP file not part of WordPress found in a core directory".into(),
                ));
            } else if name == ".user.ini" || name == "php.ini" {
                extra_php.push(add(HIGH, path, "PHP configuration file in a core directory: it can load code on every request (auto_prepend_file)".into()));
            } else if name == ".htaccess" {
                htaccess.push(path.to_path_buf());
            } else if name == ".listing" {
                listings += 1;
            } else if let Some(of) = truncated_of(&rel, sums) {
                truncated.insert(site.core_dir.join(of), path.to_path_buf());
            } else if is_backup_of_core(&rel, sums) {
                extra_other.push(add(
                    LOW,
                    path,
                    "backup copy of a core file (left by a manual edit or patch): delete it if it is not needed".into(),
                ));
            } else {
                extra_other.push(add(
                    LOW,
                    path,
                    "file not part of WordPress found in a core directory".into(),
                ));
            }
        }
    }

    // Core root.
    let root_severity = if site.core_dir == site.web_root {
        MEDIUM
    } else {
        HIGH
    };
    let entries = match read_dir_sorted(&site.core_dir) {
        Ok(e) => e,
        Err(_) => {
            walk_err = true;
            vec![]
        }
    };
    for (name, is_dir) in entries {
        if is_dir || !is_php(&name) || name == "wp-config.php" {
            continue;
        }
        if sums.contains_key(&name) {
            continue;
        }
        let full = site.core_dir.join(&name);
        match known_root_file(r, &full) {
            Err(_) => walk_err = true,
            Ok(true) => continue,
            Ok(false) => {}
        }
        match deployment_tool(r, &full) {
            Err(_) => walk_err = true,
            Ok(Some(tool)) => {
                extra_other.push(add(
                    LOW,
                    &full,
                    format!("{tool} in the web root: harmless, but deployment files are better kept out of it"),
                ));
                continue;
            }
            Ok(None) => {}
        }
        extra_php.push(add(
            root_severity,
            &full,
            "PHP file not part of WordPress found in the core root".into(),
        ));
    }

    // Web root of layouts with WordPress in a subdirectory.
    if site.web_root != site.core_dir {
        let entries = match read_dir_sorted(&site.web_root) {
            Ok(e) => e,
            Err(_) => {
                walk_err = true;
                vec![]
            }
        };
        for (name, is_dir) in entries {
            if is_dir || !is_php(&name) || name == "index.php" || name == "wp-config.php" {
                continue;
            }
            extra_php.push(add(
                HIGH,
                &site.web_root.join(&name),
                format!(
                    "PHP file in the web root of a {} site, where only index.php and wp-config.php belong",
                    site.layout
                ),
            ));
        }
    }

    let admin = site.core_dir.join("wp-admin");
    let includes = site.core_dir.join("wp-includes");
    let nested = htaccess
        .iter()
        .filter(|h| {
            let d = h.parent().unwrap_or(h);
            d != admin && d != includes
        })
        .count();
    if let Some((sample, names)) = malware_htaccess(r, &htaccess, sums) {
        let mut msg = format!(
            "{} .htaccess files in core directories allow only a list of PHP files: the signature of known malware",
            htaccess.len()
        );
        if !names.is_empty() {
            msg += ". Files it allows that are not part of WordPress, probably backdoors: ";
            msg += &names.join(", ");
        }
        extra_php.push(add(CRITICAL, &sample, msg));
    } else if nested >= 3 {
        extra_other.push(add(
            HIGH,
            &admin,
            format!(
                ".htaccess files in {} core directories: a pattern typical of malware that blocks every file except its own",
                htaccess.len()
            ),
        ));
    } else {
        for h in &htaccess {
            extra_other.push(add(
                INFO,
                h,
                "Apache configuration file in a core directory (often added as hardening: check its content)".into(),
            ));
        }
    }
    if listings > 0 {
        extra_other.push(add(
            LOW,
            &site.core_dir,
            format!("{listings} .listing files in core directories: left by wget when the site was copied over FTP, safe to delete"),
        ));
    }

    let empty = Path::new("");
    let mut out = cap_findings(
        extra_php,
        add(HIGH, empty, String::new()),
        "more unexpected PHP files in core directories",
    );
    out.extend(cap_findings(
        extra_other,
        add(LOW, empty, String::new()),
        "more unexpected files in core directories",
    ));
    (out, truncated, walk_err)
}

/// os.ReadDir: the entries sorted by name, with whether each is a directory
/// (from the directory entry: a link to a directory is not one).
fn read_dir_sorted(dir: &Path) -> io::Result<Vec<(String, bool)>> {
    let mut out = Vec::new();
    for e in fs::read_dir(dir)? {
        let e = e?;
        let is_dir = e.file_type()?.is_dir();
        out.push((e.file_name().to_string_lossy().into_owned(), is_dir));
    }
    out.sort();
    Ok(out)
}

/// commonDir returns the deepest directory containing all the paths.
fn common_dir(paths: &[PathBuf]) -> PathBuf {
    let mut dir = paths[0].parent().unwrap_or(Path::new("/")).to_path_buf();
    for p in &paths[1..] {
        while dir != Path::new("/") && dir != Path::new(".") && !p.starts_with(&dir) {
            dir = dir.parent().unwrap_or(Path::new("/")).to_path_buf();
        }
    }
    dir
}

/// truncatedOf: the core file whose path starts with rel, when rel looks
/// like a cut-off copy of it.
fn truncated_of<'a>(rel: &str, sums: &'a Sums) -> Option<&'a str> {
    if "wordpress/".len() + rel.len() < 95 {
        return None;
    }
    sums.keys()
        .find(|e| e.len() > rel.len() && e.starts_with(rel))
        .map(|e| e.as_str())
}

const BACKUP_SUFFIXES: &[&str] = &[".orig", ".bak", ".old", ".save", ".rej", ".backup", "~"];

fn is_backup_of_core(rel: &str, sums: &Sums) -> bool {
    BACKUP_SUFFIXES
        .iter()
        .any(|suf| rel.strip_suffix(suf).is_some_and(|b| sums.contains_key(b)))
}

/// knownRootFile: Wordfence's WAF loader.
fn known_root_file(r: &Res, path: &Path) -> io::Result<bool> {
    if path.file_name().is_none_or(|n| n != "wordfence-waf.php") {
        return Ok(false);
    }
    let Some(data) = read_small(path, 4096)? else {
        return Ok(false);
    };
    Ok(
        memchr::memmem::find(&data, b"wordfence/waf/bootstrap.php").is_some()
            && !contains_dangerous(r, &data),
    )
}

/// deploymentTool: the Deployer recipe and CacheTool.
fn deployment_tool(r: &Res, path: &Path) -> io::Result<Option<&'static str>> {
    match path.file_name().and_then(|n| n.to_str()) {
        Some("cachetool.phar") => Ok(Some("CacheTool (opcache tool)")),
        Some("deploy.php") => {
            let Some(data) = read_small(path, 256 << 10)? else {
                return Ok(None);
            };
            if let Some(code) = strip_comments(&data)
                && r.deployer_recipe.is_match(&code)
                && !r.web_input_or_obfuscation.is_match(&code)
            {
                return Ok(Some("Deployer recipe (deploy.php)"));
            }
            Ok(None)
        }
        _ => Ok(None),
    }
}

/// malwareHtaccess: one allow-list .htaccess among paths and the allowed
/// names that are not core files (up to 15).
fn malware_htaccess(r: &Res, paths: &[PathBuf], sums: &Sums) -> Option<(PathBuf, Vec<String>)> {
    let core: HashSet<&str> = sums
        .keys()
        .map(|rel| rel.rsplit('/').next().unwrap_or(rel))
        .collect();
    for p in paths {
        let Ok(Some(data)) = read_small(p, 256 << 10) else {
            continue;
        };
        let Some(allowed) = malware_allow_list(r, &data) else {
            continue;
        };
        let mut seen = HashSet::new();
        let mut foreign: Vec<String> = Vec::new();
        for n in allowed {
            if !core.contains(n.as_str()) && seen.insert(n.clone()) {
                foreign.push(n);
            }
        }
        foreign.sort();
        if foreign.len() > 15 {
            foreign.truncate(15);
            foreign.push("...".into());
        }
        return Some((p.clone(), foreign));
    }
    None
}

fn modified_severity(rel: &str) -> &'static str {
    if is_php(rel) {
        CRITICAL
    } else if rel.ends_with(".js") {
        HIGH
    } else {
        MEDIUM
    }
}

fn in_core_subdir(rel: &str) -> bool {
    rel.starts_with("wp-admin/") || rel.starts_with("wp-includes/")
}

/// md5File: io.Copy into the hash, with io.Copy's 32 KiB buffer.
fn md5_file(path: &Path) -> io::Result<String> {
    let mut f = File::open(path)?;
    let mut h = Md5::new();
    let mut buf = vec![0u8; 32 << 10];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => h.update(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let sum = h.finalize();
    let mut hex = String::with_capacity(32);
    for b in sum {
        hex.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
        hex.push(char::from_digit(u32::from(b & 0xf), 16).unwrap_or('0'));
    }
    Ok(hex)
}
