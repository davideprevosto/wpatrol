//! Benchmark prototype of wpatrol's hot checks (ADR 0005, issue #61):
//! core-integrity, uploads-php and content-malware, ported from the Go code
//! with the same file selection, patterns and concurrency (none: one site
//! after the other, one check after the other, one file after the other).
//!
//! Usage: wpatrol-proto --root DIR --checksums DIR --checks LIST
//!   --root       directory searched for WordPress installations (/corpus)
//!   --checksums  directory of core-checksums-<version>-<locale>.json, the
//!                files the warm-up saved (/state/mirror)
//!   --checks     comma-separated: core-integrity, uploads-php,
//!                content-malware
//!   --list FILE  (optional) writes every file content-malware reads, with
//!                its result, to FILE: a check of the file selection, not
//!                for timed runs
//! Prints {"findings": [...], "errors": [...]} as JSON; exits 1 when there
//! are findings, else 2 when there are errors, like `wpatrol scan`.

mod content;
mod core;
mod discovery;
mod phpcontent;
mod re;
mod signatures;
mod uploads;

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde_json::json;

pub const CRITICAL: &str = "critical";
pub const HIGH: &str = "high";
pub const MEDIUM: &str = "medium";
pub const LOW: &str = "low";
pub const INFO: &str = "info";

/// maxDetailed caps how many files of one kind are listed for a site.
pub const MAX_DETAILED: usize = 25;

pub struct Finding {
    pub severity: &'static str,
    pub check: &'static str,
    pub site: String,
    pub path: String,
    pub message: String,
}

/// capFindings keeps the first MAX_DETAILED findings and summarises the rest.
pub fn cap_findings(mut list: Vec<Finding>, mut summary: Finding, msg: &str) -> Vec<Finding> {
    if list.len() <= MAX_DETAILED {
        return list;
    }
    summary.message = format!("{} {msg}", list.len() - MAX_DETAILED);
    list.truncate(MAX_DETAILED);
    list.push(summary);
    list
}

pub fn display(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// strings.ToLower(d.Name()).
pub fn lower_name(name: &OsStr) -> String {
    name.to_string_lossy().to_lowercase()
}

const PHP_EXTENSIONS: &[&str] = &[
    ".php", ".phtml", ".pht", ".phar", ".phps", ".php3", ".php4", ".php5", ".php7", ".php8",
];

/// isPHP: filepath.Ext of the name, lower-cased, is a PHP extension.
pub fn is_php(name: &str) -> bool {
    let base = name.rsplit('/').next().unwrap_or(name);
    match base.rfind('.') {
        Some(i) => {
            let ext = base[i..].to_lowercase();
            PHP_EXTENSIONS.contains(&ext.as_str())
        }
        None => false,
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: wpatrol-proto --root DIR --checksums DIR --checks core-integrity,uploads-php,content-malware"
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut roots = Vec::new();
    let mut checksums = PathBuf::new();
    let mut checks: Vec<String> = Vec::new();
    let mut list_path: Option<PathBuf> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let Some(v) = args.next() else { return usage() };
        match a.as_str() {
            "--root" => roots.push(PathBuf::from(v)),
            "--checksums" => checksums = PathBuf::from(v),
            "--checks" => checks = v.split(',').map(str::to_string).collect(),
            "--list" => list_path = Some(PathBuf::from(v)),
            _ => return usage(),
        }
    }
    if roots.is_empty() || checks.is_empty() {
        return usage();
    }
    for c in &checks {
        if !["core-integrity", "uploads-php", "content-malware"].contains(&c.as_str()) {
            return usage();
        }
    }
    let run_core = checks.iter().any(|c| c == "core-integrity");
    let run_uploads = checks.iter().any(|c| c == "uploads-php");
    let run_content = checks.iter().any(|c| c == "content-malware");

    let r = re::Res::new();
    let sigs = signatures::Signatures::new(&r);
    let mut core = core::CoreIntegrity::new(checksums);

    let mut list = match list_path.map(std::fs::File::create).transpose() {
        Ok(f) => f.map(std::io::BufWriter::new),
        Err(e) => {
            eprintln!("error: --list: {e}");
            return ExitCode::from(2);
        }
    };

    let sites = discovery::find(&r, &roots);
    let mut findings = Vec::new();
    let mut errors = Vec::new();
    // Go's checks.RunWith: one site after the other, the checks of a site in
    // the order of checks.Default (core, uploads, content).
    for site in &sites {
        let mut results = Vec::new();
        if run_core {
            results.push(("core-integrity", core.run(&r, site)));
        }
        if run_uploads {
            results.push(("uploads-php", uploads::run(&r, site)));
        }
        if run_content {
            results.push(("content-malware", content::run(&r, &sigs, site, &mut list)));
        }
        for (check, (fs, err)) in results {
            findings.extend(fs);
            if let Some(msg) = err {
                errors
                    .push(json!({"check": check, "site": display(&site.web_root), "message": msg}));
            }
        }
    }
    if let Some(w) = list.as_mut()
        && let Err(e) = std::io::Write::flush(w)
    {
        eprintln!("error: --list: {e}");
    }
    findings.sort_by(|a, b| {
        (&a.site, a.check, &a.path, &a.message).cmp(&(&b.site, b.check, &b.path, &b.message))
    });
    let out = json!({
        "findings": findings.iter().map(|f| json!({
            "severity": f.severity,
            "check": f.check,
            "site": f.site,
            "path": f.path,
            "message": f.message,
        })).collect::<Vec<_>>(),
        "errors": errors,
    });
    match serde_json::to_string_pretty(&out) {
        Ok(s) => println!("{s}"),
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    }
    if !findings.is_empty() {
        ExitCode::from(1)
    } else if !errors.is_empty() {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}
