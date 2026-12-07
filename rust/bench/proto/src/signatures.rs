//! internal/checks/signatures.go: malware signatures, a substring
//! prefilter, then a regular expression.

use memchr::memmem::Finder;
use regex::bytes::Regex;

use crate::re::Res;
use crate::{CRITICAL, HIGH};

#[derive(Clone, Copy, PartialEq)]
pub enum Where {
    Php,
    Page,
    Script,
}

enum Test {
    None,
    Re(Regex),
    ScriptFromIp,
}

pub struct Signature {
    pub name: &'static str,
    groups: Vec<Vec<Finder<'static>>>,
    test: Test,
    exact: bool,
    pub in_: Where,
    pub sev: &'static str,
}

const DECODE_FUNCS: &[&str] = &[
    "base64_decode",
    "gzinflate",
    "gzuncompress",
    "gzdecode",
    "str_rot13",
    "strrev",
    "hex2bin",
    "convert_uudecode",
];

pub const APPENDED_NAME: &str =
    "obfuscated code appended to the end of a script (typical of injections)";
pub const SKIMMER_NAME: &str = "credit card skimmer (obfuscated code reading card fields)";

pub struct Signatures {
    pub list: Vec<Signature>,
    ip_address: Regex,
    script_src: Regex,
    obfuscator_name: Regex,
    card_field: Regex,
    exfiltration: Regex,
    markers: Vec<Finder<'static>>,
}

fn groups(g: &[&[&'static str]]) -> Vec<Vec<Finder<'static>>> {
    g.iter()
        .map(|lits| lits.iter().map(|l| Finder::new(l.as_bytes())).collect())
        .collect()
}

impl Signatures {
    pub fn new(r: &Res) -> Signatures {
        let sig = |name, g: &[&[&'static str]], test, exact, in_, sev| Signature {
            name,
            groups: groups(g),
            test,
            exact,
            in_,
            sev,
        };
        let list = vec![
            sig(
                "WP-VCD malware (spread by pirated themes and plugins)",
                &[&[
                    "div_code_name",
                    "theme_temp_setup",
                    "wp_temp_setup",
                    "wp-vcd.php",
                    "wp-tmp.php",
                    "class.theme-modules.php",
                    "class.plugin-modules.php",
                ]],
                Test::None,
                false,
                Where::Php,
                CRITICAL,
            ),
            sig(
                "code decoded and executed with eval/assert",
                &[&["eval", "assert"], DECODE_FUNCS],
                Test::Re(r.eval_decode.clone()),
                false,
                Where::Php,
                CRITICAL,
            ),
            sig(
                "code or commands taken from the request and executed",
                &[
                    &["$_get", "$_post", "$_request", "$_cookie", "$_server"],
                    &[
                        "eval",
                        "assert",
                        "system",
                        "passthru",
                        "exec",
                        "popen",
                        "proc_open",
                        "create_function",
                    ],
                ],
                Test::Re(r.request_exec.clone()),
                false,
                Where::Php,
                CRITICAL,
            ),
            sig(
                "web shell (file manager / command shell used by attackers)",
                &[&[
                    "FilesMan",
                    "b374k",
                    "c99shell",
                    "r57shell",
                    "IndoXploit",
                    "WSO ",
                ]],
                Test::Re(r.web_shell.clone()),
                true,
                Where::Php,
                CRITICAL,
            ),
            sig(
                "function names hidden with hex escapes (eval, base64_decode, system...)",
                &[&[
                    r"\x65\x76\x61\x6c",
                    r"\x61\x73\x73\x65\x72\x74",
                    r"\x62\x61\x73\x65\x36\x34\x5f",
                    r"\x67\x7a\x69\x6e\x66\x6c\x61\x74\x65",
                    r"\x73\x79\x73\x74\x65\x6d",
                    r"\x73\x68\x65\x6c\x6c\x5f\x65\x78\x65\x63",
                ]],
                Test::None,
                false,
                Where::Php,
                CRITICAL,
            ),
            sig(
                "include of a hidden (escaped) path",
                &[&["@"], &["include", "require"], &[r"\"]],
                Test::Re(r.hidden_include.clone()),
                false,
                Where::Php,
                CRITICAL,
            ),
            sig(
                "NDSW/NDSJ JavaScript malware (loader appended to scripts)",
                &[&["ndsw", "ndsj", "ndsx"], &["httpclient"]],
                Test::Re(r.ndsw.clone()),
                false,
                Where::Script,
                CRITICAL,
            ),
            sig(
                "web address hidden as character codes (Balada Injector and similar)",
                &[&["fromcharcode"]],
                Test::Re(r.fromcharcode.clone()),
                false,
                Where::Script,
                CRITICAL,
            ),
            sig(
                "web address hidden as character codes (Balada Injector and similar)",
                &[&["chr(104"]],
                Test::Re(r.chr_http.clone()),
                false,
                Where::Script,
                CRITICAL,
            ),
            sig(
                "script tag hidden in base64",
                &[&["PHNjcmlwd"]],
                Test::Re(r.script_b64.clone()),
                true,
                Where::Script,
                CRITICAL,
            ),
            sig(
                "obfuscated JavaScript executed with eval (eval of atob, unescape, fromCharCode)",
                &[
                    &["eval"],
                    &["atob", "unescape", "decodeuricomponent", "fromcharcode"],
                ],
                Test::Re(r.eval_obfuscated_js.clone()),
                false,
                Where::Script,
                CRITICAL,
            ),
            sig(
                "script loaded from an IP address",
                &[&["<script", "createelement"], &["//"]],
                Test::ScriptFromIp,
                false,
                Where::Script,
                HIGH,
            ),
            sig(
                "SEO spam shown to search engines only (cloaking)",
                &[
                    &["googlebot"],
                    &["http_user_agent"],
                    &["file_get_contents", "curl_init", "wp_remote_get", "fopen"],
                    &["http://", "https://"],
                ],
                Test::Re(r.cloaking.clone()),
                false,
                Where::Page,
                CRITICAL,
            ),
            sig(
                "hidden links to spam sites (pharmacy, casino, loans)",
                &[
                    &["<a "],
                    &[
                        "display:none",
                        "display: none",
                        "left:-",
                        "left: -",
                        "font-size:0",
                        "font-size: 0",
                    ],
                    &[
                        "viagra", "cialis", "levitra", "casino", "payday", "porn", "replica",
                        "escort", "gacor", "togel", "sbobet", "bokep",
                    ],
                ],
                Test::Re(r.hidden_links.clone()),
                false,
                Where::Page,
                HIGH,
            ),
            sig(
                "gambling spam (slot gacor, judi online, togel)",
                &[&[
                    "slot gacor",
                    "judi online",
                    "togel",
                    "sbobet",
                    "situs slot",
                    "slot88",
                    "rtp slot",
                    "bokep",
                ]],
                Test::Re(r.gambling.clone()),
                false,
                Where::Page,
                HIGH,
            ),
        ];
        Signatures {
            list,
            ip_address: r.ip_address.clone(),
            script_src: r.script_src.clone(),
            obfuscator_name: r.obfuscator_name.clone(),
            card_field: r.card_field.clone(),
            exfiltration: r.exfiltration.clone(),
            markers: [&b"_0x"[..], b"eval(function(p,a,c,k,e,", b"eval(atob("]
                .iter()
                .map(|m| Finder::new(*m))
                .collect(),
        }
    }

    /// scriptFromIP: the address is searched first, then what precedes it.
    fn script_from_ip(&self, lower: &[u8]) -> bool {
        for m in self.ip_address.find_iter(lower).take(100) {
            let before = &lower[m.start().saturating_sub(200)..m.start()];
            if self.script_src.is_match(before) {
                return true;
            }
        }
        false
    }

    fn appended_obfuscation(&self, data: &[u8]) -> &'static str {
        if data.len() < 2048 {
            return "";
        }
        let mut first: Option<usize> = None;
        for m in &self.markers {
            if let Some(i) = m.find(data)
                && first.is_none_or(|f| i < f)
            {
                first = Some(i);
            }
        }
        let Some(first) = first else { return "" };
        if first < data.len() / 2 || first < 1024 {
            return "";
        }
        let tail = &data[first..];
        if !tail.starts_with(b"eval(") && self.obfuscator_name.find_iter(tail).take(10).count() < 10
        {
            return "";
        }
        APPENDED_NAME
    }

    fn skimmer(&self, data: &[u8]) -> &'static str {
        if self.obfuscator_name.find_iter(data).take(10).count() < 10
            || !self.card_field.is_match(data)
            || !self.exfiltration.is_match(data)
        {
            return "";
        }
        SKIMMER_NAME
    }

    pub fn match_php_file(&self, data: &[u8]) -> &'static str {
        let name = self.matches(data, &[Where::Php, Where::Page, Where::Script]);
        if !name.is_empty() {
            return name;
        }
        self.skimmer(data)
    }

    pub fn match_js_file(&self, data: &[u8]) -> &'static str {
        let name = self.matches(data, &[Where::Script]);
        if !name.is_empty() {
            return name;
        }
        let name = self.skimmer(data);
        if !name.is_empty() {
            return name;
        }
        self.appended_obfuscation(data)
    }

    /// signatureSeverity.
    pub fn severity(&self, name: &str) -> &'static str {
        for s in &self.list {
            if s.name == name {
                return s.sev;
            }
        }
        if name == APPENDED_NAME {
            return HIGH;
        }
        CRITICAL
    }

    fn matches(&self, data: &[u8], kinds: &[Where]) -> &'static str {
        let lower = go_to_lower(data);
        for s in &self.list {
            if !kinds.contains(&s.in_) {
                continue;
            }
            let target: &[u8] = if s.exact { data } else { &lower };
            if !prefilter(target, &s.groups) {
                continue;
            }
            match &s.test {
                Test::ScriptFromIp => {
                    if self.script_from_ip(target) {
                        return s.name;
                    }
                }
                Test::None => return s.name,
                Test::Re(re) => {
                    if re.is_match(target) {
                        return s.name;
                    }
                }
            }
        }
        ""
    }
}

fn prefilter(data: &[u8], groups: &[Vec<Finder<'static>>]) -> bool {
    groups
        .iter()
        .all(|g| g.iter().any(|lit| lit.find(data).is_some()))
}

/// Go's bytes.ToLower: ASCII input is lowered byte by byte; otherwise every
/// rune is mapped with unicode.ToLower (simple case mapping) and re-encoded,
/// an invalid byte becoming U+FFFD (bytes.Map).
pub fn go_to_lower(s: &[u8]) -> Vec<u8> {
    if s.is_ascii() {
        return s.to_ascii_lowercase();
    }
    let mut out = Vec::with_capacity(s.len());
    let mut buf = [0u8; 4];
    for chunk in s.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c.is_ascii() {
                out.push(c.to_ascii_lowercase() as u8);
            } else {
                // The first character of the full mapping is the simple
                // mapping: only U+0130 has a longer one ("i̇"), and Go maps
                // it to "i".
                let l = c.to_lowercase().next().unwrap_or(c);
                out.extend_from_slice(l.encode_utf8(&mut buf).as_bytes());
            }
        }
        // Go decodes each byte of an invalid sequence as one U+FFFD.
        for _ in chunk.invalid() {
            out.extend_from_slice("\u{FFFD}".as_bytes());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lower_like_go() {
        assert_eq!(go_to_lower(b"ABC"), b"abc");
        assert_eq!(go_to_lower("Ä\u{212A}İ".as_bytes()), "äki".as_bytes());
        assert_eq!(go_to_lower(b"A\xe2\x82B"), b"a\xef\xbf\xbd\xef\xbf\xbdb");
    }

    #[test]
    fn finds_signatures() {
        let r = Res::new();
        let s = Signatures::new(&r);
        assert_eq!(
            s.match_php_file(b"<?php EVAL(base64_decode('x'));"),
            "code decoded and executed with eval/assert"
        );
        assert_eq!(
            s.match_js_file(b"eval(atob('x'))"),
            "obfuscated JavaScript executed with eval (eval of atob, unescape, fromCharCode)"
        );
        assert_eq!(s.match_js_file(b"var a = 1;"), "");
    }
}
