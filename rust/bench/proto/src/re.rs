//! Every regular expression of the Go checks, translated from Go RE2 syntax
//! to Rust `regex` syntax. Each one carries the Go original (copied verbatim)
//! above the translation; README.md lists the rules applied.
//!
//! Both engines match on bytes here (`regex::bytes`, Go's `Match([]byte)`),
//! with Unicode mode on in Rust as in Go (literals, `(?i)` folding, `\xNN`
//! meaning the code point U+00NN). What differs:
//!
//! - Go's `\s` is `[\t\n\f\r ]`, Rust's ASCII `\s` also has `\v`: written out.
//! - Go's `\d`, `\w` are ASCII; Rust's are Unicode: written out as ASCII
//!   classes.
//! - Go's `\b` is ASCII; Rust's is Unicode: written `(?-u:\b)`.
//! - Go matches a negated class or `[\s\S]` against one rune (an invalid
//!   UTF-8 byte is one rune, U+FFFD). Unbounded repetitions (`*`, `+`) of a
//!   negated class of ASCII characters match the same spans byte by byte, so
//!   they become `(?-u:[^...])`. Counted repetitions (`{0,200}`) count
//!   characters: they become `(?:[^...]|(?-u:[\x80-\xFF]))`, a valid UTF-8
//!   character or one stray byte.

use regex::bytes::{Regex, RegexBuilder};

/// Compiles a translated pattern. The counted repetitions of Unicode classes
/// need more than the default size limit.
fn re(pattern: &str) -> Regex {
    match RegexBuilder::new(pattern).size_limit(256 << 20).build() {
        Ok(r) => r,
        // Invariant: the patterns are constants, checked by the tests.
        Err(e) => panic!("invalid pattern {pattern}: {e}"),
    }
}

/// The compiled expressions, built once at start-up as Go's package
/// variables are.
pub struct Res {
    // signatures.go
    pub eval_decode: Regex,
    pub request_exec: Regex,
    pub web_shell: Regex,
    pub hidden_include: Regex,
    pub ndsw: Regex,
    pub fromcharcode: Regex,
    pub chr_http: Regex,
    pub script_b64: Regex,
    pub eval_obfuscated_js: Regex,
    pub cloaking: Regex,
    pub hidden_links: Regex,
    pub gambling: Regex,
    pub ip_address: Regex,
    pub script_src: Regex,
    pub obfuscator_name: Regex,
    pub card_field: Regex,
    pub exfiltration: Regex,
    // phpcontent.go
    pub dangerous_php: Regex,
    pub web_input_or_obfuscation: Regex,
    pub exit_first: Regex,
    pub php_tags: Regex,
    pub whitespace: Regex,
    pub guard_statements: Regex,
    pub twig_class: Regex,
    pub words: Regex,
    pub allowed_chars: Regex,
    pub redux_class: Regex,
    pub deny_php: Regex,
    pub allow_list: Regex,
    pub allowed_entry: Regex,
    // uploads.go
    pub php_at_start: Regex,
    pub php_anywhere: Regex,
    pub enable_php: Regex,
    pub guard_header: Regex,
    // core.go
    pub deployer_recipe: Regex,
    // discovery/layout.go
    pub wp_version: Regex,
    pub wp_locale: Regex,
}

impl Res {
    pub fn new() -> Res {
        Res {
            // Go: `\b(eval|assert)\s*\(\s*@?(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin|convert_uudecode)\s*\(`
            eval_decode: re(
                r"(?-u:\b)(eval|assert)[\t\n\f\r ]*\([\t\n\f\r ]*@?(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin|convert_uudecode)[\t\n\f\r ]*\(",
            ),
            // Go: `\b(eval|assert|system|passthru|shell_exec|exec|popen|proc_open|pcntl_exec|create_function)\s*\(\s*@?(stripslashes\s*\(\s*)?\$_(get|post|request|cookie|server\s*\[\s*['"]http_)`
            request_exec: re(
                r#"(?-u:\b)(eval|assert|system|passthru|shell_exec|exec|popen|proc_open|pcntl_exec|create_function)[\t\n\f\r ]*\([\t\n\f\r ]*@?(stripslashes[\t\n\f\r ]*\([\t\n\f\r ]*)?\$_(get|post|request|cookie|server[\t\n\f\r ]*\[[\t\n\f\r ]*['"]http_)"#,
            ),
            // Go: `['"]FilesMan['"]|\bb374k\b|\bc99shell\b|\br57shell\b|IndoXploit|WSO [0-9.]+ shell`
            web_shell: re(
                r#"['"]FilesMan['"]|(?-u:\b)b374k(?-u:\b)|(?-u:\b)c99shell(?-u:\b)|(?-u:\b)r57shell(?-u:\b)|IndoXploit|WSO [0-9.]+ shell"#,
            ),
            // Go: `@\s*(include|require)(_once)?\s*\(?\s*["']\\(x[0-9a-f]{2}|[0-7]{3})`
            hidden_include: re(
                r#"@[\t\n\f\r ]*(include|require)(_once)?[\t\n\f\r ]*\(?[\t\n\f\r ]*["']\\(x[0-9a-f]{2}|[0-7]{3})"#,
            ),
            // Go: `\bnds[wjx]\s*={2,3}|typeof\s+nds[wjx]\b`
            ndsw: re(r"(?-u:\b)nds[wjx][\t\n\f\r ]*={2,3}|typeof[\t\n\f\r ]+nds[wjx](?-u:\b)"),
            // Go: `fromcharcode\s*\(\s*(104\s*,\s*116\s*,\s*116\s*,\s*112|0x68\s*,\s*0x74\s*,\s*0x74\s*,\s*0x70)\b`
            fromcharcode: re(
                r"fromcharcode[\t\n\f\r ]*\([\t\n\f\r ]*(104[\t\n\f\r ]*,[\t\n\f\r ]*116[\t\n\f\r ]*,[\t\n\f\r ]*116[\t\n\f\r ]*,[\t\n\f\r ]*112|0x68[\t\n\f\r ]*,[\t\n\f\r ]*0x74[\t\n\f\r ]*,[\t\n\f\r ]*0x74[\t\n\f\r ]*,[\t\n\f\r ]*0x70)(?-u:\b)",
            ),
            // Go: `chr\(104\)\s*\.\s*chr\s*\(\s*116\s*\)\s*\.\s*chr\s*\(\s*116\s*\)\s*\.\s*chr\s*\(\s*112\s*\)`
            chr_http: re(
                r"chr\(104\)[\t\n\f\r ]*\.[\t\n\f\r ]*chr[\t\n\f\r ]*\([\t\n\f\r ]*116[\t\n\f\r ]*\)[\t\n\f\r ]*\.[\t\n\f\r ]*chr[\t\n\f\r ]*\([\t\n\f\r ]*116[\t\n\f\r ]*\)[\t\n\f\r ]*\.[\t\n\f\r ]*chr[\t\n\f\r ]*\([\t\n\f\r ]*112[\t\n\f\r ]*\)",
            ),
            // Go: `(base64_decode|atob)\s*\(\s*['"]PHNjcmlwd`
            script_b64: re(r#"(base64_decode|atob)[\t\n\f\r ]*\([\t\n\f\r ]*['"]PHNjcmlwd"#),
            // Go: `eval\s*\(\s*(window\.)?(atob|unescape|decodeuricomponent|string\.fromcharcode)\s*\(`
            eval_obfuscated_js: re(
                r"eval[\t\n\f\r ]*\([\t\n\f\r ]*(window\.)?(atob|unescape|decodeuricomponent|string\.fromcharcode)[\t\n\f\r ]*\(",
            ),
            // Go: `(file_get_contents|curl_init|wp_remote_get|fopen)\s*\(\s*['"]https?://`
            cloaking: re(
                r#"(file_get_contents|curl_init|wp_remote_get|fopen)[\t\n\f\r ]*\([\t\n\f\r ]*['"]https?://"#,
            ),
            // Go: `(display\s*:\s*none|left\s*:\s*-\d{3,}px|font-size\s*:\s*0[^.\d])[^<]{0,200}>[\s\S]{0,300}<a [^>]*href[^>]*>[^<]{0,100}(viagra|cialis|levitra|casino|payday|porn|replica|escort|gacor|togel|sbobet|bokep)`
            hidden_links: re(
                r"(display[\t\n\f\r ]*:[\t\n\f\r ]*none|left[\t\n\f\r ]*:[\t\n\f\r ]*-[0-9]{3,}px|font-size[\t\n\f\r ]*:[\t\n\f\r ]*0(?:[^.0-9]|(?-u:[\x80-\xFF])))(?:[^<]|(?-u:[\x80-\xFF])){0,200}>(?:(?s:.)|(?-u:[\x80-\xFF])){0,300}<a (?-u:[^>])*href(?-u:[^>])*>(?:[^<]|(?-u:[\x80-\xFF])){0,100}(viagra|cialis|levitra|casino|payday|porn|replica|escort|gacor|togel|sbobet|bokep)",
            ),
            // Go: `(slot gacor|judi online|\btogel\b|sbobet|situs slot|slot88|rtp slot|bokep)[\s\S]{1,1000}?(slot gacor|judi online|\btogel\b|sbobet|situs slot|slot88|rtp slot|bokep|maxwin)`
            gambling: re(
                r"(slot gacor|judi online|(?-u:\b)togel(?-u:\b)|sbobet|situs slot|slot88|rtp slot|bokep)(?:(?s:.)|(?-u:[\x80-\xFF])){1,1000}?(slot gacor|judi online|(?-u:\b)togel(?-u:\b)|sbobet|situs slot|slot88|rtp slot|bokep|maxwin)",
            ),
            // Go: `//\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}[:/]`
            ip_address: re(r"//[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}[:/]"),
            // Go: `(<script[^>]+src\s*=\s*|\.src\s*=\s*)["']?(https?:)?$`
            script_src: re(
                r#"(<script(?-u:[^>])+src[\t\n\f\r ]*=[\t\n\f\r ]*|\.src[\t\n\f\r ]*=[\t\n\f\r ]*)["']?(https?:)?$"#,
            ),
            // Go: `_0x[0-9a-f]{4,6}` (unchanged)
            obfuscator_name: re(r"_0x[0-9a-f]{4,6}"),
            // Go: `(?i)card[-_]?number|cc[-_]?(number|num)\b|\bcvv\b|\bcvc\b|card[-_]?cvc|exp(iry|iration)?[-_]?date`
            card_field: re(
                r"(?i)card[-_]?number|cc[-_]?(number|num)(?-u:\b)|(?-u:\b)cvv(?-u:\b)|(?-u:\b)cvc(?-u:\b)|card[-_]?cvc|exp(iry|iration)?[-_]?date",
            ),
            // Go: `(?i)new\s+image\s*\(|sendbeacon\s*\(|new\s+websocket\s*\(`
            exfiltration: re(
                r"(?i)new[\t\n\f\r ]+image[\t\n\f\r ]*\(|sendbeacon[\t\n\f\r ]*\(|new[\t\n\f\r ]+websocket[\t\n\f\r ]*\(",
            ),

            // Go: `(?i)\b(eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|base64_decode|gzinflate|gzuncompress|str_rot13|create_function|move_uploaded_file|file_put_contents|fsockopen|curl_exec|preg_replace_callback)\s*\(|\$_(GET|POST|REQUEST|COOKIE|FILES)\b|\$_SERVER\s*\[\s*['"]HTTP_|` + "`"
            dangerous_php: re(
                r#"(?i)(?-u:\b)(eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|base64_decode|gzinflate|gzuncompress|str_rot13|create_function|move_uploaded_file|file_put_contents|fsockopen|curl_exec|preg_replace_callback)[\t\n\f\r ]*\(|\$_(GET|POST|REQUEST|COOKIE|FILES)(?-u:\b)|\$_SERVER[\t\n\f\r ]*\[[\t\n\f\r ]*['"]HTTP_|`"#,
            ),
            // Go: `(?i)\b(eval|assert|base64_decode|gzinflate|gzuncompress|str_rot13|create_function)\s*\(|\$_(GET|POST|REQUEST|COOKIE|FILES)\b|\$_SERVER\s*\[\s*['"]HTTP_`
            web_input_or_obfuscation: re(
                r#"(?i)(?-u:\b)(eval|assert|base64_decode|gzinflate|gzuncompress|str_rot13|create_function)[\t\n\f\r ]*\(|\$_(GET|POST|REQUEST|COOKIE|FILES)(?-u:\b)|\$_SERVER[\t\n\f\r ]*\[[\t\n\f\r ]*['"]HTTP_"#,
            ),
            // Go: `^(\xef\xbb\xbf)?\s*<\?php\s+(exit|die)\s*(\(\s*(\d+|'[^']*'|"[^"$]*")?\s*\))?\s*(;|\?>)`
            exit_first: re(
                r#"^(\xef\xbb\xbf)?[\t\n\f\r ]*<\?php[\t\n\f\r ]+(exit|die)[\t\n\f\r ]*(\([\t\n\f\r ]*([0-9]+|'(?-u:[^'])*'|"(?-u:[^"$])*")?[\t\n\f\r ]*\))?[\t\n\f\r ]*(;|\?>)"#,
            ),
            // Go: `(?i)<\?php|<\?|\?>` (unchanged)
            php_tags: re(r"(?i)<\?php|<\?|\?>"),
            // Go: `\s+`
            whitespace: re(r"[\t\n\f\r ]+"),
            // Go: `(?i)^(` +
            //     `(exit|die)(\((\d*|'[^']*'|"[^"$]*")\))?;|` +
            //     `header\((\$_server\[['"]server_protocol['"]\]\.)?['"][^'"]*40[34][^'"]*['"](,(true|false))?(,40[34])?\);|` +
            //     `http_response_code\(40[34]\);|` +
            //     `defined\(['"]abspath['"]\)(\|\||or)(exit|die)(\(\))?;|` +
            //     `if\(!defined\(['"]abspath['"]\)\)\{?(exit|die)(\(\))?;\}?` +
            //     `)*$`
            guard_statements: re(concat!(
                r"(?i)^(",
                r#"(exit|die)(\(([0-9]*|'(?-u:[^'])*'|"(?-u:[^"$])*")\))?;|"#,
                r#"header\((\$_server\[['"]server_protocol['"]\]\.)?['"](?-u:[^'"])*40[34](?-u:[^'"])*['"](,(true|false))?(,40[34])?\);|"#,
                r"http_response_code\(40[34]\);|",
                r#"defined\(['"]abspath['"]\)(\|\||or)(exit|die)(\(\))?;|"#,
                r#"if\(!defined\(['"]abspath['"]\)\)\{?(exit|die)(\(\))?;\}?"#,
                r")*$",
            )),
            // Go: `class\s+__TwigTemplate_[0-9a-f]{16,}\s+extends\s+[\\\w]*Template\b`
            twig_class: re(
                r"class[\t\n\f\r ]+__TwigTemplate_[0-9a-f]{16,}[\t\n\f\r ]+extends[\t\n\f\r ]+[\\0-9A-Za-z_]*Template(?-u:\b)",
            ),
            // Go: `\$?[A-Za-z_][A-Za-z0-9_]*` (unchanged)
            words: re(r"\$?[A-Za-z_][A-Za-z0-9_]*"),
            // Go: `^[\s$\w\[\]()=>,;+\-.S]*$`
            allowed_chars: re(r"^[\t\n\f\r $0-9A-Za-z_\[\]()=>,;+\-.S]*$"),
            // Go: `(?m)^\s*class\s+\w+\s+extends\s+\\?Redux_\w+`
            redux_class: re(
                r"(?m)^[\t\n\f\r ]*class[\t\n\f\r ]+[0-9A-Za-z_]+[\t\n\f\r ]+extends[\t\n\f\r ]+\\?Redux_[0-9A-Za-z_]+",
            ),
            // Go: `(?is)<FilesMatch[^>]*php[^>]*>\s*(Order\s+allow,\s*deny\s+)?Deny\s+from\s+all`
            deny_php: re(
                r"(?is)<FilesMatch(?-u:[^>])*php(?-u:[^>])*>[\t\n\f\r ]*(Order[\t\n\f\r ]+allow,[\t\n\f\r ]*deny[\t\n\f\r ]+)?Deny[\t\n\f\r ]+from[\t\n\f\r ]+all",
            ),
            // Go: `(?i)<FilesMatch\s+"\^\(([^"]+)\)\$"`
            allow_list: re(r#"(?i)<FilesMatch[\t\n\f\r ]+"\^\(((?-u:[^"])+)\)\$""#),
            // Go: `[\w.-]+\.php`
            allowed_entry: re(r"[0-9A-Za-z_.-]+\.php"),

            // Go: `(?i)^(\xef\xbb\xbf)?\s*<\?(php\s|=)`
            php_at_start: re(r"(?i)^(\xef\xbb\xbf)?[\t\n\f\r ]*<\?(php[\t\n\f\r ]|=)"),
            // Go: `(?i)<\?php\s`
            php_anywhere: re(r"(?i)<\?php[\t\n\f\r ]"),
            // Go: `(?im)^\s*(AddHandler|SetHandler|AddType|ForceType)\s+["']?[^\s"']*(php|x-httpd)`
            enable_php: re(
                r#"(?im)^[\t\n\f\r ]*(AddHandler|SetHandler|AddType|ForceType)[\t\n\f\r ]+["']?(?-u:[^\t\n\f\r "'])*(php|x-httpd)"#,
            ),
            // Go: `(?i)^\s*<\?php\s+(exit|die)\b[^?]*\?>`
            guard_header: re(
                r"(?i)^[\t\n\f\r ]*<\?php[\t\n\f\r ]+(exit|die)(?-u:\b)(?-u:[^?])*\?>",
            ),

            // Go: `(?i)namespace\s+Deployer\b|use\s+(function\s+)?Deployer\\|\bDeployer\\\w|require[^;\n]*['"]recipe/`
            deployer_recipe: re(
                r#"(?i)namespace[\t\n\f\r ]+Deployer(?-u:\b)|use[\t\n\f\r ]+(function[\t\n\f\r ]+)?Deployer\\|(?-u:\b)Deployer\\[0-9A-Za-z_]|require(?-u:[^;\n])*['"]recipe/"#,
            ),

            // Go: `\$wp_version\s*=\s*['"]([^'"]+)['"]`
            wp_version: re(r#"\$wp_version[\t\n\f\r ]*=[\t\n\f\r ]*['"]((?-u:[^'"])+)['"]"#),
            // Go: `\$wp_local_package\s*=\s*['"]([^'"]+)['"]`
            wp_locale: re(r#"\$wp_local_package[\t\n\f\r ]*=[\t\n\f\r ]*['"]((?-u:[^'"])+)['"]"#),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Res;

    #[test]
    fn all_compile() {
        let _ = Res::new();
    }

    #[test]
    fn go_semantics() {
        let r = Res::new();
        // \s has no vertical tab in Go.
        assert!(!r.php_anywhere.is_match(b"<?php\x0b"));
        assert!(r.php_anywhere.is_match(b"<?PHP "));
        // \xef is U+00EF in Go, not the byte 0xEF.
        assert!(
            r.exit_first
                .is_match("\u{ef}\u{bb}\u{bf}<?php exit;".as_bytes())
        );
        assert!(!r.exit_first.is_match(b"\xef\xbb\xbf<?php exit;"));
        // Counted classes count characters: 150 two-byte characters fit in
        // [^<]{0,200}.
        let mut s = b"display:none".to_vec();
        s.extend("é".repeat(150).as_bytes());
        s.extend(b"><a href=x>casino");
        assert!(r.hidden_links.is_match(&s));
        // An invalid byte counts as one character.
        let mut s = b"display:none".to_vec();
        s.extend([0xffu8; 200]);
        s.extend(b"><a href=x>casino");
        assert!(r.hidden_links.is_match(&s));
        let mut s = b"display:none".to_vec();
        s.extend([0xffu8; 201]);
        s.extend(b"><a href=x>casino");
        assert!(!r.hidden_links.is_match(&s));
        // \b is ASCII: a non-ASCII letter is not a word character.
        assert!(r.ndsw.is_match("éndsw==".as_bytes()));
    }
}
