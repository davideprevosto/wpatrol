# Rust prototype of the hot checks (issue #61)

A plain-Rust program that does the work of Go's `core-integrity`,
`uploads-php` and `content-malware` checks on the benchmark corpus and
reports the same findings, so that its speed can be compared with Go's
(ADR 0005). Throw-away code: no framework, no cache, no configuration.

```sh
sh rust/bench/proto/build.sh   # fmt, clippy -D warnings, tests, release build
sh rust/bench/compare.sh       # runs it on (a), (b), (c), diffs with Go's findings
```

`build.sh` builds in `rust:1.100.1-slim-trixie` (plus clippy and rustfmt) on
the Docker engine of the benchmark: linux/arm64, Debian trixie like the
bench image. Release profile: `lto = "fat"`, `codegen-units = 1`, target CPU
left at the default (Go does not tune either). `compare.sh` runs the binary
inside the bench container (`/bench/proto/target/release/wpatrol-proto`), on
the corpus volume, and writes its findings to `results/rust/`.

```
wpatrol-proto --root /corpus --checksums /state/mirror \
  --checks core-integrity,uploads-php,content-malware [--list FILE]
```

| configuration | `--checks` |
|---|---|
| (a) a-malware | `uploads-php,content-malware` |
| (b) b-core | `core-integrity` |
| (c) c-hot | `core-integrity,uploads-php,content-malware` |

Dependencies: `regex`, `md-5`, `walkdir`, `serde_json` (checksum files,
output), and `memchr` for substring search (Go's `bytes.Contains` and
`bytes.Index`; `regex` already depends on it). No `rayon`: Go does not scan
in parallel (below).

## Concurrency model: none, as in Go

The Go code runs everything on one goroutine:

- `internal/checks/checks.go:141` loops over the sites one after the other;
  `checks.go:143` loops over the checks of a site one after the other, in
  the order of `Default` (`checks.go:65-72`: core-integrity, uploads-php,
  content-malware), calling `c.Run(ctx, site)` (`checks.go:153`) and
  waiting for it.
- Within a check, files are walked with `filepath.WalkDir`, which calls the
  visitor synchronously: `content.go:174` (each file read with
  `readForScan`, `content.go:147`, and matched in place, `content.go:152-160`),
  `uploads.go:61`, `core.go:219`; core files are hashed one by one in
  `core.go:106-114`. Discovery is one `WalkDir` too
  (`internal/discovery/discovery.go:67`).
- The only goroutines in the Go code (`go func`, `sync.WaitGroup`) are in
  `internal/checks/outdated.go:83-87`, the `outdated` check, which none of
  (a), (b), (c) runs.

The prototype is single-threaded likewise: sites in web-root order, checks
in that order, files one by one in the walk order. The only parallelism Go
has is its runtime's: the garbage collector runs on other threads (that is
why Go's CPU time is a little above its wall time). Rust has no collector,
so there is nothing to reproduce.

## Same work

### File selection

| | Go | prototype |
|---|---|---|
| walk | `filepath.WalkDir`: entries sorted by name, links not followed, not even as root | `walkdir` with `sort_by_file_name`, `follow_links(false)`, `follow_root_links(false)` |
| content-malware roots | the content directory, plus `app config resources routes bootstrap vendor` under the project root when it is not the web root (`scanRoots`) | same |
| content-malware skips | `uploads`; directories named `cache wflogs upgrade upgrade-temp-backup node_modules .git updraft ai1wm-backups`; the security plugins directly under `plugins` | same lists |
| content-malware files | regular files whose lower-cased name has a PHP extension (`.php .phtml .pht .phar .phps .php3`-`.php8`), ends in `.js`/`.mjs`, or is `.htaccess` | same |
| per file | `d.Info()` (an lstat, size and cache key), then `readHeadTail`: whole file up to 2 MiB (read capped at 2 MiB), else first 256 KiB + `\n` + last 256 KiB | lstat (`DirEntry::metadata`), same read |
| uploads-php | `os.Stat` of `uploads` (absent: nothing to do), links resolved, every regular file; PHP files read up to 1 MiB + 1 (`benignPHP`), `.htaccess` read up to 64 KiB then up to 256 KiB + 1, other files 1,024 bytes | same, the same reads in the same order |
| core-integrity | every checksum entry not under `wp-content/`, MD5 of the whole file (`io.Copy`, 32 KiB buffer); then the walk of `wp-admin`, `wp-includes`, the core root and (other layouts) the web root for extra files | same; 32 KiB buffer |

The file selection of content-malware was checked file by file: Go's
per-file cache (`content-cache/*.gob`, written by one Go run of (a))
lists every file it read and the result; decoded and sorted, it is
identical to the prototype's `--list` output: 420,004 files, the same
result for each (two with a signature, the rest clean).

### Per-file work

content-malware, as Go (`signatures.go:220-302`): one read per file;
`.htaccess` files go through `malwareAllowList`; JavaScript through
`matchJSFile`, PHP through `matchPHPFile`. Each lower-cases the content once
(an emulation of Go's `bytes.ToLower`, below), then tries the signatures in
Go's order, each with its substring prefilter (every group must have one
literal present, searched one by one as `bytes.Contains` does) and, when the
prefilter passes, its regular expression or `scriptFromIP`; then the skimmer
test (`_0x` names counted on the raw content, at most 10) and, for
JavaScript, `appendedObfuscation`. The substring searchers and the regular
expressions are built once at start-up, as Go's package variables are.

`bytes.ToLower` emulation: ASCII content is lowered byte by byte (Go's fast
path); otherwise every rune is mapped with the simple lower-case mapping and
re-encoded, and every byte of an invalid UTF-8 sequence becomes U+FFFD
(`bytes.Map`). Rust's `char::to_lowercase` gives the full mapping; its first
character is the simple one (only U+0130 differs, and Go maps it to `i`).
Rust's Unicode tables are newer than Go's (Unicode 15.0): characters given a
lower case after 15.0 are lowered by Rust only. They are not ASCII, so no
prefilter literal and no pattern of these checks can see the difference.

uploads-php and core-integrity are line-by-line ports of `uploads.go`,
`phpcontent.go` and `core.go`, including the cases the corpus does not
exercise (known uploads files, Twig and Redux stubs, data-only files,
allow-list `.htaccess`, truncated copies, backups, Deployer recipes,
`.listing` files, caps at 25 findings).

## Regular expressions: Go RE2 to Rust `regex`

All of them are in `src/re.rs`, each under its Go original copied verbatim.
Both engines run on bytes (`regex::bytes`, Go's `Match([]byte)`), both with
leftmost-first semantics; Unicode mode stays on in Rust as it is in Go, so
that literals, `(?i)` case folding (Go folds `k` to the Kelvin sign and `s`
to `ſ` too, and so does Rust) and `\xNN` (the code point U+00NN, not a byte,
in both) mean the same. Only these constructs differ, and are rewritten:

| Go | Rust | why |
|---|---|---|
| `\s` | `[\t\n\f\r ]` | Go's `\s` is these five; Rust's ASCII `\s` also has `\v`, its Unicode `\s` much more |
| `\d` | `[0-9]` | Rust's `\d` is Unicode |
| `\w` | `[0-9A-Za-z_]` | Rust's `\w` is Unicode. Under `(?i)` both engines add the case variants (Kelvin sign, `ſ`) |
| `\b` | `(?-u:\b)` | Go's `\b` is ASCII; Rust's is Unicode |
| `[\\\w]` | `[\\0-9A-Za-z_]` | `\w` as above |
| `[\s$\w\[\]()=>,;+\-.S]` | `[\t\n\f\r $0-9A-Za-z_\[\]()=>,;+\-.S]` | `\s`, `\w` as above |
| `[^.\d]` | `(?:[^.0-9]\|(?-u:[\x80-\xFF]))` | one character, see below |
| `[^\s"']*` | `(?-u:[^\t\n\f\r "'])*` | unbounded, see below |
| `[^X]*`, `[^X]+` (X: `>`, `'`, `"`, `"$`, `'"`, `?`, `;\n`) | `(?-u:[^X])*`, `(?-u:[^X])+` | unbounded, see below |
| `[^<]{0,200}`, `[^<]{0,100}` | `(?:[^<]\|(?-u:[\x80-\xFF])){0,200}` | counted, see below |
| `[\s\S]{0,300}`, `[\s\S]{1,1000}?` | `(?:(?s:.)\|(?-u:[\x80-\xFF])){0,300}` and `{1,1000}?` | counted, see below |

Negated classes and `[\s\S]`: Go decodes the input as UTF-8 and matches a
class against one rune; a byte that does not start a valid sequence is one
rune (U+FFFD), which every negated class here accepts. Rust's Unicode
classes match valid UTF-8 only.

- Unbounded repetitions: every negated class here excludes only ASCII
  characters, which never occur inside a multi-byte character or an invalid
  sequence, and every match starts and ends on an ASCII character. So a
  span matches Go's `[^X]*` exactly when it holds no byte of X, which is
  what the byte class `(?-u:[^X])*` tests.
- Counted repetitions count characters. `(?:C|(?-u:[\x80-\xFF]))` matches a
  valid character of C or a single byte at or above 0x80. A span can then be
  cut into as few units as Go counts runes (Go's decoding) or more; with
  lower bounds of 0 or 1, as here, "some cut fits the bounds" is the same as
  "Go's count fits the bounds". `src/re.rs` tests it (150 two-byte
  characters fit in `{0,200}`, 200 invalid bytes fit, 201 do not).

`(?i)`, `(?m)`, `(?s)`, `^`, `$` (end of text without `(?m)`), `{n,m}`,
lazy `?` and the `\xef\xbb\xbf` sequences mean the same in both and are
unchanged. Regular expressions unchanged apart from the rules above:
`_0x[0-9a-f]{4,6}`, `(?i)<\?php|<\?|\?>`, `\$?[A-Za-z_][A-Za-z0-9_]*`.

The two largest translations (`{0,300}` and `{1,1000}` repetitions of a
Unicode class) need a larger compiled-size limit (`size_limit`, 256 MiB);
start-up with every expression compiled takes about 10 ms.

## Equality with Go

`sh rust/bench/compare.sh`, against `results/go/findings-*.json`
(site, check, path, severity, message, sorted; errors too):

```
a-malware: Go 10 findings, 0 errors; Rust 10 findings, 0 errors: identical
b-core: Go 5 findings, 0 errors; Rust 5 findings, 0 errors: identical
c-hot: Go 15 findings, 0 errors; Rust 15 findings, 0 errors: identical
```

## Sanity timings (not the benchmark)

One run per configuration in the bench container, warm page cache (one
untimed run of the same configuration just before), `/usr/bin/time`, on
2026-12-07. The benchmark proper (10 runs, warm and cold) is issue #62;
these only show the prototype works at a plausible speed.

| configuration | wall | user | sys | peak RSS | read from disk | Go baseline, wall median |
|---|---|---|---|---|---|---|
| (a) a-malware | 8.06 s | 6.05 s | 2.00 s | 10 MiB | 0 | 53.40 s |
| (b) b-core | 7.04 s | 5.73 s | 1.30 s | 8 MiB | 0 | 7.01 s |
| (c) c-hot | 34.55 s | 13.06 s | 21.46 s | 12 MiB | 6.6 GB | 74.37 s |

- (b) is as fast as Go: it is MD5 over the core files, and Go's `crypto/md5`
  has an arm64 assembly implementation (`md5block_arm64.s`) while the
  `md-5` crate is plain Rust on arm64 (its `asm` feature is x86 only).
- (c) is far slower than (a) + (b) here too, with the same signature as in
  Go's baseline: the time is system time spent reading 6.6 GB from the
  disk. The Go code does no extra work in (c): per site it runs exactly the
  checks of (a) and (b), sharing only the checksums kept in memory. So the
  gap is the page cache of the Docker VM not holding the files of both
  configurations between runs (RESULTS.md, "Reading the numbers"), not
  anything in either program. Run order matters as well: a first run of (b)
  right after (a) took 26.7 s (18.7 s system, 5 GB read).

## Deviations from Go, and why

- **No per-file cache.** Go's content-malware loads and saves a per-site
  cache (`cache.go`); the benchmark deletes it before every Go run, so Go
  reads every file, but still writes the cache (one gob file per site) and
  computes each file's key. The prototype reads every file, does the lstat
  Go needs for the key, and writes nothing. RESULTS.md already notes this
  favours Rust slightly.
- **Checksums from files, not HTTPS.** Go downloads the core checksums from
  the local mirror (two loopback HTTPS requests per run, `docker/mirror.py`);
  the prototype reads the same files the mirror serves
  (`/state/mirror/core-checksums-<version>-<locale>.json`), once per version
  and locale as Go caches them; a missing file is treated as the mirror's
  404 (an error), `"checksums": false` as no checksums (fallback to en_US).
- **Only the three checks.** No configuration file, no skip rules (the
  configuration chooses the checks with `--checks`), no `UseSites` of
  permissions and hardening (Go reads each `wp-config.php` once even when
  they are skipped), no categories, levels or ignore patterns, no events.
  All of this is in Go's `0-none` line: 7 ms.
- **Discovery** keeps only what the checks need: no owner (a stat), no
  platform or name, no warnings, no list of skipped paths.
- **Output**: only `findings` (severity, check, site, path, message) and
  `errors`, sorted; Go also prints the sites, checks and exclusions.
- **Reads**: `readHeadTail` reads into a buffer sized from the lstat (Rust's
  usual `read_to_end` with a capacity) where Go's `io.ReadAll` grows its
  buffer; the bytes read are the same.
- **Build** in `rust:1.100.1-slim-trixie` rather than in the bench image,
  which has no Rust toolchain: same Debian release, architecture and Docker
  engine; the binary runs in the bench container.
- `--list` (off in timed runs) adds one test of an `Option` per file read.
