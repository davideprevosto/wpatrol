# Benchmark: Go against Rust on the hot checks

ADR 0005 decides whether the port goes on. This file holds the numbers:
first the Go baseline (issue #60), then the Rust prototype (#61) and the
report (#62).

## How to reproduce

From the repository root, on the machine to measure:

```sh
sh rust/bench/corpus.sh                                   # the corpus, rust/bench/corpus/
docker compose -f rust/bench/docker/compose.yaml build    # the container
sh rust/bench/run-go.sh                                   # the Go numbers, rust/bench/results/go/
```

`RUNS=3 CONFIGS="a-malware" MODES=warm sh rust/bench/run-go.sh` makes a
short run while trying things; the committed results are full runs.

### Corpus (`corpus.sh`)

- the 6 sites of `dev/fixtures.sh`, all layouts, one compromised (`hacked`);
- 44 more sites in `home/userNN/public_html`, classic layout, every fourth
  one with the Italian package; each gets about half of the 15 most
  installed plugins of wordpress.org, a different mix per site;
- an inert backdoor in a plugin of `user07` and an inert injected script in
  a plugin of `user23`, for content-malware;
- in `user01`, an uploads tree of 5,000 media files (slices of the
  WordPress package behind an image or PDF header, so they look like media
  data and the tree is the same at every build) with 5 planted files: a
  PHP web shell, PHP disguised as `.ico`, a `.php.jpg`, an `.htaccess` that
  runs `.jpg` as PHP, a GIF/PHP polyglot. All inert text.

Downloads are cached in `dev/.cache`. Plugin versions are pinned in
`corpus.sh`; the WordPress release is the one `dev/fixtures.sh` cached.
The corpus is git-ignored and never committed.

### Container (`docker/`)

- `Dockerfile`: Debian stable slim (trixie), native architecture; the Go
  binary is built in a `golang:1.26` stage by `make build-linux` (Go is not
  needed on the host) and the binary of the machine's architecture is
  copied in; `hyperfine` and GNU `time` from Debian.
- `compose.yaml`: the corpus is in a Docker volume mounted read-only, so it
  is read from the Linux file system of the Docker VM, not through the
  host's file sharing; `run-go.sh` copies it there when it changes.
- `bench.sh`: the warm-up and the timed runs, inside the container.

### Checks run by each configuration (`configs/`)

wpatrol cannot select checks on the command line. The configuration's
`skip` (`internal/checks/skip.go`) excludes a check on sites matched by
name or by a path above their web root: every configuration excludes the
checks it does not measure with `sites: [/corpus]`, which matches all 50
sites. So each configuration runs exactly these checks:

| configuration | checks run |
|---|---|
| `0-none` (added) | none: start-up, configuration, discovery of the 50 sites, JSON output. The fixed cost under every other line |
| `a-malware` (a) | `content-malware` (signatures.go, phpcontent.go), `uploads-php` (uploads.go) |
| `b-core` (b) | `core-integrity` (core.go) |
| `c-hot` (c) | `core-integrity`, `content-malware`, `uploads-php` |
| `d-full` (d) | every check of `wpatrol scan`: the three above, `plugin-integrity`, `outdated`, `sensitive-files`, `permissions`, `hardening`, `admin-users`, `database`, `db-health` (no Wordfence key: no `vulnerabilities`; `http` is off by default) |

What runs in every configuration besides its checks: discovery, and the
per-run preparation of `permissions` and `hardening` (`UseSites`, which
reads each `wp-config.php` once), which happens even when they are
excluded. All configurations use `level: max` and `--json`.

### Runs

- Without network (`network_mode: none`).
- **Core checksums.** `core-integrity` downloads the official checksums at
  every run and keeps them only in memory (`internal/checks/core.go`; the
  cache of `internal/checks/cache.go` is the per-file cache of
  content-malware, not the checksums). The warm-up therefore saves them
  with `curl`, and during the timed runs `docker/mirror.py` serves them as
  `api.wordpress.org` over HTTPS on 127.0.0.1 (a certificate made for the
  run, trusted through `SSL_CERT_FILE`). Each run makes two loopback
  requests (en_US, it_IT) instead of two Internet requests.
- **Warm-up with network** (`bench.sh warmup`): a full scan fills the
  state directory with what `plugin-integrity` (`official-sums`) and
  `outdated` (`wporg-info`) download, so that `d-full` runs offline too.
- **Before every run** (hyperfine `--prepare`), the state directory is a
  fresh copy of the warm-up's, without the per-file caches
  (`content-cache`, `integrity-cache`): with them a scan only reads files
  that changed, and nothing would be measured. Every run is therefore a
  first scan, which also writes the per-file cache of content-malware.
- **Cold**: `--prepare` also runs `sync; echo 3 > /proc/sys/vm/drop_caches`
  (privileged container).
- `hyperfine -N --warmup 1 --runs 10 -i` (`-i`: wpatrol exits 1 when it
  reports findings), then three runs under `/usr/bin/time -v` for the peak
  RSS.
- The reference findings (`results/go/findings-*.json`) come from one more
  run of each configuration, warm.

## Go baseline

Measured on 2026-12-06 by `sh rust/bench/run-go.sh` (full run, 10 runs per
line). Raw data in `results/go/`: hyperfine JSON (`<config>-<cache>.json`),
GNU time output (`<config>-<cache>.time.txt`), reference findings
(`findings-<config>.json` and their exit codes), `summary.md`,
`machine.txt`, `container.txt`.

### Machine

| | |
|---|---|
| host | Apple M4, 10 cores, macOS (Darwin arm64), on AC power, kept awake with `caffeinate` |
| Docker | 29.8.2, engine **OrbStack** (not Docker Desktop), Linux 7.2.12-orbstack aarch64, 10 CPUs, 15.7 GiB |
| container | Debian GNU/Linux 13 (trixie) slim, linux/arm64, hyperfine 1.19.0, GNU time |
| binary | wpatrol, Go code of `feature/rust` (last Go change 71371f5), go1.26.11, `make build-linux` (`CGO_ENABLED=0 -trimpath -s -w`), linux/arm64 |

Other containers of the host were running, idle (four, about 0.4% CPU and
0.9 GB of memory together).

### Corpus

| | |
|---|---|
| sites | 50 (6 of `dev/fixtures.sh`, 44 copies) |
| WordPress | 7.1.5, en_US and it_IT packages |
| files | 701,094 |
| PHP files | 455,113 |
| JavaScript files (`.js`, `.mjs`) | 73,745 |
| uploads tree (user01) | 5,006 files (5,000 media, 5 planted, `index.php`) |
| size | 13,403 MiB |

Plugins (the 15 most installed of wordpress.org on 2026-12-06, version of
that day): elementor 4.4.2, wordpress-seo 29.0, contact-form-7 6.2.6,
classic-editor 1.7.0, litespeed-cache 7.9.4, woocommerce 11.3.1,
google-site-kit 1.193.0, akismet 5.7.2, wpforms-lite 2.0.5.3, wordfence
9.2.0, all-in-one-wp-migration 7.114, wp-mail-smtp 4.10.5, seo-by-rank-math
1.0.283, updraftplus 1.26.16, duplicate-post 4.7.

### Times and memory

Wall: median of 10 hyperfine runs (min-max). CPU: mean user + system of
the same runs. Peak RSS: median of 3 runs under `/usr/bin/time -v`. Read
from disk: mean "File system inputs" of the same 3 runs (512-byte blocks),
what came from the disk and not from the page cache.

| configuration | cache | wall, median (min-max) | CPU user+sys | peak RSS | read from disk per run |
|---|---|---|---|---|---|
| 0-none | warm | 7.3 ms (5.8-11.4 ms) | 6.7 ms | 18 MiB | 0 |
| (a) a-malware | warm | **53.40 s** (51.55-59.91 s) | 58.20 s | 38 MiB | 4.8 GB |
| (b) b-core | warm | **7.01 s** (6.91-12.66 s) | 8.64 s | 35 MiB | 0 |
| (c) c-hot | warm | **74.37 s** (71.65-89.79 s) | 83.00 s | 40 MiB | 9.8 GB |
| (d) d-full | warm | 95.94 s (94.57-98.17 s) | 103.05 s | 60 MiB | 10.3 GB |
| 0-none | cold | 13.0 ms (9.9-19.5 ms) | 13.6 ms | 17 MiB | 0 |
| (a) a-malware | cold | 52.46 s (51.93-53.17 s) | 56.14 s | 36 MiB | 5.3 GB |
| (b) b-core | cold | 7.91 s (7.70-9.30 s) | 9.25 s | 31 MiB | 5.1 GB |
| (c) c-hot | cold | 88.44 s (87.11-90.19 s) | 94.47 s | 40 MiB | 10.4 GB |
| (d) d-full | cold | 97.24 s (96.12-98.27 s) | 105.17 s | 56 MiB | 10.8 GB |

### Reference findings

Exit code 1 (findings reported) for (a)-(d), 0 for 0-none.

| configuration | findings | by check | errors |
|---|---|---|---|
| 0-none | 0 | - | - |
| (a) a-malware | 10 | content-malware 2, uploads-php 8 | - |
| (b) b-core | 5 | core-integrity 5 | - |
| (c) c-hot | 15 | content-malware 2, core-integrity 5, uploads-php 8 | - |
| (d) d-full | 167 | content-malware 2, core-integrity 5, hardening 49, permissions 102, plugin-integrity 1, uploads-php 8 | admin-users, database, db-health: 50 each (the fixtures have no database) |

Every planted file is found: the 5 changes of `hacked` to the core, the
backdoor in user07's plugin and the script in user23's, the 3 planted
files of `hacked/wp-content/uploads` and the 5 of user01's uploads tree.
The offline full scan (d) gives exactly the findings and errors of the
warm-up scan made with network.

### Reading the numbers

- **Go is CPU-bound and single-threaded here.** Checks run one site after
  the other; user time is close to wall time in every configuration. (a)
  spends about 51 s of user time matching signatures over the PHP and
  JavaScript files; (b) about 7 s hashing core files.
- **"Warm" is not fully warm on this engine.** With the page cache kept,
  (b) reads nothing from the disk, but (a), (c) and (d) read 5-10 GB per
  run: the files the content checks read (about 5 GB) do not stay in the
  page cache of the OrbStack VM between runs, although the VM reported
  about 10 GB free during the runs (OrbStack returns memory to macOS; the
  exact cause was not established). The VM's disk is a file on the Mac,
  so these reads are probably served by macOS's own cache, which is why
  cold and warm differ little: cold drops only the Linux page cache, not
  the host's. For Go this hardly matters (it is CPU-bound), but a faster
  Rust prototype could become bound by these reads, which would understate
  its warm-cache gain. The Rust runs (#61) use the same container and
  engine, so the comparison stays like for like; a true warm-cache figure
  would need a Linux host or a Docker engine that keeps the page cache.
- (c) is slower than (a) + (b) warm (74 s against 60 s), with more system
  time (22 s against 7 s): with content and core files both read, more of
  the working set comes from the disk at each run.
- The first run of (b) warm took 12.7 s against about 7 s for the other
  nine; the median is not affected.
- Every run is a first scan: the per-file caches are removed before each
  run, and content-malware writes its cache (one file per site) during the
  run. The Rust prototype does not need to write it; the cost is small but
  favours Rust slightly.

### Deviations from the issue

- **Docker engine**: the host runs OrbStack, not Docker Desktop.
  `--privileged` with `echo 3 > /proc/sys/vm/drop_caches` works, so cold
  runs exist; see above for what "cold" and "warm" mean on this engine.
- **Core checksums are not cached by wpatrol** (step 3 of the issue
  assumes a cache): `core-integrity` keeps them in memory only. The timed
  runs get them from the local mirror described above, so the network does
  not count and `--network none` holds.
- **State reset before every run** (not in the issue): without it the
  per-file cache of content-malware makes every run after the first read
  almost nothing.
- **Configuration `0-none` added**: the fixed cost (start-up, discovery of
  50 sites, JSON output), 7 ms, to subtract from the other lines.
- Peak RSS from 3 runs per line under `/usr/bin/time -v`, not 10.
- The Go binary is built inside the image by `make build-linux` (Go is not
  installed on the host), with `VERSION=bench`.
- A first full run was discarded: the Mac went to sleep during (c) and
  stopped the VM. `run-go.sh` now runs under `caffeinate` on macOS.

## Rust prototype (issue #61)

`proto/` holds the prototype, `proto/README.md` how it reproduces Go's
work (concurrency, file selection, per-file work, the translation of every
regular expression) and its deviations. `sh rust/bench/proto/build.sh`
builds it; `sh rust/bench/compare.sh` runs it on (a), (b), (c) and compares
its findings with Go's (`results/rust/findings-*.json` against
`results/go/findings-*.json`):

```
a-malware: Go 10 findings, 0 errors; Rust 10 findings, 0 errors: identical
b-core: Go 5 findings, 0 errors; Rust 5 findings, 0 errors: identical
c-hot: Go 15 findings, 0 errors; Rust 15 findings, 0 errors: identical
```

The files content-malware reads were also compared one by one with the
per-file cache Go writes: the same 420,004 files, the same result for each.

Go runs the hot checks on one goroutine (sites, checks and files one after
the other); so does the prototype. The timed comparison is issue #62; the
single sanity runs are in `proto/README.md`.
