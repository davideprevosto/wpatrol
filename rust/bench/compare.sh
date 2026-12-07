#!/bin/sh
# Compares the findings of the Rust prototype (proto/) with the reference
# findings of the Go binary (results/go/findings-<config>.json), for the
# configurations (a), (b) and (c) of the benchmark (ADR 0005, issue #61).
#
# Usage: sh rust/bench/compare.sh          (after sh rust/bench/proto/build.sh
#                                           and sh rust/bench/run-go.sh)
#        CONFIGS="b-core" sh rust/bench/compare.sh
#
# The prototype runs in the bench container on the corpus volume, with the
# core checksums saved by the warm-up (/state/mirror). Its findings are
# written to results/rust/findings-<config>.json. Findings are compared after
# sorting on what identifies them: site, check, path, severity and message
# (the message carries the signature). The errors (checks that could not
# run) are compared too. Exit status 1 when anything differs.
set -eu
cd "$(dirname "$0")"
COMPOSE="docker compose -f docker/compose.yaml"
CONFIGS=${CONFIGS:-a-malware b-core c-hot}

if [ ! -x proto/target/release/wpatrol-proto ]; then
	echo "No prototype: run sh rust/bench/proto/build.sh first" >&2
	exit 1
fi
mkdir -p results/rust

# shellcheck disable=SC2016 # expanded by the container's shell
$COMPOSE run --rm -T -e CONFIGS="$CONFIGS" bench sh -c '
	set -eu
	status=0
	for cfg in $CONFIGS; do
		case $cfg in
		a-malware) checks=uploads-php,content-malware ;;
		b-core) checks=core-integrity ;;
		c-hot) checks=core-integrity,uploads-php,content-malware ;;
		*) echo "unknown configuration $cfg" >&2; exit 2 ;;
		esac
		set +e
		/bench/proto/target/release/wpatrol-proto --root /corpus \
			--checksums /state/mirror --checks "$checks" \
			>"/bench/results/rust/findings-$cfg.json"
		echo "$?" >"/bench/results/rust/findings-$cfg.exit"
		set -e
		python3 -I - "/bench/results/go/findings-$cfg.json" "/bench/results/rust/findings-$cfg.json" "$cfg" <<"EOF" || status=1
import json, sys

go, rust, cfg = sys.argv[1:4]

def load(path):
    rep = json.load(open(path))
    fs = sorted(
        (f["site"], f["check"], f["path"], f["severity"], f["message"])
        for f in rep.get("findings") or []
    )
    errs = sorted(
        (e.get("site", ""), e["check"], e["message"]) for e in rep.get("errors") or []
    )
    return fs, errs

gf, ge = load(go)
rf, re_ = load(rust)
only_go = sorted(set(gf) - set(rf))
only_rust = sorted(set(rf) - set(gf))
dup = len(gf) != len(set(gf)) or len(rf) != len(set(rf))
same = gf == rf and ge == re_
print("%s: Go %d findings, %d errors; Rust %d findings, %d errors: %s"
      % (cfg, len(gf), len(ge), len(rf), len(re_), "identical" if same else "DIFFERENT"))
for f in only_go:
    print("  only Go:  ", f)
for f in only_rust:
    print("  only Rust:", f)
if dup and gf != rf:
    print("  the lists differ in duplicated findings")
if ge != re_:
    print("  errors, Go:  ", ge)
    print("  errors, Rust:", re_)
sys.exit(0 if same else 1)
EOF
	done
	exit $status
'
