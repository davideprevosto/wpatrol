#!/bin/sh
# Runs inside the benchmark container (compose.yaml); started by run-go.sh.
#
#   bench.sh warmup        with network: saves the core checksums for the
#                          mirror and fills wpatrol's state (/state/seed)
#   bench.sh run           without network: the timed runs
#   bench.sh reset [cold]  before every run: a fresh copy of the state
#                          without the per-file caches; cold also drops the
#                          page cache
#
# Environment: BIN (default wpatrol), OUT (default /bench/results/go),
# CONFIGS, MODES (warm cold), RUNS (10).
set -eu

BIN=${BIN:-wpatrol}
OUT=${OUT:-/bench/results/go}
CONFIGS=${CONFIGS:-0-none a-malware b-core c-hot d-full}
MODES=${MODES:-warm cold}
RUNS=${RUNS:-10}
LOCALES="en_US it_IT"

wp_version() {
	sed -n "s/^\$wp_version = '\(.*\)';/\1/p" /corpus/fixtures/classic/wp-includes/version.php
}

scan() { # config
	"$BIN" --color never scan --config "/bench/configs/$1.yaml" --json
}

reset() { # [cold]
	rm -rf /state/run
	mkdir -p /state/run
	cp -a /state/seed/. /state/run/
	# Per-file result caches: with them a scan reads only changed files.
	rm -rf /state/run/content-cache /state/run/integrity-cache
	if [ "${1:-warm}" = cold ]; then
		sync
		echo 3 >/proc/sys/vm/drop_caches
	fi
}

warmup() {
	v=$(wp_version)
	rm -rf /state/seed /state/run /state/mirror
	mkdir -p /state/mirror /state/run
	for loc in $LOCALES; do
		curl -fsS "https://api.wordpress.org/core/checksums/1.0/?version=$v&locale=$loc" \
			-o "/state/mirror/core-checksums-$v-$loc.json"
	done
	# A full scan with network fills the caches of plugin-integrity
	# (official-sums) and outdated (wporg-info) in the state directory.
	set +e
	scan d-full >/state/warmup-d-full.json
	echo "warm-up scan with network: exit $?"
	set -e
	mv /state/run /state/seed
	rm -rf /state/seed/content-cache /state/seed/integrity-cache
	ls /state/seed /state/mirror
}

# start_mirror serves the saved core checksums as api.wordpress.org, over
# HTTPS on 127.0.0.1, with a certificate that only this run trusts.
start_mirror() {
	openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=api.wordpress.org \
		-addext subjectAltName=DNS:api.wordpress.org,DNS:downloads.wordpress.org \
		-keyout /tmp/mirror.key -out /tmp/mirror.pem 2>/dev/null
	grep -q api.wordpress.org /etc/hosts ||
		echo "127.0.0.1 api.wordpress.org downloads.wordpress.org" >>/etc/hosts
	python3 /bench/docker/mirror.py /state/mirror /tmp/mirror.pem /tmp/mirror.key &
	export SSL_CERT_FILE=/tmp/mirror.pem
	v=$(wp_version)
	n=0
	until curl -fsS --cacert /tmp/mirror.pem -o /dev/null \
		"https://api.wordpress.org/core/checksums/1.0/?version=$v&locale=en_US"; do
		n=$((n + 1))
		[ "$n" -lt 50 ] || {
			echo "checksum mirror did not start" >&2
			exit 1
		}
		sleep 0.1
	done
}

run() {
	[ -d /state/seed ] || {
		echo "no /state/seed: run the warm-up first" >&2
		exit 1
	}
	start_mirror
	mkdir -p "$OUT"
	{
		echo "kernel: $(uname -srm)"
		echo "cpus: $(nproc)"
		echo "memory: $(awk '/MemTotal/ {printf "%.1f GiB", $2 / 1048576}' /proc/meminfo)"
		echo "os: $(sed -n 's/^PRETTY_NAME="\(.*\)"/\1/p' /etc/os-release)"
		echo "hyperfine: $(hyperfine --version)"
		echo "binary: $("$BIN" version)"
	} >"$OUT/container.txt"

	if ! (sync && echo 3 >/proc/sys/vm/drop_caches) 2>"$OUT/cold-unavailable.txt"; then
		echo "cannot drop the page cache: cold runs skipped" | tee -a "$OUT/cold-unavailable.txt"
		MODES=warm
	else
		rm -f "$OUT/cold-unavailable.txt"
	fi

	# Reference findings: one run per configuration, with its exit code.
	for cfg in $CONFIGS; do
		reset
		set +e
		scan "$cfg" >"$OUT/findings-$cfg.json"
		echo "$?" >"$OUT/findings-$cfg.exit"
		set -e
		# Without checksums core-integrity does no work: the numbers would lie.
		if grep -q -e 'core checksums' -e 'checksum response' -e 'no checksums' "$OUT/findings-$cfg.json"; then
			echo "$cfg: core checksums not served by the mirror" >&2
			exit 1
		fi
	done

	for mode in $MODES; do
		for cfg in $CONFIGS; do
			echo "== $cfg, $mode"
			hyperfine -N --style basic --warmup 1 --runs "$RUNS" -i \
				--prepare "sh /bench/docker/bench.sh reset $mode" \
				--command-name "$cfg $mode" \
				--export-json "$OUT/$cfg-$mode.json" \
				"$BIN --color never scan --config /bench/configs/$cfg.yaml --json"
			# Peak memory and CPU time: GNU time, three runs.
			rm -f "$OUT/$cfg-$mode.time.txt"
			for _ in 1 2 3; do
				reset "$mode"
				/usr/bin/time -v -a -o "$OUT/$cfg-$mode.time.txt" \
					"$BIN" --color never scan --config "/bench/configs/$cfg.yaml" --json >/dev/null 2>&1 || true
			done
		done
	done
	python3 /bench/docker/summarize.py "$OUT" >"$OUT/summary.md"
	cat "$OUT/summary.md"
}

case ${1:-} in
warmup) warmup ;;
run) run ;;
reset) reset "${2:-warm}" ;;
*)
	echo "usage: bench.sh warmup|run|reset [cold]" >&2
	exit 2
	;;
esac
