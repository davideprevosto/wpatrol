#!/bin/sh
# Measures the Go binary on the benchmark corpus (ADR 0005).
#
# Usage: sh rust/bench/run-go.sh        (after sh rust/bench/corpus.sh)
#
# 1. builds the container (docker/compose.yaml) if needed;
# 2. copies the corpus into the "corpus" volume when it changed (RELOAD=1
#    forces it);
# 3. warm-up with network: core checksums saved for a local mirror, the
#    state of wpatrol filled (docker/bench.sh warmup);
# 4. the timed runs without network, warm and cold page cache
#    (docker/bench.sh run).
# Results: rust/bench/results/go/ (hyperfine JSON, GNU time output,
# reference findings, summary.md, machine.txt).
# RUNS, CONFIGS and MODES are passed to docker/bench.sh for shorter runs.
set -eu

# On macOS the runs take more than an hour: the host must not sleep, or the
# Docker VM stops and the times include the sleep.
if [ -z "${BENCH_AWAKE:-}" ] && command -v caffeinate >/dev/null 2>&1; then
	exec caffeinate -ims env BENCH_AWAKE=1 sh "$0" "$@"
fi

cd "$(dirname "$0")/../.."
COMPOSE="docker compose -f rust/bench/docker/compose.yaml"
OUT=rust/bench/results/go

if [ ! -s rust/bench/corpus/STATS ]; then
	echo "No corpus: run sh rust/bench/corpus.sh first" >&2
	exit 1
fi

$COMPOSE build

# The corpus is identified by its statistics (the build is deterministic).
# shellcheck disable=SC2016 # expanded by the container's shell
$COMPOSE run --rm -T -e RELOAD="${RELOAD:-0}" loader sh -c '
	if [ "$RELOAD" = 1 ] || ! cmp -s /src/STATS /corpus/STATS; then
		echo "Copying the corpus into the volume"
		find /corpus -mindepth 1 -delete
		cp -a /src/. /corpus/
	fi'

mkdir -p "$OUT"
{
	echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
	echo "host: $(uname -sm), $(sysctl -n machdep.cpu.brand_string 2>/dev/null ||
		sed -n 's/^model name[[:space:]]*: //p' /proc/cpuinfo | head -n 1)"
	echo "host cores: $(sysctl -n hw.ncpu 2>/dev/null || nproc)"
	echo "docker: $(docker version --format '{{.Server.Version}} ({{.Server.Os}}/{{.Server.Arch}})')"
	echo "docker engine: $(docker info --format '{{.OperatingSystem}}, kernel {{.KernelVersion}}, {{.NCPU}} CPUs, {{.MemTotal}} bytes')"
	echo "corpus:"
	sed 's/^/  /' rust/bench/corpus/STATS
} >"$OUT/machine.txt"

$COMPOSE run --rm -T warmup sh /bench/docker/bench.sh warmup
$COMPOSE run --rm -T \
	-e RUNS="${RUNS:-10}" \
	-e CONFIGS="${CONFIGS:-0-none a-malware b-core c-hot d-full}" \
	-e MODES="${MODES:-warm cold}" \
	bench sh /bench/docker/bench.sh run
