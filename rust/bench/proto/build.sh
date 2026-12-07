#!/bin/sh
# Builds the prototype for the benchmark container: linux, the native
# architecture of the Docker engine, Debian trixie (the glibc of the bench
# image), release profile of Cargo.toml (lto = "fat", codegen-units = 1,
# default target CPU). Checks first: rustfmt, clippy -D warnings, the tests.
#
# Usage: sh rust/bench/proto/build.sh
# Result: rust/bench/proto/target/release/wpatrol-proto, seen as
# /bench/proto/target/release/wpatrol-proto inside the bench container.
set -eu
cd "$(dirname "$0")"

# The toolchain image, pinned; clippy and rustfmt are not in the slim image.
RUST_IMAGE=rust:1.100.1-slim-trixie
docker build -q -t wpatrol-proto-build - >/dev/null <<EOF
FROM $RUST_IMAGE
RUN rustup component add clippy rustfmt
EOF

docker run --rm \
	-v "$PWD":/src \
	-v wpatrol-bench_cargo:/usr/local/cargo/registry \
	-w /src \
	wpatrol-proto-build sh -c '
		set -e
		rustc --version
		cargo fmt --check
		cargo clippy --release --all-targets -- -D warnings
		cargo test --release
		cargo build --release
	'
