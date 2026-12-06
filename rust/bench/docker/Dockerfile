# Benchmark container (ADR 0005): Debian stable slim, native architecture of
# the host, the Go binary built by `make build-linux`, hyperfine and GNU time.
# Build it from anywhere in the repository:
#   docker compose -f rust/bench/docker/compose.yaml build

# Go version required by go.mod.
FROM golang:1.26-trixie AS go
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY Makefile ./
COPY cmd ./cmd
COPY internal ./internal
# make build-linux builds both Linux architectures; the one of this machine
# is kept. VERSION is not a release, so wpatrol never checks for updates.
ARG TARGETARCH
RUN make build-linux VERSION=bench COMMIT=none \
	&& cp "bin/wpatrol-linux-${TARGETARCH:-$(go env GOARCH)}" /wpatrol

FROM debian:trixie-slim
RUN apt-get update \
	&& apt-get install -y --no-install-recommends \
		hyperfine time ca-certificates curl openssl python3 \
	&& rm -rf /var/lib/apt/lists/*
COPY --from=go /wpatrol /usr/local/bin/wpatrol
CMD ["wpatrol", "version"]
