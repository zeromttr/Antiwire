#!/usr/bin/env bash
# Builds the release daemon for Linux on the runner's architecture, against an old glibc.
#
#   scripts/build-linux-daemon.sh        (from the repository root; release.yml, packages.yml)
#
# A binary runs on the glibc it was built against and on every newer one, so the build
# happens in a container of the oldest distribution the packages support, not on the runner.
# Ubuntu 22.04 LTS has glibc 2.35, which covers Ubuntu 22.04+, Debian 12+, Fedora, Arch,
# and RHEL 10+.
# The toolchain is the one the workflow installed on the runner, so the version is written
# once. Leaves src/antiwire-rs/target/release/antiwire-daemon, and fails if it needs a newer
# glibc than GLIBC_MAX.
set -euo pipefail

IMAGE=ubuntu:22.04
GLIBC_MAX=2.35
RUST_VERSION="$(rustc --version | awk '{print $2}')"
BUILDER_IMAGE="antiwire-daemon-builder:ubuntu-22.04-rust-${RUST_VERSION}"
DAEMON=src/antiwire-rs/target/release/antiwire-daemon

# Build a small toolchain image so Docker caches the apt and rustup layers across runs.
# build-essential supplies gcc/g++/make for C sources crates compile (SQLite, ring).
docker build \
  --build-arg IMAGE="$IMAGE" \
  --build-arg RUST_VERSION="$RUST_VERSION" \
  -t "$BUILDER_IMAGE" - <<'EOF'
ARG IMAGE
FROM ${IMAGE}
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && \
    apt-get install -y --no-install-recommends build-essential ca-certificates curl && \
    rm -rf /var/lib/apt/lists/*
ARG RUST_VERSION
RUN curl --proto "=https" --tlsv1.2 --fail --silent --show-error https://sh.rustup.rs | \
    sh -s -- -y --profile minimal --default-toolchain "${RUST_VERSION}"
ENV PATH="/root/.cargo/bin:${PATH}"
EOF

# The key is compiled into the daemon; `-e NAME` passes it only when the caller set it.
docker run --rm \
  -e ANTIWIRE_UPDATE_PUBLIC_KEY \
  -e RUST_BACKTRACE=1 \
  -e OWNER="$(id -u):$(id -g)" \
  -v "$PWD:/repo" \
  -w /repo/src/antiwire-rs \
  "$BUILDER_IMAGE" bash -euo pipefail -c '
    # The container builds as root; hand target/ back to the runner user whatever happens.
    trap "if [ -e /repo/src/antiwire-rs/target ]; then chown -R \"$OWNER\" /repo/src/antiwire-rs/target; fi" EXIT
    cargo build --release -p antiwire-daemon
  '

NEEDS="$(objdump -T "$DAEMON" | grep -o 'GLIBC_[0-9.]*' | sed 's/^GLIBC_//' | sort -u -V | tail -n 1)"
if [ "$(printf '%s\n' "$NEEDS" "$GLIBC_MAX" | sort -V | tail -n 1)" != "$GLIBC_MAX" ]; then
  echo "error: $DAEMON needs glibc $NEEDS, newer than the $GLIBC_MAX the packages promise" >&2
  exit 1
fi
echo "antiwire-daemon needs glibc $NEEDS (limit $GLIBC_MAX)"
