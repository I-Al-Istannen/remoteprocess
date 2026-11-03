#!/usr/bin/env bash
# Run the Linux test suite in a Docker container (e.g. from macOS).
#
# Usage: scripts/test-linux.sh [extra cargo test args...]
#
# The source tree is mounted read-only; build artifacts and the cargo registry
# are cached in named docker volumes so repeated runs are fast.
set -euo pipefail

cd "$(dirname "$0")/.."

IMAGE="${IMAGE:-rust:1}"

exec docker run --rm \
    --cap-add SYS_PTRACE \
    --security-opt seccomp=unconfined \
    -v "$PWD":/src:ro \
    -v remoteprocess-target:/target \
    -v remoteprocess-cargo-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target \
    -w /src \
    "$IMAGE" \
    bash -c 'apt-get update -qq && apt-get install -y -qq libunwind-dev liblzma-dev >/dev/null && cargo test --features unwind "$@"' \
    bash "$@"
