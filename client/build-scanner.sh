#!/usr/bin/env bash
# Install and test the same module and Go standard library on clients and in CI.
set -euo pipefail
umask 077
export GOBIN=${1:?supply an absolute binary directory}
[[ $GOBIN = /* ]] || exit 1
export GOTOOLCHAIN=go1.27.5
if ! go install github.com/perplexityai/bumblebee/cmd/bumblebee@v0.2.1 2>/dev/null; then
    echo "Could not build Bumblebee. Check Go toolchain and module access." >&2
    exit 1
fi
"$GOBIN/bumblebee" selftest
