#!/usr/bin/env bash
# Install only the reviewed Linux x86_64 release assets into a fresh directory.
set -euo pipefail
umask 077
[[ $(uname -sm) == 'Linux x86_64' ]]
dest=${1:?supply a new tools directory}
mkdir "$dest"
work=$(mktemp -d)
trap 'rm -rf -- "${work:?}"' EXIT

download() {
    local asset=$1 hash=$2
    curl --proto '=https' --proto-redir '=https' --silent --fail --location --max-time 150 \
        --retry 2 --retry-max-time 180 "https://github.com/$asset" --output "$work/asset"
    printf '%s  %s\n' "$hash" "$work/asset" | sha256sum --check --status
}

download gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz \
    551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
tar -xOzf "$work/asset" gitleaks > "$dest/gitleaks"

download astral-sh/ruff/releases/download/0.17.8/ruff-x86_64-unknown-linux-gnu.tar.gz \
    eb8f0373b712c82e328f85665d1db98ca3442c7e3a7bf6ba64bc9cbaaf94d5d5
tar -xOzf "$work/asset" ruff-x86_64-unknown-linux-gnu/ruff > "$dest/ruff"

download aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz \
    c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
tar -xOzf "$work/asset" trivy > "$dest/trivy"

download sigstore/cosign/releases/download/v3.1.7/cosign-linux-amd64 \
    51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe
mv "$work/asset" "$dest/cosign"
chmod 700 "$dest/gitleaks" "$dest/ruff" "$dest/trivy" "$dest/cosign"
