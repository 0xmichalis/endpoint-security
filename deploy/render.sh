#!/usr/bin/env bash
# Resolve the same immutable collector reference on both release paths.
set -euo pipefail
cd "$(dirname "$0")"
image=${ENDPOINT_COLLECTOR_IMAGE:-}
[[ $image =~ ^[a-z0-9][a-z0-9./:_-]*@sha256:[0-9a-f]{64}$ ]] || {
    echo 'Set ENDPOINT_COLLECTOR_IMAGE to a repository and SHA-256 digest' >&2
    exit 1
}
case "${1:-}" in
    compose) env -u COMPOSE_PROJECT_NAME docker compose --env-file /dev/null --file compose.yaml config ;;
    kubernetes) kubectl kustomize . | sed "s|image: ENDPOINT_COLLECTOR_IMAGE$|image: $image|" ;;
    *) echo 'Choose compose or kubernetes' >&2; exit 1 ;;
esac
