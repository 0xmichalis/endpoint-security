#!/usr/bin/env bash
set -euo pipefail
umask 077
root="$(cd "$(dirname "$0")/.." && pwd)"
BUMBLEBEE=$(command -v bumblebee)
export BUMBLEBEE

# Give this run its own project and credentials, even in a configured checkout.
project=$(openssl rand -hex 8)
export COMPOSE_PROJECT_NAME="endpoint-poc-test-$project"
export COMPOSE_FILE="$root/compose.yaml:$root/tests/compose.yaml" COMPOSE_DISABLE_ENV_FILE=1
unset COMPOSE_ENV_FILES
tmp=$(mktemp -d)
cleanup() {
  rm -rf -- "${tmp:?}"
}
trap cleanup EXIT
(cd "$tmp" && bash "$root/config/init-env.sh")
TEST_DEVICE_ID=$(cd "$tmp" && python3 "$root/config/device.py" issue)
export TEST_DEVICE_ID TEST_VERIFIERS="$tmp/.endpoint-devices/verifiers"
set -a
# shellcheck source=/dev/null
source "$tmp/.env"
set +a
trap 'docker compose down --volumes --rmi local || { cleanup; exit 1; }; cleanup' EXIT
docker compose up --detach --build --wait --wait-timeout 300
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt "$tmp/root.crt"
export SSL_CERT_FILE="$tmp/root.crt"
port=$(docker compose port collector 443)
export COLLECTOR="https://localhost:${port##*:}"
python3 "$root/tests/e2e.py"
collector=$(docker compose ps --quiet collector)
docker compose stop --timeout 5 collector
test "$(docker inspect --format '{{.State.ExitCode}}' "$collector")" = 0
