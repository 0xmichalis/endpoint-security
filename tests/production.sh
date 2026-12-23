#!/usr/bin/env bash
# Real services, isolated TLS, throwaway state. No production service access.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
work=$(mktemp -d)
export ENDPOINT_RUNTIME_DIR="$work/runtime"
project="endpoint-release-test-$(openssl rand -hex 8)"
export COMPOSE_PROJECT_NAME="$project" COMPOSE_DISABLE_ENV_FILE=1
unset COMPOSE_ENV_FILES
export TEST_COLLECTOR_IMAGE="$project-collector"
compose=(docker compose --env-file /dev/null -p "$project" -f deploy/compose.yaml -f tests/production.yaml)
cleanup() {
    local status=0
    if [[ -f $work/started ]]; then
        "${compose[@]}" down --volumes || status=1
    fi
    if docker image inspect "$TEST_COLLECTOR_IMAGE" >/dev/null 2>&1; then
        docker image rm "$TEST_COLLECTOR_IMAGE" >/dev/null || status=1
    fi
    rm -rf -- "${work:?}"
    return "$status"
}
trap cleanup EXIT
docker buildx build --load --platform linux/amd64 --metadata-file "$work/build.json" \
    --tag "$TEST_COLLECTOR_IMAGE" collector
digest=$(jq -er '."containerimage.digest"' "$work/build.json") || {
    echo "Buildx did not return an image digest" >&2
    exit 1
}
export ENDPOINT_COLLECTOR_IMAGE="$TEST_COLLECTOR_IMAGE@$digest"
if ENDPOINT_COLLECTOR_IMAGE="$TEST_COLLECTOR_IMAGE:latest" bash deploy/render.sh compose >/dev/null 2>&1; then
    echo "A mutable image tag was accepted" >&2
    exit 1
fi
printf '{"containerimage.digest":"sha256:%064d"}\n' 0 > "$work/other.json"
if bash deploy/check-release.sh "$work/other.json" --review-local "$TEST_COLLECTOR_IMAGE" 2>/dev/null; then
    echo "A mismatched build digest was accepted" >&2
    exit 1
fi
bash deploy/check-release.sh "$work/build.json" --review-local "$TEST_COLLECTOR_IMAGE"

# Reuse the pilot image pins without loading pilot configuration or secrets.
docker compose --env-file /dev/null -f compose.yaml config --no-interpolate --format json > "$work/pilot.json"
TEST_MYSQL_IMAGE=$(jq -er '.services.mysql.image' "$work/pilot.json")
TEST_REDIS_IMAGE=$(jq -er '.services.redis.image' "$work/pilot.json")
export TEST_MYSQL_IMAGE TEST_REDIS_IMAGE

# The parent is private. Services run under different unprivileged UIDs.
for service in collector-tls fleet mysql redis; do
    tls="$ENDPOINT_RUNTIME_DIR/$service"
    mkdir -p "$tls"
    openssl req -x509 -newkey rsa:2048 -noenc -days 1 \
        -subj "/CN=$service" -addext "subjectAltName=IP:127.0.0.1,DNS:$service" \
        -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign,cRLSign \
        -keyout "$tls/tls.key" -out "$tls/tls.crt" 2>/dev/null
    chmod 755 "$tls"
done
cp "$ENDPOINT_RUNTIME_DIR/mysql/tls.crt" "$ENDPOINT_RUNTIME_DIR/fleet/mysql-ca.crt"
cp "$ENDPOINT_RUNTIME_DIR/redis/tls.crt" "$ENDPOINT_RUNTIME_DIR/fleet/redis-ca.crt"
cp "$ENDPOINT_RUNTIME_DIR/fleet/tls.crt" "$ENDPOINT_RUNTIME_DIR/fleet/ca.crt"
python3 tests/check_production.py "$work" prepare
chmod 444 "$ENDPOINT_RUNTIME_DIR"/*/*
root="$PWD"
(cd "$work" && python3 "$root/config/device.py" issue > device-id)
mv "$work/.endpoint-devices/verifiers" "$ENDPOINT_RUNTIME_DIR/verifiers"

touch "$work/started"
"${compose[@]}" up --detach --wait --wait-timeout 300
SSL_CERT_FILE="$ENDPOINT_RUNTIME_DIR/fleet/ca.crt" python3 tests/check_production.py "$work" "${compose[@]}"
