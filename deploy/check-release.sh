#!/usr/bin/env bash
# Release checks inspect registry digests. CI also tests an unpublished local build.
set -euo pipefail
umask 077
# Read metadata from the trusted build job, independently of the registry.
digest=$(jq -er '."containerimage.digest"' "${1:?supply Buildx metadata from the reviewed build}")
shift
if [[ ! $digest =~ ^sha256:[0-9a-f]{64}$ || ${ENDPOINT_COLLECTOR_IMAGE:-} != *@"$digest" ]]; then
    echo "Collector digest does not match the reviewed build" >&2
    exit 1
fi
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf -- "${work:?}"' EXIT
mkdir "$work/rendered" "$work/bin"
bash deploy/render.sh compose > "$work/rendered/compose.yaml"
bash deploy/render.sh kubernetes > "$work/rendered/kubernetes.yaml"
env -u COMPOSE_PROJECT_NAME docker compose --env-file /dev/null -f "$work/rendered/compose.yaml" \
    config --format json > "$work/compose.json"
fleet=$(jq -er '.services.fleet.image' "$work/compose.json")
[[ $fleet =~ ^fleetdm/fleet:v[0-9.]+@sha256:[a-f0-9]{64}$ ]]
# Compose 2 omits false create_host_path values. Both versions emit true when enabled.
jq -e --arg image "$ENDPOINT_COLLECTOR_IMAGE" '
    .name == "endpoint-security-production" and
    (.services | keys == ["collector","fleet"]) and
    .services.collector.image == $image and
    (.services.collector.networks | keys == ["ingest"]) and
    (.services.fleet.networks | keys == ["management"]) and
    .services.fleet.environment.FLEET_SERVER_TLS == "true" and
    .services.fleet.environment.FLEET_REDIS_USE_TLS == "true" and
    .services.fleet.environment.FLEET_MYSQL_TLS_CONFIG == "custom" and
    all(.services[];
        .read_only and .cap_drop == ["ALL"] and .security_opt == ["no-new-privileges:true"] and
        (.user | test("^[1-9][0-9]*:[1-9][0-9]*$")) and
        all(.ports[]; .host_ip == "127.0.0.1") and
        all(.volumes[] | select(.type == "bind"); .read_only and (.bind.create_host_path // false) == false))
' "$work/compose.json" > /dev/null || {
    echo "Rendered Compose configuration failed the isolation checks" >&2
    exit 1
}
# A release must use the same two immutable artifacts on either platform.
grep -Fq "image: $fleet" "$work/rendered/kubernetes.yaml"
grep -Fq "image: $ENDPOINT_COLLECTOR_IMAGE" "$work/rendered/kubernetes.yaml"
test "$(grep -c 'image:' "$work/rendered/kubernetes.yaml")" = 2

base=$(awk '/^FROM / { print $2 }' collector/Dockerfile)
[[ $base =~ ^cgr\.dev/chainguard/python@sha256:[a-f0-9]{64}$ ]]
cosign verify --certificate-oidc-issuer=https://token.actions.githubusercontent.com \
    --certificate-identity=https://github.com/chainguard-images/images/.github/workflows/release.yaml@refs/heads/main \
    "$base" > /dev/null
checks=(--skip-version-check --severity "HIGH,CRITICAL" --ignorefile /dev/null --timeout 5m)
trivy config "${checks[@]}" --exit-code 1 --skip-check-update collector
trivy config "${checks[@]}" --exit-code 1 --skip-check-update "$work/rendered"
bash client/build-scanner.sh "$work/bin"
trivy rootfs "${checks[@]}" --exit-code 1 --no-progress --scanners vuln "$work/bin"

scan=(--scanners vuln --no-progress --platform linux/amd64)
if [[ $# == 2 && $1 == --review-local ]]; then
    # CI can review a local candidate before it has a registry digest.
    trivy image "${checks[@]}" "${scan[@]}" --exit-code 1 --image-src docker "$2"
    trivy image "${checks[@]}" "${scan[@]}" --format json --output "$work/fleet.json" \
        --exit-code 0 "$fleet"
    jq -r '.Results[].Vulnerabilities[]? | [.Severity, .PkgName, .VulnerabilityID] | @tsv' "$work/fleet.json"
    if jq -e 'any(.Results[].Vulnerabilities[]?; .Severity == "HIGH")' "$work/fleet.json" >/dev/null; then
        echo '::warning::Fleet has high severity findings. Release checks will block promotion.'
    fi
    jq -e '(.Results | length > 0) and all(.Results[].Vulnerabilities[]?; .Severity != "CRITICAL")' \
        "$work/fleet.json" >/dev/null
elif [[ $# == 0 ]]; then
    trivy image "${checks[@]}" "${scan[@]}" --exit-code 1 --image-src remote "$ENDPOINT_COLLECTOR_IMAGE"
    trivy image "${checks[@]}" "${scan[@]}" --exit-code 1 --image-src remote "$fleet"
else
    echo "Supply only the build metadata file for release checks" >&2
    exit 1
fi
