# Fleet + Bumblebee endpoint security PoC

Fleet provides centrally managed osquery telemetry, while Bumblebee checks local developer dependency/extension/config metadata against a reviewed exposure catalog. Neither establishes absence of malware or replaces dedicated EDR containment. No production deployment is performed here.

## Server: Compose

Require Docker Compose v2 and OpenSSL. Run from the repo root:

```sh
bash config/init-env.sh
docker compose up --build --wait --wait-timeout 300
```

Open the Fleet setup page at http://127.0.0.1:1337 locally (create the admin, organization and HTTPS server URL). The collector is on loopback port 8080. For remote clients deploy a TLS-terminating reverse proxy on the server (sample Caddy configuration in config/Caddyfile.example), use trusted certificates and restrict Fleet administration to VPN/authorized operators. Never expose the loopback HTTP listener to the internet or disable TLS verification on clients. Provide developers the Fleet HTTPS URL and collector HTTPS origin. The two services do not share credentials. Use the same security log pipeline for Fleet result/status logs and collector stdout. Docker collector log rotation is bounded; ship to a SIEM for durable access and alerting.

## Developer: macOS or Linux

1. Fleet admin generates the official platform-specific fleetd enrollment package in Fleet **Hosts → Add hosts**. Deliver via an authenticated internal channel. Verify the download's trusted provenance. Install that package with `bash client/enroll-fleet.sh /path/to/verified-fleet-package` (explicit installation confirmation and sudo), or using the OS-native installer (`sudo dpkg -i ...deb`, `sudo rpm -i ...rpm`, or `sudo installer -pkg ...pkg -target /` on macOS). Only Fleet's official enrollment package needs elevated privileges. Confirm host check-in in Fleet. Do not copy enrollment secrets into public repos or scripts.
2. Fleet administrator enables osquery eventing using config/agent-options.yml (merge into existing options). Pilot queries, then schedule platform-appropriate process, socket and file event queries. See [Fleet evented tables](https://fleetdm.com/guides/osquery-evented-tables-overview). Example reports: `SELECT pid,parent,path,time FROM process_events;` and `SELECT pid,remote_address,remote_port,time FROM socket_events;` on Linux with a compatible event publisher; macOS uses the platform-specific EndpointSecurity tables with Full Disk Access. Confirm known harmless process execution and network events are actually recorded; event collection isn't automatic merely because a host enrolls.
3. Install Go 1.25+ (official distribution) and Python 3, with systemd user services on Linux or a user login session on macOS. Obtain a reviewed Bumblebee exposure catalog and collector token file securely. Default catalog in this repo contains only a fabricated fixture; replace with real reviewed catalogs.
4. As the developer, run:

```sh
bash client/install.sh https://scans.example.com "$HOME/code" /path/to/reviewed-catalog.json /path/to/token-file
```

The installer pins Bumblebee v0.2.1, runs its self-test, performs the first scan, and schedules daily baseline + project scans. The user-level service scans only the current account and chosen development tree; no OS remediation. The systemd timer runs while the user manager is active; launchd requires the logged-in user. Run on demand with `python3 ~/.local/share/endpoint-poc/scan.py --config ~/.local/share/endpoint-poc/config.json`. To uninstall scheduling on Linux use `systemctl --user disable --now endpoint-poc.timer`; macOS use `launchctl bootout gui/$(id -u) ~/Library/LaunchAgents/local.endpoint-poc.plist`. Remove only this PoC's files after confirming the service is stopped. Fleetd has its own official uninstall process.

## Kubernetes

A single-node-style PoC stack is provided in k8s/stack.yaml (persistent MySQL/Redis, one Fleet replica, collector). Require an amd64 worker, default dynamic storage class, ingress controller and valid certificates. Create namespace first and generate secrets locally if not already done. Build collector and push to your private registry or load into kind/minikube; replace its image in the manifest with the immutable registry digest. 

```sh
kubectl create namespace endpoint-poc
bash config/init-env.sh
kubectl -n endpoint-poc create secret generic endpoint-poc --from-env-file=.env
kubectl apply -f k8s/stack.yaml
kubectl -n endpoint-poc rollout status deployment/fleet --timeout=10m
kubectl -n endpoint-poc rollout status deployment/collector --timeout=5m
```

Before exposing Fleet through ingress, initialize its admin through a private local port-forward (`kubectl -n endpoint-poc port-forward svc/fleet 1337:1337`). Adjust k8s/ingress.example.yaml DNS/TLS/ingress class before applying it, then use the same developer steps. The manifests deliberately do not create external DNS or certificates. Deploy only inside a dedicated controlled cluster; enforce ingress-controller/network policies preventing other workloads from reaching data stores, use managed TLS-enabled/authenticated MySQL/Redis and persistent Fleet logs before production. Fleet vulnerability DB and log volumes are ephemeral here; forward logs to durable storage. Do not horizontally scale the single-replica in-place migration arrangement.

## Test

```sh
python3 -m unittest discover -s tests -p 'test_*.py'
go install github.com/perplexityai/bumblebee/cmd/bumblebee@v0.2.1
# Include GOBIN or GOPATH/bin in PATH.
bash tests/e2e.sh
```

The Compose test uses a fresh unique Compose project and ephemeral credentials; ports 1337 and 8080 must be free, and .env must not exist. Tests create a real Fleet admin, retrieve its enrollment secret, enroll a synthetic osquery identity through Fleet's real osquery protocol over loopback HTTP, and obtain agent config. This is **protocol integration**, not a real fleetd install or OS event capture. Exercises real Bumblebee against a fabricated local npm lockfile, authenticated ingestion, unauthorized/malformed/interrupted upload denial, and absence of raw paths and tokens in logs. The CI job runs this test. Docker and the Go compiler were not available in the authoring executor, so no local end-to-end pass is claimed.

## Boundaries

- Bumblebee runs unprivileged, never executes project/package tooling, and has bounded scans, report size, and a lock preventing overlapping invocations. Incomplete/mixed runs do not report clean snapshots. Summary status determines completeness per upstream documentation. The collector accepts only an opaque device ID and exact catalog finding metadata, not source paths, config, environment values or raw logs. Finding values may still reveal private package names; treat logs as sensitive.
- The collector is append-only and never clears findings itself. Interrupted uploads are rejected rather than recorded as clean snapshots; repeat delivery can produce duplicate log events, so the SIEM must implement deduplication before presenting current-state findings. A complete report is merely evidence of exposure matches in scanned metadata; absence of a recent report or unsupported ecosystems is unknown, not clean. Catalog freshness is operator-controlled; update reviewed catalogs regularly. No automated quarantine.
- PoC shared write-only bearer token is not device authentication: any token holder can spoof device IDs. Production requires per-device credentials, enforced identities, rotation/revocation, authenticated rate limiting, replay/deduplication, and durable SIEM storage with freshness alerts. Fleet and scanner identities are not automatically joined.
- Fleet fleetd can perform privileged actions; tightly scope admin access and require approvals before remediation. Never permit agentic tools arbitrary production scripts or queries.

References: [Fleet Compose deployment](https://fleetdm.com/guides/deploy-fleet-on-docker-compose), [Fleet enrollment](https://fleetdm.com/guides/enroll-hosts), [Bumblebee v0.2.1](https://github.com/perplexityai/bumblebee/tree/v0.2.1), [snapshot semantics](https://github.com/perplexityai/bumblebee/blob/v0.2.1/docs/state-model.md).
