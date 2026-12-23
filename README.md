# Fleet + Bumblebee endpoint security PoC

Deploy Fleet and the findings collector together for a pilot. Keep them as separate services with independent credentials, updates and failure handling. A collector outage should not interrupt Fleet check-ins.

| Component | Runs as | Job |
| --- | --- | --- |
| Fleet | Server with MySQL and Redis | Manage enrolled hosts, osquery configuration and telemetry |
| fleetd | Privileged agent on each host | Check in with Fleet and run the configured queries |
| Bumblebee | Scheduled job as the developer | Match local package, extension and tool metadata against a reviewed catalog |
| Collector | Unprivileged HTTP service | Authenticate a minimized report and append it to stdout |

Bumblebee runs on the endpoint. Putting the scanner in the server container would scan the server's files. [Fleet scripts run as root by default](https://fleetdm.com/guides/scripts). Keep the [per-user scan](https://github.com/perplexityai/bumblebee/blob/v0.2.1/docs/deployment-macos.md) under the developer's account so it uses the intended home directory. Fleet and scanner identities are independent.

Run the commands below from the repository root. Choose **one** server setup. Each fresh deployment needs its own private `.env`. Keep it for subsequent starts and never send it to developers.

## Server with Docker Compose

Install Docker Compose v2 or newer and OpenSSL. The Fleet image requires linux/amd64. Generation refuses to replace an existing file.

```sh
bash config/init-env.sh
```

```sh
docker compose up --detach --build --wait --wait-timeout 300
```

Open [Fleet setup](http://127.0.0.1:1337) locally and create the administrator and organization. Set the server URL to the trusted Fleet HTTPS origin. The collector listens on host loopback port 8080 and has a separate Compose network from Fleet, MySQL and Redis.

## Server with Kubernetes

For a fresh local pilot use Docker, kind, kubectl, OpenSSL and an amd64 worker. These commands create a dedicated cluster with dynamic storage. The collector image is loaded locally. For a shared registry, publish the image privately and set its immutable digest in [the stack](k8s/stack.yaml).

```sh
kind create cluster --name endpoint-poc --image kindest/node:v1.35.8@sha256:07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0
```

```sh
docker build --tag endpoint-poc-collector:local collector
```

```sh
kind load docker-image endpoint-poc-collector:local --name endpoint-poc
```

```sh
kubectl --context kind-endpoint-poc create namespace endpoint-poc --save-config
```

```sh
bash config/init-env.sh
```

```sh
kubectl --context kind-endpoint-poc -n endpoint-poc create secret generic endpoint-poc --from-env-file=.env
```

```sh
kubectl --context kind-endpoint-poc apply -f k8s/stack.yaml
```

```sh
kubectl --context kind-endpoint-poc -n endpoint-poc rollout status deployment/fleet --timeout=10m
```

```sh
kubectl --context kind-endpoint-poc -n endpoint-poc rollout status deployment/collector --timeout=5m
```

```sh
kubectl --context kind-endpoint-poc -n endpoint-poc port-forward svc/fleet 1337:1337
```

Open [Fleet setup](http://127.0.0.1:1337) locally and create the administrator and organization before exposing ingress. Set Fleet's HTTPS server URL. Keep a single Fleet replica for the in-place database migration. MySQL and Redis have persistent volumes. Fleet's vulnerability database and logs are ephemeral.

Use a dedicated namespace and a [network plugin that enforces NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/). Only Fleet pods in that namespace should reach the stores. The collector needs no outbound connections. Verify enforcement before connecting real endpoints.

## Remote access and logs

Keep Fleet administration private and restrict it to authorized operators. The [Caddy example](config/Caddyfile.example) and [ingress example](k8s/ingress.example.yaml) route the **entire Fleet site**, including setup and administration. Apply your VPN or access controls first. Configure your own DNS names, ingress controller and trusted TLS certificates. Publish only `/v1/findings` on the scanner origin. Keep backend HTTP listeners private.

Ship Fleet's rotating `/logs/status.log` and `/logs/result.log` and the collector's stdout to the same protected log service. The Compose collector keeps five 10 MB log files. Rotate and export records before local retention expires. Treat package names and Fleet logs as sensitive.

## Enroll a developer host

1. Generate the platform-specific fleetd package in Fleet under **Hosts → Add hosts**. Deliver it over an authenticated channel and verify its provenance. Install it with the native installer or [the confirmation wrapper](client/enroll-fleet.sh). Only the Fleet package requires elevation. Verify check-in in Fleet.
2. Merge [agent options](config/agent-options.yml) into the existing configuration. Enable the appropriate [event publishers](https://fleetdm.com/guides/osquery-evented-tables-overview) and schedule queries for each platform. On Linux, pilot `process_events` and `socket_events` with a compatible publisher. On macOS, check EndpointSecurity permissions and Full Disk Access. Verify that a known process and network event actually appear.
3. Install a supported Go toolchain (1.25 or newer) and Python 3. Use a systemd user manager on Linux or a logged-in macOS user. Obtain the collector HTTPS origin and just the `INGEST_TOKEN` value through an authenticated channel.

Store the private, single-line token file outside the checkout at `../endpoint-private/token`. Use a specific development directory such as `$HOME/code`. Read the collector origin without a trailing slash, path or credentials.

```sh
read -r collector_origin
```

```sh
bash client/install.sh "$collector_origin" "$HOME/code" config/catalog.json ../endpoint-private/token
```

The installer pins [Bumblebee v0.2.1](https://github.com/perplexityai/bumblebee/tree/v0.2.1), runs its self-test and uploads a first report before replacing the installed files. It retains the device ID on reinstall. Rerun it to refresh the catalog or token.

Linux uses a persistent daily user timer. The macOS [calendar job](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/ScheduledJobs.html) runs during the noon hour and catches up on wake while logged in. The baseline includes accessible user and shared system package directories. Choose a readable project tree outside [Bumblebee's default exclusions](https://github.com/perplexityai/bumblebee/blob/v0.2.1/internal/walk/walk.go). A permission denial in that tree withholds the report. Neither profile runs package-manager commands or remediates the host.

To run on demand as the developer, use

```sh
python3 -I "$HOME/.local/share/endpoint-poc/scan.py" --config "$HOME/.local/share/endpoint-poc/config.json"
```

To stop scheduling on Linux, run

```sh
systemctl --user disable --now endpoint-poc.timer
```

On macOS, unload the job and move the plist out of LaunchAgents so it stays unloaded at the next login.

```sh
launchctl bootout "gui/$(id -u)" "$HOME/Library/LaunchAgents/local.endpoint-poc.plist"
```

```sh
mv "$HOME/Library/LaunchAgents/local.endpoint-poc.plist" "$HOME/.local/share/endpoint-poc/local.endpoint-poc.plist.disabled"
```

Confirm the job has stopped before removing PoC files. Uninstall fleetd separately using Fleet's official procedure.

## Updating the exposure catalog

The [offline snapshot](config/catalog.json) contains exact versions for npm, PyPI, Go, RubyGems, Packagist and editor extensions. It combines [Bumblebee's campaign catalogs](https://github.com/perplexityai/bumblebee/tree/d8c4986d6818dfd53b9a5c79842c6108ad15e745/threat_intel) under the [Apache 2.0 license](config/catalog.LICENSE). Each entry links to its source. The importer removes an extra `@` in the AntV export so package names match [the published advisory](https://osv.dev/vulnerability/MAL-2026-3973).

Treat matches as leads for investigation. A version match alone cannot distinguish a reissued artifact from the original release. This snapshot covers selected campaigns. It is neither a live feed nor a general vulnerability database.

Review upstream changes when a supply-chain alert arrives and before each release. Update the revision in [the importer](config/build_catalog.py), regenerate with Go and Python, and inspect the changed package names, versions and sources.

```sh
python3 config/build_catalog.py
```

```sh
git diff -- config/catalog.json
```

CI rebuilds the snapshot and tests listed and unlisted versions using inert metadata. After review, redistribute the updated file by rerunning the endpoint installer. Scans never download a feed or install a listed package.

## Reading reports

- A report combines two [complete snapshots](https://github.com/perplexityai/bumblebee/blob/v0.2.1/docs/state-model.md). Missing or replaced project directories, scanner warnings or errors, mismatched summaries and interrupted uploads cannot establish a clean result. Alert on stale reports. Even a complete scan covers only supported metadata and the operator's catalog.
- Use one nonempty JSON catalog up to 4 MiB. Each profile gets ten minutes and 4 MiB of output. A report contains at most 512 findings and 256 KiB. Only an opaque device ID and six finding fields are sent. Unspecified severity becomes `unknown`. Wildcard matches use `*` for the version to keep raw local paths and private URLs out of reports.
- The collector appends events. It has no durable state or deduplication. A shared bearer token lets any holder impersonate a device. Before production, require revocable per-device identity, rate limits, replay protection, durable logs, authenticated TLS data stores and restricted Fleet privileges. Neither tool proves absence of malware or provides EDR containment.

## Tests

```sh
python3 -m unittest discover -s tests -p 'test_*.py'
```

```sh
GOBIN="$HOME/go/bin" go install github.com/perplexityai/bumblebee/cmd/bumblebee@v0.2.1
```

```sh
PATH="$HOME/go/bin:$PATH" bash tests/e2e.sh
```

Leave loopback ports 1337 and 8080 free. The test creates a separate Compose project and temporary credentials. It verifies Fleet setup, synthetic osquery enrollment and config retrieval, both real Bumblebee profiles, TLS through Caddy, rejected uploads and redaction. It runs the installer with the prebuilt Bumblebee binary and a simulated macOS scheduler. Native scheduling, fleetd installation and OS event capture require a pilot host.
