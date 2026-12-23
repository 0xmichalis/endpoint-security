# Production release runbook

**Release blocked.** The current Fleet image has high-severity dependency findings. Use these procedures in isolated staging. Before promotion, clear the [release checks](../deploy/check-release.sh) and the [SEAL evidence gaps](seal.md). This repository has no production credentials or deploy job.

Run commands from the repository root. Each target needs its own environment, secrets, database, network and state. A single deployment coordinates **two independent services**. Fleet owns host management and a private MySQL database and Redis instance. The collector accepts developer scans over HTTPS and has its own persistent journal. Bumblebee runs under each developer's account. Stopping either server leaves the other available.

## Provision the environment

- Use Linux amd64, a private gateway and trusted TLS. Keep Fleet setup behind an administrator-only route until the first administrator and organization exist. Protect administrative routes with identity-aware access and phishing-resistant MFA. Expose only required enrollment and agent routes to managed devices. Route only `POST /v1/findings` on the scan origin. Limit request rates, body size to 256 KiB and upstream concurrency to 16. Strip authorization headers, bodies and query strings from logs. Validate upstream certificates.
- Use dedicated TLS-only MySQL on 3306 and authenticated TLS-only Redis on 6379. Restrict addresses to the intended services at the firewall. Grant the Fleet database account schema migration rights only in its database. One Fleet replica runs `fleet prepare db` before serving. Back up the database and [Fleet encryption key](https://github.com/fleetdm/fleet/blob/fleet-v4.96.1/docs/Configuration/fleet-server-configuration.md#server_private_key) as one recovery set.
- Provide an encrypted filesystem with local SQLite locking semantics and at least 40 GiB for reports. Keep one writer and one replica. Shared network filesystems and active-active collectors are unsupported. Expect brief downtime for replacement. Reserve the remaining disk space for database journals and administration.
- Require a workload identity and a dedicated secrets manager. Project files into memory with access restricted to the service. Disable plaintext backups and direct human access. Keep ephemeral runtime material outside the checkout. Never put secrets into `fleet.env`, Compose variables, image layers or command arguments.

| Contents | Compose directory under `/run/endpoint-security` | Kubernetes Secret in `endpoint-security` |
| --- | --- | --- |
| `config.yml`, `tls.crt`, `tls.key`, `ca.crt`, `mysql-ca.crt`, `redis-ca.crt` | `fleet/`, readable by 100:101 | `endpoint-fleet-runtime` |
| `tls.crt` and `tls.key` | `collector-tls/`, readable by 65532:65532 | `endpoint-collector-tls` |
| Complete set of device ID files containing only SHA-256 verifiers | `verifiers/`, readable by 65532:65532 | `endpoint-device-verifiers` |

The Fleet secret manager template supplies `mysql.address`, `mysql.database`, `mysql.username`, `mysql.password`, `mysql.tls_server_name`, `redis.address`, `redis.password`, `redis.tls_server_name` and `server.private_key` as nested [Fleet YAML settings](https://github.com/fleetdm/fleet/blob/fleet-v4.96.1/docs/Configuration/fleet-server-configuration.md). Supply host and port in each address. Use the certificate's DNS name for each TLS server name. Keep the existing Fleet key on upgrades. Generate at least 32 random bytes for a fresh key and encode as base64.

Issue independent server certificates with the private service DNS names. Compose also requires the IP SAN `127.0.0.1` for both health checks. Fleet uses `ca.crt` as its serving issuer bundle for this check. Reload services after rotating TLS or database credentials. Do not mount individual verifier files. Rotate credentials on the organization's approved schedule and immediately on suspected compromise.

## Test and build

Use a fresh, isolated Linux x86_64 runner with Bash, Git, curl, tar, jq, OpenSSL 3, Python 3.10+, Go toolchain access, Docker Buildx, [Compose 2.24.4+](https://docs.docker.com/reference/compose-file/merge/#replace-value) and kubectl with Kustomize. Install the pinned tools into the fresh workspace.

```sh
mkdir -p release
```

```sh
bash tests/security-tools.sh release/tools
```

```sh
export PATH="$PWD/release/tools:$PATH"
```

```sh
bash tests/production.sh
```

The local test uses disposable keys, TLS-only stores and random loopback ports. It checks both rendered configurations, enrollment with the collector stopped, replay across replacement and revocation. CI blocks high and critical collector, scanner and configuration findings. It reports high Fleet findings and fails on critical ones. **A passing review build does not authorize promotion.**

In the trusted build job, provision a short-lived push identity scoped to the approved staging repository. Set `ENDPOINT_COLLECTOR_REPOSITORY` to its allowlisted registry and path without credentials or tag. Build only the reviewed revision. Protect the resulting metadata as a CI artifact and record the commit, builder identity and digest. Verify its provenance in the deployment job.

```sh
docker buildx build --platform linux/amd64 --metadata-file release/build.json --tag "$ENDPOINT_COLLECTOR_REPOSITORY:$(git rev-parse HEAD)" --push collector
```

In the isolated release job, retrieve the verified build metadata and use a registry reader. Start with the same tool versions and a fresh vulnerability database.

```sh
export ENDPOINT_COLLECTOR_IMAGE="$ENDPOINT_COLLECTOR_REPOSITORY@$(jq -er '."containerimage.digest"' release/build.json)"
```

```sh
bash deploy/check-release.sh release/build.json
```

Stop on any nonzero status. This gate checks the build digest, Chainguard base signature, both rendered manifests, the scanner binary and both registry images. It blocks high and critical findings, including Fleet. An external pipeline must bind the trusted metadata to the reviewed commit. Preserve the signed release evidence and promote the same digest after staging and independent approval.

## Docker Compose rollout

Use a dedicated host with encrypted Docker storage. Keep the system gateway on the host. Restrict its backends to loopback HTTPS on port 1337 for Fleet and 8443 for ingestion. Block collector egress at the host firewall and limit Fleet egress to DNS, approved feeds and stores. Never share Docker access with developers or mount the socket into either service.

Run in the target-specific deployment job with the runtime mounts present. Use the same host paths for render and execution. Keep the dedicated project name so pilot operations cannot replace these containers.

```sh
bash deploy/render.sh compose > release/compose.yaml
```

```sh
docker compose --env-file /dev/null --project-name endpoint-security-production --file release/compose.yaml up --detach --pull always --wait --wait-timeout 420
```

```sh
docker compose --env-file /dev/null --project-name endpoint-security-production --file release/compose.yaml ps
```

Verify both HTTPS health checks, the source of each mount, enrollment, ingestion and delivery to the security log. Preserve the `reports` volume during replacement. Recreate a service when its secret manager changes the mounted directory itself.

## Kubernetes rollout

Use a dedicated cluster context supplied only to the deployer. Bootstrap `endpoint-security` with restricted pod security and managed Secrets before starting either workload. Use encrypted [Secret storage and restricted RBAC](https://kubernetes.io/docs/concepts/security/secrets-good-practices/), a default encrypted block storage class and an enforcing NetworkPolicy provider. Restrict access to the `endpoint-gateway` namespace to trusted gateway pods. Both ClusterIP services expose HTTPS on 443.

The policies in [the manifest](../deploy/kubernetes.yaml) isolate ingestion, allow cluster DNS and permit Fleet's private database ports and outbound HTTPS. Narrow the database ranges and HTTPS destinations at the infrastructure firewall. Test actual allowed and denied connections before onboarding. Applying a policy without an enforcing network plugin has no effect.

```sh
bash deploy/render.sh kubernetes > release/kubernetes.yaml
```

```sh
kubectl apply --dry-run=server --validate=strict --server-side -f release/kubernetes.yaml
```

```sh
kubectl apply --server-side -f release/kubernetes.yaml
```

```sh
kubectl --namespace endpoint-security rollout status deployment/fleet --timeout=10m
```

```sh
kubectl --namespace endpoint-security rollout status deployment/collector --timeout=5m
```

Verify the expected digests, mounted claim, readiness and receipt of both Fleet and collector events. Keep the claim during upgrades. Run the same staging acceptance checks as Compose before approving this target.

## Enrollment and cutover

1. Restrict initial Fleet setup to the admin gateway. Set its trusted HTTPS origin. Apply [the host enrollment steps](../README.md#enroll-a-developer-host) through approved device management. Validate osquery events, EDR, disk encryption and MDM on an actual Linux or macOS pilot before wider rollout.
2. Run [device provisioning](../config/device.py) only through an issuer job in its own protected, memory-backed working directory. Load the authoritative verifiers there under `.endpoint-devices/verifiers`. Serialize jobs against that registry. Use the [issue, rotate and revoke operations](../README.md#issue-a-pilot-credential) with authenticated device ownership records. For migrations, verify the existing ID out of band. Do not copy pilot secrets into production.
3. Put the issued token directly into the device's secret-manager record. Erase the transient delivery copy. Send the **entire verifier directory only** to the collector mount. Keep an independent owner inventory with a per-device last-seen timestamp. Refresh mounts atomically. For Kubernetes, reconcile the Secret and restart the collector to bound [projection delay](https://kubernetes.io/docs/concepts/configuration/secret/#using-secrets-as-files-from-a-pod). Verify the old credential gets 401 before closing a revocation.
4. Have the device credential broker write a private regular file owned by the developer, with mode 0600, outside the project and checkout. Supply `ENDPOINT_TOKEN_FILE` as its stable absolute path, `ENDPOINT_PROJECT_ROOT` as the readable project directory and `ENDPOINT_ORIGIN` as the bare trusted HTTPS scan origin. As the developer, run the managed installer from the reviewed checkout.

```sh
bash client/install.sh --managed "$ENDPOINT_ORIGIN" "$ENDPOINT_PROJECT_ROOT" config/catalog.json "$ENDPOINT_TOKEN_FILE"
```

This mode leaves the credential in the broker's runtime file. Replace that file atomically on rotation. A copied bearer credential can impersonate its own device. The client cannot attest to the integrity of a compromised host.

**Acceptance** — A fresh report gets 204 after commit. A legacy or revoked token gets 401. A valid token claiming a different ID gets 403. The collector returns 400 for clock skew over five minutes, 409 for a duplicate or older timestamp, 429 for another report within a minute and 503 for unavailable storage. Check the latest report and catalog checksum after each upgrade. Allow one minute between a successful manual scan and reinstallation. A missing report is an unknown state.

## Monitoring and response

- Treat Fleet logs, package matches, identifiers, backups and gateway logs as sensitive. Forward them to a restricted tamper-evident store. Verify reception with a test security event. [Fleet activity streaming](https://github.com/fleetdm/fleet/blob/fleet-v4.96.1/docs/Configuration/fleet-server-configuration.md#external-activity-audit-logging) requires Premium. With Fleet Free, collect the [Activities API](https://fleetdm.com/docs/using-fleet/rest-api#activities) through a scoped integration. Verify a known administrative change arrives.
- Deduplicate collector events by `device_id` and `sent_at`. A committed receipt can be exported again after a crash. Export to stdout does not prove delivery to the remote store. The journal keeps exported events for 30 days and undelivered receipts until export. It caps the database at 32 GiB. Measure actual event volume and page on storage pressure, unhealthy services, export delays over five minutes, unexpected 401/403/409/429/503 rates, or missing centralized events. Preserve the journal if log delivery breaks.
- Compare enrolled devices with daily reports and the approved catalog hash. Investigate missing reports after the next scheduled cycle, including offline time. Page the on-call responder for a confirmed high-impact match, suspected token theft or unexpected administration. Use a protected incident channel, preserve evidence and record times, actions and owners.
- On a match, confirm the advisory and installed artifact. Isolate through EDR or MDM, investigate access and rotate potentially exposed credentials from a clean device. Revoke compromised reporting credentials immediately. Re-enroll after recovery, confirm a fresh scan and review incident actions. Avoid automated removal on a version match alone.

## Recovery

Set and approve recovery time and data-loss objectives before onboarding. Take encrypted, independent backups of MySQL, Redis as required by Fleet, the Fleet key, the verifier inventory, secret-manager state and a consistent journal snapshot. Use a SQLite-aware backup or quiesce the single writer before a volume snapshot. Rehearse restore in isolated staging and record elapsed time and lost receipts.

On failure, close affected gateway routes, stop the failing rollout and preserve logs and backups. Restore the last approved image digests and configuration. If migrations are incompatible, restore the matching pre-upgrade database and Fleet key before starting the old version. Use the latest revocations even when restoring older reports. Verify TLS, device binding, Fleet enrollment, replay rejection and downstream event delivery before reopening traffic. Never roll back to shared authentication or pilot HTTP.
