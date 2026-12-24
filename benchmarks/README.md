# Endpoint benchmark

This experiment compares the PoC's pinned Fleet 4.96.1 server with Wazuh 4.14.10 (released 4.x stack; not a claim about Wazuh 5.x). It uses disposable GitHub-hosted Ubuntu 24.04 runners, each running one native endpoint agent and its own loopback-only central service. It deliberately refuses to run on ordinary workstations. All input is synthetic and benign; no credentials, raw system logs, or personal paths are in the results. Native agent/server setup uses short-lived credentials restricted to the runner.

- Server startup excluding image pulls: Fleet MySQL, Redis and Fleet; the Wazuh full profile (default for subsequent trials) includes manager, indexer and dashboard; explicit manager-only smoke is retained. Not equal retention/architecture: Fleet writes to filesystem; Wazuh includes index/search/dashboard.
- Native agent enrollment time includes native installer, initialization and first online receipt, independent of server startup.
- Real-time filesystem changes under a dedicated temporary directory, Fleet's osquery inotify publisher with five-second report/log intervals versus Wazuh real-time syscheck. No synthetic submissions to either API. Warm-up requires a server-received native file event.
- 120 seconds idle, 20 spaced new files, 200-file burst, 240 sustained, 90 seconds drain per group. Detection recall counts unique generated paths with actual structured records; latency is upper-bound observed write-to-server-file time, including up to a poll interval. Burst and sustained events are harmless simple file writes, not live malware.
- Agent cgroup memory and CPU, server per-container Docker stats at roughly 5-second intervals. CPU percentage of one vCPU; agent memory includes charged cache, not RSS. Later trials break out cgroup anonymous, file and kernel memory; they also use a longer 120s post-workload idle window. Server stats are point samples; runner characteristics recorded. No assumption independent cloud runners are identical; two replicates each. Warmup/no results must fail visibly rather than report success.
- Does not measure macOS, endpoint impact during real builds, full EDR threat coverage, native response, kernel process/network capture, remote WAN latency, or large-fleet scaling. These require additional targeted trials and controls. Wazuh defaults and Fleet defaults differ; do not call a missing capability a failed detection if not configured.
- CI publishes only numeric metrics and sanitized fixture results. The Wazuh 4.x upstream sample stack uses documented defaults confined to local disposable CI only; never use those credentials in production.

Sources: [Fleet release](https://github.com/fleetdm/fleet/releases/tag/fleet-v4.96.1), [Wazuh Docker release](https://github.com/wazuh/wazuh-docker/releases/tag/v4.14.10), [osquery FIM](https://osquery.readthedocs.io/en/latest/deployment/file-integrity-monitoring/), [Wazuh FIM](https://documentation.wazuh.com/current/getting-started/use-cases/file-integrity.html).

## Additional validation plan and comparison limits

The next stage is a separate process/network and response trial, not an extrapolation from filesystem coverage. Do not mix the products' Linux Audit publishers on the same VM. Wazuh reads auditd; osquery Audit competes with auditd for the netlink socket. Fleet BPF is a separate configuration. Use fresh matched Linux VMs, record the enabled local publisher and prove a harmless labeled process and loopback connection appear locally before measuring delivery. Compare captured locally, delivered centrally, alert raised and response completed as different outcomes. Keep misses/timeouts out of latency percentiles and report them explicitly. A harmless file change or test log is not a malware detection rate. Mac FIM must be a separate scheduled-scan experiment (Wazuh does not provide Linux real-time FIM on macOS); Fleet's EndpointSecurity producer must be checked with the actual permission state.

Each trial records its own no-agent baseline and exact server image IDs, CPU model, count, actual memory and available disk. Compare within each runner class. GitHub standard Ubuntu x64 public runners have 4 vCPU/16 GB versus private 2 vCPU/8 GB, and Wazuh's full Docker stack recommends 4 cores, 8 GB RAM and 50 GB disk; standard hosted CI is a smoke environment, not production capacity or retention evidence. An undersized-runner failure does not score as a sensor miss. Endpoint cgroup and central server stats are distinct. Do not interpret one sampled CPU value as long-run utilization or compare different retention architectures as if equivalent.

Sources: [osquery process auditing](https://osquery.readthedocs.io/en/stable/deployment/process-auditing/), [Wazuh FIM modes](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/basic-settings.html), [GitHub runner capacity](https://docs.github.com/en/actions/reference/runners/github-hosted-runners), [Wazuh Docker guidance](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html).


## Low-disk CI smoke profile

Initial CI used `--wazuh-manager-only`. Subsequent runs default to full Wazuh only after checking actual runner capacity; a `manager_only` manual input retains the reduced profile. It keeps the pinned upstream
Wazuh manager and native agent, real FIM and the actual manager alert file;
the indexer and dashboard are absent, indexer and vulnerability detection
are disabled, and only the secure agent communication port is exposed on
loopback. This is a reduced topology, not a full Wazuh deployment.
Use it to check Linux native capture and compare observed FIM delivery;
do not compare its server footprint to a full Fleet deployment as a
whole-product sizing result. The JSON `server_profile` identifies the topology.
The full stack requires at least 50 GiB free disk and the documented CPU/RAM floor.
Initial successful trials reported 84.8–88.0 GiB actual free disk despite the nominal standard runner specification; capacity must be checked each time. A successful smoke does not prove
indexer/dashboard, vulnerability indexing, retention or scalable deployment.

An adequately sized dedicated benchmark environment should run both full
server stacks on the same capacity class, with separate matched disposable
endpoints, rather than a real developer laptop. Running this script outside
GitHub Actions remains intentionally prohibited; the dedicated-VM setup will
need its own disposable-machine guard, network isolation and separate clocks.


## Separate native process-event experiment

The process workflow reuses pinned servers on fresh Ubuntu runners, but uses
a different local capture profile. It executes 240 distinct copies of the
benign `/usr/bin/true` binary in a dedicated directory (20 sparse, 100 burst,
120 sustained); warm-up must prove a real central process record first.
Fleet uses Linux Audit `process_events` and a five-second scheduled query
selecting only fixture path, PID and event time. The native osquery Audit
publisher monitors system execution and filters the report. Wazuh uses
auditd with a scoped execute-watch key mapped to the default Audit command
rules and a manager-only receiver, with FIM disabled. These capture scopes
differ, so agent CPU comparisons include this configuration difference;
auditd service charges are reported separately for Wazuh. No real endpoint
commands, command-line arguments, environments or raw audit logs are
published. Capture is proved at the actual central receiver, not by injecting
synthetic alert JSON. No response automation or network coverage is claimed.

Sources: [osquery process auditing](https://osquery.readthedocs.io/en/stable/deployment/process-auditing/),
[Wazuh 4.14.10 Audit rules](https://github.com/wazuh/wazuh/blob/v4.14.10/ruleset/rules/0365-auditd_rules.xml).


## Settled full-stack FIM experiment

The separate settled workflow repeats the same file workload, but waits ten
minutes after a real warm-up event (rather than two) to distinguish early
startup scan effects from a settled endpoint. Both products use full servers.
The cgroup memory measurements now break down inactive file cache and
reclaimable/unreclaimable slab in addition to anonymous, file and kernel
charges. Those are accounted bytes, not a proof of reclaim under memory
pressure. The Wazuh indexer receives a separate read-only fixture-path
count after the workload; that is search visibility, distinct from the
manager alert-file latency. Missing or incomplete index readback is not
evidence of an endpoint capture miss.
