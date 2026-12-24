# Fleet vs Wazuh — measured Linux endpoint comparison

**24 December 2026 UTC.** Fleet 4.96.1 / osquery 5.24.1 versus Wazuh 4.14.10. Eighteen successful native endpoint trials on disposable GitHub-hosted Ubuntu runners: fourteen file-integrity monitoring (FIM) trials and four process-event trials. No real user devices, production traffic, malware, or paid infrastructure. See [method and reproducibility instructions](README.md). These are configuration-specific results, not an EDR efficacy rating.

## Decision

Keep Fleet for device management, osquery and developer endpoint inventory for now; retain Bumblebee and add complementary OSV-Scanner coverage. Wazuh is a compelling security-first alternative: it delivered observed sustained file changes approximately 4× faster in the final, settled tests, even with its full indexer/dashboard stack. But Fleet had complete delivery throughout our fixtures, Wazuh had early file-event misses and process-event misses, and Fleet's full server used substantially less memory. Pilot Wazuh separately if centralized security rules, FIM alerts and event-triggered response are the higher priority. **Do not run two Linux Audit collectors simultaneously on the same host.** No migration or containment action was performed.

## Results at a glance

| Metric | Fleet | Wazuh |
|---|---:|---:|
| All FIM paths observed | 3,680/3,680 (100%) | 2,743/2,760 (99.38%) |
| FIM after ten-minute settle, full stacks | 920/920 (100%) | 920/920 (100%) |
| Settled sparse file delivery p95 | 7.10–7.44 s | 1.05–1.11 s |
| Settled burst file delivery p95 | 7.76–7.98 s | 1.83–2.49 s |
| Settled sustained file delivery p95 | 8.33–8.48 s | 1.93–1.95 s |
| Native process execution paths | 480/480 (100%) | 468/480 (97.5%) |
| Sustained process delivery p95 | 12.01–12.63 s | 2.52–2.56 s |
| Settled endpoint total cgroup charge | 466–469 MiB | 1,129–2,310 MiB |
| Settled endpoint anonymous memory | 44–47 MiB | 22–23 MiB |
| Settled full server container memory, final sample | 628–657 MiB | 2,364–2,454 MiB |
| Settled post-workload endpoint CPU (% of one vCPU) | 0.089–0.119% | 0.058–0.060% |

All percentiles above are ranges of individual trial percentiles, not pooled percentiles. Latency is elapsed from the fixture event to observed central record, and excludes missing paths. Fleet FIM had a 5-second scheduled query and 5-second logger cadence; the values measure the configured end-to-end system, not raw sensor speed. Wazuh's full indexer produced a positive count of all 460 fixture paths in each settled run; index visibility was checked separately from manager-file latency, not timed.

### File-integrity monitoring — short settle (120 seconds)

Each trial writes 20 spaced, 200 burst and 240 sustained unique files, after a real warm-up event. Fleet had all 2,760 paths; Wazuh had 1,823/1,840. All 17 missing Wazuh paths were in the first sparse phase (63/80 observed). All Wazuh burst and sustained paths arrived. The final experiment below varied settling time, not the file workload, to investigate this. The effect is consistent with startup activity, not proof of root cause.

| Product | Server | Job | Total captured | Sparse recall; p95/p99 (s) | Burst recall; p95/p99 (s) | Sustained recall; p95/p99 (s) |
|---|---|---|---:|---:|---:|---:|
| fleet | full | [159304058466](https://github.com/0xmichalis/endpoint-security/actions/runs/51545363076/job/159304058466) | 460/460 | 20/20; 7.21/7.39 | 200/200; 7.27/7.43 | 240/240; 8.30/8.80 |
| fleet | full | [159304059043](https://github.com/0xmichalis/endpoint-security/actions/runs/51545363076/job/159304059043) | 460/460 | 20/20; 5.92/6.09 | 200/200; 5.87/6.03 | 240/240; 7.40/7.90 |
| wazuh | manager only | [159309411175](https://github.com/0xmichalis/endpoint-security/actions/runs/51546973934/job/159309411175) | 460/460 | 20/20; 1.38/1.47 | 200/200; 2.44/2.57 | 240/240; 1.90/2.05 |
| fleet | full | [159309411586](https://github.com/0xmichalis/endpoint-security/actions/runs/51546973934/job/159309411586) | 460/460 | 20/20; 7.11/7.22 | 200/200; 7.05/7.21 | 240/240; 8.45/8.95 |
| wazuh | manager only | [159309411677](https://github.com/0xmichalis/endpoint-security/actions/runs/51546973934/job/159309411677) | 455/460 | 15/20; 11.64/11.64 | 200/200; 2.58/2.74 | 240/240; 1.75/2.01 |
| fleet | full | [159309412028](https://github.com/0xmichalis/endpoint-security/actions/runs/51546973934/job/159309412028) | 460/460 | 20/20; 4.89/4.96 | 200/200; 5.37/5.53 | 240/240; 6.50/6.98 |
| wazuh | full | [159320597699](https://github.com/0xmichalis/endpoint-security/actions/runs/51550343487/job/159320597699) | 450/460 | 10/20; 11.41/11.41 | 200/200; 2.63/2.79 | 240/240; 1.93/2.01 |
| wazuh | full | [159320598112](https://github.com/0xmichalis/endpoint-security/actions/runs/51550343487/job/159320598112) | 458/460 | 18/20; 13.66/13.66 | 200/200; 2.40/2.52 | 240/240; 1.89/2.05 |
| fleet | full | [159320598280](https://github.com/0xmichalis/endpoint-security/actions/runs/51550343487/job/159320598280) | 460/460 | 20/20; 9.71/9.72 | 200/200; 9.26/9.42 | 240/240; 9.59/10.10 |
| fleet | full | [159320598424](https://github.com/0xmichalis/endpoint-security/actions/runs/51550343487/job/159320598424) | 460/460 | 20/20; 7.87/8.21 | 200/200; 8.25/8.41 | 240/240; 9.38/9.81 |

### File-integrity monitoring — ten-minute settle (600 seconds)

Both products use full servers. All 1,840 generated paths arrived centrally. Both Wazuh indexer readbacks returned 460/460 distinct fixture paths. See [full settled workflow](https://github.com/0xmichalis/endpoint-security/actions/runs/51553795372).

| Product | Server | Job | Total captured | Sparse recall; p95/p99 (s) | Burst recall; p95/p99 (s) | Sustained recall; p95/p99 (s) |
|---|---|---|---:|---:|---:|---:|
| wazuh | full | [159331941960](https://github.com/0xmichalis/endpoint-security/actions/runs/51553795372/job/159331941960) | 460/460 | 20/20; 1.10/1.14 | 200/200; 2.49/2.61 | 240/240; 1.95/2.08 |
| fleet | full | [159331942371](https://github.com/0xmichalis/endpoint-security/actions/runs/51553795372/job/159331942371) | 460/460 | 20/20; 7.10/7.13 | 200/200; 7.76/7.93 | 240/240; 8.48/9.16 |
| wazuh | full | [159331942468](https://github.com/0xmichalis/endpoint-security/actions/runs/51553795372/job/159331942468) | 460/460 | 20/20; 1.05/1.13 | 200/200; 1.83/1.97 | 240/240; 1.93/2.06 |
| fleet | full | [159331942625](https://github.com/0xmichalis/endpoint-security/actions/runs/51553795372/job/159331942625) | 460/460 | 20/20; 7.44/7.79 | 200/200; 7.98/8.14 | 240/240; 8.33/8.80 |

### Native Linux process capture

Each trial executed 240 distinct benign copies of the system true binary, with warm-up proved centrally. Fleet used osquery Audit systemwide process capture filtered to fixture paths; Wazuh used auditd scoped execution-watch events and the native Audit command rule with manager only. These scopes differ, so CPU comparisons are not equally instrumented. Fleet captured every execution path; Wazuh missed 7 sparse, 1 burst and 4 sustained paths across its two trials. These results are not an execution-blocking or threat-detection test.

| Product | Server | Job | Total captured | Sparse recall; p95/p99 (s) | Burst recall; p95/p99 (s) | Sustained recall; p95/p99 (s) |
|---|---|---|---:|---:|---:|---:|
| fleet | full | [159326922319](https://github.com/0xmichalis/endpoint-security/actions/runs/51552257419/job/159326922319) | 240/240 | 20/20; 13.31/13.50 | 100/100; 11.51/11.60 | 120/120; 12.01/13.50 |
| fleet | full | [159326922268](https://github.com/0xmichalis/endpoint-security/actions/runs/51552257419/job/159326922268) | 240/240 | 20/20; 16.12/18.12 | 100/100; 12.18/12.27 | 120/120; 12.63/13.63 |
| wazuh | manager only | [159326922409](https://github.com/0xmichalis/endpoint-security/actions/runs/51552257419/job/159326922409) | 232/240 | 13/20; 13.83/13.83 | 100/100; 2.42/2.50 | 119/120; 2.56/2.67 |
| wazuh | manager only | [159326922408](https://github.com/0xmichalis/endpoint-security/actions/runs/51552257419/job/159326922408) | 236/240 | 20/20; 3.39/3.39 | 99/100; 2.87/3.27 | 117/120; 2.52/2.81 |

## Resource evidence: full-stack settled FIM trials

Endpoint cgroup medians over post-workload idle, CPU utilization relative to one core, server memory sum from the final Docker stats sample (MiB), startup excluding pulls and native enrollment to first online receipt (seconds). Endpoint and server are distinct. Their colocated test environment is not a production deployment model.

| Product | Job | Endpoint charged MiB | Anonymous MiB | Inactive file MiB | Reclaimable slab MiB | Unreclaimable slab MiB | Idle CPU % | Sustained CPU % | Server MiB | Startup / enrollment s |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| wazuh | [159331941960](https://github.com/0xmichalis/endpoint-security/actions/runs/51553795372/job/159331941960) | 2310.1 | 23.2 | 1546.1 | 732.1 | 0.67 | 0.058 | 0.233 | 2363.8 | 26.8 / 63.9 |
| fleet | [159331942371](https://github.com/0xmichalis/endpoint-security/actions/runs/51553795372/job/159331942371) | 466.0 | 44.3 | 152.8 | 266.4 | 0.45 | 0.119 | 0.280 | 627.7 | 27.2 / 26.8 |
| wazuh | [159331942468](https://github.com/0xmichalis/endpoint-security/actions/runs/51553795372/job/159331942468) | 1129.5 | 22.2 | 493.7 | 606.0 | 0.67 | 0.060 | 0.200 | 2454.4 | 19.8 / 45.3 |
| fleet | [159331942625](https://github.com/0xmichalis/endpoint-security/actions/runs/51553795372/job/159331942625) | 469.2 | 46.7 | 153.3 | 267.0 | 0.49 | 0.089 | 0.175 | 657.4 | 19.8 / 29.0 |

**Memory interpretation:** the early observed Wazuh ~2.8 GiB cgroup charge is not resident process memory. The settled trial breakdown shows that most of the charge is inactive file cache and reclaimable slab. Anonymous memory was actually lower in Wazuh than Fleet. These categories are kernel accounting; no actual memory-pressure test established how quickly they reclaim. Wazuh startup scan overhead remains worth investigating, especially on developer laptops.

**Central server interpretation:** measured Wazuh full stack includes manager, indexer and dashboard; Fleet includes Fleet, MySQL and Redis. Fleet stores results on the receiver without providing an equivalent full indexed/SIEM storage pipeline in this harness. At identical fixture volume, full Wazuh final Docker memory was approximately 3.6–3.9× higher in these two settled trials. Not a sizing or retention forecast. Full-server startup was similar; endpoint enrollment was slower with Wazuh in these tests.

**I/O caution:** in [the first full-stack FIM run](https://github.com/0xmichalis/endpoint-security/actions/runs/51550343487), final cumulative Docker block-I/O counters (read/write) for the Wazuh manager were 16.1/33.9 GB and 17.3/34.4 GB; Fleet MySQL counters were 66.5 MB/1.46 GB and 135 MB/2.75 GB. Much occurred early, and the manager and MySQL are different components. These are cumulative block-device activity counters, neither retained storage nor endpoint writes nor attributable process I/O. See [Docker stats reference](https://docs.docker.com/reference/cli/docker/container/stats/). Do not use them to estimate monthly disk usage or cost.

## Operational comparison and next step

- **Fleet:** inventory, compliance/osquery queries, device-management workflows, and policy/script automation (some continuous automation features require Premium; see [Fleet automation](https://fleetdm.com/guides/automations) and [pricing](https://fleetdm.com/pricing/)). Observed high fixture completeness; administratively smaller server topology. A scheduled query necessarily trades delivery latency against reporting frequency/load.
- **Wazuh:** built-in centralized rule evaluation, FIM, vulnerability detection and event-driven [active response](https://documentation.wazuh.com/current/user-manual/capabilities/active-response/) capabilities. Lower observed steady-state FIM delivery latency and low anonymous agent memory, but additional storage/search components and readiness/recall risks. No active response was executed.
- **Developer supply-chain coverage:** retain Bumblebee for installed ecosystem inventory/exposure and OSV-Scanner for known project dependency advisories. Neither replaces runtime telemetry. No vulnerability-scan accuracy or malware efficacy benchmark was performed.
- **Pilot acceptance:** before a switch, run separate, matched Linux endpoint and server VMs with native readiness, replay the same fixture after restart and during real build loads, verify sustained delivery and bounded storage/CPU at controlled WAN latency, and test macOS with real permissions independently. Measure native rule-triggered harmless response end-to-end separately from delivery. Wazuh [FIM modes](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/basic-settings.html) differ on macOS; Fleet EndpointSecurity permissions must also be verified. Do not mix auditd and the osquery Audit publisher ([osquery process auditing](https://osquery.readthedocs.io/en/stable/deployment/process-auditing/)).

## Validity and scope

- Successful trials used fresh 4-vCPU cloud runners with approximately 15–16 GiB RAM and adequate disk; the reported CPU models/kernel vary. They are matched by capacity, not identical physical hosts. One earlier Fleet FIM sampler reported one error but all generated paths were received; remaining successful FIM trials and process trials had zero sampler errors. No extrapolation to fleet-wide CPU/network scaling, WAN delivery, long-term retention, actual development-build performance, macOS, Kubernetes, detection precision, malicious behavior, prevention or quarantine. In particular, observed path recall isn't attack detection recall.
- The initial setup attempt failed because of test credentials and readiness-check logic before a valid benchmark; these are not scored as product detection misses. Wazuh manager-only trials explicitly exclude indexing/dashboard and disable vulnerability indexing; compare full stacks only for server sizing.
- Reproducible configuration and source references are in the [benchmark README](README.md). The measured release is Wazuh 4.14.10, not the newer [4.14.12](https://documentation.wazuh.com/current/release-notes/release-4-14-12.html) patch or [5.0.0](https://documentation.wazuh.com/current/release-notes/release-5-0-0.html) major version. No claim is made about those versions.
