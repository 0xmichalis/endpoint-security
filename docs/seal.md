# SEAL control review

**Status — open controls, promotion blocked.** This is a self-assessment for Fleet, the Bumblebee client, ingestion and their delivery paths. Record environment-specific evidence privately for each release. [SEAL's certification guidelines](https://frameworks.securityalliance.org/certs/certification-guidelines/) describe the separate independent assessment process.

Use [DevOps & Infrastructure 1.1](https://frameworks.securityalliance.org/certs/sfc-devops-infrastructure/) for both [deployment targets](production.md). Each row lists what the repository supplies and what the responsible operator still needs to demonstrate. A passing build alone cannot close a row.

| Control | Repository evidence | Required before production |
| --- | --- | --- |
| di-1.1.1 | [Operating procedures](production.md) | Name the accountable security owner and backup. Record who controls access, reviews releases and leads escalation. |
| di-1.1.2 | [Release and recovery steps](production.md) | Adopt and distribute an operating policy. Review annually and after major changes or incidents. |
| di-1.1.3 | [Disposable test services](../tests/production.sh) and isolated credentials | Enforce per-repository development isolation, separate privileged profiles and exclusion of production credentials. |
| di-1.1.4 | [Scanner build](../client/build-scanner.sh) and [pinned CI tools](../tests/security-tools.sh) | Maintain an approved tool and extension inventory. Review installer provenance, AI data handling and unused access at least annually. |
| di-2.1.1 | [Branch rules](https://github.com/0xmichalis/endpoint-security/settings/rules) and required CI | Enforce signatures and independent multi-party review on protected branches. Verify least privilege, individual accounts and phishing-resistant MFA. |
| di-2.1.2 | [Secret scanning and push protection](https://github.com/0xmichalis/endpoint-security/settings/security_analysis), [pre-commit scan](../.githooks/pre-commit) and [CI](../.github/workflows/test.yml) | Roll out the hook to every contributor. Test detection and revocation. Keep evidence of alert triage and rotation. |
| di-2.1.3 | [Fork workflow approvals](https://github.com/0xmichalis/endpoint-security/settings/actions) for all outside contributors | Require additional reviewers for external contributions. Compare new commits and rewrites before approving execution or merge. |
| di-2.1.4 | Immutable server image references, checked tool hashes, [catalog import](../config/build_catalog.py), [dependency scans](../deploy/check-release.sh) | Resolve Fleet findings. Verify supplier identity and release notes for each change. Schedule recurring dependency and campaign review. |
| di-3.1.1 | Read-only hosted CI, action commit pins and a digest check against Buildx metadata | Protect pipeline edits with independent approval. Use pinned release runners, controlled egress, verifiable build records and dedicated least-privilege deployers. The hosted runner label can change. |
| di-3.1.2 | [Device isolation](../config/device.py), runtime file mounts and no deployment secrets in CI | Prove secret-manager access is limited to workload identities, encrypted storage, automatic rotation and emergency revocation. The developer can read their own reporting credential. |
| di-3.1.3 | Ruff security rules, ShellCheck, Gitleaks, Trivy and [TLS integration tests](../tests/check_production.py) | Review findings, test both staging environments and retain independent sign-off on the exact artifact. |
| di-4.1.1 | [Compose](../deploy/compose.yaml) and [Kubernetes](../deploy/kubernetes.yaml) with configuration checks | Manage gateways, databases, network policy enforcement, host firewalls and the deployment pipeline as reviewed infrastructure code. |
| di-4.1.2 | Non-root services, dropped capabilities, no pod API token | Enforce approved, expiring operator access. Alert on emergency use. Audit every administrative session. |
| di-4.1.3 | [Persistent receipts and replay checks](../collector/journal.py) | Set recovery objectives. Automate independent encrypted backups. Demonstrate timed restoration of the stores, verifiers and Fleet keys. |
| di-4.1.4 | Structured scan and rejection events, Fleet log settings, readiness checks | Verify cloud and identity audit trails, alerts for administrative changes and drift, provider notifications and the provider-outage plan. |

## Other applicable controls

- [Identity & Accounts 1.0](https://frameworks.securityalliance.org/certs/sfc-identity-accounts/) — Apply `ida-1.1.1–2`, `ida-2.1.1–3`, `ida-3.1.1` and `ida-4.1.1–2` to administrative identities, the registry, CI and third parties. Keep an owner and inventory, organizational recovery methods, takeover alerts and hardware-backed MFA. Revoke departures within 24 hours, immediately on suspected compromise. Review privileged access quarterly and other access annually.
- [Incident Response 1.1](https://frameworks.securityalliance.org/certs/sfc-incident-response/) — For `ir-1.1.1–2`, `ir-2.1.1–4`, `ir-3.1.1`, `ir-4.1.1–3` and `ir-5.1.1`, assign roles and backup contacts, review contacts quarterly, exercise [the response procedure](production.md#monitoring-and-response) at least annually and retain corrective actions. Demonstrate around-the-clock paging, restricted incident channels, tamper-evident logging and approved retention. Protocol transaction and signer procedures require a wider organizational review.
- [Endpoint guidance](https://frameworks.securityalliance.org/opsec/endpoint/overview/) — Follow the current guidance alongside the [checklist history](https://frameworks.securityalliance.org/certs/changelog/). Verify disk encryption, strong device authentication, MDM enforcement, EDR coverage, patching and centralized logs on each managed host. Fleet enrollment and a successful catalog scan alone cannot establish those controls.

## Contributor check

In a fresh clone with [Gitleaks](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1) on `PATH`, run from the repository root. If the repository already has a hook manager, integrate [.githooks/pre-commit](../.githooks/pre-commit) there to preserve existing hooks.

```sh
git config --local core.hooksPath .githooks
```

```sh
.githooks/pre-commit
```

The hook must reject staged credentials, including the [device token format](../.gitleaks.toml), without echoing them. If a secret escaped, revoke or rotate it immediately, check access logs, remove remaining copies and retain the evidence in the incident system.
