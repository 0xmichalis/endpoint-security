"""Run an unprivileged scan and report only reviewed catalog matches."""
import argparse
import fcntl
import hashlib
import http.client
import json
import os
import re
import resource
import stat
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

MAX_BYTES = 256 * 1024
MAX_OUTPUT = 4 * 1024 * 1024
MAX_TOKEN_FILE = 101 + 2  # ep1.<device ID>.<256-bit secret> and an optional CRLF.
MAX_FINDINGS = 512
PROFILES = ("baseline", "project")
KEYS = ("ecosystem", "package_name", "version", "catalog_id", "confidence")


def read_file(path, limit):
    path = Path(path)
    if not path.is_file():
        raise ValueError("expected a regular file")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("file too large")
    return data


def read_token(path):
    def private_file(name, flags):
        return os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK)

    try:
        with open(path, "rb", opener=private_file) as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise SystemExit("Invalid device token file permissions")
            raw = stream.read(MAX_TOKEN_FILE + 1)
    except OSError:
        raise SystemExit("Device token file unavailable") from None
    match = re.fullmatch(rb"(ep1\.([0-9a-f]{32})\.[0-9a-f]{64})(?:\r?\n)?", raw)
    if not match:
        raise SystemExit("Invalid device token")
    return match[2].decode("ascii"), match[1].decode("ascii")


def check_root(path):
    root = Path(path)
    if (root.resolve(strict=True) != root or root in (Path.home().resolve(), Path("/"))
            or not root.is_dir() or not os.access(root, os.R_OK | os.X_OK)):
        raise ValueError("unavailable project directory")
    return root.stat()


def check_endpoint(endpoint):
    if not isinstance(endpoint, str) or any(char.isspace() for char in endpoint):
        raise SystemExit("Invalid collector origin")
    url = urllib.parse.urlsplit(endpoint)
    if url.scheme != "https":
        raise SystemExit("HTTPS endpoint required")
    if (not url.hostname or url.username is not None or url.port == 0
            or url.path or url.query or url.fragment or url.geturl() != endpoint):
        raise SystemExit("Endpoint must be an origin")


def parse_findings(raw, profile, wildcard_ids):
    if len(raw) > MAX_OUTPUT:
        raise ValueError("oversized scanner output")
    findings = []
    summary = None
    run_id = None
    for line in raw.splitlines():
        record = json.loads(line)
        if summary is not None or not isinstance(record, dict):
            raise ValueError("invalid scan record")
        run_id = run_id or record.get("run_id")
        if (not isinstance(run_id, str) or not run_id or record.get("run_id") != run_id
                or record.get("profile") != profile):
            raise ValueError("mixed scan records")
        if record.get("record_type") == "scan_summary":
            summary = record
            continue
        if record.get("record_type") != "finding" or record.get("finding_type") != "package_exposure":
            raise ValueError("unexpected scan record")
        if len(findings) >= MAX_FINDINGS:
            raise ValueError("too many findings")
        finding = {key: record[key] for key in KEYS}
        finding["severity"] = record.get("severity", "unknown")
        # v0.2.1 distinguishes exact and wildcard matches under a shared ID
        # only in evidence. If that wording changes, keep the version private.
        exact = f"exact name+version match (version={finding['version']})"
        if finding["catalog_id"] in wildcard_ids and record.get("evidence") != exact:
            finding["version"] = "*"
        findings.append(finding)
    if (not summary or summary.get("status") != "complete" or summary.get("timed_out") is not False
            or type(summary.get("findings_emitted")) is not int
            or summary["findings_emitted"] != len(findings)):
        raise ValueError("incomplete scan")
    return findings


def scan_profile(config, profile, wildcard_ids):
    cmd = [config["scanner"], "scan", "--profile", profile,
           "--exposure-catalog", config["catalog"], "--findings-only", "--max-duration", "10m"]
    if profile == "project":
        cmd.extend(["--root", config["root"]])

    def limit():
        resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_OUTPUT, MAX_OUTPUT))

    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as diagnostics:
        # All arguments are separate. The installed binary never invokes project tooling.
        subprocess.run(cmd, stdout=output, stderr=diagnostics, check=True, timeout=630, preexec_fn=limit)  # noqa: S603
        # v0.2.1 can report status=complete after parse errors or access denials.
        # OS-protected locations are expected only in the default baseline.
        diagnostics.seek(0)
        for line in diagnostics:
            level = json.loads(line)["level"]
            if level != "info" and not (level == "debug" and profile == "baseline"):
                raise SystemExit(f"Bumblebee skipped metadata in {profile}. Withholding incomplete scan.")
        output.seek(0)
        return parse_findings(output.read(MAX_OUTPUT + 1), profile, wildcard_ids)


def run_scans(config, token):
    if "profiles" in config and config["profiles"] != list(PROFILES):
        raise ValueError("both scan profiles are required")
    if not isinstance(config["device_id"], str):
        raise TypeError("invalid device")
    device = uuid.UUID(config["device_id"]).hex
    root = check_root(config["root"])
    catalog = read_file(config["catalog"], MAX_OUTPUT)
    entries = json.loads(catalog)["entries"]
    if not isinstance(entries, list) or not entries:
        raise ValueError("empty exposure catalog")
    wildcard_ids = {entry["id"] for entry in entries if entry["versions"] == ["*"]}

    # Both profiles must use the same catalog even during an operator update.
    findings = []
    with tempfile.TemporaryDirectory() as temp:
        snapshot = Path(temp) / "catalog.json"
        snapshot.write_bytes(catalog)
        scan_config = {**config, "catalog": str(snapshot)}
        for profile in PROFILES:
            findings.extend(scan_profile(scan_config, profile, wildcard_ids))
            if len(findings) > MAX_FINDINGS:
                raise ValueError("too many findings")
    if not os.path.samestat(root, check_root(config["root"])):
        raise ValueError("project directory changed during scan")
    report = {"device_id": device, "findings": findings, "sent_at": int(time.time()),
              "catalog_sha256": hashlib.sha256(catalog).hexdigest()}
    payload = json.dumps(report, ensure_ascii=False, separators=(",", ":")).encode()
    if len(payload) > MAX_BYTES:
        raise ValueError("oversized report")
    send(config, token, payload)


def send(config, token, payload):
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    # check_endpoint requires a bare HTTPS origin. Redirects cannot forward the credential.
    request = urllib.request.Request(  # noqa: S310
        config["endpoint"] + "/v1/findings", data=payload, headers={"Content-Type": "application/json"},
    )
    request.add_unredirected_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=15) as result:
            if result.status != 204:
                raise SystemExit("Unexpected collector response")
    except urllib.error.HTTPError as error:
        error.close()
        raise SystemExit(f"Collector returned HTTP {error.code}") from None
    except (OSError, ValueError, http.client.HTTPException):
        raise SystemExit("Could not reach collector") from None


def main():
    if os.geteuid() == 0:
        raise SystemExit("Run the scanner as the developer")
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    args = parser.parse_args()
    lock = args.config.parent / "scan.lock"
    with lock.open("a") as lockfile:
        fcntl.flock(lockfile, fcntl.LOCK_EX | fcntl.LOCK_NB)
        config = json.loads(read_file(args.config, MAX_BYTES))
        check_endpoint(config["endpoint"])
        device, token = read_token(config["token_file"])
        if device != config["device_id"]:
            raise SystemExit("Token belongs to another device")
        run_scans(config, token)


if __name__ == "__main__":
    try:
        main()
    except BlockingIOError:
        raise SystemExit("Scan already running") from None
    except (KeyError, TypeError, ValueError, OSError, RecursionError, subprocess.SubprocessError):
        # Paths, scanner output and request details must stay out of service logs.
        raise SystemExit("Invalid scan inputs or incomplete scan. No report sent.") from None
