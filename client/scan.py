#!/usr/bin/env python3
"""Run an unprivileged scan and report only exact catalog matches."""
import argparse
import json
import fcntl
import os
import pathlib
import resource
import subprocess
import tempfile
import urllib.parse
import urllib.request
import uuid

MAX_BYTES = 256 * 1024
MAX_OUTPUT = 4 * 1024 * 1024
KEYS = ("ecosystem", "package_name", "version", "catalog_id", "severity", "confidence")


def build_report(raw, device):
    if len(raw) > MAX_OUTPUT:
        raise ValueError("oversized scanner output")
    findings = []
    summary = None
    run_id = None
    for line in raw.splitlines():
        record = json.loads(line)
        if summary is not None:
            raise ValueError("records after summary")
        run_id = run_id or record.get("run_id")
        if not run_id or record.get("run_id") != run_id:
            raise ValueError("mixed scan records")
        if record.get("record_type") == "scan_summary":
            summary = record
        if record.get("record_type") == "finding":
            findings.append({key: record[key] for key in KEYS})
    if (not summary or summary.get("status") != "complete" or summary.get("timed_out", False)
            or summary.get("findings_emitted") != len(findings) or len(findings) > 512):
        raise ValueError("incomplete or oversized scan")
    payload = json.dumps({"device_id": device, "findings": findings}).encode()
    if len(payload) > MAX_BYTES:
        raise ValueError("oversized report")
    return payload


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=pathlib.Path, required=True)
    parser.add_argument("--test-http", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    config = json.loads(args.config.read_text())
    url = urllib.parse.urlsplit(config["endpoint"])
    if url.scheme != "https" and not (args.test_http and url.scheme == "http" and url.hostname in ("localhost", "127.0.0.1")):
        raise SystemExit("HTTPS endpoint required")
    if url.path or url.query or url.fragment or url.username or not url.hostname:
        raise SystemExit("endpoint must be an origin")
    token = pathlib.Path(config["token_file"]).read_text().strip()
    if len(token) < 32:
        raise SystemExit("invalid token")
    lock = args.config.parent / "scan.lock"
    with lock.open("a") as lockfile:
        fcntl.flock(lockfile, fcntl.LOCK_EX | fcntl.LOCK_NB)
        run_scans(config, token)


def run_scans(config, token):
    all_findings = []
    for profile in config.get("profiles", ["baseline", "project"]):
        if profile not in ("baseline", "project"):
            raise ValueError("unsupported scan profile")
        all_findings.extend(scan_profile(config, profile))
    if len(all_findings) > 512:
        raise ValueError("too many findings")
    payload = json.dumps({"device_id": uuid.UUID(config["device_id"]).hex, "findings": all_findings}).encode()
    if len(payload) > MAX_BYTES:
        raise ValueError("oversized report")
    send(config, token, payload)


def scan_profile(config, profile):
    with tempfile.TemporaryFile() as output:
        def limit():
            resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_OUTPUT, MAX_OUTPUT))
        cmd = [config["scanner"], "scan", "--profile", profile,
               "--exposure-catalog", config["catalog"], "--findings-only", "--max-duration", "10m"]
        if profile == "project":
            cmd.extend(["--root", config["root"]])
        subprocess.run(cmd, stdout=output, stderr=subprocess.DEVNULL, check=True, timeout=630, preexec_fn=limit)
        output.seek(0)
        return json.loads(build_report(output.read(MAX_OUTPUT + 1), uuid.UUID(config["device_id"]).hex))["findings"]

def send(config, token, payload):
    request = urllib.request.Request(config["endpoint"] + "/v1/findings", data=payload,
                                     headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    # Never forward credentials through redirects.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    with urllib.request.build_opener(NoRedirect()).open(request, timeout=15) as result:
        if result.status != 204:
            raise RuntimeError("unexpected collector response")


if __name__ == "__main__":
    main()
