"""Verify the Compose services with a synthetic osquery host and real scans."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FLEET = "http://127.0.0.1:1337"
COLLECTOR = os.environ["COLLECTOR"]


def request(url, data=None, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    body = json.dumps(data).encode() if data is not None else None
    with urllib.request.urlopen(urllib.request.Request(url, body, headers), timeout=15) as response:
        raw = response.read()
        return json.loads(raw) if raw else response.status


def denied(url, data, token, expected):
    try:
        request(url, data, token)
    except urllib.error.HTTPError as error:
        error.close()
        assert error.code == expected, error.code
    else:
        raise AssertionError("request should fail")


def enroll():
    password = uuid.uuid4().hex + "Aa!"
    login = {"email": "poc@example.invalid", "password": password}
    request(FLEET + "/api/v1/setup", {
        "admin": {**login, "name": "PoC admin", "password_confirmation": password, "admin": True},
        "org_info": {"org_name": "PoC"}, "server_url": "https://fleet.example.invalid",
    })
    token = request(FLEET + "/api/v1/fleet/login", login)["token"]
    secret = uuid.uuid4().hex
    request(FLEET + "/api/v1/fleet/spec/enroll_secret", {"spec": {"secrets": [{"secret": secret}]}}, token)
    node = request(FLEET + "/api/v1/osquery/enroll", {
        "enroll_secret": secret, "host_identifier": "poc-" + uuid.uuid4().hex,
        "host_details": {"os_version": {"platform": "ubuntu", "name": "Ubuntu", "version": "24.04"},
                         "system_info": {"hostname": "poc-test"}},
    })
    assert node.get("node_key") and not node.get("node_invalid")
    conf = request(FLEET + "/api/v1/osquery/config", {"node_key": node["node_key"]})
    assert not conf.get("node_invalid") and isinstance(conf["options"], dict)
    print("Fleet setup, synthetic osquery enrollment and config retrieval passed")


def interrupted_upload(device, token):
    # A complete JSON value is still a truncated upload if more bytes were promised.
    short = json.dumps({"device_id": device, "findings": []}).encode()
    with socket.create_connection(("127.0.0.1", 8080), timeout=3) as sock:
        sock.sendall(("POST /v1/findings HTTP/1.1\r\nHost: localhost\r\n"
                      f"Authorization: Bearer {token}\r\nContent-Length: {len(short) + 1}\r\n"
                      "Connection: close\r\n\r\n").encode() + short)
        sock.shutdown(socket.SHUT_WR)
        with sock.makefile("rb") as response:
            assert b" 400 " in response.readline(256)


def lockfile(directory, package, version):
    directory.mkdir(parents=True)
    (directory / "package-lock.json").write_text(json.dumps({
        "name": "fixture", "lockfileVersion": 3,
        "packages": {"": {"name": "fixture"}, f"node_modules/{package}": {"version": version}},
    }))


def check_scans(home):
    token = os.environ["INGEST_TOKEN"]
    denied(COLLECTOR + "/healthz", None, None, 404)
    denied(COLLECTOR + "/v1/findings", {}, None, 401)
    denied(COLLECTOR + "/v1/findings", {"unexpected": "secret"}, token, 400)
    project = home / "code"
    lockfile(project, "poc-fixture-compromised", "0.0.1")
    lockfile(home / ".nvm/versions", "baseline-fixture", "file:private-spec")
    catalog = json.loads((ROOT / "config/catalog.json").read_text())
    catalog["entries"].append({"id": "baseline", "ecosystem": "npm",
                               "package": "baseline-fixture", "versions": ["*"]})
    (home / "catalog.json").write_text(json.dumps(catalog))
    (home / "token").write_text(token)
    device = uuid.uuid4().hex
    config = {"endpoint": COLLECTOR, "scanner": os.environ["BUMBLEBEE"], "root": str(project),
              "catalog": str(home / "catalog.json"), "token_file": str(home / "token"), "device_id": device}
    (home / "config.json").write_text(json.dumps(config))
    env = {"HOME": str(home), "PATH": os.environ["PATH"], "SSL_CERT_FILE": os.environ["SSL_CERT_FILE"]}
    cmd = [sys.executable, ROOT / "client/scan.py", "--config", home / "config.json"]
    subprocess.run(cmd, check=True, timeout=660, env=env)
    (project / "package-lock.json").write_text("{")
    incomplete = subprocess.run(cmd, check=False, timeout=660, env=env, capture_output=True)
    assert incomplete.returncode and b"incomplete scan" in incomplete.stderr
    assert token.encode() not in incomplete.stderr and str(home).encode() not in incomplete.stderr
    interrupted_upload(device, token)
    logs = subprocess.check_output(
        ["docker", "compose", "logs", "--no-color", "--no-log-prefix", "collector"], text=True, timeout=15,
    )
    assert str(home) not in logs and token not in logs and "private-spec" not in logs
    event = json.loads(logs)
    assert event["device_id"] == device and event["event"] == "bumblebee_scan"
    assert [(f["package_name"], f["version"], f["severity"]) for f in event["findings"]] == [
        ("baseline-fixture", "*", "unknown"), ("poc-fixture-compromised", "0.0.1", "critical"),
    ]
    print("Both Bumblebee profiles, HTTPS routing, redaction and incomplete upload rejection passed")


if __name__ == "__main__":
    enroll()
    with tempfile.TemporaryDirectory() as temp:
        check_scans(Path(temp).resolve())
