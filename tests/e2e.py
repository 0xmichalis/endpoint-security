"""Verify the Compose services with a synthetic osquery host and real scans."""
import json
import os
import plistlib
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COLLECTOR = os.environ.get("COLLECTOR")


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


def enroll(fleet):
    password = uuid.uuid4().hex + "Aa!"
    login = {"email": "poc@example.invalid", "password": password}
    request(fleet + "/api/v1/setup", {
        "admin": {**login, "name": "PoC admin", "password_confirmation": password, "admin": True},
        "org_info": {"org_name": "PoC"}, "server_url": "https://fleet.example.invalid",
    })
    token = request(fleet + "/api/v1/fleet/login", login)["token"]
    secret = uuid.uuid4().hex
    request(fleet + "/api/v1/fleet/spec/enroll_secret", {"spec": {"secrets": [{"secret": secret}]}}, token)
    node = request(fleet + "/api/v1/osquery/enroll", {
        "enroll_secret": secret, "host_identifier": "poc-" + uuid.uuid4().hex,
        "host_details": {"os_version": {"platform": "ubuntu", "name": "Ubuntu", "version": "24.04"},
                         "system_info": {"hostname": "poc-test"}},
    })
    assert node.get("node_key") and not node.get("node_invalid")
    conf = request(fleet + "/api/v1/osquery/config", {"node_key": node["node_key"]})
    assert not conf.get("node_invalid") and isinstance(conf["options"], dict)
    print("Fleet setup, synthetic osquery enrollment and config retrieval passed")


def interrupted_upload(report, token):
    # A complete JSON value is still a truncated upload if more bytes were promised.
    short = json.dumps({**report, "sent_at": int(time.time())}).encode()
    with socket.create_connection(("127.0.0.1", 8080), timeout=3) as sock:
        sock.sendall(("POST /v1/findings HTTP/1.1\r\nHost: localhost\r\n"
                      f"Authorization: Bearer {token}\r\nContent-Length: {len(short) + 1}\r\n"
                      "Connection: close\r\n\r\n").encode() + short)
        sock.shutdown(socket.SHUT_WR)
        with sock.makefile("rb") as response:
            assert b" 400 " in response.readline(256)


def lockfile(directory, package, version):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "package-lock.json").write_text(json.dumps({
        "name": "fixture", "lockfileVersion": 3,
        "packages": {"": {"name": "fixture"}, f"node_modules/{package}": {"version": version}},
    }))


def install_client(home, project):
    # Keep the host's real schedulers off PATH. Use the pinned binary built in CI.
    tools = home / "bin"
    tools.mkdir()
    for name in ("bash", "chmod", "cp", "dirname", "id", "mkdir", "mktemp", "python3", "rm"):
        (tools / name).symlink_to(shutil.which(name))
    for name, body in {
        "uname": "echo Darwin",
        "launchctl": 'echo "$1" >> "$HOME/launchctl.calls"',
        "go": 'mkdir -p "$GOBIN"\ncp "$HOME/bin/test-scanner" "$GOBIN/bumblebee"',
        # A temporary HOME alone still scans the runner's shared package trees.
        # Keep both real profiles confined to this test's inert metadata.
        "test-scanner": (
            'if [ "$1" = scan ]; then\n'
            '  [ "$2" = --profile ] || exit 1\n'
            '  case "$3" in\n'
            '    baseline) set -- "$@" --root "$HOME/.nvm/versions" ;;\n'
            '    project) case " $* " in *" --root $HOME/code "*) ;; *) exit 1 ;; esac ;;\n'
            '    *) exit 1 ;;\n'
            '  esac\n'
            'fi\n'
            'exec "$BUMBLEBEE" "$@"'
        ),
    }.items():
        command = tools / name
        command.write_text("#!/bin/sh\n" + body + "\n")
        command.chmod(0o700)
    env = {"HOME": str(home), "PATH": str(tools), "SSL_CERT_FILE": os.environ["SSL_CERT_FILE"],
           "BUMBLEBEE": os.environ["BUMBLEBEE"]}
    subprocess.run(
        ["bash", ROOT / "client/install.sh", COLLECTOR, project, home / "catalog.json", home / "token"],
        check=True, timeout=660, env=env,
    )
    assert (home / "launchctl.calls").read_text().splitlines() == ["bootout", "bootstrap"]
    job = plistlib.loads((home / "Library/LaunchAgents/local.endpoint-poc.plist").read_bytes())
    schedule = job["StartCalendarInterval"]
    assert schedule["Hour"] == 12 and 0 <= schedule["Minute"] < 60
    return job["ProgramArguments"], env


def check_scans(home):
    private = Path(os.environ["TEST_VERIFIERS"]).parent

    def provision(*args):
        return subprocess.check_output(
            ["python3", ROOT / "config/device.py", *args], cwd=private.parent, timeout=5, text=True,
        ).strip()

    def credential(device):
        return (private / (device + ".token")).read_text().strip()

    device = os.environ["TEST_DEVICE_ID"]
    peer = provision("issue")
    token = credential(device)
    other = credential(peer)
    route = COLLECTOR + "/v1/findings"
    report = {"device_id": device, "findings": [], "sent_at": int(time.time()), "catalog_sha256": "a" * 64}
    denied(COLLECTOR + "/healthz", None, None, 404)
    denied(route, {}, None, 401)
    denied(route, {"unexpected": "secret"}, token, 400)
    denied(route, report, other, 403)
    project = home / "code"
    # Metadata only. No package is downloaded or run.
    lockfile(project, "@antv/g2", "5.5.8")
    lockfile(home / ".nvm/versions", "baseline-fixture", "file:private-spec")
    catalog = json.loads((ROOT / "config/catalog.json").read_text())
    # One advisory can cover both a specific version and a whole package.
    advisory = next(e["id"] for e in catalog["entries"] if e["package"] == "@antv/g2")
    catalog["entries"].append({"id": advisory, "ecosystem": "npm",
                               "package": "baseline-fixture", "versions": ["*"]})
    (home / "catalog.json").write_text(json.dumps(catalog))
    (home / "token").write_text(token)
    cmd, env = install_client(home, project)
    installed = home / ".local/share/endpoint-poc"
    assert json.loads((installed / "config.json").read_text())["device_id"] == device
    assert (installed / "token").is_file()
    subprocess.run(
        ["bash", ROOT / "client/install.sh", "--managed", COLLECTOR, project, home / "catalog.json", home / "token"],
        check=True, timeout=660, env=env,
    )
    assert not (installed / "token").exists()
    assert json.loads((installed / "config.json").read_text())["token_file"] == str(home / "token")
    (project / "package-lock.json").write_text("{")
    incomplete = subprocess.run(cmd, check=False, timeout=660, env=env, capture_output=True)
    assert incomplete.returncode and b"incomplete scan" in incomplete.stderr
    assert token.encode() not in incomplete.stderr and str(home).encode() not in incomplete.stderr
    interrupted_upload(report, token)
    provision("rotate", device)
    updated = credential(device)
    denied(route, report, token, 401)
    (home / "token").write_text(updated)
    lockfile(project, "@antv/g2", "5.5.8")
    subprocess.run(cmd, check=True, timeout=660, env=env)
    provision("revoke", device)
    denied(route, report, updated, 401)
    assert request(route, {**report, "device_id": peer}, other) == 204
    logs = subprocess.check_output(
        ["docker", "compose", "logs", "--no-color", "--no-log-prefix", "collector"], text=True, timeout=15,
    )
    assert not any(value in logs for value in (str(home), token, updated, other, "private-spec"))
    events = [json.loads(line) for line in logs.splitlines()]
    assert [event["device_id"] for event in events] == [device, device, device, peer]
    event = events[0]
    assert event["event"] == "bumblebee_scan"
    assert [(f["package_name"], f["version"], f["severity"]) for f in event["findings"]] == [
        ("baseline-fixture", "*", "unknown"), ("@antv/g2", "5.5.8", "critical"),
    ]
    print("Both Bumblebee profiles, real catalog, HTTPS, redaction and device isolation passed")


if __name__ == "__main__":
    enroll("http://127.0.0.1:1337")
    with tempfile.TemporaryDirectory() as temp:
        check_scans(Path(temp).resolve())
