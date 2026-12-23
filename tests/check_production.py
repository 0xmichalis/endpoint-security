"""Verify TLS, device binding, durable acknowledgement and export across replacement."""
import base64
import http.client
import json
import secrets
import ssl
import subprocess
import sys
import time
from pathlib import Path

from e2e import enroll

WORK = Path(sys.argv[1])
COMPOSE = sys.argv[2:]
RUNTIME = WORK / "runtime"


def prepare():
    mysql = secrets.token_hex(32)
    redis = secrets.token_hex(32)
    (RUNTIME / "mysql/root").write_text(secrets.token_hex(32))
    (RUNTIME / "mysql/password").write_text(mysql)
    (RUNTIME / "redis/redis.conf").write_text(
        "port 0\ntls-port 6379\ntls-cert-file /tls/tls.crt\ntls-key-file /tls/tls.key\n"
        "tls-ca-cert-file /tls/tls.crt\ntls-auth-clients no\nrequirepass " + redis + "\n"
    )
    config = {
        "mysql": {"address": "mysql:3306", "database": "fleet", "username": "fleet", "password": mysql,
                  "tls_server_name": "mysql"},
        "redis": {"address": "redis:6379", "password": redis, "tls_server_name": "redis"},
        "server": {"private_key": base64.b64encode(secrets.token_bytes(32)).decode()},
    }
    (RUNTIME / "fleet/config.yml").write_text(json.dumps(config))


def compose(*args):
    return subprocess.check_output([*COMPOSE, *args], text=True, timeout=90)


def port():
    return int(compose("port", "collector", "8080").strip().rsplit(":", 1)[1])


def post(target, expected, report=None, credential=None):
    client = http.client.HTTPSConnection("127.0.0.1", target, context=CONTEXT, timeout=5)
    try:
        headers = {"Content-Type": "application/json", "Authorization": "Bearer " + (credential or TOKEN)}
        client.request("POST", "/v1/findings", json.dumps(report or REPORT).encode(), headers)
        response = client.getresponse()
        assert response.status == expected, (response.status, expected)
    finally:
        client.close()


if __name__ == "__main__":
    if COMPOSE == ["prepare"]:
        prepare()
        raise SystemExit(0)

    DEVICE = (WORK / "device-id").read_text().strip()
    TOKEN = (WORK / ".endpoint-devices" / (DEVICE + ".token")).read_text().strip()
    CONTEXT = ssl.create_default_context(cafile=str(RUNTIME / "collector-tls/tls.crt"))
    REPORT = {"device_id": DEVICE, "sent_at": int(time.time()), "catalog_sha256": "c" * 64, "findings": []}
    target = port()
    post(target, 401, credential="legacy")
    post(target, 403, {**REPORT, "device_id": "0" * 32})
    post(target, 204)
    post(target, 409)
    post(target, 429, {**REPORT, "sent_at": REPORT["sent_at"] + 1})
    for attempt in range(20):
        logs = compose("logs", "--no-log-prefix", "--no-color", "collector")
        assert TOKEN not in logs and TOKEN.split(".")[-1] not in logs
        events = [json.loads(line) for line in logs.splitlines()]
        if any(event["event"] == "bumblebee_scan" for event in events):
            break
        time.sleep(0.25)
    else:
        raise AssertionError("Missing exported report")
    # Fleet must remain usable while ingestion is unavailable.
    compose("stop", "collector")
    fleet_port = int(compose("port", "fleet", "1337").strip().rsplit(":", 1)[1])
    enroll(f"https://127.0.0.1:{fleet_port}")
    config = json.loads((RUNTIME / "fleet/config.yml").read_text())
    logs = compose("logs", "fleet")
    for value in (config["mysql"]["password"], config["redis"]["password"], config["server"]["private_key"]):
        assert value not in logs
    compose("up", "--detach", "--force-recreate", "--no-deps", "--pull", "never",
            "--wait", "--wait-timeout", "60", "collector")
    post(port(), 409)
    (WORK / "runtime/verifiers" / DEVICE).unlink()
    post(port(), 401)
    print("Collector TLS, rejection, export, persistence and revocation passed")
