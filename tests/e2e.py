import json
import os
import pathlib
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid

ROOT = pathlib.Path(__file__).resolve().parents[1]
FLEET = "http://127.0.0.1:1337"
COLLECTOR = "http://127.0.0.1:8080"


def request(url, data=None, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, data=json.dumps(data).encode() if data is not None else None, headers=headers)
    with urllib.request.urlopen(req, timeout=15) as response:
        raw = response.read()
        return json.loads(raw) if raw else response.status


def denied(url, data, token, expected):
    try:
        request(url, data, token)
    except urllib.error.HTTPError as error:
        assert error.code == expected, error.code
    else:
        raise AssertionError("request should fail")


# Fleet's real setup and osquery enrollment protocol; synthetic agent identity.
admin_password = uuid.uuid4().hex + "Aa!"
setup = request(FLEET + "/api/v1/setup", {"admin":{"name":"PoC admin","email":"poc@example.invalid","password":admin_password,"password_confirmation":admin_password,"admin":True},"org_info":{"org_name":"PoC"},"server_url":"https://fleet.example.invalid"})
token = request(FLEET + "/api/v1/fleet/login", {"email":"poc@example.invalid","password":admin_password})["token"]
secret = uuid.uuid4().hex
request(FLEET + "/api/v1/fleet/spec/enroll_secret", {"spec":{"secrets":[{"secret":secret}]}}, token=token)
node = request(FLEET + "/api/v1/osquery/enroll", {"enroll_secret":secret,"host_identifier":"poc-" + uuid.uuid4().hex,"host_details":{"os_version":{"platform":"ubuntu","name":"Ubuntu","version":"24.04"},"system_info":{"hostname":"poc-test"}}})
assert node.get("node_key") and not node.get("node_invalid"), node
conf = request(FLEET + "/api/v1/osquery/config", {"node_key":node["node_key"]})
assert not conf.get("node_invalid"), conf
print("Fleet real API enrollment and config retrieval passed (synthetic agent)")

token = os.environ["INGEST_TOKEN"]
denied(COLLECTOR + "/v1/findings", {}, None, 401)
denied(COLLECTOR + "/v1/findings", {"unexpected":"secret"}, token, 400)
with tempfile.TemporaryDirectory() as temp:
    root = pathlib.Path(temp)
    (root/"package-lock.json").write_text(json.dumps({"name":"fixture","lockfileVersion":3,"packages":{"":{"name":"fixture"},"node_modules/poc-fixture-compromised":{"version":"0.0.1"}}}))
    (root/"token").write_text(token)
    device = uuid.uuid4().hex
    config = {"endpoint":COLLECTOR,"scanner":os.environ["BUMBLEBEE"],"root": temp,"catalog":str(ROOT/"config/catalog.json"),"token_file":str(root/"token"),"device_id":device,"profiles":["project"]}
    (root/"config.json").write_text(json.dumps(config))
    subprocess.run(["python3", str(ROOT/"client/scan.py"), "--config", str(root/"config.json"), "--test-http"], check=True, timeout=650)
    logs = subprocess.check_output(["docker","compose","logs","--no-color","collector"], text=True)
    assert device in logs and "poc-fixture-compromised" in logs, logs
    assert temp not in logs and token not in logs
    # Simulate a connection interrupted after valid JSON bytes, but before the
    # declared payload ends. It must not be logged as a new clean snapshot.
    short = json.dumps({"device_id": device, "findings": []}).encode()
    with socket.create_connection(("127.0.0.1", 8080), timeout=3) as sock:
        sock.sendall(("POST /v1/findings HTTP/1.1\r\nHost: localhost\r\n"
                      f"Authorization: Bearer {token}\r\nContent-Length: {len(short) + 1}\r\n"
                      "Connection: close\r\n\r\n").encode() + short)
        sock.shutdown(socket.SHUT_WR)
        with sock.makefile("rb") as response:
            assert b" 400 " in response.readline(256)
    after = subprocess.check_output(["docker", "compose", "logs", "--no-color", "collector"], text=True)
    assert [line for line in after.splitlines() if device in line] == [line for line in logs.splitlines() if device in line]
print("Real Bumblebee fixture match, delivery, secret redaction, and auth rejection passed")
