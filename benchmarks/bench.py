"""Reproducible FIM comparison on a dedicated, disposable Linux GitHub runner."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path("/tmp/endpoint-bench-fixtures")
PROCESS_FIXTURES = Path("/tmp/endpoint-bench-processes")
FLEET_VERSION = "4.96.1"
WAZUH_VERSION = "4.14.10"
IDLE_SECONDS = 120
DRAIN_SECONDS = 90
SAMPLE_SECONDS = 5
POLL_SECONDS = 1
CASES = (("sparse", 20, 2.0), ("burst", 200, 0.02), ("sustained", 240, 0.5))
MAX_LOG_BYTES = 16 * 1024 * 1024
MAX_EVENTS = sum(case[1] for case in CASES)
assert MAX_EVENTS <= 1000


def run(args, cwd=None, timeout=600, capture=False, env=None, secret=()):
    result = subprocess.run(args, cwd=cwd, timeout=timeout, env=env,
                            stdout=subprocess.PIPE if capture else None,
                            stderr=subprocess.PIPE if capture else None, text=True)
    if result.returncode:
        # Never log commands or secrets passed to native enrollment tool.
        tail = (result.stderr or "")[-1000:]
        for value in secret:
            tail = tail.replace(value, "<redacted>")
        raise RuntimeError(f"{args[0]} returned {result.returncode}: {tail}")
    return result.stdout if capture else ""


def eventually(label, condition, seconds=240):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            if condition():
                return
        except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError):
            pass
        time.sleep(2)
    raise RuntimeError("Timed out: " + label)


def request(base, path, context, data=None, token=None, method=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(base + path, json.dumps(data).encode() if data is not None else None,
                                 headers, method=method)
    try:
        with urllib.request.urlopen(req, context=context, timeout=15) as result:
            raw = result.read()
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as error:
        # No raw response or credential-bearing values in public CI logs.
        # Only known field names and fixed validation labels may be reported.
        diagnostic = error.read(8192).decode("utf-8", errors="replace").lower()
        labels = ("server_url", "password", "password_confirmation", "email",
                  "agent_options", "command_line_flags", "automations_enabled",
                  "invalid", "required", "too long", "too short", "not supported")
        hints = [label for label in labels if label in diagnostic]
        raise RuntimeError(f"{method or 'GET/POST'} {path}: HTTP {error.code}; hints={hints}") from None


def mask(value):
    print("::add-mask::" + value, flush=True)


class Stack:
    def __init__(self, path, compose, service, log, agent_service, expected_containers=3, profile="full"):
        self.path = path
        self.compose = ["docker", "compose", "-p", "endpointbenchmark", "-f", str(compose)]
        self.service = service
        self.log = log
        self.agent_service = agent_service
        self.expected_containers = expected_containers
        self.profile = profile

    def dc(self, *args, **kwargs):
        return run([*self.compose, *args], cwd=self.path, **kwargs)

    def running_ids(self):
        return self.dc("ps", "-q", capture=True, timeout=15).split()

    def tail(self):
        # Only exact fixture paths from structured records are retained by the sampler.
        out = self.dc("exec", "-T", self.service, "tail", "-c", str(MAX_LOG_BYTES), self.log,
                      capture=True, timeout=15)
        return out

    def clean(self):
        subprocess.run(["sudo", "systemctl", "stop", self.agent_service],
                       timeout=60, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            self.dc("down", "-v", "--remove-orphans", timeout=120)
        except RuntimeError:
            print("Isolated stack cleanup failed", flush=True)


def fleet_stack(work, process_mode=False):
    # Reuse the exact current PoC image pins, omit unrelated Bumblebee collector.
    env = os.environ.copy()
    for key in ("MYSQL_ROOT_PASSWORD", "MYSQL_PASSWORD", "FLEET_SERVER_PRIVATE_KEY"):
        env[key] = secrets.token_hex(32)
        mask(env[key])
    rendered = json.loads(run(["docker", "compose", "-f", str(ROOT / "compose.yaml"),
                              "config", "--format", "json"], env=env, capture=True, timeout=30))
    rendered["services"].pop("collector")
    rendered.get("networks", {}).pop("ingest", None)
    # Cert is test-only; mount read-only; prefer root CA and verify localhost SAN.
    cert = work / "cert.pem"
    key = work / "key.pem"
    run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
         "-keyout", str(key), "-out", str(cert)], capture=True, timeout=30)
    run(["sudo", "chown", "100:101", str(key)], timeout=15)
    run(["sudo", "chmod", "0400", str(key)], timeout=15)
    svc = rendered["services"]["fleet"]
    svc["environment"].update(FLEET_SERVER_TLS="true", FLEET_SERVER_CERT="/bench/cert.pem",
                              FLEET_SERVER_KEY="/bench/key.pem")
    svc["volumes"].extend([{"type":"bind", "source":str(cert), "target":"/bench/cert.pem", "read_only":True},
                           {"type":"bind", "source":str(key), "target":"/bench/key.pem", "read_only":True}])
    # Original healthcheck uses HTTP; verify real TLS endpoint separately.
    svc.pop("healthcheck", None)
    compose = work / "fleet-compose.json"
    compose.write_text(json.dumps(rendered))
    compose.chmod(0o600)
    stack = Stack(work, compose, "fleet", "/logs/result.log", "orbit.service")
    stack.dc("pull", timeout=600)
    start = time.monotonic()
    stack.dc("up", "-d", timeout=300)
    ctx = ssl.create_default_context(cafile=str(cert))
    base = "https://localhost:1337"
    def ready():
        with urllib.request.urlopen(base+"/healthz", context=ctx, timeout=5) as r:
            return r.status == 200
    eventually("Fleet HTTPS health", ready, 300)
    server_seconds = time.monotonic() - start
    password = secrets.token_hex(16) + "Aa!"
    secret = secrets.token_hex(16)
    mask(password)
    mask(secret)
    login = {"email": "bench@example.invalid", "password": password}
    request(base,"/api/v1/setup",ctx,{"admin":{**login,"name":"Benchmark admin","password_confirmation":password,
                                             "admin":True},"org_info":{"org_name":"Bench"},"server_url":"https://fleet.example.invalid"})
    token = request(base,"/api/v1/fleet/login",ctx,login)["token"]
    mask(token)
    request(base,"/api/v1/fleet/spec/enroll_secret",ctx,{"spec":{"secrets":[{"secret":secret}]}},token)
    opts = request(base,"/api/v1/fleet/config",ctx,token=token)["agent_options"]
    conf = opts.setdefault("config", {})
    conf.setdefault("options", {}).update({"logger_tls_period": 5, "schedule_splay_percent": 0})
    flags = opts.setdefault("command_line_flags", {})
    if process_mode:
        # Only on disposable runners. osquery Audit cannot share the kernel
        # netlink socket with auditd. Do not mask journald or alter host policy.
        if subprocess.run(["systemctl","is-active","--quiet","auditd"],check=False).returncode == 0:
            run(["sudo","systemctl","stop","auditd"],timeout=30)
        flags.update({"disable_events":False,"enable_file_events":False,
                      "disable_audit":False,"audit_allow_config":True,
                      "audit_persist":True,"audit_allow_process_events":True,
                      "audit_allow_sockets":False})
        query_name = "bench-exec"
        query = f"SELECT path,pid,time FROM process_events WHERE path LIKE '{PROCESS_FIXTURES}/%';"
    else:
        conf["file_paths"] = {"bench":[str(FIXTURES)+"/%"]}
        flags.update({"disable_events":False,"enable_file_events":True})
        query_name = "bench-fim"
        query = "SELECT target_path, action, sha256 FROM file_events WHERE category = 'bench';"
    request(base,"/api/v1/fleet/config",ctx,{"agent_options":opts},token,method="PATCH")
    request(base,"/api/v1/fleet/queries",ctx,{"name":query_name,
            "query":query,"interval":5,"platform":"linux","logging":"differential_ignore_removals",
            "automations_enabled":True,"discard_data":True},token)
    archive = work / "fleetctl.tar.gz"
    run(["curl","-fLsS","--retry","3","-o",str(archive),
         f"https://github.com/fleetdm/fleet/releases/download/fleet-v{FLEET_VERSION}/fleetctl_v{FLEET_VERSION}_linux_amd64.tar.gz"])
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == "c570fa4d91fd4f572987cf3666aa307f34f0b64f05ab5e390eb31e70dd3b02ba"
    run(["tar","-xzf",str(archive),"-C",str(work)])
    cli = next(p for p in work.rglob("fleetctl") if p.is_file())
    agent_start = time.monotonic()
    # This package bundles vendor fleetd and honors its TUF signature checks.
    run([str(cli),"package","--type","deb","--fleet-url",base,"--enroll-secret",secret,
         "--fleet-certificate",str(cert),"--outfile",str(work/"fleet.deb")],
        cwd=work, capture=True, secret=(secret,), timeout=300)
    run(["sudo","apt-get","install","-y",str(work/"fleet.deb")],timeout=300)
    eventually("Fleet native host online", lambda: any(h.get("status") == "online"
               for h in request(base,"/api/v1/fleet/hosts",ctx,token=token).get("hosts",[])), 300)
    return stack, server_seconds, time.monotonic()-agent_start


def wazuh_manager_smoke_config(rendered, config, config_path):
    # Manager-only is an explicitly different topology. No indexer/dashboard,
    # no vulnerability-index claim; native manager alerts remain enabled.
    manager = rendered["services"]["wazuh.manager"]
    rendered["services"] = {"wazuh.manager": manager}
    manager["ports"] = [{"target": 1514, "published": "1514", "protocol": "tcp",
                         "host_ip": "127.0.0.1"}]
    # Keep certificate mounts for the official image startup and Filebeat, but
    # prevent indexer connection attempts to any external service.
    manager["environment"]["INDEXER_URL"] = "https://127.0.0.1:9200"
    mounts = [volume for volume in manager["volumes"]
              if volume["target"] == "/wazuh-config-mount/etc/ossec.conf"]
    if len(mounts) != 1:
        raise RuntimeError("Expected exactly one pinned manager config mount")
    mounts[0]["source"] = str(config_path)
    rendered["volumes"] = {name: volume for name, volume in rendered.get("volumes", {}).items()
                           if any(m.get("type") == "volume" and m.get("source") == name
                                  for m in manager["volumes"])}
    for tag in ("vulnerability-detection", "indexer"):
        config, count = re.subn(
            rf"(<{tag}>\s*<enabled>)yes(</enabled>)", r"\g<1>no\2", config, count=1)
        if count != 1:
            raise RuntimeError(f"Expected an enabled {tag} in the pinned config")
    return config


def wazuh_stack(work, manager_only=False, process_mode=False):
    # Official tagged upstream single-node stack. No public interfaces are exposed.
    repo = work / "wazuh-docker"
    run(["git","clone","--depth","1","--branch",f"v{WAZUH_VERSION}",
         "https://github.com/wazuh/wazuh-docker.git",str(repo)],timeout=120)
    directory = repo / "single-node"
    if not manager_only:
        run(["sudo","sysctl","-w","vm.max_map_count=262144"],timeout=20)
    run(["docker","compose","-p","endpointbenchcert","-f","generate-indexer-certs.yml",
         "run","--rm","generator"],cwd=directory,timeout=300)
    rendered = json.loads(run(["docker","compose","-f","docker-compose.yml","config","--format","json"],
                              cwd=directory,capture=True,timeout=30))
    for service in rendered["services"].values():
        for port in service.get("ports", []):
            port["host_ip"] = "127.0.0.1"
    if manager_only:
        original = directory / "config/wazuh_cluster/wazuh_manager.conf"
        smoke = directory / "bench-manager.conf"
        smoke.write_text(wazuh_manager_smoke_config(rendered, original.read_text(), smoke))
    compose = directory / "bench-compose.json"
    compose.write_text(json.dumps(rendered))
    compose.chmod(0o600)
    stack = Stack(directory, compose, "wazuh.manager","/var/ossec/logs/alerts/alerts.json","wazuh-agent.service",
                  expected_containers=1 if manager_only else 3,
                  profile="manager_only_smoke" if manager_only else "full")
    stack.dc("pull",timeout=600)
    start=time.monotonic()
    stack.dc("up","-d",timeout=300)
    # Full stack readiness: indexer authenticated via its CA, and manager native control.
    def health():
        # wazuh-control exits 1 whenever an optional daemon (e.g. clusterd)
        # is stopped, even when remoted and analysisd are healthy. Check the
        # exact required daemons instead of treating optional stops as errors.
        value = stack.dc("exec","-T","wazuh.manager","sh","-c",
                         '/var/ossec/bin/wazuh-control -j status; rc=$?; test "$rc" -le 1',
                         capture=True,timeout=15)
        status = json.loads(value)
        running = {d["daemon"] for d in status["data"] if d.get("status") == "running"}
        healthy = status.get("error") == 0 and {"wazuh-remoted", "wazuh-analysisd", "wazuh-db"} <= running
        if manager_only:
            return healthy
        idx = stack.dc("exec","-T","wazuh.indexer","curl","-fsS","--cacert",
                       "/usr/share/wazuh-indexer/config/certs/root-ca.pem",
                       "-u","admin:SecretPassword","https://wazuh.indexer:9200/_cluster/health",
                       capture=True,timeout=15)
        return healthy and json.loads(idx)["status"] in ("green","yellow")
    try:
        eventually("Wazuh manager" if manager_only else "Wazuh manager and indexer", health, 240)
    except RuntimeError:
        # Limited diagnostic: daemon names/states and container status only.
        # Do not log full manager logs or configuration, which may contain secrets.
        try:
            status = stack.dc("exec","-T","wazuh.manager","sh","-c",
                              '/var/ossec/bin/wazuh-control -j status; rc=$?; test "$rc" -le 1',
                              capture=True,timeout=15)
            states = json.loads(status).get("data", [])
            expected = {"wazuh-remoted","wazuh-analysisd","wazuh-db","wazuh-modulesd"}
            print("WAZUH_DAEMON_STATES="+json.dumps({d["daemon"]:d["status"] for d in states
                  if d.get("daemon") in expected and d.get("status") in ("running","stopped")}),flush=True)
        except (ValueError, KeyError, RuntimeError, subprocess.TimeoutExpired):
            print("Wazuh status unavailable",flush=True)
        stack.clean()
        raise
    # Dashboard must answer HTTPS too. CA is generated by official tool; verify via container hostname.
    if not manager_only:
        eventually("Wazuh dashboard", lambda: stack.dc("exec","-T","wazuh.dashboard","/usr/share/wazuh-dashboard/node/bin/node","-e",
        "const https=require('https');const fs=require('fs');https.get({hostname:'wazuh.dashboard',port:5601,ca:fs.readFileSync('/usr/share/wazuh-dashboard/certs/root-ca.pem'),path:'/api/status'},r=>{process.exit(r.statusCode<500?0:1)}).on('error',()=>process.exit(1))",
        capture=True,timeout=15) is not None, 240)
    server_seconds=time.monotonic()-start
    # Signed apt repository, exact version. All package/service changes are on disposable runner only.
    run(["curl","-fLsS","-o",str(work/"wazuh.asc"),"https://packages.wazuh.com/key/GPG-KEY-WAZUH"])
    run(["sudo","gpg","--batch","--yes","--dearmor","-o","/usr/share/keyrings/endpointbench-wazuh.gpg",
         str(work/"wazuh.asc")])
    source = work / "wazuh.list"
    source.write_text("deb [signed-by=/usr/share/keyrings/endpointbench-wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main\n")
    run(["sudo","cp",str(source),"/etc/apt/sources.list.d/endpointbench-wazuh.list"])
    run(["sudo","apt-get","update"],timeout=300)
    agent_start=time.monotonic()
    if process_mode:
        run(["sudo","apt-get","install","-y","auditd"],timeout=300)
        run(["sudo","systemctl","start","auditd"],timeout=30)
        run(["sudo","auditctl","-w",str(PROCESS_FIXTURES),"-p","x","-k","audit-wazuh-c"],timeout=20)
    run(["sudo","env","WAZUH_MANAGER=127.0.0.1","WAZUH_AGENT_NAME=endpoint-bench",
         "apt-get","install","-y",f"wazuh-agent={WAZUH_VERSION}-1"],timeout=300)
    run(["sudo","systemctl","stop","wazuh-agent"])
    # Force direct, isolated manual registration; no unauthenticated external enrollment.
    # Agent key is copied locally from the manager only after validated agent name.
    existing=stack.dc("exec","-T","wazuh.manager","cat","/var/ossec/etc/client.keys",capture=True,timeout=15)
    rows=[line for line in existing.splitlines() if len(line.split())==4 and line.split()[1]=="endpoint-bench"]
    if not rows:
        stack.dc("exec","-T","wazuh.manager","env","OSSEC_ACTION_CONFIRMED=y","/var/ossec/bin/manage_agents","-a","any","-n","endpoint-bench",
                 capture=True,timeout=30)
        existing=stack.dc("exec","-T","wazuh.manager","cat","/var/ossec/etc/client.keys",capture=True,timeout=15)
        rows=[line for line in existing.splitlines() if len(line.split())==4 and line.split()[1]=="endpoint-bench"]
    assert len(rows)==1
    mask(rows[0].split()[3])
    keyfile=work/"client.keys"
    keyfile.write_text(rows[0]+"\n")
    keyfile.chmod(0o600)
    run(["sudo","install","-m","0640","-o","root","-g","wazuh",str(keyfile),"/var/ossec/etc/client.keys"])
    config=run(["sudo","cat","/var/ossec/etc/ossec.conf"],capture=True,timeout=15)
    syscheck = ('<syscheck><disabled>yes</disabled></syscheck>' if process_mode else
                '<syscheck><disabled>no</disabled><frequency>43200</frequency><scan_on_start>yes</scan_on_start>'
                f'<directories realtime="yes" check_all="yes">{FIXTURES}</directories></syscheck>')
    config,count=re.subn(r"<syscheck>.*?</syscheck>",lambda _: syscheck,
        config, count=1,flags=re.S)
    if process_mode and "/var/log/audit/audit.log" not in config:
        config = config.replace("</ossec_config>",
                 "<localfile><log_format>audit</log_format><location>/var/log/audit/audit.log</location></localfile></ossec_config>",1)
    assert count==1
    temp=work/"ossec.conf"
    temp.write_text(config)
    run(["sudo","cp",str(temp),"/var/ossec/etc/ossec.conf"])
    run(["sudo","systemctl","start","wazuh-agent"])
    eventually("Wazuh real agent connected",lambda: "Active" in stack.dc(
        "exec","-T","wazuh.manager","/var/ossec/bin/agent_control","-i",rows[0].split()[0],
        capture=True,timeout=15),300)
    return stack,server_seconds,time.monotonic()-agent_start


def fixture_record(line, product):
    try:
        obj=json.loads(line)
    except ValueError:
        return []
    if not isinstance(obj,dict):
        return []
    if product=="wazuh":
        if obj.get("agent",{}).get("name")!="endpoint-bench":
            return []
        event=obj.get("syscheck",{})
        return [event.get("path","")] if event.get("event") in {"added","modified","deleted"} else []
    if "bench-fim" not in str(obj.get("name","")):
        return []
    data=obj.get("columns")
    if isinstance(data,dict):
        return [data.get("target_path","")]
    return [x.get("target_path","") for x in obj.get("snapshot",[]) if isinstance(x,dict)]


def percentile(values, q):
    if not values:
        return None
    return round(sorted(values)[max(0,math.ceil(q*len(values))-1)],3)


def runner_shape():
    meminfo = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())
    return {"kernel": os.uname().release, "cpus": os.cpu_count(),
            "memory_total_mib": int(meminfo["MemTotal"].split()[0]) // 1024,
            "disk_free_mib": shutil.disk_usage("/tmp").free // 2**20,
            "cpu_model": next((l.split(":", 1)[1].strip()
                               for l in Path("/proc/cpuinfo").read_text().splitlines()
                               if l.startswith("model name")), "unknown")}


def baseline_write_cost():
    # Same VM and filesystem, before either security product is installed.
    result = {}
    with tempfile.TemporaryDirectory(prefix="endpoint-bench-baseline-", dir="/tmp") as directory:
        for tag, count, gap in CASES:
            times = []
            for i in range(count):
                begin = time.monotonic_ns()
                (Path(directory) / f"{tag}-{i:04d}.txt").write_text("benign benchmark fixture\n")
                times.append((time.monotonic_ns() - begin) / 1e6)
                time.sleep(gap)
            result[tag] = {"writes": count, "p50_ms": percentile(times,.5),
                           "p95_ms": percentile(times,.95), "p99_ms": percentile(times,.99)}
    return result


def agent_stats(product):
    # Service-only cgroup avoids counting Wazuh manager daemons in Docker as agent.
    unit="orbit.service" if product=="fleet" else "wazuh-agent.service"
    if product=="fleet":
        # Actual installed service name can differ by release.
        for candidate in ("orbit.service","fleetd.service","fleet.service"):
            p=Path("/sys/fs/cgroup/system.slice")/candidate
            if (p/"memory.current").exists():
                unit=candidate
                break
    cg=Path("/sys/fs/cgroup/system.slice")/unit
    mem=int((cg/"memory.current").read_text())
    cpu=int(dict(line.split() for line in (cg/"cpu.stat").read_text().splitlines())["usage_usec"])
    # Cgroup memory includes file cache; report anonymous and file-backed
    # charges separately, without treating either as per-process RSS.
    stats = dict(line.split() for line in (cg/"memory.stat").read_text().splitlines())
    return {"agent_memory_bytes":mem,"agent_cpu_usec":cpu,
            "agent_anon_bytes":int(stats["anon"]), "agent_file_bytes":int(stats["file"]),
            "agent_kernel_bytes":int(stats.get("kernel", "0")),
            "agent_inactive_file_bytes":int(stats["inactive_file"]),
            "agent_slab_reclaimable_bytes":int(stats["slab_reclaimable"]),
            "agent_slab_unreclaimable_bytes":int(stats["slab_unreclaimable"])}


def server_stats(ids):
    raw=run(["docker","stats","--no-stream","--format","{{json .}}",*ids],capture=True,timeout=15)
    rows=[json.loads(line) for line in raw.splitlines() if line.strip()]
    return [{"name":r["Name"],"cpu_percent":r["CPUPerc"],"memory":r["MemUsage"],"net":r["NetIO"],
             "block":r["BlockIO"],"pids":r["PIDs"]} for r in rows]


def indexed_path_count(stack, expected):
    # This additional read-only receipt is separate from the manager alert-file
    # latency metric. It stores only an exact count of benchmark fixture paths.
    query = {"size":0,"query":{"bool":{"filter":[
        {"term":{"agent.name":"endpoint-bench"}},
        {"prefix":{"syscheck.path":str(FIXTURES)+"/"}}]}},
        "aggs":{"paths":{"terms":{"field":"syscheck.path","size":1000}}}}
    last = None
    for _ in range(6):
        try:
            raw = stack.dc("exec","-T","wazuh.indexer","curl","-fsS","--cacert",
                           "/usr/share/wazuh-indexer/config/certs/root-ca.pem",
                           "-u","admin:SecretPassword","-H","Content-Type: application/json",
                           "https://wazuh.indexer:9200/wazuh-alerts-4.x-*/_search",
                           "-d",json.dumps(query),capture=True,timeout=15)
            response = json.loads(raw)
            buckets = response["aggregations"]["paths"]
            if response.get("timed_out") or buckets.get("sum_other_doc_count",0):
                return {"expected":len(expected),"observed":None,"status":"incomplete_query"}
            last = len(expected & {b["key"] for b in buckets["buckets"]})
            if last == len(expected):
                break
        except (RuntimeError, ValueError, KeyError, subprocess.TimeoutExpired):
            pass
        time.sleep(5)
    return {"expected":len(expected),"observed":last,
            "status":"complete" if last == len(expected) else "partial" if last is not None else "unverified"}


def benchmark(product, stack, startup, enrollment, result_file, shape, baseline, settle_seconds=IDLE_SECONDS):
    # All times from one monotonic clock. Logs are polled; latency includes up to one poll interval.
    created={}
    detected={}
    write_ms={}
    samples=[]
    errors=[]
    lock=threading.Lock()
    finish=threading.Event()
    stage=["warmup"]
    ids=stack.running_ids()
    assert len(ids)==stack.expected_containers, "unexpected server container count"
    # Record actual deployed images, not just version tags. Never dump inspect env.
    images = [run(["docker","inspect","--format","{{.Image}}", cid],
                  capture=True,timeout=10).strip() for cid in ids]
    def collect():
        while not finish.is_set():
            try:
                raw=stack.tail()
                observed=time.monotonic()
                paths=set()
                for line in raw.splitlines():
                    paths.update(fixture_record(line,product))
                with lock:
                    for path in paths:
                        if path in created and path not in detected:
                            detected[path]=observed
            except (RuntimeError, subprocess.TimeoutExpired) as e:
                errors.append(type(e).__name__)
            finish.wait(POLL_SECONDS)
    def sample():
        while not finish.is_set():
            try:
                record={"stage":stage[0],"t":time.monotonic(),**agent_stats(product),
                        "server":server_stats(ids)}
                samples.append(record)
            except (OSError,RuntimeError,subprocess.TimeoutExpired,KeyError) as e:
                errors.append(type(e).__name__)
            finish.wait(SAMPLE_SECONDS)
    collector=threading.Thread(target=collect,daemon=True)
    sampler=threading.Thread(target=sample,daemon=True)
    collector.start()
    sampler.start()
    def create(name):
        p=FIXTURES/name
        with lock:
            assert str(p) not in created
            created[str(p)]=time.monotonic()
            begin=time.monotonic_ns()
            p.write_text("benign benchmark fixture\n")
            write_ms[str(p)]=(time.monotonic_ns()-begin)/1e6
    try:
        # Prime and require observed real event before measuring. Repeat unique warmups if agent initializes.
        def prime():
            create("warmup-"+secrets.token_hex(4))
            time.sleep(2)
            return any("warmup-" in p for p in detected)
        eventually("native file event received by server",prime,180)
        stage[0]="idle"
        time.sleep(settle_seconds)
        for tag,count,gap in CASES:
            stage[0]=tag
            for i in range(count):
                create(f"{tag}-{i:04d}.txt")
                time.sleep(gap)
            stage[0]=tag+"-drain"
            time.sleep(DRAIN_SECONDS)
        stage[0]="idle-after"
        time.sleep(120)
    finally:
        finish.set()
        collector.join(20)
        sampler.join(20)
        summary={"product":product,"server_version":FLEET_VERSION if product=="fleet" else WAZUH_VERSION,
                 "runner":shape,"server_profile":stack.profile,"baseline_write_ms":baseline,"server_image_ids":images,
                 "startup_seconds":round(startup,3),"enrollment_seconds":round(enrollment,3),
                 "poll_interval_seconds":POLL_SECONDS,"sampler_interval_seconds":SAMPLE_SECONDS,
                 "settle_seconds":settle_seconds,
                 "errors":len(errors),"cases":{},"sample_count":len(samples)}
        for tag,count,_ in CASES:
            keys=[p for p in created if Path(p).name.startswith(tag+"-") and
                  Path(p).name.endswith(".txt")]
            latencies=[detected[p]-created[p] for p in keys if p in detected]
            durations=[write_ms[p] for p in keys]
            summary["cases"][tag]={"expected":count,"generated":len(keys),"observed":len(latencies),
                                    "missed":len(keys)-len(latencies),
                                    "write_p50_ms":percentile(durations,.5),
                                    "write_p95_ms":percentile(durations,.95),
                                    "write_p99_ms":percentile(durations,.99),
                                    "p50_s":percentile(latencies,.5),"p95_s":percentile(latencies,.95),
                                    "p99_s":percentile(latencies,.99),"max_s":max(latencies,default=None)}
        for label in ("idle","sparse","burst","sustained","idle-after"):
            subset=[s for s in samples if s["stage"]==label]
            if subset:
                a,b=subset[0],subset[-1]
                seconds=b["t"]-a["t"]
                summary[label]={"samples":len(subset),
                    "agent_mem_mib_median":round(statistics.median(s["agent_memory_bytes"] for s in subset)/2**20,2),
                    "agent_anon_mib_median":round(statistics.median(s["agent_anon_bytes"] for s in subset)/2**20,2),
                    "agent_file_mib_median":round(statistics.median(s["agent_file_bytes"] for s in subset)/2**20,2),
                    "agent_kernel_mib_median":round(statistics.median(s["agent_kernel_bytes"] for s in subset)/2**20,2),
                    "agent_mem_mib_max":round(max(s["agent_memory_bytes"] for s in subset)/2**20,2),
                    "agent_inactive_file_mib_median":round(statistics.median(s["agent_inactive_file_bytes"] for s in subset)/2**20,2),
                    "agent_slab_reclaimable_mib_median":round(statistics.median(s["agent_slab_reclaimable_bytes"] for s in subset)/2**20,2),
                    "agent_slab_unreclaimable_mib_median":round(statistics.median(s["agent_slab_unreclaimable_bytes"] for s in subset)/2**20,2),
                    "agent_cpu_pct_one_core":round((b["agent_cpu_usec"]-a["agent_cpu_usec"])/1e4/seconds,3) if seconds>0 else None,
                    "server_stats_last":b["server"]}
        if product == "wazuh" and stack.profile == "full":
            final_paths = {p for p in created if Path(p).name.endswith(".txt")}
            summary["indexer_readback"] = indexed_path_count(stack, final_paths)
        result_file.write_text(json.dumps({"summary":summary,"samples":samples},indent=2))
        print("BENCH_RESULT="+json.dumps(summary),flush=True)
    assert summary["sample_count"]>5 and all(c["generated"]==c["expected"] for c in summary["cases"].values())


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("product",choices=["fleet","wazuh"])
    parser.add_argument("--out",type=Path,required=True)
    parser.add_argument("--wazuh-manager-only", action="store_true",
                        help="Native FIM smoke on a limited runner, without full Wazuh central stack")
    parser.add_argument("--settle-seconds", type=int, choices=(120,600), default=120)
    args=parser.parse_args()
    if args.wazuh_manager_only and args.product != "wazuh":
        parser.error("--wazuh-manager-only is only for Wazuh")
    # Native installation is intentionally not allowed on any real workstation.
    if os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("RUNNER_ENVIRONMENT")!="github-hosted":
        raise RuntimeError("Only execute on a disposable GitHub-hosted runner")
    shape = runner_shape()
    print("RUNNER_SHAPE="+json.dumps(shape),flush=True)
    # Smaller private hosted runner may fit a smoke test but cannot fairly size
    # a full Wazuh indexer. Keep the whole-stack comparison capacity-matched.
    shape["capacity_class"] = ("matched_smoke"
        if shape["cpus"] >= 4 and shape["memory_total_mib"] >= 7500 and shape["disk_free_mib"] >= 50 * 1024
        else "undersized_smoke_only")
    if shape["capacity_class"] == "undersized_smoke_only":
        print("::warning::Runner is undersized for Wazuh full stack; deployment/scale conclusions invalid.", flush=True)
    if args.product == "wazuh" and not args.wazuh_manager_only and shape["capacity_class"] != "matched_smoke":
        raise RuntimeError("Full Wazuh requires >= 4 logical CPUs, ~8 GiB RAM and >= 50 GiB free disk")
    baseline=baseline_write_cost()
    FIXTURES.mkdir(mode=0o755)
    with tempfile.TemporaryDirectory(prefix="endpoint-bench-", ignore_cleanup_errors=True) as directory:
        stack=None
        try:
            stack,startup,enrollment=(fleet_stack(Path(directory)) if args.product=="fleet"
                                      else wazuh_stack(Path(directory),args.wazuh_manager_only))
            benchmark(args.product,stack,startup,enrollment,args.out.resolve(),shape,baseline,args.settle_seconds)
        finally:
            if stack:
                stack.clean()
            # Upstream certificate generator runs as root. Scope ownership
            # correction only to this trial's generated cert directory.
            cert_dir = Path(directory) / "wazuh-docker/single-node/config/wazuh_indexer_ssl_certs"
            if cert_dir.exists():
                run(["sudo","chown","-R",f"{os.getuid()}:{os.getgid()}",str(cert_dir)],timeout=30)


if __name__=="__main__":
    main()
