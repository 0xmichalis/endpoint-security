"""Native process-event smoke on fresh GitHub-hosted Linux VMs.

This tests benign /usr/bin/true copies only. Never collects command lines,
environment variables, raw audit logs or data from a real workstation.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import tempfile
import threading
import time

import bench

CASES = (("sparse", 20, 2.0), ("burst", 100, 0.02), ("sustained", 120, 0.5))
WARMUPS = 60
assert sum(count for _, count, _ in CASES) <= 500


def parse_process(line, product):
    try:
        row = json.loads(line)
    except ValueError:
        return []
    if not isinstance(row, dict):
        return []
    if product == "wazuh":
        if row.get("agent", {}).get("name") != "endpoint-bench":
            return []
        audit = row.get("data", {}).get("audit", {})
        if not isinstance(audit, dict):
            return []
        # Require decoded Audit event and an actual command/execute rule;
        # ordinary FIM records must not count as process evidence.
        rule = row.get("rule", {})
        if str(rule.get("id")) not in {"80789", "80792"} and not (
            {"audit_command", "audit_watch_execute"} & set(rule.get("groups", []))
        ):
            return []
        exe = audit.get("exe")
        file_name = audit.get("file", {}).get("name") if isinstance(audit.get("file"), dict) else None
        return [v for v in (exe, file_name) if isinstance(v, str)]
    if "bench-exec" not in str(row.get("name", "")):
        return []
    data = row.get("columns")
    if isinstance(data, dict):
        return [data.get("path", "")]
    return [v.get("path", "") for v in row.get("snapshot", []) if isinstance(v, dict)]


def populate(directory):
    for phase, count in (("warmup", WARMUPS), *((tag, count) for tag, count, _ in CASES)):
        for i in range(count):
            path = directory / f"{phase}-{i:04d}"
            shutil.copyfile("/usr/bin/true", path)
            path.chmod(0o700)


def launch(path):
    start = time.monotonic_ns()
    subprocess.run([str(path)], check=True, timeout=5,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return (time.monotonic_ns() - start) / 1e6


def baseline(directory):
    result = {}
    for tag, count, gap in CASES:
        values = []
        for i in range(count):
            values.append(launch(directory / f"{tag}-{i:04d}"))
            time.sleep(gap)
        result[tag] = {f"p{int(q*100)}_ms": bench.percentile(values, q) for q in (.5,.95,.99)}
    return result


def auditd_sample():
    cgroup = Path("/sys/fs/cgroup/system.slice/auditd.service")
    if not (cgroup / "memory.current").exists():
        return {}
    cpu = dict(line.split() for line in (cgroup / "cpu.stat").read_text().splitlines())
    return {"auditd_memory_bytes": int((cgroup / "memory.current").read_text()),
            "auditd_cpu_usec": int(cpu["usage_usec"])}


def trial(product, stack, startup, enrollment, shape, pre, result_file):
    generated, detected, durations = {}, {}, {}
    samples, errors = [], []
    phase = ["warmup"]
    finish = threading.Event()
    lock = threading.Lock()
    ids = stack.running_ids()
    if len(ids) != stack.expected_containers:
        raise RuntimeError("Unexpected server container count")

    def collect():
        while not finish.is_set():
            try:
                lines = stack.tail().splitlines()
                now = time.monotonic()
                paths = {path for line in lines for path in parse_process(line, product)
                         if isinstance(path, str)}
                with lock:
                    for path in paths:
                        if path in generated and path not in detected:
                            detected[path] = now
            except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
                errors.append(type(exc).__name__)
            finish.wait(1)

    def sample():
        while not finish.is_set():
            try:
                values = {"stage": phase[0], "t": time.monotonic(), **bench.agent_stats(product)}
                if product == "wazuh":
                    values.update(auditd_sample())
                samples.append(values)
            except (OSError, ValueError, RuntimeError, KeyError) as exc:
                errors.append(type(exc).__name__)
            finish.wait(5)

    def execute(tag, i):
        p = bench.PROCESS_FIXTURES / f"{tag}-{i:04d}"
        key = str(p)
        with lock:
            if key in generated:
                raise RuntimeError("Duplicate process fixture")
            generated[key] = time.monotonic()
        durations[key] = launch(p)

    threads = [threading.Thread(target=collect, daemon=True),
               threading.Thread(target=sample, daemon=True)]
    for thread in threads:
        thread.start()
    completed = False
    try:
        for i in range(WARMUPS):
            execute("warmup", i)
            time.sleep(3)
            if any(Path(p).name.startswith("warmup-") for p in list(detected)):
                break
        else:
            raise RuntimeError("No proof of native process event at central receiver")
        phase[0] = "idle"
        time.sleep(120)
        for tag, count, gap in CASES:
            phase[0] = tag
            for i in range(count):
                execute(tag, i)
                time.sleep(gap)
            phase[0] = tag + "-drain"
            time.sleep(90)
        phase[0] = "idle-after"
        time.sleep(120)
        completed = True
    finally:
        finish.set()
        for thread in threads:
            thread.join(20)
        result = {"product":product,"workload":"native_audit_process",
                  "server_profile":stack.profile,"runner":shape,"completed":completed,
                  "startup_seconds":round(startup,3),"enrollment_seconds":round(enrollment,3),
                  "baseline_launch_ms":pre,"cases":{},"sample_count":len(samples),"sampler_errors":len(errors)}
        for tag, count, _ in CASES:
            keys = [p for p in generated if Path(p).name.startswith(tag+"-")]
            seen = [detected[p]-generated[p] for p in keys if p in detected]
            runs = [durations[p] for p in keys if p in durations]
            result["cases"][tag] = {"expected":count,"executed":len(runs),"observed":len(seen),
                                      "missed":len(runs)-len(seen),
                                      "p50_s":bench.percentile(seen,.5),"p95_s":bench.percentile(seen,.95),
                                      "p99_s":bench.percentile(seen,.99),
                                      "launch_p95_ms":bench.percentile(runs,.95)}
        for label in ("idle","sustained","idle-after"):
            subset = [v for v in samples if v["stage"] == label]
            if not subset:
                continue
            a,b = subset[0],subset[-1]
            seconds = b["t"]-a["t"]
            out = {"samples":len(subset),
                   "agent_mem_mib_median":round(statistics.median(v["agent_memory_bytes"] for v in subset)/2**20,2),
                   "agent_anon_mib_median":round(statistics.median(v["agent_anon_bytes"] for v in subset)/2**20,2),
                   "agent_file_mib_median":round(statistics.median(v["agent_file_bytes"] for v in subset)/2**20,2),
                   "agent_cpu_pct_one_core":round((b["agent_cpu_usec"]-a["agent_cpu_usec"])/1e4/seconds,3) if seconds>0 else None}
            audit = [v for v in subset if "auditd_memory_bytes" in v]
            if len(audit)>=2 and audit[-1]["t"]>audit[0]["t"]:
                out["auditd_mem_mib_median"] = round(statistics.median(v["auditd_memory_bytes"] for v in audit)/2**20,2)
                out["auditd_cpu_pct_one_core"] = round((audit[-1]["auditd_cpu_usec"]-audit[0]["auditd_cpu_usec"])/1e4/(audit[-1]["t"]-audit[0]["t"]),3)
            result[label] = out
        result_file.write_text(json.dumps({"summary":result,"samples":samples},indent=2))
        print("PROCESS_RESULT="+json.dumps(result),flush=True)
    assert completed and len(samples)>5


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("product",choices=("fleet","wazuh"))
    parser.add_argument("--out",type=Path,required=True)
    args = parser.parse_args()
    if os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("RUNNER_ENVIRONMENT")!="github-hosted":
        raise RuntimeError("Only execute on a disposable GitHub-hosted runner")
    if bench.PROCESS_FIXTURES.exists():
        raise RuntimeError("Trial path exists")
    bench.PROCESS_FIXTURES.mkdir(mode=0o700)
    populate(bench.PROCESS_FIXTURES)
    shape = bench.runner_shape()
    pre = baseline(bench.PROCESS_FIXTURES)
    with tempfile.TemporaryDirectory(prefix="endpoint-bench-process-",ignore_cleanup_errors=True) as directory:
        stack = None
        try:
            if args.product == "fleet":
                stack,startup,enrollment = bench.fleet_stack(Path(directory),process_mode=True)
            else:
                stack,startup,enrollment = bench.wazuh_stack(Path(directory),manager_only=True,process_mode=True)
            trial(args.product,stack,startup,enrollment,shape,pre,args.out.resolve())
        finally:
            if stack:
                stack.clean()
            if args.product == "wazuh":
                # Remove only our scoped audit rule; never clear other rules.
                subprocess.run(["sudo","auditctl","-W",str(bench.PROCESS_FIXTURES),"-p","x","-k","audit-wazuh-c"],
                               check=False,timeout=20,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            cert_dir = Path(directory)/"wazuh-docker/single-node/config/wazuh_indexer_ssl_certs"
            if cert_dir.exists():
                bench.run(["sudo","chown","-R",f"{os.getuid()}:{os.getgid()}",str(cert_dir)],timeout=30)
    shutil.rmtree(bench.PROCESS_FIXTURES)


if __name__ == "__main__":
    main()
