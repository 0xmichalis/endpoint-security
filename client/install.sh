#!/usr/bin/env bash
# Run as the developer, not root. Fleetd package installation is separate.
set -euo pipefail
umask 077
[[ $(id -u) != 0 ]] || { echo "Run without sudo"; exit 1; }
mode=pilot
if [[ ${1:-} == --managed ]]; then
    mode=managed
    shift
fi
[[ $# = 4 ]] || { echo "Usage: $0 [--managed] HTTPS_COLLECTOR PROJECT_ROOT CATALOG_JSON TOKEN_FILE"; exit 1; }
platform=$(uname -s)
case "$platform" in
  Linux) command -v systemctl >/dev/null;;
  Darwin) command -v launchctl >/dev/null;;
  *) echo "Unsupported platform"; exit 1;;
esac
[[ -d "$2" && -f "$3" && -f "$4" ]] || { echo "Check project, catalog and token paths"; exit 1; }
base="$HOME/.local/share/endpoint-poc"
mkdir -p "$base/bin"
chmod 700 "$base"
here="$(cd "$(dirname "$0")" && pwd)"
command -v go >/dev/null
python="$(command -v python3)"
stage=$(mktemp -d "$base/.install.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
bash "$here/build-scanner.sh" "$stage/bin"
cp "$here/scan.py" "$stage/scan.py"
"$python" -I - "$base" "$stage" "$mode" "$here" "$@" <<'PY'
import fcntl, json, subprocess, sys, uuid
from pathlib import Path

base, stage = map(Path, sys.argv[1:3])
mode, here, endpoint, project, catalog, token = sys.argv[3:]
sys.path.insert(0, str(stage))
import scan

root = Path(project).resolve(strict=True)
(stage / "catalog.json").write_bytes(scan.read_file(catalog, scan.MAX_OUTPUT))
device, credential = scan.read_token(token)
managed = mode == "managed"
if managed:
    # Keep a stable reference to the secret manager's private runtime file.
    token = Path(token).resolve(strict=True)
    if any(token.is_relative_to(path) for path in (root, base.resolve(), Path(here).resolve().parent)):
        raise SystemExit("Managed token must live outside the project, checkout and installation")
else:
    (stage / "token").write_text(credential + "\n", encoding="ascii")

def configure(directory):
    settings = {"endpoint": endpoint, "root": str(root), "device_id": device,
                "catalog": str(directory / "catalog.json"), "token_file": str(token if managed else directory / "token"),
                "scanner": str(directory / "bin/bumblebee")}
    (stage / "config.json").write_text(json.dumps(settings))

# Leave a working installation untouched until the new one can deliver a report.
with (base / "scan.lock").open("a") as lock:
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("Scan already running") from None
    config = base / "config.json"
    if config.exists():
        existing = json.loads(scan.read_file(config, scan.MAX_BYTES))["device_id"]
        if uuid.UUID(existing).hex != device:
            raise SystemExit("Token belongs to another device")
    configure(stage)
    result = subprocess.run([sys.executable, "-I", stage / "scan.py", "--config", stage / "config.json"],
                            timeout=1320)
    if result.returncode:
        raise SystemExit(result.returncode)
    configure(base)
    for name in ("bin/bumblebee", "scan.py", "catalog.json"):
        (stage / name).replace(base / name)
    if not managed:
        (stage / "token").replace(base / "token")
    (stage / "config.json").replace(config)
    if managed:
        (base / "token").unlink(missing_ok=True)
PY
case "$platform" in
  Linux)
    unit="$HOME/.config/systemd/user"
    mkdir -p "$unit"
    cat > "$unit/endpoint-poc.service" <<UNIT
[Unit]
Description=Read-only developer dependency scan
[Service]
Type=oneshot
ExecStart="$python" -I "$base/scan.py" --config "$base/config.json"
TimeoutStartSec=22min
NoNewPrivileges=true
UNIT
    cat > "$unit/endpoint-poc.timer" <<UNIT
[Unit]
Description=Daily developer dependency scan
[Timer]
OnCalendar=daily
RandomizedDelaySec=30min
Persistent=true
[Install]
WantedBy=timers.target
UNIT
    systemctl --user daemon-reload
    systemctl --user enable --now endpoint-poc.timer
    ;;
  Darwin)
    mkdir -p "$HOME/Library/LaunchAgents"
    plist="$HOME/Library/LaunchAgents/local.endpoint-poc.plist"
    "$python" -I - "$plist" "$python" "$base" <<'PY'
import plistlib, random, sys
# Calendar jobs catch up on wake. Spread daily uploads across the noon hour.
job = {
    "Label": "local.endpoint-poc",
    "ProgramArguments": [sys.argv[2], "-I", sys.argv[3]+"/scan.py", "--config", sys.argv[3]+"/config.json"],
    "StartCalendarInterval": {"Hour": 12, "Minute": random.randrange(60)},
}
with open(sys.argv[1], "wb") as stream:
    plistlib.dump(job, stream)
PY
    launchctl bootout "gui/$(id -u)" "$plist" 2>/dev/null || true
    launchctl bootstrap "gui/$(id -u)" "$plist"
    ;;
esac
