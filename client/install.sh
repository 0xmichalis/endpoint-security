#!/usr/bin/env bash
# Run as the developer, not root. Fleetd package installation is separate.
set -euo pipefail
umask 077
[[ $(id -u) != 0 ]] || { echo "Run without sudo"; exit 1; }
[[ $# = 4 ]] || { echo "Usage: $0 HTTPS_COLLECTOR PROJECT_ROOT CATALOG_JSON TOKEN_FILE"; exit 1; }
base="$HOME/.local/share/endpoint-poc"
mkdir -p "$base/bin"
chmod 700 "$base"
here="$(cd "$(dirname "$0")" && pwd)"
command -v go >/dev/null
command -v python3 >/dev/null
GOBIN="$base/bin" go install github.com/perplexityai/bumblebee/cmd/bumblebee@v0.2.1
"$base/bin/bumblebee" selftest
cp "$here/scan.py" "$base/scan.py"
cp "$3" "$base/catalog.json"
cp "$4" "$base/token"
chmod 600 "$base/token"
python3 - "$base" "$1" "$2" <<'PY'
import json, pathlib, sys, uuid
base = pathlib.Path(sys.argv[1])
root = pathlib.Path(sys.argv[3]).resolve(strict=True)
if not root.is_dir() or root in (pathlib.Path.home(), pathlib.Path("/")):
    raise SystemExit("Use a specific development directory")
config = base / "config.json"
device = json.loads(config.read_text())["device_id"] if config.exists() else uuid.uuid4().hex
config.write_text(json.dumps({"endpoint": sys.argv[2], "root": str(root), "catalog": str(base/"catalog.json"),
 "token_file": str(base/"token"), "device_id": device, "scanner":str(base/"bin/bumblebee")}))
PY
python="$(command -v python3)"
"$python" "$base/scan.py" --config "$base/config.json"
case "$(uname -s)" in
  Linux)
    unit="$HOME/.config/systemd/user"
    mkdir -p "$unit"
    cat > "$unit/endpoint-poc.service" <<UNIT
[Unit]
Description=Read-only developer dependency scan
[Service]
Type=oneshot
ExecStart="$python" "$base/scan.py" --config "$base/config.json"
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
    python3 - "$plist" "$python" "$base" <<'PY'
import plistlib, sys
with open(sys.argv[1], "wb") as stream:
    plistlib.dump({"Label":"local.endpoint-poc", "ProgramArguments":[sys.argv[2],sys.argv[3]+"/scan.py","--config",sys.argv[3]+"/config.json"], "StartInterval":86400}, stream)
PY
    launchctl bootout "gui/$(id -u)" "$plist" 2>/dev/null || true
    launchctl bootstrap "gui/$(id -u)" "$plist"
    ;;
  *) echo "Unsupported platform"; exit 1;;
esac
