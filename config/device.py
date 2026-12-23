"""Provision one device offline. Only the verifiers directory goes to the collector."""
import argparse
import fcntl
import hashlib
import itertools
import os
import re
import secrets
import tempfile
import uuid
from pathlib import Path

PRIVATE = Path(".endpoint-devices")
VERIFIERS = PRIVATE / "verifiers"
# Keep the entire directory within one Kubernetes Secret, including JSON overhead.
MAX_DEVICES = 4096


def provision(action, device):
    if not re.fullmatch(r"[a-f0-9]{32}", device):
        raise SystemExit("Expected a 32-character lowercase device ID")
    PRIVATE.mkdir(mode=0o700, exist_ok=True)
    if PRIVATE.is_symlink() or PRIVATE.stat().st_mode & 0o077:
        raise SystemExit("The device directory must be private")
    with (PRIVATE / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if VERIFIERS.is_symlink():
            raise SystemExit("Expected a local verifier directory")
        if not VERIFIERS.exists():
            VERIFIERS.mkdir()
            # The non-root container traverses this bind mount, never its parent.
            VERIFIERS.chmod(0o755)
        verifier = VERIFIERS / device
        delivery = PRIVATE / (device + ".token")
        if action == "issue":
            if verifier.exists() or delivery.exists():
                raise SystemExit("Device already registered. Use rotate.")
            with os.scandir(VERIFIERS) as files:
                if sum(1 for _ in itertools.islice(files, MAX_DEVICES)) == MAX_DEVICES:
                    raise SystemExit("Device registry full")
        elif action not in ("rotate", "revoke") or not verifier.is_file():
            raise SystemExit("Unknown device")
        if action == "revoke":
            verifier.unlink()
            delivery.unlink(missing_ok=True)
            return

        token = f"ep1.{device}.{secrets.token_hex(32)}"
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        # Stage outside the mount. A failed write must leave the active verifier intact.
        with tempfile.TemporaryDirectory(dir=PRIVATE) as stage:
            key = Path(stage) / "token"
            check = Path(stage) / "verifier"
            key.write_text(token + "\n", encoding="ascii")
            key.chmod(0o600)
            check.write_text(digest + "\n", encoding="ascii")
            check.chmod(0o444)
            backup = Path(stage) / "previous"
            if delivery.exists():
                delivery.replace(backup)
            try:
                key.replace(delivery)
                check.replace(verifier)
            except OSError:
                if backup.exists():
                    backup.replace(delivery)
                else:
                    delivery.unlink(missing_ok=True)
                raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("issue").add_argument("--device-id", help="existing ID verified on the endpoint")
    commands.add_parser("rotate").add_argument("device_id")
    commands.add_parser("revoke").add_argument("device_id")
    args = parser.parse_args()
    device = uuid.uuid4().hex if args.device_id is None else args.device_id
    try:
        provision(args.action, device)
    except BlockingIOError:
        raise SystemExit("Another operator is updating the registry") from None
    except OSError:
        raise SystemExit("Cannot update the private device directory") from None
    print(device)


if __name__ == "__main__":
    main()
