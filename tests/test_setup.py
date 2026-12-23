import fcntl
import hashlib
import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from config import build_catalog, device

ROOT = Path(__file__).resolve().parents[1]


class InitEnv(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.env = self.root / ".env"

    def initialize(self):
        return subprocess.run(
            ["bash", ROOT / "config/init-env.sh"], check=False, cwd=self.root, timeout=5,
            env={**os.environ, "PATH": f"{self.root}:{os.environ['PATH']}"},
            capture_output=True,
        )

    def test_private_complete_file_and_no_overwrite(self):
        self.assertEqual(self.initialize().returncode, 0)
        self.assertEqual(stat.S_IMODE(self.env.stat().st_mode), 0o600)
        original = self.env.read_bytes()
        keys = dict(line.split(b"=", 1) for line in original.splitlines())
        self.assertEqual(set(keys), {
            b"MYSQL_ROOT_PASSWORD", b"MYSQL_PASSWORD", b"FLEET_SERVER_PRIVATE_KEY",
        })
        self.assertTrue(all(len(value) >= 32 for value in keys.values()))
        self.assertNotEqual(self.initialize().returncode, 0)
        self.assertTrue(self.env.read_bytes() == original)

    def test_generator_failure_does_not_publish_partial_file(self):
        generator = self.root / "openssl"
        generator.write_text('#!/bin/sh\n[ "$2" != -base64 ] || exit 1\necho sentinel\n')
        generator.chmod(0o700)
        result = self.initialize()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(list(self.root.iterdir()), [generator])
        self.assertNotIn(b"sentinel", result.stdout + result.stderr)


class CatalogImport(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.path = self.root / "antv-mini-shai-hulud.json"
        self.entry = {"ecosystem": "npm", "package": "@@antv/g2", "id": "test", "severity": "critical",
                      "source": "local reference", "versions": ["5.5.8"]}

    def build(self, *entries):
        self.path.write_text(json.dumps({"schema_version": "0.2.0", "entries": entries}))
        return json.loads(build_catalog.build(self.root))["entries"]

    def test_scoped_name_exact_versions_and_provenance(self):
        result, = self.build(self.entry)
        self.assertEqual(result["package"], "@antv/g2")
        self.assertEqual(result["source"], build_catalog.UPSTREAM + "/" + self.path.name)
        self.assertEqual(result["versions"], ["5.5.8"])
        self.path.unlink()
        self.path = self.root / "other.json"
        with self.assertRaises(ValueError):
            self.build(self.entry)

    def test_invalid_or_duplicate_entries_and_private_urls(self):
        with self.assertRaises(ValueError):
            self.build(self.entry, self.entry)
        for versions in ("5.5.8", [], ["*"], [""], ["5.5.8", "5.5.8"]):
            with self.assertRaises(ValueError):
                self.build({**self.entry, "versions": versions})
        for url in ("https://sentinel@example.org", "https://example.org/?key=sentinel"):
            with self.assertRaises(ValueError) as error:
                self.build({**self.entry, "source": url})
            self.assertNotIn("sentinel", str(error.exception))

    def test_verification_limits(self):
        with patch.object(build_catalog, "MAX_CASES", 2):
            self.assertEqual(len(self.build(self.entry)), 1)
            with self.assertRaises(ValueError):
                self.build({**self.entry, "versions": ["1", "2"]})
        with patch.object(build_catalog, "MAX_BYTES", 64), self.assertRaises(ValueError):
            self.build(self.entry)


class DeviceRegistry(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.private = self.root / ".endpoint-devices"
        self.registry = self.private / "verifiers"

    def command(self, *args, success=True):
        result = subprocess.run(
            ["python3", ROOT / "config/device.py", *args], cwd=self.root, timeout=5,
            capture_output=True, text=True, umask=0o077, check=False,
        )
        self.assertTrue("ep1." not in result.stdout + result.stderr)
        self.assertEqual(result.returncode == 0, success)
        if success:
            self.assertRegex(result.stdout, r"^[0-9a-f]{32}\n$")
            return result.stdout.strip()
        self.assertEqual(result.stdout, "")

    def test_issue_rotate_revoke_and_preserve_migrated_identity(self):
        new = self.command("issue")
        known = "9" * 32
        self.assertEqual(self.command("issue", "--device-id", known), known)
        peer = (self.registry / new).read_bytes()
        token = self.private / (known + ".token")
        verifier = self.registry / known
        self.assertEqual(stat.S_IMODE(self.private.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(token.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.registry.stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(verifier.stat().st_mode), 0o444)
        original = token.read_bytes().strip()
        self.assertTrue(verifier.read_text() == hashlib.sha256(original).hexdigest() + "\n")
        self.assertEqual(set(self.registry.iterdir()), {verifier, self.registry / new})
        self.command("issue", "--device-id", known, success=False)
        self.assertTrue(token.read_bytes().strip() == original)
        token.unlink()  # The operator has delivered the credential.
        self.command("rotate", known)
        self.assertTrue(token.read_bytes().strip() != original)
        self.command("revoke", known)
        self.assertFalse(verifier.exists() or token.exists())
        self.assertTrue((self.registry / new).read_bytes() == peer)
        self.command("rotate", known, success=False)
        self.command("revoke", known, success=False)

    def test_reject_bad_id_and_concurrent_writers(self):
        for value in ("../device", "F" * 32, "1" * 31, "1" * 33, ""):
            self.command("issue", "--device-id", value, success=False)
        self.assertFalse(self.private.exists())
        known = self.command("issue")
        with (self.private / "lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.command("revoke", known, success=False)
        self.assertTrue((self.registry / known).exists())
        self.private.chmod(0o755)
        self.command("issue", success=False)

    def test_capacity_blocks_enrollment_but_allows_rotation_and_revocation(self):
        with patch.multiple(device, PRIVATE=self.private, VERIFIERS=self.registry, MAX_DEVICES=1):
            device.provision("issue", "a" * 32)
            with self.assertRaisesRegex(SystemExit, "full"):
                device.provision("issue", "b" * 32)
            device.provision("rotate", "a" * 32)
            device.provision("revoke", "a" * 32)
            device.provision("issue", "b" * 32)

    def test_failed_publication_preserves_both_files(self):
        known = self.command("issue")
        delivery = self.private / (known + ".token")
        verifier = self.registry / known
        before = (delivery.read_bytes(), verifier.read_bytes())
        replace = Path.replace

        def fail_publish(path, target):
            if target == verifier:
                raise OSError("read-only verifier mount")
            return replace(path, target)

        with patch.multiple(device, PRIVATE=self.private, VERIFIERS=self.registry), \
                patch.object(Path, "replace", fail_publish), self.assertRaises(OSError):
            device.provision("rotate", known)
        self.assertTrue(before == (delivery.read_bytes(), verifier.read_bytes()))


class Installer(unittest.TestCase):
    def test_bad_replacement_keeps_working_install(self):
        with tempfile.TemporaryDirectory() as temp:
            home = Path(temp)
            base = home / ".local/share/endpoint-poc"
            base.mkdir(parents=True)
            (base / "config.json").write_text(json.dumps({"device_id": "1" * 32}))
            (base / "token").write_text("previous")
            (base / "catalog.json").write_text("previous")
            # The invalid token must stop installation before any scan or scheduling.
            (home / "token").write_text("sentinel" * 5 + "\nextra")
            (home / "token").chmod(0o600)
            for name, body in {
                "go": 'mkdir -p "$GOBIN"\ncp /bin/true "$GOBIN/bumblebee"',
                "uname": "echo Linux",
                "systemctl": "exit 1",
            }.items():
                command = home / name
                command.write_text("#!/bin/sh\n" + body + "\n")
                command.chmod(0o700)
            project = home / "code"
            project.mkdir()
            result = subprocess.run(
                ["bash", ROOT / "client/install.sh", "https://localhost", project,
                 ROOT / "config/catalog.json", home / "token"],
                env={"HOME": temp, "PATH": f"{temp}:{os.environ['PATH']}"},
                check=False, capture_output=True, timeout=10,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"Invalid device token", result.stderr)
            self.assertNotIn(b"sentinel", result.stdout + result.stderr)
            self.assertFalse((base / "scan.py").exists())
            self.assertEqual((base / "token").read_text(), "previous")
            self.assertEqual((base / "catalog.json").read_text(), "previous")
            self.assertEqual(json.loads((base / "config.json").read_text()), {"device_id": "1" * 32})
            self.assertEqual(list(base.glob(".install.*")), [])
