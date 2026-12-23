import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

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
            b"MYSQL_ROOT_PASSWORD", b"MYSQL_PASSWORD", b"FLEET_SERVER_PRIVATE_KEY", b"INGEST_TOKEN",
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
            self.assertIn(b"Invalid token", result.stderr)
            self.assertNotIn(b"sentinel", result.stdout + result.stderr)
            self.assertFalse((base / "scan.py").exists())
            self.assertEqual((base / "token").read_text(), "previous")
            self.assertEqual((base / "catalog.json").read_text(), "previous")
            self.assertEqual(json.loads((base / "config.json").read_text()), {"device_id": "1" * 32})
            self.assertEqual(list(base.glob(".install.*")), [])
