import fcntl
import hashlib
import json
import os
import tempfile
import time
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

from client import scan
from collector import server as collector

ROOT = Path(__file__).resolve().parents[1]
DEVICE = "1" * 32
METADATA = {"device_id": DEVICE, "sent_at": int(time.time()), "catalog_sha256": "e" * 64}
FINDING = {
    "record_type": "finding", "finding_type": "package_exposure", "profile": "project",
    "run_id": "fixture", "ecosystem": "npm", "package_name": "fixture", "version": "0.0.1",
    "catalog_id": "fixture-id", "severity": "high", "confidence": "high",
    "project_path": "/secret", "env": "do-not-send",
}


def summary(count=0, **changes):
    return {"record_type": "scan_summary", "run_id": "fixture", "profile": "project",
            "status": "complete", "timed_out": False, "findings_emitted": count, **changes}


def records(*items):
    return b"\n".join(json.dumps(item).encode() for item in items)


class ScanRecords(unittest.TestCase):
    def test_only_match_metadata(self):
        findings = scan.parse_findings(records(FINDING, summary(1)), "project", set())
        report = collector.validate({**METADATA, "findings": findings})
        self.assertEqual(report["findings"], [{
            "ecosystem": "npm", "package_name": "fixture", "version": "0.0.1",
            "catalog_id": "fixture-id", "severity": "high", "confidence": "high",
        }])

    def test_wildcard_version_and_optional_severity(self):
        for version in ("", "file:/private/path", "https://sentinel@example.invalid"):
            item = {**FINDING, "version": version}
            del item["severity"]
            findings = scan.parse_findings(records(item, summary(1)), "project", {"fixture-id"})
            self.assertEqual(findings[0]["version"], "*")
            self.assertEqual(findings[0]["severity"], "unknown")
            collector.validate({**METADATA, "findings": findings})

    def test_exact_and_wildcard_matches_can_share_an_advisory(self):
        exact = {**FINDING, "evidence": "exact name+version match (version=0.0.1)"}
        wildcard = {**FINDING, "package_name": "other", "evidence": "any version"}
        raw = records(exact, wildcard, summary(2))
        findings = scan.parse_findings(raw, "project", {"fixture-id"})
        self.assertEqual([item["version"] for item in findings], ["0.0.1", "*"])

    def test_only_complete_matching_summary(self):
        self.assertEqual(scan.parse_findings(records(summary()), "project", set()), [])
        for raw in (
            b"", b"{", records(FINDING), records(summary(), FINDING), records(summary(), summary()),
            records(summary(status="partial")), records(summary(status="error")),
            records(summary(timed_out=True)), records(summary(False)), records(summary(1)),
            records(summary(profile="baseline")), records(summary(run_id="")),
            records(FINDING, summary(1, run_id="other")),
            records({**FINDING, "record_type": "package"}, summary()),
            records({**FINDING, "profile": "baseline"}, summary(1)),
        ):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                scan.parse_findings(raw, "project", set())

    def test_size_and_finding_limits(self):
        exact = records(summary()).ljust(scan.MAX_OUTPUT)
        self.assertEqual(scan.parse_findings(exact, "project", set()), [])
        with self.assertRaises(ValueError):
            scan.parse_findings(exact + b" ", "project", set())
        for size in (512, 513):
            raw = records(*([FINDING] * size), summary(size))
            if size == 512:
                self.assertEqual(len(scan.parse_findings(raw, "project", set())), size)
            else:
                with self.assertRaises(ValueError):
                    scan.parse_findings(raw, "project", set())


class ScanDelivery(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.project = self.base / "project"
        self.project.mkdir()
        self.config = {"device_id": DEVICE, "root": str(self.project),
                       "catalog": str(ROOT / "config/catalog.json"), "scanner": "bumblebee"}
        sender = patch.object(scan, "send")
        self.send = sender.start()
        self.addCleanup(sender.stop)

    def test_complete_scans_send_one_report(self):
        with patch.object(scan, "scan_profile", return_value=[]) as profile:
            scan.run_scans(self.config, "fixture-token")
        self.assertEqual([call.args[1] for call in profile.call_args_list], ["baseline", "project"])
        self.send.assert_called_once()
        report = collector.validate(json.loads(self.send.call_args.args[2]))
        digest = hashlib.sha256(Path(self.config["catalog"]).read_bytes()).hexdigest()
        self.assertLessEqual(abs(report.pop("sent_at") - time.time()), 5)
        self.assertEqual(report, {"device_id": DEVICE, "catalog_sha256": digest, "findings": []})

    def test_scanner_diagnostics_and_catalog_snapshot(self):
        catalog = self.base / "catalog.json"
        original = Path(self.config["catalog"]).read_bytes()
        catalog.write_bytes(original)
        config = {**self.config, "catalog": str(catalog)}

        def scanner(cmd, stdout, stderr, **kwargs):
            profile = cmd[cmd.index("--profile") + 1]
            snapshot = Path(cmd[cmd.index("--exposure-catalog") + 1])
            self.assertEqual(snapshot.read_bytes(), original)
            catalog.write_bytes(b"")
            stdout.write(records(summary(profile=profile)))
            stderr.write(records({"level": "debug", "path": "sentinel"}))

        with patch.object(scan.subprocess, "run", side_effect=scanner), self.assertRaises(SystemExit) as error:
            scan.run_scans(config, "fixture-token")
        self.assertIn("project", str(error.exception))
        self.assertNotIn("sentinel", str(error.exception))
        self.send.assert_not_called()

    def test_config_credential_bounds_and_lock(self):
        token = self.base / "token"
        token.touch(mode=0o600)
        path = self.base / "config.json"
        path.write_text(json.dumps({"endpoint": "https://localhost:443", "token_file": str(token),
                                    "device_id": DEVICE}))
        valid = f"ep1.{DEVICE}.".encode() + b"c" * 64
        with patch("sys.argv", ["scan.py", "--config", str(path)]), patch.object(scan, "run_scans") as run:
            for value in (b"f" * 64, valid[:-1], valid + b"a", valid + b"\n\n", valid + b"\r\nx",
                          valid.replace(b"1" * 32, b"0" * 32), valid.replace(b"c", b"z")):
                token.write_bytes(value)
                with self.assertRaises((ValueError, SystemExit)):
                    scan.main()
            run.assert_not_called()
            for ending in (b"", b"\n", b"\r\n"):
                token.write_bytes(valid + ending)
                scan.main()
                self.assertTrue(run.call_args.args[1].encode() == valid)
            with (self.base / "scan.lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                with self.assertRaises(BlockingIOError):
                    scan.main()
            self.assertEqual(run.call_count, 3)

    def test_baseline_warning_withholds_report_and_keeps_paths_private(self):
        def partial(cmd, stdout, stderr, **kwargs):
            self.assertNotIn("--root", cmd)
            stdout.write(records(summary(profile="baseline")))
            stderr.write(records({"level": "warn", "path": "sentinel"}))

        with patch.object(scan.subprocess, "run", partial), self.assertRaises(SystemExit) as error:
            scan.run_scans(self.config, "fixture-token")
        self.assertIn("baseline", str(error.exception))
        self.assertNotIn("sentinel", str(error.exception))
        self.send.assert_not_called()

    def test_require_a_private_regular_credential(self):
        token = self.base / "token"
        token.write_text(f"ep1.{DEVICE}." + "a" * 64)
        token.chmod(0o640)
        with self.assertRaises(SystemExit):
            scan.read_token(token)
        token.chmod(0o600)
        link = self.base / "link"
        link.symlink_to(token)
        with self.assertRaises(SystemExit):
            scan.read_token(link)
        token.unlink()
        os.mkfifo(token)
        with self.assertRaises(SystemExit):
            scan.read_token(token)

    def test_no_partial_profile_sets(self):
        for profiles in ([], ["project"], ["baseline", "baseline"], ["deep"]):
            with self.subTest(profiles=profiles), self.assertRaises(ValueError):
                scan.run_scans({**self.config, "profiles": profiles}, "fixture-token")
        failed = [[], ValueError("missing summary")]
        with patch.object(scan, "scan_profile", side_effect=failed), self.assertRaises(ValueError):
            scan.run_scans(self.config, "fixture-token")
        self.send.assert_not_called()

    def test_missing_or_changed_project(self):
        self.project.rmdir()
        with self.assertRaises(FileNotFoundError):
            scan.run_scans(self.config, "fixture-token")
        self.project.symlink_to(self.base)
        with self.assertRaises(ValueError):
            scan.run_scans(self.config, "fixture-token")
        self.project.unlink()
        self.project.mkdir()

        def move_project(config, profile, wildcard_ids):
            if profile == "project":
                self.project.rename(self.base / "moved")
                self.project.mkdir()
            return []

        with patch.object(scan, "scan_profile", side_effect=move_project), self.assertRaises(ValueError):
            scan.run_scans(self.config, "fixture-token")
        self.send.assert_not_called()

    def test_empty_catalog(self):
        catalog = self.base / "catalog.json"
        for data in ("", " ", '{"entries":[]}', '{"entries":null}'):
            catalog.write_text(data)
            with self.assertRaises(ValueError):
                scan.run_scans({**self.config, "catalog": str(catalog)}, "fixture-token")
        self.send.assert_not_called()

    def test_combined_limits_before_upload(self):
        item = {key: "x" for key in collector.FINDING_KEYS}
        for batches in (([item] * 512, [item]), ([{**item, "version": "v" * 256,
                                                  "package_name": "p" * 256}] * 256,) * 2):
            with patch.object(scan, "scan_profile", side_effect=batches), self.assertRaises(ValueError):
                scan.run_scans(self.config, "fixture-token")
        self.send.assert_not_called()

    def test_reject_extra_fields(self):
        with self.assertRaises(ValueError):
            collector.validate({**METADATA, "findings": [], "secret": "no"})


class Transport(unittest.TestCase):
    def test_require_https_origin_without_credentials(self):
        for endpoint in ("http://127.0.0.1", "https://:sentinel@localhost", "https://localhost/sentinel",
                         "https://localhost?sentinel", "https://localhost#sentinel", "https://host name"):
            with self.assertRaises(SystemExit) as error:
                scan.check_endpoint(endpoint)
            self.assertNotIn("sentinel", str(error.exception))

    def test_http_errors_do_not_echo_credentials_or_redirect_targets(self):
        for failure, expected in (
            (urllib.error.HTTPError("https://localhost/sentinel", 302, "sentinel", {}, None), "302"),
            (urllib.error.URLError("sentinel"), "Could not reach collector"),
        ):
            with patch("urllib.request.OpenerDirector.open", side_effect=failure) as request:
                with self.assertRaises(SystemExit) as error:
                    scan.send({"endpoint": "https://localhost"}, "sentinel", b"{}")
                self.assertIn(expected, str(error.exception))
                self.assertNotIn("sentinel", str(error.exception))
                self.assertNotIn("Authorization", request.call_args.args[0].headers)
