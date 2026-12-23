import importlib.util
import json
import pathlib
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

scan = load("scan", "client/scan.py")
collector = load("collector", "collector/server.py")
DEVICE = "1" * 32

class Contract(unittest.TestCase):
    def test_minimum_report(self):
        item = {"record_type":"finding","run_id":"fixture", **{k:"fixture" for k in scan.KEYS},
                "project_path":"/secret", "env":"do-not-send"}
        raw = "\n".join(map(json.dumps, [item, {"record_type":"scan_summary","run_id":"fixture","status":"complete","findings_emitted":1}]))
        report = collector.validate(json.loads(scan.build_report(raw, DEVICE)))
        self.assertNotIn("project_path", report["findings"][0])
        self.assertNotIn("env", report["findings"][0])

    def test_missing_summary(self):
        with self.assertRaises(ValueError):
            scan.build_report("", DEVICE)

    def test_partial_summary(self):
        raw = json.dumps({"record_type":"scan_summary", "run_id":"fixture", "status":"partial", "findings_emitted":0})
        with self.assertRaises(ValueError):
            scan.build_report(raw, DEVICE)

    def test_trailing_record(self):
        raw = json.dumps({"record_type":"scan_summary", "run_id":"fixture", "status":"complete", "findings_emitted":0})
        with self.assertRaises(ValueError):
            scan.build_report(raw + "\n{}", DEVICE)

    def test_incomplete_second_profile_sends_no_snapshot(self):
        config = {"device_id": DEVICE, "profiles": ["baseline", "project"]}
        with patch.object(scan, "scan_profile", side_effect=[[], ValueError("missing summary")]), \
             patch.object(scan, "send") as send:
            with self.assertRaises(ValueError):
                scan.run_scans(config, "fixture-token")
            send.assert_not_called()

    def test_reject_extra_fields(self):
        with self.assertRaises(ValueError):
            collector.validate({"device_id":DEVICE,"findings":[],"secret":"no"})

    def test_limits(self):
        with self.assertRaises(ValueError):
            collector.validate({"device_id":DEVICE, "findings":[{}]*513})

if __name__ == "__main__":
    unittest.main()
