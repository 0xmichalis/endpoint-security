import json
import unittest
from pathlib import Path
from bench import fixture_record, percentile, wazuh_manager_smoke_config

class BenchTests(unittest.TestCase):
    def test_only_named_fleet_report(self):
        record={"name":"pack/bench-fim","columns":{"target_path":"/tmp/endpoint-bench-fixtures/a.txt"}}
        self.assertEqual(fixture_record(json.dumps(record),"fleet"),[record["columns"]["target_path"]])
        record["name"]="other"
        self.assertEqual(fixture_record(json.dumps(record),"fleet"),[])
    def test_only_native_wazuh_agent(self):
        record={"agent":{"name":"endpoint-bench"},"syscheck":{"path":"/tmp/endpoint-bench-fixtures/a.txt","event":"added"}}
        self.assertEqual(fixture_record(json.dumps(record),"wazuh"),[record["syscheck"]["path"]])
        record["agent"]["name"]="other"
        self.assertEqual(fixture_record(json.dumps(record),"wazuh"),[])
    def test_manager_only_profile(self):
        manager = {"ports": [{"target": 1515}], "environment": {"INDEXER_URL": "old"},
                   "volumes": [
                       {"type": "bind", "source": "old", "target": "/wazuh-config-mount/etc/ossec.conf"},
                       {"type": "volume", "source": "manager-logs", "target": "/var/ossec/logs"}]}
        stack = {"services": {"wazuh.manager": manager, "wazuh.indexer": {}, "wazuh.dashboard": {}},
                 "volumes": {"manager-logs": {}, "indexer-data": {}}}
        conf = "<vulnerability-detection>\n<enabled>yes</enabled></vulnerability-detection>" \
               "<indexer><enabled>yes</enabled></indexer><alerts>unchanged</alerts>"
        out = wazuh_manager_smoke_config(stack, conf, Path("/tmp/smoke.conf"))
        self.assertEqual(list(stack["services"]), ["wazuh.manager"])
        self.assertEqual(list(stack["volumes"]), ["manager-logs"])
        self.assertEqual(manager["ports"], [{"target": 1514, "published": "1514",
                                            "protocol": "tcp", "host_ip": "127.0.0.1"}])
        self.assertEqual(manager["volumes"][0]["source"], "/tmp/smoke.conf")
        self.assertEqual(manager["environment"]["INDEXER_URL"], "https://127.0.0.1:9200")
        self.assertEqual(out.count("<enabled>no</enabled>"), 2)
        self.assertIn("<alerts>unchanged</alerts>", out)
        with self.assertRaises(RuntimeError):
            wazuh_manager_smoke_config(stack, "", Path("/tmp/smoke.conf"))

    def test_json_and_rank_percentile(self):
        self.assertEqual(fixture_record("not json","fleet"),[])
        self.assertIsNone(percentile([],0.95))
        self.assertEqual(percentile(list(range(1,21)),0.95),19)

if __name__=="__main__":
    unittest.main()
