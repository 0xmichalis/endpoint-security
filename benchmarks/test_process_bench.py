import json
import unittest
from process_bench import parse_process

class ProcessBenchTests(unittest.TestCase):
    def test_only_decoded_native_wazuh_exec(self):
        path = "/tmp/endpoint-bench-processes/sparse-0000"
        record = {"agent":{"name":"endpoint-bench"},"data":{"audit":{"exe":path}},
                  "rule":{"id":"80792","groups":["audit_command"]}}
        self.assertEqual(parse_process(json.dumps(record),"wazuh"),[path])
        record["rule"] = {"id":"550"}
        self.assertEqual(parse_process(json.dumps(record),"wazuh"),[])
        record["rule"] = {"id":"80792"}
        record["agent"]["name"] = "other"
        self.assertEqual(parse_process(json.dumps(record),"wazuh"),[])

    def test_only_expected_fleet_query(self):
        record = {"name":"pack/bench-exec","columns":{"path":"/tmp/endpoint-bench-processes/sparse-0000"}}
        self.assertEqual(parse_process(json.dumps(record),"fleet"),[record["columns"]["path"]])
        record["name"] = "pack/bench-fim"
        self.assertEqual(parse_process(json.dumps(record),"fleet"),[])
        self.assertEqual(parse_process("not json","fleet"),[])

if __name__ == "__main__":
    unittest.main()
