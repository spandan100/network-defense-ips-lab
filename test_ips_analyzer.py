from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import packet_ips_analyzer as ips


class TestPacketIPSAnalyzer(unittest.TestCase):
    def test_sample_traffic_triggers_expected_rules(self) -> None:
        base = Path(__file__).resolve().parents[1]
        rules = ips.load_rules(base / "rules" / "ips_rules.json")
        result = ips.analyze_traffic(base / "data" / "sample_traffic.csv", rules)

        rule_names = {a["rule"] for a in result["alerts"]}
        self.assertEqual(result["total_flows"], 10)
        self.assertIn("HORIZONTAL_OR_VERTICAL_PORT_SCAN", rule_names)
        self.assertIn("CLEARTEXT_CREDENTIAL_EXPOSURE", rule_names)
        self.assertIn("BLOCKED_PORT_ACCESS", rule_names)
        self.assertIn("192.168.56.99", result["recommended_block_ips"])


if __name__ == "__main__":
    unittest.main()
