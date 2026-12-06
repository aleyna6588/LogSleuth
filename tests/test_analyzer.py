import unittest

from logsleuth.analyzer import analyze_lines, is_valid_ipv4


class AnalyzerTests(unittest.TestCase):
    def test_counts_failed_and_accepted(self):
        lines = [
            "Oct 21 09:01:11 host sshd: Failed password for root from 192.0.2.10 port 22 ssh2",
            "Oct 21 09:02:11 host sshd: Accepted password for user from 192.0.2.11 port 22 ssh2",
            "some unrelated line",
        ]
        result = analyze_lines(lines, threshold=1)
        self.assertEqual(result.total_lines, 3)
        self.assertEqual(result.failed_count, 1)
        self.assertEqual(result.accepted_count, 1)
        self.assertEqual(result.other_lines, 1)
        self.assertEqual(result.flagged_ips, {"192.0.2.10": 1})

    def test_threshold(self):
        lines = [
            "Failed password for root from 192.0.2.10 port 22 ssh2",
            "Failed password for admin from 192.0.2.10 port 22 ssh2",
        ]
        result = analyze_lines(lines, threshold=2)
        self.assertEqual(result.flagged_ips, {"192.0.2.10": 2})

    def test_invalid_threshold(self):
        with self.assertRaises(ValueError):
            analyze_lines([], threshold=0)

    def test_ipv4_validation(self):
        self.assertTrue(is_valid_ipv4("192.0.2.10"))
        self.assertFalse(is_valid_ipv4("999.0.2.10"))
        self.assertFalse(is_valid_ipv4("not-an-ip"))


if __name__ == "__main__":
    unittest.main()
