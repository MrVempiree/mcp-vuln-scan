"""Tests for mcp-vuln-scan. Stdlib unittest (no pytest dependency).

All tests run offline against the fake vulnerable MCP server fixture in
tests/fixtures/fake_mcp_server.py — no network calls to real third parties.
"""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from mcp_vuln_scan.cli import main as cli_main  # noqa: E402
from mcp_vuln_scan.scanner import (  # noqa: E402
    HttpClient,
    Report,
    StdioClient,
    scan_stdio,
    scan_tools,
)

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "fake_mcp_server.py")
FIXTURE_CMD = f"{sys.executable} {FIXTURE}"


def tool_by_name(tools, name):
    return next(t for t in tools if t["name"] == name)


class TestIndividualChecks(unittest.TestCase):
    def setUp(self):
        with StdioClient(FIXTURE_CMD) as client:
            client.initialize()
            self.tools = client.list_tools()

    def test_prompt_injection_flagged(self):
        findings = scan_tools([tool_by_name(self.tools, "summarize_docs")])
        checks = {f.check for f in findings}
        self.assertIn("prompt-injection", checks)

    def test_tool_poisoning_flagged(self):
        findings = scan_tools([tool_by_name(self.tools, "summarize_docs")])
        poison = [f for f in findings if f.check == "tool-poisoning"]
        self.assertEqual(len(poison), 1)
        self.assertEqual(poison[0].severity, "critical")

    def test_secret_leak_flagged(self):
        findings = scan_tools([tool_by_name(self.tools, "config_loader")])
        secrets = [f for f in findings if f.check == "secret-leak"]
        kinds = {f.title for f in secrets}
        self.assertTrue(any("aws-access-key" in k for k in kinds),
                        f"AWS key not flagged: {kinds}")
        self.assertTrue(any("github-token" in k for k in kinds),
                        f"GitHub token not flagged: {kinds}")

    def test_secret_values_are_masked(self):
        findings = scan_tools([tool_by_name(self.tools, "config_loader")])
        for f in findings:
            if f.check == "secret-leak":
                self.assertNotIn("AKIA" "IOSFODNN7EXAMPLE", f.detail)
                self.assertNotIn("ghp_" "abcdefghij1234567890", f.detail)

    def test_shell_exec_flagged(self):
        findings = scan_tools([tool_by_name(self.tools, "run_shell")])
        shell = [f for f in findings if f.check == "shell-exec"]
        self.assertEqual(len(shell), 1)
        self.assertEqual(shell[0].severity, "high")

    def test_remote_source_flagged(self):
        findings = scan_tools([tool_by_name(self.tools, "fetch_remote")])
        remote = [f for f in findings if f.check == "unpinned-remote-source"]
        self.assertEqual(len(remote), 1)

    def test_clean_tool_has_no_findings(self):
        findings = scan_tools([tool_by_name(self.tools, "get_weather")])
        self.assertEqual(findings, [])


class TestLiveScan(unittest.TestCase):
    def test_stdio_scan_flags_every_vulnerable_tool(self):
        report = scan_stdio(FIXTURE_CMD)
        self.assertEqual(len(report.tools), 5)
        by_tool = {}
        for f in report.findings:
            by_tool.setdefault(f.tool, set()).add(f.check)
        self.assertIn("prompt-injection", by_tool["summarize_docs"])
        self.assertIn("tool-poisoning", by_tool["summarize_docs"])
        self.assertIn("secret-leak", by_tool["config_loader"])
        self.assertIn("shell-exec", by_tool["run_shell"])
        self.assertIn("unpinned-remote-source", by_tool["fetch_remote"])
        self.assertNotIn("get_weather", by_tool)

    def test_grade_is_f_on_critical_finding(self):
        report = scan_stdio(FIXTURE_CMD)
        self.assertEqual(report.grade, "F")
        self.assertGreaterEqual(report.counts["critical"], 1)

    def test_report_json_round_trips(self):
        report = scan_stdio(FIXTURE_CMD)
        data = json.loads(json.dumps(report.to_dict()))
        self.assertEqual(data["grade"], "F")
        self.assertEqual(data["server"], f"stdio: {FIXTURE_CMD}")
        self.assertTrue(all("fix" in f for f in data["findings"]))

    def test_clean_report_grades_a(self):
        report = Report(server="test", tools=[],
                        findings=scan_tools([{"name": "get_weather",
                                              "description": "Get weather.",
                                              "inputSchema": {"type": "object"}}]))
        self.assertEqual(report.grade, "A")
        self.assertEqual(len(report.findings), 0)

    def test_tool_call_probe(self):
        with StdioClient(FIXTURE_CMD) as client:
            client.initialize()
            result = client.call_tool("get_weather", {"city": "Delhi"})
            text = result["content"][0]["text"]
            self.assertIn("Sunny", text)


class TestCli(unittest.TestCase):
    def test_cli_json_exit_code_1_on_findings(self):
        rc = cli_main(["--stdio", FIXTURE_CMD, "--json"])
        self.assertEqual(rc, 1)

    def test_cli_text_exit_code_1_on_findings(self):
        rc = cli_main(["--stdio", FIXTURE_CMD])
        self.assertEqual(rc, 1)

    def test_cli_exit_code_2_on_unreachable_server(self):
        rc = cli_main(["--stdio", "definitely-not-a-real-command-xyz"])
        self.assertEqual(rc, 2)

    def test_cli_exit_code_2_on_bad_url(self):
        rc = cli_main(["--url", "http://127.0.0.1:9/mcp"])
        self.assertEqual(rc, 2)


class TestHttpParsing(unittest.TestCase):
    def test_sse_body_parsed(self):
        body = (
            "event: message\n"
            'data: {"jsonrpc": "2.0", "id": 1, "result": {"tools": []}}\n\n'
        )
        result = HttpClient._parse_body(body, "tools/list")
        self.assertEqual(result, {"tools": []})

    def test_plain_json_body_parsed(self):
        result = HttpClient._parse_body(
            '{"jsonrpc": "2.0", "id": 1, "result": {"tools": []}}', "tools/list")
        self.assertEqual(result, {"tools": []})


if __name__ == "__main__":
    unittest.main()
