import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dependency_intelligence.lockfile import load_lockfile
from dependency_intelligence.server import handle_message
from dependency_intelligence.service import scan_lockfile


class LockfileTests(unittest.TestCase):
    def make_lockfile(self, directory):
        path = Path(directory) / "package-lock.json"
        path.write_text(json.dumps({
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"express": "^4.0.0"}},
                "node_modules/express": {"version": "4.18.2"},
                "node_modules/express/node_modules/qs": {"version": "6.11.0"},
                "node_modules/@scope/tool": {"version": "1.0.0", "dev": True},
            },
        }), encoding="utf-8")
        return path

    def test_parses_installed_versions_and_locations(self):
        with tempfile.TemporaryDirectory() as directory:
            packages = load_lockfile(str(self.make_lockfile(directory)))
        by_name = {package.name: package for package in packages}
        self.assertEqual(by_name["express"].version, "4.18.2")
        self.assertTrue(by_name["express"].direct)
        self.assertEqual(by_name["qs"].locations, ("node_modules/express/node_modules/qs",))
        self.assertTrue(by_name["@scope/tool"].dev)

    @patch("dependency_intelligence.service.query_osv")
    def test_scan_preserves_source_and_direct_flag(self, query):
        with tempfile.TemporaryDirectory() as directory:
            path = self.make_lockfile(directory)
            query.return_value = {
                ("express", "4.18.2"): ["GHSA-example"],
                ("qs", "6.11.0"): [],
            }
            result = scan_lockfile(str(path), include_dev=False)
        self.assertEqual(result["packagesChecked"], 2)
        self.assertEqual(result["affectedPackages"], 1)
        self.assertTrue(result["findings"][0]["direct"])
        self.assertEqual(result["findings"][0]["advisoryUrls"], ["https://osv.dev/vulnerability/GHSA-example"])


class ProtocolTests(unittest.TestCase):
    def test_initialize_and_tools_list(self):
        init = handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        listed = handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertEqual(init["result"]["protocolVersion"], "2025-11-25")
        self.assertEqual(len(listed["result"]["tools"]), 3)

    def test_invalid_tool_input_is_mcp_tool_error(self):
        result = handle_message({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "scan_npm_lockfile", "arguments": {"path": 123}},
        })
        self.assertTrue(result["result"]["isError"])
        self.assertEqual(result["result"]["content"][0]["type"], "text")


if __name__ == "__main__":
    unittest.main()

