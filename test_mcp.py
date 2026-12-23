"""MCP manager/client/route tests using a real stdio JSON-RPC server fixture."""
import json
import os
import shutil
import sys
import tempfile
import unittest

import fsr
from fsr import mcp_client, mcp_manager

FAKE_SERVER = r'''
import json, sys, time
TOOLS = [
    {"name": "echo", "description": "Echo text back", "inputSchema": {"type": "object"}},
    {"name": "add", "description": "Add two numbers", "inputSchema": {"type": "object"}},
    {"name": "fail", "description": "Return isError", "inputSchema": {"type": "object"}},
]
def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n"); sys.stdout.flush()
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        msg = json.loads(line)
    except Exception:
        continue
    mid = msg.get("id")
    method = msg.get("method")
    if mid is None:
        continue
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "fake-mcp", "version": "0.1"}}})
    elif method == "tools/list":
        send({"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}})
    elif method == "tools/call":
        name = (msg.get("params") or {}).get("name")
        args = (msg.get("params") or {}).get("arguments") or {}
        if name == "echo":
            send({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "echo:" + str(args.get("text", ""))}]}})
        elif name == "add":
            send({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": str(args.get("a", 0) + args.get("b", 0))}]}})
        elif name == "fail":
            send({"jsonrpc": "2.0", "id": mid, "result": {"isError": True, "content": [{"type": "text", "text": "boom"}]}})
        elif name == "sleep":
            time.sleep(5)
            send({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "late"}]}})
        else:
            send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "unknown tool " + str(name)}})
    else:
        send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "unknown method"}})
'''


class McpTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._old = (mcp_manager.CONFIG_DIR, mcp_manager.CONFIG_PATH, mcp_manager._CLIENTS.copy())
        mcp_manager.CONFIG_DIR = self.tmp
        mcp_manager.CONFIG_PATH = os.path.join(self.tmp, "mcp_servers.json")
        mcp_manager._CLIENTS.clear()
        self.fixture = os.path.join(self.tmp, "fake_mcp.py")
        with open(self.fixture, "w", encoding="utf-8") as f:
            f.write(FAKE_SERVER)

    def tearDown(self):
        mcp_manager.close_all_clients()
        mcp_manager.CONFIG_DIR, mcp_manager.CONFIG_PATH, clients = self._old
        mcp_manager._CLIENTS.clear()
        mcp_manager._CLIENTS.update(clients)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def add_fake(self, sid="fake", enabled=False, extra=None):
        payload = {
            "id": sid,
            "name": "Fake MCP",
            "transport": "stdio",
            "command": sys.executable,
            "args": [self.fixture],
            "enabled": enabled,
            "timeout": 10,
        }
        payload.update(extra or {})
        return mcp_manager.save_server(payload)


class ConfigStoreTests(McpTestBase):
    def test_builtin_defaults_seeded(self):
        servers = {s["id"]: s for s in mcp_manager.list_public_servers()}
        for sid in ("rea", "ghidra", "jadx", "burp", "codebase-memory", "fetch", "filesystem", "google-drive"):
            self.assertIn(sid, servers)
        self.assertTrue(servers["rea"]["enabled"])
        self.assertEqual(servers["burp"]["transport"], "http")
        self.assertEqual(servers["burp"]["url"], "http://127.0.0.1:9876/mcp")
        self.assertEqual(servers["ghidra"]["url"], os.environ.get("GHIDRA_SERVER_URL", "http://127.0.0.1:8080/"))

    def test_save_validation(self):
        cases = [
            {"id": "x", "name": "X", "transport": "stdio", "command": ""},
            {"id": "x", "name": "X", "transport": "ftp", "command": "echo"},
            {"id": "x", "name": "X", "transport": "http", "url": "ftp://nope"},
            {"id": "bad id!", "name": "!!!"},
        ]
        for payload in cases:
            with self.subTest(payload=payload):
                with self.assertRaises(ValueError):
                    mcp_manager.save_server(payload)

    def test_args_string_and_list(self):
        rec = self.add_fake(extra={"args": "-y some-pkg --flag 'two words'"})
        self.assertEqual(rec["args"], ["-y", "some-pkg", "--flag", "two words"])
        rec = self.add_fake(extra={"args": ["-y", "pkg"]})
        self.assertEqual(rec["args"], ["-y", "pkg"])

    def test_secrets_masked_and_preserved(self):
        self.add_fake(extra={"env": {"PYTHONIOENCODING": "utf-8", "API_KEY": "super-secret-value-1234"}})
        pub = [s for s in mcp_manager.list_public_servers() if s["id"] == "fake"][0]
        self.assertEqual(pub["env"]["API_KEY"], "••••1234")
        self.assertEqual(pub["env"]["PYTHONIOENCODING"], "utf-8")
        self.assertNotIn("super-secret", json.dumps(pub))
        # raw file keeps the real secret
        with open(mcp_manager.CONFIG_PATH, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        self.assertEqual(raw["servers"]["fake"]["env"]["API_KEY"], "super-secret-value-1234")
        # UI sends back the masked value plus a new key -> stored old secret is kept
        self.add_fake(extra={"env": {"API_KEY": "••••1234", "OTHER_TOKEN": "tok-new-9999"}})
        rec = mcp_manager.get_server("fake")
        self.assertEqual(rec["env"]["API_KEY"], "super-secret-value-1234")
        self.assertEqual(rec["env"]["OTHER_TOKEN"], "tok-new-9999")

    def test_http_headers_masked_preserved(self):
        mcp_manager.save_server({
            "id": "remote", "name": "Remote", "transport": "http",
            "url": "http://127.0.0.1:9999/mcp", "headers": {"Authorization": "Bearer secret-token-abcd", "X-Trace": "1"},
        })
        pub = [s for s in mcp_manager.list_public_servers() if s["id"] == "remote"][0]
        self.assertEqual(pub["headers"]["Authorization"], "••••abcd")
        self.assertEqual(pub["headers"]["X-Trace"], "1")
        mcp_manager.save_server({"id": "remote", "name": "Remote", "transport": "http", "headers": {"Authorization": "••••abcd"}, "headers_keep": []})
        rec = mcp_manager.get_server("remote")
        self.assertEqual(rec["headers"]["Authorization"], "Bearer secret-token-abcd")
        self.assertEqual(rec["url"], "http://127.0.0.1:9999/mcp")

    def test_builtin_delete_resets_custom_delete_removes(self):
        mcp_manager.set_enabled("fetch", True)
        self.assertTrue(mcp_manager.get_server("fetch")["enabled"])
        res = mcp_manager.delete_server("fetch")
        self.assertTrue(res["reset"])
        self.assertFalse(mcp_manager.get_server("fetch")["enabled"])
        self.add_fake()
        res = mcp_manager.delete_server("fake")
        self.assertTrue(res["deleted"])
        self.assertFalse(res["reset"])
        self.assertIsNone(mcp_manager.get_server("fake"))
        self.assertFalse(mcp_manager.delete_server("fake")["deleted"])

    def test_export_snippets(self):
        snip = mcp_manager.export_snippet("burp")
        self.assertEqual(snip["opencode"]["mcp"]["burp"]["url"], "http://127.0.0.1:9876/mcp")
        self.assertEqual(snip["opencode"]["mcp"]["burp"]["type"], "remote")
        self.assertEqual(snip["claude_desktop"]["mcpServers"]["burp"]["url"], "http://127.0.0.1:9876/mcp")
        snip = mcp_manager.export_snippet("rea")
        self.assertEqual(snip["opencode"]["mcp"]["rea"]["type"], "local")
        self.assertIsInstance(snip["opencode"]["mcp"]["rea"]["command"], list)
        self.assertEqual(mcp_manager.export_snippet("ghidra")["opencode"]["mcp"]["ghidra"]["url"], "http://127.0.0.1:8080/")
        self.assertIsNone(mcp_manager.export_snippet("nope"))


class LiveStdioTests(McpTestBase):
    def test_probe_real_fake_server(self):
        self.add_fake(enabled=True)
        res = mcp_manager.probe_server("fake")
        self.assertTrue(res["success"], res)
        self.assertEqual(res["server_info"], {"name": "fake-mcp", "version": "0.1"})
        self.assertEqual([t["name"] for t in res["tools"]], ["echo", "add", "fail"])
        stored = mcp_manager.get_server("fake")
        self.assertTrue(stored["status"]["ok"])
        self.assertEqual(stored["status"]["tool_count"], 3)
        self.assertEqual(len(stored["tools"]), 3)

    def test_pooled_call_and_content(self):
        self.add_fake(enabled=True)
        r = mcp_manager.call_tool("fake", "echo", {"text": "hi"})
        self.assertTrue(r["success"], r)
        self.assertEqual(r["text"], "echo:hi")
        self.assertFalse(r["is_error"])
        first = mcp_manager._CLIENTS.get("fake")
        self.assertIsNotNone(first)
        r2 = mcp_manager.call_tool("fake", "add", {"a": 2, "b": 3})
        self.assertEqual(r2["text"], "5")
        # same pooled process is reused
        self.assertIs(mcp_manager._CLIENTS.get("fake"), first)
        r3 = mcp_manager.call_tool("fake", "fail", {})
        self.assertTrue(r3["success"])
        self.assertTrue(r3["is_error"])
        self.assertEqual(r3["text"], "boom")

    def test_call_errors(self):
        self.add_fake(enabled=False)
        r = mcp_manager.call_tool("fake", "echo", {"text": "x"})
        self.assertFalse(r["success"])
        self.assertIn("disabled", r["error"])
        self.assertFalse(mcp_manager.call_tool("nope", "echo", {})["success"])
        mcp_manager.set_enabled("fake", True)
        r = mcp_manager.call_tool("fake", "missing_tool", {})
        self.assertFalse(r["success"])
        self.assertIn("unknown tool", r["error"])
        r = mcp_manager.call_tool("fake", "echo", arguments="not-json")
        self.assertFalse(r["success"])
        self.assertIn("JSON object", r["error"])
        r = mcp_manager.call_tool("fake", "echo", arguments=[1, 2])
        self.assertFalse(r["success"])
        self.assertIn("JSON object", r["error"])
        r = mcp_manager.call_tool("fake", "")
        self.assertFalse(r["success"])

    def test_timeout_returns_error_not_hang(self):
        self.add_fake(enabled=True)
        r = mcp_manager.call_tool("fake", "sleep", {}, timeout=1)
        self.assertFalse(r["success"])
        self.assertIn("timed out", r["error"])

    def test_stdio_command_missing(self):
        rec = self.add_fake(extra={"command": "/nonexistent/binary/xyz"})
        res = mcp_manager.probe_server(rec["id"], timeout=5)
        self.assertFalse(res["success"])
        self.assertIn("command not found", res["error"])
        stored = mcp_manager.get_server(rec["id"])
        self.assertFalse(stored["status"]["ok"])

    def test_server_exits_cleanly_reports_error(self):
        rec = self.add_fake(extra={"command": sys.executable, "args": ["-c", "import sys; sys.exit(3)"]})
        res = mcp_manager.probe_server(rec["id"], timeout=5)
        self.assertFalse(res["success"])
        self.assertIn("exited with code 3", res["error"])

    def test_agent_bridge_tools(self):
        from fsr import agent_engine

        self.add_fake(enabled=True)
        listed = agent_engine.TOOL_SPECS["list_mcp_tools"]["fn"]({"server": "fake"})
        self.assertIn("fake", listed["servers"])
        self.assertEqual([t["name"] for t in listed["servers"]["fake"]["tools"]], ["echo", "add", "fail"])
        out = agent_engine.TOOL_SPECS["call_mcp_tool"]["fn"]({"server": "fake", "tool": "echo", "arguments": {"text": "agent"}})
        self.assertTrue(out["success"], out)
        self.assertEqual(out["output"], "echo:agent")
        bad = agent_engine.TOOL_SPECS["call_mcp_tool"]["fn"]({"server": "fake"})
        self.assertIn("error", bad)
        prompt = agent_engine._build_agent_system_prompt(
            {"system_prompt": "test"}, ["list_mcp_tools", "call_mcp_tool"], "", None
        )
        self.assertIn("Enabled MCP servers", prompt)
        self.assertIn("fake (Fake MCP): 3 tools", prompt)

    def test_real_rea_probe_when_installed(self):
        if not (mcp_manager._NODE24 and mcp_manager._REA_SCRIPT):
            self.skipTest("REA MCP not installed")
        res = mcp_manager.probe_server("rea", timeout=25)
        self.assertTrue(res["success"], res.get("error"))
        self.assertGreater(len(res["tools"]), 100)
        self.assertEqual(res["server_info"].get("name"), "rea")
        r = mcp_manager.call_tool("rea", "inspect_artifact", {}, timeout=20)
        self.assertTrue(r["success"], r.get("error"))
        self.assertIn("text", r)


class ImportTests(McpTestBase):
    def test_import_opencode_and_claude_entries(self):
        oc = os.path.join(self.tmp, "opencode.json")
        with open(oc, "w") as f:
            json.dump({"mcp": {
                "servers": {
                    "remote1": {"type": "remote", "url": "http://127.0.0.1:7000/mcp", "enabled": True},
                    "local1": {"type": "local", "command": ["node", "srv.js", "--port", "1"], "environment": {"API_KEY": "abc123456"}},
                    "taken": {"type": "local", "command": ["echo", "x"]},
                },
                "solo": {"type": "local", "command": ["uvx", "tool"]},
            }}, f)
        cd = os.path.join(self.tmp, "claude.json")
        with open(cd, "w") as f:
            json.dump({"mcpServers": {
                "claude-srv": {"command": "python", "args": ["-m", "srv"], "env": {"TOKEN": "t-1"}},
            }}, f)
        self.add_fake(sid="taken")  # already configured -> skipped
        old_paths = mcp_manager._import_source_paths
        mcp_manager._import_source_paths = lambda: [
            {"kind": "opencode", "label": "OpenCode", "path": oc},
            {"kind": "claude_desktop", "label": "Claude Desktop", "path": cd},
        ]
        try:
            sources = mcp_manager.detect_import_sources()
            self.assertEqual([s["server_count"] for s in sources], [4, 1])
            res = mcp_manager.import_local()
        finally:
            mcp_manager._import_source_paths = old_paths
        imported = {i["id"] for i in res["imported"]}
        self.assertEqual(imported, {"remote1", "solo", "claude-srv", "local1"})
        self.assertTrue(any(s.get("id") == "taken" for s in res["skipped"]))
        rec = mcp_manager.get_server("remote1")
        self.assertEqual(rec["transport"], "http")
        self.assertFalse(rec["enabled"])  # imported disabled until tested
        rec = mcp_manager.get_server("local1")
        self.assertEqual(rec["command"], "node")
        self.assertEqual(rec["args"], ["srv.js", "--port", "1"])
        self.assertEqual(rec["env"], {"API_KEY": "abc123456"})
        rec = mcp_manager.get_server("claude-srv")
        self.assertEqual(rec["args"], ["-m", "srv"])
        self.assertEqual(rec["env"], {"TOKEN": "t-1"})
        rec = mcp_manager.get_server("solo")
        self.assertEqual(rec["command"], "uvx")


class RouteTests(McpTestBase):
    def test_mcp_page_and_list(self):
        c = fsr.app.test_client()
        self.assertEqual(c.get("/mcp").status_code, 200)
        data = c.get("/api/mcp/servers").get_json()
        self.assertTrue(data["success"])
        self.assertTrue(any(s["id"] == "rea" for s in data["servers"]))
        self.assertTrue(any(s["exists"] for s in data["import_sources"]))
        html = c.get("/mcp").get_data(as_text=True)
        self.assertIn("MCP Servers", html)
        self.assertIn("static/js/mcp.js", html)
        self.assertIn('href="/mcp"', c.get("/agent").get_data(as_text=True))

    def test_crud_probe_call_routes(self):
        c = fsr.app.test_client()
        r = c.post("/api/mcp/servers", json={
            "id": "fake", "name": "Fake MCP", "transport": "stdio",
            "command": sys.executable, "args": [self.fixture], "timeout": 10,
        })
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertFalse(r.get_json()["server"]["enabled"])
        r = c.post("/api/mcp/servers/fake/enable", json={"enabled": True})
        self.assertTrue(r.get_json()["server"]["enabled"])
        r = c.post("/api/mcp/servers/fake/probe", json={})
        body = r.get_json()
        self.assertTrue(body["success"], body)
        self.assertEqual(len(body["tools"]), 3)
        r = c.post("/api/mcp/servers/fake/call", json={"tool": "add", "arguments": {"a": 4, "b": 6}})
        self.assertEqual(r.get_json()["text"], "10")
        r = c.post("/api/mcp/servers/fake/call", json={"tool": "echo", "arguments": "{\"text\": \"str\"}"})
        self.assertEqual(r.get_json()["text"], "echo:str")
        r = c.get("/api/mcp/servers/fake/export")
        self.assertEqual(r.get_json()["claude_desktop"]["mcpServers"]["fake"]["args"], [self.fixture])
        self.assertEqual(c.post("/api/mcp/servers/nope/probe", json={}).status_code, 404)
        self.assertEqual(c.post("/api/mcp/servers/nope/call", json={"tool": "x"}).status_code, 404)
        self.assertEqual(c.post("/api/mcp/servers", json={"name": "bad", "transport": "stdio"}).status_code, 400)
        self.assertEqual(c.delete("/api/mcp/servers/fake").get_json()["deleted"], True)
        self.assertEqual(c.delete("/api/mcp/servers/fake").status_code, 404)

    def test_csrf_guard_covers_mcp(self):
        c = fsr.app.test_client()
        r = c.post("/api/mcp/import", headers={"Origin": "http://evil.example"}, json={})
        self.assertEqual(r.status_code, 403)

    def test_import_route_uses_local_sources(self):
        c = fsr.app.test_client()
        old_paths = mcp_manager._import_source_paths
        mcp_manager._import_source_paths = lambda: []
        try:
            r = c.post("/api/mcp/import", json={})
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.get_json()["imported"], [])
        finally:
            mcp_manager._import_source_paths = old_paths


class ClientUnitTests(unittest.TestCase):
    def test_sse_parser(self):
        body = (
            "event: message\n"
            'data: {"jsonrpc":"2.0","method":"notifications/progress","params":{}}\n\n'
            "event: message\n"
            'data: {"jsonrpc":"2.0","id":7,"result":{"ok":true}}\n\n'
        )
        msg = mcp_client._parse_sse(body, 7)
        self.assertEqual(msg["id"], 7)
        self.assertTrue(msg["result"]["ok"])

    def test_result_text_shapes(self):
        self.assertEqual(mcp_client.result_text({"content": [{"type": "text", "text": "abc"}]}), "abc")
        self.assertEqual(mcp_client.result_text({"content": [{"type": "resource", "resource": {"text": "r"}}]}), "r")
        self.assertEqual(mcp_client.result_text({"structuredContent": {"a": 1}}), '{"a": 1}')
        self.assertIn("nope", mcp_client.result_text("nope"))
        self.assertEqual(mcp_client.result_text({"content": [{"type": "text", "text": "x" * 50}]}, limit=10), "x" * 10)


if __name__ == "__main__":
    unittest.main()
