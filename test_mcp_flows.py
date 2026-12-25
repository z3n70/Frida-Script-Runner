"""Offline checks for the MCP / RASP+SSL integration (no device required)."""
import os
import tempfile
import unittest

from fsr import rasp_routes as R


class SslLayerTest(unittest.TestCase):
    def test_ssl_pinning_layer_detected_and_mapped(self):
        tmp = tempfile.mkdtemp(prefix="fsr_smali_")
        pkg_dir = os.path.join(tmp, "smali", "com", "victim")
        os.makedirs(pkg_dir, exist_ok=True)
        with open(os.path.join(pkg_dir, "Net.smali"), "w", encoding="utf-8") as f:
            f.write(
                ".class public Lcom/victim/Net;\n"
                "invoke-virtual {v0}, Lokhttp3/CertificatePinner;->check(Ljava/lang/String;Ljava/util/List;)V\n"
            )
        findings = R._scan_smali(tmp)
        active, _weak = R._classify(findings)
        self.assertIn("SSL Pinning", active)
        self.assertIn("OkHttp CertificatePinner", findings["SSL Pinning"]["indicators"])
        recommended = R._recommended_scripts(active)
        self.assertEqual(recommended.get("SSL Pinning"), ["ssl-pinning-bypass.js"])

    def test_ssl_bypass_script_exists_and_safe_path(self):
        path = R._safe_script_path("ssl-pinning-bypass.js")
        self.assertTrue(path and os.path.exists(path))
        with open(path, encoding="utf-8") as fh:
            content = fh.read()
        self.assertIn("[RASP-BYPASS]", content)
        self.assertIn("SSL Pinning", content)


class McpRegistryTest(unittest.TestCase):
    def test_builtin_mcp_servers_registered(self):
        from fsr import mcp_manager

        for sid in ("rea", "ghidra", "android-mcp", "chrome-devtools", "craft-anything", "lightpanda"):
            self.assertIn(sid, mcp_manager.BUILTIN_SERVERS)
            self.assertIn(sid, mcp_manager._seed_store()["servers"])

    def test_agent_tools_registered(self):
        from fsr import agent_engine
        from fsr import pentest_tools

        self.assertIn("auto_ssl_bypass", agent_engine.TOOL_SPECS)
        self.assertIn("run_rasp_pipeline", agent_engine.TOOL_SPECS)
        self.assertIn("ssl_bypass_auto", pentest_tools.TOOL_CATALOG)
        self.assertIn("mcp_call", pentest_tools.TOOL_CATALOG)


if __name__ == "__main__":
    unittest.main()
