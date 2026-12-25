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


class ApkLevelAnalysisTest(unittest.TestCase):
    def test_apk_abis_detected(self):
        import tempfile
        import zipfile

        from fsr import rasp_routes as R

        tmp = tempfile.mkdtemp(prefix="fsr_abi_")
        apk = os.path.join(tmp, "app.apk")
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("lib/armeabi-v7a/libfoo.so", b"x")
            zf.writestr("lib/x86_64/libbar.so", b"x")
            zf.writestr("classes.dex", b"x")
        self.assertEqual(R._apk_abis(apk), ["armeabi-v7a", "x86_64"])

    def test_native_engine_falls_back_to_available_abi(self):
        import shutil
        import tempfile
        import zipfile

        from fsr import rasp_routes as R

        tmp = tempfile.mkdtemp(prefix="fsr_do_native_")
        apk = os.path.join(tmp, "app.apk")
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("lib/armeabi-v7a/libfoo.so", b"frida root su test-keys")
        analysis_id = "unittest" + os.urandom(3).hex()
        adir = R._analysis_dir(analysis_id)
        os.makedirs(adir, exist_ok=True)
        apk_copy = os.path.join(adir, "app.apk")
        shutil.copy2(apk, apk_copy)
        analysis = {
            "id": analysis_id, "apk_path": apk_copy, "decoded_dir": "",
            "findings": {}, "layers": [], "weak_layers": [], "abi": "arm64-v8a",
        }
        R._save_analysis(analysis)
        try:
            res = R._do_native(analysis, engine="native", abi="arm64-v8a")
            self.assertTrue(res.get("success"))
            self.assertEqual(res.get("abi"), "armeabi-v7a")
            self.assertTrue(any("using armeabi-v7a" in n for n in res.get("notes") or []))
        finally:
            shutil.rmtree(adir, ignore_errors=True)

    def test_rea_craft_do_not_stop_at_missing_native_libs(self):
        import shutil
        import tempfile
        import zipfile

        from fsr import rasp_routes as R

        tmp = tempfile.mkdtemp(prefix="fsr_apk_level_")
        apk = os.path.join(tmp, "app.apk")
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("AndroidManifest.xml", "<manifest/>")
            zf.writestr("classes.dex", b"x")
        decoded = os.path.join(tmp, "decoded")
        os.makedirs(decoded, exist_ok=True)
        with open(os.path.join(decoded, "AndroidManifest.xml"), "w", encoding="utf-8") as fh:
            fh.write('<manifest><application networkSecurityConfig="network_security_config"/></manifest>')
        analysis_id = "unittest" + os.urandom(3).hex()
        adir = R._analysis_dir(analysis_id)
        os.makedirs(adir, exist_ok=True)
        apk_copy = os.path.join(adir, "app.apk")
        shutil.copy2(apk, apk_copy)
        analysis = {
            "id": analysis_id, "apk_path": apk_copy, "decoded_dir": decoded,
            "findings": {}, "layers": [], "weak_layers": [], "abi": "arm64-v8a",
        }
        R._save_analysis(analysis)
        try:
            for engine in ("rea", "craft", "smart"):
                res = R._do_native(analysis, engine=engine, abi="arm64-v8a")
                self.assertTrue(res.get("success"), engine)
                notes = " | ".join(res.get("notes") or [])
                self.assertIn("APK", notes)
                if engine == "rea":
                    self.assertIn("APK inspect", notes)
                if engine in ("craft", "smart"):
                    self.assertIn("APK analysis", notes)
        finally:
            shutil.rmtree(adir, ignore_errors=True)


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
