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


class DeepAnalysisTest(unittest.TestCase):
    def test_deep_manifest_nsc_and_smali_targets(self):
        import os
        import shutil
        import tempfile
        import zipfile

        from fsr import rasp_deep

        tmp = tempfile.mkdtemp(prefix="fsr_deep_")
        decoded = os.path.join(tmp, "decoded")
        smali = os.path.join(decoded, "smali", "com", "victim")
        os.makedirs(smali, exist_ok=True)
        os.makedirs(os.path.join(decoded, "res", "xml"), exist_ok=True)
        with open(os.path.join(decoded, "AndroidManifest.xml"), "w", encoding="utf-8") as fh:
            fh.write(
                '<manifest package="com.victim">'
                '<application android:debuggable="true" '
                'android:networkSecurityConfig="@xml/network_security_config"/>'
                "</manifest>"
            )
        with open(os.path.join(decoded, "res", "xml", "network_security_config.xml"), "w", encoding="utf-8") as fh:
            fh.write(
                '<network-security-config>'
                '<domain-config cleartextTrafficPermitted="false">'
                '<domain includeSubdomains="true">api.victim.com</domain>'
                '<pin-set><pin digest="SHA-256">AAAA</pin></pin-set>'
                "</domain-config>"
                '<base-config><trust-anchors><certificates src="system"/></trust-anchors></base-config>'
                "</network-security-config>"
            )
        with open(os.path.join(smali, "Pin.smali"), "w", encoding="utf-8") as fh:
            fh.write(
                ".class public Lcom/victim/Pin;\n"
                ".implements Ljavax/net/ssl/X509TrustManager;\n"
                ".method public checkServerTrusted([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V\n"
                "    return-void\n"
                ".end method\n"
            )
        with open(os.path.join(smali, "RootChecker.smali"), "w", encoding="utf-8") as fh:
            fh.write(
                ".class public Lcom/victim/RootChecker;\n"
                ".method public isRooted()Z\n"
                "    const/4 v0, 0x0\n"
                "    return v0\n"
                ".end method\n"
            )
        apk = os.path.join(tmp, "app.apk")
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("AndroidManifest.xml", "x")
            zf.writestr("classes.dex", "Lcom/victim/RootChecker; test-keys")
        analysis_id = "deepunit" + os.urandom(3).hex()
        adir = R._analysis_dir(analysis_id)
        os.makedirs(adir, exist_ok=True)
        try:
            res = rasp_deep.deep_analyze(
                {"id": analysis_id, "apk_path": apk, "decoded_dir": decoded, "layers": [], "findings": {}},
                engine="deep",
            )
            self.assertFalse(res.get("error"), res.get("error"))
            nsc = res["network_security_config"]
            self.assertIn("api.victim.com", nsc["pinned_domains"])
            self.assertEqual(nsc["pins"][0]["digest"], "SHA-256")
            self.assertIn("system", nsc["trust_anchors"])
            self.assertFalse(nsc["cleartext"])
            self.assertTrue(res["ssl"]["detected"])
            self.assertIn("Network Security Config", res["layers"]["SSL Pinning"]["indicators"])
            targets = {(t[0], t[1]): t[2] for t in res["targets"]}
            self.assertEqual(targets.get(("com.victim.Pin", "checkServerTrusted")), "V")
            self.assertEqual(targets.get(("com.victim.RootChecker", "isRooted")), "Z")
        finally:
            shutil.rmtree(adir, ignore_errors=True)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_side_by_side_pipeline_uses_deep_targets(self):
        from fsr import rasp_dynamic

        analysis = {
            "id": "deepunit2",
            "layers": ["Root / Tamper"],
            "findings": {"Root / Tamper": {"indicators": ["su binary paths"]}},
            "deep": {"targets": [["com.victim.RootChecker", "isRooted", "Z", "Root / Tamper"]], "layers": {}},
        }
        _plan, js = rasp_dynamic.generate(analysis)
        self.assertIn("com.victim.RootChecker", js)
        self.assertIn("isRooted", js)


class SidebarFlowTest(unittest.TestCase):
    def test_sidebar_starts_with_rasp_bypass_flow(self):
        from fsr_navigation import SIDEBAR_GROUPS

        first_group, first_links = SIDEBAR_GROUPS[0]
        self.assertEqual(first_group, "Bypass Flow")
        self.assertEqual(first_links[0][0], "rasp_page")
        self.assertEqual([link[0] for link in first_links],
                         ["rasp_page", "live_capture_page", "pentest_page", "agent_page"])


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
