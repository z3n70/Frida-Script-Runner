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


class DexProtectorIntegrationTest(unittest.TestCase):
    @staticmethod
    def _apk(path, entries):
        import zipfile

        with zipfile.ZipFile(path, "w") as zf:
            for name, data in entries.items():
                zf.writestr(name, data)
        return path

    def test_marker_gate_skips_unpack_without_markers(self):
        import os
        import shutil
        import tempfile
        from unittest.mock import patch

        from fsr import dex_protect

        tmp = tempfile.mkdtemp(prefix="fsr_dp_none_")
        try:
            apk = self._apk(os.path.join(tmp, "app.apk"), {
                "AndroidManifest.xml": "<manifest/>",
                "classes.dex": b"dex\n035\x00not-protected",
            })
            out = os.path.join(tmp, "out")
            with patch.object(dex_protect, "find_tool", return_value=["/bin/true"]), \
                 patch.object(dex_protect.subprocess, "run") as run_mock:
                res = dex_protect.run_unpack({"id": "unitdpnone", "apk_path": apk}, out_dir=out)
            self.assertFalse(res["detected"])
            self.assertFalse(res["ran"])
            self.assertEqual(res["markers"], [])
            run_mock.assert_not_called()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_marker_in_split_apk_is_detected(self):
        import os
        import shutil
        import tempfile

        from fsr import dex_protect

        tmp = tempfile.mkdtemp(prefix="fsr_dp_marker_")
        try:
            base = self._apk(os.path.join(tmp, "base.apk"), {"classes.dex": b"dex\n035"})
            split = self._apk(os.path.join(tmp, "split_config.arm64_v8a.apk"), {
                "lib/arm64-v8a/libdexprotector.so": b"\x7fELF",
            })
            markers = dex_protect.detect_markers([base, split])
            self.assertIn("lib/arm64-v8a/libdexprotector.so", markers)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_marker_runs_tool_and_parses_decrypted_output(self):
        import os
        import shutil
        import subprocess
        import tempfile
        from unittest.mock import patch

        from fsr import dex_protect

        tmp = tempfile.mkdtemp(prefix="fsr_dp_run_")
        try:
            apk = self._apk(os.path.join(tmp, "base.apk"), {
                "AndroidManifest.xml": "<manifest/>",
                "classes.dex": b"dex\n035 stub",
                "assets/se.dat": b"encrypted-container",
                "lib/arm64-v8a/libdexprotector.so": b"\x7fELF",
            })
            out = os.path.join(tmp, "out")
            calls = []

            def fake_run(cmd, **kwargs):
                calls.append(cmd)
                od = os.path.join(cmd[cmd.index("-o") + 1], "base")
                os.makedirs(od, exist_ok=True)
                with open(os.path.join(od, "decrypted_app.dex"), "wb") as fh:
                    fh.write(b"dex\n035decrypted")
                with open(os.path.join(od, "public_classes.dex"), "wb") as fh:
                    fh.write(b"dex\n035public")
                with open(os.path.join(od, "strings.tsv"), "w", encoding="utf-8") as fh:
                    fh.write("index\tplaceholder\tplaintext\toriginal\tdex\tcaller\tfile\tline\n")
                    fh.write("1\tx\tcheckServerTrusted\tx\tdecrypted_app.dex\tcom.v.App\t\t\n")
                    fh.write("2\tx\tLokhttp3/CertificatePinner;\tx\tdecrypted_app.dex\tcom.v.App\t\t\n")
                    fh.write("3\tx\thello world\tx\tdecrypted_app.dex\tcom.v.App\t\t\n")
                with open(os.path.join(od, "access.tsv"), "w", encoding="utf-8") as fh:
                    fh.write("index\tdex\tcaller\tfile\tline\n1\tdecrypted_app.dex\tcom.v.App\t\t\n")
                return subprocess.CompletedProcess(cmd, 0, stdout="  Key        derived\n", stderr="")

            with patch.object(dex_protect, "find_tool", return_value=["/opt/dexunprotector"]), \
                 patch.object(dex_protect.subprocess, "run", side_effect=fake_run):
                res = dex_protect.run_unpack({"id": "unitdprun", "apk_path": apk}, out_dir=out)
            self.assertTrue(res["detected"])
            self.assertTrue(res["ran"])
            self.assertTrue(res["ok"])
            self.assertEqual(res["key_source"], "derived")
            self.assertEqual(os.path.basename(res["decrypted_dex"][0]), "decrypted_app.dex")
            self.assertEqual(os.path.basename(res["public_dex"][0]), "public_classes.dex")
            self.assertEqual(res["resolved_strings_total"], 3)
            self.assertIn("checkServerTrusted", res["resolved_strings"])
            self.assertIn("Lokhttp3/CertificatePinner;", res["resolved_strings"])
            self.assertNotIn("hello world", res["resolved_strings"])
            self.assertEqual(res["access_count"], 1)
            self.assertTrue(calls and calls[0][0] == "/opt/dexunprotector")
            self.assertIn("--quiet", calls[0])
            self.assertNotIn("--runtime", calls[0])
            summary = dex_protect.public_summary(res)
            self.assertTrue(summary["detected"])
            self.assertTrue(summary["ok"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_deep_analyze_feeds_decrypted_dex_and_strings(self):
        import os
        import shutil
        import tempfile
        from unittest.mock import patch

        from fsr import rasp_deep

        tmp = tempfile.mkdtemp(prefix="fsr_dp_deep_")
        try:
            apk = os.path.join(tmp, "base.apk")
            self._apk(apk, {"classes.dex": b"dex\n035 stub"})
            dec = os.path.join(tmp, "decrypted_app.dex")
            with open(dec, "wb") as fh:
                fh.write(b"dex\n035decrypted")
            fake_dp = {
                "detected": True, "ran": True, "ok": True, "markers": ["assets/se.dat"],
                "tool": "/opt/dexunprotector", "key_source": "derived",
                "out_dir": tmp, "decrypted_dex": [dec], "public_dex": [],
                "resolved_strings": ["checkServerTrusted", "Lokhttp3/CertificatePinner;"],
                "resolved_strings_total": 2, "strings_samples": ["checkServerTrusted"],
                "access_count": 0, "notes": ["DexProtector unpacked: 1 decrypted DEX"],
                "error": None, "elapsed_ms": 5, "returncode": 0,
            }
            captured = {}

            def fake_rea(analysis, apk_info, layers, timeout=180, extra_dex_paths=None, **kw):
                captured["rea_dex"] = list(extra_dex_paths or [])
                return {"available": True, "engines": ["rea"], "notes": [],
                        "dex": {"files": [], "strings_scanned": 0, "hits": [], "hits_count": 0,
                                "scanned_bytes": 0}}

            def fake_craft(analysis, layers, targets, timeout=180, extra_dex_paths=None, **kw):
                captured["craft_dex"] = list(extra_dex_paths or [])
                return {"available": True, "engines": ["craft-anything"], "notes": [],
                        "manifest": None, "graph": None, "class_matches": {}, "target_evidence": []}

            with patch.object(rasp_deep.dex_protect, "run_unpack", return_value=fake_dp), \
                 patch.object(rasp_deep, "_rea_deep", side_effect=fake_rea), \
                 patch.object(rasp_deep, "_craft_deep", side_effect=fake_craft), \
                 patch.object(rasp_deep, "_ghidra_deep", return_value={"available": False, "imports": [], "notes": []}), \
                 patch.object(rasp_deep, "_scan_decoded", return_value=({"package": None, "application": {}, "has_manifest": False}, [])):
                res = rasp_deep.deep_analyze(
                    {"id": "unitdpdeep", "apk_path": apk, "layers": [], "findings": {}},
                    engine="deep",
                )
            self.assertEqual(captured.get("rea_dex"), [dec])
            self.assertEqual(captured.get("craft_dex"), [dec])
            self.assertTrue(res["dexprotector"]["ok"])
            self.assertIn("dexunprotector", res["engines"])
            ssl_inds = (res["layers"].get("SSL Pinning") or {}).get("indicators") or []
            self.assertIn("TrustManager / HostnameVerifier", ssl_inds)
            self.assertIn("OkHttp CertificatePinner", ssl_inds)
            pub = rasp_deep.deep_public(res)
            self.assertTrue(pub["dexprotector"]["ran"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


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
