"""Offline tests for the per-analysis dynamic RASP hook generator."""
import os
import subprocess
import tempfile
import unittest

from fsr import rasp_dynamic


def _smali_tree(lines):
    root = tempfile.mkdtemp(prefix="fsr_dyn_")
    pkg = os.path.join(root, "smali", "com", "victim")
    os.makedirs(pkg, exist_ok=True)
    with open(os.path.join(pkg, "Main.smali"), "w", encoding="utf-8") as fh:
        fh.write(".class public Lcom/victim/Main;\n" + "\n".join(lines) + "\n")
    return root


class DynamicHookPlanTest(unittest.TestCase):
    def test_root_only_does_not_include_unrelated_layers(self):
        analysis = {
            "id": "r1",
            "layers": ["Root / Tamper"],
            "findings": {
                "Root / Tamper": {
                    "indicators": ["RootBeer", "su binary paths", "test-keys"],
                    "evidence": [{"class": "com.victim.Main", "snippet": ""}],
                }
            },
        }
        plan, js = rasp_dynamic.generate(analysis)
        ids = {m["id"] for m in plan["modules"]}
        self.assertIn("file_exists", ids)
        self.assertIn("rootbeer", ids)
        self.assertNotIn("debug_flags", ids)
        self.assertNotIn("integrity_installer", ids)
        self.assertNotIn("class_hide", ids)
        # native hooks are limited to targeted path redirects + exit/syscall guard
        self.assertIn("fopen", js)
        self.assertNotIn("strstr", js)
        self.assertIn("native libc root/frida path filter", js)
        self.assertIn("native _exit/exit/kill/abort guard", js)
        self.assertIn("native syscall #", js)
        self.assertIn("Runtime.exec getprop", js)
        self.assertIn("ro.boot.selinux", js)
        self.assertIn("native_paths", ids)
        self.assertIn("exit_guard", ids)
        self.assertIn("native_exit_guard", ids)
        self.assertIn("System.exit", js)
        self.assertIn("native _exit/exit/kill/abort guard", js)
        self.assertIn("killProcess", js)
        self.assertIn("[RASP-BYPASS]", js)
        self.assertIn('"Root / Tamper"', js)

    def test_detected_layers_get_modules_and_minimal_is_subset(self):
        analysis = {
            "id": "r2",
            "layers": ["Hooking / Instrumentation", "Debugger", "Emulator", "Integrity / Signature"],
            "findings": {
                "Hooking / Instrumentation": {"indicators": ["frida artifacts", "maps scan"]},
                "Debugger": {"indicators": ["isDebuggerConnected", "TracerPid"]},
                "Emulator": {"indicators": ["goldfish/qemu props"]},
                "Integrity / Signature": {"indicators": ["signature check", "installer check"]},
            },
        }
        full, js_full = rasp_dynamic.generate(analysis, mode="default")
        minimal, js_min = rasp_dynamic.generate(analysis, mode="minimal")
        full_layers = {l for m in full["modules"] for l in m["layers"]}
        min_ids = {m["id"] for m in minimal["modules"]}
        full_ids = {m["id"] for m in full["modules"]}
        self.assertEqual(full_layers, set(analysis["layers"]))
        self.assertTrue(min_ids <= full_ids)
        self.assertNotIn("runtime_exec", min_ids)
        self.assertNotIn("package_hide", min_ids)
        self.assertNotIn("buffered_reader", min_ids)
        self.assertNotIn("emulator_build", min_ids)
        self.assertNotIn("integrity_signatures", min_ids)
        for js in (js_full, js_min):
            self.assertNotIn("@@", js)

    def test_app_check_methods_extracted_for_scalar_returns_only(self):
        decoded = _smali_tree([
            "invoke-virtual {v0}, Lcom/victim/RootChecker;->isRooted()Z",
            "invoke-static {}, Lcom/victim/SecurityUtil;->detectFrida()Z",
            "invoke-virtual {v0}, Lcom/victim/SignUtil;->getSignature()[B",
            "invoke-virtual {v0}, Ljava/lang/String;->length()I",
            "invoke-virtual {v0}, Lokhttp3/CertificatePinner;->check(Ljava/lang/String;Ljava/util/List;)V",
        ])
        analysis = {
            "id": "r3",
            "layers": ["Root / Tamper"],
            "decoded_dir": decoded,
            "findings": {
                "Root / Tamper": {
                    "indicators": ["su binary paths"],
                    "files": ["smali/com/victim/Main.smali"],
                    "evidence": [{"class": "com.victim.Main", "snippet": ""}],
                }
            },
        }
        plan, js = rasp_dynamic.generate(analysis)
        app = [m for m in plan["modules"] if m["id"] == "app_checks"]
        self.assertEqual(len(app), 1)
        self.assertEqual(app[0].get("targets"), 2)
        self.assertIn("com.victim.RootChecker", js)
        self.assertIn("detectFrida", js)
        self.assertNotIn("getSignature", js)

    def test_deep_targets_and_ssl_flags_feed_hook_plan(self):
        analysis = {
            "id": "r5",
            "layers": ["SSL Pinning", "Root / Tamper"],
            "findings": {
                "Root / Tamper": {"indicators": ["su binary paths"]},
                "SSL Pinning": {"indicators": ["Network Security Config"]},
            },
            "deep": {
                "engines": ["rea", "craft-anything"],
                "targets": [
                    ["com.victim.Net.Pinner", "checkServerTrusted", "V", "SSL Pinning"],
                    ["com.victim.Net.Pinner", "verify", "Z", "SSL Pinning"],
                    ["com.victim.RootChecker", "isRooted", "Z", "Root / Tamper"],
                    ["com.victim.Bad", "getSignature", "L", "Integrity / Signature"],
                ],
                "ssl": {
                    "detected": True,
                    "pins": [{"digest": "SHA-256", "value": "AAA"}],
                    "pinned_domains": ["api.victim.com"],
                    "flutter": True,
                    "custom_trustmanager": True,
                    "hostname_verifier": True,
                },
            },
        }
        plan, js = rasp_dynamic.generate(analysis)
        mods = {m["id"]: m for m in plan["modules"]}
        app = mods.get("app_checks")
        self.assertIsNotNone(app)
        self.assertEqual(app.get("targets"), 3)
        self.assertIn("com.victim.Net.Pinner", js)
        self.assertIn("isRooted", js)
        self.assertNotIn("getSignature", js)
        self.assertIn("ssl_webview", mods)
        self.assertIn("ssl_native", mods)
        self.assertIn("ssl_hostname", mods)
        # boolean SSL verify must return true, root checks false
        self.assertIn("isSslLayer(layer)", js)
        self.assertIn("return true", js)
        self.assertIn("native SSL_CTX_set_custom_verify bypass", js)
        fh = tempfile.NamedTemporaryFile("w", suffix=".js", delete=False)
        try:
            fh.write(js)
            fh.close()
            proc = subprocess.run(["node", "--check", fh.name], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr[:400])
        finally:
            os.unlink(fh.name)

    def test_generated_js_passes_node_syntax_check(self):
        analysis = {
            "id": "r4",
            "layers": ["Root / Tamper", "Hooking / Instrumentation", "Debugger", "Emulator", "Integrity / Signature"],
            "findings": {
                l: {"indicators": ["root", "frida", "TracerPid", "goldfish", "signature check"]}
                for l in ("Root / Tamper", "Hooking / Instrumentation", "Debugger", "Emulator", "Integrity / Signature")
            },
        }
        for mode in ("default", "minimal"):
            _plan, js = rasp_dynamic.generate(analysis, mode=mode)
            fh = tempfile.NamedTemporaryFile("w", suffix=".js", delete=False)
            try:
                fh.write(js)
                fh.close()
                proc = subprocess.run(["node", "--check", fh.name], capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, proc.stderr[:400])
            finally:
                os.unlink(fh.name)


if __name__ == "__main__":
    unittest.main()
