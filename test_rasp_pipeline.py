"""Unit tests for the RASP pipeline (no device, no network, no LLM)."""
import json
import os
import tempfile
import time
import unittest
from unittest import mock

import fsr.rasp_routes as R


class RuntimeReportTests(unittest.TestCase):
    def test_ok_when_bundle_loaded(self):
        rep = R._runtime_report(["[RASP-BUNDLE] loaded 2 bypass script(s)", "Spawned x"])
        self.assertEqual(rep["verdict"], "ok")
        self.assertTrue(rep["loaded"])
        self.assertFalse(rep["crashed"])

    def test_crashed_on_sigsegv(self):
        rep = R._runtime_report([
            "[RASP-BUNDLE] loaded 2 bypass script(s)",
            "Process crashed: Bad access due to invalid address",
            "signal 11 (SIGSEGV), code 1 (SEGV_MAPERR)",
        ])
        self.assertEqual(rep["verdict"], "crashed")
        self.assertTrue(rep["crashed"])

    def test_degraded_on_script_error(self):
        rep = R._runtime_report([
            "[RASP-BUNDLE] loaded 1 bypass script(s)",
            "Error: Script died",
        ])
        self.assertEqual(rep["verdict"], "degraded")
        self.assertTrue(rep["loaded"])

    def test_failed_without_bundle(self):
        rep = R._runtime_report(["Spawned x", "nothing else"])
        self.assertEqual(rep["verdict"], "failed")
        self.assertFalse(rep["loaded"])


class GateVerdictTests(unittest.TestCase):
    def _analysis(self, layers=("Root / Tamper",)):
        return {"id": "gate123456", "target": "com.test", "package": "com.test", "layers": list(layers)}

    def _run(self, lines, alive=True, crash_lines=None):
        return {
            "early_output": lines, "output": lines,
            "report": R._runtime_report(lines),
            "post_launch": {"checked": True, "alive": alive, "pids": ["123"] if alive else [],
                            "crash_lines": crash_lines or []},
        }

    def test_passed_with_hooks_and_hits(self):
        lines = [
            "[RASP-BUNDLE] loaded 1 bypass script(s)",
            "[RASP-BYPASS] hook Root / Tamper :: RootBeer",
            "[RASP-BYPASS] hit Root / Tamper :: RootBeer.isRooted() -> false",
            "[RASP-BYPASS] summary hooks=5 skips=1 hits=3 layers=Root / Tamper=4",
        ]
        gate = R._gate_verdict(self._analysis(), self._run(lines))
        self.assertTrue(gate["passed"])
        self.assertEqual(gate["status"], "passed")
        self.assertEqual(gate["hooks"], 5)
        self.assertEqual(gate["hits"], 3)
        self.assertEqual(gate["skips"], 1)
        self.assertEqual(gate["evidence_level"], "runtime-hits")
        self.assertEqual(gate["layers_hooked"], ["Root / Tamper"])
        self.assertIn("RootBeer.isRooted() -> false", "\n".join(gate["proof"]))
        self.assertEqual(gate["next"], "mobile_pentest")
        self.assertTrue(gate["traffic_capture"]["ready"])

    def test_armed_with_hooks_only_passes(self):
        lines = [
            "[RASP-BUNDLE] loaded 1 bypass script(s)",
            "[RASP-BYPASS] hook Root / Tamper :: SystemProperties.get",
            "[RASP-BYPASS] summary hooks=2 skips=0 hits=0 layers=Root / Tamper=2",
        ]
        gate = R._gate_verdict(self._analysis(), self._run(lines))
        self.assertTrue(gate["passed"])
        self.assertEqual(gate["evidence_level"], "runtime-hooks")

    def test_failed_on_missing_layer_evidence(self):
        lines = [
            "[RASP-BUNDLE] loaded 1 bypass script(s)",
            "[RASP-BYPASS] hook Root / Tamper :: SystemProperties.get",
            "[RASP-BYPASS] summary hooks=2 skips=0 hits=0 layers=Root / Tamper=2",
        ]
        gate = R._gate_verdict(self._analysis(["Root / Tamper", "Emulator"]), self._run(lines))
        self.assertFalse(gate["passed"])
        self.assertEqual(gate["layers_missing"], ["Emulator"])
        self.assertIn("Emulator", gate["reason"])

    def test_failed_without_markers(self):
        lines = ["[RASP-BUNDLE] loaded 1 bypass script(s)"]
        gate = R._gate_verdict(self._analysis(), self._run(lines))
        self.assertFalse(gate["passed"])
        self.assertIn("no [RASP-BYPASS] evidence markers", gate["reason"])

    def test_failed_on_crash_or_dead_process(self):
        crash = [
            "[RASP-BUNDLE] loaded 1 bypass script(s)",
            "[RASP-BYPASS] hit Root / Tamper :: RootBeer.isRooted() -> false",
            "Process crashed: Bad access due to invalid address",
            "signal 11 (SIGSEGV)",
            "[RASP-BYPASS] summary hooks=1 skips=0 hits=1 layers=Root / Tamper=1",
        ]
        gate = R._gate_verdict(self._analysis(), self._run(crash, alive=False, crash_lines=["FATAL EXCEPTION: main"]))
        self.assertFalse(gate["passed"])
        self.assertEqual(gate["verdict"], "crashed")
        self.assertIn("crashed", gate["reason"])
        self.assertIn("not alive", gate["reason"])
        lines = ["[RASP-BUNDLE] loaded 1 bypass script(s)",
                 "[RASP-BYPASS] hook Root / Tamper :: x",
                 "[RASP-BYPASS] summary hooks=1 skips=0 hits=0 layers=Root / Tamper=1"]
        dead = R._gate_verdict(self._analysis(), self._run(lines, alive=False))
        self.assertFalse(dead["passed"])
        self.assertIn("not alive", dead["reason"])

    def test_failed_on_script_error(self):
        lines = [
            "[RASP-BUNDLE] loaded 1 bypass script(s)",
            "[RASP-BYPASS] hook Root / Tamper :: x",
            "ReferenceError: foo is not defined",
        ]
        gate = R._gate_verdict(self._analysis(), self._run(lines))
        self.assertFalse(gate["passed"])
        self.assertIn("runtime errors", gate["reason"])

    def test_parse_bypass_markers_counts(self):
        bp = R._parse_bypass_markers([
            "[RASP-BYPASS] hook Root / Tamper :: A",
            "[RASP-BYPASS] hit Emulator :: B",
            "[RASP-BYPASS] skip Debugger :: C: not found",
            "[RASP-BYPASS] summary hooks=7 skips=2 hits=9 layers=Root / Tamper=3,Emulator=4",
        ])
        self.assertTrue(bp["present"])
        self.assertEqual((bp["hooks"], bp["skips"], bp["hits"]), (7, 2, 9))
        self.assertEqual(bp["layers_hooked"], ["Root / Tamper"])
        self.assertEqual(bp["layers_hit"], ["Emulator"])
        self.assertTrue(bp["summary"])


class BypassBuildTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._old_rasp_dir = R.RASP_DIR
        R.RASP_DIR = self.tmp
        os.makedirs(os.path.join(self.tmp, "bld123456"), exist_ok=True)
        with open(os.path.join(self.tmp, "bld123456", "analysis.json"), "w") as f:
            f.write("{}")
        self.analysis = {
            "id": "bld123456",
            "target": "com.test",
            "layers": ["Root / Tamper", "Emulator", "Debugger"],
            "findings": {},
        }

    def tearDown(self):
        import shutil
        R.RASP_DIR = self._old_rasp_dir
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_recommended_scripts_are_canonical_only(self):
        rec = R._recommended_scripts(self.analysis["layers"])
        self.assertEqual(rec, {layer: ["rasp-bypass.js"] for layer in self.analysis["layers"]})
        self.assertEqual(R._pick_scripts(self.analysis), ["rasp-bypass.js"])

    def test_bundle_defers_scripts_into_queue(self):
        built = R._build_bypass(self.analysis, ["rasp-bypass.js", "anti-emulator.js", "root_bypass.js"])
        self.assertTrue(built["success"], built)
        code = open(built["bundle_path"], encoding="utf-8").read()
        self.assertIn("var _queue = [];", code)
        self.assertEqual(code.count("_queue.push("), 3)
        self.assertIn("setImmediate(_drain);", code)
        self.assertIn("setTimeout(_drain, 120);", code)
        self.assertNotIn("if (_queue.length) setTimeout(_drain, 120);", code)
        # legacy scripts must not run synchronously at script load time
        self.assertNotIn("\n  load(\"root_bypass.js\"", code)
        ok, err = R._validate_js_syntax(code, "bundle")
        self.assertTrue(ok, err)


class JsValidationTests(unittest.TestCase):
    def test_valid_js(self):
        ok, err = R._validate_js_syntax("function a(){ return 1; }")
        self.assertTrue(ok, err)

    def test_invalid_js(self):
        ok, err = R._validate_js_syntax("function a( {")
        self.assertFalse(ok)
        self.assertIn("SyntaxError", err)


class OutputCaptureTests(unittest.TestCase):
    def test_sliding_buffer_keeps_head_and_tail(self):
        # runner keeps only the last 100 lines; 250 lines must all survive
        captured, buf = [], []
        for i in range(250):
            buf.append(f"line{i}")
            if len(buf) > 100:
                buf = buf[-100:]
            R._absorb_output(captured, buf)
        self.assertEqual(len(captured), 250)
        self.assertEqual(captured[0], "line0")
        self.assertEqual(captured[-1], "line249")
        # no duplicates (each line appears exactly once)
        self.assertEqual(len(set(captured)), 250)


class BreakerAndCacheTests(unittest.TestCase):
    def setUp(self):
        R._AI_BREAKER.update({"fails": 0, "open_until": 0.0})
        import shutil
        self.tmp = tempfile.mkdtemp()
        self._tmp = self.tmp
        self._old_rasp_dir = R.RASP_DIR
        R.RASP_DIR = self.tmp
        self.analysis = {"id": "test123456", "target": "com.test", "layers": ["Root / Tamper"], "findings": {}}

    def tearDown(self):
        R._AI_BREAKER.update({"fails": 0, "open_until": 0.0})
        import shutil
        R.RASP_DIR = self._old_rasp_dir
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_breaker_opens_after_threshold_and_resets(self):
        self.assertFalse(R._ai_breaker_open())
        for _ in range(R.AI_BREAKER_THRESHOLD):
            R._ai_breaker_note(False)
        self.assertTrue(R._ai_breaker_open())
        R._ai_breaker_note(True)
        self.assertFalse(R._ai_breaker_open())
        self.assertEqual(R._AI_BREAKER["fails"], 0)

    def test_cache_put_get_and_hit(self):
        key = R._ai_cache_key(self.analysis, ["rasp-bypass.js"])
        self.assertIsNone(R._ai_cache_get(self.analysis, key))
        R._ai_cache_put(self.analysis, key, {"verdict": "complete", "layers": []})
        cached = R._ai_cache_get(self.analysis, key)
        self.assertEqual(cached["verdict"], "complete")

    def test_cache_expires(self):
        key = R._ai_cache_key(self.analysis, ["rasp-bypass.js"])
        R._ai_cache_put(self.analysis, key, {"verdict": "complete"})
        path = os.path.join(R._artifact_dir(self.analysis["id"]), "match_cache", f"{key}.json")
        with open(path) as f:
            data = json.load(f)
        data["at"] = time.time() - 7 * 3600
        with open(path, "w") as f:
            json.dump(data, f)
        self.assertIsNone(R._ai_cache_get(self.analysis, key))


class SelfVerifyTests(unittest.TestCase):
    def setUp(self):
        self.analysis = {
            "id": "sv123456",
            "target": "com.test",
            "package": "com.test",
            "layers": ["Root / Tamper"],
            "bypass": {"scripts": ["rasp-bypass.js", "root_bypass.js"], "bundle_path": "/dev/null"},
            "match": {"gaps": None},
        }

    def test_ok_run_untouched(self):
        first = {"success": True, "report": {"verdict": "ok"}}
        run, steps = R._self_verify(self.analysis, first, "com.test", wait_seconds=1)
        self.assertIs(run, first)
        self.assertEqual(steps, [])

    def test_crash_reversed_order_is_enough(self):
        calls = []

        def fake_exec(analysis, pkg, include_gaps=True, wait_seconds=6, **kwargs):
            calls.append(list(analysis["bypass"]["scripts"]))
            if len(calls) == 1:
                return {"success": True, "report": {"verdict": "crashed"}}
            return {"success": True, "report": {"verdict": "ok"}}

        with mock.patch.object(R, "_do_build", side_effect=lambda a, s: a["bypass"].update(scripts=list(s)) or {"success": True}), \
                mock.patch.object(R, "_execute_bundle", side_effect=fake_exec):
            first = {"success": True, "report": {"verdict": "crashed"}}
            run, steps = R._self_verify(self.analysis, first, "com.test", wait_seconds=1)
        self.assertEqual(run["report"]["verdict"], "ok")
        self.assertEqual(steps[0]["remedy"], "reverse_script_order")
        self.assertEqual(calls[0], ["root_bypass.js", "rasp-bypass.js"])

    def test_crash_falls_back_to_single_script(self):
        calls = []

        def fake_build(a, s):
            a["bypass"]["scripts"] = list(s)
            return {"success": True}

        def fake_exec(analysis, pkg, include_gaps=True, wait_seconds=6, **kwargs):
            calls.append(list(analysis["bypass"]["scripts"]))
            if analysis["bypass"]["scripts"] == ["rasp-bypass.js"]:
                return {"success": True, "report": {"verdict": "ok"}}
            return {"success": True, "report": {"verdict": "degraded"}}

        with mock.patch.object(R, "_do_build", side_effect=fake_build), \
                mock.patch.object(R, "_execute_bundle", side_effect=fake_exec):
            first = {"success": True, "report": {"verdict": "crashed"}}
            run, steps = R._self_verify(self.analysis, first, "com.test", wait_seconds=1)
        self.assertEqual(run["report"]["verdict"], "ok")
        self.assertEqual([s["remedy"] for s in steps], ["reverse_script_order", "single_script"])
        self.assertEqual(calls[0], ["root_bypass.js", "rasp-bypass.js"])
        self.assertEqual(calls[1], ["rasp-bypass.js"])

    def test_non_crash_returns_best(self):
        # degraded is better than failed; no gaps -> return best without crashing
        with mock.patch.object(R, "_do_match") as _m:
            first = {"success": True, "report": {"verdict": "degraded"}}
            run, steps = R._self_verify(self.analysis, first, "com.test", wait_seconds=1)
        self.assertIs(run, first)
        self.assertEqual(steps, [])


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.apk = os.path.join(self.tmp, "app.apk")
        with open(self.apk, "wb") as f:
            f.write(b"fake")
        self._old_rasp_dir = R.RASP_DIR
        R.RASP_DIR = self.tmp
        R._ANALYSES.clear()

    def tearDown(self):
        import shutil
        R.RASP_DIR = self._old_rasp_dir
        R._ANALYSES.clear()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_pipeline_saves_steps_without_device(self):
        seen = {}

        def fake_build(a, s):
            seen["analysis"] = a
            a["bypass"] = {"scripts": list(s), "bundle_path": self.apk, "bundle_name": "b.js", "coverage": []}
            return {"success": True, "scripts": list(s), "bundle_path": self.apk, "bundle_name": "b.js", "coverage": []}

        fake_match = {
            "success": True,
            "ai": {"verdict": "complete"},
            "coverage": [],
            "degraded": True,
            "gap_script": None,
        }
        with mock.patch.object(R, "_decode_apk", lambda *a, **k: None), \
                mock.patch.object(R, "_scan_smali", lambda d: {}), \
                mock.patch.object(R, "_classify", lambda f: (["Root / Tamper"], [])), \
                mock.patch.object(R, "_extract_native_libs", lambda *a, **k: []), \
                mock.patch.object(R, "_do_build", side_effect=fake_build), \
                mock.patch.object(R, "_do_match", lambda a, s: fake_match):
            res = R._run_pipeline(apk_path=self.apk, abi="arm64-v8a", do_run=False)

        self.assertTrue(res["success"], res.get("error"))
        names = [s["step"] for s in res["steps"]]
        self.assertEqual(names, ["detect", "analyze", "bypass", "match"])
        # persisted to disk and readable from a fresh lookup
        path = os.path.join(self.tmp, res["analysis_id"], "analysis.json")
        self.assertTrue(os.path.exists(path))
        with open(path) as f:
            saved = json.load(f)
        self.assertEqual([s["step"] for s in saved["steps"]], names)
        self.assertTrue(saved["pipeline"])

    def test_pipeline_blocked_preflight_is_recorded(self):
        def fake_build(a, s):
            a["bypass"] = {"scripts": list(s), "bundle_path": self.apk, "bundle_name": "b.js", "coverage": []}
            return {"success": True, "scripts": list(s), "bundle_path": self.apk, "bundle_name": "b.js", "coverage": []}

        fake_match = {"success": True, "ai": {"verdict": "complete"}, "coverage": [], "degraded": True, "gap_script": None}
        with mock.patch.object(R, "_decode_apk", lambda *a, **k: None), \
                mock.patch.object(R, "_scan_smali", lambda d: {}), \
                mock.patch.object(R, "_classify", lambda f: (["Root / Tamper"], [])), \
                mock.patch.object(R, "_extract_native_libs", lambda *a, **k: []), \
                mock.patch.object(R, "_do_build", side_effect=fake_build), \
                mock.patch.object(R, "_do_match", lambda a, s: fake_match), \
                mock.patch.object(R, "_preflight", lambda pkg: {"ready": False, "errors": ["No Android device connected"]}):
            res = R._run_pipeline(apk_path=self.apk, abi="arm64-v8a", do_run=True)

        self.assertTrue(res["success"])
        self.assertFalse(res["run"]["success"])
        self.assertEqual(res["steps"][-1]["step"], "run")
        self.assertEqual(res["steps"][-1]["status"], "blocked")
        with open(os.path.join(self.tmp, res["analysis_id"], "analysis.json")) as f:
            saved = json.load(f)
        self.assertEqual(saved["steps"][-1]["status"], "blocked")


if __name__ == "__main__":
    unittest.main()
