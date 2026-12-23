"""Security regression tests: traversal, ownership, upload isolation, analysis lifecycle."""
import os
import shutil
import tempfile
import unittest
from unittest import mock

import fsr
import fsr.rasp_routes as R
from fsr import state


class ScriptTraversalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._old = R.RASP_DIR
        R.RASP_DIR = self.tmp
        os.makedirs(os.path.join(self.tmp, "sec123456"), exist_ok=True)
        with open(os.path.join(self.tmp, "sec123456", "analysis.json"), "w") as f:
            f.write("{}")
        self.analysis = {"id": "sec123456", "target": "com.test", "layers": ["Root / Tamper"], "findings": {}}

    def tearDown(self):
        R.RASP_DIR = self._old
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_traversal_names_rejected(self):
        names = [
            "../static/js/rasp.js",
            "../../etc/hosts",
            "/etc/passwd",
            "sub/dir.js",
            "..\\windows.js",
            "..",
            ".",
            "",
            "script.txt",
        ]
        for name in names:
            with self.subTest(name=name):
                built = R._build_bypass(self.analysis, [name])
                self.assertFalse(built["success"], f"{name} was accepted: {built}")
                self.assertNotIn("bundle_path", built)

    def test_safe_script_name_accepted(self):
        built = R._build_bypass(self.analysis, ["rasp-bypass.js"])
        self.assertTrue(built["success"], built)
        self.assertEqual(built["scripts"], ["rasp-bypass.js"])
        self.assertTrue(os.path.exists(built["bundle_path"]))

    def test_build_rejected_after_analysis_deleted(self):
        shutil.rmtree(os.path.join(self.tmp, "sec123456"))
        built = R._build_bypass(self.analysis, ["rasp-bypass.js"])
        self.assertFalse(built["success"])
        self.assertIn("deleted", built["error"])

    def test_invalid_analysis_ids_rejected(self):
        for bad in ["../etc", "..", "a/b", "../" * 3 + "etc", "x" * 60, "abc.def", ""]:
            with self.subTest(bad=bad):
                self.assertFalse(R._valid_analysis_id(bad), bad)
        self.assertTrue(R._valid_analysis_id("73533f66da"))

    def test_get_analysis_rejects_traversal(self):
        # write a valid-looking file outside RASP_DIR and try to reach it
        self.assertIsNone(R._get_analysis("../../etc"))

    def test_deleted_analysis_not_resurrected_from_cache(self):
        aid = "sec123456"
        self.assertIsNotNone(R._get_analysis(aid))
        shutil.rmtree(os.path.join(self.tmp, aid))
        # still cached in memory, but must not be returned after disk removal
        self.assertIsNone(R._get_analysis(aid))


class OwnershipTests(unittest.TestCase):
    def setUp(self):
        self._saved = (state.process, state.process_owner, state.frida_output_buffer, state.rasp_output_buffer)
        state.process = None
        state.process_owner = None

    def tearDown(self):
        state.process, state.process_owner, state.frida_output_buffer, state.rasp_output_buffer = self._saved

    def test_stop_only_owner(self):
        class Proc:
            def __init__(self):
                self.killed = 0
                self.terminated = 0

            def poll(self):
                return None

            def kill(self):
                self.killed += 1

            def terminate(self):
                self.terminated += 1

            def wait(self, timeout=None):
                return 0

        proc = Proc()
        state.process = proc
        state.process_owner = "runner"
        self.assertFalse(state.stop_process(owner="rasp"))
        self.assertEqual(proc.killed + proc.terminated, 0)
        self.assertTrue(state.stop_process(owner="runner", force=True))
        self.assertEqual(proc.killed, 1)
        self.assertIsNone(state.process_owner)

    def test_rasp_stop_ignores_runner_process(self):
        class Proc:
            def __init__(self):
                self.terminated = 0

            def poll(self):
                return None

            def terminate(self):
                self.terminated += 1

            def kill(self):
                self.terminated += 1

        proc = Proc()
        state.process = proc
        state.process_owner = "runner"
        c = fsr.app.test_client()
        res = c.post("/rasp/stop").get_json()
        self.assertFalse(res["was_running"])
        self.assertEqual(proc.terminated, 0)

    def test_send_input_blocked_for_rasp_process(self):
        class Proc:
            def poll(self):
                return None

        state.process = Proc()
        state.process_owner = "rasp"
        c = fsr.app.test_client()
        res = c.post("/send-frida-input", json={"input": "x"})
        self.assertEqual(res.status_code, 409)

    def test_stop_frida_blocked_for_rasp_process(self):
        class Proc:
            def poll(self):
                return None

        state.process = Proc()
        state.process_owner = "rasp"
        c = fsr.app.test_client()
        res = c.get("/stop-frida")
        self.assertEqual(res.status_code, 409)


class UploadIsolationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._old_upload = R.UPLOAD_FOLDER
        self._old_base = R.BASE_DIR
        R.BASE_DIR = self.tmp
        R.UPLOAD_FOLDER = "tmp/uploads"
        os.makedirs(os.path.join(self.tmp, "tmp/uploads"), exist_ok=True)

    def tearDown(self):
        R.BASE_DIR = self._old_base
        R.UPLOAD_FOLDER = self._old_upload
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_two_uploads_same_name_do_not_collide(self):
        import io
        from werkzeug.datastructures import FileStorage

        a = R._save_upload(FileStorage(stream=io.BytesIO(b"aaa"), filename="app.apk"))
        b = R._save_upload(FileStorage(stream=io.BytesIO(b"bbb"), filename="app.apk"))
        self.assertNotEqual(a, b)
        self.assertTrue(os.path.exists(a) and os.path.exists(b))
        with open(a, "rb") as f:
            self.assertEqual(f.read(), b"aaa")
        with open(b, "rb") as f:
            self.assertEqual(f.read(), b"bbb")
        self.assertTrue(R._is_upload_path(a))
        self.assertFalse(R._is_upload_path("/etc/hosts"))


class CsrfGuardTests(unittest.TestCase):
    def test_cross_origin_post_blocked(self):
        c = fsr.app.test_client()
        res = c.post("/rasp/stop", headers={"Origin": "http://evil.example"})
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.get_json()["error"], "Cross-origin request blocked")

    def test_null_origin_blocked(self):
        c = fsr.app.test_client()
        res = c.post("/rasp/stop", headers={"Origin": "null"})
        self.assertEqual(res.status_code, 403)

    def test_same_origin_post_allowed(self):
        c = fsr.app.test_client()
        res = c.post("/rasp/stop", headers={"Origin": "http://localhost"})
        self.assertIn(res.status_code, (200, 400, 404))


class TokenGateTests(unittest.TestCase):
    def test_token_gate_enforced_when_configured(self):
        c = fsr.app.test_client()
        with mock.patch.dict(os.environ, {"FSR_TOKEN": "secret123"}):
            self.assertEqual(c.get("/rasp/analyses").status_code, 401)
            self.assertEqual(c.get("/rasp/analyses", headers={"X-FSR-Token": "secret123"}).status_code, 200)
            self.assertEqual(c.get("/rasp/analyses?token=secret123").status_code, 200)


if __name__ == "__main__":
    unittest.main()
