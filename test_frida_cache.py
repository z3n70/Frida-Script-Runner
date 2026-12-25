"""Caching tests for the Frida status/release routes (fast repeated polls)."""
import unittest
from unittest import mock

from fsr import frida_server as F
from fsr.state import app


class FridaCacheTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.config["TESTING"] = True
        cls.client = app.test_client()

    def setUp(self):
        F._RELEASES_CACHE.invalidate()
        F._LOCAL_CACHE.invalidate()
        F._STATUS_CACHE.invalidate()
        F._DEVICES_CACHE.invalidate()

    def test_releases_cached_and_refresh_forces_refill(self):
        with mock.patch.object(F, "_fetch_frida_releases", return_value=["17.15.3", "17.15.2"]) as m:
            a = self.client.get("/api/frida/releases").get_json()
            b = self.client.get("/api/frida/releases").get_json()
            self.assertEqual(m.call_count, 1)
            self.assertTrue(a["success"])
            self.assertTrue(a["cached"])
            self.assertTrue(b["cached"])
            c = self.client.get("/api/frida/releases?refresh=1").get_json()
            self.assertFalse(c["cached"])
            self.assertEqual(m.call_count, 2)
            self.assertEqual(c["releases"], ["17.15.3", "17.15.2"])
            # a later upstream failure falls back to the cached list instead of erroring
            m.side_effect = RuntimeError("GitHub timeout")
            d = self.client.get("/api/frida/releases?refresh=1").get_json()
            self.assertTrue(d["success"])
            self.assertTrue(d.get("stale"))
            self.assertEqual(d["releases"], ["17.15.3", "17.15.2"])

    def test_local_versions_cached_and_refresh_forces_refill(self):
        with mock.patch.object(F, "_frida_bin_version", return_value="17.15.3") as mb:
            a = self.client.get("/api/frida/local").get_json()
            b = self.client.get("/api/frida/local").get_json()
            self.assertEqual(mb.call_count, 1)
            self.assertEqual(a["client_version"], "17.15.3")
            self.assertEqual(a, b)
            self.client.get("/api/frida/local?refresh=1")
            self.assertEqual(mb.call_count, 2)
        # set-client-version invalidates the local cache
        F._LOCAL_CACHE.get("versions", lambda: {"x": 1}, ttl=300)
        F._invalidate_frida_caches(("local",))
        self.assertIsNone(F._LOCAL_CACHE.peek("versions"))

    def test_frida_server_status_cached_and_force_refresh(self):
        fake = {"emu": {"installed": True, "running": True,
                        "device_info": {"device_id": "emu", "model": "Pixel"}}}
        with mock.patch.object(F, "_collect_frida_status", return_value=fake) as m:
            a = self.client.get("/frida-server-status")
            b = self.client.get("/frida-server-status")
            self.assertEqual(a.status_code, 200)
            self.assertEqual(b.status_code, 200)
            self.assertEqual(m.call_count, 1)
            self.assertTrue(b.get_json()["emu"]["running"])
            r = self.client.get("/frida-server-status?refresh=1")
            self.assertEqual(r.status_code, 200)
            self.assertEqual(m.call_count, 2)
            r = self.client.post("/force-refresh-status")
            self.assertEqual(r.status_code, 200)
            self.assertEqual(m.call_count, 3)

    def test_frida_server_status_no_devices_is_400_and_not_cached_as_success(self):
        with mock.patch.object(F, "_collect_frida_status", return_value=None):
            r = self.client.get("/frida-server-status")
        self.assertEqual(r.status_code, 400)
        self.assertIn("error", r.get_json())

    def test_device_list_cached_and_refresh_forces_refill(self):
        fake = [{"device_id": "emulator-5554", "model": "Pixel", "architecture": "arm64-v8a"}]
        with mock.patch.object(F, "_collect_device_list", return_value=fake) as m:
            a = self.client.get("/api/devices/list").get_json()
            b = self.client.get("/api/devices/list").get_json()
            self.assertEqual(m.call_count, 1)
            self.assertTrue(a["success"])
            self.assertEqual(a["count"], 1)
            self.assertEqual(b["devices"][0]["device_id"], "emulator-5554")
            self.client.get("/api/devices/list?refresh=1")
            self.assertEqual(m.call_count, 2)

    def test_invalidating_devices_and_status(self):
        self.client.get("/api/devices/list")
        with mock.patch.object(F, "_collect_device_list", return_value=[]) as m:
            F._invalidate_frida_caches(("devices",))
            self.client.get("/api/devices/list")
        m.assert_called_once()

    def test_probe_frida_device_single_adb_round_trip(self):
        completed = mock.Mock(returncode=0, stdout=(
            "frida-server-17.15.3\n__FSR_PS__\n"
            "root 1234 1 0 0 frida-server\n"
            "shell 99 1 0 0 sh\n"
        ))
        with mock.patch.object(F.subprocess, "run", return_value=completed) as mr:
            installed, running = F._probe_frida_device("emulator-5554")
        self.assertEqual(installed, "frida-server-17.15.3")
        self.assertTrue(running)
        self.assertEqual(mr.call_count, 1)
        args = mr.call_args[0][0]
        self.assertEqual(args[:5], ["adb", "-s", "emulator-5554", "shell", "ls /data/local/tmp/; echo __FSR_PS__; ps -A"])


if __name__ == "__main__":
    unittest.main()
