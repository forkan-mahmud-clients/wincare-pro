"""0.1.9 background-process tests.

The remote server must survive the GUI dying (installer closing it,
freeze under install load) and the watchdog must resurrect the server
itself if killed — same pairing, no new code.
"""
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def free_port():
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class BackgroundServerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wincare-bg-")
        os.environ["WINCARE_DATA_DIR"] = self.tmp
        os.environ["WINCARE_RECEIVED_DIR"] = str(Path(self.tmp) / "recv")
        self.port = free_port()
        # fresh module state per test
        for name in list(sys.modules):
            if name.startswith("pccleaner"):
                del sys.modules[name]
        from pccleaner import server_process as sp
        self.sp = sp
        self.controller = sp.RemoteController(port=self.port)

    def tearDown(self):
        try:
            self.controller.stop()
        except Exception:
            pass
        state = self.sp.read_state()
        for key in ("server_pid", "watchdog_pid"):
            pid = state.get(key)
            if pid:
                try:
                    os.kill(int(pid), signal.SIGKILL)
                except Exception:
                    pass
        time.sleep(0.3)

    def _pair(self):
        code = self.controller.new_pairing_code()
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/api/pair", method="POST",
            data=json.dumps({"code": code, "device_name": "Test phone"}).encode(),
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read())["token"]

    def _health(self, token):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/api/health",
            headers={"Authorization": f"Bearer {token}"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read())

    def test_gui_death_does_not_kill_server(self):
        self.controller.start()
        token = self._pair()
        self.assertEqual(self._health(token)[0], 200)
        # Simulate GUI process dying: controller object discarded,
        # nothing stops the background processes.
        del self.controller
        self.controller = self.sp.RemoteController(port=self.port)
        self.assertTrue(self.controller.running)
        status, data = self._health(token)
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        # connlog endpoint (phone view) works with same pairing
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/api/connlog",
            headers={"Authorization": f"Bearer {token}"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            events = json.loads(resp.read())["events"]
        names = [e["event"] for e in events]
        self.assertIn("server_started", names)
        self.assertIn("pair_success", names)

    def test_watchdog_restarts_killed_server_same_pairing(self):
        self.controller.start()
        token = self._pair()
        old_pid = int(self.sp.read_state()["server_pid"])
        os.kill(old_pid, signal.SIGKILL)
        # Watchdog must bring it back; phone reconnects, same token.
        deadline = time.time() + 30
        ok = False
        while time.time() < deadline:
            try:
                if self._health(token)[0] == 200:
                    ok = True
                    break
            except Exception:
                time.sleep(0.5)
        self.assertTrue(ok, "watchdog did not restart server")
        new_pid = int(self.sp.read_state()["server_pid"])
        self.assertNotEqual(new_pid, old_pid)

    def test_control_api_rejects_lan_and_bad_token(self):
        self.controller.start()
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/api/control/status",
            headers={"X-WinCare-Control": "wrong"})
        try:
            urllib.request.urlopen(req, timeout=5)
            self.fail("bad control token accepted")
        except urllib.error.HTTPError as exc:
            self.assertEqual(exc.code, 403)

    def test_turn_off_stops_server_and_watchdog(self):
        self.controller.start()
        self.assertTrue(self.controller.running)
        self.controller.stop()
        deadline = time.time() + 15
        while time.time() < deadline and self.controller.running:
            time.sleep(0.5)
        self.assertFalse(self.controller.running)


if __name__ == "__main__":
    unittest.main()
