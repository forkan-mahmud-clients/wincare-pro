"""0.1.9 background-process tests.

The remote server must survive the GUI dying (installer closing it,
freeze under install load) and the watchdog must resurrect the server
itself if killed — same pairing, no new code.

Windows-CI notes (run 50486557530: 4 errors, "background server did
not answer"): the spawned child is ``python app_entry.py --remote-*``
with no PYTHONPATH and the package under src/, so it died on import;
and signal.SIGKILL does not exist on Windows. These tests therefore
spawn exactly like production (no PYTHONPATH help from the test),
use a data dir with spaces (path quoting), and kill via the real
cross-platform _kill_pid (taskkill on Windows).
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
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


def request_json(url, method="GET", body=None, headers=None, timeout=3):
    """JSON request with retry on connection reset (Windows RSTs a
    just-restarted server's first connection, WinError 10054)."""
    last = None
    for attempt in range(6):
        req = urllib.request.Request(
            url, method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Content-Type": "application/json",
                     "Connection": "close", **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"{}")
        except (ConnectionResetError, ConnectionAbortedError,
                BrokenPipeError) as exc:
            last = exc
            time.sleep(0.15 * (attempt + 1))
        except urllib.error.URLError as exc:
            # Retry only a reset wrapped in URLError; a refused
            # connection means "not up yet" and must return fast so
            # polling loops stay responsive.
            if not isinstance(exc.reason, (ConnectionResetError,
                                           ConnectionAbortedError)):
                raise
            last = exc
            time.sleep(0.15 * (attempt + 1))
    raise last


class BackgroundServerTest(unittest.TestCase):
    def setUp(self):
        # Space in the path on purpose: quoting must survive it.
        self.tmp = tempfile.mkdtemp(prefix="wincare bg ")
        self._saved_env = {k: os.environ.get(k) for k in
                           ("WINCARE_DATA_DIR", "WINCARE_RECEIVED_DIR",
                            "PYTHONPATH")}
        os.environ["WINCARE_DATA_DIR"] = self.tmp
        os.environ["WINCARE_RECEIVED_DIR"] = str(Path(self.tmp) / "recv")
        # Production spawn gets no PYTHONPATH help; neither do we.
        os.environ.pop("PYTHONPATH", None)
        self.port = free_port()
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
        deadline = time.time() + 10
        while time.time() < deadline:
            state = self.sp.read_state()
            pids = [state.get(k) for k in ("server_pid", "watchdog_pid")]
            if not any(self.sp.pid_alive(p) for p in pids):
                break
            for pid in pids:
                if self.sp.pid_alive(pid):
                    self.sp._kill_pid(pid)
            time.sleep(0.2)
        for key, value in self._saved_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def _pair(self):
        code = self.controller.new_pairing_code()
        status, data = request_json(
            f"http://127.0.0.1:{self.port}/api/pair", method="POST",
            body={"code": code, "device_name": "Test phone"})
        self.assertEqual(status, 200, data)
        return data["token"]

    def _health(self, token):
        return request_json(
            f"http://127.0.0.1:{self.port}/api/health",
            headers={"Authorization": f"Bearer {token}"})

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
        status, data = request_json(
            f"http://127.0.0.1:{self.port}/api/connlog",
            headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(status, 200)
        names = [e["event"] for e in data["events"]]
        self.assertIn("server_started", names)
        self.assertIn("pair_success", names)

    def test_watchdog_restarts_killed_server_same_pairing(self):
        self.controller.start()
        token = self._pair()
        old_pid = int(self.sp.read_state()["server_pid"])
        self.sp._kill_pid(old_pid)  # taskkill /F on Windows
        deadline = time.time() + 30
        ok = False
        while time.time() < deadline:
            try:
                if self._health(token)[0] == 200:
                    ok = True
                    break
            except Exception:
                time.sleep(0.3)
        self.assertTrue(ok, "watchdog did not restart server")
        new_pid = int(self.sp.read_state()["server_pid"])
        self.assertNotEqual(new_pid, old_pid)

    def test_control_api_rejects_bad_token(self):
        self.controller.start()
        status, _ = request_json(
            f"http://127.0.0.1:{self.port}/api/control/status",
            headers={"X-WinCare-Control": "wrong"})
        self.assertEqual(status, 403)

    def test_turn_off_stops_server_and_watchdog(self):
        self.controller.start()
        self.assertTrue(self.controller.running)
        self.controller.stop()
        deadline = time.time() + 15
        while time.time() < deadline and self.controller.running:
            time.sleep(0.2)
        self.assertFalse(self.controller.running)
        # Watchdog must exit too, not linger supervising nothing.
        deadline = time.time() + 10
        while time.time() < deadline and self.sp.pid_alive(
                self.sp.read_state().get("watchdog_pid")):
            time.sleep(0.2)
        self.assertFalse(self.sp.pid_alive(
            self.sp.read_state().get("watchdog_pid")))

    def test_entry_bootstrap_without_pythonpath(self):
        # Exactly the CI failure: bare interpreter, no PYTHONPATH,
        # cwd elsewhere (with a space), entry by absolute path.
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        proc = subprocess.run(
            [sys.executable, str(ROOT / "app_entry.py"), "--version"],
            capture_output=True, text=True, timeout=30,
            cwd=self.tmp, env=env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertRegex(proc.stdout.strip(), r"^\d+\.\d+\.\d+$")

    def test_spawn_command_and_env(self):
        cmd = self.sp._self_command("--remote-server")
        self.assertIsInstance(cmd, list)  # list form: no shell quoting
        self.assertEqual(cmd[-1], "--remote-server")
        if not getattr(sys, "frozen", False):
            self.assertTrue(Path(cmd[1]).is_file(), cmd)
            env = self.sp._child_env()
            self.assertIn(str(ROOT / "src"),
                          env["PYTHONPATH"].split(os.pathsep))


if __name__ == "__main__":
    unittest.main()
