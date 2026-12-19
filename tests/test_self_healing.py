"""0.2.0 self-healing tests.

User real test: during a Windows app install the screen auto-paused
and afterwards the remote never worked again; separately, after
uninstall+reinstall, touch still did not work. Simulates:
  - capture death: broker re-initialises capture repeatedly and
    recovers by itself; watchdog decision restarts a server whose
    capture has been failing >20 s while the phone watches, but
    never for a UAC secure-desktop pause or an idle PC.
  - server death / silence: watchdog spawns when dead, waits
    through install saturation, restarts after 10 s of silence.
  - IP change: identity endpoint (no token) + stable pc_id let the
    phone recognise its own PC at a new address; health then proves
    the pairing token at that address.
  - input death/block: input worker thread death auto-recovers,
    elevated-foreground block is reported as input_blocked with a
    reason (not a silent ok), and /api/input-test reports the
    cursor-move result.
"""
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))


class SelfHealingTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._old = os.environ.get("WINCARE_DATA_DIR")
        os.environ["WINCARE_DATA_DIR"] = str(Path(self._tmp.name) / "data")

    def tearDown(self):
        if self._old is None:
            os.environ.pop("WINCARE_DATA_DIR", None)
        else:
            os.environ["WINCARE_DATA_DIR"] = self._old
        self._tmp.cleanup()


def frame_capture(state):
    lock = threading.Lock()

    def capture(width, quality, prev_thumb, force):
        from pccleaner.remote_server import CaptureUnavailable

        if state["mode"] == "failed":
            raise CaptureUnavailable("capture_failed")
        if state["mode"] == "secure":
            raise CaptureUnavailable("secure_desktop")
        with lock:
            state["n"] = state.get("n", 0) + 1
            n = state["n"]
        thumb = bytes([n % 251]) * (160 * 90)
        return (b"\xff\xd8" + bytes([n % 251]) * 1024 + b"\xff\xd9",
                width, int(width * 9 / 16), thumb)

    return capture


class CaptureDeathTests(SelfHealingTestCase):
    def test_broker_reinits_and_recovers_after_capture_death(self):
        from pccleaner.remote_server import FrameBroker

        state = {"mode": "failed"}
        broker = FrameBroker(capture_fn=frame_capture(state))
        broker.start()
        try:
            # Phone watching (demand), capture dead: re-init kicks in.
            broker.request(since=0, wait_s=0.2)
            deadline = time.monotonic() + 8
            while broker.health()["reinits"] < 1:
                broker.request(since=0, wait_s=0.1)
                self.assertLess(time.monotonic(), deadline,
                                "capture re-init never happened")
                time.sleep(0.1)
            health = broker.health()
            self.assertEqual(health["state"], "capture_failed")
            self.assertGreater(health["failing_for_ms"], 0)
            self.assertIsNotNone(health["demand_age_ms"])

            # Capture comes back (install finished): picture resumes
            # by itself, failure clock cleared.
            state["mode"] = "ok"
            frame = broker.request(since=0, wait_s=3)
            self.assertIsNotNone(frame)
            health = broker.health()
            self.assertEqual(health["state"], "ok")
            self.assertEqual(health["failing_for_ms"], 0)
            self.assertEqual(health["consecutive_failures"], 0)
        finally:
            broker.stop()


class WatchdogDecisionTests(SelfHealingTestCase):
    def _status(self, state="capture_failed", failing_ms=25_000,
                demand_age_ms=1_000):
        return {"ok": True, "capture": {
            "state": state, "failing_for_ms": failing_ms,
            "demand_age_ms": demand_age_ms}}

    def test_capture_stale_while_watching_restarts(self):
        from pccleaner.server_process import watchdog_decision

        action, reason = watchdog_decision(self._status(), True)
        self.assertEqual(action, "restart")
        self.assertIn("capture", reason)

    def test_secure_desktop_pause_never_restarts(self):
        from pccleaner.server_process import watchdog_decision

        # UAC prompt waiting for the user for minutes: correct
        # pause, restarting cannot approve it.
        action, _ = watchdog_decision(
            self._status(state="secure_desktop", failing_ms=300_000), True)
        self.assertEqual(action, "ok")

    def test_idle_pc_never_restarts(self):
        from pccleaner.server_process import watchdog_decision

        action, _ = watchdog_decision(
            self._status(demand_age_ms=600_000), True)
        self.assertEqual(action, "ok")
        action, _ = watchdog_decision(
            self._status(demand_age_ms=None), True)
        self.assertEqual(action, "ok")

    def test_healthy_and_busy_capture_ok(self):
        from pccleaner.server_process import watchdog_decision

        for state in ("ok", "pc_busy"):
            action, _ = watchdog_decision(
                self._status(state=state, failing_ms=0), True)
            self.assertEqual(action, "ok", state)

    def test_short_failure_waits(self):
        from pccleaner.server_process import watchdog_decision

        action, _ = watchdog_decision(
            self._status(failing_ms=5_000), True)
        self.assertEqual(action, "ok")

    def test_dead_server_spawns_silent_server_waits_then_restarts(self):
        from pccleaner.server_process import watchdog_decision

        self.assertEqual(watchdog_decision(None, False)[0], "spawn")
        # Alive but silent during install saturation: grace first.
        self.assertEqual(watchdog_decision(None, True, 3.0)[0], "wait")
        self.assertEqual(watchdog_decision(None, True, 9.9)[0], "wait")
        action, reason = watchdog_decision(None, True, 10.0)
        self.assertEqual(action, "restart")
        self.assertIn("unresponsive", reason)


class InputWorkerTests(SelfHealingTestCase):
    def test_worker_recovers_after_thread_death(self):
        from pccleaner.remote_server import InputWorker

        class FakeInjector:
            def health(self):
                return {"available": True}

        worker = InputWorker(FakeInjector())
        self.assertEqual(worker.submit(lambda: 41 + 1), 42)
        # Kill the worker thread (simulated death during install).
        worker._queue.put(None)
        worker._thread.join(timeout=3)
        self.assertFalse(worker._thread.is_alive())
        # Next command restarts it automatically.
        self.assertEqual(worker.submit(lambda: "back"), "back")
        self.assertGreaterEqual(worker.restarts, 1)
        self.assertTrue(worker.health()["thread_alive"])

    def test_worker_reports_errors_with_reason(self):
        from pccleaner.remote_server import InputBlocked, InputWorker

        class FakeInjector:
            def health(self):
                return {"available": True}

        worker = InputWorker(FakeInjector())

        def blocked():
            raise InputBlocked("foreground_elevated", "installer.exe admin")

        with self.assertRaises(InputBlocked) as ctx:
            worker.submit(blocked)
        self.assertEqual(ctx.exception.reason, "foreground_elevated")
        self.assertEqual(worker.errors, 1)
        self.assertIn("foreground_elevated", worker.last_error)
        # Worker survives the error and keeps serving.
        self.assertEqual(worker.submit(lambda: 7), 7)


class IdentityAndInputEndpointTests(SelfHealingTestCase):
    PORT = 18792

    def _server(self, injector=None):
        from pccleaner.remote_server import InputWorker, RemoteServer

        server = RemoteServer(port=self.PORT,
                              capture_fn=frame_capture({"mode": "ok"}))
        if injector is not None:
            server.injector = injector
            server.input_worker = InputWorker(injector)
        server.start()
        # Pair through the real HTTP endpoint (identity in response).
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.PORT}/api/pair", method="POST",
            data=json.dumps({"code": server.pairing.new_code(),
                             "device_name": "Test Phone"}).encode(),
            headers={"Content-Type": "application/json",
                     "Connection": "close"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            paired = json.loads(resp.read())
        return server, paired

    def _request(self, path, token=None, method="GET", body=None):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.PORT}{path}", method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Content-Type": "application/json",
                     "Connection": "close",
                     **({"Authorization": f"Bearer {token}"}
                        if token else {})})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"{}")

    def test_identity_without_token_and_stable_pc_id(self):
        from pccleaner.storage import pc_id

        server, paired = self._server()
        try:
            # Rediscovery probe: no token presented, identity only.
            code, ident = self._request("/api/identity")
            self.assertEqual(code, 200)
            self.assertEqual(ident["server"], "wincare")
            self.assertEqual(ident["pc_id"], pc_id())
            self.assertEqual(ident["port"], self.PORT)
            # Pairing response also carries the identity to save.
            self.assertEqual(paired["pc_id"], pc_id())
            # Token proof at the (possibly new) address: health 200.
            code, health = self._request("/api/health", paired["token"])
            self.assertEqual(code, 200)
            self.assertEqual(health["pc_id"], pc_id())
            self.assertIn("input", health)
            # Wrong token at a candidate address: not our PC.
            code, _ = self._request("/api/health", "wrong-token")
            self.assertEqual(code, 401)
            # pc_id is stable across calls (survives reinstall).
            self.assertEqual(pc_id(), ident["pc_id"])
        finally:
            server.stop()

    def test_input_test_and_blocked_click_report_reason(self):
        from pccleaner.remote_server import InputBlocked

        class ElevatedInjector:
            available = True

            def health(self):
                return {"available": True, "blocked": True,
                        "reason": "foreground_elevated"}

            def self_test(self):
                return {"ok": False, "moved": False, "blocked": True,
                        "reason": "foreground_elevated",
                        "detail": "installer.exe is running as administrator",
                        "foreground": {"process": "installer.exe",
                                       "elevated": True}}

            def click(self, *a, **k):
                raise InputBlocked(
                    "foreground_elevated",
                    "installer.exe is running as administrator",
                    foreground={"process": "installer.exe",
                                "elevated": True})

        server, paired = self._server(injector=ElevatedInjector())
        try:
            token = paired["token"]
            code, result = self._request("/api/input-test", token,
                                         method="POST", body={})
            self.assertEqual(code, 200)
            self.assertFalse(result["ok"])
            self.assertTrue(result["blocked"])
            self.assertEqual(result["reason"], "foreground_elevated")

            # A tap is NOT a silent ok: 503 + reason for the phone's
            # Bengali notice.
            code, result = self._request(
                "/api/click", token, method="POST",
                body={"x": 0.5, "y": 0.5, "button": "left"})
            self.assertEqual(code, 503)
            self.assertEqual(result["error"], "input_blocked")
            self.assertEqual(result["reason"], "foreground_elevated")
            self.assertEqual(result["foreground"]["process"],
                             "installer.exe")
        finally:
            server.stop()

    def test_input_test_ok_when_cursor_moves(self):
        class GoodInjector:
            available = True

            def health(self):
                return {"available": True, "blocked": False, "reason": ""}

            def self_test(self):
                return {"ok": True, "moved": True, "blocked": False,
                        "reason": "", "before": [100, 100],
                        "after": [124, 100], "foreground": {}}

        server, paired = self._server(injector=GoodInjector())
        try:
            code, result = self._request("/api/input-test", paired["token"],
                                         method="POST", body={})
            self.assertEqual(code, 200)
            self.assertTrue(result["ok"])
            self.assertTrue(result["moved"])
        finally:
            server.stop()


class ConnlogCopyTests(SelfHealingTestCase):
    def test_format_events_text_oldest_first_with_header(self):
        from pccleaner.connlog import format_events_text, log_event, \
            recent_events

        log_event("capture_state", "ok -> capture_failed")
        log_event("server_restart", "watchdog restarting: capture stale")
        log_event("input_error", "foreground_elevated: installer.exe")
        text = format_events_text(recent_events(10), "WinCare log header")
        self.assertTrue(text.startswith("WinCare log header"))
        self.assertLess(text.index("capture_state"),
                        text.index("server_restart"))
        self.assertLess(text.index("server_restart"),
                        text.index("input_error"))


if __name__ == "__main__":
    unittest.main()
