"""0.1.7 install-resilience tests.

User screenshot: installing an app on Windows left the phone stuck
on "Reconnecting to PC…" over the last frame. Simulates the three
install-time conditions locally:
  - UAC secure desktop: capture raises CaptureUnavailable
    (secure_desktop) — phone must get 503 screen_busy + reason,
    health must still answer, and the picture must resume by itself
    the moment capture works again (user approved on the PC).
  - PC saturated: capture very slow — frames keep flowing at a
    reduced pace, state reports pc_busy, health stays fast.
  - WinCare itself restarted by an installer/update: a fresh server
    on the same data dir accepts the same pairing token and health
    answers — phone reconnects with no new code.
Also: health endpoint never waits on capture, stale frame +
capture failure is 503 (not a 304 that looks live), and the bind
retry survives the old process still holding the port briefly.
"""
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))


class _Resp:
    """Fully-read response (context manager like urlopen's)."""
    def __init__(self, status, headers, body):
        self.status, self.headers, self._body = status, headers, body
    def read(self):
        return self._body
    def __enter__(self):
        return self
    def __exit__(self, *a):
        return False


class InstallTestCase(unittest.TestCase):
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
    """Capture driven by state['mode']: ok / secure / failed / slow."""
    lock = threading.Lock()

    def capture(width, quality, prev_thumb, force):
        from pccleaner.remote_server import CaptureUnavailable

        mode = state["mode"]
        if mode == "secure":
            raise CaptureUnavailable("secure_desktop")
        if mode == "failed":
            raise CaptureUnavailable("capture_failed")
        if mode == "slow":
            time.sleep(0.6)
        with lock:
            state["n"] = state.get("n", 0) + 1
            n = state["n"]
        thumb = bytes([n % 251]) * (160 * 90)
        return (b"\xff\xd8" + bytes([n % 251]) * 2048 + b"\xff\xd9",
                width, int(width * 9 / 16), thumb)

    return capture


class BrokerStateTests(InstallTestCase):
    def test_secure_desktop_state_and_instant_resume(self):
        from pccleaner.remote_server import FrameBroker

        state = {"mode": "ok"}
        broker = FrameBroker(capture_fn=frame_capture(state))
        broker.start()
        try:
            first = broker.request(since=0, wait_s=2)
            self.assertIsNotNone(first)
            self.assertEqual(broker.health()["state"], "ok")

            # UAC prompt opens: capture impossible, state says why,
            # health still answers instantly.
            state["mode"] = "secure"
            deadline = time.monotonic() + 3
            while broker.health()["state"] != "secure_desktop":
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.05)
            health = broker.health()
            self.assertGreaterEqual(health["consecutive_failures"], 1)
            self.assertEqual(health["seq"], first["seq"])

            # User approves on the PC: next frame flows by itself.
            state["mode"] = "ok"
            resumed = broker.request(since=first["seq"], wait_s=3)
            self.assertIsNotNone(resumed)
            self.assertGreater(resumed["seq"], first["seq"])
            self.assertEqual(broker.health()["state"], "ok")
            self.assertEqual(broker.health()["consecutive_failures"], 0)
        finally:
            broker.stop()

    def test_slow_capture_reports_busy_and_slows_pace(self):
        from pccleaner.remote_server import FrameBroker

        state = {"mode": "slow"}
        broker = FrameBroker(capture_fn=frame_capture(state))
        broker.start()
        try:
            frame = broker.request(since=0, wait_s=3)
            self.assertIsNotNone(frame)          # frames still flow
            deadline = time.monotonic() + 3
            while broker.health()["state"] != "pc_busy":
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.05)
            health = broker.health()
            self.assertTrue(health["pc_busy"])
            self.assertLessEqual(health["target_fps"], 3.0)  # ~3 fps busy cap (0.2.4)
            self.assertGreater(health["capture_ms"], 350)
            # Requests still return cached frames fast.
            started = time.monotonic()
            broker.request(since=frame["seq"], wait_s=0.2)
            self.assertLess(time.monotonic() - started, 0.4)
        finally:
            broker.stop()

    def test_capture_failure_reason_and_recovery(self):
        from pccleaner.remote_server import FrameBroker

        state = {"mode": "failed"}
        broker = FrameBroker(capture_fn=frame_capture(state))
        broker.start()
        try:
            self.assertIsNone(broker.request(since=0, wait_s=0.5))
            self.assertEqual(broker.health()["state"], "capture_failed")
            state["mode"] = "ok"
            self.assertIsNotNone(broker.request(since=0, wait_s=3))
            self.assertEqual(broker.health()["state"], "ok")
        finally:
            broker.stop()


class HealthEndpointTests(InstallTestCase):
    PORT = 18782

    def _server(self, capture_fn):
        from pccleaner.remote_server import RemoteServer

        server = RemoteServer(port=self.PORT, capture_fn=capture_fn)
        server.start()
        paired = server.pairing.pair(server.pairing.new_code(), "Test Phone")
        return server, paired["token"]

    def _get(self, path, token, timeout=5):
        # Windows CI: a just-restarted/stopped server can RST the
        # first connection (WinError 10054) while the old socket
        # drains. GETs are idempotent — retry briefly instead of
        # flaking; HTTPError is a real answer, never retried.
        last = None
        for attempt in range(6):
            req = urllib.request.Request(
                f"http://127.0.0.1:{self.PORT}{path}",
                headers={"Authorization": f"Bearer {token}",
                         "Connection": "close"})
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    body = resp.read()  # read inside retry: RST can hit here too
                    return _Resp(resp.status, resp.headers, body)
            except urllib.error.HTTPError:
                raise
            except (ConnectionResetError, ConnectionAbortedError,
                    BrokenPipeError, urllib.error.URLError) as exc:
                last = exc
                time.sleep(0.15 * (attempt + 1))
        raise last

    def test_health_fast_and_screen_503_reason_during_uac(self):
        state = {"mode": "ok"}
        server, token = self._server(frame_capture(state))
        try:
            with self._get("/screen.jpg?w=1280&since=0", token) as resp:
                seq = int(resp.headers["X-Frame-Seq"])
                self.assertEqual(resp.headers["X-Capture-State"], "ok")

            state["mode"] = "secure"
            # Wait until the cached frame is stale (>1 s) and the
            # broker knows capture is failing: screen must answer
            # 503 screen_busy/secure_desktop, NOT a 304 that makes
            # the frozen picture look like a live unchanged screen.
            deadline = time.monotonic() + 6
            while True:
                try:
                    with self._get(f"/screen.jpg?w=1280&since={seq}",
                                   token) as resp:
                        resp.read()
                    code, body = 200, {}
                except urllib.error.HTTPError as exc:
                    code = exc.code
                    body = json.loads(exc.read() or b"{}")
                if code == 503:
                    break
                self.assertLess(time.monotonic(), deadline,
                                f"never got 503, last code {code}")
                time.sleep(0.2)
            self.assertEqual(body["error"], "screen_busy")
            self.assertEqual(body["reason"], "secure_desktop")

            # Health answers fast and independently of capture.
            started = time.monotonic()
            with self._get("/api/health", token) as resp:
                health = json.loads(resp.read())
            self.assertLess(time.monotonic() - started, 0.5)
            self.assertTrue(health["ok"])
            self.assertEqual(health["capture"]["state"], "secure_desktop")

            # Approve on PC -> picture resumes by itself, same seq+,
            # state back to ok, no re-pairing.
            state["mode"] = "ok"
            with self._get(f"/screen.jpg?w=1280&since={seq}", token) as resp:
                self.assertEqual(resp.status, 200)
                self.assertGreater(int(resp.headers["X-Frame-Seq"]), seq)
                self.assertEqual(resp.headers["X-Capture-State"], "ok")
        finally:
            server.stop()

    def test_health_during_slow_capture_never_waits(self):
        state = {"mode": "slow"}
        server, token = self._server(frame_capture(state))
        try:
            # Prime one frame (capture takes 0.6 s; the phone
            # retries patiently until the first frame lands).
            deadline = time.monotonic() + 5
            while True:
                try:
                    with self._get("/screen.jpg?w=1280&since=0", token,
                                   timeout=5) as resp:
                        resp.read()
                    break
                except urllib.error.HTTPError as exc:
                    self.assertEqual(exc.code, 503)
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.3)
            for _ in range(5):
                started = time.monotonic()
                with self._get("/api/health", token) as resp:
                    health = json.loads(resp.read())
                self.assertLess(time.monotonic() - started, 0.5)
                self.assertTrue(health["ok"])
        finally:
            server.stop()

    def test_server_restart_same_pairing_reconnects(self):
        # Installer closes WinCare, update relaunches it: new server
        # process, same data dir. The phone's saved token must work
        # immediately — health + screen, no new pairing code.
        state = {"mode": "ok"}
        server, token = self._server(frame_capture(state))
        server.stop()

        from pccleaner.remote_server import RemoteServer

        server2 = RemoteServer(port=self.PORT,
                               capture_fn=frame_capture(state))
        server2.start()
        try:
            with self._get("/api/health", token) as resp:
                self.assertTrue(json.loads(resp.read())["ok"])
            with self._get("/screen.jpg?w=1280&since=0", token) as resp:
                self.assertEqual(resp.status, 200)
        finally:
            server2.stop()

    def test_bind_retry_while_old_process_holds_port(self):
        # Old WinCare still releasing the port during an update:
        # start() retries instead of failing Mobile Control.
        blocker = socket.socket()
        blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        blocker.bind(("0.0.0.0", self.PORT))
        blocker.listen(1)

        def release_soon():
            time.sleep(1.2)
            blocker.close()

        threading.Thread(target=release_soon, daemon=True).start()
        from pccleaner.remote_server import RemoteServer

        server = RemoteServer(port=self.PORT,
                              capture_fn=frame_capture({"mode": "ok"}))
        started = time.monotonic()
        server.start()   # must succeed once the port frees
        try:
            self.assertTrue(server.running)
            self.assertLess(time.monotonic() - started, 10)
        finally:
            server.stop()


if __name__ == "__main__":
    unittest.main()
