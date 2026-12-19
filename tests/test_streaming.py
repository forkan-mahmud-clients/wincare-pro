"""0.1.6 anti-freeze streaming tests.

Simulates the user's freeze conditions locally: slow capture (busy
low-RAM PC), a slow/stuck client, and concurrent status/file polls
hammering the server while the screen stream runs. Asserts the
screen endpoint stays fast, never stalls >2 s, sequence numbers are
monotonic, unchanged frames answer 304 without re-encoding, and
adaptive quality steps down/up with client-reported lag.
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


class StreamTestCase(unittest.TestCase):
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


def changing_capture(sleep_s=0.0, size=4096):
    """Fake capture: every frame differs, optionally slow (busy PC)."""
    state = {"n": 0}
    lock = threading.Lock()

    def capture(width, quality, prev_thumb, force):
        if sleep_s:
            time.sleep(sleep_s)
        with lock:
            state["n"] += 1
            n = state["n"]
        thumb = bytes([n % 251]) * (160 * 90)
        jpeg = b"\xff\xd8" + bytes([n % 251]) * size + b"\xff\xd9"
        return jpeg, width, int(width * 9 / 16), thumb

    capture.state = state
    return capture


class FrameBrokerTests(StreamTestCase):
    def test_latest_only_seq_monotonic_and_unchanged_skip(self):
        from pccleaner.remote_server import FrameBroker

        calls = {"n": 0}

        def static_capture(width, quality, prev_thumb, force):
            calls["n"] += 1
            thumb = b"\x07" * (160 * 90)
            if prev_thumb == thumb and not force:
                return None, width, 720, thumb
            return b"\xff\xd8frame\xff\xd9", width, 720, thumb

        broker = FrameBroker(capture_fn=static_capture)
        broker.start()
        try:
            frame = broker.request(since=0, wait_s=2)
            self.assertIsNotNone(frame)
            self.assertEqual(frame["seq"], 1)
            self.assertTrue(frame["changed"])
            # Unchanged screen: no re-encode, same seq, changed=False
            # (the HTTP layer answers 304) — but the broker keeps
            # checking, so a later change is picked up.
            time.sleep(0.45)
            again = broker.request(since=1, wait_s=0.1)
            self.assertEqual(again["seq"], 1)
            self.assertFalse(again["changed"])
            self.assertGreaterEqual(broker.stats()["skipped_unchanged"], 1)
            self.assertEqual(broker.stats()["encoded"], 1)
        finally:
            broker.stop()

    def test_slow_capture_never_blocks_request(self):
        from pccleaner.remote_server import FrameBroker

        broker = FrameBroker(capture_fn=changing_capture(sleep_s=0.5))
        broker.start()
        try:
            first = broker.request(since=0, wait_s=3)
            self.assertIsNotNone(first)
            seqs = [first["seq"]]
            for _ in range(6):
                started = time.monotonic()
                frame = broker.request(since=seqs[-1], wait_s=0.3)
                latency = time.monotonic() - started
                # Capture takes 0.5 s; the request must return the
                # cached latest frame well inside the 2 s stall limit.
                self.assertLess(latency, 0.45)
                self.assertGreaterEqual(frame["seq"], seqs[-1])
                seqs.append(frame["seq"])
            self.assertEqual(seqs, sorted(seqs))       # monotonic
            self.assertGreater(seqs[-1], seqs[0])       # still advancing
        finally:
            broker.stop()

    def test_adaptive_quality_steps_down_and_up(self):
        from pccleaner.remote_server import STREAM_PROFILES, FrameBroker

        broker = FrameBroker(capture_fn=changing_capture())
        broker.start()
        try:
            self.assertIsNotNone(broker.request(since=0, wait_s=2))
            self.assertEqual(broker.stats()["profile"], STREAM_PROFILES[0])
            # Sustained high lag -> step down (cooldown backdated).
            for _ in range(3):
                broker._last_adapt_mono = 0
                broker.request(since=0, lag_ms=1500, wait_s=0)
            self.assertEqual(broker.stats()["profile_idx"], 3)
            # Sustained low lag -> step back up toward sharp.
            for _ in range(40):
                broker._last_adapt_mono = 0
                broker.request(since=0, lag_ms=100, wait_s=0)
            self.assertEqual(broker.stats()["profile_idx"], 0)
            # A single slow frame must not degrade the picture.
            broker._last_adapt_mono = time.monotonic()
            broker.request(since=0, lag_ms=5000, wait_s=0)
            self.assertEqual(broker.stats()["profile_idx"], 0)
        finally:
            broker.stop()

    def test_capture_unavailable_returns_none_fast(self):
        from pccleaner.remote_server import FrameBroker

        broker = FrameBroker(capture_fn=lambda *a: None)
        broker.start()
        try:
            started = time.monotonic()
            self.assertIsNone(broker.request(since=0, wait_s=0.4))
            self.assertLess(time.monotonic() - started, 1.0)
        finally:
            broker.stop()


class ScreenEndpointLoadTests(StreamTestCase):
    PORT = 18781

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

    def test_screen_fast_under_concurrent_polls_and_slow_client(self):
        server, token = self._server(changing_capture(sleep_s=0.05))
        stop = threading.Event()
        errors = []
        try:
            # Hammer status + file-pending like the phone does, from
            # several threads, for the whole test.
            def hammer(path):
                while not stop.is_set():
                    try:
                        with self._get(path, token, timeout=5) as resp:
                            resp.read()
                    except Exception as exc:  # noqa: BLE001
                        errors.append(f"{path}: {exc}")
                        return

            threads = [threading.Thread(target=hammer, args=(p,), daemon=True)
                       for p in ("/api/status", "/api/files/pending",
                                 "/api/status", "/api/apps")]
            for t in threads:
                t.start()

            # A slow client that connects and barely reads must not
            # stall anyone else.
            slow = socket.create_connection(("127.0.0.1", self.PORT), timeout=5)
            slow.sendall((f"GET /screen.jpg?w=1280 HTTP/1.1\r\nHost: x\r\n"
                          f"Authorization: Bearer {token}\r\n\r\n").encode())
            slow.recv(64)

            seqs, latencies = [], []
            since = 0
            deadline = time.monotonic() + 4
            while time.monotonic() < deadline:
                started = time.monotonic()
                try:
                    with self._get(f"/screen.jpg?w=1280&since={since}&lag=120",
                                   token, timeout=5) as resp:
                        body = resp.read()
                        seq = int(resp.headers["X-Frame-Seq"])
                        self.assertIn("X-Frame-Ts", resp.headers)
                        self.assertIn("X-Frame-Age-Ms", resp.headers)
                        self.assertTrue(body.startswith(b"\xff\xd8"))
                except urllib.error.HTTPError as exc:
                    self.assertEqual(exc.code, 304)
                    seq = int(exc.headers["X-Frame-Seq"])
                latencies.append(time.monotonic() - started)
                self.assertGreaterEqual(seq, since)   # monotonic
                seqs.append(seq)
                since = seq
            slow.close()
            self.assertGreater(len(seqs), 10)
            self.assertGreater(seqs[-1], seqs[0])     # frames advancing
            self.assertLess(max(latencies), 2.0)      # never a >2 s stall
            self.assertLess(sum(latencies) / len(latencies), 0.5)
            self.assertEqual(errors, [])
        finally:
            stop.set()
            for t in threads:
                t.join(timeout=6)
            server.stop()

    def test_unchanged_screen_answers_304_with_seq_header(self):
        def static_capture(width, quality, prev_thumb, force):
            thumb = b"\x09" * (160 * 90)
            if prev_thumb == thumb and not force:
                return None, width, 720, thumb
            return b"\xff\xd8still\xff\xd9", width, 720, thumb

        server, token = self._server(static_capture)
        try:
            with self._get("/screen.jpg?w=1280&since=0", token) as resp:
                seq = int(resp.headers["X-Frame-Seq"])
                self.assertEqual(resp.status, 200)
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                self._get(f"/screen.jpg?w=1280&since={seq}", token)
            self.assertEqual(ctx.exception.code, 304)
            self.assertEqual(int(ctx.exception.headers["X-Frame-Seq"]), seq)
        finally:
            server.stop()

    def test_screen_unavailable_is_fast_503_not_a_hang(self):
        server, token = self._server(lambda *a: None)
        try:
            started = time.monotonic()
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                self._get("/screen.jpg?w=1280", token, timeout=5)
            self.assertEqual(ctx.exception.code, 503)
            self.assertLess(time.monotonic() - started, 2.0)
        finally:
            server.stop()


if __name__ == "__main__":
    unittest.main()
