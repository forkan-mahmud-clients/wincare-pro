"""0.2.4 install-freeze tests (simulated busy PC).

User: even after Enable Admin, installing apps freezes/sticks
the screen. Causes: server+capture ran below-normal priority and
starved under installer CPU/RAM saturation; HD encode stayed
expensive; stale detection required a failure state, so pc_busy
304s froze the picture indefinitely; watchdog never restarted a
pc_busy capture however old the frame got.
"""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


class InstallFreezeTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._old = os.environ.get("WINCARE_DATA_DIR")
        os.environ["WINCARE_DATA_DIR"] = str(
            Path(self._tmp.name) / "data")
        from pccleaner import remote_server as rs
        from pccleaner import server_process as sp
        self.rs, self.sp = rs, sp

    def tearDown(self):
        if self._old is None:
            os.environ.pop("WINCARE_DATA_DIR", None)
        else:
            os.environ["WINCARE_DATA_DIR"] = self._old
        self._tmp.cleanup()

    def test_busy_caps_encode_and_restores(self):
        broker = self.rs.FrameBroker(capture_fn=lambda *a: None)
        self.assertEqual(broker._effective_profile(), (1600, 72))
        broker._pc_busy = True
        self.assertEqual(broker._effective_profile(), (960, 55))
        broker._pc_busy = False
        broker._capture_ms_ema = 400
        self.assertEqual(broker._effective_profile(), (960, 55))
        broker._capture_ms_ema = 50
        self.assertEqual(broker._effective_profile(), (1600, 72))

    def test_slow_capture_frames_keep_flowing_and_resume(self):
        """Simulated installer saturation: 0.35 s captures, then
        fast again — seq must keep advancing, never stick."""
        state = {"slow": True, "n": 0}

        def capture(width, quality, prev_thumb, force):
            if state["slow"]:
                time.sleep(0.35)
            state["n"] += 1
            return (b"\xff\xd8frame%d" % state["n"],
                    width, width * 9 // 16, bytes([state["n"] % 250]))

        broker = self.rs.FrameBroker(capture_fn=capture)
        broker.start()
        try:
            seqs = []
            deadline = time.monotonic() + 4
            while time.monotonic() < deadline and len(seqs) < 3:
                frame = broker.request(since=seqs[-1] if seqs else 0,
                                       wait_s=0.6)
                if frame and frame["changed"]:
                    seqs.append(frame["seq"])
            self.assertGreaterEqual(len(seqs), 3, seqs)
            self.assertEqual(broker.health()["state"], "pc_busy")
            state["slow"] = False  # install finished
            frame = broker.request(since=seqs[-1], wait_s=2)
            self.assertTrue(frame["changed"])
            self.assertLess(frame["age_ms"], 2500)
            self.assertFalse(frame["stale"])
        finally:
            broker.stop()

    def test_unchanged_screen_age_stays_fresh(self):
        def capture(width, quality, prev_thumb, force):
            if prev_thumb is not None and not force:
                return None, width, 900, prev_thumb
            return b"\xff\xd8x", width, 900, b"\x01" * 10

        broker = self.rs.FrameBroker(capture_fn=capture)
        # Deterministic: the broker force re-encodes at least 1x/s
        # (cursor), so on a slow CI runner the 0.4 s sleep + 0.6 s
        # wait can cross that boundary and changed=True is then
        # correct product behaviour. Push the force-encode horizon
        # out so this test measures only the unchanged/304 path.
        old_force = self.rs.STREAM_FORCE_ENCODE_AFTER
        self.rs.STREAM_FORCE_ENCODE_AFTER = 3600.0
        self.addCleanup(
            setattr, self.rs, "STREAM_FORCE_ENCODE_AFTER", old_force)
        broker.start()
        try:
            frame = broker.request(since=0, wait_s=2)
            self.assertIsNotNone(frame)
            time.sleep(0.4)
            frame = broker.request(since=frame["seq"], wait_s=0.6)
            self.assertFalse(frame["changed"])   # 304 is correct
            self.assertFalse(frame["stale"])     # but not frozen
            self.assertLess(frame["age_ms"], 1500)
        finally:
            broker.stop()

    def test_stale_frame_reported_not_frozen_live(self):
        broker = self.rs.FrameBroker(capture_fn=lambda *a: None)
        broker._jpeg = b"\xff\xd8old"
        broker._seq = 7
        old = time.monotonic() - 30
        broker._ts_mono = old
        broker._last_success_mono = old
        broker._state = "pc_busy"  # old code: never stale
        frame = broker.request(since=7, wait_s=0)
        self.assertTrue(frame["stale"])
        self.assertGreater(frame["age_ms"], 2500)
        self.assertTrue(broker.health()["stale"])

    def test_watchdog_restarts_starved_pc_busy_capture(self):
        status = {"ok": True, "elevated": True, "capture": {
            "state": "pc_busy", "failing_for_ms": 0,
            "demand_age_ms": 100, "frame_age_ms": 40_000,
            "last_success_age_ms": 40_000}}
        action, reason = self.sp.watchdog_decision(
            status, True, self_elevated=True)
        self.assertEqual(action, "restart")
        self.assertIn("no successful capture", reason)
        # Secure desktop pause is correct: never restart.
        status["capture"]["state"] = "secure_desktop"
        action, _ = self.sp.watchdog_decision(
            status, True, self_elevated=True)
        self.assertEqual(action, "ok")
        # Nobody watching: never restart an idle PC.
        status["capture"]["state"] = "pc_busy"
        status["capture"]["demand_age_ms"] = 999_000
        action, _ = self.sp.watchdog_decision(
            status, True, self_elevated=True)
        self.assertEqual(action, "ok")

    def test_capture_and_server_normal_priority(self):
        rs = (ROOT / "src/pccleaner/remote_server.py").read_text(
            encoding="utf-8")
        self.assertIn("SetThreadPriority(kernel32.GetCurrentThread(), 0)",
                      rs)
        sp = (ROOT / "src/pccleaner/server_process.py").read_text(
            encoding="utf-8")
        self.assertIn("def run_server() -> int:\n    _normal_priority()",
                      sp)


if __name__ == "__main__":
    unittest.main()
