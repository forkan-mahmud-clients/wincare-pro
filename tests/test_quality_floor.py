"""0.2.3 quality-floor tests.

User screenshot: remote screen blurry now, was clear before. The
adaptive ladder fell to 640/q40 on ordinary lag and recovered
slowly. HD (default) must floor at 1152/q65, emergency-only below,
never 640; recovery must be fast. Also covers the Windows CI
fixes (discovery connreset survival is in the responder loop).
"""
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))


def _broker():
    from pccleaner.remote_server import FrameBroker
    return FrameBroker(capture_fn=lambda *a: None)


def _drive(broker, lag, n, mode="hd"):
    for _ in range(n):
        broker._last_adapt_mono = 0
        broker.request(since=0, lag_ms=lag, wait_s=0, quality_mode=mode)


class QualityFloorTests(unittest.TestCase):
    def test_hd_default_starts_1600_q72(self):
        b = _broker()
        self.assertEqual(b.stats()["quality_mode"], "hd")
        self.assertEqual(b.stats()["profile"], (1600, 72))

    def test_hd_floor_1152_q65_never_640_on_ordinary_lag(self):
        b = _broker()
        _drive(b, 1500, 20)          # sustained ordinary lag
        self.assertEqual(b.stats()["profile"], (1152, 65))
        self.assertGreaterEqual(b.stats()["profile"][0], 1152)

    def test_hd_emergency_only_on_sustained_extreme_lag(self):
        b = _broker()
        _drive(b, 3000, 3)           # extreme but not sustained
        self.assertGreaterEqual(b.stats()["profile"][0], 1152)
        _drive(b, 3000, 20)          # sustained extreme -> emergency
        self.assertIn(b.stats()["profile"], [(960, 55), (800, 50)])
        self.assertNotEqual(b.stats()["profile"][0], 640)

    def test_auto_floor_and_emergency_640(self):
        b = _broker()
        _drive(b, 1500, 20, mode="auto")
        self.assertEqual(b.stats()["profile"], (800, 52))
        _drive(b, 3000, 20, mode="auto")
        self.assertEqual(b.stats()["profile"], (640, 45))

    def test_fast_recovery_up(self):
        b = _broker()
        _drive(b, 1500, 20)
        self.assertEqual(b.stats()["profile_idx"], 3)
        # 4 good reports (very low lag) -> two steps up at once.
        for _ in range(4):
            b._last_adapt_mono = 0
            b.request(since=0, lag_ms=100, wait_s=0)
        self.assertEqual(b.stats()["profile_idx"], 1)
        for _ in range(4):
            b._last_adapt_mono = 0
            b.request(since=0, lag_ms=100, wait_s=0)
        self.assertEqual(b.stats()["profile_idx"], 0)

    def test_mode_switch_resets_to_sharp(self):
        b = _broker()
        _drive(b, 1500, 20)
        b.request(since=0, lag_ms=100, wait_s=0, quality_mode="auto")
        self.assertEqual(b.stats()["profile"], (1280, 68))

    def test_single_spike_no_degrade(self):
        b = _broker()
        b._last_adapt_mono = time.monotonic()
        b.request(since=0, lag_ms=5000, wait_s=0)
        self.assertEqual(b.stats()["profile_idx"], 0)

    def test_version_is_023(self):
        from pccleaner import __version__
        self.assertEqual(__version__, "0.3.0")


if __name__ == "__main__":
    unittest.main()
