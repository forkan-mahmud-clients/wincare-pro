"""Regression tests: WinError 5 (Access is denied) must never abort a scan.

Real-PC bug (0.1.0): PC Cleaner scan popped up
"[WinError 5] Access is denied: 'C:\\WINDOWS\\ServiceProfiles\\...\\
DeliveryOptimization\\Cache'" and appeared stuck. Inaccessible items
must be skipped + counted, category flagged needs_admin, scan completes.
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pccleaner.core import ScanTarget, find_duplicates, scan_target  # noqa: E402


class PermissionScanTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        (self.root / "a.tmp").write_bytes(b"x" * 100)
        sub = self.root / "sub"
        sub.mkdir()
        (sub / "b.tmp").write_bytes(b"y" * 50)

    def tearDown(self):
        self._tmp.cleanup()

    def test_walk_permission_error_skips_and_completes(self):
        real_walk = os.walk

        def flaky_walk(top, *a, **kw):
            onerror = kw.get("onerror")
            if onerror:
                onerror(PermissionError(5, "Access is denied", str(top)))
            yield from real_walk(top, *a, **{k: v for k, v in kw.items()
                                             if k != "onerror"})

        target = ScanTarget("delivery_opt", "Delivery Optimization cache",
                            str(self.root), "caution")
        with mock.patch("pccleaner.core.os.walk", flaky_walk):
            result = scan_target(target)
        self.assertEqual(result.file_count, 2)
        self.assertEqual(result.total_bytes, 150)
        self.assertGreaterEqual(result.skipped, 1)
        self.assertTrue(result.needs_admin)

    def test_stat_permission_error_on_root(self):
        target = ScanTarget(
            "delivery_opt", "Delivery Optimization cache",
            r"C:\WINDOWS\ServiceProfiles\NetworkService\AppData\Local"
            r"\Microsoft\Windows\DeliveryOptimization\Cache", "caution")
        with mock.patch.object(Path, "stat",
                               side_effect=PermissionError(5, "Access is denied")):
            result = scan_target(target)
        self.assertTrue(result.exists)
        self.assertEqual(result.file_count, 0)
        self.assertEqual(result.skipped, 1)
        self.assertTrue(result.needs_admin)

    def test_other_categories_still_scan_after_denied_one(self):
        denied = ScanTarget("delivery_opt", "Delivery Optimization cache",
                            str(self.root / "sub"), "caution")
        ok = ScanTarget("user_temp", "User temporary files",
                        str(self.root), "safe")
        real_walk = os.walk

        def walk(top, *a, **kw):
            if str(top).endswith("sub") and kw.get("onerror"):
                kw["onerror"](PermissionError(5, "Access is denied", str(top)))
                return
            yield from real_walk(top, *a, **kw)

        with mock.patch("pccleaner.core.os.walk", walk):
            results = [scan_target(t) for t in (denied, ok)]
        self.assertTrue(results[0].needs_admin)
        self.assertGreaterEqual(results[1].file_count, 1)

    def test_collect_items_permission_error(self):
        from pccleaner.cleaner import collect_items_with_stats

        target = ScanTarget("delivery_opt", "Delivery Optimization cache",
                            str(self.root), "caution")
        real_walk = os.walk

        def walk(top, *a, **kw):
            if kw.get("onerror"):
                kw["onerror"](PermissionError(5, "Access is denied", str(top)))
            yield from real_walk(top, *a, **{k: v for k, v in kw.items()
                                             if k != "onerror"})

        with mock.patch("pccleaner.cleaner.os.walk", walk):
            items, stats = collect_items_with_stats(target)
        self.assertEqual(len(items), 2)
        self.assertGreaterEqual(stats["skipped"], 1)
        self.assertTrue(stats["needs_admin"])

    def test_quarantine_failure_collected_not_raised(self):
        os.environ["WINCARE_DATA_DIR"] = str(self.root / "data")
        try:
            from pccleaner.cleaner import CleanItem, quarantine_items

            good = self.root / "a.tmp"
            bad = self.root / "sub" / "b.tmp"
            real_move = __import__("shutil").move

            def move(src, dst):
                if str(src).endswith("b.tmp"):
                    raise PermissionError(5, "Access is denied", str(src))
                return real_move(src, dst)

            items = [CleanItem(str(good), 100, "user_temp", "Temp"),
                     CleanItem(str(bad), 50, "user_temp", "Temp")]
            with mock.patch("pccleaner.cleaner.shutil.move", move):
                result = quarantine_items(items, allowed_roots=[self.root])
            self.assertEqual(result["moved"], 1)
            self.assertEqual(result["skipped"], 1)
            self.assertTrue(result["needs_admin"])
            self.assertEqual(len(result["failures"]), 1)
            self.assertTrue(bad.exists())
        finally:
            os.environ.pop("WINCARE_DATA_DIR", None)

    def test_duplicates_inaccessible_root(self):
        with mock.patch("pccleaner.core.os.walk",
                        side_effect=PermissionError(5, "Access is denied")):
            # walk raising at call time is guarded by onerror contract in
            # real os.walk; find_duplicates must still return a list.
            try:
                groups = find_duplicates([self.root], min_size=1)
            except PermissionError:
                self.fail("find_duplicates raised PermissionError")
        self.assertIsInstance(groups, list)


if __name__ == "__main__":
    unittest.main()


class RecommendationTests(unittest.TestCase):
    def test_recommendation_mapping(self):
        # gui imports PySide6; skip where unavailable (CI Windows has it,
        # mapping logic itself is pure).
        try:
            from pccleaner.gui import recommendation, recommended_pairs
        except Exception:
            self.skipTest("PySide6 unavailable")
        from pccleaner.core import ScanResult

        def t(key, cat="caution"):
            return ScanTarget(key, key, "x", cat)

        for key in ("npm_cache", "electron_cache", "electron_builder_cache"):
            delete, reason = recommendation(t(key))
            self.assertFalse(delete, key)
            self.assertIn("Keep", reason)
        for key in ("playwright_cache", "chrome_cache", "edge_cache",
                    "brave_cache", "thumb_cache", "delivery_opt",
                    "recent_docs_cache", "user_temp"):
            delete, _ = recommendation(t(key, "safe"))
            self.assertTrue(delete, key)
        # needs-admin overrides to Keep
        r = ScanResult("delivery_opt", "x", "x", "caution", True,
                       skipped=1, needs_admin=True, total_bytes=10)
        self.assertFalse(recommendation(t("delivery_opt"), r)[0])

    def test_recommended_set_selection(self):
        try:
            from pccleaner.gui import recommended_pairs
        except Exception:
            self.skipTest("PySide6 unavailable")
        from pccleaner.core import ScanResult

        def pair(key, size, admin=False):
            target = ScanTarget(key, key, "x", "caution")
            result = ScanResult(key, key, "x", "caution", True,
                                total_bytes=size, needs_admin=admin)
            return target, result

        pairs = [pair("user_temp", 100), pair("npm_cache", 999),
                 pair("chrome_cache", 50), pair("delivery_opt", 70, True),
                 pair("thumb_cache", 0)]
        chosen = [t.key for t, _ in recommended_pairs(pairs)]
        self.assertEqual(chosen, ["user_temp", "chrome_cache"])


class RamClassificationTests(unittest.TestCase):
    def test_real_pc_processes(self):
        from pccleaner.processes import classify_process
        from pccleaner.startup import ESSENTIAL, RECOMMENDED, SAFE, UNKNOWN

        cases = {
            "MemCompression": ESSENTIAL,
            "CHXSmartScreen.exe": ESSENTIAL,
            "msedgewebview2.exe": RECOMMENDED,
            "CrossDeviceService.exe": SAFE,
            "CxAudioSvc.exe": ESSENTIAL,
            "dllhost.exe": ESSENTIAL,
        }
        for name, level in cases.items():
            advice = classify_process(name)
            self.assertEqual(advice.level, level, name)
            self.assertNotIn("check first", advice.badge.lower())
            self.assertNotIn("check first", advice.reason.lower())
        unknown = classify_process("SomethingRandom123.exe")
        self.assertEqual(unknown.level, UNKNOWN)
        self.assertIn("Leave it", unknown.badge)

    def test_zero_unnecessary_feedback(self):
        try:
            from pccleaner.gui import zero_unnecessary_message
        except Exception:
            self.skipTest("PySide6 unavailable")
        msg = zero_unnecessary_message(
            [{"name": "chrome.exe", "mb": 905},
             {"name": "MemCompression", "mb": 411}])
        self.assertIn("No unnecessary apps running", msg)
        self.assertIn("chrome.exe is using", msg)
        self.assertIn("close unused tabs", msg)
        self.assertIn("nothing to close",
                      zero_unnecessary_message([]).lower())
