import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pccleaner.core import (  # noqa: E402
    ScanTarget,
    default_windows_targets,
    find_duplicates,
    health_snapshot,
    is_blocked_path,
    scan_target,
)


class ScanTests(unittest.TestCase):
    def test_scan_counts_files_and_bytes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "a.tmp").write_bytes(b"x" * 100)
            sub = root / "sub"
            sub.mkdir()
            (sub / "b.log").write_bytes(b"y" * 50)
            result = scan_target(ScanTarget("t", "Test", str(root), "safe"))
            self.assertTrue(result.exists)
            self.assertEqual(result.file_count, 2)
            self.assertEqual(result.total_bytes, 150)

    def test_scan_missing_path(self):
        result = scan_target(ScanTarget("t", "Test", "/no/such/path/xyz", "safe"))
        self.assertFalse(result.exists)
        self.assertEqual(result.total_bytes, 0)

    def test_scan_does_not_follow_symlinks(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            outside = root / "outside"
            outside.mkdir()
            (outside / "big.bin").write_bytes(b"z" * 1000)
            inside = root / "inside"
            inside.mkdir()
            try:
                os.symlink(outside, inside / "link",
                           target_is_directory=True)
            except OSError:
                # Windows without Developer Mode/admin cannot create
                # symlinks; the scan code path is covered on POSIX CI.
                self.skipTest("symlink creation not permitted here")
            result = scan_target(ScanTarget("t", "Test", str(inside), "safe"))
            self.assertEqual(result.file_count, 0)
            self.assertEqual(result.total_bytes, 0)


class BlocklistTests(unittest.TestCase):
    def test_system_paths_blocked(self):
        self.assertTrue(is_blocked_path(r"C:\Windows\System32"))
        self.assertTrue(is_blocked_path(r"C:\Windows\WinSxS"))
        self.assertTrue(is_blocked_path(r"C:\Program Files\App"))
        self.assertTrue(is_blocked_path(r"C:\Users\Forkan\Documents"))
        self.assertTrue(is_blocked_path("C:\\"))

    def test_known_junk_allowed(self):
        self.assertFalse(is_blocked_path(r"C:\Windows\Temp"))
        self.assertFalse(is_blocked_path(r"C:\Windows\SoftwareDistribution\Download"))
        self.assertFalse(is_blocked_path(r"C:\Users\Forkan\AppData\Local\Temp"))


class DuplicateTests(unittest.TestCase):
    def test_duplicates_keep_last_copy(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            data = b"same-content" * 100
            for name in ("one.bin", "two.bin", "three.bin"):
                (root / name).write_bytes(data)
            (root / "unique.bin").write_bytes(b"different" * 100)
            groups = find_duplicates([root], min_size=10)
            self.assertEqual(len(groups), 1)
            group = groups[0]
            self.assertEqual(len(group.paths), 3)
            self.assertEqual(len(group.removable), 2)
            self.assertEqual(group.reclaimable_bytes, len(data) * 2)
            self.assertIn(group.keep, group.paths)
            self.assertNotIn(group.keep, group.removable)


class TargetAndHealthTests(unittest.TestCase):
    def test_windows_targets_built_from_env(self):
        env = {
            "LOCALAPPDATA": r"C:\Users\Forkan\AppData\Local",
            "APPDATA": r"C:\Users\Forkan\AppData\Roaming",
            "WINDIR": r"C:\Windows",
            "TEMP": r"C:\Users\Forkan\AppData\Local\Temp",
        }
        targets = default_windows_targets(env)
        keys = {t.key for t in targets}
        self.assertIn("user_temp", keys)
        self.assertIn("windows_temp", keys)
        self.assertIn("update_cache", keys)
        for t in targets:
            self.assertFalse(is_blocked_path(t.path), t.path)

    def test_health_snapshot(self):
        snap = health_snapshot(".")
        self.assertGreater(snap["disk_total_bytes"], 0)
        self.assertGreaterEqual(snap["disk_free_percent"], 0)


if __name__ == "__main__":
    unittest.main()
