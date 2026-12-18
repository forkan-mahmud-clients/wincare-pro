import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pccleaner.apps import parse_installed_apps, unused_apps  # noqa: E402
from pccleaner.core import ScanTarget, scan_target  # noqa: E402
from pccleaner.startup import (  # noqa: E402
    ESSENTIAL,
    RECOMMENDED,
    SAFE,
    UNKNOWN,
    can_toggle,
    classify_startup,
    exe_from_command,
    make_startup_item,
    safe_to_disable,
    startup_approved_enabled,
)


class BrowserCacheTests(unittest.TestCase):
    def test_only_cache_subfolders_counted(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            profile = root / "Default"
            (profile / "Cache").mkdir(parents=True)
            (profile / "Cache" / "c.bin").write_bytes(b"x" * 100)
            (profile / "Login Data").write_bytes(b"secret" * 100)
            (profile / "History").write_bytes(b"h" * 500)
            result = scan_target(
                ScanTarget("chrome", "Chrome cache", str(root), "caution",
                           browser_cache=True)
            )
            self.assertEqual(result.file_count, 1)
            self.assertEqual(result.total_bytes, 100)


class InstalledAppTests(unittest.TestCase):
    def test_parse_filter_and_unused(self):
        now = datetime(2026, 12, 18, tzinfo=timezone.utc)
        records = [
            {"DisplayName": "Old App", "EstimatedSize": 102400,
             "UninstallString": "C:\\Old\\unins.exe",
             "LastAccessTime": "2026-01-01T00:00:00+00:00"},
            {"DisplayName": "Microsoft Visual C++ 2015 Redistributable"},
            {"DisplayName": "Hidden", "SystemComponent": 1},
            {"DisplayName": "Old App"},  # duplicate
            {"DisplayName": "Fresh App",
             "LastAccessTime": "2026-12-17T00:00:00+00:00"},
        ]
        apps = parse_installed_apps(records, now=now)
        self.assertEqual([a.name for a in apps], ["Old App", "Fresh App"])
        self.assertEqual(apps[0].size_mb, 100.0)
        self.assertGreaterEqual(apps[0].days_unused_estimate, 90)
        self.assertEqual([a.name for a in unused_apps(apps)], ["Old App"])


class StartupTests(unittest.TestCase):
    def test_exe_extraction_and_protection(self):
        self.assertEqual(
            exe_from_command('"C:\\Program Files\\App\\app.exe" --silent'),
            "C:\\Program Files\\App\\app.exe",
        )
        self.assertEqual(
            exe_from_command("C:\\Tools\\run.exe -x"), "C:\\Tools\\run.exe"
        )
        item = make_startup_item("Run", "SecurityHealth", "C:\\Windows\\SecurityHealth.exe")
        self.assertTrue(item.protected)

    def test_startup_approved_decoding(self):
        self.assertTrue(startup_approved_enabled(None))
        self.assertTrue(startup_approved_enabled(bytes([2]) + b"\x00" * 11))
        self.assertFalse(startup_approved_enabled(bytes([3]) + b"\x00" * 11))


    def test_classification_levels(self):
        cases = [
            # essential: security + drivers
            ("SecurityHealth", r"C:\Windows\SecurityHealthSystray.exe", ESSENTIAL),
            ("RtkAudUService", r"C:\Windows\RtkAudUService64.exe", ESSENTIAL),
            ("AvastUI", r"C:\Program Files\Avast\AvastUI.exe", ESSENTIAL),
            ("IgfxTray", r"C:\Windows\System32\igfxtray.exe", ESSENTIAL),
            ("SynTPEnh", r"C:\Program Files\Synaptics\SynTPEnh.exe", ESSENTIAL),
            # recommended: sync / chat / tools the user may rely on
            ("OneDrive", r"C:\Users\x\OneDrive.exe", RECOMMENDED),
            ("GoogleDriveFS", r"C:\Program Files\Google\Drive\GoogleDriveFS.exe", RECOMMENDED),
            ("WhatsApp", r"C:\Users\x\WhatsApp.exe", RECOMMENDED),
            ("Docker Desktop", r"C:\Program Files\Docker\Docker Desktop.exe", RECOMMENDED),
            ("Grammarly", r"C:\Users\x\Grammarly.exe", RECOMMENDED),
            # safe: auto-start bloat
            ("Spotify", r"C:\Users\x\Spotify.exe", SAFE),
            ("Discord", r"C:\Users\x\Discord.exe", SAFE),
            ("Steam", r"C:\Program Files\Steam\steam.exe", SAFE),
            ("Microsoft Teams", r"C:\Users\x\ms-teams.exe", SAFE),
            ("Adobe Acrobat Update", r"C:\Program Files\Adobe\updater.exe", SAFE),
            ("GoogleChromeAutoLaunch", r"C:\Program Files\Google\Chrome.exe", SAFE),
            ("HP Smart Tray", r"C:\Program Files\HP\HPSmart.exe", SAFE),
            # unknown: never labelled safe
            ("MysteryTool", r"C:\Tools\mystery.exe", UNKNOWN),
            ("RandomHelper", r"C:\Apps\randomhelper.exe", UNKNOWN),
        ]
        for name, exe, level in cases:
            item = make_startup_item("Run", name, exe)
            self.assertEqual(item.recommendation, level, name)
            self.assertTrue(item.reason, name)

    def test_protected_cannot_toggle(self):
        for name in ("SecurityHealth", "RtkAudUService"):
            item = make_startup_item("Run", name, "C:\\x.exe")
            self.assertTrue(item.protected, name)
            self.assertFalse(can_toggle(item), name)
            self.assertEqual(item.recommendation, ESSENTIAL, name)
        rec = classify_startup("Anything", protected=True)
        self.assertEqual(rec.level, ESSENTIAL)

    def test_safe_batch_selects_only_safe(self):
        items = [
            make_startup_item("Run", "Spotify", "C:\\Spotify.exe", enabled=True),
            make_startup_item("Run", "Discord", "C:\\Discord.exe", enabled=False),
            make_startup_item("Run", "SecurityHealth", "C:\\SecurityHealth.exe"),
            make_startup_item("Run", "OneDrive", "C:\\OneDrive.exe"),
            make_startup_item("Run", "MysteryTool", "C:\\mystery.exe"),
        ]
        batch = safe_to_disable(items)
        self.assertEqual([i.name for i in batch], ["Spotify"])


if __name__ == "__main__":
    unittest.main()
