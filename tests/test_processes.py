import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pccleaner.processes import (  # noqa: E402
    annotate_processes,
    can_close,
    classify_process,
    unnecessary_processes,
)
from pccleaner.startup import ESSENTIAL, RECOMMENDED, SAFE, UNKNOWN  # noqa: E402
from pccleaner.windows_api import PROTECTED_PROCESSES, close_process  # noqa: E402


class ProcessClassificationTests(unittest.TestCase):
    def test_classification_levels(self):
        cases = [
            # essential: Windows core / security / drivers / spooler
            ("System", ESSENTIAL), ("Registry", ESSENTIAL),
            ("csrss.exe", ESSENTIAL), ("wininit.exe", ESSENTIAL),
            ("winlogon.exe", ESSENTIAL), ("lsass.exe", ESSENTIAL),
            ("services.exe", ESSENTIAL), ("svchost.exe", ESSENTIAL),
            ("dwm.exe", ESSENTIAL), ("explorer.exe", ESSENTIAL),
            ("audiodg.exe", ESSENTIAL), ("fontdrvhost.exe", ESSENTIAL),
            ("sihost.exe", ESSENTIAL), ("taskhostw.exe", ESSENTIAL),
            ("RuntimeBroker.exe", ESSENTIAL), ("SearchHost.exe", ESSENTIAL),
            ("SearchIndexer.exe", ESSENTIAL),
            ("StartMenuExperienceHost.exe", ESSENTIAL),
            ("ShellExperienceHost.exe", ESSENTIAL),
            ("TextInputHost.exe", ESSENTIAL), ("ctfmon.exe", ESSENTIAL),
            ("conhost.exe", ESSENTIAL), ("spoolsv.exe", ESSENTIAL),
            ("MsMpEng.exe", ESSENTIAL),
            ("SecurityHealthService.exe", ESSENTIAL),
            ("NisSrv.exe", ESSENTIAL), ("RtkAudUService64.exe", ESSENTIAL),
            ("nvcontainer.exe", ESSENTIAL), ("igfxtray.exe", ESSENTIAL),
            ("SynTPEnh.exe", ESSENTIAL), ("WinCare Pro.exe", ESSENTIAL),
            # keep if using: unsaved work / live activity
            ("chrome.exe", RECOMMENDED), ("msedge.exe", RECOMMENDED),
            ("brave.exe", RECOMMENDED), ("firefox.exe", RECOMMENDED),
            ("Code.exe", RECOMMENDED), ("WINWORD.EXE", RECOMMENDED),
            ("EXCEL.EXE", RECOMMENDED), ("Photoshop.exe", RECOMMENDED),
            ("Zoom.exe", RECOMMENDED), ("ms-teams.exe", RECOMMENDED),
            ("WhatsApp.exe", RECOMMENDED), ("Telegram.exe", RECOMMENDED),
            ("OneDrive.exe", RECOMMENDED),
            ("GoogleDriveFS.exe", RECOMMENDED), ("Docker Desktop.exe", RECOMMENDED),
            ("obs64.exe", RECOMMENDED), ("ollama.exe", RECOMMENDED),
            ("Acrobat.exe", RECOMMENDED),
            # unnecessary: safe to close
            ("Spotify.exe", SAFE), ("Discord.exe", SAFE),
            ("Steam.exe", SAFE), ("EpicGamesLauncher.exe", SAFE),
            ("EADesktop.exe", SAFE), ("UbisoftConnect.exe", SAFE),
            ("Creative Cloud.exe", SAFE), ("OfficeClickToRun.exe", SAFE),
            ("Skype.exe", SAFE), ("iTunes.exe", SAFE),
            ("jusched.exe", SAFE), ("Grammarly.exe", SAFE),
            ("XboxAppServices.exe", SAFE), ("PhoneExperienceHost.exe", SAFE),
            ("Widgets.exe", SAFE), ("Cortana.exe", SAFE),
            ("HPTray.exe", SAFE),
            # unknown: never labelled safe
            ("MysteryTool.exe", UNKNOWN), ("randomhelper.exe", UNKNOWN),
        ]
        for name, level in cases:
            advice = classify_process(name)
            self.assertEqual(advice.level, level, name)
            self.assertTrue(advice.reason, name)
            self.assertTrue(advice.badge, name)

    def test_essential_cannot_close(self):
        for name in ("explorer.exe", "MsMpEng.exe", "spoolsv.exe",
                     "nvcontainer.exe", "WinCare Pro.exe"):
            self.assertFalse(can_close(name), name)
            self.assertFalse(close_process(name), name)
        self.assertIn("explorer.exe", PROTECTED_PROCESSES)
        self.assertIn("spoolsv.exe", PROTECTED_PROCESSES)
        for name in ("Spotify.exe", "chrome.exe", "MysteryTool.exe"):
            self.assertTrue(can_close(name), name)

    def test_safe_batch_selects_only_unnecessary(self):
        rows = annotate_processes([
            {"name": "Spotify.exe", "count": 3, "mb": 300},
            {"name": "Discord.exe", "count": 4, "mb": 250},
            {"name": "explorer.exe", "count": 1, "mb": 150},
            {"name": "chrome.exe", "count": 20, "mb": 1800},
            {"name": "MysteryTool.exe", "count": 1, "mb": 90},
        ])
        batch = unnecessary_processes(rows)
        self.assertEqual([r["name"] for r in batch],
                         ["Spotify.exe", "Discord.exe"])
        self.assertEqual(sum(r["mb"] for r in batch), 550)
        by_name = {r["name"]: r for r in rows}
        self.assertTrue(by_name["explorer.exe"]["protected"])
        self.assertIn("safe to close", by_name["Spotify.exe"]["badge"])


if __name__ == "__main__":
    unittest.main()
