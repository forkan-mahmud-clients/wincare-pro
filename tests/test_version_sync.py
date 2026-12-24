"""Every version string in the product must agree with __version__.

Dynamic on purpose: hardcoded per-release version asserts in older
test files went stale more than once (a test named for one version
asserting another), which made CI failures hard to read. This test
reads the single source of truth and checks every other place
against it, so a version bump that misses a file fails here with
the file named.
"""
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


class VersionSyncTests(unittest.TestCase):
    def test_all_versions_match(self):
        from pccleaner import __version__
        v = re.escape(__version__)
        checks = [
            ("android/build.sh", rf'VERSION_NAME="{v}"'),
            ("android/app/src/main/java/com/dgrowth/wincarepro/MainActivity.kt",
             rf'APP_VERSION = "{v}"'),
            ("installer/WinCarePro.iss", rf'#define AppVersion "{v}"'),
        ]
        for rel, pattern in checks:
            with self.subTest(file=rel):
                self.assertRegex(read(rel), pattern,
                                 f"{rel} version != __version__ {__version__}")

    def test_workflow_version_matches_when_present(self):
        # The workflow file is edited in the GitHub web UI (the App
        # cannot push it), so only check it when it exists locally.
        wf = ROOT / ".github/workflows/build.yml"
        if not wf.exists():
            self.skipTest("workflow not in this checkout")
        from pccleaner import __version__
        text = wf.read_text(encoding="utf-8")
        found = set(re.findall(r"WinCare Pro (\d+\.\d+\.\d+)\.exe", text))
        self.assertEqual(found, {__version__},
                         f"workflow exe versions {found} != {__version__}")


if __name__ == "__main__":
    unittest.main()
