"""0.3.0 upgrade replacement + consent secure-desktop.

Real log 2026-12-20: phone 0.2.9, PC server_started v0.2.7
elevated, install_mode_on consent.exe, capture_failed, watchdog
restart loop, SendInput/SetCursorPos refused fg unknown. Root:
old background server/watchdog survived upgrade and respawned
itself; UAC secure desktop was misreported as capture failure.
"""
import pathlib
import sys
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pccleaner import __version__  # noqa: E402
from pccleaner import remote_server as rs  # noqa: E402
from pccleaner import server_process as sp  # noqa: E402


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


class VersionTests(unittest.TestCase):
    def test_version_030_vc23(self):
        self.assertEqual(__version__, "0.3.2")
        build = read("android/build.sh")
        self.assertIn('VERSION_NAME="0.3.2"', build)
        self.assertIn("VERSION_CODE=24", build)
        self.assertIn('#define AppVersion "0.3.2"',
                      read("installer/WinCarePro.iss"))
        self.assertIn('APP_VERSION = "0.3.2"',
                      read("android/app/src/main/java/com/dgrowth/"
                           "wincarepro/MainActivity.kt"))


class WatchdogDecisionTests(unittest.TestCase):
    def test_old_server_version_restarts(self):
        action, reason = sp.watchdog_decision(
            {"version": "0.2.7", "elevated": True,
             "capture": {"state": "ok"}}, True, self_elevated=True)
        self.assertEqual(action, "restart")
        self.assertIn("0.2.7", reason)

    def test_current_server_ok(self):
        action, _ = sp.watchdog_decision(
            {"version": __version__, "elevated": True,
             "capture": {"state": "ok", "demand_age_ms": 100,
                         "last_success_age_ms": 100}},
            True, self_elevated=True)
        self.assertEqual(action, "ok")

    def test_consent_never_restarts(self):
        # Even with stale capture while watching: UAC pause is
        # correct, restart loop was the bug.
        for capture in (
                {"state": "secure_desktop", "demand_age_ms": 100,
                 "last_success_age_ms": 999_000,
                 "failing_for_ms": 999_000},
                {"state": "capture_failed", "installer": "consent.exe",
                 "demand_age_ms": 100,
                 "last_success_age_ms": 999_000,
                 "failing_for_ms": 999_000},
                {"state": "capture_failed", "secure_desktop": True,
                 "demand_age_ms": 100,
                 "last_success_age_ms": 999_000}):
            action, reason = sp.watchdog_decision(
                {"version": __version__, "elevated": True,
                 "capture": capture}, True, self_elevated=True)
            self.assertEqual(action, "ok", capture)
            self.assertIn("consent", reason)


class ClearPortHolderTests(unittest.TestCase):
    def test_kills_watchdog_and_server(self):
        killed = []
        with mock.patch.object(sp, "read_state",
                               return_value={"server_pid": 111,
                                             "watchdog_pid": 222}), \
             mock.patch.object(sp, "pid_alive", return_value=True), \
             mock.patch.object(sp, "_kill_pid",
                               side_effect=killed.append), \
             mock.patch.object(sp.time, "sleep", lambda *_: None):
            # pid_alive stays True; deadline loop uses monotonic —
            # bound it by making monotonic jump past deadline.
            times = iter([0, 0, 100, 100, 100])
            with mock.patch.object(sp.time, "monotonic",
                                   side_effect=lambda: next(times, 100)):
                ok = sp._clear_port_holder(
                    8765, {"pid": 111, "error": "old server v0.2.7"})
        self.assertTrue(ok)
        self.assertEqual(killed, [222, 111])  # watchdog first


class TaskPathTests(unittest.TestCase):
    def test_parse_task_to_run(self):
        cmd = ('"C:\\Program Files\\WinCare Pro\\WinCare Pro.exe" '
               '--data-dir="C:\\Users\\x\\AppData\\Local\\WinCarePro" '
               '--remote-watchdog')
        self.assertEqual(sp.task_exe_path(cmd),
                         "C:\\Program Files\\WinCare Pro\\WinCare Pro.exe")
        self.assertEqual(
            sp.task_data_dir(cmd),
            "C:\\Users\\x\\AppData\\Local\\WinCarePro")

    def test_installer_disables_task_before_kill(self):
        iss = read("installer/WinCarePro.iss")
        disable = iss.index("/disable")
        kill = iss.index("taskkill.exe")
        self.assertLess(disable, kill)
        self.assertIn("--register-remote-task-if-wanted", iss)

    def test_watchdog_version_takeover_source(self):
        src = read("src/pccleaner/server_process.py")
        self.assertIn("old_watchdog_replaced", src)
        self.assertIn("watchdog_version=__version__", src)
        self.assertIn("server_version=__version__", src)
        self.assertIn("refresh_elevated_task_path", src)
        self.assertIn("old_server_replaced", src)


class ConsentCaptureTests(unittest.TestCase):
    def test_consent_is_secure_desktop(self):
        with mock.patch.object(rs, "consent_running", return_value=True), \
             mock.patch.object(rs, "input_desktop_name",
                               return_value="Default"):
            self.assertTrue(rs.secure_desktop_active())
            with self.assertRaises(rs.CaptureUnavailable) as ctx:
                rs._capture_frame(800, 50)
            self.assertEqual(ctx.exception.reason, rs.CAPTURE_SECURE)

    def test_grab_failure_with_consent_maps_secure(self):
        # The exact log path: grab raises capture_failed while
        # consent holds the desktop.
        src = read("src/pccleaner/remote_server.py")
        self.assertIn("desktop is None or consent_running()", src)
        self.assertIn('self._installer_name.lower() == "consent.exe"',
                      src)

    def test_broker_health_maps_consent(self):
        broker = rs.FrameBroker(capture_fn=lambda *a, **k: None)
        broker._state = rs.CAPTURE_FAILED
        broker._installer_name = "consent.exe"
        health = broker.health()
        self.assertEqual(health["state"], rs.CAPTURE_SECURE)
        self.assertTrue(health["secure_desktop"])

    def test_input_blocked_reason_secure(self):
        src = read("src/pccleaner/remote_server.py")
        self.assertIn('"secure_desktop",\n                "Windows permission',
                      src)


class PhoneHandshakeTests(unittest.TestCase):
    def test_phone_warns_mismatch_and_uac_pill(self):
        kt = read("android/app/src/main/java/com/dgrowth/wincarepro/"
                  "MainActivity.kt")
        self.assertIn("versionMismatchMessage", kt)
        self.assertIn("PC-তে পুরনো WinCare", kt)
        self.assertIn('reason == "secure_desktop"', kt)
        self.assertIn("PC-তে approve করুন", kt)
        logic = read("android/app/src/main/java/com/dgrowth/wincarepro/"
                     "StreamLogic.kt")
        self.assertIn("PC-তে approve করুন", logic)
        self.assertNotIn("Service mode", logic)


if __name__ == "__main__":
    unittest.main()
