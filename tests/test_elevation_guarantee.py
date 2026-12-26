"""0.2.4 guaranteed-elevation tests.

User real test on 0.2.3: installed, phone connected, screen
clear — but toast still "সামনের app Administrator হিসেবে চলছে,
PC-তে WinCare Administrator..." and touch blocked in the
installer window. The server that came back after the update was
the non-elevated fallback; every Turn On / Enable then returned
"already listening" without upgrading it, and stale state could
claim Administrator mode ON.

Fixes covered: verify_listening(require_elevated=True) only
passes on live elevated=true; already-listening non-elevated is
restarted via task/UAC; task leaving a non-elevated server ->
stop recorded background + retry; declined UAC -> connectivity
kept but how/log say NOT elevated; RemoteController.elevated
never reads stale state; installer restore requires elevation.
"""
import os
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class ElevationGuaranteeTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._old = os.environ.get("WINCARE_DATA_DIR")
        os.environ["WINCARE_DATA_DIR"] = str(
            Path(self._tmp.name) / "data dir")
        from pccleaner import server_process as sp
        self.sp = sp

    def tearDown(self):
        if self._old is None:
            os.environ.pop("WINCARE_DATA_DIR", None)
        else:
            os.environ["WINCARE_DATA_DIR"] = self._old
        self._tmp.cleanup()

    def test_verify_require_elevated_rejects_non_elevated(self):
        from pccleaner.remote_server import InputInjector, RemoteServer
        port = free_port()
        # Windows CI runs as Administrator, so the in-process test
        # server would truthfully report elevated=true. Mock the
        # elevation probe to simulate the non-elevated fallback
        # server this test is about, on every platform.
        with mock.patch.object(InputInjector, "self_elevated",
                               return_value=False):
            server = RemoteServer(port=port)
            server.start()
            try:
                ok, detail = self.sp.verify_listening(port)
                self.assertTrue(ok, detail)          # listening
                self.assertFalse(detail["elevated"])  # mocked probe
                ok, detail = self.sp.verify_listening(
                    port, require_elevated=True)
                self.assertFalse(ok)
                self.assertTrue(detail["listening"])
                self.assertIn("NOT elevated", detail["error"])
            finally:
                server.stop()

    def test_already_listening_non_elevated_upgrades_via_task(self):
        """The exact 0.2.3 bug: must NOT short-circuit."""
        with mock.patch.object(self.sp, "IS_WINDOWS", True), \
                mock.patch.object(
                    self.sp, "verify_listening",
                    return_value=(True, {"tcp": True,
                                         "listening": True,
                                         "elevated": False})), \
                mock.patch.object(
                    self.sp, "ensure_elevated_watchdog",
                    return_value="elevated") as ensure, \
                mock.patch.object(
                    self.sp, "wait_for_listening",
                    return_value=(True, {"listening": True,
                                         "elevated": True})) as wait, \
                mock.patch.object(self.sp, "_spawn_detached") as spawn:
            ok, how = self.sp.ensure_remote_running(8765)
        self.assertTrue(ok)
        self.assertIn("verified elevated=true", how)
        ensure.assert_called_once()
        wait.assert_called_once()
        self.assertTrue(wait.call_args.kwargs["require_elevated"])
        spawn.assert_not_called()
        self.assertTrue(self.sp.read_state()["server_elevated"])

    def test_task_leaving_non_elevated_stops_and_retries(self):
        waits = iter([
            (False, {"tcp": True, "listening": True,
                     "elevated": False, "pid": 111,
                     "error": "listening but NOT elevated"}),
            (True, {"listening": True, "elevated": True}),
        ])
        with mock.patch.object(self.sp, "IS_WINDOWS", True), \
                mock.patch.object(
                    self.sp, "verify_listening",
                    return_value=(False, {"tcp": False,
                                         "error": "dead"})), \
                mock.patch.object(
                    self.sp, "ensure_elevated_watchdog",
                    return_value="elevated") as ensure, \
                mock.patch.object(
                    self.sp, "wait_for_listening",
                    side_effect=lambda p, t, **kw: next(waits)), \
                mock.patch.object(
                    self.sp, "_stop_recorded_background") as stop:
            ok, how = self.sp.ensure_remote_running(8765)
        self.assertTrue(ok)
        self.assertIn("elevated", how)
        self.assertEqual(ensure.call_count, 2)
        # Second attempt must not prompt UAC again.
        self.assertFalse(ensure.call_args.kwargs["prompt"])
        stop.assert_called_once()

    def test_declined_uac_keeps_connectivity_but_not_elevated(self):
        with mock.patch.object(self.sp, "IS_WINDOWS", True), \
                mock.patch.object(
                    self.sp, "verify_listening",
                    return_value=(True, {"tcp": True,
                                         "listening": True,
                                         "elevated": False})), \
                mock.patch.object(
                    self.sp, "ensure_elevated_watchdog",
                    return_value="declined"), \
                mock.patch.object(self.sp, "_spawn_detached") as spawn:
            ok, how = self.sp.ensure_remote_running(8765)
        self.assertTrue(ok)  # phone stays connected
        self.assertIn("NOT elevated", how)
        spawn.assert_not_called()
        self.assertFalse(self.sp.read_state()["server_elevated"])

    def test_controller_elevated_never_reads_stale_state(self):
        self.sp.write_state(server_elevated=True)  # stale claim
        ctl = self.sp.RemoteController(port=free_port())
        with mock.patch.object(self.sp, "control_status",
                               return_value=None):
            self.assertFalse(ctl.elevated)
        with mock.patch.object(self.sp, "control_status",
                               return_value={"elevated": False}):
            self.assertFalse(ctl.elevated)
        with mock.patch.object(self.sp, "control_status",
                               return_value={"elevated": True}):
            self.assertTrue(ctl.elevated)

    def test_installer_restore_requires_elevation(self):
        self.sp.write_state(desired_on=True, port=8765)
        with mock.patch.object(
                self.sp, "ensure_remote_running",
                return_value=(True, "fallback watchdog")) as ensure, \
                mock.patch.object(
                    self.sp, "verify_listening",
                    return_value=(False, {"listening": True,
                                         "elevated": False})):
            self.assertEqual(self.sp.ensure_remote_helper(), 1)
        self.assertTrue(ensure.call_args.kwargs["require_elevated"])
        self.assertFalse(ensure.call_args.kwargs["prompt"])

    def test_ensure_elevated_watchdog_ignores_stale_state(self):
        self.sp.write_state(watchdog_elevated=True,
                            watchdog_pid=os.getpid())
        with mock.patch.object(self.sp, "IS_WINDOWS", True), \
                mock.patch.object(self.sp, "task_exists",
                                  return_value=True), \
                mock.patch.object(
                    self.sp, "run_elevated_task",
                    return_value=(True, "started")) as run:
            self.assertEqual(
                self.sp.ensure_elevated_watchdog(), "elevated")
        run.assert_called_once()  # task actually (re)run

    def test_gui_red_warning_and_prominent_button(self):
        gui = (ROOT / "src/pccleaner/gui.py").read_text(
            encoding="utf-8")
        self.assertIn("🔴 Administrator mode: OFF", gui)
        self.assertIn("#7f1d1d", gui)
        self.assertIn("Enable Administrator mode now", gui)
        self.assertIn("ON ✓ (verified ", gui)
        self.assertNotIn("Service mode", gui)

    def test_version(self):
        from pccleaner import __version__
        self.assertEqual(__version__, "0.3.6")
        build = (ROOT / "android/build.sh").read_text()
        self.assertIn('VERSION_NAME="0.3.6"', build)
        self.assertIn("VERSION_CODE=28", build)


if __name__ == "__main__":
    unittest.main()
