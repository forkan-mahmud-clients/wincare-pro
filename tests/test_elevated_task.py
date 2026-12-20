"""0.2.1 elevated scheduled-task tests.

User real test: during a Windows app install the phone screen was
visible but touch did nothing on the installer's Finish button —
the installer runs as Administrator and Windows UIPI blocks a
non-elevated program's input into it. "তাহলে রিমোট এর লাভ কি?"

Fix: watchdog+server run elevated via a highest-privileges logon
scheduled task (one UAC prompt at install/enable, never per use),
falling back to non-elevated with a clear notice when registration
is declined/fails. These tests cover the task XML, schtasks
command construction (fake runner — no real Windows needed), the
watchdog's elevated-upgrade restart decision, and disable-removes
-task. Real schtasks/UAC proof needs the user's PC.
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


class FakeProc:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class ElevatedTaskTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._old = os.environ.get("WINCARE_DATA_DIR")
        os.environ["WINCARE_DATA_DIR"] = str(Path(self._tmp.name) / "data dir")
        from pccleaner import server_process as sp
        self.sp = sp

    def tearDown(self):
        if self._old is None:
            os.environ.pop("WINCARE_DATA_DIR", None)
        else:
            os.environ["WINCARE_DATA_DIR"] = self._old
        self._tmp.cleanup()

    # ---------------------------------------------------------- XML
    def test_task_xml_highest_logon_no_time_limit(self):
        xml = self.sp.task_xml(
            [r"C:\Program Files\WinCare Pro\WinCare Pro.exe",
             "--remote-watchdog"],
            r"DESKTOP-ABC\Forkan Mahmud",
            r"C:\Program Files\WinCare Pro")
        self.assertIn("<RunLevel>HighestAvailable</RunLevel>", xml)
        self.assertIn("<LogonTrigger>", xml)
        self.assertIn(r"<UserId>DESKTOP-ABC\Forkan Mahmud</UserId>", xml)
        self.assertIn("<LogonType>InteractiveToken</LogonType>", xml)
        # No 72h execution limit killing Mobile Control.
        self.assertIn("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>", xml)
        self.assertIn("<AllowStartOnDemand>true</AllowStartOnDemand>", xml)
        self.assertIn("<DisallowStartIfOnBatteries>false", xml)
        self.assertIn("<StopIfGoingOnBatteries>false", xml)
        self.assertIn(
            r"<Command>C:\Program Files\WinCare Pro\WinCare Pro.exe</Command>",
            xml)
        self.assertIn("<Arguments>--remote-watchdog</Arguments>", xml)

    def test_task_xml_escapes_user_and_path(self):
        xml = self.sp.task_xml(["C:\\A & B\\app.exe", "--remote-watchdog"],
                               "PC\\a<b>", "C:\\A & B")
        self.assertIn("A &amp; B", xml)
        self.assertIn("a&lt;b&gt;", xml)
        self.assertNotIn("A & B", xml)

    # ----------------------------------------------------- register
    def test_register_uses_schtasks_create_xml_force(self):
        calls = []

        def runner(cmd, **kw):
            calls.append(cmd)
            return FakeProc(0, "SUCCESS")

        ok, _ = self.sp.register_elevated_task(runner=runner)
        self.assertTrue(ok)
        self.assertEqual(calls[0][:4],
                         ["schtasks", "/create", "/tn", self.sp.TASK_NAME])
        self.assertIn("/xml", calls[0])
        self.assertIn("/f", calls[0])
        # XML written UTF-16 for schtasks, in the data dir.
        xml_path = Path(calls[0][calls[0].index("/xml") + 1])
        self.assertTrue(xml_path.is_file())
        self.assertIn("HighestAvailable",
                      xml_path.read_text(encoding="utf-16"))
        self.assertTrue(self.sp.read_state().get("elevated_task"))

    def test_register_failure_reported_not_raised(self):
        def runner(cmd, **kw):
            return FakeProc(1, "", "ERROR: Access is denied.")

        ok, detail = self.sp.register_elevated_task(runner=runner)
        self.assertFalse(ok)
        self.assertIn("Access is denied", detail)

    # ------------------------------------------------------- remove
    def test_unregister_deletes_task(self):
        calls = []

        def runner(cmd, **kw):
            calls.append(cmd)
            return FakeProc(0, "SUCCESS")

        ok, _ = self.sp.unregister_elevated_task(runner=runner)
        self.assertTrue(ok)
        self.assertEqual(calls[0],
                         ["schtasks", "/delete", "/tn",
                          self.sp.TASK_NAME, "/f"])
        self.assertFalse(self.sp.read_state().get("elevated_task"))

    def test_unregister_missing_task_is_success(self):
        # Delete fails because it never existed; query confirms gone.
        def runner(cmd, **kw):
            if "/delete" in cmd:
                return FakeProc(1, "", "ERROR: cannot find the file")
            return FakeProc(1, "", "ERROR: cannot find the file")

        ok, _ = self.sp.unregister_elevated_task(runner=runner)
        self.assertTrue(ok)

    def test_run_task_no_prompt_command(self):
        calls = []

        def runner(cmd, **kw):
            calls.append(cmd)
            return FakeProc(0)

        ok, _ = self.sp.run_elevated_task(runner=runner)
        self.assertTrue(ok)
        self.assertEqual(calls[0],
                         ["schtasks", "/run", "/tn", self.sp.TASK_NAME])

    # ---------------------------------------------- ensure / fallback
    def test_ensure_existing_task_runs_it(self):
        with mock.patch.object(self.sp, "IS_WINDOWS", True), \
                mock.patch.object(self.sp, "task_exists", return_value=True), \
                mock.patch.object(self.sp, "run_elevated_task",
                                  return_value=(True, "started")) as run:
            self.assertEqual(self.sp.ensure_elevated_watchdog(), "elevated")
            run.assert_called_once()

    def test_ensure_declined_uac_falls_back_and_logs(self):
        with mock.patch.object(self.sp, "IS_WINDOWS", True), \
                mock.patch.object(self.sp, "task_exists", return_value=False), \
                mock.patch.object(self.sp, "is_elevated", return_value=False), \
                mock.patch.object(self.sp, "_launch_elevated_helper",
                                  return_value=(False, "declined")):
            self.assertEqual(self.sp.ensure_elevated_watchdog(), "declined")
        self.assertTrue(self.sp.read_state().get("elevated_declined_at"))

    def test_ensure_autostart_never_prompts(self):
        with mock.patch.object(self.sp, "IS_WINDOWS", True), \
                mock.patch.object(self.sp, "task_exists", return_value=False), \
                mock.patch.object(self.sp, "is_elevated", return_value=False), \
                mock.patch.object(self.sp, "_launch_elevated_helper") as helper:
            self.assertEqual(
                self.sp.ensure_elevated_watchdog(prompt=False), "fallback")
            helper.assert_not_called()

    def test_ensure_already_elevated_registers_directly(self):
        with mock.patch.object(self.sp, "IS_WINDOWS", True), \
                mock.patch.object(self.sp, "task_exists", return_value=False), \
                mock.patch.object(self.sp, "is_elevated", return_value=True), \
                mock.patch.object(self.sp, "register_elevated_task",
                                  return_value=(True, "registered")), \
                mock.patch.object(self.sp, "run_elevated_task",
                                  return_value=(True, "started")):
            self.assertEqual(self.sp.ensure_elevated_watchdog(), "elevated")

    def test_installer_helper_respects_turned_off(self):
        self.sp.write_state(desired_on=False)
        with mock.patch.object(self.sp, "register_elevated_task") as reg:
            self.assertEqual(self.sp.register_task_helper(if_wanted=True), 0)
            reg.assert_not_called()

    # ------------------------------------------- watchdog decisions
    def test_watchdog_restarts_non_elevated_server_when_elevated(self):
        status = {"ok": True, "elevated": False,
                  "capture": {"state": "ok", "failing_for_ms": 0,
                              "demand_age_ms": 100}}
        action, reason = self.sp.watchdog_decision(
            status, True, 0.0, self_elevated=True)
        self.assertEqual(action, "restart")
        self.assertIn("not elevated", reason)

    def test_watchdog_ok_when_both_elevated(self):
        status = {"ok": True, "elevated": True,
                  "capture": {"state": "ok", "failing_for_ms": 0,
                              "demand_age_ms": 100}}
        action, _ = self.sp.watchdog_decision(
            status, True, 0.0, self_elevated=True)
        self.assertEqual(action, "ok")

    def test_watchdog_non_elevated_never_restarts_for_elevation(self):
        # Fallback mode must not restart-loop a healthy server.
        status = {"ok": True, "elevated": False,
                  "capture": {"state": "ok", "failing_for_ms": 0,
                              "demand_age_ms": 100}}
        action, _ = self.sp.watchdog_decision(
            status, True, 0.0, self_elevated=False)
        self.assertEqual(action, "ok")

    def test_version_is_022(self):
        from pccleaner import __version__
        self.assertEqual(__version__, "0.3.0")


if __name__ == "__main__":
    unittest.main()
