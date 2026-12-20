"""0.3.1 SYSTEM service mode (AnyDesk model).

User: AnyDesk/TeamViewer install apps from remote fine, UAC
included. They run a LocalSystem service whose agent lives in
the console session and attaches to the Winlogon secure
desktop. These tests pin: service create/refresh/start/stop/
delete commands, binPath data-dir pinning, supervisor decision
logic, SYSTEM-integrity gating of secure capture/input, and
installer/GUI/Android wiring. Real Winlogon capture/input can
only be proven on the user's PC.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pccleaner import __version__  # noqa: E402
from pccleaner import service_host as sh  # noqa: E402
from pccleaner.remote_server import (  # noqa: E402
    INTEGRITY_HIGH, INTEGRITY_SYSTEM, can_capture_secure_desktop,
    is_system_integrity, self_is_system)

ROOT = Path(__file__).resolve().parents[1]


class FakeRunner:
    """Records sc.exe calls; scripted query/qc answers."""

    def __init__(self, exists=False, running=False, binpath=""):
        self.calls = []
        self.exists = exists
        self.running = running
        self.binpath = binpath

    def __call__(self, argv):
        self.calls.append(argv)
        verb = argv[1] if len(argv) > 1 else ""
        if verb == "query":
            if not self.exists:
                return 1060, "FAILED 1060: service does not exist"
            state = "4  RUNNING" if self.running else "1  STOPPED"
            return 0, f"SERVICE_NAME: {sh.SERVICE_NAME}\n STATE : {state}\n"
        if verb == "qc":
            return 0, (f" BINARY_PATH_NAME   : {self.binpath}\n"
                       " START_TYPE         : 2   AUTO_START\n"
                       " SERVICE_START_NAME : LocalSystem\n")
        if verb in ("create", "config"):
            self.exists = True
            return 0, "SUCCESS"
        if verb == "start":
            self.running = True
            return 0, "SUCCESS"
        if verb == "stop":
            self.running = False
            return 0, "SUCCESS"
        if verb == "delete":
            self.exists = False
            return 0, "SUCCESS"
        return 0, "SUCCESS"

    def verbs(self):
        return [c[1] for c in self.calls]


class TestServiceMode(unittest.TestCase):
    def test_version(self):
        self.assertEqual(__version__, "0.3.1")
        build = (ROOT / "android/build.sh").read_text(encoding="utf-8")
        self.assertIn('VERSION_NAME="0.3.1"', build)
        self.assertIn("VERSION_CODE=23", build)
        iss = (ROOT / "installer/WinCarePro.iss").read_text(
            encoding="utf-8")
        self.assertIn('#define AppVersion "0.3.1"', iss)
        kt = (ROOT / "android/app/src/main/java/com/dgrowth/"
              "wincarepro/MainActivity.kt").read_text(encoding="utf-8")
        self.assertIn('APP_VERSION = "0.3.1"', kt)

    def test_binpath_pins_owner_data_dir(self):
        bp = sh.service_binpath(
            exe=r"C:\Program Files\WinCare Pro\WinCare Pro.exe",
            owner_data_dir=r"C:\Users\Forkan\AppData\Local\WinCarePro")
        self.assertIn("--remote-service", bp)
        self.assertEqual(
            sh.binpath_data_dir(bp),
            r"C:\Users\Forkan\AppData\Local\WinCarePro")
        self.assertEqual(sh.binpath_data_dir(""), "")

    def test_parse_sc(self):
        self.assertFalse(sh.parse_sc_query(
            "FAILED 1060: does not exist")["exists"])
        q = sh.parse_sc_query(" STATE : 4  RUNNING\n")
        self.assertTrue(q["exists"] and q["running"])
        qc = sh.parse_sc_qc(
            " BINARY_PATH_NAME   : \"C:\\x.exe\" --remote-service\n"
            " SERVICE_START_NAME : LocalSystem\n")
        self.assertIn("--remote-service", qc["binpath"])
        self.assertEqual(qc["account"], "LocalSystem")

    def test_install_create_then_refresh(self):
        runner = FakeRunner(exists=False)
        ok, _ = sh.install_service(runner=runner)
        self.assertTrue(ok)
        create = [c for c in runner.calls if c[1] == "create"][0]
        joined = " ".join(create)
        self.assertIn("LocalSystem", joined)
        self.assertIn("auto", joined)
        self.assertIn("--remote-service", joined)
        self.assertIn("--data-dir=", joined)
        for verb in ("description", "failure", "sdset", "start"):
            self.assertIn(verb, runner.verbs())
        # Upgrade: existing service is refreshed, never duplicated.
        runner2 = FakeRunner(exists=True, running=True,
                             binpath='"old.exe" --remote-service')
        ok, _ = sh.install_service(runner=runner2)
        self.assertTrue(ok)
        self.assertIn("config", runner2.verbs())
        self.assertNotIn("create", runner2.verbs())

    def test_start_stop_uninstall(self):
        runner = FakeRunner(exists=True, running=False)
        self.assertTrue(sh.start_service(runner)[0])
        self.assertTrue(runner.running)
        # Already running is success, no second start call needed.
        self.assertTrue(sh.start_service(runner)[0])
        self.assertTrue(sh.uninstall_service(runner)[0])
        self.assertFalse(runner.exists)
        self.assertIn("stop", runner.verbs())
        self.assertIn("delete", runner.verbs())
        # Missing service: start fails cleanly (fallback route).
        self.assertFalse(sh.start_service(FakeRunner())[0])

    def test_supervisor_decision(self):
        d = sh.service_agent_decision
        self.assertEqual(d(False, True, 1, 1)[0], "kill")
        self.assertEqual(d(False, False, None, 1)[0], "ok")
        self.assertEqual(d(True, False, None, None)[0], "wait")
        self.assertEqual(d(True, False, None, 2)[0], "spawn")
        self.assertEqual(d(True, True, 1, 2)[0], "kill")
        self.assertEqual(d(True, True, 2, 2)[0], "ok")

    def test_system_integrity_gating(self):
        self.assertTrue(is_system_integrity(INTEGRITY_SYSTEM))
        self.assertTrue(is_system_integrity(0x5000))
        self.assertFalse(is_system_integrity(INTEGRITY_HIGH))
        self.assertFalse(is_system_integrity(None))
        # Test runner is not SYSTEM: secure desktop stays gated.
        if sys.platform.startswith("win"):
            self.skipTest("Windows runner may vary")
        self.assertFalse(self_is_system())
        self.assertFalse(can_capture_secure_desktop())

    def test_wiring(self):
        entry = (ROOT / "app_entry.py").read_text(encoding="utf-8")
        for flag in ("--remote-service", "--install-remote-service",
                     "--install-remote-service-if-wanted",
                     "--uninstall-remote-service"):
            self.assertIn(flag, entry)
        iss = (ROOT / "installer/WinCarePro.iss").read_text(
            encoding="utf-8")
        self.assertIn("--install-remote-service-if-wanted", iss)
        self.assertIn("sc.exe', 'stop WinCareProMobileControl'", iss)
        self.assertIn('"delete WinCareProMobileControl"', iss)
        gui = (ROOT / "src/pccleaner/gui.py").read_text(
            encoding="utf-8")
        self.assertIn("Service mode: ON", gui)
        self.assertIn("self.server.system", gui)
        remote = (ROOT / "src/pccleaner/remote_server.py").read_text(
            encoding="utf-8")
        self.assertIn("attach_thread_to_input_desktop", remote)
        self.assertIn("can_capture_secure_desktop()", remote)
        self.assertIn('"service_mode"', remote)
        host = (ROOT / "src/pccleaner/service_host.py").read_text(
            encoding="utf-8")
        for token in ("StartServiceCtrlDispatcherW",
                      "RegisterServiceCtrlHandlerExW",
                      "CreateProcessAsUserW", "DuplicateTokenEx",
                      "TokenSessionId", "SeTcbPrivilege",
                      "winsta0\\\\default", "LocalSystem"):
            self.assertIn(token, host)
        kt = (ROOT / "android/app/src/main/java/com/dgrowth/"
              "wincarepro/MainActivity.kt").read_text(encoding="utf-8")
        self.assertIn('optBoolean("system")', kt)


if __name__ == "__main__":
    unittest.main()
