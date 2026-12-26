"""0.2.6 App Manager uninstall: real reason, silent forms, running
app/service detection, broken uninstaller + leftover quarantine."""
import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pccleaner import __version__  # noqa: E402
from pccleaner.apps import InstalledApp, parse_installed_apps  # noqa: E402
from pccleaner.uninstall import (  # noqa: E402
    elevated_argv, explain_result, leftover_paths, match_running,
    plan_uninstall, run_uninstall, split_windows_command,
    uninstaller_problem,
)

WS = InstalledApp(
    name="Wondershare Demo", publisher="Wondershare",
    install_location=r"C:\Program Files\Wondershare\Demo",
    uninstall_command=r'"C:\Program Files\Wondershare\Demo\uninstall.exe"')


def fake_runner(code, stdout="", stderr=""):
    calls = []
    def run(argv, timeout):
        calls.append(argv)
        return SimpleNamespace(returncode=code, stdout=stdout, stderr=stderr)
    run.calls = calls
    return run


class PlanTests(unittest.TestCase):
    def test_quiet_string_preferred(self):
        app = InstalledApp(name="A", uninstall_command=r"C:\A\unins000.exe",
                           quiet_uninstall_command=r"C:\A\unins000.exe /SILENT")
        plan = plan_uninstall(app)
        self.assertTrue(plan.silent)
        self.assertEqual(plan.source, "quiet")

    def test_registry_quiet_parsed(self):
        apps = parse_installed_apps([{
            "DisplayName": "A", "UninstallString": r"C:\A\unins.exe",
            "QuietUninstallString": r"C:\A\unins.exe /S"}])
        self.assertEqual(apps[0].quiet_uninstall_command, r"C:\A\unins.exe /S")

    def test_msi_silent(self):
        app = InstalledApp(name="A", uninstall_command=
                           r"MsiExec.exe /I{12345678-1234-1234-1234-1234567890AB}")
        plan = plan_uninstall(app)
        self.assertTrue(plan.silent)
        self.assertIn("/X{12345678-1234-1234-1234-1234567890AB}", plan.argv)
        self.assertIn("/qn", plan.argv)

    def test_inno_and_nsis_silent(self):
        inno = plan_uninstall(InstalledApp(
            name="A", uninstall_command=r'"C:\A\unins000.exe"'))
        self.assertIn("/VERYSILENT", inno.argv)
        nsis = plan_uninstall(WS)
        self.assertEqual(nsis.argv[-1], "/S")
        self.assertTrue(nsis.silent)

    def test_unknown_uninstaller_not_invented_flags(self):
        plan = plan_uninstall(InstalledApp(
            name="A", uninstall_command=r"C:\A\RemoveTool.exe --go"))
        self.assertFalse(plan.silent)
        self.assertEqual(plan.argv, [r"C:\A\RemoveTool.exe", "--go"])

    def test_split_quoted_path(self):
        self.assertEqual(
            split_windows_command(r'"C:\Program Files\A\unins.exe" /S'),
            [r"C:\Program Files\A\unins.exe", "/S"])


class ResultTests(unittest.TestCase):
    def run_ws(self, code, **kw):
        return run_uninstall(WS, runner=fake_runner(code, **kw),
                             exists=lambda p: True, size=lambda p: 1000)

    def test_success_and_reboot(self):
        self.assertTrue(self.run_ws(0).ok)
        r = self.run_ws(3010)
        self.assertTrue(r.ok)
        self.assertEqual(r.category, "reboot")

    def test_access_denied_bengali_admin_guidance(self):
        r = self.run_ws(5, stderr="Access is denied")
        self.assertFalse(r.ok)
        self.assertEqual(r.category, "access_denied")
        self.assertIn("Administrator", r.reason_bn)
        self.assertIn("exit=5", r.log_line)
        self.assertIn("Wondershare Demo", r.log_line)

    def test_in_use_and_cancelled(self):
        self.assertEqual(self.run_ws(32).category, "in_use")
        self.assertEqual(self.run_ws(1602).category, "cancelled")

    def test_generic_failure_shows_exit_and_stderr(self):
        r = self.run_ws(1, stderr="boom happened")
        self.assertEqual(r.category, "failed")
        self.assertIn("boom happened", r.reason_bn)
        self.assertIn("1", r.reason_bn)

    def test_missing_uninstaller_never_runs(self):
        runner = fake_runner(0)
        r = run_uninstall(WS, runner=runner, exists=lambda p: False)
        self.assertEqual(r.category, "missing_uninstaller")
        self.assertEqual(runner.calls, [])
        self.assertIn("Settings", r.reason_bn)

    def test_empty_uninstaller_is_corrupt(self):
        plan = plan_uninstall(WS)
        self.assertEqual(uninstaller_problem(
            plan, exists=lambda p: True, size=lambda p: 0), "empty")

    def test_no_uninstaller_registered(self):
        r = run_uninstall(InstalledApp(name="A"), runner=fake_runner(0))
        self.assertEqual(r.category, "not_found")

    def test_timeout(self):
        def runner(argv, timeout):
            raise subprocess.TimeoutExpired(argv, timeout)
        r = run_uninstall(WS, runner=runner, exists=lambda p: True,
                          size=lambda p: 10)
        self.assertEqual(r.category, "timeout")

    def test_elevated_uses_runas_and_captures_exit(self):
        argv = elevated_argv(plan_uninstall(WS))
        joined = " ".join(argv)
        self.assertIn("-Verb RunAs", joined)
        self.assertIn("-Wait", joined)
        r = run_uninstall(WS, elevated=True, runner=fake_runner(0),
                          exists=lambda p: True, size=lambda p: 10)
        self.assertTrue(r.ok)
        self.assertTrue(r.elevated)

    def test_explain_never_generic(self):
        for code in (0, 5, 32, 1602, 1605, 999):
            _cat, bn, _en = explain_result(code)
            self.assertTrue(bn)
            self.assertNotIn("Could not start", bn)


class RunningTests(unittest.TestCase):
    PROCS = [
        {"pid": 11, "name": "Demo.exe",
         "exe": r"C:\Program Files\Wondershare\Demo\Demo.exe"},
        {"pid": 12, "name": "chrome.exe",
         "exe": r"C:\Program Files\Google\Chrome\chrome.exe"},
        {"pid": 13, "name": "svchost.exe",
         "exe": r"C:\Program Files\Wondershare\Demo\svchost.exe"},
    ]
    SVCS = [{"name": "WSDemoSvc", "display": "WS Demo Service",
             "binpath": r'"C:\Program Files\Wondershare\Demo\svc.exe"',
             "pid": 21},
            {"name": "Other", "display": "Other",
             "binpath": r"C:\Windows\System32\other.exe", "pid": 22}]

    def test_matches_app_process_and_service_only(self):
        pieces = match_running(WS, self.PROCS, self.SVCS)
        kinds = {(p.kind, p.name) for p in pieces}
        self.assertIn(("process", "Demo.exe"), kinds)
        self.assertIn(("service", "WS Demo Service"), kinds)
        self.assertEqual(len(pieces), 2)  # chrome + protected svchost excluded

    def test_no_install_location_no_match(self):
        app = InstalledApp(name="A", uninstall_command="MsiExec.exe /X{}")
        self.assertEqual(match_running(app, self.PROCS, self.SVCS), [])


class LeftoverTests(unittest.TestCase):
    def test_install_folder_offered(self):
        self.assertEqual(leftover_paths(WS, exists=lambda p: True),
                         [WS.install_location])

    def test_user_and_root_folders_refused(self):
        for loc in (r"C:\Users\forka\Documents\Demo", "C:\\",
                    r"C:\Program Files", r"C:\Windows"):
            app = InstalledApp(name="A", install_location=loc)
            self.assertEqual(leftover_paths(app, exists=lambda p: True), [],
                             loc)


class VersionTests(unittest.TestCase):
    def test_version(self):
        self.assertEqual(__version__, "0.3.6")
        build = (Path(__file__).resolve().parents[1] /
                 "android" / "build.sh").read_text()
        self.assertIn('VERSION_NAME="0.3.6"', build)
        self.assertIn("VERSION_CODE=28", build)


if __name__ == "__main__":
    unittest.main()


class ForceTests(unittest.TestCase):
    FILMORA = InstalledApp(
        name="Wondershare Filmora", publisher="Wondershare",
        install_location=r"C:\Program Files\Wondershare\Filmora",
        uninstall_command=r'"C:\Program Files\Wondershare\Filmora\uninstall.exe"',
        registry_key=r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Filmora")

    def test_filmora_plan_lists_exactly(self):
        from pccleaner.uninstall import RunningPiece, build_force_plan
        pieces = [RunningPiece("service", "Filmora Service", 5, "", "Wondershare Filmora Service"),
                  RunningPiece("process", "Filmora.exe", 6, "")]
        startups = [
            {"hive": "HKCU", "key": r"Software\Microsoft\Windows\CurrentVersion\Run",
             "name": "Filmora", "value": r'"C:\Program Files\Wondershare\Filmora\Filmora.exe" --tray'},
            {"hive": "HKCU", "key": r"Software\Microsoft\Windows\CurrentVersion\Run",
             "name": "Other", "value": r"C:\Other\other.exe"}]
        plan = build_force_plan(self.FILMORA, pieces, startups,
                                exists=lambda p: True)
        self.assertTrue(plan.allowed)
        self.assertEqual(plan.quarantine_folders, [self.FILMORA.install_location])
        self.assertEqual(plan.registry_keys, [self.FILMORA.registry_key])
        self.assertEqual([e["name"] for e in plan.startup_entries], ["Filmora"])
        text = plan.confirm_text_bn()
        for needle in ("Filmora Service", "quarantine", "Registry",
                       "Restore Point", "backup"):
            self.assertIn(needle.lower(), text.lower())

    def test_blocklist(self):
        from pccleaner.uninstall import build_force_plan
        for app in (
                InstalledApp(name="WinCare Pro", install_location=r"C:\Program Files\WinCare Pro"),
                InstalledApp(name="Windows Thing", install_location=r"C:\Windows\System32\Thing"),
                InstalledApp(name="Microsoft Edge", install_location=r"C:\Program Files\Microsoft\Edge"),
                InstalledApp(name="NoFolder"),
                InstalledApp(name="Docs App", install_location=r"C:\Users\forka\Documents\App"),
                InstalledApp(name="Root", install_location="C:\\")):
            plan = build_force_plan(app, exists=lambda p: True)
            self.assertFalse(plan.allowed, app.name)
            self.assertTrue(plan.block_reason_bn)
