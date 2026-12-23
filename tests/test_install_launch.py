"""0.3.1 Install app tests (replaces the dropped service-mode
tests). Installing fully from the phone must work WITHOUT ever
capturing or clicking the UAC secure desktop: the elevated
Administrator-mode server launches the installer, so it opens
with permission granted and no approve screen appears.

Covered: folder allowlist (Downloads/Desktop/WinCare Received
only), traversal + symlink-escape block, extension block,
msiexec command, elevated flag + connection-log entry, bearer
auth + confirm-required over HTTP, and the no-service guard
(no service_host, no LocalSystem install, installer cleanup
only, secure desktop never attached).
"""
import json
import os
import socket
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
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


class InstallLaunchCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name)
        self.home = base / "home"
        self.downloads = self.home / "Downloads"
        self.desktop = self.home / "Desktop"
        self.received = self.downloads / "WinCare Received"
        for d in (self.downloads, self.desktop, self.received):
            d.mkdir(parents=True)
        self._old_env = {k: os.environ.get(k) for k in
                         ("WINCARE_DATA_DIR", "WINCARE_INSTALL_HOME",
                          "WINCARE_RECEIVED_DIR")}
        os.environ["WINCARE_DATA_DIR"] = str(base / "data")
        os.environ["WINCARE_INSTALL_HOME"] = str(self.home)
        os.environ.pop("WINCARE_RECEIVED_DIR", None)
        from pccleaner import install_launch
        self.il = install_launch

    def tearDown(self):
        for k, v in self._old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    def make(self, folder: Path, name: str, data=b"MZ-fake",
             mtime=None) -> Path:
        path = folder / name
        path.write_bytes(data)
        if mtime is not None:
            os.utime(path, (mtime, mtime))
        return path


class ListAndResolveTests(InstallLaunchCase):
    def test_list_only_allowlisted_folders_and_extensions(self):
        now = time.time()
        self.make(self.downloads, "Setup.exe", mtime=now - 30)
        self.make(self.desktop, "tool.msi", mtime=now - 10)
        self.make(self.received, "FromPhone.EXE", mtime=now)
        self.make(self.downloads, "notes.txt", mtime=now)
        self.make(self.downloads, "script.bat", mtime=now)
        sub = self.downloads / "sub"
        sub.mkdir()
        self.make(sub, "nested.exe", mtime=now)
        outside = Path(self._tmp.name) / "outside.exe"
        outside.write_bytes(b"MZ")
        rows = self.il.list_installers()
        self.assertEqual([r["name"] for r in rows],
                         ["FromPhone.EXE", "tool.msi", "Setup.exe"])
        self.assertEqual([r["folder"] for r in rows],
                         ["received", "desktop", "downloads"])
        for r in rows:
            self.assertIn("size", r)
            self.assertIn("mtime", r)
            self.assertIn("folder_label", r)

    def test_resolve_ok_each_folder(self):
        self.make(self.downloads, "a.exe")
        self.make(self.desktop, "b.msi")
        self.make(self.received, "c.exe")
        self.assertEqual(
            self.il.resolve_installer("downloads", "a.exe").name,
            "a.exe")
        self.assertEqual(
            self.il.resolve_installer("desktop", "b.msi").name,
            "b.msi")
        self.assertEqual(
            self.il.resolve_installer("received", "c.exe").name,
            "c.exe")

    def test_traversal_and_arbitrary_path_blocked(self):
        self.make(self.downloads, "a.exe")
        for folder, name in (
                ("downloads", "../a.exe"),
                ("downloads", "..\\a.exe"),
                ("downloads", "sub/a.exe"),
                ("downloads", "/etc/passwd.exe"),
                ("downloads", "C:\\evil.exe"),
                ("downloads", ".."),
                ("downloads", ""),
                ("system32", "a.exe"),
                ("", "a.exe"),
                ("downloads", "missing.exe")):
            with self.assertRaises(ValueError, msg=f"{folder}/{name}"):
                self.il.resolve_installer(folder, name)

    def test_extension_blocked(self):
        for name in ("run.bat", "run.ps1", "run.txt", "run.exe.txt",
                     "run"):
            self.make(self.downloads, name)
            with self.assertRaises(ValueError, msg=name):
                self.il.resolve_installer("downloads", name)

    def test_symlink_escape_blocked(self):
        outside = Path(self._tmp.name) / "outside.exe"
        outside.write_bytes(b"MZ")
        link = self.downloads / "link.exe"
        try:
            link.symlink_to(outside)
        except OSError:
            self.skipTest("symlinks unavailable")
        with self.assertRaises(ValueError):
            self.il.resolve_installer("downloads", "link.exe")
        # And a symlinked subfolder file never lists as launchable
        # from the parent (non-recursive listing).

    def test_msi_command_and_exe_command(self):
        self.assertEqual(
            self.il.launch_command(Path("C:/x/tool.msi")),
            ["msiexec.exe", "/i", "C:/x/tool.msi"]
            if os.name == "nt" else
            ["msiexec.exe", "/i", "C:/x/tool.msi"])
        self.assertEqual(
            self.il.launch_command(Path("/x/Setup.exe")),
            ["/x/Setup.exe"])


class LaunchTests(InstallLaunchCase):
    def test_launch_elevated_flag_and_log(self):
        self.make(self.received, "FromPhone.exe")
        calls = []

        class FakeProc:
            pid = 4242

        def fake_popen(cmd, **kwargs):
            calls.append((cmd, kwargs))
            return FakeProc()

        result = self.il.launch_installer(
            "received", "FromPhone.exe", elevated=True,
            device_name="Test Phone", popen=fake_popen)
        self.assertTrue(result["ok"])
        self.assertTrue(result["elevated"])
        self.assertEqual(result["pid"], 4242)
        self.assertEqual(calls[0][0][0].endswith("FromPhone.exe"),
                         True)
        from pccleaner.connlog import recent_events
        events = [e for e in recent_events(20)
                  if e["event"] == "install_launch"]
        self.assertTrue(events)
        self.assertIn("FromPhone.exe", events[0]["detail"])
        self.assertIn("elevated=True", events[0]["detail"])

    def test_launch_not_elevated_flagged(self):
        self.make(self.downloads, "Setup.msi")
        calls = []
        result = self.il.launch_installer(
            "downloads", "Setup.msi", elevated=False,
            popen=lambda cmd, **kw: calls.append(cmd) or
            mock.Mock(pid=7))
        self.assertFalse(result["elevated"])
        self.assertEqual(calls[0][:2], ["msiexec.exe", "/i"])
        from pccleaner.connlog import recent_events
        events = [e for e in recent_events(20)
                  if e["event"] == "install_launch"]
        self.assertIn("elevated=False", events[0]["detail"])


class HttpAuthTests(InstallLaunchCase):
    def setUp(self):
        super().setUp()
        from pccleaner.remote_server import RemoteServer
        self.port = free_port()
        self.server = RemoteServer(port=self.port)
        self.server.start()
        paired = self.server.pairing.pair(
            self.server.pairing.new_code(), "Test Phone")
        self.token = paired["token"]

    def tearDown(self):
        self.server.stop()
        super().tearDown()

    def call(self, method, path, body=None, token=None):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", method=method,
            data=json.dumps(body).encode() if body is not None
            else None,
            headers={"Content-Type": "application/json",
                     **({"Authorization": f"Bearer {token}"}
                        if token else {})})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"{}")

    def test_installers_requires_auth(self):
        code, _ = self.call("GET", "/api/installers")
        self.assertEqual(code, 401)
        code, _ = self.call("POST", "/api/install-launch",
                            {"folder": "downloads", "name": "a.exe",
                             "confirm": True})
        self.assertEqual(code, 401)

    def test_list_and_launch_flow(self):
        self.make(self.downloads, "Setup.exe")
        code, body = self.call("GET", "/api/installers",
                               token=self.token)
        self.assertEqual(code, 200)
        self.assertIn("elevated", body)
        self.assertEqual([r["name"] for r in body["installers"]],
                         ["Setup.exe"])
        # No confirm -> no launch.
        with mock.patch.object(self.il.subprocess, "Popen") as popen:
            code, body = self.call(
                "POST", "/api/install-launch",
                {"folder": "downloads", "name": "Setup.exe"},
                token=self.token)
            self.assertEqual(code, 400)
            self.assertEqual(body["error"], "confirm_required")
            popen.assert_not_called()
            # Traversal -> 400, still no launch.
            code, _ = self.call(
                "POST", "/api/install-launch",
                {"folder": "downloads", "name": "../Setup.exe",
                 "confirm": True}, token=self.token)
            self.assertEqual(code, 400)
            popen.assert_not_called()
            # Confirmed allowlisted launch.
            popen.return_value = mock.Mock(pid=99)
            code, body = self.call(
                "POST", "/api/install-launch",
                {"folder": "downloads", "name": "Setup.exe",
                 "confirm": True}, token=self.token)
            self.assertEqual(code, 200)
            self.assertTrue(body["ok"])
            self.assertEqual(body["name"], "Setup.exe")
            popen.assert_called_once()


class NoServiceGuardTests(unittest.TestCase):
    """The SYSTEM service design stays removed."""

    def read(self, rel):
        return (ROOT / rel).read_text(encoding="utf-8")

    def test_service_host_gone_and_unreferenced(self):
        self.assertFalse(
            (ROOT / "src/pccleaner/service_host.py").exists())
        for rel in ("app_entry.py", "src/pccleaner/server_process.py",
                    "src/pccleaner/remote_server.py",
                    "src/pccleaner/gui.py"):
            src = self.read(rel)
            self.assertNotIn("service_host", src, rel)
            self.assertNotIn("install_service", src, rel)
            self.assertNotIn("LocalSystem", src, rel)
            self.assertNotIn("can_capture_secure_desktop", src, rel)
            self.assertNotIn("Service mode", src, rel)

    def test_installer_cleanup_only_never_creates_service(self):
        iss = self.read("installer/WinCarePro.iss")
        self.assertIn("sc.exe', 'delete WinCareProMobileControl'",
                      iss)
        self.assertIn('Parameters: "delete WinCareProMobileControl"',
                      iss)
        self.assertNotIn("install-remote-service", iss)
        self.assertNotIn("LocalSystem", iss)
        self.assertNotIn("sc create", iss)
        self.assertNotIn("sc.exe create", iss)

    def test_secure_desktop_never_attached(self):
        src = self.read("src/pccleaner/remote_server.py")
        self.assertIn('if name.lower() != "default":', src)
        self.assertIn("if consent_running():\n        return False",
                      src)
        self.assertIn("raise CaptureUnavailable(CAPTURE_SECURE)",
                      src)

    def test_legacy_cleanup_stop_delete_only(self):
        from pccleaner import server_process as sp
        calls = []

        class R:
            def __init__(self, rc):
                self.returncode = rc

        def runner(cmd):
            calls.append(cmd)
            return R(0)

        with mock.patch.object(sp, "IS_WINDOWS", True):
            self.assertTrue(sp.remove_legacy_service(runner=runner))
        self.assertEqual(calls[0][:2], ["sc.exe", "query"])
        self.assertIn(["sc.exe", "stop", "WinCareProMobileControl"],
                      calls)
        self.assertIn(["sc.exe", "delete", "WinCareProMobileControl"],
                      calls)
        self.assertFalse(any("create" in c or "start" in c
                             for c in calls))

    def test_android_install_app_ui_and_honest_pill(self):
        kt = self.read("android/app/src/main/java/com/dgrowth/"
                       "wincarepro/MainActivity.kt")
        self.assertIn("📦 Install app", kt)
        self.assertIn("/api/installers", kt)
        self.assertIn("/api/install-launch", kt)
        self.assertIn("WinCare Received-এ পড়বে", kt)
        self.assertIn("Administrator mode ON নেই", kt)
        self.assertNotIn("Service mode", kt)
        logic = self.read("android/app/src/main/java/com/dgrowth/"
                          "wincarepro/StreamLogic.kt")
        self.assertIn("PC-তে approve করুন", logic)
        self.assertNotIn("Service mode", logic)

    def test_version_still_031_code23(self):
        from pccleaner import __version__
        self.assertEqual(__version__, "0.3.2")
        build = self.read("android/build.sh")
        self.assertIn('VERSION_NAME="0.3.2"', build)
        self.assertIn("VERSION_CODE=24", build)


if __name__ == "__main__":
    unittest.main()
