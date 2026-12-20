"""0.2.2 guaranteed-listening + UDP discovery tests.

User real test after the 0.2.1 update: phone said "PC unreachable:
failed to connect to /192.168.3.104 (port 8765)", Reconnecting
forever, pairing screen "could not reach PC". The upgrade killed
the old server/watchdog and nothing verified a new one was
listening: schtasks /run can succeed while the task does nothing
(stale instance, wrong principal/profile, stale exe path), the
installer helper can run under a different admin profile with no
desired_on state, a Private-only firewall rule blocks on
Public-classified home Wi-Fi, and an old-version zombie can hold
the port.

Fixes covered here: verify_listening (socket+identity+control+
version), ensure_remote_running fallback chain (task -> watchdog
-> server, zombie cleared), owner-pinned task command/principal,
installer helper never clobbering a good task from the wrong
profile, firewall refresh commands, UDP broadcast discovery.
"""
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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


class FakeProc:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class GuaranteedListeningTests(unittest.TestCase):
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

    # -------------------------------------------------- verify_listening
    def test_verify_dead_port(self):
        ok, detail = self.sp.verify_listening(free_port())
        self.assertFalse(ok)
        self.assertFalse(detail["tcp"])
        self.assertIn("no listening socket", detail["error"])

    def test_verify_foreign_service_on_port(self):
        srv = ThreadingHTTPServer(("127.0.0.1", 0),
                                  BaseHTTPRequestHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            ok, detail = self.sp.verify_listening(srv.server_address[1])
            self.assertFalse(ok)
            self.assertTrue(detail["tcp"])
        finally:
            srv.shutdown()

    def test_verify_real_server(self):
        from pccleaner.remote_server import RemoteServer
        port = free_port()
        server = RemoteServer(port=port)
        server.start()
        try:
            ok, detail = self.sp.verify_listening(port)
            self.assertTrue(ok, detail)
            from pccleaner import __version__
            self.assertEqual(detail["version"], __version__)
        finally:
            server.stop()

    # -------------------------------------------------- fallback chain
    def test_ensure_falls_back_when_task_produces_no_socket(self):
        """The 0.2.1 bug: task 'started', nothing listening.
        Fallback watchdog spawn must happen immediately."""
        port = free_port()
        spawns = []

        def fake_spawn(mode):
            spawns.append(mode)
            return 4242

        answers = iter([(False, {"tcp": False, "error": "dead"}),
                        (False, {"tcp": False, "error": "dead"}),
                        (True, {"tcp": True, "elevated": False})])
        with mock.patch.object(self.sp, "IS_WINDOWS", True), \
                mock.patch.object(self.sp, "ensure_elevated_watchdog",
                                  return_value="elevated"), \
                mock.patch.object(self.sp, "verify_listening",
                                  side_effect=lambda p: next(answers)), \
                mock.patch.object(self.sp, "wait_for_listening",
                                  side_effect=lambda p, t, **kw: next(answers)), \
                mock.patch.object(self.sp, "_spawn_detached",
                                  side_effect=fake_spawn):
            ok, how = self.sp.ensure_remote_running(
                port, elevated_wait_s=0.1, fallback_wait_s=0.1)
        self.assertTrue(ok)
        self.assertIn("fallback watchdog", how)
        self.assertIn("NOT elevated", how)
        self.assertEqual(spawns, ["--remote-watchdog"])

    def test_ensure_direct_server_last_resort(self):
        port = free_port()
        spawns = []
        seq = [(False, {"tcp": False, "error": "dead"})] * 2 + \
              [(True, {"tcp": True, "elevated": False})]
        answers = iter(seq)
        with mock.patch.object(self.sp, "IS_WINDOWS", False), \
                mock.patch.object(self.sp, "verify_listening",
                                  side_effect=lambda p: next(answers)), \
                mock.patch.object(self.sp, "wait_for_listening",
                                  side_effect=lambda p, t, **kw: next(answers)), \
                mock.patch.object(
                    self.sp, "_spawn_detached",
                    side_effect=lambda m: spawns.append(m) or 4242):
            ok, how = self.sp.ensure_remote_running(port)
        self.assertTrue(ok)
        self.assertEqual(how, "direct server")
        self.assertEqual(spawns, ["--remote-watchdog", "--remote-server"])

    def test_ensure_already_listening_no_spawn(self):
        with mock.patch.object(
                self.sp, "verify_listening",
                return_value=(True, {"tcp": True, "elevated": True})), \
                mock.patch.object(self.sp, "_spawn_detached") as spawn:
            ok, how = self.sp.ensure_remote_running(8765)
        self.assertTrue(ok)
        self.assertIn("already listening", how)
        spawn.assert_not_called()

    # -------------------------------------------------- owner pinning
    def test_task_command_pins_owner_data_dir(self):
        cmd = self.sp._self_command("--remote-watchdog",
                                    with_data_dir=True)
        self.assertTrue(any(a.startswith("--data-dir=")
                            for a in cmd), cmd)
        self.assertEqual(cmd[-1], "--remote-watchdog")

    def test_register_uses_owner_principal(self):
        self.sp.write_state(owner_user_id=r"DESKTOP-X\Forkan Mahmud",
                            desired_on=True, port=8765)
        calls = []

        def runner(cmd, **kw):
            calls.append(cmd)
            return FakeProc(0, "SUCCESS")

        ok, _ = self.sp.register_elevated_task(runner=runner)
        self.assertTrue(ok)
        xml_path = Path(calls[0][calls[0].index("/xml") + 1])
        xml = xml_path.read_text(encoding="utf-16")
        self.assertIn(r"DESKTOP-X\Forkan Mahmud", xml)
        self.assertIn("--data-dir=", xml)

    def test_installer_helper_keeps_task_from_wrong_profile(self):
        # No state in this (admin) profile + task exists: keep it.
        with mock.patch.object(self.sp, "task_exists",
                               return_value=True), \
                mock.patch.object(self.sp, "register_elevated_task") as reg, \
                mock.patch.object(self.sp, "run_elevated_task",
                                  return_value=(True, "started")) as run, \
                mock.patch.object(self.sp, "ensure_firewall_rules",
                                  return_value=True):
            self.assertEqual(
                self.sp.register_task_helper(if_wanted=True), 0)
            reg.assert_not_called()
            run.assert_called_once()

    # -------------------------------------------------- firewall / status
    def test_firewall_commands_refresh_tcp_udp_both_profiles(self):
        cmds = self.sp.firewall_commands(
            r"C:\Program Files\WinCare Pro\WinCare Pro.exe", 8765)
        self.assertEqual(cmds[0][3], "delete")
        adds = [c for c in cmds if c[3] == "add"]
        self.assertEqual(len(adds), 2)
        joined = [" ".join(c) for c in adds]
        self.assertTrue(any("protocol=TCP" in j for j in joined))
        self.assertTrue(any("protocol=UDP" in j for j in joined))
        for j in joined:
            self.assertIn("profile=private,public", j)
            self.assertIn("remoteip=localsubnet", j)
            self.assertIn("localport=8765", j)

    def test_parse_task_status(self):
        out = ("TaskName: \\WinCare Pro Mobile Control (Admin)\n"
               "Status: Ready\n"
               "Last Run Time: 19/12/2026 19:21:00\n"
               "Last Result: 267011\n"
               "Task To Run: C:\\WinCare Pro.exe --remote-watchdog\n")
        status = self.sp.parse_task_status(out)
        self.assertEqual(status["status"], "Ready")
        self.assertEqual(status["last_result"], "267011")
        self.assertIn("--remote-watchdog", status["task_to_run"])

    # -------------------------------------------------- UDP discovery
    def test_discovery_reply_roundtrip_and_rejects_foreign(self):
        from pccleaner.discovery import (discovery_reply,
                                         parse_discovery_reply)
        identity = {"server": "wincare", "version": "0.2.2",
                    "pc_id": "abc", "hostname": "PC",
                    "lan_ip": "192.168.3.104", "port": 8765}
        reply = parse_discovery_reply(discovery_reply(identity))
        self.assertEqual(reply["lan_ip"], "192.168.3.104")
        self.assertIsNone(parse_discovery_reply(b"hello"))
        self.assertIsNone(parse_discovery_reply(
            json.dumps({"magic": "WINCARE_HERE v1",
                        "server": "other"}).encode()))

    def test_discovery_responder_answers_broadcast_probe(self):
        from pccleaner.discovery import (DiscoveryResponder,
                                         discover_pc)
        port = free_port()
        responder = DiscoveryResponder(port, lambda: {
            "server": "wincare", "version": "0.2.2", "pc_id": "abc",
            "hostname": "PC", "lan_ip": "192.168.3.104",
            "port": port})
        self.assertTrue(responder.start())
        # Some CI sandboxes block UDP send entirely (EPERM); the
        # responder binding + reply format are covered above.
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.sendto(b"WINCARE_DISCOVER v1", ("127.0.0.1", port))
        except PermissionError:
            responder.stop()
            self.skipTest("UDP send blocked in this sandbox")
        finally:
            probe.close()
        try:
            found = discover_pc(port=port, timeout_s=2.0,
                                broadcast_addrs=("127.0.0.1",))
            self.assertIsNotNone(found)
            self.assertEqual(found["pc_id"], "abc")
        finally:
            responder.stop()

    # -------------------------------------------------- firewall status
    def _rule(self, proto, profiles="Private,Public",
              program=None, port="8765"):
        exe = program or self.sp._self_command("--remote-watchdog")[0]
        return (f"Rule Name: WinCare Pro Mobile Control\n"
                f"Enabled: Yes\nDirection: In\n"
                f"Profiles: {profiles}\nProtocol: {proto}\n"
                f"LocalPort: {port}\nRemoteIP: LocalSubnet\n"
                f"Action: Allow\nProgram: {exe}\n\n")

    def test_firewall_status_ok(self):
        out = self._rule("TCP") + self._rule("UDP")
        status = self.sp.firewall_status(
            8765, runner=lambda cmd, **kw: FakeProc(0, out))
        self.assertTrue(status["ok"], status)

    def test_firewall_status_private_only_is_problem(self):
        # Screenshot case: listening + Admin ON, phone unreachable
        # because home Wi-Fi is Public and rule is Private-only.
        out = self._rule("TCP", profiles="Private") + \
            self._rule("UDP", profiles="Private")
        status = self.sp.firewall_status(
            8765, runner=lambda cmd, **kw: FakeProc(0, out))
        self.assertFalse(status["ok"])
        self.assertTrue(any("Public" in p
                            for p in status["problems"]))

    def test_firewall_status_stale_exe_path_is_problem(self):
        out = self._rule("TCP", program=r"C:\Old\WinCare Pro.exe") + \
            self._rule("UDP", program=r"C:\Old\WinCare Pro.exe")
        status = self.sp.firewall_status(
            8765, runner=lambda cmd, **kw: FakeProc(0, out))
        self.assertFalse(status["ok"])
        self.assertTrue(any("current exe" in p
                            for p in status["problems"]))

    def test_firewall_status_no_rules(self):
        status = self.sp.firewall_status(
            8765, runner=lambda cmd, **kw: FakeProc(1, "", "No rules"))
        self.assertFalse(status["ok"])
        self.assertEqual(len(status["problems"]), 2)

    # ---------------------------------- state write crash (root cause)
    def test_atomic_write_survives_replace_permission_error(self):
        """Screenshot: WinError 5 on os.replace killed watchdog.
        Replace always denied -> direct-write fallback lands."""
        from pccleaner import storage
        target = Path(self._tmp.name) / "remote-state.json"
        target.write_text('{"old": true}', encoding="utf-8")
        with mock.patch.object(
                storage.os, "replace",
                side_effect=PermissionError(5, "Access is denied")):
            ok = storage.atomic_write_text(
                target, '{"desired_on": true}', retries=3)
        self.assertTrue(ok)
        self.assertEqual(json.loads(target.read_text())["desired_on"],
                         True)

    def test_atomic_write_retries_transient_replace_error(self):
        from pccleaner import storage
        target = Path(self._tmp.name) / "state.json"
        real_replace = os.replace
        calls = {"n": 0}

        def flaky(src, dst):
            calls["n"] += 1
            if calls["n"] < 3:
                raise PermissionError(5, "Access is denied")
            return real_replace(src, dst)

        with mock.patch.object(storage.os, "replace", side_effect=flaky):
            self.assertTrue(storage.atomic_write_text(
                target, '{"ok": 1}', retries=5))
        self.assertEqual(json.loads(target.read_text()), {"ok": 1})

    def test_write_state_never_raises_on_permission_error(self):
        with mock.patch.object(
                self.sp, "atomic_write_text", return_value=False):
            state = self.sp.write_state(desired_on=True, port=8765)
        self.assertTrue(state["desired_on"])

    def test_concurrent_state_writers_no_crash_valid_json(self):
        """GUI + watchdog + server hammering write_state at once
        (the exact elevated/user overlap): no exception, final
        file is valid JSON, desired_on survives."""
        import threading
        errors = []
        self.sp.write_state(desired_on=True, port=8765)

        def writer(n):
            try:
                for i in range(40):
                    self.sp.write_state(
                        **{f"writer_{n}": i,
                           "watchdog_seen_at": i})
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=writer, args=(n,))
                   for n in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=60)
        self.assertEqual(errors, [])
        state = self.sp.read_state()
        self.assertTrue(state["desired_on"])
        self.assertEqual(state["port"], 8765)
        for n in range(8):
            self.assertIn(f"writer_{n}", state)

    def test_version_is_023(self):
        from pccleaner import __version__
        self.assertEqual(__version__, "0.3.0")


if __name__ == "__main__":
    unittest.main()
