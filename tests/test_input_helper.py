"""0.3.6: SendInput ERROR_ACCESS_DENIED from the elevated server.

Real log 2026-12-26: self=high/12288, fg=chrome medium/8192,
every click/scroll batch sent 0/2 win_error=5, cursor moved by
SetCursorPos fallback. Fix layers: desktop-name audit (no
needless SetThreadDesktop), fresh-thread injection, then a
medium-integrity helper (explorer token, pipes only). Log must
prove which path worked.
"""
import io
import json
import pathlib
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
SERVER = (ROOT / "src/pccleaner/remote_server.py").read_text(
    encoding="utf-8")
HELPER = (ROOT / "src/pccleaner/input_helper.py").read_text(
    encoding="utf-8")


def bare_injector():
    from pccleaner.remote_server import InputInjector
    inj = InputInjector.__new__(InputInjector)
    inj.available = True
    inj.force_local = False
    inj._helper = None
    inj._preferred_path = None
    inj.last_win_error = 5
    inj.foreground_info = lambda: {
        "self_integrity_rid": 12288, "integrity_rid": 8192}
    return inj


class PathSelectionTest(unittest.TestCase):
    def test_version_036(self):
        from pccleaner import __version__
        self.assertEqual(__version__, "0.3.6")
        build = (ROOT / "android/build.sh").read_text(encoding="utf-8")
        self.assertIn('VERSION_NAME="0.3.6"', build)
        self.assertIn("VERSION_CODE=28", build)

    def test_medium_foreground_layered_order(self):
        from pccleaner.input_helper import choose_input_paths
        self.assertEqual(choose_input_paths(12288, 8192),
                         ["direct", "fresh", "helper"])

    def test_preferred_helper_goes_first(self):
        from pccleaner.input_helper import choose_input_paths
        self.assertEqual(
            choose_input_paths(12288, 8192, preferred="helper"),
            ["helper", "direct", "fresh"])

    def test_elevated_foreground_direct_only(self):
        from pccleaner.input_helper import choose_input_paths
        self.assertEqual(choose_input_paths(12288, 12288), ["direct"])


class FallbackOrderTest(unittest.TestCase):
    def test_denied_direct_and_fresh_fall_to_helper(self):
        from pccleaner.remote_server import InputBlocked
        inj = bare_injector()
        calls = []

        def denied(cmd):
            calls.append("local")
            raise InputBlocked("send_input_failed", "denied",
                               win_error=5)
        inj._execute_local = denied
        inj._execute_fresh = lambda cmd: (_ for _ in ()).throw(
            InputBlocked("send_input_failed", "denied", win_error=5))
        inj._execute_helper = lambda cmd: {"ok": True}
        with mock.patch("pccleaner.remote_server.IS_WINDOWS", True), \
                mock.patch("pccleaner.remote_server.log_event") as log:
            result = inj.click(0.5, 0.5)
        self.assertEqual(result["path"], "helper")
        self.assertEqual(inj._preferred_path, "helper")
        paths = [c[0][1] for c in log.call_args_list
                 if c[0][0] == "input_path"]
        self.assertEqual(len(paths), 3)
        self.assertIn("path=helper result=ok", paths[-1])
        self.assertIn("win_error=5", paths[0])

    def test_secure_desktop_never_retried(self):
        from pccleaner.remote_server import InputBlocked
        inj = bare_injector()
        inj._execute_local = lambda cmd: (_ for _ in ()).throw(
            InputBlocked("secure_desktop", "uac"))
        inj._execute_helper = lambda cmd: self.fail("helper used")
        with mock.patch("pccleaner.remote_server.IS_WINDOWS", True), \
                mock.patch("pccleaner.remote_server.log_event"):
            with self.assertRaises(InputBlocked):
                inj.click(0.5, 0.5)

    def test_keyboard_uses_same_dispatch(self):
        inj = bare_injector()
        seen = []
        inj._execute_local = lambda cmd: seen.append(cmd) or {"ok": True}
        with mock.patch("pccleaner.remote_server.IS_WINDOWS", True), \
                mock.patch("pccleaner.remote_server.log_event"):
            inj.press("ctrl+c")
            inj.type_text("hi")
        self.assertEqual([c["op"] for c in seen], ["press", "type"])


class HelperProtocolTest(unittest.TestCase):
    def _helper_with_fake(self, replies):
        from pccleaner.input_helper import MediumInputHelper
        out = io.StringIO("".join(json.dumps(r) + "\n" for r in replies))
        written = io.StringIO()

        class FakeStdin(io.StringIO):
            def write(self, s):
                written.write(s)
                return super().write(s)
        stdin = FakeStdin()
        proc = mock.Mock()
        proc.poll.return_value = None
        helper = MediumInputHelper(
            spawn=lambda: (proc, stdin, out))
        return helper, written

    def test_ping_then_input_roundtrip(self):
        helper, written = self._helper_with_fake([
            {"id": 1, "ok": True, "pid": 42, "integrity_rid": 8192},
            {"id": 2, "ok": True, "result": {"ok": True, "px": 1}},
        ])
        with mock.patch("pccleaner.input_helper.log_event"):
            result = helper.execute({"op": "click", "fx": 0.5})
        self.assertEqual(result["px"], 1)
        self.assertEqual(helper.integrity_rid, 8192)
        sent = [json.loads(x) for x in written.getvalue().splitlines()]
        self.assertEqual(sent[0]["cmd"], "ping")
        self.assertEqual(sent[1]["command"]["op"], "click")

    def test_helper_error_carries_win_error(self):
        from pccleaner.input_helper import HelperError
        helper, _ = self._helper_with_fake([
            {"id": 1, "ok": True, "pid": 42, "integrity_rid": 8192},
            {"id": 2, "ok": False, "detail": "denied", "win_error": 5},
        ])
        with mock.patch("pccleaner.input_helper.log_event"):
            with self.assertRaises(HelperError) as ctx:
                helper.execute({"op": "scroll", "delta": 120})
        self.assertEqual(ctx.exception.win_error, 5)

    def test_explorer_token_spawn_wiring(self):
        self.assertIn("CreateProcessWithTokenW", HELPER)
        self.assertIn("explorer.exe", HELPER)
        self.assertIn("--input-helper", HELPER)
        self.assertIn("run_input_helper", SERVER)
        entry = (ROOT / "app_entry.py").read_text(encoding="utf-8")
        self.assertIn('"--input-helper"', entry)


class DesktopAuditTest(unittest.TestCase):
    def test_attach_only_on_name_mismatch(self):
        self.assertIn("already_default", SERVER)
        self.assertIn("thread_desktop", SERVER)
        self.assertIn("refused_non_default", SERVER)
        # Handle comparison (the old always-attach bug) is gone.
        self.assertNotIn("if cur == hdesk", SERVER)


if __name__ == "__main__":
    unittest.main()
