"""Medium-integrity input helper (0.3.6).

Real log 2026-12-26: the elevated (High) server's SendInput was
refused with ERROR_ACCESS_DENIED (5) into medium Chrome on every
click/scroll, while SetCursorPos worked. Layered fallback: direct
-> fresh thread -> this helper, a copy of the same exe running at
the logged-on user's medium integrity (explorer.exe token), fed
JSON-line commands over anonymous pipes. No network, no listening
socket; the helper dies with its stdin pipe.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading

from .connlog import log_event
from .windows_api import IS_WINDOWS

try:
    import psutil  # type: ignore
except Exception:  # pragma: no cover
    psutil = None

INTEGRITY_MEDIUM = 0x2000
INTEGRITY_HIGH = 0x3000


def choose_input_paths(self_rid, foreground_rid, preferred=None):
    """Ordered injection paths for one command.

    Elevated foreground: only the elevated direct path can reach
    it. Medium foreground from a High server: direct first (works
    on most PCs), then a fresh thread (inherits the process
    Default desktop), then the medium helper. Once a fallback has
    proven itself (`preferred`), it goes first so every tap does
    not re-pay two denied attempts.
    """
    if foreground_rid is not None and self_rid is not None \
            and int(foreground_rid) >= INTEGRITY_HIGH:
        return ["direct"]
    paths = ["direct", "fresh", "helper"]
    if preferred in paths:
        paths.remove(preferred)
        paths.insert(0, preferred)
    return paths


def helper_command():
    """Command line for a same-exe --input-helper process."""
    if getattr(sys, "frozen", False):
        return [sys.executable, "--input-helper"]
    entry = os.path.join(os.path.dirname(os.path.dirname(
        os.path.dirname(os.path.abspath(__file__)))), "app_entry.py")
    if os.path.isfile(entry):
        return [sys.executable, entry, "--input-helper"]
    return [sys.executable, "-m", "pccleaner.remote_server",
            "--input-helper"]


class HelperError(Exception):
    def __init__(self, detail, win_error=0):
        super().__init__(detail)
        self.detail = detail
        self.win_error = win_error


class MediumInputHelper:
    """Reusable medium-integrity helper over anonymous pipes."""

    def __init__(self, spawn=None):
        self._spawn = spawn  # test seam
        self._proc = None        # subprocess.Popen (plain spawn)
        self._handle = None      # PROCESS_INFORMATION handle
        self._stdin = None
        self._stdout = None
        self._lock = threading.Lock()
        self._seq = 0
        self.pid = None
        self.integrity_rid = None

    # -- lifecycle -------------------------------------------------
    def _alive(self):
        if self._stdin is None:
            return False
        if self._proc is not None:
            return self._proc.poll() is None
        if self._handle is not None and IS_WINDOWS:
            import ctypes
            code = ctypes.c_ulong(0)
            ok = ctypes.windll.kernel32.GetExitCodeProcess(
                self._handle, ctypes.byref(code))
            return bool(ok) and code.value == 259  # STILL_ACTIVE
        return False

    def close(self):
        with self._lock:
            self._close_locked()

    def _close_locked(self):
        try:
            if self._stdin is not None:
                try:
                    self._stdin.write(
                        json.dumps({"cmd": "quit"}) + "\n")
                    self._stdin.flush()
                except Exception:
                    pass
        finally:
            for f in (self._stdin, self._stdout):
                try:
                    if f is not None:
                        f.close()
                except Exception:
                    pass
            if self._proc is not None:
                try:
                    self._proc.wait(timeout=2)
                except Exception:
                    try:
                        self._proc.kill()
                    except Exception:
                        pass
            if self._handle is not None and IS_WINDOWS:
                import ctypes
                ctypes.windll.kernel32.CloseHandle(self._handle)
            self._proc = self._handle = None
            self._stdin = self._stdout = None
            self.pid = None

    def _ensure(self):
        if self._alive():
            return
        self._close_locked()
        if self._spawn is not None:
            self._proc, self._stdin, self._stdout = self._spawn()
        elif IS_WINDOWS:
            try:
                self._spawn_explorer_token()
            except HelperError:
                raise
            except Exception as exc:
                raise HelperError(f"helper spawn: {exc}")
        else:
            raise HelperError("helper is Windows-only")
        # Prove the pipe + learn the helper's integrity.
        resp = self._roundtrip({"cmd": "ping"}, timeout_note="ping")
        self.pid = resp.get("pid")
        self.integrity_rid = resp.get("integrity_rid")
        log_event("input_helper",
                  f"started pid={self.pid} "
                  f"integrity_rid={self.integrity_rid}")

    def _spawn_plain(self):
        proc = subprocess.Popen(
            helper_command(), stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, encoding="utf-8", bufsize=1,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        self._proc, self._stdin, self._stdout = \
            proc, proc.stdin, proc.stdout

    def _explorer_pid(self):
        if psutil is None:
            raise HelperError("psutil unavailable for explorer lookup")
        import ctypes
        from ctypes import wintypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        mine = wintypes.DWORD(0)
        kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(mine))
        for proc in psutil.process_iter(["name", "pid"]):
            try:
                if (proc.info.get("name") or "").lower() != "explorer.exe":
                    continue
                sess = wintypes.DWORD(0)
                if kernel32.ProcessIdToSessionId(
                        int(proc.info["pid"]), ctypes.byref(sess)) \
                        and sess.value == mine.value:
                    return int(proc.info["pid"])
            except Exception:
                continue
        raise HelperError("explorer.exe not found in this session")

    def _spawn_explorer_token(self):
        """CreateProcessWithTokenW using explorer's medium token.

        The elevated server cannot simply Popen a medium child
        (children inherit High), so duplicate explorer's primary
        token. Pipes only; CREATE_NO_WINDOW; same exe/helper mode.
        """
        import ctypes
        from ctypes import wintypes
        import msvcrt

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        HANDLE = wintypes.HANDLE
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL,
                                         wintypes.DWORD]
        kernel32.OpenProcess.restype = HANDLE
        kernel32.CloseHandle.argtypes = [HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        advapi32.OpenProcessToken.argtypes = [
            HANDLE, wintypes.DWORD, ctypes.POINTER(HANDLE)]
        advapi32.OpenProcessToken.restype = wintypes.BOOL
        advapi32.DuplicateTokenEx.argtypes = [
            HANDLE, wintypes.DWORD, ctypes.c_void_p, ctypes.c_int,
            ctypes.c_int, ctypes.POINTER(HANDLE)]
        advapi32.DuplicateTokenEx.restype = wintypes.BOOL

        class SECURITY_ATTRIBUTES(ctypes.Structure):
            _fields_ = [("nLength", wintypes.DWORD),
                        ("lpSecurityDescriptor", ctypes.c_void_p),
                        ("bInheritHandle", wintypes.BOOL)]

        class STARTUPINFOW(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD),
                        ("lpReserved", wintypes.LPWSTR),
                        ("lpDesktop", wintypes.LPWSTR),
                        ("lpTitle", wintypes.LPWSTR),
                        ("dwX", wintypes.DWORD), ("dwY", wintypes.DWORD),
                        ("dwXSize", wintypes.DWORD),
                        ("dwYSize", wintypes.DWORD),
                        ("dwXCountChars", wintypes.DWORD),
                        ("dwYCountChars", wintypes.DWORD),
                        ("dwFillAttribute", wintypes.DWORD),
                        ("dwFlags", wintypes.DWORD),
                        ("wShowWindow", wintypes.WORD),
                        ("cbReserved2", wintypes.WORD),
                        ("lpReserved2", ctypes.c_void_p),
                        ("hStdInput", HANDLE),
                        ("hStdOutput", HANDLE),
                        ("hStdError", HANDLE)]

        class PROCESS_INFORMATION(ctypes.Structure):
            _fields_ = [("hProcess", HANDLE), ("hThread", HANDLE),
                        ("dwProcessId", wintypes.DWORD),
                        ("dwThreadId", wintypes.DWORD)]

        advapi32.CreateProcessWithTokenW.argtypes = [
            HANDLE, wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPWSTR,
            wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
            ctypes.POINTER(STARTUPINFOW),
            ctypes.POINTER(PROCESS_INFORMATION)]
        advapi32.CreateProcessWithTokenW.restype = wintypes.BOOL
        kernel32.CreatePipe.argtypes = [ctypes.POINTER(HANDLE),
                                        ctypes.POINTER(HANDLE),
                                        ctypes.POINTER(SECURITY_ATTRIBUTES),
                                        wintypes.DWORD]
        kernel32.CreatePipe.restype = wintypes.BOOL
        kernel32.SetHandleInformation.argtypes = [HANDLE, wintypes.DWORD,
                                                  wintypes.DWORD]
        kernel32.SetHandleInformation.restype = wintypes.BOOL

        def fail(what):
            err = ctypes.get_last_error()
            raise HelperError(f"{what} win_error={err}", err)

        explorer = kernel32.OpenProcess(0x0400, False,
                                        self._explorer_pid())
        if not explorer:
            fail("OpenProcess(explorer)")
        token = HANDLE()
        dup = HANDLE()
        handles = []
        try:
            # TOKEN_DUPLICATE|TOKEN_QUERY|TOKEN_ASSIGN_PRIMARY
            if not advapi32.OpenProcessToken(explorer, 0x0002 | 0x0008
                                             | 0x0001,
                                             ctypes.byref(token)):
                fail("OpenProcessToken(explorer)")
            # SecurityImpersonation=2, TokenPrimary=1
            if not advapi32.DuplicateTokenEx(
                    token, 0x01FF, None, 2, 1, ctypes.byref(dup)):
                fail("DuplicateTokenEx")
            sa = SECURITY_ATTRIBUTES()
            sa.nLength = ctypes.sizeof(sa)
            sa.bInheritHandle = True
            in_r, in_w = HANDLE(), HANDLE()
            out_r, out_w = HANDLE(), HANDLE()
            if not kernel32.CreatePipe(ctypes.byref(in_r),
                                       ctypes.byref(in_w),
                                       ctypes.byref(sa), 0):
                fail("CreatePipe(stdin)")
            if not kernel32.CreatePipe(ctypes.byref(out_r),
                                       ctypes.byref(out_w),
                                       ctypes.byref(sa), 0):
                fail("CreatePipe(stdout)")
            handles = [in_r, in_w, out_r, out_w]
            # Parent ends must not leak into the child.
            kernel32.SetHandleInformation(in_w, 1, 0)
            kernel32.SetHandleInformation(out_r, 1, 0)
            si = STARTUPINFOW()
            si.cb = ctypes.sizeof(si)
            si.dwFlags = 0x00000100  # STARTF_USESTDHANDLES
            si.hStdInput = in_r
            si.hStdOutput = out_w
            si.hStdError = out_w
            pi = PROCESS_INFORMATION()
            cmd = subprocess.list2cmdline(helper_command())
            # LOGON_WITH_PROFILE=1, CREATE_NO_WINDOW=0x08000000
            if not advapi32.CreateProcessWithTokenW(
                    dup, 1, None, ctypes.create_unicode_buffer(cmd),
                    0x08000000, None, None, ctypes.byref(si),
                    ctypes.byref(pi)):
                fail("CreateProcessWithTokenW")
            kernel32.CloseHandle(pi.hThread)
            kernel32.CloseHandle(in_r)
            kernel32.CloseHandle(out_w)
            handles = [in_w, out_r]
            self._handle = pi.hProcess
            self.pid = int(pi.dwProcessId)
            self._stdin = os.fdopen(
                msvcrt.open_osfhandle(in_w.value, os.O_WRONLY),
                "w", encoding="utf-8", buffering=1)
            self._stdout = os.fdopen(
                msvcrt.open_osfhandle(out_r.value, os.O_RDONLY),
                "r", encoding="utf-8", buffering=1)
            handles = []
        finally:
            for h in handles:
                if h:
                    kernel32.CloseHandle(h)
            if dup:
                kernel32.CloseHandle(dup)
            if token:
                kernel32.CloseHandle(token)
            kernel32.CloseHandle(explorer)

    # -- protocol --------------------------------------------------
    def _roundtrip(self, payload, timeout_note=""):
        self._seq += 1
        payload = dict(payload, id=self._seq)
        try:
            self._stdin.write(json.dumps(payload) + "\n")
            self._stdin.flush()
            line = self._stdout.readline()
        except Exception as exc:
            raise HelperError(f"helper pipe {timeout_note}: {exc}")
        if not line:
            raise HelperError("helper pipe closed (helper died?)")
        try:
            resp = json.loads(line)
        except Exception:
            raise HelperError(f"helper bad reply: {line[:120]!r}")
        if resp.get("id") != payload["id"]:
            raise HelperError("helper reply id mismatch")
        return resp

    def execute(self, command: dict) -> dict:
        """Run one input command; returns result dict or raises
        HelperError carrying the helper-side win_error."""
        with self._lock:
            last = None
            for attempt in (1, 2):  # restart once on a dead helper
                try:
                    self._ensure()
                    resp = self._roundtrip({"cmd": "input",
                                            "command": command})
                    break
                except HelperError as exc:
                    last = exc
                    self._close_locked()
                    if attempt == 2:
                        raise
            if resp.get("ok"):
                return resp.get("result") or {"ok": True}
            raise HelperError(resp.get("detail") or "helper input failed",
                              int(resp.get("win_error") or 0))
