"""Secure LAN mobile-remote server (rebuilt from the original server.py).

Security model:
- Server only runs when the user turns Mobile Control ON in the GUI.
- Pairing: 6-digit one-time code shown on the PC (5 min, 5 attempts).
- Per-device bearer token; only its SHA-256 hash is stored; revocable;
  90-day expiry. No password, no public tunnel, no link file.
- LAN only by design: the installer adds a Private-profile, LocalSubnet
  firewall rule. Transport is HTTP on the home LAN in v0.1 — pairing
  tokens are random and revocable; TLS is a documented v0.2 item.

Endpoints (Android app contract):
  POST /api/pair {code, device_name} -> {token, device_id}
  Bearer auth for everything else:
  GET  /screen.jpg?w=&q=&since=<seq>&lag=<ms>  (304 when unchanged;
       X-Frame-Seq / X-Frame-Ts / X-Frame-Age-Ms / X-Capture-State
       headers; served from the capture thread's latest frame, never
       captured on request; 503 {error: screen_busy, reason} when the
       screen temporarily cannot be captured — UAC secure desktop,
       PC busy installing — so the phone waits patiently instead of
       showing a frozen "Reconnecting…")
  GET  /api/health   (independent of capture: PC alive? capture state?)
  GET  /api/status   GET /api/apps
  GET  /api/launchers
  POST /api/click /api/move /api/moveto /api/mouse /api/scroll
       /api/key /api/type /api/power /api/launch /api/close
  File transfer (raw binary, 1 MiB streaming, paired devices only):
  GET  /api/installers                     recent .exe/.msi in Downloads/Desktop/WinCare Received
  POST /api/install-launch {folder, name, confirm}  launch one (elevated server = no UAC screen)
  POST /api/files/upload?name=<filename>   body = file bytes -> Downloads/WinCare Received
  GET  /api/files/pending                  files queued PC -> this phone
  GET  /api/files/download/<id>            stream one queued file (then dequeued)
"""
from __future__ import annotations

import io
import json
import queue
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlparse

from . import __version__
from . import file_transfer as ft
from .connlog import log_event, recent_events
from .discovery import DiscoveryResponder
from .input_helper import HelperError, MediumInputHelper, choose_input_paths
from .pairing import PairingManager
from .storage import log_activity, pc_id
from .windows_api import IS_WINDOWS, close_process, system_info, top_processes

try:
    import psutil  # type: ignore
except Exception:  # pragma: no cover
    psutil = None


def lan_ip() -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("10.255.255.255", 1))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


# ------------------------------------------------------------- input (Windows)
class InputBlocked(Exception):
    """Input could not be injected; `reason` is a stable code.

    The big one after installing an app (0.2.0 diagnosis): the
    installer / newly installed app runs ELEVATED (administrator),
    and Windows UIPI silently blocks a non-elevated program's
    SendInput/SetCursorPos into it. The tap reached the PC, the API
    answered ok, and nothing happened — "touch not working" with no
    error anywhere. Now every injection checks its result and the
    foreground window's elevation, and the phone is told plainly.
    """

    def __init__(self, reason: str, detail: str = "",
                 foreground: dict | None = None, win_error: int = 0,
                 retry_safe: bool = True):
        super().__init__(detail or reason)
        self.reason = reason
        self.detail = detail
        self.foreground = foreground or {}
        self.win_error = int(win_error or 0)
        self.retry_safe = retry_safe


# Windows mandatory integrity RIDs (last sub-authority of the
# TokenIntegrityLevel SID). UIPI blocks input only when the target
# window's integrity is HIGHER than the sender's — equal levels
# (Explorer Medium vs a Medium server, or an installer High vs a
# High Administrator-mode server) must be allowed. The old check
# compared only TokenElevation booleans and, worse, the phone
# showed the Administrator toast for ANY input_blocked reason
# (SendInput/SetCursorPos failure, timeout, queue full), so an
# ordinary busy-PC failure in front of Explorer looked like an
# elevation block (0.2.4 real test, 2026-12-19).
INTEGRITY_RIDS = {
    0x0000: "untrusted", 0x1000: "low", 0x2000: "medium",
    0x2100: "medium_plus", 0x3000: "high", 0x4000: "system",
    0x5000: "protected",
}
INTEGRITY_MEDIUM = 0x2000
INTEGRITY_HIGH = 0x3000


def integrity_level_name(rid) -> str:
    if rid is None:
        return "unknown"
    if rid in INTEGRITY_RIDS:
        return INTEGRITY_RIDS[rid]
    name = "untrusted"
    for known_rid, known_name in sorted(INTEGRITY_RIDS.items()):
        if rid >= known_rid:
            name = known_name
    return name


def parse_integrity_rid(sid_bytes: bytes):
    """Integrity RID from a raw SID, or None if malformed.

    SID layout: revision(1), sub-authority count(1), identifier
    authority(6, big-endian), then count x DWORD sub-authorities
    (little-endian). The integrity RID is the LAST sub-authority
    (S-1-16-<rid>)."""
    try:
        if not sid_bytes or len(sid_bytes) < 8:
            return None
        count = sid_bytes[1]
        if count < 1 or len(sid_bytes) < 8 + 4 * count:
            return None
        last = 8 + 4 * (count - 1)
        return int.from_bytes(sid_bytes[last:last + 4], "little")
    except Exception:
        return None


def uipi_blocked(self_rid, foreground_rid,
                 self_elevated=None, foreground_elevated=None) -> bool:
    """True ONLY when Windows UIPI will really drop our input.

    Integrity RIDs are authoritative: block iff foreground >
    self; equal or lower is allowed. When a RID cannot be read
    (access denied / API failure) fall back to the elevation
    booleans only if BOTH are known. Unknown never blocks
    pre-emptively — the injection is attempted and its real
    result reported, instead of a false Administrator toast."""
    if self_rid is not None and foreground_rid is not None:
        return int(foreground_rid) > int(self_rid)
    if self_elevated is not None and foreground_elevated is not None:
        return bool(foreground_elevated) and not bool(self_elevated)
    return False


def _token_info_from_handle(token) -> dict:
    """{elevated, elevation_type, integrity_rid, integrity_level,
    error} from an open Windows token handle (ctypes prototypes
    set so 64-bit HANDLEs are never truncated to C int)."""
    import ctypes
    from ctypes import wintypes

    advapi32 = ctypes.windll.advapi32
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID,
        wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    info = {"elevated": None, "elevation_type": None,
            "integrity_rid": None, "integrity_level": "unknown",
            "error": ""}

    def query(info_class, size):
        buf = ctypes.create_string_buffer(size)
        returned = wintypes.DWORD(0)
        ok = advapi32.GetTokenInformation(
            token, info_class, buf, size, ctypes.byref(returned))
        if not ok:
            err = ctypes.get_last_error()
            raise OSError(err, f"GetTokenInformation({info_class})")
        return buf.raw[:returned.value or size]

    # TokenElevation = 20, TokenElevationType = 18,
    # TokenIntegrityLevel = 25.
    try:
        raw = query(20, 4)
        info["elevated"] = bool(int.from_bytes(raw[:4], "little"))
    except Exception as exc:
        info["error"] = f"elevation:{exc}"
    try:
        raw = query(18, 4)
        info["elevation_type"] = int.from_bytes(raw[:4], "little")
    except Exception:
        pass
    try:
        # TOKEN_MANDATORY_LABEL = { SID_AND_ATTRIBUTES { PSID, DWORD } }
        needed = wintypes.DWORD(0)
        advapi32.GetTokenInformation(token, 25, None, 0,
                                     ctypes.byref(needed))
        size = max(int(needed.value), 64)
        buf = ctypes.create_string_buffer(size)
        returned = wintypes.DWORD(0)
        if not advapi32.GetTokenInformation(
                token, 25, buf, size, ctypes.byref(returned)):
            raise OSError(ctypes.get_last_error(),
                          "GetTokenInformation(25)")
        sid_ptr = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p))[0]
        if sid_ptr:
            sid = ctypes.string_at(sid_ptr, 68)
            info["integrity_rid"] = parse_integrity_rid(sid)
            info["integrity_level"] = integrity_level_name(
                info["integrity_rid"])
    except Exception as exc:
        info["error"] = (info["error"] + f" integrity:{exc}").strip()
    if info["elevated"] is None and info["integrity_rid"] is not None:
        info["elevated"] = info["integrity_rid"] >= INTEGRITY_HIGH
    return info


def _process_token_info(pid: int) -> dict:
    """Token elevation + integrity for `pid` (own pid uses the
    current-process pseudo-handle, the most reliable route).
    Unknown fields stay None with `error` set — never guessed."""
    info = {"elevated": None, "elevation_type": None,
            "integrity_rid": None, "integrity_level": "unknown",
            "error": ""}
    if not IS_WINDOWS or not pid:
        info["error"] = "not_windows" if not IS_WINDOWS else "no_pid"
        return info
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32
        advapi32 = ctypes.windll.advapi32
        kernel32.OpenProcess.argtypes = [
            wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.GetCurrentProcess.argtypes = []
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        advapi32.OpenProcessToken.argtypes = [
            wintypes.HANDLE, wintypes.DWORD,
            ctypes.POINTER(wintypes.HANDLE)]
        advapi32.OpenProcessToken.restype = wintypes.BOOL
        own = int(pid) == os.getpid()
        if own:
            handle = kernel32.GetCurrentProcess()  # pseudo, no close
        else:
            # PROCESS_QUERY_LIMITED_INFORMATION: enough for the
            # token, works across integrity levels for same user.
            handle = kernel32.OpenProcess(0x1000, False, int(pid))
        if not handle:
            info["error"] = f"OpenProcess:{ctypes.get_last_error()}"
            return info
        try:
            token = wintypes.HANDLE()
            if not advapi32.OpenProcessToken(
                    handle, 0x0008, ctypes.byref(token)):  # TOKEN_QUERY
                info["error"] = (
                    f"OpenProcessToken:{ctypes.get_last_error()}")
                return info
            try:
                return _token_info_from_handle(token)
            finally:
                kernel32.CloseHandle(token)
        finally:
            if not own:
                kernel32.CloseHandle(handle)
    except Exception as exc:
        info["error"] = f"token:{exc}"
        return info


def _process_elevated(pid: int) -> bool | None:
    """Back-compat wrapper: elevated bool or None if unknown."""
    return _process_token_info(pid).get("elevated")


def _input_structs():
    """Official INPUT layout (testable on any OS).

    64-bit: MOUSEINPUT=32, KEYBDINPUT=24, HARDWAREINPUT=8,
    INPUT=40 (type DWORD + padding + union). dwExtraInfo is
    ULONG_PTR (c_size_t). Wrong cbSize makes SendInput return 0
    with ERROR_INVALID_PARAMETER (87) — the 0.2.7 screenshot
    failure had no error code logged, so this is now pinned
    by tests and the code is always logged (0.2.8)."""
    import ctypes
    class MOUSEINPUT(ctypes.Structure):
        _fields_ = [("dx", ctypes.c_int32), ("dy", ctypes.c_int32),
                    ("mouseData", ctypes.c_uint32),
                    ("dwFlags", ctypes.c_uint32),
                    ("time", ctypes.c_uint32),
                    ("dwExtraInfo", ctypes.c_size_t)]
    class KEYBDINPUT(ctypes.Structure):
        _fields_ = [("wVk", ctypes.c_ushort), ("wScan", ctypes.c_ushort),
                    ("dwFlags", ctypes.c_uint32), ("time", ctypes.c_uint32),
                    ("dwExtraInfo", ctypes.c_size_t)]
    class HARDWAREINPUT(ctypes.Structure):
        _fields_ = [("uMsg", ctypes.c_uint32),
                    ("wParamL", ctypes.c_ushort),
                    ("wParamH", ctypes.c_ushort)]
    class _U(ctypes.Union):
        _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT),
                    ("hi", HARDWAREINPUT)]
    class INPUT(ctypes.Structure):
        _anonymous_ = ("u",)
        _fields_ = [("type", ctypes.c_uint32), ("u", _U)]
    return MOUSEINPUT, KEYBDINPUT, HARDWAREINPUT, INPUT


_CONSENT_CACHE = {"at": 0.0, "running": False}


def consent_running() -> bool:
    """True while consent.exe (the UAC prompt) is running (0.3.0).

    Real log 2026-12-20: install_mode_on consent.exe, yet capture
    reported capture_failed and input SetCursorPos/SendInput were
    refused with fg unknown — the UAC prompt was on the secure
    desktop, which no program can capture or click. OpenInputDesktop
    alone did not prove it (name unreadable from the background
    server), so consent.exe presence is the reliable signal.
    Cached 1 s: input/capture paths call this per command/frame."""
    if not IS_WINDOWS or psutil is None:
        return False
    now = time.monotonic()
    if now - _CONSENT_CACHE["at"] < 1.0:
        return bool(_CONSENT_CACHE["running"])
    running = False
    try:
        for proc in psutil.process_iter(["name"]):
            try:
                if (proc.info.get("name") or "").lower() == "consent.exe":
                    running = True
                    break
            except Exception:
                continue
    except Exception:
        running = False
    _CONSENT_CACHE.update(at=now, running=running)
    return running


def secure_desktop_active(desktop: str | None = None) -> bool:
    """UAC secure desktop showing? consent.exe OR non-Default
    input desktop. Either signal alone is enough (0.3.0)."""
    if consent_running():
        return True
    if desktop is None:
        desktop = input_desktop_name()
    return desktop is not None and desktop.lower() != "default"


# MOUSEEVENTF flags for absolute injection (0.3.6).
MOUSEEVENTF_MOVE = 0x0001
MOUSEEVENTF_ABSOLUTE = 0x8000
MOUSEEVENTF_VIRTUALDESK = 0x4000
MOUSEEVENTF_WHEEL = 0x0800
# GetSystemMetrics indexes: primary size + virtual-desktop rect.
SM_CXSCREEN, SM_CYSCREEN = 0, 1
SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN = 76, 77
SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN = 78, 79


def absolute_coord(frac: float, primary_size: int, virtual_origin: int,
                   virtual_size: int) -> int:
    """Primary-screen fraction -> SendInput absolute coordinate 0..65535.

    The capture is the primary screen, so a phone fraction names a
    primary pixel; MOUSEEVENTF_ABSOLUTE|VIRTUALDESK normalises over
    the whole virtual desktop (all monitors, origin may be negative
    when a monitor sits left of/above the primary). Mapping through
    the virtual rect keeps the click on the tapped primary pixel on
    multi-monitor PCs, and the normalised form is immune to the DPI
    virtualisation that made GetSystemMetrics-based SetCursorPos
    land scaled-down (125%/150% display scaling) while the capture
    stayed physical — tap ripple on the menu, click elsewhere.
    """
    frac = max(0.0, min(1.0, float(frac)))
    if primary_size <= 1 or virtual_size <= 1:
        return int(round(frac * 65535))
    px = frac * (primary_size - 1)
    norm = (px - virtual_origin) / (virtual_size - 1)
    return int(round(max(0.0, min(1.0, norm)) * 65535))


def fraction_to_pixel(frac: float, primary_size: int) -> int:
    """Primary-screen fraction -> primary pixel (cursor verify)."""
    frac = max(0.0, min(1.0, float(frac)))
    return int(round(frac * max(0, primary_size - 1)))



class InputInjector:
    """Mouse/keyboard injection via SendInput on Windows; no-op elsewhere.

    0.2.0: every call verifies its result (SendInput return count,
    SetCursorPos return) and checks for an elevated foreground app
    (UIPI block) BEFORE injecting, raising InputBlocked with a
    reason instead of silently doing nothing.
    """

    VK = {"enter": 0x0D, "backspace": 0x08, "tab": 0x09, "esc": 0x1B,
          "win": 0x5B, "space": 0x20, "left": 0x25, "up": 0x26, "right": 0x27,
          "down": 0x28, "delete": 0x2E, "home": 0x24, "end": 0x23,
          "pgup": 0x21, "pgdn": 0x22, "f5": 0x74, "volup": 0xAF,
          "voldown": 0xAE, "mute": 0xAD, "ctrl": 0x11, "alt": 0x12,
          "shift": 0x10, "a": 0x41, "c": 0x43, "v": 0x56, "x": 0x58,
          "z": 0x5A, "d": 0x44, "l": 0x4C, "w": 0x57, "t": 0x54, "f4": 0x73}
    EXT = {0x25, 0x26, 0x27, 0x28, 0x2E, 0x24, 0x23, 0x21, 0x22, 0x5B}

    def __init__(self, force_local: bool = False) -> None:
        self.available = IS_WINDOWS
        self.force_local = force_local
        self._helper = None
        self._preferred_path = None
        self._self_elevated: bool | None = None
        self._self_token: dict | None = None
        self._last_integrity_sig = ""
        self._last_scroll_log_at = 0.0
        if IS_WINDOWS:
            import ctypes
            from ctypes import wintypes

            self._ctypes = ctypes
            # use_last_error: GetLastError captured per-call, else
            # SendInput=0 is undiagnosable (0.2.8).
            self._user32 = ctypes.WinDLL("user32", use_last_error=True)
            self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            try:
                ctypes.windll.shcore.SetProcessDpiAwareness(2)
            except Exception:
                pass
            (self._MOUSEINPUT, self._KEYBDINPUT,
             self._HARDWAREINPUT, self._INPUT) = _input_structs()
            self._POINT = wintypes.POINT
            self.last_win_error = 0
            self._desktop_sig = ""
            u = self._user32
            u.SendInput.argtypes = [wintypes.UINT,
                                    ctypes.POINTER(self._INPUT),
                                    ctypes.c_int]
            u.SendInput.restype = wintypes.UINT
            u.SetCursorPos.argtypes = [ctypes.c_int, ctypes.c_int]
            u.SetCursorPos.restype = wintypes.BOOL
            u.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
            u.GetCursorPos.restype = wintypes.BOOL
            u.mouse_event.argtypes = [wintypes.DWORD, wintypes.DWORD,
                                      wintypes.DWORD, wintypes.DWORD,
                                      ctypes.c_size_t]
            u.mouse_event.restype = None
            u.keybd_event.argtypes = [ctypes.c_ubyte, ctypes.c_ubyte,
                                      wintypes.DWORD, ctypes.c_size_t]
            u.keybd_event.restype = None
            u.OpenInputDesktop.argtypes = [wintypes.DWORD, wintypes.BOOL,
                                           wintypes.DWORD]
            u.OpenInputDesktop.restype = wintypes.HANDLE
            u.SetThreadDesktop.argtypes = [wintypes.HANDLE]
            u.SetThreadDesktop.restype = wintypes.BOOL
            u.GetThreadDesktop.argtypes = [wintypes.DWORD]
            u.GetThreadDesktop.restype = wintypes.HANDLE
            u.CloseDesktop.argtypes = [wintypes.HANDLE]
            u.CloseDesktop.restype = wintypes.BOOL
            self._kernel32.GetCurrentThreadId.restype = wintypes.DWORD
            self._kernel32.ProcessIdToSessionId.argtypes = [
                wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
            self._kernel32.ProcessIdToSessionId.restype = wintypes.BOOL
            try:
                wts = ctypes.WinDLL("wtsapi32", use_last_error=True)
                wts.WTSGetActiveConsoleSessionId.restype = wintypes.DWORD
                self._wts = wts
            except Exception:
                self._wts = None

    # -- diagnostics ---------------------------------------------------
    def self_token_info(self) -> dict:
        """Own token elevation + integrity RID (cached only on a
        successful read — a transient API failure must not pin
        self_elevated=False for the life of the server, one of
        the 0.2.4 false-positive routes)."""
        if self._self_token is not None:
            return dict(self._self_token)
        info = _process_token_info(os.getpid())
        if info.get("integrity_rid") is not None or \
                info.get("elevated") is not None:
            self._self_token = dict(info)
            self._self_elevated = info.get("elevated")
        return info

    def self_elevated(self) -> bool | None:
        if self._self_elevated is not None:
            return self._self_elevated
        return self.self_token_info().get("elevated")

    def foreground_info(self) -> dict:
        """Foreground window vs our integrity (UIPI diagnosis).

        Blocked ONLY when foreground integrity RID > ours (equal
        allowed: Explorer Medium, installer High vs High server).
        Both levels + process names ride along for health/log so
        the next report is evidence, not guesswork."""
        self_tok = self.self_token_info()
        info = {"available": self.available, "title": "", "process": "",
                "pid": 0, "elevated": None,
                "integrity_rid": None, "integrity_level": "unknown",
                "token_error": "",
                "self_process": "", "self_pid": os.getpid(),
                "self_elevated": self_tok.get("elevated"),
                "self_integrity_rid": self_tok.get("integrity_rid"),
                "self_integrity_level":
                    self_tok.get("integrity_level", "unknown"),
                "self_token_error": self_tok.get("error", ""),
                "blocked": False, "reason": ""}
        try:
            info["self_process"] = (
                psutil.Process(os.getpid()).name()
                if psutil is not None else "")
        except Exception:
            pass
        if not IS_WINDOWS:
            return info
        attach_thread_to_input_desktop()
        try:
            import ctypes
            from ctypes import wintypes

            user32 = self._user32
            user32.GetForegroundWindow.argtypes = []
            user32.GetForegroundWindow.restype = wintypes.HWND
            user32.GetWindowThreadProcessId.argtypes = [
                wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
            user32.GetWindowThreadProcessId.restype = wintypes.DWORD
            hwnd = user32.GetForegroundWindow()
            if not hwnd:
                return info
            pid = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            info["pid"] = int(pid.value)
            length = user32.GetWindowTextLengthW(hwnd)
            if length:
                buf = ctypes.create_unicode_buffer(length + 1)
                user32.GetWindowTextW(hwnd, buf, length + 1)
                info["title"] = buf.value[:120]
            if psutil is not None and pid.value:
                try:
                    info["process"] = psutil.Process(pid.value).name()
                except Exception:
                    pass
            tok = _process_token_info(int(pid.value))
            info["elevated"] = tok.get("elevated")
            info["integrity_rid"] = tok.get("integrity_rid")
            info["integrity_level"] = tok.get(
                "integrity_level", "unknown")
            info["token_error"] = tok.get("error", "")
            if uipi_blocked(info["self_integrity_rid"],
                            info["integrity_rid"],
                            info["self_elevated"], info["elevated"]):
                # UIPI: Windows will silently drop our SendInput
                # into this window. Say so instead of pretending.
                info["blocked"] = True
                info["reason"] = "foreground_elevated"
            self._log_integrity(info)
        except Exception:
            pass
        return info

    def _log_integrity(self, info: dict) -> None:
        """Connlog the integrity decision when it changes (not
        per tap): self/foreground process + level + blocked."""
        sig = "|".join(str(info.get(k)) for k in (
            "process", "integrity_level", "self_integrity_level",
            "blocked"))
        if sig == self._last_integrity_sig:
            return
        self._last_integrity_sig = sig
        log_event(
            "input_integrity",
            f"self={info.get('self_process') or '?'}"
            f"({info.get('self_integrity_level')}"
            f"/{info.get('self_integrity_rid')}) "
            f"fg={info.get('process') or info.get('title') or '?'}"
            f"({info.get('integrity_level')}"
            f"/{info.get('integrity_rid')}) "
            f"blocked={bool(info.get('blocked'))}")

    def _check_blocked(self) -> dict:
        # 0.3.0: during consent.exe every injection is refused by
        # Windows (secure desktop). Say that plainly instead of
        # set_cursor_failed/send_input_failed with fg unknown.
        if IS_WINDOWS and secure_desktop_active():
            raise InputBlocked(
                "secure_desktop",
                "Windows permission (UAC) screen is open on the PC; "
                "it cannot be seen or tapped from the phone — "
                "approve it on the PC, touch resumes by itself",
                foreground=self.foreground_info())
        info = self.foreground_info()
        if info.get("blocked"):
            name = info.get("process") or info.get("title") or "app"
            raise InputBlocked(
                "foreground_elevated",
                f"{name} integrity {info.get('integrity_level')} "
                f"({info.get('integrity_rid')}) is above WinCare "
                f"{info.get('self_integrity_level')} "
                f"({info.get('self_integrity_rid')}); Windows UIPI "
                "blocks touch/keyboard into it",
                foreground=info)
        return info

    def cursor_pos(self):
        if not IS_WINDOWS:
            return None
        pt = self._POINT()
        if not self._user32.GetCursorPos(self._ctypes.byref(pt)):
            return None
        return int(pt.x), int(pt.y)

    def health(self) -> dict:
        info = self.foreground_info()
        pos = self.cursor_pos()
        return {"available": self.available,
                "cursor": list(pos) if pos else None,
                "screen": list(self.screen_size()) if IS_WINDOWS else None,
                "foreground": info,
                "blocked": bool(info.get("blocked")),
                "reason": info.get("reason", "")}

    def self_test(self) -> dict:
        """Move the PC cursor a little and back; report what happened.

        This is the phone's "Test touch" button: it proves the whole
        input path (API -> worker -> SetCursorPos) without clicking
        anything, and surfaces the elevated-foreground block with a
        clear reason instead of a silent no-op.
        """
        result = {"ok": False, "available": self.available,
                  "moved": False, "before": None, "after": None,
                  "blocked": False, "reason": "", "detail": "",
                  "foreground": self.foreground_info()}
        if not IS_WINDOWS:
            result["reason"] = "not_windows"
            result["detail"] = "input injection is Windows-only"
            return result
        if secure_desktop_active():
            result["blocked"] = True
            result["reason"] = "secure_desktop"
            result["detail"] = ("Windows permission (UAC) screen is "
                                "open; approve it on the PC")
            return result
        before = self.cursor_pos()
        result["before"] = list(before) if before else None
        if result["foreground"].get("blocked"):
            result["blocked"] = True
            result["reason"] = "foreground_elevated"
            name = (result["foreground"].get("process")
                    or result["foreground"].get("title") or "app")
            fg = result["foreground"]
            result["detail"] = (
                f"{name} integrity {fg.get('integrity_level')} is "
                f"above WinCare {fg.get('self_integrity_level')}; "
                "Windows blocks touch into it. Enable Administrator "
                "mode on the PC.")
            return result
        if before is None:
            result["reason"] = "cursor_unavailable"
            return result
        w, h = self.screen_size()
        step = 24
        target_x = before[0] + step if before[0] + step < w else before[0] - step
        if not self._user32.SetCursorPos(int(target_x), int(before[1])):
            result["reason"] = "set_cursor_failed"
            result["detail"] = "Windows refused to move the cursor"
            return result
        time.sleep(0.05)
        after = self.cursor_pos()
        result["after"] = list(after) if after else None
        result["moved"] = bool(after and after[0] != before[0])
        # Put the cursor back where the user left it.
        self._user32.SetCursorPos(int(before[0]), int(before[1]))
        result["ok"] = result["moved"]
        if not result["moved"]:
            result["reason"] = "cursor_did_not_move"
            result["detail"] = ("cursor did not move — an elevated app "
                                "or the secure desktop may be blocking")
            result["blocked"] = True
        return result

    # -- injection (all result-checked) --------------------------------
    def _attach_input_desktop(self) -> dict:
        """Attach this thread to the input desktop (0.2.8).

        Background/scheduled-task threads can sit on a non-input
        desktop (after UAC/install); SendInput then returns 0
        even though capture works. Re-attach before injecting
        and log session/desktop evidence on change."""
        diag = {"session": None, "console_session": None,
                "attached": None, "error": 0}
        if not IS_WINDOWS:
            return diag
        ctypes = self._ctypes
        from ctypes import wintypes
        try:
            sess = wintypes.DWORD(0)
            if self._kernel32.ProcessIdToSessionId(os.getpid(),
                                                   ctypes.byref(sess)):
                diag["session"] = int(sess.value)
            if self._wts is not None:
                diag["console_session"] = int(
                    self._wts.WTSGetActiveConsoleSessionId())
            # Attach only ever lands on the Default desktop:
            # attach_thread_to_input_desktop refuses the secure
            # (Winlogon) desktop by name, always.
            d = attach_thread_to_input_desktop_diag()
            diag["attached"] = d["attached"]
            diag["error"] = d["error"]
            diag["desktop"] = d["input_desktop"]
            diag["thread_desktop"] = d["thread_desktop"]
            diag["action"] = d["action"]
        except Exception as exc:
            diag["attached"] = False
            diag["error"] = str(exc)[:80]
        sig = str(diag)
        if sig != self._desktop_sig:
            self._desktop_sig = sig
            log_event("input_desktop",
                      f"session={diag['session']} "
                      f"console={diag['console_session']} "
                      f"attached={diag['attached']} "
                      f"action={diag.get('action')} "
                      f"thread_desktop={diag.get('thread_desktop')} "
                      f"input_desktop={diag.get('desktop')} "
                      f"error={diag['error']}")
        return diag

    def _send(self, inp) -> bool:
        self._attach_input_desktop()
        self._ctypes.set_last_error(0)
        sent = self._user32.SendInput(1, self._ctypes.byref(inp),
                                      self._ctypes.sizeof(self._INPUT))
        self.last_win_error = self._ctypes.get_last_error()
        return bool(sent)

    def _send_batch(self, inputs) -> int:
        """SendInput an array of INPUTs; returns how many landed.

        0.3.6: move+down / move+up / move+wheel go as ONE batch with
        absolute coordinates, so the button can never fire at a stale
        cursor position if a separate SetCursorPos was refused or
        DPI-scaled. Partial count = failure the caller must surface.
        """
        if not inputs:
            return 0
        self._attach_input_desktop()
        arr = (self._INPUT * len(inputs))(*inputs)
        self._ctypes.set_last_error(0)
        sent = self._user32.SendInput(len(inputs), arr,
                                      self._ctypes.sizeof(self._INPUT))
        self.last_win_error = self._ctypes.get_last_error()
        return int(sent)

    def _mouse_input(self, flags, data=0, dx=0, dy=0):
        inp = self._INPUT(type=0)
        inp.mi = self._MOUSEINPUT(dx, dy, data & 0xFFFFFFFF, flags, 0, 0)
        return inp

    def _log_input(self, kind, fx, fy, px, py, result, extra=""):
        """Connlog every click, scroll rate-limited to 1/s (0.3.6):
        coordinates + result, so the next report is evidence."""
        if kind == "scroll":
            now = time.monotonic()
            if now - getattr(self, "_last_scroll_log_at", 0.0) < 1.0:
                return
            self._last_scroll_log_at = now
        log_event(f"input_{kind}",
                  f"frac=({fx:.3f},{fy:.3f}) px=({px},{py}) "
                  f"result={result} {extra}".strip()[:300])

    def _fail(self, what: str):
        info = self.foreground_info()
        err = getattr(self, "last_win_error", 0)
        log_event("input_error",
                  f"{what} failed win_error={err} "
                  f"fg={info.get('process') or '?'}"
                  f"({info.get('integrity_level')}) "
                  f"self=({info.get('self_integrity_level')})")
        raise InputBlocked(
            "foreground_elevated" if info.get("blocked")
            else "send_input_failed",
            f"Windows dropped the input ({what}, "
            f"GetLastError={err}); "
            f"fg={info.get('process') or '?'} "
            f"({info.get('integrity_level')}) "
            f"self=({info.get('self_integrity_level')})",
            foreground=info, win_error=err)

    def _key(self, vk=0, scan=0, flags=0) -> None:
        inp = self._INPUT(type=1)
        inp.ki = self._KEYBDINPUT(vk, scan, flags, 0, 0)
        if self._send(inp):
            return
        # Fallback: legacy keybd_event (different injection path).
        if vk:
            self._user32.keybd_event(vk & 0xFF, 0,
                                     flags & 0x3, 0)
            log_event("input_fallback",
                      f"keybd_event vk={vk} after SendInput "
                      f"win_error={self.last_win_error}")
            return
        self._fail("SendInput keyboard")

    def _mouse(self, flags, data=0) -> None:
        inp = self._INPUT(type=0)
        inp.mi = self._MOUSEINPUT(0, 0, data & 0xFFFFFFFF, flags, 0, 0)
        if self._send(inp):
            return
        self._user32.mouse_event(flags, 0, 0, data & 0xFFFFFFFF, 0)
        log_event("input_fallback",
                  f"mouse_event flags={flags:#x} after SendInput "
                  f"win_error={self.last_win_error}")

    def screen_size(self):
        return self._user32.GetSystemMetrics(0), self._user32.GetSystemMetrics(1)

    def virtual_rect(self):
        """(x, y, w, h) of the whole virtual desktop; falls back to
        the primary screen when metrics are unavailable/degenerate."""
        g = self._user32.GetSystemMetrics
        vx, vy = g(SM_XVIRTUALSCREEN), g(SM_YVIRTUALSCREEN)
        vw, vh = g(SM_CXVIRTUALSCREEN), g(SM_CYVIRTUALSCREEN)
        if vw <= 1 or vh <= 1:
            w, h = self.screen_size()
            return 0, 0, w, h
        return vx, vy, vw, vh

    def _abs_xy(self, fx, fy):
        """(abs_dx, abs_dy, px, py): SendInput absolute coords plus
        the expected primary pixel for cursor verification."""
        w, h = self.screen_size()
        vx, vy, vw, vh = self.virtual_rect()
        return (absolute_coord(fx, w, vx, vw),
                absolute_coord(fy, h, vy, vh),
                fraction_to_pixel(fx, w), fraction_to_pixel(fy, h))

    def _cursor_near(self, px, py) -> bool:
        pos = self.cursor_pos()
        if pos is None:
            return False
        w, h = self.screen_size()
        tol_x = max(4, int(w * 0.01))
        tol_y = max(4, int(h * 0.01))
        return abs(pos[0] - px) <= tol_x and abs(pos[1] - py) <= tol_y

    def _move_abs_verified(self, fx, fy, kind="move"):
        """Absolute-move the cursor to (fx, fy) and PROVE it landed.

        0.3.6 root-cause fix: before, click = SetCursorPos (result
        checked) then SendInput down/up at wherever the cursor was,
        with a mouse_event fallback whose result is unknowable — so
        a DPI-scaled/refused move or a dropped SendInput answered
        ok to the phone and nothing happened on the PC (tap ripple,
        menu never opens, no toast). Now: absolute SendInput move,
        GetCursorPos verify, one SetCursorPos retry, and a raised
        InputBlocked (phone toast + connlog) if still not there.
        Returns (abs_dx, abs_dy, px, py)."""
        adx, ady, px, py = self._abs_xy(fx, fy)
        move_flags = (MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE
                      | MOUSEEVENTF_VIRTUALDESK)
        sent = self._send_batch(
            [self._mouse_input(move_flags, 0, adx, ady)])
        if sent == 1 and self._cursor_near(px, py):
            return adx, ady, px, py
        # Retry once via SetCursorPos (different path), then verify.
        self._attach_input_desktop()
        self._ctypes.set_last_error(0)
        ok = bool(self._user32.SetCursorPos(px, py))
        if not ok:
            self.last_win_error = self._ctypes.get_last_error()
        if ok and self._cursor_near(px, py):
            log_event("input_fallback",
                      f"SetCursorPos({px},{py}) after absolute move "
                      f"sent={sent} win_error={self.last_win_error}")
            return adx, ady, px, py
        pos = self.cursor_pos()
        self._log_input(kind, fx, fy, px, py, "cursor_mismatch",
                        f"cursor={pos} sent={sent} "
                        f"win_error={self.last_win_error}")
        raise InputBlocked(
            "cursor_mismatch",
            f"cursor did not reach ({px},{py}); it is at {pos} "
            f"(absolute move sent={sent}, "
            f"GetLastError={self.last_win_error})",
            foreground=self.foreground_info())

    def _move_to_local(self, fx, fy):
        if not self.available:
            return
        self._check_blocked()
        self._move_abs_verified(fx, fy)

    def _move_by_local(self, fdx, fdy):
        if not self.available:
            return
        self._check_blocked()
        w, h = self.screen_size()
        pos = self.cursor_pos() or (0, 0)
        fx = max(0.0, min(1.0, (pos[0] + fdx * w) / max(1, w - 1)))
        fy = max(0.0, min(1.0, (pos[1] + fdy * h) / max(1, h - 1)))
        self._move_abs_verified(fx, fy)

    def _click_local(self, fx=None, fy=None, button="left", double=False):
        if not self.available:
            return {"ok": False, "reason": "not_windows"}
        self._check_blocked()
        down, up = (0x0002, 0x0004) if button == "left" else (0x0008, 0x0010)
        move_flags = (MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE
                      | MOUSEEVENTF_VIRTUALDESK)
        adx = ady = px = py = None
        if fx is not None and fy is not None:
            # Verify BEFORE pressing: never click the wrong window.
            adx, ady, px, py = self._move_abs_verified(fx, fy, "click")
            time.sleep(0.03)
        try:
            for _ in range(2 if double else 1):
                if adx is not None:
                    # Move rides in the same batch as down/up, so the
                    # press lands on the target even if the cursor
                    # drifted between verify and press.
                    sent = self._send_batch([
                        self._mouse_input(move_flags, 0, adx, ady),
                        self._mouse_input(down, 0, adx, ady)])
                    if sent != 2:
                        raise InputBlocked(
                            "send_input_failed",
                            f"click down batch sent {sent}/2 "
                            f"GetLastError={self.last_win_error}",
                            foreground=self.foreground_info(),
                            win_error=self.last_win_error)
                else:
                    self._mouse(down)
                # 0.3.4: 60ms hold (no-gap down/up missed by some
                # apps), 70ms between double clicks (~130ms
                # down-to-down, inside Windows' 500ms window).
                time.sleep(0.06)
                if adx is not None:
                    sent = self._send_batch([
                        self._mouse_input(move_flags, 0, adx, ady),
                        self._mouse_input(up, 0, adx, ady)])
                    if sent != 2:
                        raise InputBlocked(
                            "send_input_failed",
                            f"click up batch sent {sent}/2 "
                            f"GetLastError={self.last_win_error}",
                            foreground=self.foreground_info(),
                            win_error=self.last_win_error)
                else:
                    self._mouse(up)
                time.sleep(0.07)
        except InputBlocked:
            if fx is not None and fy is not None:
                self._log_input("click", fx, fy, px, py, "failed",
                                f"button={button} double={double}")
            raise
        if fx is not None and fy is not None:
            self._log_input("click", fx, fy, px, py, "ok",
                            f"button={button} double={double}")
        return {"ok": True, "x": fx, "y": fy, "px": px, "py": py,
                "button": button, "double": bool(double)}

    def _mouse_button_local(self, action, button="left"):
        if not self.available:
            return
        self._check_blocked()
        down, up = (0x0002, 0x0004) if button == "left" else (0x0008, 0x0010)
        self._mouse(down if action == "down" else up)

    def _scroll_local(self, delta, fx=None, fy=None):
        if not self.available:
            return {"ok": False, "reason": "not_windows"}
        self._check_blocked()
        # 0.3.3: wheel goes to the window under the CURSOR, so move
        # to the finger point first. 0.3.6: that move is absolute +
        # cursor-verified and rides in the wheel batch; a dropped
        # wheel raises instead of answering ok (silent dead scroll).
        move_flags = (MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE
                      | MOUSEEVENTF_VIRTUALDESK)
        if fx is not None and fy is not None:
            adx, ady, px, py = self._move_abs_verified(fx, fy, "scroll")
            sent = self._send_batch([
                self._mouse_input(move_flags, 0, adx, ady),
                self._mouse_input(MOUSEEVENTF_WHEEL, delta, adx, ady)])
            if sent != 2:
                self._log_input("scroll", fx, fy, px, py, "failed",
                                f"delta={delta} sent={sent}/2")
                raise InputBlocked(
                    "send_input_failed",
                    f"scroll batch sent {sent}/2 "
                    f"GetLastError={self.last_win_error}",
                    foreground=self.foreground_info(),
                    win_error=self.last_win_error)
            self._log_input("scroll", fx, fy, px, py, "ok",
                            f"delta={delta}")
            return {"ok": True, "x": fx, "y": fy, "px": px, "py": py,
                    "delta": delta}
        self._mouse(MOUSEEVENTF_WHEEL, delta)
        return {"ok": True, "delta": delta}

    def _press_local(self, combo):
        if not self.available:
            return
        self._check_blocked()
        names = [n for n in combo.lower().split("+") if n in self.VK]
        vks = [self.VK[n] for n in names]
        for vk in vks:
            self._key(vk, 0, 1 if vk in self.EXT else 0)
        for vk in reversed(vks):
            self._key(vk, 0, 2 | (1 if vk in self.EXT else 0))

    def _type_text_local(self, text):
        if not self.available:
            return
        self._check_blocked()
        for ch in text[:500]:
            if ch == "\n":
                self._press_local("enter")
                continue
            data = ch.encode("utf-16-le")
            for i in range(0, len(data), 2):
                code = data[i] | (data[i + 1] << 8)
                self._key(0, code, 4)
                self._key(0, code, 4 | 2)
            time.sleep(0.005)

    # -- layered dispatch (0.3.6) ----------------------------------
    def _execute_local(self, cmd):
        op = cmd.get("op")
        if op == "click":
            return self._click_local(cmd.get("fx"), cmd.get("fy"),
                                     cmd.get("button", "left"),
                                     bool(cmd.get("double")))
        if op == "scroll":
            return self._scroll_local(int(cmd.get("delta", 0)),
                                      cmd.get("fx"), cmd.get("fy"))
        if op == "move_to":
            self._move_to_local(cmd["fx"], cmd["fy"]); return {"ok": True}
        if op == "move_by":
            self._move_by_local(cmd["fdx"], cmd["fdy"]); return {"ok": True}
        if op == "mouse_button":
            self._mouse_button_local(cmd.get("action", "down"),
                                     cmd.get("button", "left"))
            return {"ok": True}
        if op == "press":
            self._press_local(cmd.get("combo", "")); return {"ok": True}
        if op == "type":
            self._type_text_local(cmd.get("text", "")); return {"ok": True}
        raise InputBlocked("bad_input_command", f"unknown op {op!r}")

    def _execute_fresh(self, cmd):
        """Inject from a brand-new thread: it inherits the process
        Default desktop, unlike the long-lived input worker thread
        whose desktop may have been switched under it."""
        box = {}
        def run():
            try:
                box["result"] = self._execute_local(cmd)
            except BaseException as exc:
                box["error"] = exc
        t = threading.Thread(target=run, daemon=True,
                             name="wincare-input-fresh")
        t.start(); t.join(5)
        if t.is_alive():
            raise InputBlocked("send_input_failed",
                               "fresh-thread injection timed out")
        if "error" in box:
            raise box["error"]
        return box.get("result") or {"ok": True}

    def _execute_helper(self, cmd):
        if self._helper is None:
            self._helper = MediumInputHelper()
        try:
            return self._helper.execute(cmd)
        except HelperError as exc:
            raise InputBlocked("send_input_failed", exc.detail,
                               foreground=self.foreground_info(),
                               win_error=exc.win_error)

    def close_helper(self):
        if self._helper is not None:
            self._helper.close()
            self._helper = None

    def _dispatch(self, cmd):
        if self.force_local or not IS_WINDOWS:
            return self._execute_local(cmd)
        info = self.foreground_info()
        paths = choose_input_paths(info.get("self_integrity_rid"),
                                   info.get("integrity_rid"),
                                   self._preferred_path)
        last = None
        for path in paths:
            try:
                if path == "direct":
                    result = self._execute_local(cmd)
                elif path == "fresh":
                    result = self._execute_fresh(cmd)
                else:
                    result = self._execute_helper(cmd)
            except InputBlocked as exc:
                log_event("input_path",
                          f"op={cmd.get('op')} path={path} "
                          f"result=failed reason={exc.reason} "
                          f"win_error={exc.win_error}")
                last = exc
                if exc.reason in ("secure_desktop",
                                  "foreground_elevated") \
                        or not exc.retry_safe:
                    raise
                continue
            log_event("input_path",
                      f"op={cmd.get('op')} path={path} result=ok "
                      f"win_error=0")
            if path != "direct":
                self._preferred_path = path
            if isinstance(result, dict):
                result = dict(result, path=path)
            return result
        raise last

    def move_to(self, fx, fy):
        return self._dispatch({"op": "move_to", "fx": fx, "fy": fy})

    def move_by(self, fdx, fdy):
        return self._dispatch({"op": "move_by", "fdx": fdx, "fdy": fdy})

    def click(self, fx=None, fy=None, button="left", double=False):
        return self._dispatch({"op": "click", "fx": fx, "fy": fy,
                               "button": button, "double": bool(double)})

    def mouse_button(self, action, button="left"):
        return self._dispatch({"op": "mouse_button", "action": action,
                               "button": button})

    def scroll(self, delta, fx=None, fy=None):
        return self._dispatch({"op": "scroll", "delta": int(delta),
                               "fx": fx, "fy": fy})

    def press(self, combo):
        return self._dispatch({"op": "press", "combo": combo})

    def type_text(self, text):
        return self._dispatch({"op": "type", "text": text})


class InputWorker:
    """Dedicated input thread with self-healing (0.2.0).

    Input used to run on HTTP handler threads: an exception or a
    wedged SendInput during an install could silently eat taps.
    Now one worker thread owns injection, every command's result is
    reported back to the phone, errors are logged with their reason,
    and if the thread ever dies it is restarted on the next command.
    """

    def __init__(self, injector) -> None:
        self.injector = injector
        self._queue: queue.PriorityQueue = queue.PriorityQueue(maxsize=128)
        self._counter = 0
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self.restarts = 0
        self.commands = 0
        self.errors = 0
        self.last_error = ""
        self.last_error_at = 0.0
        self._ensure_thread()

    def _ensure_thread(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            if self._thread is not None:
                self.restarts += 1
                log_event("input_thread_restarted",
                          f"restart #{self.restarts}")
            self._thread = threading.Thread(target=self._run, daemon=True,
                                            name="wincare-input")
            self._thread.start()

    def _run(self) -> None:
        while True:
            got = self._queue.get()
            if got is None:
                return
            _prio, _seq, item = got
            if item is None:
                return
            fn, done, box = item
            try:
                box["result"] = fn()
            except BaseException as exc:  # report, never die silently
                box["error"] = exc
                self.errors += 1
                reason = getattr(exc, "reason", type(exc).__name__)
                self.last_error = f"{reason}: {exc}"
                self.last_error_at = time.time()
                fg = getattr(exc, "foreground", {}) or {}
                extra = ""
                if fg:
                    extra = (
                        f" self={fg.get('self_process') or '?'}"
                        f"({fg.get('self_integrity_level')}"
                        f"/{fg.get('self_integrity_rid')})"
                        f" fg={fg.get('process') or '?'}"
                        f"({fg.get('integrity_level')}"
                        f"/{fg.get('integrity_rid')})")
                log_event("input_error",
                          (self.last_error + extra)[:300])
            finally:
                self.commands += 1
                done.set()

    def submit(self, fn, timeout: float = 3.0, priority: int = 1):
        """Run fn on the input thread; raise its error to the caller.
        A dead thread is restarted first (auto-recover)."""
        self._ensure_thread()
        done = threading.Event()
        box: dict = {}
        try:
            with self._lock:
                self._counter += 1
                seq = self._counter
            # 0.2.8 priority: click/key/type (0) jump ahead of queued
            # move/scroll floods (2) that used to delay Finish taps.
            self._queue.put_nowait((priority, seq, (fn, done, box)))
        except queue.Full:
            raise InputBlocked("input_queue_full",
                               "too many input commands queued")
        if not done.wait(timeout):
            # Worker wedged (e.g. SendInput stuck during install):
            # log it and let the next submit restart the thread by
            # abandoning this one — daemon thread, queue replaced.
            log_event("input_timeout",
                      f"no result in {timeout:.0f}s; recycling input thread")
            with self._lock:
                self._thread = None
                self._queue = queue.PriorityQueue(maxsize=128)
            raise InputBlocked("input_timeout",
                               "PC input did not answer; try again")
        if "error" in box:
            raise box["error"]
        return box.get("result")

    def health(self) -> dict:
        alive = bool(self._thread and self._thread.is_alive())
        return {"thread_alive": alive, "restarts": self.restarts,
                "commands": self.commands, "errors": self.errors,
                "last_error": self.last_error,
                "injector": self.injector.health()}


# ------------------------------------------------- capture failure states
# 0.1.7: installing an app on Windows used to leave the phone stuck on
# "Reconnecting to PC…" over the last frame. Three different things
# happen during an install and the phone must tell them apart:
#   secure_desktop — the UAC permission prompt (or lock screen) is on
#     Windows' secure desktop ("Winlogon"). No normal program can
#     capture or click it — by Windows design, for everyone's safety.
#     The user approves on the PC; capture resumes by itself.
#   pc_busy — capture works but is slow (CPU/RAM saturated on a
#     3.9 GB PC, antivirus scanning the new installer). Frames keep
#     coming, just slower; the broker drops to ~2 fps instead of
#     fighting the installer for CPU.
#   capture_failed — grab/encode errored for another reason.
# The broker reports these as reason codes; /api/health exposes them
# independently of capture so the phone knows "PC alive, screen busy"
# vs "PC gone" and waits patiently instead of force-reconnecting.
CAPTURE_OK = "ok"
CAPTURE_SECURE = "secure_desktop"
CAPTURE_BUSY = "pc_busy"
CAPTURE_FAILED = "capture_failed"
CAPTURE_STARTING = "starting"


class CaptureUnavailable(Exception):
    """Screen cannot be captured right now; `reason` is a code above."""

    def __init__(self, reason: str = CAPTURE_FAILED):
        super().__init__(reason)
        self.reason = reason


def input_desktop_name() -> str | None:
    """Name of the Windows input desktop: "Default" normally,
    "Winlogon" while the UAC prompt / lock screen (secure desktop)
    is showing. None when it cannot be determined (non-Windows)."""
    if not IS_WINDOWS:
        return None
    try:
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        # OpenInputDesktop(dwFlags, fInherit, dwDesiredAccess);
        # DESKTOP_READOBJECTS is enough to read the name.
        handle = user32.OpenInputDesktop(0, False, 0x0001)
        if not handle:
            return None
        try:
            needed = wintypes.DWORD(0)
            # GetUserObjectInformationW(hObj, UOI_NAME=2, ...)
            user32.GetUserObjectInformationW(handle, 2, None, 0,
                                             ctypes.byref(needed))
            if not needed.value:
                return None
            buf = ctypes.create_unicode_buffer(needed.value // 2 + 1)
            if not user32.GetUserObjectInformationW(
                    handle, 2, buf, needed.value, ctypes.byref(needed)):
                return None
            return buf.value or None
        finally:
            user32.CloseDesktop(handle)
    except Exception:
        return None


def _grab_gdi(Image):
    """Fallback capture via Win32 GDI BitBlt (0.2.0).

    After display/UAC/installer changes ImageGrab can keep failing
    on stale DC handles; a fresh GDI grab with brand-new DCs often
    works when ImageGrab does not. All handles are created and
    released per call — nothing cached to go stale.
    """
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.windll.user32
    gdi32 = ctypes.windll.gdi32
    width = user32.GetSystemMetrics(0)
    height = user32.GetSystemMetrics(1)
    if width <= 0 or height <= 0:
        raise CaptureUnavailable(CAPTURE_FAILED)
    screen_dc = user32.GetDC(0)
    if not screen_dc:
        raise CaptureUnavailable(CAPTURE_FAILED)
    mem_dc = gdi32.CreateCompatibleDC(screen_dc)
    bitmap = gdi32.CreateCompatibleBitmap(screen_dc, width, height)
    if not mem_dc or not bitmap:
        if bitmap:
            gdi32.DeleteObject(bitmap)
        if mem_dc:
            gdi32.DeleteDC(mem_dc)
        user32.ReleaseDC(0, screen_dc)
        raise CaptureUnavailable(CAPTURE_FAILED)
    old = gdi32.SelectObject(mem_dc, bitmap)
    try:
        SRCCOPY = 0x00CC0020
        if not gdi32.BitBlt(mem_dc, 0, 0, width, height,
                            screen_dc, 0, 0, SRCCOPY):
            raise CaptureUnavailable(CAPTURE_FAILED)

        class BITMAPINFOHEADER(ctypes.Structure):
            _fields_ = [("biSize", wintypes.DWORD),
                        ("biWidth", wintypes.LONG),
                        ("biHeight", wintypes.LONG),
                        ("biPlanes", wintypes.WORD),
                        ("biBitCount", wintypes.WORD),
                        ("biCompression", wintypes.DWORD),
                        ("biSizeImage", wintypes.DWORD),
                        ("biXPelsPerMeter", wintypes.LONG),
                        ("biYPelsPerMeter", wintypes.LONG),
                        ("biClrUsed", wintypes.DWORD),
                        ("biClrImportant", wintypes.DWORD)]

        header = BITMAPINFOHEADER()
        header.biSize = ctypes.sizeof(BITMAPINFOHEADER)
        header.biWidth = width
        header.biHeight = -height  # top-down
        header.biPlanes = 1
        header.biBitCount = 32
        header.biCompression = 0  # BI_RGB
        buf = ctypes.create_string_buffer(width * height * 4)
        lines = gdi32.GetDIBits(mem_dc, bitmap, 0, height, buf,
                                ctypes.byref(header), 0)
        if not lines:
            raise CaptureUnavailable(CAPTURE_FAILED)
        img = Image.frombuffer("RGBX", (width, height), buf,
                               "raw", "BGRX", 0, 1)
        return img.convert("RGB")
    finally:
        gdi32.SelectObject(mem_dc, old)
        gdi32.DeleteObject(bitmap)
        gdi32.DeleteDC(mem_dc)
        user32.ReleaseDC(0, screen_dc)


_DESKTOP_TLS = threading.local()


def _desktop_name(user32, handle):
    from ctypes import wintypes
    import ctypes
    needed = wintypes.DWORD(0)
    user32.GetUserObjectInformationW(handle, 2, None, 0,
                                     ctypes.byref(needed))
    if not needed.value:
        return ""
    buf = ctypes.create_unicode_buffer(needed.value // 2 + 1)
    if user32.GetUserObjectInformationW(handle, 2, buf, needed.value,
                                        ctypes.byref(needed)):
        return buf.value or ""
    return ""


def attach_thread_to_input_desktop_diag() -> dict:
    """Attach THIS thread to Default ONLY on a real mismatch.

    0.3.6 audit: the old code compared desktop *handles* (a fresh
    OpenInputDesktop handle never equals GetThreadDesktop's), so
    it called SetThreadDesktop before every injection. That can
    fail (thread already has windows/hooks) and leave the thread
    on a non-input desktop, where SendInput returns 0 /
    ERROR_ACCESS_DENIED — exactly the 2026-12-26 log (cursor
    moved by SetCursorPos, every SendInput win_error=5).
    Now: compare desktop NAMES; same name = no call at all.
    Secure desktop (Winlogon) is never attached, by name check
    on the opened handle before any SetThreadDesktop.
    """
    diag = {"thread_desktop": None, "input_desktop": None,
            "attached": False, "action": "none", "error": 0}
    if not IS_WINDOWS:
        return diag
    if consent_running():
        diag["action"] = "refused_consent"
        return diag
    try:
        import ctypes
        from ctypes import wintypes
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        user32.OpenInputDesktop.argtypes = [wintypes.DWORD,
                                            wintypes.BOOL,
                                            wintypes.DWORD]
        user32.OpenInputDesktop.restype = wintypes.HANDLE
        user32.SetThreadDesktop.argtypes = [wintypes.HANDLE]
        user32.SetThreadDesktop.restype = wintypes.BOOL
        user32.GetThreadDesktop.argtypes = [wintypes.DWORD]
        user32.GetThreadDesktop.restype = wintypes.HANDLE
        user32.CloseDesktop.argtypes = [wintypes.HANDLE]
        user32.CloseDesktop.restype = wintypes.BOOL
        user32.GetUserObjectInformationW.argtypes = [
            wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
            wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        user32.GetUserObjectInformationW.restype = wintypes.BOOL
        kernel32.GetCurrentThreadId.restype = wintypes.DWORD
        cur = user32.GetThreadDesktop(kernel32.GetCurrentThreadId())
        diag["thread_desktop"] = _desktop_name(user32, cur) or None
        hdesk = user32.OpenInputDesktop(0, False, 0x0001 | 0x0002)
        if not hdesk:
            diag["error"] = ctypes.get_last_error()
            diag["action"] = "open_failed"
            return diag
        diag["input_desktop"] = _desktop_name(user32, hdesk) or None
        if (diag["input_desktop"] or "").lower() != "default":
            user32.CloseDesktop(hdesk)
            diag["action"] = "refused_non_default"
            return diag
        if (diag["thread_desktop"] or "").lower() == "default":
            # Already on Default: SetThreadDesktop would be a
            # needless, failable call. This is the normal case.
            user32.CloseDesktop(hdesk)
            diag["attached"] = True
            diag["action"] = "already_default"
            return diag
        if not user32.SetThreadDesktop(hdesk):
            diag["error"] = ctypes.get_last_error()
            diag["action"] = "set_failed"
            user32.CloseDesktop(hdesk)
            return diag
        old = getattr(_DESKTOP_TLS, "handle", None)
        _DESKTOP_TLS.handle = hdesk
        if old:
            user32.CloseDesktop(old)
        diag["attached"] = True
        diag["action"] = "attached"
        return diag
    except Exception as exc:
        diag["action"] = "exception"
        diag["error"] = str(exc)[:80]
        return diag


def attach_thread_to_input_desktop() -> bool:
    return bool(attach_thread_to_input_desktop_diag()["attached"])


def _grab_image(Image, ImageGrab):
    """Primary ImageGrab, then fresh-handle fallbacks (0.2.0).

    Display mode changes, UAC desktop switches and installer
    restarts can leave the first grab path failing while another
    works. Try each in turn; only give up when all fail. This
    only ever grabs the Default desktop — _capture_frame
    refuses the secure desktop before reaching here.
    """
    errors = []
    for attempt in ("grab", "grab_all", "gdi"):
        try:
            if attempt == "grab":
                return ImageGrab.grab()
            if attempt == "grab_all":
                try:
                    return ImageGrab.grab(all_screens=True)
                except TypeError:
                    continue
            if IS_WINDOWS:
                return _grab_gdi(Image)
        except CaptureUnavailable:
            raise
        except Exception as exc:
            errors.append(f"{attempt}:{type(exc).__name__}")
    raise CaptureUnavailable(CAPTURE_FAILED)


def _capture_frame(width: int, quality: int, prev_thumb: bytes | None = None,
                   force_encode: bool = True, cheap: bool = False):
    """Grab + resize + (maybe) JPEG-encode one frame.

    Returns (jpeg_or_None, width, height, thumb_bytes). Raises
    CaptureUnavailable with a reason code when the screen cannot be
    grabbed (secure desktop during a UAC prompt, grab failure).
    jpeg is None when the screen is visually unchanged since
    prev_thumb and force_encode is False — the caller then keeps
    serving the previous frame (304 to up-to-date clients) instead
    of burning CPU re-encoding an identical picture on a low-RAM PC.
    Change detection uses a 160x90 grayscale thumbnail; a forced
    encode at least once a second (broker policy) still catches
    sub-threshold changes such as a lone cursor move.
    """
    desktop = input_desktop_name()
    if secure_desktop_active(desktop):
        # UAC prompt / lock screen on the secure desktop: never
        # captured, by design. Report it honestly instead of
        # serving a stale frame that looks frozen; the user
        # approves on the PC (or launches installers from the
        # phone's Install app button, so no prompt appears).
        raise CaptureUnavailable(CAPTURE_SECURE)
    if IS_WINDOWS:
        # Re-attach to the Default desktop (refuses secure).
        attach_thread_to_input_desktop()
    try:
        from PIL import Image, ImageGrab
    except Exception:
        raise CaptureUnavailable(CAPTURE_FAILED)
    try:
        img = _grab_image(Image, ImageGrab)
    except CaptureUnavailable:
        # 0.3.0 real log: grab raised capture_failed while
        # consent.exe held the secure desktop, so the watchdog
        # restart-looped a healthy server. Consent/unreadable
        # desktop + grab failure = secure_desktop, not failure.
        if IS_WINDOWS and (desktop is None or consent_running()):
            raise CaptureUnavailable(CAPTURE_SECURE)
        raise
    except Exception:
        # A grab failure while the desktop name is unreadable is
        # most often the secure desktop switching in.
        raise CaptureUnavailable(
            CAPTURE_SECURE if desktop is None and IS_WINDOWS
            else CAPTURE_FAILED)
    if img.mode != "RGB":
        img = img.convert("RGB")
    if width and img.width > width:
        # BILINEAR + reducing_gap is far cheaper than the default
        # BICUBIC on a Chrome-heavy 3.9 GB PC and looks the same at
        # phone size; the old per-request BICUBIC resize was a major
        # freeze contributor.
        img = img.resize((width, max(1, int(img.height * width / img.width))),
                         Image.BILINEAR, reducing_gap=2.0)
        # 0.2.3: downscaling softens text (user: "আগে clear আসতো এখন
        # ঝাপসা"). A light unsharp mask after resize restores edge
        # contrast on text/UI at negligible CPU cost.
        if not cheap:  # Install Mode: no unsharp (GIL/CPU) at all
            try:
                from PIL import ImageFilter
                img = img.filter(ImageFilter.UnsharpMask(
                    radius=1.2, percent=68, threshold=2))
            except Exception:
                pass
    thumb = img.resize((80, 45) if cheap else (160, 90), Image.BILINEAR).convert("L").tobytes()
    if (IS_WINDOWS and desktop is None and prev_thumb is not None
            and max(thumb) <= 8 and max(prev_thumb) > 8):
        # Sudden all-black frame and the input desktop cannot be
        # read: the secure desktop (UAC) taking over presents
        # exactly like this to a normal-desktop capture. Keep the
        # last real frame on the phone and say why. (A genuinely
        # black screen from the start — prev also black — passes
        # through normally.)
        raise CaptureUnavailable(CAPTURE_SECURE)
    if prev_thumb is not None and not force_encode and len(prev_thumb) == len(thumb):
        differing = sum(1 for a, b in zip(thumb[::4], prev_thumb[::4]) if abs(a - b) > 12) * 4
        if differing <= len(thumb) * 0.0005:   # <=0.05% of pixels moved
            return None, img.width, img.height, thumb
    buf = io.BytesIO()
    # subsampling=1 (4:2:2) instead of default 4:2:0: coloured text
    # edges stay crisp instead of bleeding — big perceived-sharpness
    # win for a desktop screen at a modest size cost.
    img.save(buf, "JPEG", quality=quality, subsampling=2 if cheap else 1)
    return buf.getvalue(), img.width, img.height, thumb


def grab_jpeg(width: int = 720, quality: int = 55) -> bytes | None:
    try:
        result = _capture_frame(width, quality)
    except CaptureUnavailable:
        return None
    return result[0] if result else None


# Adaptive stream profiles, sharpest first (0.2.3 quality floor).
# User screenshot: screen went blurry — the old ladder fell to
# 640/q40 on ordinary lag spikes (install/Chrome busy) and crawled
# back up (12 good frames + 3 s cooldown per step), so it lived at
# the bottom. Now HD (default) never goes below 1152/q65 in normal
# adaptation; 960/800 are EMERGENCY-only (sustained extreme lag),
# and 640 is gone from HD entirely. Auto keeps a lower floor for
# weak Wi-Fi but still only touches 640 in a true emergency.
STREAM_PROFILES_HD = ((1600, 72), (1440, 70), (1280, 68), (1152, 65))
STREAM_EMERGENCY_HD = ((960, 55), (800, 50))
STREAM_PROFILES_AUTO = ((1280, 68), (1152, 65), (960, 58), (800, 52))
STREAM_EMERGENCY_AUTO = ((640, 45),)
STREAM_PROFILES = STREAM_PROFILES_HD  # back-compat alias (tests/stats)


def stream_ladder(mode: str):
    return (STREAM_PROFILES_AUTO + STREAM_EMERGENCY_AUTO
            if mode == "auto" else
            STREAM_PROFILES_HD + STREAM_EMERGENCY_HD)


def stream_floor_idx(mode: str) -> int:
    """Last index normal adaptation may reach; beyond = emergency."""
    return (len(STREAM_PROFILES_AUTO) - 1 if mode == "auto"
            else len(STREAM_PROFILES_HD) - 1)
STREAM_TARGET_PERIOD = 0.10        # capture at most ~10 fps
STREAM_BUSY_PERIOD = 0.35          # ~3 fps while PC busy installing
STREAM_BUSY_MAX_WIDTH = 960        # cheap encode while saturated
STREAM_BUSY_QUALITY = 55
STREAM_INSTALL_WIDTH = 800         # 0.2.8 Install Mode
STREAM_INSTALL_QUALITY = 50
STREAM_INSTALL_PERIOD = 0.20       # 5 fps during install
STREAM_DEMAND_TTL = 6.0            # stop capturing when nobody watches
STREAM_FORCE_ENCODE_AFTER = 1.0    # re-encode at least 1x/s (cursor)
STREAM_SECURE_RETRY = 0.25         # poll for UAC approval ending
STREAM_ERROR_RETRY = 0.75          # capture-failure retry pace
# A frame older than this while capture is failing is "stale": the
# phone is told screen_busy (with the reason) instead of a 304 that
# would make a stuck picture look like a live unchanged screen.
STREAM_STALE_AFTER = 2.5


INSTALLER_NAMES = {
    "msiexec.exe", "consent.exe", "trustedinstaller.exe", "tiworker.exe",
    "wuauclt.exe", "usoclient.exe", "setuphost.exe", "vcredist_x64.exe",
    "vcredist_x86.exe", "vc_redist.x64.exe", "vc_redist.x86.exe",
    "dotnet-runtime.exe", "windows10upgraderapp.exe", "setupprep.exe",
}
INSTALLER_HINTS = ("setup", "install", "unins", "updater", "update")

def installer_from_processes(rows):
    """(active, display_name) from [(name, exe_path), ...] (0.2.8).
    Pure/testable. Generic setup/install names count only from
    Downloads/Temp/Desktop (where user-run installers live), so a
    random background 'updater' never triggers Install Mode."""
    for name, exe in rows:
        n = (name or "").lower(); e = (exe or "").lower().replace("/", "\\")
        if n in INSTALLER_NAMES:
            return True, name
        if any(h in n for h in INSTALLER_HINTS) and any(
                d in e for d in ("\\downloads\\", "\\temp\\", "\\desktop\\")):
            return True, name
    return False, ""

def detect_installer():
    if psutil is None:
        return False, ""
    rows = []
    try:
        for proc in psutil.process_iter(["name", "exe"]):
            try:
                rows.append((proc.info.get("name") or "",
                             proc.info.get("exe") or ""))
            except Exception:
                continue
    except Exception:
        return False, ""
    return installer_from_processes(rows)

class FrameBroker:
    """Dedicated capture thread serving latest-frame-only.

    0.1.6 anti-freeze overhaul. Before, every /screen.jpg poll ran
    ImageGrab + resize + JPEG encode inside the request thread, so a
    slow capture (low-RAM PC, Chrome busy) directly froze the phone
    picture, and unchanged screens were re-encoded ~6x/s. Now one
    capture thread owns grabbing/encoding, drops stale frames (only
    the newest is kept — no queue to fall behind), and request
    threads just hand out the cached bytes instantly. Other
    endpoints (status/apps/file polls) can never block the screen.

    0.1.7 install resilience: capture failures carry reason codes
    (secure_desktop / pc_busy / capture_failed), the capture thread
    runs at NORMAL priority (0.2.4: below-normal starved capture
    indefinitely under installer saturation — frozen picture),
    temporarily caps encode at 960/q55 while saturated so frames
    keep flowing, and health() reports state without touching
    capture so the phone can tell "PC alive, screen busy" from
    "PC gone".
    """

    def __init__(self, capture_fn=None) -> None:
        self._capture = capture_fn or _capture_frame
        self._cond = threading.Condition()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._seq = 0
        self._jpeg: bytes | None = None
        self._width = 0
        self._height = 0
        self._ts_wall = 0.0          # epoch seconds of latest frame
        self._ts_mono = 0.0
        self._thumb: bytes | None = None
        self._last_encode_mono = 0.0
        self._last_checked_mono = 0.0
        self._last_demand_mono = 0.0
        self._max_width = STREAM_PROFILES[0][0]
        self._profile_idx = 0
        self._quality_mode = "hd"   # 0.2.3: HD default
        self._extreme_streak = 0
        self._last_adapt_mono = 0.0
        self._good_streak = 0
        self._capture_errors = 0
        self._last_req_width = 0
        self._encoded_frames = 0
        self._skipped_unchanged = 0
        # 0.1.7 capture-state tracking (health endpoint reads these)
        self._state = CAPTURE_STARTING
        self._state_since_mono = time.monotonic()
        self._consecutive_failures = 0
        self._last_success_mono = 0.0
        self._capture_ms_ema = 0.0
        self._target_period = STREAM_TARGET_PERIOD
        self._load_checked_mono = 0.0
        self._pc_busy = False
        self._install_mode = False
        self._installer_name = ""
        self._install_since_mono = 0.0
        self._detector_thread = None
        # 0.2.0 self-healing: how long capture has been failing,
        # how many times we re-initialised it, when the phone last
        # asked for a frame (watchdog must not restart an idle PC).
        self._failing_since_mono = 0.0
        self._reinit_count = 0
        self._last_reinit_mono = 0.0

    # -- lifecycle ---------------------------------------------------
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True,
                                        name="wincare-capture")
        self._thread.start()
        if self._detector_thread is None or not self._detector_thread.is_alive():
            self._detector_thread = threading.Thread(
                target=self._detect_loop, daemon=True,
                name="wincare-install-detect")
            self._detector_thread.start()

    def _detect_loop(self) -> None:
        # Separate thread, psutil OUTSIDE broker lock (0.2.8 root
        # cause: load check ran in capture thread holding _cond,
        # blocking health/request/input-adjacent paths under load).
        while not self._stop.is_set():
            active, name = detect_installer() if IS_WINDOWS else (self._install_mode, self._installer_name)
            busy = False
            if psutil is not None:
                try:
                    busy = (psutil.cpu_percent(interval=None) >= 85
                            or psutil.virtual_memory().percent >= 90)
                except Exception:
                    busy = False
            with self._cond:
                if active and not self._install_mode:
                    self._install_since_mono = time.monotonic()
                    log_event("install_mode_on", name or "installer")
                if self._install_mode and not active:
                    log_event("install_mode_off",
                              f"after {time.monotonic()-self._install_since_mono:.0f}s")
                self._install_mode = active
                self._installer_name = name if active else ""
                self._pc_busy = busy or active
                self._cond.notify_all()
            self._stop.wait(2.0 if active else 3.0)

    def install_info(self) -> dict:
        with self._cond:
            return {"install_mode": self._install_mode,
                    "installer": self._installer_name,
                    "secure_desktop": (
                        self._installer_name.lower() == "consent.exe"),
                    "install_for_ms": int((time.monotonic()-self._install_since_mono)*1000) if self._install_mode and self._install_since_mono else 0}

    def stop(self) -> None:
        self._stop.set()
        with self._cond:
            self._cond.notify_all()
        if self._thread:
            self._thread.join(timeout=2)
            self._thread = None

    # -- client side ---------------------------------------------------
    def request(self, since: int = 0, max_width: int = 1600,
                lag_ms: float | None = None, wait_s: float = 0.30,
                quality_mode: str = "hd"):
        """Latest frame dict, or None if capture is unavailable.

        Waits briefly for a frame newer than `since` (so a healthy
        client gets ~10 fps without busy polling), then returns the
        cached frame immediately — never blocks on capture/encode.
        `changed` is False when seq == since (caller answers 304).
        """
        deadline = time.monotonic() + max(0.0, wait_s)
        with self._cond:
            self._last_demand_mono = time.monotonic()
            if max_width:
                self._max_width = max(320, min(1920, int(max_width)))
            mode = "auto" if quality_mode == "auto" else "hd"
            if mode != self._quality_mode:
                self._quality_mode = mode
                self._profile_idx = 0   # new ladder: start sharp
                self._good_streak = 0
                self._extreme_streak = 0
            self._adapt(lag_ms)
            while True:
                stale = self._is_stale_locked(time.monotonic())
                if self._jpeg is not None and self._seq != since and not stale:
                    break
                # Stale frame while capture recovers (UAC just
                # approved): wait out the brief window for the fresh
                # frame instead of answering 503 one last time.
                remaining = deadline - time.monotonic()
                if remaining <= 0 or self._stop.is_set():
                    break
                self._cond.wait(timeout=remaining)
                self._last_demand_mono = time.monotonic()
            if self._jpeg is None:
                return None
            now_mono = time.monotonic()
            age_ms = max(0, int((now_mono - self._ts_mono) * 1000))
            return {
                "seq": self._seq,
                "jpeg": self._jpeg,
                "width": self._width,
                "height": self._height,
                "ts_ms": int(self._ts_wall * 1000),
                "age_ms": age_ms,
                "changed": self._seq != since,
                "profile": stream_ladder(self._quality_mode)[self._profile_idx],
                "state": self._state,
                # Stale = capture is failing and this frame is old:
                # the HTTP layer answers 503 screen_busy + reason so
                # the phone shows "PC busy / permission screen"
                # instead of a frozen picture labelled live.
                "stale": self._is_stale_locked(now_mono),
                "install_mode": self._install_mode,
                "installer": self._installer_name,
            }

    def _is_stale_locked(self, now: float) -> bool:
        """Frame too old to call live (0.2.4 install freeze).

        Before, stale required a failure state: a capture thread
        starved by installer CPU/RAM saturation kept state
        pc_busy/ok, so the phone got 304s over a frozen picture
        forever. Now age + no successful capture check for
        STREAM_STALE_AFTER is stale whatever the state (unchanged
        screens refresh the timestamp on every successful check,
        so a genuinely static desktop never goes stale). Caller
        holds the lock."""
        if not self._ts_mono:
            return False
        last_ok = self._last_success_mono or self._ts_mono
        return (now - self._ts_mono > STREAM_STALE_AFTER
                and now - last_ok > STREAM_STALE_AFTER)

    def _adapt(self, lag_ms: float | None) -> None:
        """Quality adaptation with a floor (0.2.3).

        Down: only on lag >1200 ms, at most one step / 4 s, and
        NEVER below the mode floor (HD 1152/q65) unless lag is
        extreme (>2500 ms) sustained across several reports — then
        emergency steps (960, then 800; Auto may reach 640).
        Up: fast recovery — lag <600 ms for 4 reports, one step /
        1.5 s, two steps when lag is very low (<250 ms), so a
        transient install/Chrome spike no longer leaves the
        picture blurry for minutes. Caller holds the lock.
        """
        if lag_ms is None:
            return
        now = time.monotonic()
        ladder = stream_ladder(self._quality_mode)
        floor = stream_floor_idx(self._quality_mode)
        if lag_ms > 2500:
            self._extreme_streak += 1
        else:
            self._extreme_streak = 0
        if lag_ms > 1200:
            self._good_streak = 0
            limit = (len(ladder) - 1
                     if self._extreme_streak >= 4 else floor)
            if (self._profile_idx < limit
                    and now - self._last_adapt_mono >= 4.0):
                self._profile_idx += 1
                self._last_adapt_mono = now
        elif lag_ms < 600:
            self._good_streak += 1
            if (self._profile_idx > 0 and self._good_streak >= 4
                    and now - self._last_adapt_mono >= 1.5):
                step = 2 if lag_ms < 250 else 1
                self._profile_idx = max(0, self._profile_idx - step)
                self._last_adapt_mono = now
                self._good_streak = 0
        else:
            self._good_streak = 0

    def stats(self) -> dict:
        with self._cond:
            return {"seq": self._seq, "profile_idx": self._profile_idx,
                    "profile": stream_ladder(self._quality_mode)[self._profile_idx],
                    "quality_mode": self._quality_mode,
                    "encoded": self._encoded_frames,
                    "skipped_unchanged": self._skipped_unchanged,
                    "capture_errors": self._capture_errors,
                    "state": self._state,
                    "consecutive_failures": self._consecutive_failures,
                    "capture_ms": round(self._capture_ms_ema),
                    "target_fps": round(1.0 / self._target_period, 1),
                    "reinits": self._reinit_count}

    def health(self) -> dict:
        """Capture state for /api/health. Reads broker fields only —
        never grabs, encodes or waits on the capture thread, so it
        answers fast even while an install saturates the PC."""
        now = time.monotonic()
        with self._cond:
            # 0.3.0: consent.exe installer + capture_failed is the
            # UAC secure desktop, whatever the grab path reported.
            state = self._state
            if (self._installer_name.lower() == "consent.exe"
                    and state == CAPTURE_FAILED):
                state = CAPTURE_SECURE
            return {
                "state": state,
                "secure_desktop": state == CAPTURE_SECURE,
                "seq": self._seq,
                "frame_age_ms": (max(0, int((now - self._ts_mono) * 1000))
                                 if self._ts_mono else None),
                "state_for_ms": int((now - self._state_since_mono) * 1000),
                "consecutive_failures": self._consecutive_failures,
                "capture_ms": round(self._capture_ms_ema),
                "target_fps": round(1.0 / self._target_period, 1),
                "pc_busy": self._pc_busy or self._state == CAPTURE_BUSY,
                "failing_for_ms": (
                    int((now - self._failing_since_mono) * 1000)
                    if self._failing_since_mono else 0),
                "last_success_age_ms": (
                    int((now - self._last_success_mono) * 1000)
                    if self._last_success_mono else None),
                "demand_age_ms": (
                    int((now - self._last_demand_mono) * 1000)
                    if self._last_demand_mono else None),
                "reinits": self._reinit_count,
                "quality_mode": self._quality_mode,
                "profile": stream_ladder(self._quality_mode)[self._profile_idx],
                "effective_profile": self._effective_profile(),
                "capture_thread_alive": bool(
                    self._thread and self._thread.is_alive()),
                "stale": self._is_stale_locked(now),
                "install_mode": self._install_mode,
                "installer": self._installer_name,
            }

    def _set_state_locked(self, state: str) -> None:
        if state != self._state:
            old = self._state
            self._state = state
            self._state_since_mono = time.monotonic()
            if state != CAPTURE_OK or old not in (CAPTURE_OK, CAPTURE_STARTING):
                log_event("capture_state", f"{old} -> {state}")

    # -- capture thread ------------------------------------------------
    def _effective_profile(self):
        if self._install_mode:
            return STREAM_INSTALL_WIDTH, STREAM_INSTALL_QUALITY
        width, quality = stream_ladder(self._quality_mode)[self._profile_idx]
        width = min(width, self._max_width)
        if self._pc_busy or self._capture_ms_ema > 250:
            # Installer saturation (0.2.4): temporarily encode
            # cheap 960/q55 so frames keep flowing on a 3.9 GB PC;
            # HD profile restores by itself when load drops. This
            # is a busy cap, not the quality ladder falling.
            width = min(width, STREAM_BUSY_MAX_WIDTH)
            quality = min(quality, STREAM_BUSY_QUALITY)
        return width, quality

    def _check_pc_load_locked(self) -> None:
        """Cheap saturation check (≤1 per 2 s, non-blocking psutil):
        an installer + antivirus scan on a 3.9 GB PC pins CPU/RAM;
        capture then slows to ~2 fps instead of competing."""
        now = time.monotonic()
        if now - self._load_checked_mono < 1.0:
            return
        self._load_checked_mono = now
        busy = False
        if psutil is not None:
            try:
                busy = (psutil.cpu_percent(interval=None) >= 85
                        or psutil.virtual_memory().percent >= 90)
            except Exception:
                busy = False
        self._pc_busy = busy

    def _run(self) -> None:
        if IS_WINDOWS:
            # NORMAL priority (0.2.4): below-normal starved capture
            # indefinitely while an installer + antivirus saturated
            # the PC — screen froze and never resumed. Capture is
            # one cheap thread; the installer still gets its CPU.
            try:
                import ctypes

                kernel32 = ctypes.windll.kernel32
                kernel32.SetThreadPriority(kernel32.GetCurrentThread(), 0)
            except Exception:
                pass
        while not self._stop.is_set():
            with self._cond:
                idle = time.monotonic() - self._last_demand_mono > STREAM_DEMAND_TTL
                width, quality = self._effective_profile()
                prev_thumb = self._thumb
                install = self._install_mode
                force = (
                    self._jpeg is None
                    or time.monotonic() - self._last_encode_mono
                    >= (2.0 if self._install_mode else STREAM_FORCE_ENCODE_AFTER)
                    or width != self._last_req_width)
            if idle:
                self._stop.wait(0.2)
                continue
            started = time.monotonic()
            failure = None
            try:
                with self._cond:
                    self._last_req_width = width
                try:
                    result = self._capture(width, quality, prev_thumb, force,
                                           cheap=install)
                except TypeError:
                    result = self._capture(width, quality, prev_thumb, force)
                if result is None:      # legacy fake/None = failure
                    failure = CAPTURE_FAILED
            except CaptureUnavailable as exc:
                result, failure = None, exc.reason
            except Exception:
                result, failure = None, CAPTURE_FAILED
            now = time.monotonic()
            elapsed = now - started
            with self._cond:
                self._last_checked_mono = now
                if (failure == CAPTURE_FAILED
                        and self._installer_name.lower() == "consent.exe"):
                    failure = CAPTURE_SECURE
                if failure is not None:
                    self._capture_errors += 1
                    self._consecutive_failures += 1
                    if not self._failing_since_mono:
                        self._failing_since_mono = now
                    # Capture re-init (0.2.0): after display/UAC/
                    # installer changes the grab path can stay dead
                    # on stale state. Periodically drop every cached
                    # reference (thumbnail, width, profile) so the
                    # next attempt is a completely fresh capture;
                    # _grab_image itself tries fresh GDI handles.
                    if (self._consecutive_failures in (5, 15, 30, 60)
                            or (self._consecutive_failures > 60
                                and now - self._last_reinit_mono > 30)):
                        self._reinit_count += 1
                        self._last_reinit_mono = now
                        self._thumb = None
                        self._last_req_width = 0
                        self._profile_idx = 0
                        log_event(
                            "capture_reinit",
                            f"#{self._reinit_count} after "
                            f"{self._consecutive_failures} failures "
                            f"({failure})")
                    self._set_state_locked(failure)
                    self._cond.notify_all()
                    # UAC: poll briskly so the picture resumes the
                    # moment the user approves on the PC. Other
                    # failures: back off, never spin against a
                    # saturated PC.
                    wait = (STREAM_SECURE_RETRY if failure == CAPTURE_SECURE
                            else STREAM_ERROR_RETRY)
                else:
                    jpeg, w, h, thumb = result
                    self._thumb = thumb
                    if self._failing_since_mono:
                        log_event(
                            "capture_recovered",
                            f"after {now - self._failing_since_mono:.0f}s "
                            f"({self._consecutive_failures} failures, "
                            f"{self._reinit_count} reinits)")
                        self._failing_since_mono = 0.0
                    self._consecutive_failures = 0
                    self._last_success_mono = now
                    capture_ms = elapsed * 1000
                    self._capture_ms_ema = (
                        capture_ms if not self._capture_ms_ema
                        else 0.7 * self._capture_ms_ema + 0.3 * capture_ms)
                    slow = self._install_mode or  self._capture_ms_ema > 250 or self._pc_busy
                    self._set_state_locked(CAPTURE_BUSY if slow else CAPTURE_OK)
                    # Adaptive pace: ~10 fps normally, down to ~2 fps
                    # while capture itself is slow / PC saturated —
                    # frames keep flowing, server never blocks.
                    self._target_period = (
                        STREAM_INSTALL_PERIOD if self._install_mode else
                        STREAM_BUSY_PERIOD if slow else
                        max(STREAM_TARGET_PERIOD,
                            min(STREAM_BUSY_PERIOD, elapsed * 1.2)))
                    if jpeg is None:
                        self._skipped_unchanged += 1
                        # Screen checked just now and unchanged:
                        # the cached frame IS current. Refresh its
                        # timestamp so frame age stays honest and a
                        # static desktop never looks frozen/stale.
                        self._ts_wall = time.time()
                        self._ts_mono = now
                    else:
                        self._seq += 1
                        self._jpeg = jpeg
                        self._width, self._height = w, h
                        self._ts_wall = time.time()
                        self._ts_mono = now
                        self._last_encode_mono = now
                        self._encoded_frames += 1
                    self._cond.notify_all()
                    wait = max(0.01, self._target_period - elapsed)
            # Never catch up through a backlog (latest frame only);
            # a slow capture simply means the next frame is newer.
            self._stop.wait(wait)


def _first_existing(*paths):
    for p in paths:
        p = os.path.expandvars(p)
        if os.path.exists(p):
            return p
    return None


LAUNCHERS = {k: v for k, v in {
    "Chrome": _first_existing(r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                              r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
    "Brave": _first_existing(r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
                             r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\Application\brave.exe"),
    "Edge": _first_existing(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
    "Files": r"C:\Windows\explorer.exe" if IS_WINDOWS else None,
    "Task Manager": r"C:\Windows\System32\Taskmgr.exe" if IS_WINDOWS else None,
    "Notepad": r"C:\Windows\System32\notepad.exe" if IS_WINDOWS else None,
}.items() if v}


def power_action(action: str) -> bool:
    if not IS_WINDOWS:
        return False
    commands = {
        "shutdown": ["shutdown", "/s", "/t", "30"],
        "restart": ["shutdown", "/r", "/t", "30"],
        "cancel": ["shutdown", "/a"],
        "sleep": ["rundll32.exe", "powrprof.dll,SetSuspendState", "0,1,0"],
        "lock": ["rundll32.exe", "user32.dll,LockWorkStation"],
    }
    if action == "screenoff":
        import ctypes

        ctypes.windll.user32.SendMessageW(0xFFFF, 0x0112, 0xF170, 2)
        return True
    cmd = commands.get(action)
    if not cmd:
        return False
    subprocess.Popen(cmd, creationflags=0x08000000, close_fds=True)
    return True


class _HttpServer(ThreadingHTTPServer):
    daemon_threads = True        # a stuck client can never block shutdown
    block_on_close = False
    request_queue_size = 64

    def handle_error(self, request, client_address):
        # A phone closing a keep-alive socket mid-stream is normal,
        # not a server error worth a traceback.
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, BrokenPipeError,
                            ConnectionAbortedError, TimeoutError)):
            return
        super().handle_error(request, client_address)


class RemoteServer:
    def __init__(self, port: int = 8765, capture_fn=None) -> None:
        self.port = port
        self.pairing = PairingManager()
        self.injector = InputInjector()
        self.input_worker = InputWorker(self.injector)
        self.lan_ip_current = lan_ip()
        self.hostname = socket.gethostname()
        self.tracker = ft.TransferTracker()
        self.outgoing = ft.OutgoingQueue()
        self.broker = FrameBroker(capture_fn=capture_fn)
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._started_mono = 0.0
        self._cache: dict = {}
        self._cache_lock = threading.Lock()
        self.stop_requested = False
        self._last_client_mono: dict = {}
        # UDP broadcast discovery (0.2.2): phone finds this PC with
        # no IP typed. Identity only — no secret, token proof still
        # happens over HTTP before the phone trusts the address.
        self.discovery = DiscoveryResponder(port, self.identity)

    @property
    def elevated(self) -> bool:
        """Administrator mode (0.2.1): True when this server runs
        elevated via the scheduled task, so phone touch/keyboard
        reaches installer windows, and installers launched from
        the phone (Install app, 0.3.1) open elevated with no UAC
        approve screen at all."""
        return bool(self.injector.self_elevated())

    def identity(self) -> dict:
        """Who this PC is, for phone rediscovery after an IP change.
        pc_id is a stable random id (not a secret); the phone matches
        it before presenting its pairing token, so the token is only
        ever sent to its own PC."""
        return {"server": "wincare", "version": __version__,
                "pc_id": pc_id(), "hostname": self.hostname,
                "lan_ip": self.lan_ip_current, "port": self.port,
                "install_app": True,
                "discovery": "udp-broadcast"}

    def _cached(self, key, ttl, fn):
        """Short-TTL cache so status/apps polls (cpu_percent blocks
        0.2 s, process iteration walks every process) cannot starve
        the screen stream on a low-RAM PC."""
        now = time.monotonic()
        with self._cache_lock:
            hit = self._cache.get(key)
            if hit and now - hit[0] < ttl:
                return hit[1]
        value = fn()
        with self._cache_lock:
            self._cache[key] = (time.monotonic(), value)
        return value

    @property
    def running(self) -> bool:
        return self._httpd is not None

    def start(self) -> None:
        if self.running:
            return
        outer = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "WinCarePro"
            protocol_version = "HTTP/1.1"   # keep-alive for fast transfers
            timeout = 30   # a dead/slow client thread dies, never hangs

            def setup(self):
                super().setup()
                try:
                    self.connection.settimeout(30)
                except OSError:
                    pass
                try:  # low latency + large socket buffers for throughput
                    self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, ft.CHUNK)
                    self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, ft.CHUNK)
                except OSError:
                    pass

            def log_message(self, *args):
                pass

            def _send(self, code, body, ctype="application/json", headers=None):
                if isinstance(body, (dict, list)):
                    body = json.dumps(body).encode()
                elif isinstance(body, str):
                    body = body.encode()
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                for name, value in (headers or {}).items():
                    self.send_header(name, str(value))
                self.end_headers()
                try:
                    self.wfile.write(body)
                except OSError:
                    pass

            def _device(self):
                return self._auth()[0]

            def _auth(self):
                """(device, None) when paired; else (None, (code, body)).

                Only a definitively revoked/unknown token gets
                401 pairing_revoked (the phone then asks for a new
                code). A transient store problem is 503 so the phone
                keeps its pairing and reconnects. No token at all is
                401 pairing_required.
                """
                header = self.headers.get("Authorization") or ""
                token = header[7:].strip() if header.startswith("Bearer ") else ""
                status, device = outer.pairing.validate_status(token)
                if status == "ok":
                    return device, None
                if status == "revoked":
                    return None, (401, {"error": "pairing_revoked"})
                if status == "store_error":
                    return None, (503, {"error": "pairing_store_unavailable"})
                return None, (401, {"error": "pairing_required"})

            def _authed(self):
                return self._device() is not None

            def _body(self):
                try:
                    n = int(self.headers.get("Content-Length") or 0)
                    return json.loads(self.rfile.read(min(n, 100000)) or b"{}")
                except Exception:
                    return {}

            def _control_ok(self):
                # Local control API: loopback only + token file only
                # this Windows user can read. Never reachable from LAN.
                if self.client_address[0] not in ("127.0.0.1", "::1"):
                    return False
                from .server_process import control_token
                import secrets as _s
                return _s.compare_digest(
                    self.headers.get("X-WinCare-Control") or "",
                    control_token())

            def do_GET(self):
                url = urlparse(self.path)
                if url.path == "/api/control/status":
                    if not self._control_ok():
                        return self._send(403, {"error": "control forbidden"})
                    return self._send(200, {
                        "ok": True, "version": __version__,
                        "elevated": outer.elevated,
                        "pid": os.getpid(), "port": outer.port,
                        "uptime_s": int(time.monotonic() - outer._started_mono),
                        "capture": outer.broker.health(),
                        "input": outer.input_worker.health(),
                        "identity": outer.identity(),
                        "transfers": outer.tracker.snapshot(),
                        "pending": outer.outgoing.all_pending(),
                        "log": recent_events(30),
                    })
                if url.path == "/api/identity":
                    # Unauthenticated by design (LAN only): lets the
                    # paired phone find its PC after an IP change
                    # WITHOUT spraying its pairing token at every
                    # address on the subnet. Contains no secret.
                    return self._send(200, outer.identity())
                _dev, err = self._auth()
                if err is not None:
                    return self._send(err[0], err[1])
                if url.path == "/screen.jpg":
                    dev_id = (_dev or {}).get("device_id", "?")
                    now_m = time.monotonic()
                    last = outer._last_client_mono.get(dev_id, 0)
                    if last and now_m - last > 10:
                        log_event("phone_reconnected",
                                  f"{(_dev or {}).get('name','phone')} back after "
                                  f"{int(now_m-last)}s gap")
                    outer._last_client_mono[dev_id] = now_m
                    q = parse_qs(url.query)
                    try:
                        w = max(320, min(1920, int(q.get("w", ["1280"])[0])))
                        since = max(0, int(q.get("since", ["0"])[0]))
                        lag = float(q["lag"][0]) if "lag" in q else None
                    except ValueError:
                        w, since, lag = 1600, 0, None
                    qmode = ("auto" if q.get("mode", ["hd"])[0] == "auto"
                             else "hd")
                    # Served from the capture thread's latest frame:
                    # this request never grabs/resizes/encodes, so it
                    # cannot freeze behind a slow capture.
                    frame = outer.broker.request(since=since, max_width=w,
                                                 lag_ms=lag, wait_s=0.6,
                                                 quality_mode=qmode)
                    if frame is None or frame["stale"]:
                        # PC is alive (this response proves it) but
                        # the screen cannot be captured right now:
                        # UAC secure desktop, install saturation,
                        # grab failure. Tell the phone the reason
                        # so it waits patiently with a clear message
                        # instead of "Reconnecting…" over a frozen
                        # picture. Pairing is untouched.
                        health = outer.broker.health()
                        return self._send(503, {
                            "error": "screen_busy",
                            "reason": health["state"],
                            "retry_ms": 500,
                            "seq": health["seq"],
                            "install_mode": health.get("install_mode", False),
                            "installer": health.get("installer", ""),
                            "secure_desktop": health.get("secure_desktop", False),
                            "elevated": outer.elevated,
                            "version": __version__,
                        }, headers={"X-Capture-State": health["state"],
                                    "X-Frame-Seq": health["seq"],
                                    "X-Install-Mode": "1" if health.get("install_mode") else "0",
                                    "X-Installer": health.get("installer", "")})
                    headers = {
                        "X-Frame-Seq": frame["seq"],
                        "X-Frame-Ts": frame["ts_ms"],
                        "X-Frame-Age-Ms": frame["age_ms"],
                        "X-Frame-Width": frame["width"],
                        "X-Frame-Height": frame["height"],
                        "X-Capture-State": frame["state"],
                        "X-Stream-Profile": f"{frame['profile'][0]}x"
                                            f"q{frame['profile'][1]}",
                        "X-Install-Mode": "1" if frame.get("install_mode") else "0",
                        "X-Installer": frame.get("installer", ""),
                    }
                    if not frame["changed"]:
                        return self._send(304, b"", "image/jpeg", headers)
                    return self._send(200, frame["jpeg"], "image/jpeg", headers)
                if url.path == "/api/health":
                    # Independent of capture: no grab, no encode, no
                    # psutil walk — answers even while an install
                    # saturates the PC, so the phone can tell
                    # "PC alive, screen busy" from "PC gone".
                    return self._send(200, {
                        "ok": True,
                        "server": "wincare",
                        "version": __version__,
                        "elevated": outer.elevated,
                        "install_app": True,
                        "uptime_s": int(time.monotonic()
                                        - outer._started_mono),
                        "capture": outer.broker.health(),
                        "input": outer.input_worker.health(),
                        "pc_id": pc_id(),
                        "hostname": outer.hostname,
                        "lan_ip": outer.lan_ip_current,
                    })
                if url.path == "/api/connlog":
                    return self._send(200, {"events": recent_events(50),
                                            "version": __version__})
                if url.path == "/api/status":
                    _inst = outer.broker.install_info()
                    if _inst["install_mode"]:
                        return self._send(200, {
                            "host": outer.hostname, "version": __version__,
                            "install_mode": True,
                            "installer": _inst["installer"],
                            "paused": "status paused during install"})
                    info = outer._cached("status", 2.0, system_info)
                    uptime = int(time.time() - psutil.boot_time()) if psutil else 0
                    return self._send(200, {
                        "host": outer.hostname, "version": __version__,
                        "pc_id": pc_id(),
                        "lan_ip": outer.lan_ip_current,
                        "battery": info.get("battery_percent"),
                        "plugged": info.get("plugged"),
                        "ram_used": int(info.get("ram_used_percent") or 0),
                        "ram_free_gb": info.get("ram_available_gb"),
                        "cpu": int(info.get("cpu_percent") or 0),
                        "uptime_h": round(uptime / 3600, 1),
                    })
                if url.path == "/api/apps":
                    if outer.broker.install_info()["install_mode"]:
                        return self._send(200, [])
                    from .windows_api import PROTECTED_PROCESSES

                    rows = [dict(r) for r in
                            outer._cached("apps", 5.0, lambda: top_processes(18))]
                    for row in rows:
                        row["protected"] = row["name"].lower() in PROTECTED_PROCESSES
                        row.pop("pids", None)
                    return self._send(200, rows)
                if url.path == "/api/launchers":
                    return self._send(200, sorted(LAUNCHERS))
                if url.path == "/api/installers":
                    # Install app (0.3.1): recent .exe/.msi in
                    # Downloads / Desktop / WinCare Received.
                    # elevated tells the phone whether launching
                    # will skip the UAC approve screen entirely.
                    from .install_launch import list_installers
                    return self._send(200, {
                        "elevated": outer.elevated,
                        "installers": list_installers()})
                if url.path == "/api/files/pending":
                    if outer.broker.install_info()["install_mode"]:
                        return self._send(200, [])
                    device = self._device()
                    return self._send(200, outer.outgoing.pending_for(device["device_id"]))
                if url.path.startswith("/api/files/download/"):
                    return self._download(unquote(url.path.rsplit("/", 1)[-1]))
                return self._send(404, {"error": "not found"})

            def _download(self, transfer_id):
                """PC -> phone: stream the queued file raw, 1 MiB chunks."""
                device = self._device()
                row = outer.outgoing.get_for(transfer_id, device["device_id"])
                if row is None:
                    return self._send(404, {"error": "file not found or expired"})
                size = row["size"]
                outer.tracker.start(transfer_id, "to_phone", row["name"],
                                    size, device["name"])
                sent = 0
                last_ui = 0.0
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(size))
                    self.send_header("X-Filename", quote(row["name"]))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    with open(row["path"], "rb", buffering=ft.CHUNK) as fh:
                        while True:
                            chunk = fh.read(ft.CHUNK)
                            if not chunk:
                                break
                            self.wfile.write(chunk)
                            sent += len(chunk)
                            now = time.time()
                            if now - last_ui >= 0.25:   # throttle progress
                                outer.tracker.progress(transfer_id, sent)
                                last_ui = now
                    self.wfile.flush()
                except OSError:
                    outer.tracker.finish(transfer_id, "cancelled")
                    log_activity(f"File send cancelled: {row['name']} "
                                 f"({sent}/{size} bytes) to {device['name']}")
                    return  # stays queued; phone can retry
                outer.tracker.progress(transfer_id, sent)
                outer.tracker.finish(transfer_id, "done")
                outer.outgoing.remove(transfer_id)
                log_activity(f"Sent file to phone: {row['name']} "
                             f"({size} bytes) -> {device['name']}")

            def do_POST(self):
                url = urlparse(self.path)
                if url.path.startswith("/api/control/"):
                    if not self._control_ok():
                        return self._send(403, {"error": "control forbidden"})
                    data = self._body()
                    if url.path == "/api/control/pair-code":
                        return self._send(200, {"code": outer.pairing.new_code()})
                    if url.path == "/api/control/stop":
                        outer.stop_requested = True
                        log_event("control_stop", "stop requested by GUI")
                        return self._send(200, {"ok": True})
                    if url.path == "/api/control/queue-file":
                        try:
                            row = outer.outgoing.queue(
                                str(data.get("path", "")),
                                str(data.get("device_id", "")),
                                str(data.get("device_name", "")))
                        except (ValueError, OSError) as exc:
                            return self._send(400, {"error": str(exc)})
                        return self._send(200, row)
                    if url.path == "/api/control/revoke":
                        ok = outer.pairing.revoke(str(data.get("device_id", "")))
                        return self._send(200, {"ok": ok})
                    return self._send(404, {"error": "not found"})
                if url.path == "/api/files/upload":
                    return self._upload(url)
                data = self._body()
                if url.path == "/api/pair":
                    result = outer.pairing.pair(str(data.get("code", "")),
                                                str(data.get("device_name", "")))
                    if result is None:
                        log_event("pair_failed", "invalid or expired code")
                        return self._send(403, {"error": "invalid or expired code"})
                    log_event("pair_success",
                              str(data.get("device_name", "phone"))[:60])
                    result = {**result, "pc_id": pc_id(),
                              "hostname": outer.hostname,
                              "lan_ip": outer.lan_ip_current}
                    return self._send(200, result)
                _dev, err = self._auth()
                if err is not None:
                    return self._send(err[0], err[1])
                inj = outer.injector
                worker = outer.input_worker

                def run_input(fn, timeout=3.0, priority=1):
                    return worker.submit(fn, timeout=timeout, priority=priority)

                try:
                    if url.path == "/api/install-launch":
                        # Install app (0.3.1): launch one
                        # allowlisted installer. Confirm is
                        # mandatory (phone confirm dialog); the
                        # client sends folder key + bare name,
                        # never a path. Elevated server =>
                        # installer opens elevated, no UAC
                        # screen, Next/Finish tappable.
                        if data.get("confirm") is not True:
                            return self._send(400, {
                                "error": "confirm_required"})
                        from .install_launch import launch_installer
                        try:
                            result = launch_installer(
                                str(data.get("folder", "")),
                                str(data.get("name", "")),
                                elevated=outer.elevated,
                                device_name=(_dev or {}).get(
                                    "name", "phone"))
                        except ValueError as exc:
                            return self._send(400,
                                              {"error": str(exc)})
                        except OSError as exc:
                            log_event("install_launch_failed",
                                      f"{data.get('name')}: {exc}")
                            return self._send(500, {
                                "error": f"launch failed: {exc}"})
                        return self._send(200, result)
                    elif url.path == "/api/input-test":
                        # Phone "Test touch": move PC cursor + back,
                        # report moved/blocked with the real reason.
                        result = run_input(inj.self_test, timeout=5, priority=0)
                        _fg = result.get("foreground", {}) or {}
                        log_event(
                            "input_test",
                            f"ok={result.get('ok')} "
                            f"reason={result.get('reason') or '-'} "
                            f"self={_fg.get('self_process') or '-'}"
                            f"({_fg.get('self_integrity_level')}"
                            f"/{_fg.get('self_integrity_rid')}) "
                            f"fg={_fg.get('process') or '-'}"
                            f"({_fg.get('integrity_level')}"
                            f"/{_fg.get('integrity_rid')})")
                        return self._send(200, result)
                    elif url.path == "/api/click":
                        x, y = data.get("x"), data.get("y")
                        result = run_input(lambda: inj.click(
                            None if x is None else float(x),
                            None if y is None else float(y),
                            "right" if data.get("button") == "right" else "left",
                            bool(data.get("double"))), priority=0)
                    elif url.path == "/api/move":
                        run_input(lambda: inj.move_by(
                            float(data.get("dx", 0)), float(data.get("dy", 0))), priority=2)
                    elif url.path == "/api/moveto":
                        run_input(lambda: inj.move_to(
                            float(data.get("x", 0)), float(data.get("y", 0))), priority=2)
                    elif url.path == "/api/mouse":
                        run_input(lambda: inj.mouse_button(
                            "down" if data.get("action") == "down" else "up",
                            "right" if data.get("button") == "right" else "left"))
                    elif url.path == "/api/scroll":
                        n = max(1, min(10, int(data.get("n", 3))))
                        delta = 120 * n * (1 if int(data.get("d", 1)) > 0 else -1)
                        sx, sy = data.get("x"), data.get("y")
                        result = run_input(lambda: inj.scroll(
                            delta,
                            None if sx is None else float(sx),
                            None if sy is None else float(sy)), priority=2)
                    elif url.path == "/api/key":
                        run_input(lambda: inj.press(str(data.get("key", ""))), priority=0)
                    elif url.path == "/api/type":
                        text = str(data.get("text", ""))
                        run_input(lambda: inj.type_text(text), timeout=8, priority=0)
                    elif url.path == "/api/power":
                        if not power_action(str(data.get("action", ""))):
                            return self._send(400, {"error": "bad action"})
                    elif url.path == "/api/launch":
                        path = LAUNCHERS.get(str(data.get("name", "")))
                        if not path:
                            return self._send(400, {"error": "unknown app"})
                        subprocess.Popen(["cmd", "/c", "start", "", path],
                                         creationflags=0x08000000)
                    elif url.path == "/api/close":
                        if not close_process(str(data.get("name", ""))):
                            return self._send(400, {"error": "cannot close"})
                    else:
                        return self._send(404, {"error": "not found"})
                except InputBlocked as exc:
                    # Tap reached the PC but Windows blocked it
                    # (elevated foreground app / secure desktop).
                    # Tell the phone exactly that, in a form it can
                    # show in Bengali — never a silent ok.
                    return self._send(503, {
                        "error": "input_blocked",
                        "reason": exc.reason,
                        "detail": exc.detail,
                        "foreground": exc.foreground,
                    })
                except (TypeError, ValueError):
                    return self._send(400, {"error": "bad request"})
                if url.path in ("/api/click", "/api/scroll") and \
                        isinstance(locals().get("result"), dict):
                    return self._send(200, {"ok": True, **result})
                return self._send(200, {"ok": True})

            def _upload(self, url):
                """Phone -> PC: raw binary body streamed to disk, 1 MiB
                chunks, .part file removed on cancel/failure, never
                overwrites an existing received file."""
                device, err = self._auth()
                if err is not None:
                    return self._send(err[0], err[1])
                try:
                    size = int(self.headers.get("Content-Length") or -1)
                except ValueError:
                    size = -1
                if size < 0:
                    return self._send(411, {"error": "Content-Length required"})
                if size > ft.MAX_FILE_BYTES:
                    self.close_connection = True
                    return self._send(413, {"error":
                        "File is larger than the 10 GB per-file limit"})
                q = parse_qs(url.query)
                name = ft.sanitize_filename(unquote(q.get("name", ["file"])[0]))
                folder = ft.ensure_received_dir()
                if shutil.disk_usage(folder).free < size:
                    self.close_connection = True
                    return self._send(507, {"error": "Not enough free disk space on PC"})
                import secrets as _secrets
                tid = _secrets.token_urlsafe(16)
                part = folder / (name + "." + tid[:8] + ft.PART_SUFFIX)
                outer.tracker.start(tid, "to_pc", name, size, device["name"])
                received = 0
                last_ui = 0.0
                try:
                    with open(part, "wb", buffering=ft.CHUNK) as fh:
                        remaining = size
                        while remaining > 0:
                            chunk = self.rfile.read(min(ft.CHUNK, remaining))
                            if not chunk:
                                raise ConnectionError("upload interrupted")
                            fh.write(chunk)
                            received += len(chunk)
                            remaining -= len(chunk)
                            now = time.time()
                            if now - last_ui >= 0.25:
                                outer.tracker.progress(tid, received)
                                last_ui = now
                except (OSError, ConnectionError):
                    part.unlink(missing_ok=True)   # partial cleanup
                    outer.tracker.finish(tid, "cancelled")
                    log_activity(f"File receive cancelled: {name} "
                                 f"({received}/{size} bytes) from {device['name']}")
                    self.close_connection = True
                    return self._send(400, {"error": "upload interrupted"})
                final = ft.unique_path(folder, name)
                os.replace(part, final)
                outer.tracker.progress(tid, received)
                outer.tracker.finish(tid, "done")
                log_activity(f"Received file from phone: {final.name} "
                             f"({size} bytes) from {device['name']} -> {folder}")
                return self._send(200, {"ok": True, "name": final.name,
                                        "size": size, "folder": str(folder)})

        self.broker.start()
        # After an update the old WinCare process may still be
        # releasing the port for a few seconds; retry the bind
        # instead of failing Mobile Control until manual restart.
        deadline = time.monotonic() + 10
        while True:
            try:
                self._httpd = _HttpServer(("0.0.0.0", self.port), Handler)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    self.broker.stop()
                    raise
                time.sleep(0.5)
        self._started_mono = time.monotonic()
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        # IP-change monitor (0.2.0): the socket binds 0.0.0.0, so a
        # LAN IP change (installer/network reset) needs no rebind —
        # but it must be logged + published so the phone's
        # rediscovery and the GUI address stay truthful.
        threading.Thread(target=self._monitor_ip, daemon=True,
                         name="wincare-ip-monitor").start()
        if self.discovery.start():
            log_event("discovery_listening",
                      f"UDP broadcast discovery on port {self.port} "
                      "(phone can find this PC without an IP)")
        else:
            log_event("discovery_failed",
                      f"UDP discovery could not bind port {self.port}: "
                      f"{self.discovery.error} (TCP remote unaffected)")

    def _monitor_ip(self) -> None:
        while self._httpd is not None and not self.stop_requested:
            time.sleep(5)
            try:
                current = lan_ip()
            except Exception:
                continue
            if current != self.lan_ip_current:
                log_event("ip_changed",
                          f"{self.lan_ip_current} -> {current} "
                          "(phone will rediscover this PC)")
                self.lan_ip_current = current

    def stop(self) -> None:
        close = getattr(self.injector, 'close_helper', None)
        if close:
            close()
        self.discovery.stop()
        self.broker.stop()
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
            self._thread = None


def run_input_helper() -> int:
    """--input-helper: medium-integrity injection child (0.3.6).

    JSON lines on stdin/stdout only, no network. Executes with a
    force-local injector so it can never spawn its own helper.
    Exits on quit/EOF (parent death closes the pipe).
    """
    injector = InputInjector(force_local=True)
    out = sys.stdout
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception:
            continue
        if req.get("cmd") == "quit":
            return 0
        resp = {"id": req.get("id")}
        try:
            if req.get("cmd") == "ping":
                tok = injector.self_token_info()
                resp.update(ok=True, pid=os.getpid(),
                            integrity_rid=tok.get("integrity_rid"))
            elif req.get("cmd") == "input":
                result = injector._execute_local(req.get("command") or {})
                resp.update(ok=True, result=result)
            else:
                resp.update(ok=False, detail="unknown cmd", win_error=0)
        except InputBlocked as exc:
            resp.update(ok=False, detail=exc.detail or exc.reason,
                        win_error=exc.win_error)
        except Exception as exc:
            resp.update(ok=False, detail=f"{type(exc).__name__}: {exc}",
                        win_error=0)
        out.write(json.dumps(resp) + "\n")
        out.flush()
    return 0

