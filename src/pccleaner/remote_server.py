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
  POST /api/files/upload?name=<filename>   body = file bytes -> Downloads/WinCare Received
  GET  /api/files/pending                  files queued PC -> this phone
  GET  /api/files/download/<id>            stream one queued file (then dequeued)
"""
from __future__ import annotations

import io
import json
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
from .pairing import PairingManager
from .storage import log_activity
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
class InputInjector:
    """Mouse/keyboard injection via SendInput on Windows; no-op elsewhere."""

    VK = {"enter": 0x0D, "backspace": 0x08, "tab": 0x09, "esc": 0x1B,
          "win": 0x5B, "space": 0x20, "left": 0x25, "up": 0x26, "right": 0x27,
          "down": 0x28, "delete": 0x2E, "home": 0x24, "end": 0x23,
          "pgup": 0x21, "pgdn": 0x22, "f5": 0x74, "volup": 0xAF,
          "voldown": 0xAE, "mute": 0xAD, "ctrl": 0x11, "alt": 0x12,
          "shift": 0x10, "a": 0x41, "c": 0x43, "v": 0x56, "x": 0x58,
          "z": 0x5A, "d": 0x44, "l": 0x4C, "w": 0x57, "t": 0x54, "f4": 0x73}
    EXT = {0x25, 0x26, 0x27, 0x28, 0x2E, 0x24, 0x23, 0x21, 0x22, 0x5B}

    def __init__(self) -> None:
        self.available = IS_WINDOWS
        if IS_WINDOWS:
            import ctypes
            from ctypes import wintypes

            self._ctypes = ctypes
            self._user32 = ctypes.windll.user32
            try:
                ctypes.windll.shcore.SetProcessDpiAwareness(2)
            except Exception:
                pass

            class MOUSEINPUT(ctypes.Structure):
                _fields_ = [("dx", wintypes.LONG), ("dy", wintypes.LONG),
                            ("mouseData", wintypes.DWORD), ("dwFlags", wintypes.DWORD),
                            ("time", wintypes.DWORD), ("dwExtraInfo", ctypes.c_size_t)]

            class KEYBDINPUT(ctypes.Structure):
                _fields_ = [("wVk", wintypes.WORD), ("wScan", wintypes.WORD),
                            ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD),
                            ("dwExtraInfo", ctypes.c_size_t)]

            class _U(ctypes.Union):
                _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT)]

            class INPUT(ctypes.Structure):
                _fields_ = [("type", wintypes.DWORD), ("u", _U)]

            self._MOUSEINPUT, self._KEYBDINPUT, self._INPUT = MOUSEINPUT, KEYBDINPUT, INPUT
            self._POINT = wintypes.POINT

    def _send(self, inp) -> None:
        self._user32.SendInput(1, self._ctypes.byref(inp), self._ctypes.sizeof(self._INPUT))

    def _key(self, vk=0, scan=0, flags=0) -> None:
        inp = self._INPUT(type=1)
        inp.u.ki = self._KEYBDINPUT(vk, scan, flags, 0, 0)
        self._send(inp)

    def _mouse(self, flags, data=0) -> None:
        inp = self._INPUT(type=0)
        inp.u.mi = self._MOUSEINPUT(0, 0, data & 0xFFFFFFFF, flags, 0, 0)
        self._send(inp)

    def screen_size(self):
        return self._user32.GetSystemMetrics(0), self._user32.GetSystemMetrics(1)

    def move_to(self, fx, fy):
        if not self.available:
            return
        w, h = self.screen_size()
        self._user32.SetCursorPos(int(max(0.0, min(1.0, fx)) * (w - 1)),
                                  int(max(0.0, min(1.0, fy)) * (h - 1)))

    def move_by(self, fdx, fdy):
        if not self.available:
            return
        w, h = self.screen_size()
        pt = self._POINT()
        self._user32.GetCursorPos(self._ctypes.byref(pt))
        self._user32.SetCursorPos(int(max(0, min(w - 1, pt.x + fdx * w))),
                                  int(max(0, min(h - 1, pt.y + fdy * h))))

    def click(self, fx=None, fy=None, button="left", double=False):
        if not self.available:
            return
        if fx is not None and fy is not None:
            self.move_to(fx, fy)
            time.sleep(0.03)
        down, up = (0x0002, 0x0004) if button == "left" else (0x0008, 0x0010)
        for _ in range(2 if double else 1):
            self._mouse(down)
            self._mouse(up)
            time.sleep(0.05)

    def mouse_button(self, action, button="left"):
        if not self.available:
            return
        down, up = (0x0002, 0x0004) if button == "left" else (0x0008, 0x0010)
        self._mouse(down if action == "down" else up)

    def scroll(self, delta):
        if self.available:
            self._mouse(0x0800, delta)

    def press(self, combo):
        if not self.available:
            return
        names = [n for n in combo.lower().split("+") if n in self.VK]
        vks = [self.VK[n] for n in names]
        for vk in vks:
            self._key(vk, 0, 1 if vk in self.EXT else 0)
        for vk in reversed(vks):
            self._key(vk, 0, 2 | (1 if vk in self.EXT else 0))

    def type_text(self, text):
        if not self.available:
            return
        for ch in text[:500]:
            if ch == "\n":
                self.press("enter")
                continue
            data = ch.encode("utf-16-le")
            for i in range(0, len(data), 2):
                code = data[i] | (data[i + 1] << 8)
                self._key(0, code, 4)
                self._key(0, code, 4 | 2)
            time.sleep(0.005)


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


def _capture_frame(width: int, quality: int, prev_thumb: bytes | None = None,
                   force_encode: bool = True):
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
    if desktop is not None and desktop.lower() != "default":
        # UAC prompt / lock screen on the secure desktop: capture is
        # impossible by Windows design until the user approves on
        # the PC. Report it honestly instead of serving a stale
        # frame that looks frozen.
        raise CaptureUnavailable(CAPTURE_SECURE)
    try:
        from PIL import Image, ImageGrab
    except Exception:
        raise CaptureUnavailable(CAPTURE_FAILED)
    try:
        img = ImageGrab.grab()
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
    thumb = img.resize((160, 90), Image.BILINEAR).convert("L").tobytes()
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
        differing = sum(1 for a, b in zip(thumb, prev_thumb) if abs(a - b) > 12)
        if differing <= len(thumb) * 0.0005:   # <=0.05% of pixels moved
            return None, img.width, img.height, thumb
    buf = io.BytesIO()
    img.save(buf, "JPEG", quality=quality)
    return buf.getvalue(), img.width, img.height, thumb


def grab_jpeg(width: int = 720, quality: int = 55) -> bytes | None:
    try:
        result = _capture_frame(width, quality)
    except CaptureUnavailable:
        return None
    return result[0] if result else None


# Adaptive stream profiles, sharpest first. The broker starts at
# 1280/q60 and steps down only when the phone reports high fetch lag,
# stepping back up when lag stays low — sharp when the LAN/PC can
# keep up, smooth instead of frozen when they cannot.
STREAM_PROFILES = ((1280, 60), (1152, 55), (960, 50), (800, 45), (640, 40))
STREAM_TARGET_PERIOD = 0.10        # capture at most ~10 fps
STREAM_BUSY_PERIOD = 0.50          # ~2 fps while PC busy installing
STREAM_DEMAND_TTL = 6.0            # stop capturing when nobody watches
STREAM_FORCE_ENCODE_AFTER = 1.0    # re-encode at least 1x/s (cursor)
STREAM_SECURE_RETRY = 0.25         # poll for UAC approval ending
STREAM_ERROR_RETRY = 0.75          # capture-failure retry pace
# A frame older than this while capture is failing is "stale": the
# phone is told screen_busy (with the reason) instead of a 304 that
# would make a stuck picture look like a live unchanged screen.
STREAM_STALE_AFTER = 1.0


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
    runs below normal priority and slows to ~2 fps while the PC is
    saturated (installing, antivirus scanning) instead of fighting
    the installer, and health() reports state without touching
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

    # -- lifecycle ---------------------------------------------------
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True,
                                        name="wincare-capture")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        with self._cond:
            self._cond.notify_all()
        if self._thread:
            self._thread.join(timeout=2)
            self._thread = None

    # -- client side ---------------------------------------------------
    def request(self, since: int = 0, max_width: int = 1280,
                lag_ms: float | None = None, wait_s: float = 0.30):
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
            self._adapt(lag_ms)
            while True:
                stale = (self._state not in (CAPTURE_OK, CAPTURE_BUSY)
                         and self._ts_mono
                         and time.monotonic() - self._ts_mono
                         > STREAM_STALE_AFTER)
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
                "profile": STREAM_PROFILES[self._profile_idx],
                "state": self._state,
                # Stale = capture is failing and this frame is old:
                # the HTTP layer answers 503 screen_busy + reason so
                # the phone shows "PC busy / permission screen"
                # instead of a frozen picture labelled live.
                "stale": (self._state not in (CAPTURE_OK, CAPTURE_BUSY)
                          and age_ms > STREAM_STALE_AFTER * 1000),
            }

    def _adapt(self, lag_ms: float | None) -> None:
        """Step quality down on high client lag, back up when smooth.

        Caller holds the condition lock. Hysteresis + cooldowns stop
        oscillation; a single slow frame never degrades the picture.
        """
        if lag_ms is None:
            return
        now = time.monotonic()
        if lag_ms > 800:
            self._good_streak = 0
            if (self._profile_idx < len(STREAM_PROFILES) - 1
                    and now - self._last_adapt_mono >= 1.5):
                self._profile_idx += 1
                self._last_adapt_mono = now
        elif lag_ms < 300:
            self._good_streak += 1
            if (self._profile_idx > 0 and self._good_streak >= 12
                    and now - self._last_adapt_mono >= 3.0):
                self._profile_idx -= 1
                self._last_adapt_mono = now
                self._good_streak = 0
        else:
            self._good_streak = 0

    def stats(self) -> dict:
        with self._cond:
            return {"seq": self._seq, "profile_idx": self._profile_idx,
                    "profile": STREAM_PROFILES[self._profile_idx],
                    "encoded": self._encoded_frames,
                    "skipped_unchanged": self._skipped_unchanged,
                    "capture_errors": self._capture_errors,
                    "state": self._state,
                    "consecutive_failures": self._consecutive_failures,
                    "capture_ms": round(self._capture_ms_ema),
                    "target_fps": round(1.0 / self._target_period, 1)}

    def health(self) -> dict:
        """Capture state for /api/health. Reads broker fields only —
        never grabs, encodes or waits on the capture thread, so it
        answers fast even while an install saturates the PC."""
        now = time.monotonic()
        with self._cond:
            return {
                "state": self._state,
                "seq": self._seq,
                "frame_age_ms": (max(0, int((now - self._ts_mono) * 1000))
                                 if self._ts_mono else None),
                "state_for_ms": int((now - self._state_since_mono) * 1000),
                "consecutive_failures": self._consecutive_failures,
                "capture_ms": round(self._capture_ms_ema),
                "target_fps": round(1.0 / self._target_period, 1),
                "pc_busy": self._pc_busy or self._state == CAPTURE_BUSY,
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
        width, quality = STREAM_PROFILES[self._profile_idx]
        return min(width, self._max_width), quality

    def _check_pc_load_locked(self) -> None:
        """Cheap saturation check (≤1 per 2 s, non-blocking psutil):
        an installer + antivirus scan on a 3.9 GB PC pins CPU/RAM;
        capture then slows to ~2 fps instead of competing."""
        now = time.monotonic()
        if now - self._load_checked_mono < 2.0:
            return
        self._load_checked_mono = now
        busy = False
        if psutil is not None:
            try:
                busy = (psutil.cpu_percent(interval=None) >= 92
                        or psutil.virtual_memory().percent >= 93)
            except Exception:
                busy = False
        self._pc_busy = busy

    def _run(self) -> None:
        if IS_WINDOWS:
            # Below-normal priority: during an install the installer
            # and antivirus get the CPU first; capture yields.
            try:
                import ctypes

                kernel32 = ctypes.windll.kernel32
                kernel32.SetThreadPriority(kernel32.GetCurrentThread(), -1)
            except Exception:
                pass
        while not self._stop.is_set():
            with self._cond:
                idle = time.monotonic() - self._last_demand_mono > STREAM_DEMAND_TTL
                width, quality = self._effective_profile()
                prev_thumb = self._thumb
                force = (
                    self._jpeg is None
                    or time.monotonic() - self._last_encode_mono
                    >= STREAM_FORCE_ENCODE_AFTER
                    or width != self._last_req_width)
            if idle:
                self._stop.wait(0.2)
                continue
            started = time.monotonic()
            failure = None
            try:
                with self._cond:
                    self._last_req_width = width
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
                if failure is not None:
                    self._capture_errors += 1
                    self._consecutive_failures += 1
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
                    self._consecutive_failures = 0
                    self._last_success_mono = now
                    capture_ms = elapsed * 1000
                    self._capture_ms_ema = (
                        capture_ms if not self._capture_ms_ema
                        else 0.7 * self._capture_ms_ema + 0.3 * capture_ms)
                    self._check_pc_load_locked()
                    slow = self._capture_ms_ema > 350 or self._pc_busy
                    self._set_state_locked(CAPTURE_BUSY if slow else CAPTURE_OK)
                    # Adaptive pace: ~10 fps normally, down to ~2 fps
                    # while capture itself is slow / PC saturated —
                    # frames keep flowing, server never blocks.
                    self._target_period = (
                        STREAM_BUSY_PERIOD if slow else
                        max(STREAM_TARGET_PERIOD,
                            min(STREAM_BUSY_PERIOD, elapsed * 1.2)))
                    if jpeg is None:
                        self._skipped_unchanged += 1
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
                        "pid": os.getpid(), "port": outer.port,
                        "uptime_s": int(time.monotonic() - outer._started_mono),
                        "capture": outer.broker.health(),
                        "transfers": outer.tracker.snapshot(),
                        "pending": outer.outgoing.all_pending(),
                        "log": recent_events(30),
                    })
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
                        w, since, lag = 1280, 0, None
                    # Served from the capture thread's latest frame:
                    # this request never grabs/resizes/encodes, so it
                    # cannot freeze behind a slow capture.
                    frame = outer.broker.request(since=since, max_width=w,
                                                 lag_ms=lag, wait_s=0.6)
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
                        }, headers={"X-Capture-State": health["state"],
                                    "X-Frame-Seq": health["seq"]})
                    headers = {
                        "X-Frame-Seq": frame["seq"],
                        "X-Frame-Ts": frame["ts_ms"],
                        "X-Frame-Age-Ms": frame["age_ms"],
                        "X-Frame-Width": frame["width"],
                        "X-Frame-Height": frame["height"],
                        "X-Capture-State": frame["state"],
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
                        "uptime_s": int(time.monotonic()
                                        - outer._started_mono),
                        "capture": outer.broker.health(),
                    })
                if url.path == "/api/connlog":
                    return self._send(200, {"events": recent_events(50),
                                            "version": __version__})
                if url.path == "/api/status":
                    info = outer._cached("status", 2.0, system_info)
                    uptime = int(time.time() - psutil.boot_time()) if psutil else 0
                    return self._send(200, {
                        "host": socket.gethostname(),
                        "battery": info.get("battery_percent"),
                        "plugged": info.get("plugged"),
                        "ram_used": int(info.get("ram_used_percent") or 0),
                        "ram_free_gb": info.get("ram_available_gb"),
                        "cpu": int(info.get("cpu_percent") or 0),
                        "uptime_h": round(uptime / 3600, 1),
                    })
                if url.path == "/api/apps":
                    from .windows_api import PROTECTED_PROCESSES

                    rows = [dict(r) for r in
                            outer._cached("apps", 5.0, lambda: top_processes(18))]
                    for row in rows:
                        row["protected"] = row["name"].lower() in PROTECTED_PROCESSES
                        row.pop("pids", None)
                    return self._send(200, rows)
                if url.path == "/api/launchers":
                    return self._send(200, sorted(LAUNCHERS))
                if url.path == "/api/files/pending":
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
                    return self._send(200, result)
                _dev, err = self._auth()
                if err is not None:
                    return self._send(err[0], err[1])
                inj = outer.injector
                try:
                    if url.path == "/api/click":
                        x, y = data.get("x"), data.get("y")
                        inj.click(None if x is None else float(x),
                                  None if y is None else float(y),
                                  "right" if data.get("button") == "right" else "left",
                                  bool(data.get("double")))
                    elif url.path == "/api/move":
                        inj.move_by(float(data.get("dx", 0)), float(data.get("dy", 0)))
                    elif url.path == "/api/moveto":
                        inj.move_to(float(data.get("x", 0)), float(data.get("y", 0)))
                    elif url.path == "/api/mouse":
                        inj.mouse_button("down" if data.get("action") == "down" else "up",
                                         "right" if data.get("button") == "right" else "left")
                    elif url.path == "/api/scroll":
                        n = max(1, min(10, int(data.get("n", 3))))
                        inj.scroll(120 * n * (1 if int(data.get("d", 1)) > 0 else -1))
                    elif url.path == "/api/key":
                        inj.press(str(data.get("key", "")))
                    elif url.path == "/api/type":
                        inj.type_text(str(data.get("text", "")))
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
                except (TypeError, ValueError):
                    return self._send(400, {"error": "bad request"})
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

    def stop(self) -> None:
        self.broker.stop()
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
            self._thread = None
