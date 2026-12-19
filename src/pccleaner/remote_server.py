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
  GET  /screen.jpg?w=&q=   GET /api/status   GET /api/apps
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

from . import file_transfer as ft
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


def grab_jpeg(width: int = 720, quality: int = 55) -> bytes | None:
    try:
        from PIL import Image, ImageDraw, ImageGrab
    except Exception:
        return None
    try:
        img = ImageGrab.grab()
    except Exception:
        return None
    if width and img.width > width:
        img = img.resize((width, int(img.height * width / img.width)))
    buf = io.BytesIO()
    img.convert("RGB").save(buf, "JPEG", quality=quality)
    return buf.getvalue()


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


class RemoteServer:
    def __init__(self, port: int = 8765) -> None:
        self.port = port
        self.pairing = PairingManager()
        self.injector = InputInjector()
        self.tracker = ft.TransferTracker()
        self.outgoing = ft.OutgoingQueue()
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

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

            def setup(self):
                super().setup()
                try:  # low latency + large socket buffers for throughput
                    self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, ft.CHUNK)
                    self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, ft.CHUNK)
                except OSError:
                    pass

            def log_message(self, *args):
                pass

            def _send(self, code, body, ctype="application/json"):
                if isinstance(body, (dict, list)):
                    body = json.dumps(body).encode()
                elif isinstance(body, str):
                    body = body.encode()
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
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

            def do_GET(self):
                url = urlparse(self.path)
                _dev, err = self._auth()
                if err is not None:
                    return self._send(err[0], err[1])
                if url.path == "/screen.jpg":
                    q = parse_qs(url.query)
                    try:
                        w = max(200, min(1920, int(q.get("w", ["720"])[0])))
                        qu = max(20, min(90, int(q.get("q", ["55"])[0])))
                    except ValueError:
                        w, qu = 720, 55
                    data = grab_jpeg(w, qu)
                    if data is None:
                        return self._send(503, {"error": "screen unavailable"})
                    return self._send(200, data, "image/jpeg")
                if url.path == "/api/status":
                    info = system_info()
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

                    rows = top_processes(18)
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
                if url.path == "/api/files/upload":
                    return self._upload(url)
                data = self._body()
                if url.path == "/api/pair":
                    result = outer.pairing.pair(str(data.get("code", "")),
                                                str(data.get("device_name", "")))
                    if result is None:
                        return self._send(403, {"error": "invalid or expired code"})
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

        self._httpd = ThreadingHTTPServer(("0.0.0.0", self.port), Handler)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
            self._thread = None
