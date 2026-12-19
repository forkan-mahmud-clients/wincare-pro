"""Mobile Control as a separate lightweight background process (0.1.9).

Why: the remote server used to live inside the WinCare GUI process.
Installing an app on the PC (installer closing apps, GUI freeze under
CPU/RAM saturation on a 3.9 GB PC, WinCare's own update) killed or
froze the GUI — and the phone connection with it, even though pairing
and the network were fine.

Now three roles, same executable:
  GUI        — only a controller. Closing/freezing it changes nothing.
  --remote-server   — the actual LAN server (screen/input/files).
                      Below-normal priority, no GUI libraries loaded.
  --remote-watchdog — tiny supervisor: starts the server when Mobile
                      Control is desired ON, restarts it with backoff
                      if it is killed/crashes, exits when turned OFF.
                      Registered in HKCU Run at login while ON.

State lives in the data dir (survives updates):
  remote-state.json  {desired_on, port, server_pid, watchdog_pid, ...}
  control.token      random local-only token; GUI<->server control API
                     is accepted ONLY from 127.0.0.1 with this token.
Pairing (devices.json) and settings are untouched — same pairing,
protocol compatible with the 0.1.8 phone.
"""
from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from . import __version__
from .connlog import log_event, recent_events
from .storage import data_dir, ensure_data_dir, load_settings

IS_WINDOWS = sys.platform.startswith("win")
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_NAME = "WinCare Pro Mobile Control"


# ------------------------------------------------------------------ state
def _state_path() -> Path:
    return data_dir() / "remote-state.json"


def read_state() -> dict:
    try:
        data = json.loads(_state_path().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write_state(**updates) -> dict:
    ensure_data_dir()
    state = read_state()
    state.update(updates)
    tmp = _state_path().with_name(f"remote-state.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
    os.replace(tmp, _state_path())
    return state


def control_token() -> str:
    ensure_data_dir()
    path = data_dir() / "control.token"
    try:
        token = path.read_text(encoding="utf-8").strip()
        if len(token) >= 32:
            return token
    except OSError:
        pass
    token = secrets.token_urlsafe(32)
    tmp = path.with_name(f"control.{os.getpid()}.tmp")
    tmp.write_text(token, encoding="utf-8")
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return token


def pid_alive(pid) -> bool:
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    if IS_WINDOWS:
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(0x1000, False, pid)  # QUERY_LIMITED
            if not handle:
                return False
            code = ctypes.c_ulong(0)
            ok = kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
            kernel32.CloseHandle(handle)
            return bool(ok) and code.value == 259  # STILL_ACTIVE
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _self_command(mode: str) -> list[str]:
    """Command to re-launch this app in a background mode. Frozen exe:
    itself + flag. Dev: python + app_entry.py + flag."""
    if getattr(sys, "frozen", False):
        return [sys.executable, mode]
    entry = Path(__file__).resolve().parents[2] / "app_entry.py"
    return [sys.executable, str(entry), mode]


def _spawn_detached(mode: str) -> int:
    kwargs: dict = {"stdin": subprocess.DEVNULL,
                    "stdout": subprocess.DEVNULL,
                    "stderr": subprocess.DEVNULL, "close_fds": True}
    if IS_WINDOWS:
        # Detached + own process group + no window + below-normal
        # priority: an installer closing the GUI, or the GUI freezing,
        # cannot take this process down with it.
        kwargs["creationflags"] = (0x00000008 | 0x00000200 | 0x08000000
                                   | 0x00004000)  # DETACHED|NEW_GROUP|NO_WINDOW|BELOW_NORMAL
    else:
        kwargs["start_new_session"] = True
    proc = subprocess.Popen(_self_command(mode), **kwargs)
    return proc.pid


def _below_normal_priority() -> None:
    try:
        if IS_WINDOWS:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            kernel32.SetPriorityClass(kernel32.GetCurrentProcess(), 0x4000)
        else:
            os.nice(10)
    except Exception:
        pass


# ------------------------------------------------------- login autostart
def set_login_autostart(enabled: bool) -> None:
    """HKCU Run entry so the watchdog (and thus the server, if it was
    ON) comes back at Windows login without opening the GUI."""
    if not IS_WINDOWS:
        return
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0,
                            winreg.KEY_SET_VALUE) as key:
            if enabled:
                cmd = subprocess.list2cmdline(_self_command("--remote-watchdog"))
                winreg.SetValueEx(key, RUN_NAME, 0, winreg.REG_SZ, cmd)
            else:
                try:
                    winreg.DeleteValue(key, RUN_NAME)
                except OSError:
                    pass
    except Exception:
        pass


# ------------------------------------------------------------- control API
def control_request(port: int, method: str, path: str,
                    body: dict | None = None, timeout: float = 2.0):
    """GUI/watchdog -> server control call on loopback. Returns
    (status, dict) or (None, {}) when the server is not answering."""
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 "X-WinCare-Control": control_token()})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read() or b"{}")
        except Exception:
            return exc.code, {}
    except Exception:
        return None, {}


def server_healthy(port: int) -> bool:
    status, data = control_request(port, "GET", "/api/control/status",
                                   timeout=1.5)
    return status == 200 and bool(data.get("ok"))


# ------------------------------------------------------------ server role
def run_server() -> int:
    _below_normal_priority()
    settings = load_settings()
    state = read_state()
    port = int(state.get("port") or settings.get("remote_port", 8765))
    if not state.get("desired_on"):
        log_event("server_not_started", "Mobile Control is OFF")
        return 0
    from .remote_server import RemoteServer

    server = RemoteServer(port=port)
    try:
        server.start()
    except OSError as exc:
        log_event("server_start_failed", f"port {port}: {exc}")
        return 1
    write_state(server_pid=os.getpid(), server_started_at=int(time.time()),
                port=port, version=__version__)
    log_event("server_started",
              f"background process pid {os.getpid()} port {port} v{__version__}")
    try:
        while True:
            time.sleep(1.0)
            if not read_state().get("desired_on"):
                break
            if server.stop_requested:
                break
    except KeyboardInterrupt:
        pass
    finally:
        log_event("server_stopped", f"pid {os.getpid()}")
        server.stop()
        if read_state().get("server_pid") == os.getpid():
            write_state(server_pid=None)
    return 0


# ---------------------------------------------------------- watchdog role
def run_watchdog() -> int:
    _below_normal_priority()
    state = read_state()
    if pid_alive(state.get("watchdog_pid")) and \
            int(state.get("watchdog_pid") or 0) != os.getpid():
        return 0  # another watchdog already supervises
    write_state(watchdog_pid=os.getpid())
    log_event("watchdog_started", f"pid {os.getpid()}")
    backoff = 1.0
    try:
        while True:
            state = read_state()
            if not state.get("desired_on"):
                break
            port = int(state.get("port") or 8765)
            if server_healthy(port):
                backoff = 1.0
                time.sleep(2.0)
                continue
            if pid_alive(state.get("server_pid")):
                # Process exists but not answering yet (starting, or PC
                # saturated by an install): give it time, don't pile up
                # duplicate servers fighting for the port.
                time.sleep(2.0)
                if server_healthy(port):
                    continue
                # Still silent: it may be wedged. Restart it.
                log_event("server_unresponsive",
                          f"pid {state.get('server_pid')} not answering; restarting")
                _kill_pid(state.get("server_pid"))
                time.sleep(1.0)
            pid = _spawn_detached("--remote-server")
            write_state(server_pid=pid)
            log_event("server_spawned", f"watchdog started server pid {pid}")
            # Wait for it to answer before judging again.
            for _ in range(20):
                time.sleep(0.5)
                if server_healthy(port):
                    backoff = 1.0
                    break
            else:
                log_event("server_restart_backoff", f"retry in {backoff:.0f}s")
                time.sleep(backoff)
                backoff = min(30.0, backoff * 2)
    finally:
        if read_state().get("watchdog_pid") == os.getpid():
            write_state(watchdog_pid=None)
        log_event("watchdog_stopped", f"pid {os.getpid()}")
    return 0


def _kill_pid(pid) -> None:
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return
    try:
        if IS_WINDOWS:
            subprocess.run(["taskkill", "/PID", str(pid), "/F"],
                           capture_output=True, timeout=10,
                           creationflags=0x08000000)
        else:
            os.kill(pid, 9)
    except Exception:
        pass


# --------------------------------------------------------- GUI controller
class RemoteController:
    """What the GUI uses instead of an in-process RemoteServer. Same
    surface the Mobile page already expects (running/port/pairing/
    tracker/outgoing/start/stop) but every action goes to the
    background process, so the GUI can close or freeze freely."""

    def __init__(self, port: int = 8765) -> None:
        self.port = int(port)
        from .pairing import PairingManager

        self.pairing = PairingManager()   # devices.json is shared file
        self.tracker = _RemoteTracker(self)
        self.outgoing = _RemoteOutgoing(self)

    @property
    def running(self) -> bool:
        return server_healthy(self.port)

    def start(self) -> None:
        write_state(desired_on=True, port=self.port)
        set_login_autostart(True)
        state = read_state()
        if not pid_alive(state.get("watchdog_pid")):
            pid = _spawn_detached("--remote-watchdog")
            write_state(watchdog_pid=pid)
            log_event("watchdog_spawned", f"GUI started watchdog pid {pid}")
        # Wait briefly so the GUI can show the real state.
        for _ in range(30):
            if self.running:
                return
            time.sleep(0.3)
        if not self.running:
            raise OSError("background server did not answer")

    def stop(self) -> None:
        write_state(desired_on=False)
        set_login_autostart(False)
        control_request(self.port, "POST", "/api/control/stop", {})
        log_event("mobile_control_off", "turned off from PC GUI")

    def new_pairing_code(self) -> str:
        if not self.running:
            self.start()
        status, data = control_request(self.port, "POST",
                                       "/api/control/pair-code", {})
        if status == 200 and data.get("code"):
            return str(data["code"])
        raise OSError("could not get pairing code from background server")

    def status(self) -> dict:
        _status, data = control_request(self.port, "GET",
                                       "/api/control/status", timeout=1.5)
        return data

    def connection_log(self, limit: int = 30) -> list[dict]:
        return recent_events(limit)


class _RemoteTracker:
    def __init__(self, controller: RemoteController) -> None:
        self._c = controller

    def snapshot(self) -> dict:
        data = self._c.status()
        return data.get("transfers") or {"active": [], "recent": []}


class _RemoteOutgoing:
    def __init__(self, controller: RemoteController) -> None:
        self._c = controller

    def queue(self, file_path: str, device_id: str, device_name: str) -> dict:
        status, data = control_request(
            self._c.port, "POST", "/api/control/queue-file",
            {"path": str(file_path), "device_id": device_id,
             "device_name": device_name}, timeout=5)
        if status != 200:
            raise OSError(data.get("error") or "queue failed")
        return data

    def all_pending(self) -> list[dict]:
        return self._c.status().get("pending") or []
