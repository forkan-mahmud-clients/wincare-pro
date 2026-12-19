"""Mobile Control as a separate lightweight background process (0.1.9;
self-healing watchdog since 0.2.0).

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
protocol compatible with the 0.1.8+ phone.
"""
from __future__ import annotations

import contextlib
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
_CHILDREN: dict = {}  # pid -> Popen for processes we spawned (reaping)


# ------------------------------------------------------------------ state
def _state_path() -> Path:
    return data_dir() / "remote-state.json"


def read_state() -> dict:
    try:
        data = json.loads(_state_path().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


@contextlib.contextmanager
def _state_lock():
    """Cross-process lock around state read-modify-write.

    GUI, watchdog and server all update remote-state.json; without a
    lock one process's stale read clobbers another's fresh write (e.g.
    desired_on/port lost -> server exits, phone drops). msvcrt on
    Windows, flock elsewhere; best-effort if locking is unavailable.
    """
    ensure_data_dir()
    fh = open(data_dir() / "remote-state.lock", "a+b")
    try:
        try:
            if IS_WINDOWS:
                import msvcrt

                fh.seek(0)
                if fh.read(1) == b"":
                    fh.write(b"0")
                    fh.flush()
                fh.seek(0)
                deadline = time.monotonic() + 5
                while True:
                    try:
                        msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            break  # proceed unlocked rather than hang
                        time.sleep(0.05)
            else:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        except Exception:
            pass
        yield
    finally:
        try:
            if IS_WINDOWS:
                import msvcrt

                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        except Exception:
            pass
        fh.close()


def write_state(**updates) -> dict:
    with _state_lock():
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
    child = _CHILDREN.get(pid)
    if child is not None:
        # poll() reaps a dead child; without it a zombie answers
        # kill(pid, 0) forever and looks alive-but-wedged.
        if child.poll() is not None:
            _CHILDREN.pop(pid, None)
            return False
        return True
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
    except OSError:
        return False
    try:  # zombie (dead, parent has not reaped): not alive
        stat = Path(f"/proc/{pid}/stat").read_text()
        if stat.rsplit(") ", 1)[-1].startswith("Z"):
            return False
    except OSError:
        pass
    return True


def _self_command(mode: str) -> list[str]:
    """Command to re-launch this app in a background mode. Frozen exe:
    itself + flag. Dev: python + app_entry.py + flag."""
    if getattr(sys, "frozen", False):
        return [sys.executable, mode]
    entry = Path(__file__).resolve().parents[2] / "app_entry.py"
    return [sys.executable, str(entry), mode]


def _app_root() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[2]


def _child_env() -> dict:
    """Environment for background children. Unpackaged, the package is
    in src/ and no PYTHONPATH exists (CI, dev) — without this the
    child dies on import before answering. Frozen exe needs nothing,
    but passing the env through keeps WINCARE_DATA_DIR etc. intact."""
    env = dict(os.environ)
    if not getattr(sys, "frozen", False):
        src = str(_app_root() / "src")
        existing = env.get("PYTHONPATH", "")
        parts = [p for p in existing.split(os.pathsep) if p]
        if src not in parts:
            env["PYTHONPATH"] = os.pathsep.join([src, *parts])
    return env


def _background_log():
    """Append handle for child stdout/stderr. DEVNULL hid every spawn
    failure ('background server did not answer' with no reason); a
    capped log in the data dir makes the next failure diagnosable."""
    try:
        ensure_data_dir()
        path = data_dir() / "background.log"
        try:
            if path.stat().st_size > 512 * 1024:
                path.write_bytes(path.read_bytes()[-128 * 1024:])
        except OSError:
            pass
        return open(path, "ab", buffering=0)
    except OSError:
        return subprocess.DEVNULL


def _spawn_detached(mode: str) -> int:
    log = _background_log()
    kwargs: dict = {"stdin": subprocess.DEVNULL,
                    "stdout": log,
                    "stderr": log, "close_fds": True,
                    "env": _child_env(), "cwd": str(_app_root())}
    if IS_WINDOWS:
        # Own process group (GUI Ctrl+C / console close cannot reach
        # it) + no window + below-normal priority. Windows children
        # outlive their parent by default, so an installer closing
        # the GUI cannot take this down. DETACHED_PROCESS is NOT
        # combined with CREATE_NO_WINDOW: the combination is ignored
        # at best and breaks std-handle setup at worst.
        kwargs["creationflags"] = (0x00000200 | 0x08000000
                                   | 0x00004000)  # NEW_GROUP|NO_WINDOW|BELOW_NORMAL
    else:
        kwargs["start_new_session"] = True
    try:
        proc = subprocess.Popen(_self_command(mode), **kwargs)
        _CHILDREN[proc.pid] = proc
    finally:
        if log is not subprocess.DEVNULL:
            log.close()  # child holds its own duplicated handle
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


def control_status(port: int) -> dict | None:
    """Full control status (capture/input health) or None."""
    status, data = control_request(port, "GET", "/api/control/status",
                                   timeout=1.5)
    return data if status == 200 and data.get("ok") else None


# Watchdog self-healing thresholds (0.2.0). User real test: during a
# Windows app install the screen auto-paused and afterwards the
# remote never worked again — capture stayed dead inside a server
# process that still answered health, so the old watchdog (restart
# only when unresponsive) never acted.
CAPTURE_STALE_RESTART_MS = 20_000   # capture failing this long -> restart
HEALTH_UNRESPONSIVE_RESTART_S = 10.0  # alive but silent this long -> restart
RESTART_BACKOFF_MAX_S = 120.0


def watchdog_decision(status: dict | None, pid_is_alive: bool,
                      unresponsive_for_s: float = 0.0) -> tuple[str, str]:
    """Pure watchdog decision: (action, reason).

    action: ok | wait | spawn | restart.
    - No status + no process: spawn.
    - No status + process alive: wait through install saturation,
      restart only after HEALTH_UNRESPONSIVE_RESTART_S of silence
      (killing a merely-busy server mid-install made things worse).
    - Status ok but capture failing/stale >20 s WHILE the phone is
      actually watching (recent demand): restart — this is the
      "paused during install, dead afterwards" case. Secure desktop
      (UAC prompt waiting for the user) is NOT restarted: it is a
      correct pause, and restarting cannot approve the prompt.
    - Capture succeeding (even slow/pc_busy, even unchanged screen):
      ok — frame age alone never restarts a healthy capture.
    """
    if status is None:
        if not pid_is_alive:
            return "spawn", "server process not running"
        if unresponsive_for_s >= HEALTH_UNRESPONSIVE_RESTART_S:
            return ("restart",
                    f"health unresponsive {unresponsive_for_s:.0f}s")
        return "wait", f"server silent {unresponsive_for_s:.0f}s (grace)"
    capture = status.get("capture") or {}
    state = capture.get("state")
    failing_ms = capture.get("failing_for_ms") or 0
    demand_age = capture.get("demand_age_ms")
    watching = demand_age is not None and demand_age < 15_000
    if (watching and state not in ("ok", "pc_busy", "secure_desktop")
            and failing_ms >= CAPTURE_STALE_RESTART_MS):
        return ("restart",
                f"capture {state} failing {failing_ms // 1000}s "
                "while phone watching")
    return "ok", ""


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
    from .remote_server import lan_ip
    from .storage import pc_id
    import socket as _socket
    write_state(server_pid=os.getpid(), server_started_at=int(time.time()),
                port=port, version=__version__, lan_ip=lan_ip(),
                hostname=_socket.gethostname(), pc_id=pc_id())
    log_event("server_started",
              f"background process pid {os.getpid()} port {port} v{__version__}")
    try:
        last_ip = server.lan_ip_current
        while True:
            time.sleep(0.5)
            if not read_state().get("desired_on"):
                break
            if server.stop_requested:
                break
            if server.lan_ip_current != last_ip:
                last_ip = server.lan_ip_current
                write_state(lan_ip=last_ip)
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
    other = int(state.get("watchdog_pid") or 0)
    seen = float(state.get("watchdog_seen_at") or 0)
    if other and other != os.getpid() and pid_alive(other) \
            and time.time() - seen < 15:
        return 0  # another live watchdog already supervises
    # A stale heartbeat means the recorded pid is dead, wedged, or
    # reused by an unrelated process — take over instead of exiting
    # and leaving Mobile Control unsupervised forever.
    write_state(watchdog_pid=os.getpid(), watchdog_seen_at=time.time())
    log_event("watchdog_started", f"pid {os.getpid()}")
    backoff = 1.0
    restart_backoff = 5.0
    restart_cooldown_until = 0.0
    unresponsive_since = 0.0
    last_seen_write = 0.0
    try:
        while True:
            if time.monotonic() - last_seen_write > 5:
                write_state(watchdog_seen_at=time.time())
                last_seen_write = time.monotonic()
            state = read_state()
            if not state.get("desired_on"):
                break
            port = int(state.get("port") or 8765)
            status = control_status(port)
            now = time.monotonic()
            if status is not None:
                unresponsive_since = 0.0
            elif not unresponsive_since:
                unresponsive_since = now
            unresponsive_for = (now - unresponsive_since
                                if unresponsive_since else 0.0)
            action, reason = watchdog_decision(
                status, pid_alive(state.get("server_pid")),
                unresponsive_for)
            if action == "ok":
                backoff = 1.0
                restart_backoff = 5.0
                time.sleep(1.0)
                continue
            if action == "wait":
                # Alive but silent (install saturation): grace
                # period, do not kill a busy server.
                time.sleep(1.0)
                continue
            if now < restart_cooldown_until:
                # Just restarted and it is failing the same way:
                # wait out the backoff instead of restart-looping
                # against a saturated PC. Still logged once below.
                time.sleep(1.0)
                continue
            if action == "restart":
                log_event("server_restart",
                          f"watchdog restarting server: {reason}")
                _kill_pid(state.get("server_pid"))
                time.sleep(1.0)
                unresponsive_since = 0.0
            pid = _spawn_detached("--remote-server")
            write_state(server_pid=pid)
            log_event("server_spawned",
                      f"watchdog started server pid {pid} ({reason})")
            # Wait for it to answer before judging again.
            answered = False
            for _ in range(40):
                time.sleep(0.25)
                if server_healthy(port):
                    answered = True
                    backoff = 1.0
                    break
            if answered:
                # If capture is STILL dead after this restart, the
                # decision above will ask again — cooldown with
                # doubling backoff (max 120 s) prevents a loop.
                restart_cooldown_until = time.monotonic() + restart_backoff
                restart_backoff = min(RESTART_BACKOFF_MAX_S,
                                      restart_backoff * 2)
            else:
                log_event("server_restart_backoff", f"retry in {backoff:.0f}s")
                restart_cooldown_until = time.monotonic() + backoff
                time.sleep(backoff)
                backoff = min(30.0, backoff * 2)
    finally:
        if read_state().get("watchdog_pid") == os.getpid():
            write_state(watchdog_pid=None)
        log_event("watchdog_stopped", f"pid {os.getpid()}")
    return 0


def _kill_pid(pid) -> None:
    """Terminate a process by pid, cross-platform. (signal.SIGKILL
    does not exist on Windows; taskkill is the reliable route, with
    TerminateProcess as fallback.)"""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return
    if pid <= 0 or pid == os.getpid():
        return
    try:
        if IS_WINDOWS:
            subprocess.run(["taskkill", "/PID", str(pid), "/F"],
                           capture_output=True, timeout=10,
                           creationflags=0x08000000)
            if pid_alive(pid):
                import ctypes

                kernel32 = ctypes.windll.kernel32
                handle = kernel32.OpenProcess(0x0001, False, pid)
                if handle:
                    kernel32.TerminateProcess(handle, 1)
                    kernel32.CloseHandle(handle)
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
        # Wait for the server to answer. Probing with a short timeout
        # keeps this snappy when the port is refused (nothing up yet)
        # and bounded when something hung holds it. If the watchdog
        # itself died (spawn failure), respawn it once instead of
        # waiting out the whole deadline on a corpse.
        deadline = time.monotonic() + 20
        spawned_pid = None
        spawned_at = 0.0
        spawns = 0
        while True:
            state = read_state()
            seen = float(state.get("watchdog_seen_at") or 0)
            watchdog_ok = pid_alive(state.get("watchdog_pid")) and \
                time.time() - seen < 15
            # A watchdog we just spawned gets a grace period to write
            # its first heartbeat before we judge it dead/stale.
            starting = spawned_pid and pid_alive(spawned_pid) and \
                time.monotonic() - spawned_at < 10
            if not watchdog_ok and not starting:
                if spawns >= 2:
                    break  # two watchdogs died: fail with the log path
                spawned_pid = _spawn_detached("--remote-watchdog")
                spawned_at = time.monotonic()
                spawns += 1
                write_state(watchdog_pid=spawned_pid)
                log_event("watchdog_spawned",
                          f"GUI started watchdog pid {spawned_pid}")
            status, data = control_request(
                self.port, "GET", "/api/control/status", timeout=0.6)
            if status == 200 and data.get("ok"):
                return
            if time.monotonic() >= deadline:
                break
            time.sleep(0.2)
        raise OSError(
            "background server did not answer "
            f"(see {data_dir() / 'background.log'})")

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

    def connection_log_text(self, limit: int = 100) -> str:
        from .connlog import format_events_text
        from .remote_server import lan_ip
        header = (f"WinCare Pro {__version__} connection log — "
                  f"{lan_ip()}:{self.port}")
        return format_events_text(recent_events(limit), header)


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
