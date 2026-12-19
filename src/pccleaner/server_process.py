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

Elevated mode (0.2.1): an installer / newly installed app runs as
Administrator, and Windows UIPI silently drops a non-elevated
program's touch/keyboard into it — screen visible, touch dead,
exactly when the user needs the remote (tapping Finish). So the
watchdog (and therefore the server it spawns) runs ELEVATED via a
scheduled task with highest privileges, triggered at logon, only
effective while Mobile Control is ON (the watchdog exits at once
when OFF; turning OFF deletes the task). Registration needs admin
once — the installer (already elevated) registers it, or the first
Turn On shows one UAC prompt; after that, starting the task needs
no prompt ever again. Pairing token + LAN-only rules are unchanged:
elevation only lets our own input reach elevated windows. If task
registration is declined/fails, we fall back to the non-elevated
background process with a clear notice (touch then still cannot
enter Administrator windows). The UAC secure-desktop prompt itself
remains PC-only by Windows design — no program can click it.
"""
from __future__ import annotations

import contextlib
import getpass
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
TASK_NAME = "WinCare Pro Mobile Control (Admin)"
_CHILDREN: dict = {}  # pid -> Popen for processes we spawned (reaping)


def is_elevated() -> bool:
    """True when this process runs with an Administrator token."""
    if not IS_WINDOWS:
        return False
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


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


# ------------------------------------------- elevated scheduled task
def _current_user_id() -> str:
    """DOMAIN\\user (or MACHINE\\user) for the task principal. The
    task must run in THIS user's interactive session — a SYSTEM or
    other-admin task would capture/inject on the wrong desktop."""
    user = getpass.getuser()
    domain = os.environ.get("USERDOMAIN") or os.environ.get("COMPUTERNAME")
    return f"{domain}\\{user}" if domain else user


def task_xml(command: list[str], user_id: str, working_dir: str) -> str:
    """Scheduled-task XML: logon trigger, highest privileges,
    interactive token, no execution time limit (the schtasks CLI
    default of 72 h would kill Mobile Control after 3 days), start
    on demand, restart on failure, battery-friendly. Pure function
    so it is unit-testable off Windows."""
    from xml.sax.saxutils import escape

    exe, args = command[0], " ".join(command[1:])
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>WinCare Pro Mobile Control background service (Administrator mode, so phone touch works inside installer windows). Runs only while Mobile Control is ON; turning it OFF deletes this task.</Description>
    <URI>\\{escape(TASK_NAME)}</URI>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{escape(user_id)}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{escape(user_id)}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>999</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{escape(exe)}</Command>
      <Arguments>{escape(args)}</Arguments>
      <WorkingDirectory>{escape(working_dir)}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""


def _schtasks(args: list[str], runner=None):
    """Run schtasks.exe; returns (returncode, output). runner is
    injectable for tests. Never raises."""
    run = runner or subprocess.run
    try:
        proc = run(["schtasks", *args], capture_output=True, text=True,
                   timeout=30,
                   creationflags=0x08000000 if IS_WINDOWS else 0)
        out = ((proc.stdout or "") + (proc.stderr or "")).strip()
        return proc.returncode, out
    except Exception as exc:
        return 1, str(exc)


def task_exists(runner=None) -> bool:
    if not IS_WINDOWS and runner is None:
        return False
    code, _ = _schtasks(["/query", "/tn", TASK_NAME], runner)
    return code == 0


def register_elevated_task(runner=None) -> tuple[bool, str]:
    """Create/replace the highest-privileges logon task. Needs an
    Administrator token (installer, or the one-time UAC helper);
    without it schtasks fails and the caller falls back."""
    if not IS_WINDOWS and runner is None:
        return False, "not Windows"
    ensure_data_dir()
    xml_path = data_dir() / "mobile-control-task.xml"
    try:
        # schtasks /xml expects UTF-16.
        xml_path.write_text(
            task_xml(_self_command("--remote-watchdog"),
                     _current_user_id(), str(_app_root())),
            encoding="utf-16")
    except OSError as exc:
        return False, f"could not write task file: {exc}"
    code, out = _schtasks(
        ["/create", "/tn", TASK_NAME, "/xml", str(xml_path), "/f"], runner)
    if code == 0:
        write_state(elevated_task=True)
        log_event("elevated_task_registered",
                  "Administrator-mode task created (logon, highest "
                  "privileges); phone touch will work in installer "
                  "windows")
        return True, "registered"
    log_event("elevated_task_failed",
              f"schtasks create failed ({code}): {out[:200]}")
    return False, out or f"schtasks exit {code}"


def unregister_elevated_task(runner=None) -> tuple[bool, str]:
    """Delete the task (Mobile Control turned OFF / uninstall).
    A missing task is success — OFF means OFF either way."""
    if not IS_WINDOWS and runner is None:
        return True, "not Windows"
    code, out = _schtasks(["/delete", "/tn", TASK_NAME, "/f"], runner)
    if code == 0 or not task_exists(runner):
        write_state(elevated_task=False)
        log_event("elevated_task_removed",
                  "Administrator-mode task deleted (Mobile Control OFF)")
        return True, "removed"
    log_event("elevated_task_remove_failed",
              f"schtasks delete failed ({code}): {out[:200]}")
    return False, out or f"schtasks exit {code}"


def run_elevated_task(runner=None) -> tuple[bool, str]:
    """Start the task now. Starting an already-registered
    highest-privileges task for your own user needs NO UAC prompt —
    that is the whole point: one prompt at install/enable, never
    per use."""
    if not IS_WINDOWS and runner is None:
        return False, "not Windows"
    code, out = _schtasks(["/run", "/tn", TASK_NAME], runner)
    if code == 0:
        log_event("elevated_task_started",
                  "Administrator-mode watchdog started via task")
        return True, "started"
    log_event("elevated_task_start_failed",
              f"schtasks run failed ({code}): {out[:200]}")
    return False, out or f"schtasks exit {code}"


def _launch_elevated_helper(mode: str) -> tuple[bool, str]:
    """Relaunch this exe elevated for a one-shot job (register /
    unregister the task). This is the ONE UAC prompt, at enable
    time only. Returns (launched, detail); a declined prompt is
    reported, never retried in a loop."""
    if not IS_WINDOWS:
        return False, "not Windows"
    try:
        import ctypes
        from ctypes import wintypes

        class SHELLEXECUTEINFOW(ctypes.Structure):
            _fields_ = [("cbSize", wintypes.DWORD),
                        ("fMask", wintypes.ULONG),
                        ("hwnd", wintypes.HWND),
                        ("lpVerb", wintypes.LPCWSTR),
                        ("lpFile", wintypes.LPCWSTR),
                        ("lpParameters", wintypes.LPCWSTR),
                        ("lpDirectory", wintypes.LPCWSTR),
                        ("nShow", ctypes.c_int),
                        ("hInstApp", wintypes.HINSTANCE),
                        ("lpIDList", ctypes.c_void_p),
                        ("lpClass", wintypes.LPCWSTR),
                        ("hkeyClass", wintypes.HKEY),
                        ("dwHotKey", wintypes.DWORD),
                        ("hIcon", wintypes.HANDLE),
                        ("hProcess", wintypes.HANDLE)]

        cmd = _self_command(mode)
        info = SHELLEXECUTEINFOW()
        info.cbSize = ctypes.sizeof(info)
        info.fMask = 0x00000040  # SEE_MASK_NOCLOSEPROCESS
        info.lpVerb = "runas"
        info.lpFile = cmd[0]
        info.lpParameters = subprocess.list2cmdline(cmd[1:])
        info.lpDirectory = str(_app_root())
        info.nShow = 0  # SW_HIDE
        if not ctypes.windll.shell32.ShellExecuteExW(ctypes.byref(info)):
            err = ctypes.GetLastError()
            if err == 1223:  # ERROR_CANCELLED: user said No to UAC
                return False, "declined"
            return False, f"ShellExecuteEx error {err}"
        if info.hProcess:
            # Wait for the helper to finish registering (bounded).
            ctypes.windll.kernel32.WaitForSingleObject(info.hProcess,
                                                       30_000)
            ctypes.windll.kernel32.CloseHandle(info.hProcess)
        return True, "launched"
    except Exception as exc:
        return False, str(exc)


def ensure_elevated_watchdog(prompt: bool = True) -> str:
    """Get the elevated watchdog running. Returns one of:
    "elevated"  task started (or already running elevated),
    "declined"  user said No to the one-time UAC prompt,
    "fallback"  could not register/start; caller runs the plain
                non-elevated background process and says so.
    prompt=False (GUI autostart) never shows UAC unasked: it uses
    an existing task, else falls back quietly."""
    if not IS_WINDOWS:
        return "fallback"
    state = read_state()
    if state.get("watchdog_elevated") and pid_alive(state.get("watchdog_pid")):
        return "elevated"
    if task_exists():
        ok, _ = run_elevated_task()
        return "elevated" if ok else "fallback"
    if is_elevated():
        ok, _ = register_elevated_task()
        if ok:
            ok, _ = run_elevated_task()
            return "elevated" if ok else "fallback"
        return "fallback"
    if not prompt:
        log_event("elevated_task_skipped",
                  "no Administrator task yet and autostart must not "
                  "prompt; running non-elevated until Turn On")
        return "fallback"
    # One-time UAC: elevated helper registers the task AND starts
    # it (see app_entry --register-remote-task), so after this the
    # user is never prompted again.
    launched, detail = _launch_elevated_helper("--register-remote-task")
    if not launched:
        if detail == "declined":
            write_state(elevated_declined_at=int(time.time()))
            log_event("elevated_task_declined",
                      "user declined the one-time Administrator "
                      "prompt; touch cannot enter installer windows "
                      "until Administrator mode is enabled")
            return "declined"
        log_event("elevated_task_failed",
                  f"elevated helper failed: {detail}")
        return "fallback"
    return "elevated" if task_exists() else "fallback"


def register_task_helper(if_wanted: bool = False) -> int:
    """Elevated one-shot entry (--register-remote-task): register
    the task and start the watchdog. if_wanted (installer): skip
    when the user previously turned Mobile Control OFF — respect
    that choice across updates; first install registers so the
    first Turn On needs no prompt."""
    if if_wanted:
        state = read_state()
        if state and not state.get("desired_on"):
            log_event("elevated_task_skipped",
                      "installer: Mobile Control was OFF, task not "
                      "re-registered")
            return 0
    ok, detail = register_elevated_task()
    if not ok:
        return 1
    if read_state().get("desired_on"):
        run_elevated_task()
    return 0


def unregister_task_helper() -> int:
    ok, _ = unregister_elevated_task()
    return 0 if ok else 1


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
                      unresponsive_for_s: float = 0.0,
                      self_elevated: bool = False) -> tuple[str, str]:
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
    # 0.2.1 upgrade path: an elevated watchdog supervising a
    # non-elevated server (started before the task existed, or by
    # the old version) restarts it elevated, so touch starts
    # working inside installer windows without user action.
    if self_elevated and status.get("elevated") is False:
        return ("restart",
                "server not elevated; restarting in Administrator "
                "mode so touch works in installer windows")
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
                hostname=_socket.gethostname(), pc_id=pc_id(),
                server_elevated=is_elevated())
    log_event("server_started",
              f"background process pid {os.getpid()} port {port} "
              f"v{__version__} elevated={is_elevated()}")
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
    # 0.2.1: an elevated watchdog takes over from a non-elevated
    # one (the old one sees watchdog_pid change and exits). Two
    # watchdogs at the same level: first live one wins.
    takeover = is_elevated() and not state.get("watchdog_elevated")
    if other and other != os.getpid() and pid_alive(other) \
            and time.time() - seen < 15 and not takeover:
        return 0  # another live watchdog already supervises
    # A stale heartbeat means the recorded pid is dead, wedged, or
    # reused by an unrelated process — take over instead of exiting
    # and leaving Mobile Control unsupervised forever.
    write_state(watchdog_pid=os.getpid(), watchdog_seen_at=time.time(),
                watchdog_elevated=is_elevated())
    log_event("watchdog_started",
              f"pid {os.getpid()} elevated={is_elevated()}"
              + (" (took over from non-elevated watchdog)"
                 if takeover and other else ""))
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
            owner = int(state.get("watchdog_pid") or 0)
            if owner and owner != os.getpid() and pid_alive(owner):
                # Superseded (elevated watchdog took over): exit
                # quietly instead of fighting over the server.
                log_event("watchdog_superseded",
                          f"pid {os.getpid()} replaced by {owner}")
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
                unresponsive_for, self_elevated=is_elevated())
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
        self.elevated_mode = "fallback"
        self.tracker = _RemoteTracker(self)
        self.outgoing = _RemoteOutgoing(self)

    @property
    def running(self) -> bool:
        return server_healthy(self.port)

    @property
    def elevated(self) -> bool:
        """Is the running server in Administrator mode?"""
        data = control_status(self.port)
        if data is not None:
            return bool(data.get("elevated"))
        return bool(read_state().get("server_elevated"))

    def start(self, prompt_elevated: bool = True) -> None:
        write_state(desired_on=True, port=self.port)
        set_login_autostart(True)
        # 0.2.1: prefer the elevated scheduled task so phone touch
        # works inside installer/Administrator windows too. One
        # UAC prompt at first enable (explicit Turn On only —
        # autostart passes prompt_elevated=False and never prompts
        # unasked); after registration, no prompt ever again.
        # Declined/failed registration falls back to the plain
        # background process below, with the reason in the log and
        # the GUI showing Administrator mode OFF.
        elevated_mode = ensure_elevated_watchdog(
            prompt=prompt_elevated) if IS_WINDOWS else "fallback"
        self.elevated_mode = elevated_mode
        # Wait for the server to answer. Probing with a short timeout
        # keeps this snappy when the port is refused (nothing up yet)
        # and bounded when something hung holds it. If the watchdog
        # itself died (spawn failure), respawn it once instead of
        # waiting out the whole deadline on a corpse.
        started_at = time.monotonic()
        deadline = started_at + 30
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
            # Elevated task starting / taking over: give it time
            # before spawning a non-elevated watchdog that would
            # fight it. Only fall back if it never shows up.
            elevated_starting = (
                elevated_mode == "elevated"
                and time.monotonic() - started_at < 15)
            if not watchdog_ok and not starting and not elevated_starting:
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
                # Server up but not yet elevated while the elevated
                # watchdog restarts it: keep waiting briefly so
                # Turn On returns with Administrator mode really on.
                if elevated_mode == "elevated" \
                        and data.get("elevated") is False \
                        and time.monotonic() - started_at < 15:
                    pass
                else:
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
        # OFF means OFF: delete the Administrator task too, so
        # nothing elevated remains registered. Deleting our own
        # task normally needs no prompt; if Windows refuses, one
        # UAC helper finishes the removal (explicit Turn Off only).
        if IS_WINDOWS and task_exists():
            ok, _detail = unregister_elevated_task()
            if not ok:
                launched, detail = _launch_elevated_helper(
                    "--unregister-remote-task")
                if not launched:
                    log_event(
                        "elevated_task_remove_pending",
                        "task still registered but Mobile Control is "
                        f"OFF, so it does nothing ({detail}); it "
                        "will be removed on next enable/uninstall")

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
