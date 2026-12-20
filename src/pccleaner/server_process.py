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

Guaranteed listening (0.2.2): after the 0.2.1 update the phone said
"PC unreachable … Reconnecting" — the upgrade had killed the old
server/watchdog and nothing verified that a new one was actually
listening (schtasks /run can report success while the task does
nothing: stale instance, wrong principal/profile, old exe path;
the installer helper can also run under a different admin profile
whose %LOCALAPPDATA% has no desired_on state). Turn On and the
installer now VERIFY a listening socket + control health locally
before showing ON/IP/code, and fall back immediately (task ->
direct watchdog -> direct server, killing a recorded zombie/old
-version process holding the port) with every step in the
connection log. The task command carries the owner's data dir and
principal explicitly, firewall rules are refreshed for the current
exe (TCP+UDP, Private+Public, LocalSubnet only — home Wi-Fi is
often classified Public, which silently blocked the phone), and
the server answers UDP broadcast discovery so the phone finds the
PC with no IP at all.

Guaranteed elevation (0.2.4): 0.2.3 connected clear, but the phone
still said the foreground app runs as Administrator and touch was
blocked — the server that came back after the update was the
non-elevated fallback, and every later Turn On / Enable returned
"already listening" without ever upgrading it, while stale state
could still claim Administrator mode ON. Now verify_listening can
REQUIRE elevated=true from the live server, an already-listening
non-elevated server is restarted via the task/UAC helper until the
live server reports elevated (connectivity fallback only after
that, loudly logged), Administrator ON is claimed ONLY from the
live server status (never stale state), elevation transitions are
logged, and the installer restore verifies elevation too.

Upgrade replacement (0.3.0): real log 2026-12-20 showed the phone
on 0.2.9 while server_started said v0.2.7 elevated — an old
background server/watchdog survived the upgrade (task
RestartOnFailure can respawn it mid-install) and kept respawning
the old server, so every later fix never reached the PC. Now:
state records server/watchdog versions, a new watchdog takes over
from (and kills) an older-version watchdog, the watchdog restarts
an older-version server, ensure-remote kills BOTH recorded
background processes on version mismatch before starting fresh,
the scheduled task exe path is refreshed when stale, and the
installer disables the task before killing processes so it cannot
respawn during file replacement.
"""
from __future__ import annotations

import contextlib
import getpass
import json
import os
import secrets
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from . import __version__
from .connlog import log_event, recent_events
from .service_host import (install_service, service_status,
                           start_service, stop_service)
from .storage import (atomic_write_text, data_dir,
                      ensure_data_dir, load_settings)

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


_ACL_GRANTED: set = set()


def _current_user_sid() -> str:
    """SID of the interactive user running this process (Windows).
    Recorded by the GUI before any UAC prompt so the elevated
    helper can register the task for the OWNER — registering it
    for a different admin account puts the watchdog in the wrong
    profile/session and the phone never reaches it."""
    if not IS_WINDOWS:
        return ""
    try:
        proc = subprocess.run(
            ["whoami", "/user", "/fo", "csv", "/nh"],
            capture_output=True, text=True, timeout=10,
            creationflags=0x08000000)
        for part in (proc.stdout or "").replace('"', "").split(","):
            part = part.strip()
            if part.startswith("S-1-"):
                return part
    except Exception:
        pass
    return ""


def _grant_owner_access(path) -> None:
    """Elevated processes writing into the owner's profile can
    leave state/token files the owner GUI cannot rewrite (ACL
    owner = admin). Grant the recorded owner SID full control,
    once per path per process. Best-effort, Windows+elevated only."""
    if not IS_WINDOWS or not is_elevated():
        return
    key = str(path)
    if key in _ACL_GRANTED:
        return
    _ACL_GRANTED.add(key)
    try:
        sid = read_state().get("owner_sid") or ""
        if sid:
            subprocess.run(
                ["icacls", key, "/grant", f"*{sid}:(F)"],
                capture_output=True, timeout=10,
                creationflags=0x08000000)
    except Exception:
        pass


# ------------------------------------------------------------------ state
def _state_path() -> Path:
    return data_dir() / "remote-state.json"


def read_state() -> dict:
    # Retry briefly: on Windows a concurrent replace/direct-write
    # can make one read see a partial file; returning {} there let
    # a writer clobber desired_on/writer keys (CI 50507352685).
    for attempt in range(6):
        try:
            data = json.loads(_state_path().read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except FileNotFoundError:
            return {}
        except (OSError, ValueError):
            if attempt == 5:
                return {}
            time.sleep(0.03 * (attempt + 1))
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
    try:
        fh = open(data_dir() / "remote-state.lock", "a+b")
    except OSError:
        # Lock file itself denied (elevated/user ACL): proceed
        # unlocked rather than crash the watchdog (0.2.2).
        yield
        return
    try:
        try:
            if IS_WINDOWS:
                import msvcrt

                fh.seek(0)
                if fh.read(1) == b"":
                    fh.write(b"0")
                    fh.flush()
                fh.seek(0)
                deadline = time.monotonic() + 30  # writers queue, never clobber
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


_STATE_WRITE_FAIL_LOGGED = 0.0
# msvcrt byte locks conflict even between threads of one process and
# timed-out writers proceeded unlocked and clobbered each other on
# Windows CI; serialise this process first, then take the file lock.
_STATE_THREAD_LOCK = threading.RLock()


def write_state(**updates) -> dict:
    """Merge updates into remote-state.json. NEVER raises.

    Root cause (screenshot): watchdog crashed on PermissionError
    [WinError 5] replacing remote-state.tmp -> remote-state.json
    (elevated watchdog + user GUI, shared AppData dir). A state
    write failure must be logged and survived — the in-memory
    merged state is returned and the next heartbeat retries."""
    global _STATE_WRITE_FAIL_LOGGED
    try:
        with _STATE_THREAD_LOCK, _state_lock():
            state = read_state()
            state.update(updates)
            ok = atomic_write_text(_state_path(),
                                   json.dumps(state, indent=2))
            if ok:
                _grant_owner_access(_state_path())
            elif time.monotonic() - _STATE_WRITE_FAIL_LOGGED > 60:
                _STATE_WRITE_FAIL_LOGGED = time.monotonic()
                log_event("state_write_failed",
                          "remote-state.json could not be written "
                          "(permission/lock); continuing, will retry "
                          "on next heartbeat")
            return state
    except Exception as exc:  # last-resort guard
        try:
            log_event("state_write_failed", f"{type(exc).__name__}: {exc}")
        except Exception:
            pass
        state = read_state()
        state.update(updates)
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
    if atomic_write_text(path, token):
        _grant_owner_access(path)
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


def _self_command(mode: str, with_data_dir: bool = False) -> list[str]:
    """Command to re-launch this app in a background mode. Frozen exe:
    itself + flag. Dev: python + app_entry.py + flag.

    with_data_dir pins the owner's data dir into the command: the
    elevated scheduled task may run under an admin profile whose
    %LOCALAPPDATA% is a different folder with no desired_on /
    pairing state — without this the watchdog starts, sees OFF,
    exits, and the phone says "PC unreachable" (0.2.1 update bug).
    """
    extra = [f"--data-dir={data_dir()}"] if with_data_dir else []
    if getattr(sys, "frozen", False):
        return [sys.executable, *extra, mode]
    entry = Path(__file__).resolve().parents[2] / "app_entry.py"
    return [sys.executable, str(entry), *extra, mode]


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
    state = read_state()
    # Principal = the OWNER recorded by the GUI, not whoever the
    # elevated helper happens to run as. Working dir = install
    # folder of the CURRENT exe (an update must not leave the task
    # pointing at a stale path).
    user_id = state.get("owner_user_id") or _current_user_id()
    try:
        # schtasks /xml expects UTF-16.
        xml_path.write_text(
            task_xml(_self_command("--remote-watchdog",
                                   with_data_dir=True),
                     user_id, str(_app_root())),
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


def parse_task_status(output: str) -> dict:
    """Pure parser for `schtasks /query /v /fo LIST` output.
    /run reporting success proves nothing — the task may be a
    stale already-running instance, disabled, or have failed with
    a Last Result code. This is what the log needs."""
    result = {}
    for line in (output or "").splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key, value = key.strip().lower(), value.strip()
        if key == "status":
            result["status"] = value
        elif key == "last run time":
            result["last_run"] = value
        elif key == "last result":
            result["last_result"] = value
        elif key == "task to run":
            result["task_to_run"] = value
        elif key in ("run as user", "author"):
            result.setdefault("run_as_user", value)
    return result


def task_status(runner=None) -> dict:
    if not IS_WINDOWS and runner is None:
        return {}
    code, out = _schtasks(
        ["/query", "/tn", TASK_NAME, "/v", "/fo", "LIST"], runner)
    if code != 0:
        return {"error": out[:200]}
    return parse_task_status(out)


def task_exe_path(task_to_run: str) -> str:
    """Exe path out of a schtasks "Task To Run" command line."""
    s = (task_to_run or "").strip()
    if s.startswith('"'):
        end = s.find('"', 1)
        return s[1:end] if end > 0 else s.strip('"')
    return s.split(" ")[0] if s else ""


def task_data_dir(task_to_run: str) -> str:
    """--data-dir= value pinned in the task command, if any."""
    import re

    m = re.search(r'--data-dir=(?:"([^"]+)"|(\S+))', task_to_run or "")
    return (m.group(1) or m.group(2)) if m else ""


def refresh_elevated_task_path(runner=None) -> tuple[bool, str]:
    """Re-register the task when it points at a stale exe (0.3.0).

    An upgrade that moved/renamed the install left the task
    launching the OLD exe forever — the old watchdog then respawned
    the old server (v0.2.7 in the 2026-12-20 log). Preserves the
    pinned owner data dir + principal from the existing task.
    Needs admin (installer/helper); caller falls back otherwise."""
    if not IS_WINDOWS and runner is None:
        return False, "not Windows"
    status = task_status(runner)
    current = _self_command("--remote-watchdog")[0]
    existing = task_exe_path(status.get("task_to_run", ""))
    if existing and existing.lower() == current.lower():
        return True, "current"
    if not existing and not task_exists(runner):
        return False, "no task"
    log_event("elevated_task_path_stale",
              f"task exe {existing or '?'} != current {current}; "
              "re-registering with current exe")
    state = read_state()
    user_id = (state.get("owner_user_id")
               or status.get("run_as_user") or _current_user_id())
    pinned = task_data_dir(status.get("task_to_run", ""))
    cmd = [current]
    if pinned:
        cmd.append(f"--data-dir={pinned}")
    elif state.get("owner_data_dir"):
        cmd.append(f"--data-dir={state['owner_data_dir']}")
    cmd.append("--remote-watchdog")
    ensure_data_dir()
    xml_path = data_dir() / "mobile-control-task.xml"
    try:
        xml_path.write_text(
            task_xml(cmd, user_id, str(_app_root())), encoding="utf-16")
    except OSError as exc:
        return False, f"could not write task file: {exc}"
    code, out = _schtasks(
        ["/create", "/tn", TASK_NAME, "/xml", str(xml_path), "/f"],
        runner)
    if code == 0:
        write_state(elevated_task=True)
        log_event("elevated_task_path_refreshed",
                  f"task now launches {current}")
        return True, "refreshed"
    log_event("elevated_task_path_refresh_failed",
              f"schtasks create failed ({code}): {out[:200]}")
    return False, out or f"schtasks exit {code}"


def firewall_commands(exe_path: str, port: int = 8765) -> list[list[str]]:
    """Refresh (delete + add) the Mobile Control firewall rules for
    the CURRENT exe path: TCP for the remote, UDP for broadcast
    discovery, Private AND Public profiles (home Wi-Fi is very
    often classified Public by Windows — a Private-only rule then
    silently blocks the phone while everything looks ON), always
    LocalSubnet only. Pure function for tests."""
    name = "WinCare Pro Mobile Control"
    cmds = [["netsh", "advfirewall", "firewall", "delete", "rule",
             f"name={name}"]]
    for proto in ("TCP", "UDP"):
        cmds.append(
            ["netsh", "advfirewall", "firewall", "add", "rule",
             f"name={name}", "dir=in", "action=allow",
             f"protocol={proto}", f"localport={int(port)}",
             "profile=private,public", "remoteip=localsubnet",
             f"program={exe_path}"])
    return cmds


def ensure_firewall_rules(port: int = 8765, runner=None) -> bool:
    """Apply firewall_commands (needs admin; installer / elevated
    helper). Never raises; result is logged either way."""
    if not IS_WINDOWS and runner is None:
        return False
    exe = _self_command("--remote-watchdog")[0]
    ok = True
    for cmd in firewall_commands(exe, port):
        try:
            proc = (runner or subprocess.run)(
                cmd, capture_output=True, text=True, timeout=30,
                creationflags=0x08000000 if IS_WINDOWS else 0)
            # delete of a missing rule fails harmlessly.
            if cmd[3] == "add" and proc.returncode != 0:
                ok = False
        except Exception:
            ok = False
    log_event("firewall_rules_refreshed" if ok else "firewall_rules_failed",
              f"TCP+UDP port {port} private,public localsubnet "
              f"program={exe}")
    return ok


def parse_firewall_rules(output: str) -> list[dict]:
    """Pure parser for `netsh advfirewall firewall show rule
    name=... verbose`. Screenshot case (0.2.2): PC GUI said
    "Connected-ready … Administrator mode ON", paired phone
    existed, yet phone unreachable — server listening, firewall
    silently dropping LAN traffic (stale exe path / Private-only
    rule on a Public-classified home Wi-Fi)."""
    rules, current = [], {}
    for line in (output or "").splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key, value = key.strip().lower(), value.strip()
        if key == "rule name":
            if current:
                rules.append(current)
            current = {"name": value}
        elif key in ("enabled", "direction", "profiles", "protocol",
                     "localport", "remoteip", "action", "program"):
            current[key] = value
    if current:
        rules.append(current)
    return rules


def firewall_status(port: int = 8765, runner=None) -> dict:
    """Is there an enabled allow rule for THIS exe, TCP+UDP, the
    port, Private+Public, LocalSubnet? Returns {ok, problems,
    rules} — GUI shows it instead of a false "Connected-ready"."""
    if not IS_WINDOWS and runner is None:
        return {"ok": True, "problems": [], "rules": [],
                "note": "not Windows"}
    exe = _self_command("--remote-watchdog")[0]
    run = runner or subprocess.run
    try:
        proc = run(["netsh", "advfirewall", "firewall", "show", "rule",
                    "name=WinCare Pro Mobile Control", "verbose"],
                   capture_output=True, text=True, timeout=30,
                   creationflags=0x08000000 if IS_WINDOWS else 0)
        out = (proc.stdout or "") + (proc.stderr or "")
    except Exception as exc:
        return {"ok": False, "problems": [f"could not read rules: {exc}"],
                "rules": []}
    rules = parse_firewall_rules(out)
    problems = []
    for proto in ("TCP", "UDP"):
        match = [r for r in rules
                 if r.get("protocol", "").upper() == proto
                 and r.get("enabled", "").lower() == "yes"
                 and r.get("action", "").lower() == "allow"
                 and str(port) in r.get("localport", "")
                 and r.get("program", "").lower() == exe.lower()]
        if not match:
            problems.append(
                f"no enabled {proto} allow rule for current exe "
                f"({exe}) port {port}")
            continue
        profiles = match[0].get("profiles", "").lower()
        if "private" not in profiles or "public" not in profiles:
            problems.append(
                f"{proto} rule profiles={match[0].get('profiles')} "
                "(home Wi-Fi may be Public — phone blocked)")
        if "localsubnet" not in match[0].get("remoteip", "").lower() \
                and "local subnet" not in match[0].get("remoteip", "").lower():
            problems.append(
                f"{proto} rule remoteip={match[0].get('remoteip')} "
                "(expected LocalSubnet)")
    return {"ok": not problems, "problems": problems, "rules": rules}


def network_profiles(runner=None) -> list[str]:
    """Windows network categories (Private/Public) for guidance:
    a Public home Wi-Fi + Private-only rule = unreachable phone."""
    if not IS_WINDOWS and runner is None:
        return []
    run = runner or subprocess.run
    try:
        proc = run(["powershell", "-NoProfile", "-Command",
                    "Get-NetConnectionProfile | "
                    "ForEach-Object { $_.Name + '=' + $_.NetworkCategory }"],
                   capture_output=True, text=True, timeout=30,
                   creationflags=0x08000000 if IS_WINDOWS else 0)
        return [ln.strip() for ln in (proc.stdout or "").splitlines()
                if "=" in ln]
    except Exception:
        return []


def ensure_shared_data_dir_acl() -> None:
    """Elevated + user processes share %LOCALAPPDATA%\\WinCarePro.
    Grant the recorded owner full control of the folder tree so
    state/token/pairing writes never hit WinError 5 again.
    Best-effort, elevated Windows only, logged."""
    if not IS_WINDOWS or not is_elevated():
        return
    sid = read_state().get("owner_sid") or ""
    if not sid:
        return
    try:
        proc = subprocess.run(
            ["icacls", str(data_dir()), "/grant",
             f"*{sid}:(OI)(CI)F", "/T", "/C"],
            capture_output=True, text=True, timeout=60,
            creationflags=0x08000000)
        log_event("data_dir_acl_shared",
                  f"owner SID granted on {data_dir()} "
                  f"(exit {proc.returncode})")
    except Exception as exc:
        log_event("data_dir_acl_failed", str(exc))


def fix_firewall_helper() -> int:
    """Elevated one-shot (--fix-firewall): refresh rules for the
    current exe + port, verify, log the result."""
    port = int(read_state().get("port") or 8765)
    ensure_shared_data_dir_acl()
    ensure_firewall_rules(port)
    status = firewall_status(port)
    log_event("firewall_fix_result",
              f"ok={status['ok']} problems={status['problems']} "
              f"networks={network_profiles()}")
    return 0 if status["ok"] else 1


def run_elevated_task(runner=None) -> tuple[bool, str]:
    """Start the task now. Starting an already-registered
    highest-privileges task for your own user needs NO UAC prompt —
    that is the whole point: one prompt at install/enable, never
    per use."""
    if not IS_WINDOWS and runner is None:
        return False, "not Windows"
    code, out = _schtasks(["/run", "/tn", TASK_NAME], runner)
    if code == 0:
        status = task_status(runner)
        log_event("elevated_task_started",
                  "Administrator-mode watchdog start requested via "
                  f"task; status={status.get('status', '?')} "
                  f"last_result={status.get('last_result', '?')}")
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

        # Pin owner data dir: elevated helper may run under a
        # different admin profile (0.3.1 service binPath).
        cmd = _self_command(mode, with_data_dir=True)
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
    # 0.2.4: never trust recorded watchdog_elevated/pid alone —
    # that state survived the 0.2.3 update while the actual server
    # was the non-elevated fallback. Always (re)run the task; the
    # caller verifies elevated=true on the LIVE server. Running an
    # already-running task is a harmless no-op (IgnoreNew), and an
    # elevated watchdog that is already up restarts a non-elevated
    # server elevated by itself (watchdog_decision).
    if task_exists():
        # 0.3.0: a stale task exe path relaunches the OLD version
        # forever. Refresh it (admin here, or one UAC helper when
        # prompting) before running the task.
        status = task_status()
        current = _self_command("--remote-watchdog")[0]
        existing = task_exe_path(status.get("task_to_run", ""))
        if existing and existing.lower() != current.lower():
            if is_elevated():
                refresh_elevated_task_path()
            elif prompt:
                _launch_elevated_helper("--register-remote-task")
            else:
                log_event("elevated_task_path_stale",
                          f"task exe {existing} != current {current} "
                          "and autostart must not prompt; GUI Turn "
                          "On will refresh it")
        # Installer disables the task during upgrade (0.3.0);
        # re-enable by re-registering before running it.
        if (status.get("status") or "").lower() == "disabled":
            if is_elevated():
                register_elevated_task()
            elif prompt:
                _launch_elevated_helper("--register-remote-task")
        ok, _ = run_elevated_task()
        if not ok and prompt and not is_elevated():
            _launch_elevated_helper("--register-remote-task")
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
    if task_exists():
        run_elevated_task()
        return "elevated"
    return "fallback"


def register_task_helper(if_wanted: bool = False) -> int:
    """Elevated one-shot entry (--register-remote-task): register
    the task and start the watchdog. if_wanted (installer): skip
    when the user previously turned Mobile Control OFF — respect
    that choice across updates; first install registers so the
    first Turn On needs no prompt.

    0.2.2: the installer helper may run under a DIFFERENT admin
    profile whose data dir has no state at all. Re-registering
    from there overwrote a good task with the wrong principal /
    data dir and the phone went unreachable after the update. So:
    no state + task already exists = keep the existing task and
    just run it (its watchdog checks desired_on in the owner's
    data dir, pinned in the task command)."""
    state = read_state()
    if if_wanted and state and not state.get("desired_on"):
        log_event("elevated_task_skipped",
                  "installer: Mobile Control was OFF, task not "
                  "re-registered")
        return 0
    if if_wanted and not state and task_exists():
        log_event("elevated_task_kept",
                  "installer helper has no owner state (different "
                  "admin profile); keeping existing task and "
                  "starting it instead of overwriting it")
        ensure_firewall_rules(int(state.get("port") or 8765))
        # 0.3.0: keeping the task must not keep a stale exe path.
        refresh_elevated_task_path()
        run_elevated_task()
        if state.get("desired_on"):
            ok, detail = wait_for_listening(
                int(state.get("port") or 8765), 10,
                require_elevated=True)
            log_event("elevation_verified" if ok else "elevation_failed",
                      "installer helper (kept task): "
                      f"elevated listening={ok} {detail}")
            return 0 if ok else 1
        return 0
    ok, detail = register_elevated_task()
    if not ok:
        return 1
    ensure_shared_data_dir_acl()
    ensure_firewall_rules(int(read_state().get("port") or 8765))
    if read_state().get("desired_on"):
        run_elevated_task()
        # 0.2.4: registering/starting the task is not proof. Only
        # the live server reporting elevated=true is.
        ok, detail = wait_for_listening(
            int(read_state().get("port") or 8765), 10,
            require_elevated=True)
        log_event("elevation_verified" if ok else "elevation_failed",
                  f"register helper: elevated listening={ok} {detail}")
        return 0 if ok else 1
    return 0


def ensure_remote_helper() -> int:
    """Installer post-install entry (--ensure-remote-running):
    if Mobile Control was ON, get a VERIFIED listening server
    back before the installer finishes — task first, immediate
    fallback spawn if the task does not produce a socket. This
    is the exact moment the 0.2.1 update stranded the phone."""
    state = read_state()
    port = int(state.get("port") or 8765)
    if state and not state.get("desired_on"):
        log_event("ensure_remote_skipped",
                  "installer: Mobile Control was OFF, nothing to restore")
        return 0
    if not state:
        # Wrong-profile helper: cannot read desired_on. Running
        # the existing task is safe — its watchdog exits at once
        # if the owner turned Mobile Control OFF.
        # Service first (0.3.1): its supervisor reads desired_on
        # from the pinned owner data dir and only spawns the
        # SYSTEM agent when ON — safe even with no local state.
        svc = service_status()
        if svc.get("exists"):
            start_service()
            ok, detail = wait_for_listening(port, 12,
                                            require_elevated=True)
            log_event("ensure_remote_result",
                      "installer (no owner state): service "
                      f"listening={ok} system={detail.get('system')} "
                      f"{detail}")
            if ok:
                return 0
        if task_exists():
            refresh_elevated_task_path()
            run_elevated_task()
            ok, detail = wait_for_listening(port, 10,
                                            require_elevated=True)
            log_event("ensure_remote_result",
                      "installer (no owner state): elevated "
                      f"listening={ok} {detail}")
            if not ok:
                log_event("elevation_failed",
                          "installer restore did not produce an "
                          "elevated server; GUI must show the red "
                          "Administrator OFF warning, not claim ON")
            return 0 if ok else 1
        log_event("ensure_remote_skipped",
                  "installer: no owner state and no task; first "
                  "Turn On in the GUI will set everything up")
        return 0
    # Installer runs elevated, so prompt=False can still register
    # + run the task with no UAC. Elevation is REQUIRED here: a
    # merely-listening non-elevated fallback is the 0.2.3 bug.
    ok, detail = ensure_remote_running(port, prompt=False,
                                       require_elevated=True)
    verified, vdetail = verify_listening(port, require_elevated=True)
    log_event("ensure_remote_result",
              f"installer restore: listening={ok} ({detail}); "
              f"elevated verified={verified} {vdetail}")
    if ok and not verified:
        log_event("elevation_failed",
                  "installer restore left a NON-elevated server; "
                  "touch will not enter installer windows until "
                  "Administrator mode is enabled in the GUI")
    return 0 if verified else 1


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


# ------------------------------------------------- guaranteed listening
def _record_elevation(elevated: bool, reason: str) -> None:
    """Log + persist elevation TRANSITIONS (0.2.4).

    The 0.2.3 failure was silent: fallback server, GUI/phone
    disagreeing about Administrator mode, nothing in the log
    saying when elevation was lost. Every change of the live
    server's elevated flag now lands in the connection log."""
    prev = read_state().get("server_elevated")
    if prev is not bool(elevated):
        log_event("elevation_state_changed",
                  f"server elevated {prev} -> {bool(elevated)} "
                  f"({reason})")
    write_state(server_elevated=bool(elevated),
                elevation_checked_at=int(time.time()))


def verify_listening(port: int,
                     require_elevated: bool = False) -> tuple[bool, dict]:
    """Is a current-version WinCare server REALLY listening?

    Checks, in order: raw TCP connect to 127.0.0.1:port (socket
    exists), unauthenticated /api/identity (it is WinCare, right
    port), and the loopback control status (it answers as our
    server, current version). "schtasks /run succeeded" or "a
    process exists" proved nothing in the 0.2.1 update failure —
    this does. Returns (ok, detail) where detail explains the
    exact failure for the connection log.

    0.2.4 require_elevated: ok ONLY when the LIVE server reports
    elevated=true. A listening non-elevated server returns
    ok=False with detail["listening"]=True and
    detail["elevated"]=False — connected-but-touch-blocked must
    never pass as Administrator mode ON (0.2.3: clear screen,
    toast said foreground app is Administrator, touch dead)."""
    detail: dict = {"port": int(port), "listening": False,
                    "elevated": False, "system": False,
                    "service_mode": False,
                    "require_elevated": bool(require_elevated)}
    try:
        with socket.create_connection(("127.0.0.1", int(port)),
                                      timeout=1.0):
            detail["tcp"] = True
    except OSError as exc:
        detail["tcp"] = False
        detail["error"] = f"no listening socket on {port}: {exc}"
        return False, detail
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{int(port)}/api/identity")
        with urllib.request.urlopen(req, timeout=1.5) as resp:
            identity = json.loads(resp.read() or b"{}")
    except Exception as exc:
        detail["error"] = f"port {port} answers TCP but not WinCare identity: {exc}"
        return False, detail
    detail["identity"] = identity
    if identity.get("server") != "wincare":
        detail["error"] = f"port {port} held by non-WinCare service"
        return False, detail
    detail["version"] = identity.get("version")
    detail["version_mismatch"] = identity.get("version") != __version__
    status = control_status(int(port))
    if status is None:
        detail["error"] = ("identity answers but control status does "
                           "not (zombie/foreign process on the port)")
        return False, detail
    detail["system"] = bool(status.get("system"))
    # SYSTEM token TokenElevation can read 0; system >= elevated.
    detail["elevated"] = bool(status.get("elevated")
                              or detail["system"])
    detail["service_mode"] = bool(status.get("service_mode"))
    detail["can_secure_desktop"] = bool(
        status.get("can_secure_desktop"))
    detail["pid"] = status.get("pid")
    if identity.get("version") != __version__:
        detail["error"] = (f"old server v{identity.get('version')} "
                           f"still holding port {port} after update")
        return False, detail
    detail["listening"] = True
    if require_elevated and not detail["elevated"]:
        detail["error"] = ("listening but NOT elevated: server "
                           "reports elevated=false, phone touch "
                           "cannot enter Administrator/installer "
                           "windows")
        return False, detail
    return True, detail


def wait_for_listening(port: int, timeout_s: float,
                       require_elevated: bool = False) -> tuple[bool, dict]:
    deadline = time.monotonic() + timeout_s
    while True:
        ok, detail = verify_listening(
            port, require_elevated=require_elevated)
        if ok or time.monotonic() >= deadline:
            return ok, detail
        time.sleep(0.25)


def _clear_port_holder(port: int, detail: dict) -> bool:
    """Kill the recorded server process holding the port when it
    is a zombie / old version (update survivor). Only ever kills
    the pid OUR state file recorded as the server — never a
    foreign process that happens to use the port."""
    pid = detail.get("pid") or read_state().get("server_pid")
    # 0.3.0: killing only the server is not enough — the surviving
    # OLD watchdog respawns the old server within seconds (the
    # v0.2.7 server_started loop in the real log). Kill both
    # recorded background processes, watchdog first.
    watchdog_pid = read_state().get("watchdog_pid")
    killed = False
    for label, target in (("watchdog", watchdog_pid), ("server", pid)):
        try:
            target = int(target)
        except (TypeError, ValueError):
            continue
        if target > 0 and target != os.getpid() and pid_alive(target):
            log_event("port_holder_cleared",
                      f"killing recorded {label} pid {target} "
                      f"(port {port}): "
                      f"{detail.get('error', 'not answering')}")
            _kill_pid(target)
            killed = True
    if killed:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and any(
                pid_alive(x) for x in (watchdog_pid, pid) if x):
            time.sleep(0.25)
    return killed


def _stop_recorded_background(detail: dict | None = None) -> None:
    """Stop OUR recorded server + watchdog (only pids from state /
    the live control status). Used before an elevation restart so
    a non-elevated watchdog cannot respawn a non-elevated server
    racing the elevated task. Killing an elevated watchdog from
    the user GUI may be refused — that is fine, it restarts a
    non-elevated server elevated by itself."""
    state = read_state()
    pids = []
    for pid in ((detail or {}).get("pid"), state.get("server_pid"),
                state.get("watchdog_pid")):
        try:
            pid = int(pid)
        except (TypeError, ValueError):
            continue
        if pid > 0 and pid not in pids and pid_alive(pid):
            pids.append(pid)
    if not pids:
        return
    log_event("background_stopped_for_elevation",
              f"stopping recorded background pids {pids} before "
              "Administrator-mode restart")
    for pid in pids:
        _kill_pid(pid)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and any(
            pid_alive(p) for p in pids):
        time.sleep(0.25)


def _try_elevated_route(port: int, prompt: bool,
                        wait_s: float) -> tuple[bool, dict, str]:
    """Task/UAC route to an ELEVATED listening server.

    Returns (ok, detail, mode). Two attempts: run the task (an
    elevated watchdog already up restarts a non-elevated server
    elevated); if that still leaves a non-elevated server
    listening, stop the recorded background processes and run
    the task again — a non-elevated watchdog respawning the
    server was the silent 0.2.3 fallback. The UAC prompt is
    shown at most once (second attempt prompt=False)."""
    mode = ensure_elevated_watchdog(prompt=prompt)
    if mode != "elevated":
        return False, {"error": f"Administrator mode {mode}"}, mode
    ok, detail = wait_for_listening(port, wait_s,
                                    require_elevated=True)
    if ok:
        return True, detail, mode
    if detail.get("listening") and not detail.get("elevated"):
        log_event("elevation_upgrade_retry",
                  "task ran but server still NOT elevated; "
                  "stopping recorded background processes and "
                  "restarting via the Administrator task")
        _stop_recorded_background(detail)
        mode = ensure_elevated_watchdog(prompt=False)
        if mode == "elevated":
            ok, detail = wait_for_listening(
                port, wait_s, require_elevated=True)
            return ok, detail, mode
    return False, detail, mode


def _try_service_route(port: int, prompt: bool,
                       wait_s: float) -> tuple[bool, dict, str]:
    """SYSTEM service route (0.3.1, AnyDesk model).

    Install/refresh the service if needed (one UAC via helper,
    or directly when already elevated / installer), start it,
    and verify the LIVE server reports system=true — only then
    can the phone see/click the UAC secure desktop. Returns
    (ok, detail, mode); mode: service | declined | unavailable.
    On failure the service is stopped again so its supervisor
    cannot fight the fallback watchdog for the port."""
    if not IS_WINDOWS:
        return False, {"error": "not Windows"}, "unavailable"
    status = service_status()
    needs_install = (not status.get("exists")
                     or not status.get("data_dir_current"))
    if needs_install:
        if is_elevated():
            ok, detail = install_service(start=True)
            if not ok:
                return False, {"error": f"service install: {detail}"}, \
                    "unavailable"
        elif prompt:
            launched, detail = _launch_elevated_helper(
                "--install-remote-service")
            if not launched:
                if detail == "declined":
                    write_state(service_declined_at=int(time.time()))
                    log_event(
                        "service_declined",
                        "user declined the one-time service "
                        "install prompt; falling back to "
                        "Administrator task mode (UAC screen "
                        "will need a PC approve)")
                    return False, {"error": "declined"}, "declined"
                return False, {"error": f"service helper: {detail}"}, \
                    "unavailable"
        else:
            log_event("service_skipped",
                      "no current service and autostart must not "
                      "prompt; using Administrator task fallback")
            return False, {"error": "service not installed"}, \
                "unavailable"
    ok, detail = start_service()
    if not ok:
        return False, {"error": f"service start: {detail}"}, \
            "unavailable"
    ok, vdetail = wait_for_listening(port, wait_s,
                                     require_elevated=True)
    if ok and vdetail.get("system"):
        log_event("service_agent_verified",
                  "SYSTEM service agent listening "
                  f"(pid {vdetail.get('pid')}); UAC secure "
                  "desktop capturable/clickable from phone")
        return True, vdetail, "service"
    log_event("service_route_failed",
              f"service running but no SYSTEM agent listening "
              f"after {wait_s:.0f}s ({vdetail.get('error')}, "
              f"system={vdetail.get('system')}); stopping "
              "service and falling back to task mode")
    stop_service()
    return False, vdetail, "unavailable"


def ensure_remote_running(port: int, prompt: bool = True,
                          elevated_wait_s: float = 8.0,
                          fallback_wait_s: float = 10.0,
                          require_elevated: bool | None = None
                          ) -> tuple[bool, str]:
    """Get a verified listening server, whatever it takes.

    Order: already listening (elevated, when required) ->
    elevated task (touch in installer windows) -> direct
    watchdog spawn -> direct server spawn. Each step is verified
    with verify_listening; a step that produces no socket falls
    through IMMEDIATELY with a log line instead of the GUI
    showing ON over a dead port. Returns (ok, how) where how
    names the route that worked / last error.

    0.2.4: on Windows elevation is required by default. An
    already-listening NON-elevated server no longer short-
    circuits Turn On / Enable Administrator mode (the 0.2.3
    bug): it is restarted via the task/UAC helper until the
    live server reports elevated=true. Only if that fails do we
    restore plain connectivity, with how/log/GUI all saying
    NOT elevated — never a silent fallback, never Admin ON."""
    port = int(port)
    if require_elevated is None:
        require_elevated = IS_WINDOWS
    ok, detail = verify_listening(port)
    service_tried = False
    service_mode = ""
    was_listening_non_elevated = bool(
        ok and require_elevated and not detail.get("elevated"))
    if ok:
        _record_elevation(detail.get("elevated"),
                          "already listening check")
        if detail.get("system"):
            return True, ("already listening (SYSTEM service "
                          "agent, UAC screen on phone)")
        if detail.get("elevated") and IS_WINDOWS and require_elevated:
            # Elevated task mode works except the UAC prompt
            # itself. Upgrade to the SYSTEM service agent so
            # installs complete from the phone (user: AnyDesk
            # does it). Failure keeps the elevated server.
            service_tried = True
            ok_s, detail_s, mode_s = _try_service_route(
                port, prompt, max(elevated_wait_s, 12.0))
            service_mode = mode_s
            if ok_s:
                _record_elevation(True, "service agent verified")
                return True, "SYSTEM service agent (verified)"
            log_event("service_upgrade_failed",
                      f"keeping Administrator task mode "
                      f"(mode={mode_s}, {detail_s.get('error')}); "
                      "UAC screen will need a PC approve")
            # Service supervisor stopped on failure; the
            # elevated server may have been taken over/killed
            # during the attempt — re-verify before claiming it.
            ok2, detail2 = verify_listening(
                port, require_elevated=True)
            if ok2:
                return True, ("already listening (elevated, "
                              "service unavailable)")
            ok, detail = ok2, detail2
        elif detail.get("elevated") or not require_elevated:
            return True, (f"already listening "
                          f"(elevated={detail.get('elevated')})")
        log_event("elevation_upgrade_needed",
                  "server listening but NOT elevated; restarting "
                  "via Administrator task/UAC so touch works in "
                  "installer windows")
    elif detail.get("tcp"):
        # Something holds the port but is not a healthy current
        # server: clear our recorded zombie/old version first.
        if detail.get("version_mismatch"):
            log_event("old_server_replaced",
                      f"server v{detail.get('version')} != current "
                      f"v{__version__}; killing old server+watchdog "
                      "and starting the current version")
        _clear_port_holder(port, detail)
    if IS_WINDOWS and require_elevated:
        mode = service_mode
        if not service_tried:
            ok, detail, mode = _try_service_route(
                port, prompt, max(elevated_wait_s, 12.0))
            if ok:
                _record_elevation(True, "service agent verified")
                return True, "SYSTEM service agent (verified system=true)"
            log_event("service_unavailable",
                      f"SYSTEM service route unavailable (mode={mode}, "
                      f"{detail.get('error')}); trying Administrator "
                      "task mode — UAC screen will need a PC approve")
            if detail.get("tcp") and not detail.get("listening"):
                _clear_port_holder(port, detail)
        # One UAC prompt total: if the service prompt was
        # declined, do not immediately prompt again for the task.
        ok, detail, mode = _try_elevated_route(
            port, prompt and mode != "declined", elevated_wait_s)
        if ok:
            _record_elevation(True, "elevated task verified")
            return True, "elevated task (verified elevated=true)"
        log_event("elevation_failed",
                  f"Administrator route did not produce an "
                  f"elevated server (mode={mode}, "
                  f"{detail.get('error')}); restoring plain "
                  "connectivity — GUI must show Administrator "
                  "OFF warning")
        if detail.get("tcp") and not detail.get("listening"):
            _clear_port_holder(port, detail)
        elif detail.get("listening") or was_listening_non_elevated:
            # Non-elevated server still up: connectivity already
            # works, keep it rather than dropping the phone or
            # spawning a competing watchdog.
            _record_elevation(False, "elevation route failed")
            return True, ("already listening but NOT elevated "
                          "(Administrator mode OFF)")
    elif IS_WINDOWS:
        mode = ensure_elevated_watchdog(prompt=prompt)
        if mode == "elevated":
            ok, detail = wait_for_listening(port, elevated_wait_s)
            if ok:
                return True, "elevated task"
            log_event("elevated_task_no_server",
                      "task started but no listening socket after "
                      f"{elevated_wait_s:.0f}s ({detail.get('error')}); "
                      "falling back to direct spawn immediately")
            if detail.get("tcp"):
                _clear_port_holder(port, detail)
        else:
            log_event("elevated_task_unavailable",
                      f"Administrator mode {mode}; starting "
                      "non-elevated background process")
    # Fallback 1: direct watchdog (supervises/restarts the server).
    # On Windows this is NOT elevated: say so in how + log.
    pid = _spawn_detached("--remote-watchdog")
    write_state(watchdog_pid=pid)
    log_event("watchdog_spawned", f"fallback watchdog pid {pid}")
    ok, detail = wait_for_listening(port, fallback_wait_s)
    if ok:
        _record_elevation(detail.get("elevated"),
                          "fallback watchdog")
        suffix = (" but NOT elevated (Administrator mode OFF)"
                  if require_elevated
                  and not detail.get("elevated") else "")
        return True, f"fallback watchdog{suffix}"
    log_event("fallback_watchdog_no_server",
              f"watchdog pid {pid} produced no socket "
              f"({detail.get('error')}); spawning server directly")
    if detail.get("tcp"):
        _clear_port_holder(port, detail)
    # Fallback 2: direct server, no supervisor in between.
    pid = _spawn_detached("--remote-server")
    write_state(server_pid=pid)
    log_event("server_spawned", f"direct server pid {pid}")
    ok, detail = wait_for_listening(port, fallback_wait_s)
    if ok:
        _record_elevation(detail.get("elevated"), "direct server")
        suffix = (" but NOT elevated (Administrator mode OFF)"
                  if require_elevated
                  and not detail.get("elevated") else "")
        return True, f"direct server{suffix}"
    return False, detail.get("error") or "server did not start"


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
    # 0.3.0: an older-version server must be replaced, never
    # supervised forever (phone 0.2.9 vs PC server v0.2.7 log).
    if status is not None and status.get("version") not in (None, __version__):
        return ("restart",
                f"old server v{status.get('version')} != current "
                f"v{__version__}; replacing with current version")
    # 0.3.0: consent.exe = UAC secure desktop. Capture/input are
    # impossible by Windows design until the user approves on the
    # PC — restarting the server cannot help and only churns.
    capture0 = (status or {}).get("capture") or {}
    if not (status or {}).get("system") and (
            capture0.get("state") == "secure_desktop"
            or capture0.get("secure_desktop")
            or (capture0.get("installer") or "").lower() == "consent.exe"):
        return "ok", "UAC secure desktop (consent.exe); waiting for PC approve"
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
    # 0.2.4 install freeze: capture thread starved/wedged during
    # installer saturation kept state pc_busy/ok while frame age
    # grew forever, so the watchdog never acted. No successful
    # capture for 15 s while the phone watches = restart (secure
    # desktop exempt: that pause is correct). Restart cooldown/
    # backoff in the watchdog loop prevents a restart loop.
    demand_age = capture.get("demand_age_ms")
    watching = demand_age is not None and demand_age < 15_000
    last_ok_age = capture.get("last_success_age_ms")
    if (watching and state != "secure_desktop"
            and last_ok_age is not None and last_ok_age >= 15_000):
        return ("restart",
                f"no successful capture for {last_ok_age // 1000}s "
                f"while phone watching (state {state}, frame age "
                f"{capture.get('frame_age_ms')}ms); capture "
                "starved/wedged during install")
    failing_ms = capture.get("failing_for_ms") or 0
    if (watching and state not in ("ok", "pc_busy", "secure_desktop")
            and failing_ms >= CAPTURE_STALE_RESTART_MS):
        return ("restart",
                f"capture {state} failing {failing_ms // 1000}s "
                "while phone watching")
    return "ok", ""


# ------------------------------------------------------------ server role
def _normal_priority() -> None:
    """Server process at NORMAL priority (0.2.4): below-normal
    starved capture/HTTP indefinitely under installer saturation
    on the 3.9 GB PC — frozen screen that never resumed."""
    try:
        if IS_WINDOWS:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            kernel32.SetPriorityClass(
                kernel32.GetCurrentProcess(), 0x20)  # NORMAL
        else:
            os.nice(0)
    except Exception:
        pass


def _server_is_system() -> bool:
    try:
        from .remote_server import self_is_system
        return self_is_system()
    except Exception:
        return False


def run_server() -> int:
    _normal_priority()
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
                port=port, version=__version__,
                server_version=__version__, lan_ip=lan_ip(),
                hostname=_socket.gethostname(), pc_id=pc_id(),
                server_elevated=is_elevated(),
                server_system=_server_is_system(),
                service_mode=_server_is_system())
    _record_elevation(is_elevated(), "server started")
    log_event("server_started",
              f"background process pid {os.getpid()} port {port} "
              f"v{__version__} elevated={is_elevated()} "
              f"system={_server_is_system()}")
    try:
        last_ip = server.lan_ip_current
        last_beat = 0.0
        while True:
            time.sleep(0.5)
            if time.monotonic() - last_beat > 5:
                # Server heartbeat: GUI/watchdog can tell a live
                # listening server from a stale recorded pid.
                write_state(server_seen_at=time.time(),
                            server_pid=os.getpid(),
                            server_version=__version__,
                            server_elevated=is_elevated())
                last_beat = time.monotonic()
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
    # 0.3.0: a NEW watchdog replaces an OLDER-version watchdog
    # even at the same elevation — otherwise the old watchdog
    # supervises/respawns the old server forever after upgrade.
    old_version = state.get("watchdog_version") not in (None, __version__)
    if old_version:
        takeover = True
    if other and other != os.getpid() and pid_alive(other) \
            and time.time() - seen < 15 and not takeover:
        return 0  # another live watchdog already supervises
    if takeover and other and other != os.getpid() and pid_alive(other):
        log_event("old_watchdog_replaced",
                  f"killing old watchdog pid {other} "
                  f"(v{state.get('watchdog_version')}) so current "
                  f"v{__version__} watchdog supervises")
        _kill_pid(other)
    # A stale heartbeat means the recorded pid is dead, wedged, or
    # reused by an unrelated process — take over instead of exiting
    # and leaving Mobile Control unsupervised forever.
    write_state(watchdog_pid=os.getpid(), watchdog_seen_at=time.time(),
                watchdog_version=__version__,
                watchdog_elevated=is_elevated())
    log_event("elevation_state_changed",
              f"watchdog elevated={is_elevated()} "
              f"pid {os.getpid()}")
    log_event("watchdog_started",
              f"pid {os.getpid()} elevated={is_elevated()}"
              + (" (took over from non-elevated watchdog)"
                 if takeover and other else ""))
    backoff = 1.0
    restart_backoff = 5.0
    restart_cooldown_until = 0.0
    unresponsive_since = 0.0
    last_seen_write = 0.0
    last_status_elevated = None
    last_elevation_attempt = 0.0
    try:
        while True:
            try:
                if time.monotonic() - last_seen_write > 5:
                    write_state(watchdog_seen_at=time.time(),
                                watchdog_version=__version__,
                                watchdog_elevated=is_elevated())
                    last_seen_write = time.monotonic()
                state = read_state()
                if not state.get("desired_on"):
                    break
                if state.get("watchdog_version") not in (None, __version__) \
                        and int(state.get("watchdog_pid") or 0) != os.getpid():
                    log_event("watchdog_superseded",
                              f"v{__version__} watchdog replaced by "
                              f"v{state.get('watchdog_version')}")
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
                if status is not None:
                    status_elevated = bool(status.get("elevated"))
                    if status_elevated is not last_status_elevated:
                        log_event(
                            "elevation_state_changed",
                            f"watchdog sees server elevated "
                            f"{last_status_elevated} -> "
                            f"{status_elevated}")
                        last_status_elevated = status_elevated
                    # 0.2.4 self-upgrade: a non-elevated watchdog
                    # supervising a non-elevated server (update
                    # fallback) periodically runs the Admin task
                    # (no prompt — task already registered) so an
                    # elevated watchdog takes over by itself.
                    if (IS_WINDOWS and not is_elevated()
                            and not status_elevated
                            and time.monotonic()
                            - last_elevation_attempt > 60):
                        last_elevation_attempt = time.monotonic()
                        if task_exists():
                            log_event(
                                "elevation_upgrade_attempt",
                                "non-elevated watchdog running "
                                "Administrator task for takeover")
                            run_elevated_task()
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
            except Exception as exc:
                # Never crash the watchdog (0.2.2 root cause:
                # unhandled WinError 5 on state replace killed
                # it, phone unreachable). Log + keep supervising.
                log_event("watchdog_error",
                          f"{type(exc).__name__}: {exc}")
                time.sleep(1.0)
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
        # Verified listening socket + identity + control health:
        # the GUI must never show ON/IP/code over a dead port.
        return verify_listening(self.port)[0]

    @property
    def elevated(self) -> bool:
        """Is the running server in Administrator mode?

        0.2.4: ONLY the live server's own report counts. The old
        stale-state fallback let the GUI claim Administrator ON
        after an update while the actual server was the
        non-elevated fallback and touch was blocked."""
        data = control_status(self.port)
        return bool(data and data.get("elevated"))

    @property
    def system(self) -> bool:
        """SYSTEM service agent live (UAC screen on phone)."""
        data = control_status(self.port)
        return bool(data and data.get("system"))

    def service_status(self) -> dict:
        return service_status()

    def elevation_status(self) -> dict:
        """{running, elevated, system, expected} live server."""
        ok, detail = verify_listening(self.port)
        return {"running": ok,
                "elevated": bool(ok and detail.get("elevated")),
                "system": bool(ok and detail.get("system")),
                "service_mode": bool(ok and detail.get("service_mode")),
                "expected": IS_WINDOWS,
                "detail": detail}

    def start(self, prompt_elevated: bool = True) -> None:
        """Turn On = guaranteed listening socket, or a clear error.

        0.2.2: records the owner identity first (so an elevated
        helper registers the task for THIS user/profile), then
        ensure_remote_running tries elevated task -> fallback
        watchdog -> direct server, verifying the socket at each
        step. The GUI only shows ON / IP / pairing code after
        this returns — never over a dead port (the 0.2.1 update
        failure: ON shown, phone "PC unreachable")."""
        write_state(desired_on=True, port=self.port,
                    owner_user_id=_current_user_id(),
                    owner_sid=_current_user_sid(),
                    owner_data_dir=str(data_dir()))
        set_login_autostart(True)
        ok, how = ensure_remote_running(
            self.port, prompt=prompt_elevated,
            require_elevated=IS_WINDOWS)
        # Claim Administrator mode only from the live server.
        self.elevated_mode = ("service" if self.system else
                              "elevated" if self.elevated
                              else "fallback")
        if ok:
            log_event("mobile_control_on",
                      f"verified listening on port {self.port} via {how}; "
                      f"elevated={self.elevated}")
            if IS_WINDOWS and not self.elevated:
                log_event("elevation_failed",
                          "Mobile Control ON but server NOT "
                          "elevated; GUI shows red Administrator "
                          "OFF warning with Enable button")
            return
        log_event("mobile_control_start_failed",
                  f"no listening socket on port {self.port}: {how}")
        raise OSError(
            f"Mobile Control could not start listening on port "
            f"{self.port}: {how} "
            f"(see Connection log / {data_dir() / 'background.log'})")

    def stop(self) -> None:
        # desired_on=False is the master switch: the SYSTEM
        # service supervisor stops its agent within a second and
        # idles (service stays installed, AnyDesk-style, so the
        # next Turn On needs no prompt). Uninstall removes it.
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

    def firewall_status(self) -> dict:
        return firewall_status(self.port)

    def fix_firewall(self) -> dict:
        """One-click repair: elevated helper refreshes rules for
        the current exe (TCP+UDP, Private+Public, LocalSubnet),
        then we verify and report. Explicit user action, so the
        one UAC prompt is expected and explained in the GUI."""
        if IS_WINDOWS and not is_elevated():
            launched, detail = _launch_elevated_helper("--fix-firewall")
            if not launched:
                log_event("firewall_fix_declined",
                          f"UAC helper not launched: {detail}")
                status = firewall_status(self.port)
                status["problems"] = status["problems"] + [
                    "Windows prompt declined — firewall not changed"]
                return status
        else:
            fix_firewall_helper()
        return firewall_status(self.port)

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
