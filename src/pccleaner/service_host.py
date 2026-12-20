"""Windows service mode (0.3.1) — the AnyDesk/TeamViewer model.

Why: the user is right that AnyDesk/TeamViewer can install apps
end-to-end from the phone, UAC prompt included. They can because
they install a Windows SERVICE running as LocalSystem. A normal
program — even an Administrator one (our 0.2.1-0.3.0 scheduled
task) — lives on the Default desktop and Windows will not let it
capture or click the Winlogon secure desktop where the UAC prompt
(consent.exe) lives. A SYSTEM process in the console session can
attach its threads to the input desktop (OpenInputDesktop +
SetThreadDesktop), Winlogon included, so capture and SendInput
work there exactly like AnyDesk.

Architecture (same exe, three more roles):
  --remote-service   SCM service (LocalSystem, session 0). Tiny
                     supervisor only: while Mobile Control is
                     desired ON it keeps a --remote-server AGENT
                     running in the active console session with a
                     duplicated SYSTEM token (TokenSessionId set
                     to the console session, CreateProcessAsUser).
                     Desired OFF -> agent stopped, service idles.
                     Session change (logon/logoff/fast switch)
                     -> agent respawned in the new session, so
                     even the logon screen is reachable while ON.
  --install-remote-service[-if-wanted]
                     Elevated one-shot (installer / one UAC):
                     create-or-refresh the service (auto-start,
                     LocalSystem, failure restart, DACL so the
                     normal GUI can start/query it), start it.
  --uninstall-remote-service
                     Elevated one-shot: stop + delete.

Security is unchanged: pairing token per device, LAN-only,
loopback control API, revoke. The service only spawns the agent
when the owner turned Mobile Control ON (desired_on in the
owner's data dir, pinned into the service binPath as --data-dir);
it never listens on the network itself. If service install is
declined/fails, everything falls back to the 0.3.0 Administrator
scheduled-task mode (UAC prompt then still needs a PC approve).

Honest limits: this needs real-PC proof — SYSTEM-token session
spawn, Winlogon BitBlt capture and SendInput on the secure
desktop are implemented to the documented Win32 contract and
unit-tested for structure/logic on Linux, but only the user's
PC can prove the UAC screen actually appears on the phone.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

from . import __version__
from .connlog import log_event
from .storage import data_dir

IS_WINDOWS = sys.platform.startswith("win")
SERVICE_NAME = "WinCareProMobileControl"
SERVICE_DISPLAY = "WinCare Pro Mobile Control"
SERVICE_DESCRIPTION = (
    "Lets the paired WinCare Pro phone control this PC, including "
    "Windows permission (UAC) screens during app installs. Runs "
    "only while Mobile Control is turned ON in WinCare Pro.")
_NO_WINDOW = 0x08000000


# ------------------------------------------------------------------ paths
def _exe_command(mode: str, with_data_dir: bool = True) -> list[str]:
    extra = [f"--data-dir={data_dir()}"] if with_data_dir else []
    if getattr(sys, "frozen", False):
        return [sys.executable, *extra, mode]
    entry = Path(__file__).resolve().parents[2] / "app_entry.py"
    return [sys.executable, str(entry), *extra, mode]


def service_binpath(exe: str | None = None,
                    owner_data_dir: str | None = None) -> str:
    """Quoted binPath for sc.exe: exe + pinned owner data dir.

    The service runs as SYSTEM; without --data-dir it would read
    C:\\Windows\\System32\\config\\systemprofile\\AppData and find
    no desired_on/pairing state — the exact wrong-profile bug of
    0.2.1. The owner's data dir is pinned at install time and
    refreshed whenever the install helper runs again."""
    cmd = _exe_command("--remote-service")
    if exe:
        cmd[0] = exe
    if owner_data_dir:
        cmd = [cmd[0], f"--data-dir={owner_data_dir}",
               "--remote-service"]
    return subprocess.list2cmdline(cmd)


def binpath_data_dir(binpath: str) -> str:
    """--data-dir value inside a service binPath ('' if absent)."""
    for token in (binpath or "").replace('"', " ").split():
        if token.startswith("--data-dir="):
            return token.split("=", 1)[1]
    return ""


# ------------------------------------------------------------- sc.exe glue
def _sc(args: list[str], runner=None) -> tuple[int, str]:
    if runner is not None:
        return runner(["sc.exe", *args])
    if not IS_WINDOWS:
        return 1, "not Windows"
    try:
        proc = subprocess.run(["sc.exe", *args], capture_output=True,
                              text=True, timeout=30,
                              creationflags=_NO_WINDOW)
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except Exception as exc:
        return 1, str(exc)


def parse_sc_query(output: str) -> dict:
    """sc query output -> {exists, state, running}."""
    text = output or ""
    if "1060" in text or "does not exist" in text.lower():
        return {"exists": False, "state": "", "running": False}
    state = ""
    for line in text.splitlines():
        if "STATE" in line and ":" in line:
            state = line.split(":", 1)[1].strip()
            # "4  RUNNING" -> "RUNNING"
            parts = state.split()
            state = parts[-1] if parts else ""
    return {"exists": bool(state), "state": state,
            "running": state.upper() == "RUNNING"}


def parse_sc_qc(output: str) -> dict:
    """sc qc output -> {binpath, start_type, account}."""
    out = {"binpath": "", "start_type": "", "account": ""}
    for line in (output or "").splitlines():
        low = line.lower()
        if "binary_path_name" in low and ":" in line:
            out["binpath"] = line.split(":", 1)[1].strip()
        elif "start_type" in low and ":" in line:
            out["start_type"] = line.split(":", 1)[1].strip()
        elif "service_start_name" in low and ":" in line:
            out["account"] = line.split(":", 1)[1].strip()
    return out


def service_status(runner=None) -> dict:
    code, out = _sc(["query", SERVICE_NAME], runner)
    status = parse_sc_query(out)
    if status["exists"]:
        _code, qc = _sc(["qc", SERVICE_NAME], runner)
        status.update(parse_sc_qc(qc))
        status["data_dir"] = binpath_data_dir(status.get("binpath", ""))
        status["data_dir_current"] = (
            status["data_dir"].lower() == str(data_dir()).lower())
    else:
        status.update({"binpath": "", "start_type": "",
                       "account": "", "data_dir": "",
                       "data_dir_current": False})
    return status


def service_exists(runner=None) -> bool:
    return bool(service_status(runner).get("exists"))


# DACL: SYSTEM + Administrators full; Authenticated Users may
# query/start/stop so the normal (non-elevated) GUI can start the
# service on Turn On without a UAC prompt every time. Starting
# the service alone does nothing — the agent only runs while the
# owner set desired_on, and pairing still gates every request.
SERVICE_SDDL = (
    "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)"
    "(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)"
    "(A;;CCLCSWLOCRRC;;;AU)")


def install_service(runner=None, start: bool = True) -> tuple[bool, str]:
    """Create-or-refresh the service. Needs Administrator (the
    installer, or the one UAC helper). Idempotent: an existing
    service gets its binPath/account/start-type refreshed so an
    upgrade never leaves a stale exe path serving the phone
    (the 0.3.0 old-server lesson, service edition)."""
    if not IS_WINDOWS and runner is None:
        return False, "not Windows"
    binpath = service_binpath()
    exists = service_exists(runner)
    if exists:
        code, out = _sc(["config", SERVICE_NAME,
                         "binPath=", binpath,
                         "start=", "auto",
                         "obj=", "LocalSystem",
                         "DisplayName=", SERVICE_DISPLAY], runner)
        verb = "refreshed"
    else:
        code, out = _sc(["create", SERVICE_NAME,
                         "binPath=", binpath,
                         "start=", "auto",
                         "obj=", "LocalSystem",
                         "DisplayName=", SERVICE_DISPLAY], runner)
        verb = "created"
    if code != 0:
        log_event("service_install_failed",
                  f"sc {verb} failed ({code}): {out[:200]}")
        return False, out or f"sc exit {code}"
    # Description, failure restart (service crash -> SCM restarts
    # it; the supervisor then respawns the agent), and the DACL.
    _sc(["description", SERVICE_NAME, SERVICE_DESCRIPTION], runner)
    _sc(["failure", SERVICE_NAME, "reset=", "86400",
         "actions=", "restart/5000/restart/15000/restart/60000"],
        runner)
    _sc(["sdset", SERVICE_NAME, SERVICE_SDDL], runner)
    log_event("service_installed",
              f"service {verb}: {SERVICE_NAME} binPath={binpath} "
              f"v{__version__}")
    if start:
        ok, detail = start_service(runner)
        if not ok:
            return False, detail
    return True, verb


def start_service(runner=None) -> tuple[bool, str]:
    if not IS_WINDOWS and runner is None:
        return False, "not Windows"
    status = service_status(runner)
    if not status["exists"]:
        return False, "service not installed"
    if status["running"]:
        return True, "already running"
    code, out = _sc(["start", SERVICE_NAME], runner)
    # 1056 = already running (raced with SCM auto-start).
    if code == 0 or "1056" in out:
        log_event("service_started", f"{SERVICE_NAME} start requested")
        return True, "started"
    log_event("service_start_failed",
              f"sc start failed ({code}): {out[:200]}")
    return False, out or f"sc exit {code}"


def stop_service(runner=None) -> tuple[bool, str]:
    if not IS_WINDOWS and runner is None:
        return False, "not Windows"
    code, out = _sc(["stop", SERVICE_NAME], runner)
    if code == 0 or "1062" in out:  # not started
        return True, "stopped"
    return False, out or f"sc exit {code}"


def uninstall_service(runner=None) -> tuple[bool, str]:
    """Stop + delete. Uninstall must leave nothing SYSTEM behind."""
    if not IS_WINDOWS and runner is None:
        return False, "not Windows"
    stop_service(runner)
    # Give SCM a moment to release the service before delete;
    # deleting a running service only marks it for deletion and
    # blocks re-create until reboot.
    for _ in range(20):
        if not service_status(runner).get("running"):
            break
        time.sleep(0.25)
    code, out = _sc(["delete", SERVICE_NAME], runner)
    if code == 0 or "1060" in out:
        log_event("service_uninstalled", f"{SERVICE_NAME} removed")
        return True, "deleted"
    log_event("service_uninstall_failed",
              f"sc delete failed ({code}): {out[:200]}")
    return False, out or f"sc exit {code}"


# ------------------------------------------------------------- agent spawn
def active_console_session() -> int | None:
    """Console session id (the physical screen), None if none."""
    if not IS_WINDOWS:
        return None
    try:
        import ctypes
        from ctypes import wintypes

        wts = ctypes.WinDLL("wtsapi32", use_last_error=True)
        wts.WTSGetActiveConsoleSessionId.restype = wintypes.DWORD
        sid = int(wts.WTSGetActiveConsoleSessionId())
        return None if sid == 0xFFFFFFFF else sid
    except Exception:
        return None


def service_agent_decision(desired_on: bool, agent_alive: bool,
                           agent_session, console_session) -> tuple[str, str]:
    """Pure supervisor decision: spawn | kill | ok | wait.

    - OFF: agent must not run (pairing surface closed).
    - ON + no console session (headless/boot gap): wait, retry.
    - ON + agent dead: spawn in the console session.
    - ON + agent in a stale session (user switched/logged off):
      kill + respawn where the screen actually is."""
    if not desired_on:
        return ("kill", "Mobile Control OFF") if agent_alive else ("ok", "off")
    if console_session is None:
        return ("wait", "no active console session yet")
    if not agent_alive:
        return "spawn", f"agent not running; console session {console_session}"
    if agent_session is not None and int(agent_session) != int(console_session):
        return ("kill",
                f"agent session {agent_session} != console "
                f"{console_session}; respawning in console session")
    return "ok", ""


def _enable_privileges(names) -> list[str]:
    """Enable token privileges on this (SYSTEM) process. Returns
    the ones that could not be enabled (logged by caller)."""
    failed = []
    if not IS_WINDOWS:
        return list(names)
    import ctypes
    from ctypes import wintypes

    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class LUID(ctypes.Structure):
        _fields_ = [("LowPart", wintypes.DWORD),
                    ("HighPart", ctypes.c_int32)]

    class LUID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Luid", LUID), ("Attributes", wintypes.DWORD)]

    class TOKEN_PRIVILEGES(ctypes.Structure):
        _fields_ = [("PrivilegeCount", wintypes.DWORD),
                    ("Privileges", LUID_AND_ATTRIBUTES * 1)]

    token = wintypes.HANDLE()
    TOKEN_ADJUST_PRIVILEGES = 0x0020
    TOKEN_QUERY = 0x0008
    if not advapi.OpenProcessToken(kernel32.GetCurrentProcess(),
                                   TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                                   ctypes.byref(token)):
        return list(names)
    try:
        for name in names:
            luid = LUID()
            if not advapi.LookupPrivilegeValueW(None, name,
                                                ctypes.byref(luid)):
                failed.append(name)
                continue
            tp = TOKEN_PRIVILEGES()
            tp.PrivilegeCount = 1
            tp.Privileges[0].Luid = luid
            tp.Privileges[0].Attributes = 0x00000002  # SE_PRIVILEGE_ENABLED
            ctypes.set_last_error(0)
            ok = advapi.AdjustTokenPrivileges(token, False,
                                              ctypes.byref(tp),
                                              ctypes.sizeof(tp),
                                              None, None)
            # AdjustTokenPrivileges can return TRUE with
            # ERROR_NOT_ALL_ASSIGNED (1300) — that is a failure.
            if not ok or ctypes.get_last_error() == 1300:
                failed.append(name)
    finally:
        kernel32.CloseHandle(token)
    return failed


class _AgentProcess:
    """Handle to the spawned console-session agent."""

    def __init__(self, pid: int, handle, session: int):
        self.pid = pid
        self.handle = handle
        self.session = session
        self.started_mono = time.monotonic()

    def alive(self) -> bool:
        if not IS_WINDOWS or not self.handle:
            return False
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32
        code = wintypes.DWORD(0)
        ok = kernel32.GetExitCodeProcess(self.handle,
                                         ctypes.byref(code))
        return bool(ok) and code.value == 259  # STILL_ACTIVE

    def terminate(self) -> None:
        if not IS_WINDOWS or not self.handle:
            return
        import ctypes

        kernel32 = ctypes.windll.kernel32
        kernel32.TerminateProcess(self.handle, 1)
        kernel32.WaitForSingleObject(self.handle, 5000)
        kernel32.CloseHandle(self.handle)
        self.handle = None


def spawn_agent_in_session(session_id: int) -> _AgentProcess:
    """Spawn --remote-server in the console session as SYSTEM.

    Duplicate our own SYSTEM token, retarget it to the console
    session, CreateProcessAsUser onto winsta0\\default. The agent
    threads then attach to the INPUT desktop per capture/input,
    which is how the Winlogon (UAC/lock) desktop becomes
    capturable/clickable — the AnyDesk mechanism. Raises OSError
    with the Win32 error on failure (supervisor logs + retries,
    GUI fallback stays available)."""
    if not IS_WINDOWS:
        raise OSError("service agent spawn is Windows-only")
    import ctypes
    from ctypes import wintypes

    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    failed = _enable_privileges(
        ["SeTcbPrivilege", "SeAssignPrimaryTokenPrivilege",
         "SeIncreaseQuotaPrivilege"])
    if failed:
        log_event("service_privilege_missing",
                  f"could not enable {failed}; spawn may fail")

    TOKEN_ALL = 0x000F01FF
    token = wintypes.HANDLE()
    if not advapi.OpenProcessToken(kernel32.GetCurrentProcess(),
                                   TOKEN_ALL, ctypes.byref(token)):
        raise OSError(f"OpenProcessToken win_error="
                      f"{ctypes.get_last_error()}")
    new_token = wintypes.HANDLE()
    try:
        # DuplicateTokenEx: primary token for CreateProcessAsUser.
        if not advapi.DuplicateTokenEx(token, TOKEN_ALL, None,
                                       2,  # SecurityImpersonation
                                       1,  # TokenPrimary
                                       ctypes.byref(new_token)):
            raise OSError(f"DuplicateTokenEx win_error="
                          f"{ctypes.get_last_error()}")
    finally:
        kernel32.CloseHandle(token)
    try:
        sid = wintypes.DWORD(int(session_id))
        # TokenSessionId = 12: move the SYSTEM token into the
        # console session so the agent shares its window station.
        if not advapi.SetTokenInformation(new_token, 12,
                                          ctypes.byref(sid),
                                          ctypes.sizeof(sid)):
            raise OSError(f"SetTokenInformation(TokenSessionId) "
                          f"win_error={ctypes.get_last_error()}")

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
                        ("lpReserved2", ctypes.POINTER(ctypes.c_ubyte)),
                        ("hStdInput", wintypes.HANDLE),
                        ("hStdOutput", wintypes.HANDLE),
                        ("hStdError", wintypes.HANDLE)]

        class PROCESS_INFORMATION(ctypes.Structure):
            _fields_ = [("hProcess", wintypes.HANDLE),
                        ("hThread", wintypes.HANDLE),
                        ("dwProcessId", wintypes.DWORD),
                        ("dwThreadId", wintypes.DWORD)]

        si = STARTUPINFOW()
        si.cb = ctypes.sizeof(si)
        si.lpDesktop = "winsta0\\default"
        # Agent stdout/stderr -> background.log (crash evidence),
        # inheritable handle; stdin from NUL.
        log_handle = _open_inheritable_log()
        nul_handle = _open_inheritable_nul()
        if log_handle:
            si.dwFlags |= 0x00000100  # STARTF_USESTDHANDLES
            si.hStdOutput = log_handle
            si.hStdError = log_handle
            si.hStdInput = nul_handle
        cmd = _exe_command("--remote-server")
        cmdline = ctypes.create_unicode_buffer(
            subprocess.list2cmdline(cmd))
        pi = PROCESS_INFORMATION()
        CREATE_NO_WINDOW = 0x08000000
        CREATE_NEW_PROCESS_GROUP = 0x00000200
        ok = advapi.CreateProcessAsUserW(
            new_token, cmd[0], cmdline, None, None,
            bool(log_handle),  # inherit handles only for the log
            CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
            None, str(Path(cmd[0]).resolve().parent)
            if getattr(sys, "frozen", False) else None,
            ctypes.byref(si), ctypes.byref(pi))
        err = ctypes.get_last_error()
        if log_handle:
            kernel32.CloseHandle(log_handle)
        if nul_handle:
            kernel32.CloseHandle(nul_handle)
        if not ok:
            raise OSError(f"CreateProcessAsUser win_error={err} "
                          f"session={session_id} cmd={cmd}")
        kernel32.CloseHandle(pi.hThread)
        log_event("service_agent_spawned",
                  f"SYSTEM agent pid {pi.dwProcessId} in console "
                  f"session {session_id} v{__version__}")
        return _AgentProcess(int(pi.dwProcessId), pi.hProcess,
                             int(session_id))
    finally:
        kernel32.CloseHandle(new_token)


def _open_inheritable_log():
    """background.log as an inheritable Win32 handle, or None."""
    if not IS_WINDOWS:
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class SECURITY_ATTRIBUTES(ctypes.Structure):
            _fields_ = [("nLength", wintypes.DWORD),
                        ("lpSecurityDescriptor", ctypes.c_void_p),
                        ("bInheritHandle", wintypes.BOOL)]

        sa = SECURITY_ATTRIBUTES()
        sa.nLength = ctypes.sizeof(sa)
        sa.bInheritHandle = True
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        path = data_dir() / "background.log"
        path.parent.mkdir(parents=True, exist_ok=True)
        handle = kernel32.CreateFileW(
            str(path), 0x0004,  # FILE_APPEND_DATA
            0x00000001 | 0x00000002,  # share read/write
            ctypes.byref(sa), 4,  # OPEN_ALWAYS
            0x80, None)  # FILE_ATTRIBUTE_NORMAL
        if not handle or handle == wintypes.HANDLE(-1).value:
            return None
        return handle
    except Exception:
        return None


def _open_inheritable_nul():
    """NUL device as inheritable stdin handle, or None."""
    if not IS_WINDOWS:
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class SECURITY_ATTRIBUTES(ctypes.Structure):
            _fields_ = [("nLength", wintypes.DWORD),
                        ("lpSecurityDescriptor", ctypes.c_void_p),
                        ("bInheritHandle", wintypes.BOOL)]

        sa = SECURITY_ATTRIBUTES()
        sa.nLength = ctypes.sizeof(sa)
        sa.bInheritHandle = True
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = kernel32.CreateFileW(
            "NUL", 0x80000000,  # GENERIC_READ
            0x00000001 | 0x00000002, ctypes.byref(sa), 3,  # OPEN_EXISTING
            0x80, None)
        if not handle or handle == wintypes.HANDLE(-1).value:
            return None
        return handle
    except Exception:
        return None


# ------------------------------------------------------------ supervisor
def _read_desired_on() -> tuple[bool, dict]:
    try:
        state = json.loads(
            (data_dir() / "remote-state.json").read_text(
                encoding="utf-8"))
        if isinstance(state, dict):
            return bool(state.get("desired_on")), state
    except Exception:
        pass
    return False, {}


def _clear_recorded_background(state: dict, exclude_pid: int = 0) -> None:
    """Service takeover: stop a recorded non-service server /
    watchdog holding the port (old task-mode survivor) before
    spawning the SYSTEM agent, else the agent cannot bind and
    the phone keeps the old no-UAC behaviour. Only pids OUR state
    file recorded, never foreign processes."""
    for label, key in (("watchdog", "watchdog_pid"),
                       ("server", "server_pid")):
        try:
            pid = int(state.get(key) or 0)
        except (TypeError, ValueError):
            continue
        if pid <= 0 or pid == exclude_pid or pid == os.getpid():
            continue
        try:
            from .server_process import pid_alive
            if not pid_alive(pid):
                continue
        except Exception:
            continue
        log_event("service_takeover",
                  f"stopping recorded {label} pid {pid} so the "
                  "SYSTEM service agent can serve the phone")
        try:
            subprocess.run(["taskkill", "/PID", str(pid), "/F"],
                           capture_output=True, timeout=10,
                           creationflags=_NO_WINDOW)
        except Exception:
            pass


def run_supervisor(stop_event: threading.Event,
                   poll_s: float = 1.0) -> int:
    """Service main loop (also runnable in console for dev).

    Keeps the SYSTEM agent alive in the console session while
    desired ON; stops it when OFF; respawns on session change
    or crash with backoff. Never listens on the network."""
    agent: _AgentProcess | None = None
    backoff = 1.0
    next_spawn_at = 0.0
    last_decision = ""
    log_event("service_supervisor_started",
              f"pid {os.getpid()} v{__version__} "
              f"data_dir={data_dir()}")
    try:
        from .server_process import write_state
        write_state(service_pid=os.getpid(),
                    service_version=__version__,
                    service_mode=True)
    except Exception:
        pass
    while not stop_event.is_set():
        try:
            desired_on, state = _read_desired_on()
            console = active_console_session()
            alive = bool(agent and agent.alive())
            if agent and not alive:
                log_event("service_agent_exited",
                          f"agent pid {agent.pid} session "
                          f"{agent.session} exited")
                try:
                    agent.terminate()
                except Exception:
                    pass
                agent = None
                # Fast crash loop (bind failure, bad data dir):
                # back off instead of spinning a SYSTEM process.
                next_spawn_at = time.monotonic() + backoff
                backoff = min(30.0, backoff * 2)
            action, reason = service_agent_decision(
                desired_on, alive,
                agent.session if agent else None, console)
            if action != last_decision or action in ("spawn", "kill"):
                if reason:
                    log_event("service_supervisor",
                              f"{action}: {reason}")
                last_decision = action
            if action == "kill" and agent:
                agent.terminate()
                agent = None
                next_spawn_at = 0.0
                backoff = 1.0
            elif action == "spawn" and console is not None \
                    and time.monotonic() >= next_spawn_at:
                _clear_recorded_background(state)
                try:
                    agent = spawn_agent_in_session(console)
                    backoff = 1.0
                    try:
                        from .server_process import write_state
                        write_state(server_pid=agent.pid,
                                    server_session=agent.session,
                                    server_system=True,
                                    service_mode=True)
                    except Exception:
                        pass
                except OSError as exc:
                    log_event("service_agent_spawn_failed", str(exc))
                    next_spawn_at = time.monotonic() + backoff
                    backoff = min(30.0, backoff * 2)
            elif action == "ok" and alive:
                backoff = 1.0
        except Exception as exc:
            # The supervisor must never die silently: SCM failure
            # actions restart the service, and the GUI fallback
            # (task mode) remains available meanwhile.
            try:
                log_event("service_supervisor_error",
                          f"{type(exc).__name__}: {exc}")
            except Exception:
                pass
        stop_event.wait(poll_s)
    if agent:
        agent.terminate()
    log_event("service_supervisor_stopped", f"pid {os.getpid()}")
    return 0


# ------------------------------------------------------------- SCM entry
def run_service() -> int:
    """--remote-service: SCM dispatcher entry (LocalSystem).

    Registers the control handler, reports RUNNING, supervises
    the agent until STOP/SHUTDOWN. Run outside SCM (double-click)
    StartServiceCtrlDispatcher fails with 1063 — then we run the
    supervisor in console mode so the behaviour is still testable
    and never a silent no-op."""
    if not IS_WINDOWS:
        log_event("service_not_windows",
                  "service mode is Windows-only")
        return 1
    import ctypes
    from ctypes import wintypes

    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    stop_event = threading.Event()
    status_handle = {"h": None}
    checkpoint = {"n": 0}

    SERVICE_WIN32_OWN_PROCESS = 0x10
    SERVICE_STOPPED, SERVICE_START_PENDING = 1, 2
    SERVICE_STOP_PENDING, SERVICE_RUNNING = 3, 4
    ACCEPT_STOP, ACCEPT_SHUTDOWN = 0x1, 0x4
    ACCEPT_SESSIONCHANGE = 0x80
    CONTROL_STOP, CONTROL_SHUTDOWN = 1, 5
    CONTROL_INTERROGATE, CONTROL_SESSIONCHANGE = 4, 14

    class SERVICE_STATUS(ctypes.Structure):
        _fields_ = [("dwServiceType", wintypes.DWORD),
                    ("dwCurrentState", wintypes.DWORD),
                    ("dwControlsAccepted", wintypes.DWORD),
                    ("dwWin32ExitCode", wintypes.DWORD),
                    ("dwServiceSpecificExitCode", wintypes.DWORD),
                    ("dwCheckPoint", wintypes.DWORD),
                    ("dwWaitHint", wintypes.DWORD)]

    def report(state, wait_hint=0):
        handle = status_handle["h"]
        if not handle:
            return
        checkpoint["n"] += 1
        st = SERVICE_STATUS()
        st.dwServiceType = SERVICE_WIN32_OWN_PROCESS
        st.dwCurrentState = state
        st.dwControlsAccepted = (
            ACCEPT_STOP | ACCEPT_SHUTDOWN | ACCEPT_SESSIONCHANGE
            if state == SERVICE_RUNNING else 0)
        st.dwWin32ExitCode = 0
        st.dwCheckPoint = (checkpoint["n"]
                           if state in (SERVICE_START_PENDING,
                                        SERVICE_STOP_PENDING) else 0)
        st.dwWaitHint = wait_hint
        advapi.SetServiceStatus(handle, ctypes.byref(st))

    HANDLER = ctypes.WINFUNCTYPE(
        wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
        ctypes.c_void_p, ctypes.c_void_p)

    def _handler(control, event_type, event_data, context):
        if control in (CONTROL_STOP, CONTROL_SHUTDOWN):
            report(SERVICE_STOP_PENDING, 10000)
            stop_event.set()
        elif control == CONTROL_SESSIONCHANGE:
            # Supervisor polls the console session every second
            # and respawns the agent there; nothing else needed.
            log_event("service_session_change",
                      f"event_type={event_type}")
        elif control == CONTROL_INTERROGATE:
            report(SERVICE_RUNNING)
        return 0

    handler_cb = HANDLER(_handler)  # keep alive for process life

    SERVICE_MAIN = ctypes.WINFUNCTYPE(None, wintypes.DWORD,
                                      ctypes.POINTER(wintypes.LPWSTR))

    def _service_main(argc, argv):
        handle = advapi.RegisterServiceCtrlHandlerExW(
            SERVICE_NAME, handler_cb, None)
        status_handle["h"] = handle
        report(SERVICE_START_PENDING, 10000)
        report(SERVICE_RUNNING)
        try:
            run_supervisor(stop_event)
        finally:
            report(SERVICE_STOPPED)

    service_main_cb = SERVICE_MAIN(_service_main)

    class SERVICE_TABLE_ENTRYW(ctypes.Structure):
        _fields_ = [("lpServiceName", wintypes.LPWSTR),
                    ("lpServiceProc", SERVICE_MAIN)]

    table = (SERVICE_TABLE_ENTRYW * 2)()
    table[0].lpServiceName = SERVICE_NAME
    table[0].lpServiceProc = service_main_cb
    table[1].lpServiceName = None
    table[1].lpServiceProc = ctypes.cast(None, SERVICE_MAIN)
    if not advapi.StartServiceCtrlDispatcherW(table):
        err = ctypes.get_last_error()
        log_event("service_dispatcher_failed",
                  f"StartServiceCtrlDispatcher win_error={err} "
                  "(1063 = not started by SCM); running supervisor "
                  "in console mode")
        try:
            return run_supervisor(stop_event)
        except KeyboardInterrupt:
            stop_event.set()
            return 0
    return 0


# ------------------------------------------------------------ one-shots
def install_service_helper(if_wanted: bool = False) -> int:
    """Elevated one-shot (--install-remote-service[-if-wanted]).

    if_wanted (installer): respect a previous Turn OFF — refresh
    an existing service's binPath (upgrade hygiene) but do not
    newly install/start against the user's choice; first install
    (no state) installs so first Turn On needs no prompt. The
    agent itself still only runs while desired_on."""
    state = {}
    try:
        _on, state = _read_desired_on()
    except Exception:
        pass
    exists = service_exists()
    if if_wanted and state and not state.get("desired_on") and not exists:
        log_event("service_install_skipped",
                  "installer: Mobile Control was OFF and no "
                  "service exists; not installing")
        return 0
    ok, detail = install_service(start=True)
    if not ok:
        return 1
    # Firewall + data-dir ACL for the SYSTEM agent / owner GUI.
    try:
        from .server_process import (ensure_firewall_rules,
                                     ensure_shared_data_dir_acl)
        ensure_shared_data_dir_acl()
        ensure_firewall_rules(int(state.get("port") or 8765))
    except Exception as exc:
        log_event("service_install_aux_failed", str(exc))
    if state.get("desired_on"):
        # Prove the SYSTEM agent actually listens before the
        # installer finishes (0.2.2 guaranteed-listening rule).
        try:
            from .server_process import wait_for_listening
            ok, vdetail = wait_for_listening(
                int(state.get("port") or 8765), 12,
                require_elevated=True)
            log_event("service_agent_verified" if ok
                      else "service_agent_unverified",
                      f"listening={ok} system="
                      f"{vdetail.get('system')} {vdetail}")
            return 0 if ok else 1
        except Exception as exc:
            log_event("service_agent_unverified", str(exc))
            return 1
    return 0


def uninstall_service_helper() -> int:
    ok, _detail = uninstall_service()
    return 0 if ok else 1
