"""App Manager uninstall engine (0.2.6).

Why: on the user's PC an uninstall (Wondershare-style app) failed with a
generic popup full of ads, and Windows Settings failed the same way.
That popup is the APP's own uninstaller, not WinCare — WinCare has no
ads anywhere. The old code fired the uninstaller with Popen(shell=True)
and never waited, so WinCare could not say what actually happened.

This module:
- picks the safest command: QuietUninstallString first, then known
  silent forms (MSI /X .. /qn, Inno unins*.exe /VERYSILENT, NSIS
  uninstall.exe /S) so the app's ad/retention screens usually never
  appear; otherwise the normal interactive uninstaller;
- runs it and WAITS, capturing exit code + stdout/stderr;
- explains the real reason in plain Bengali (+ English) instead of a
  generic "failed" popup;
- detects the app's running processes and related Windows services so
  the GUI can offer "close/stop them and retry" (the usual cause when
  both WinCare and Windows Settings fail: files locked by the app's
  own background service/process);
- detects a missing/corrupt uninstaller (file gone, not an exe, zero
  bytes) and says so plainly, offering leftover cleanup into
  quarantine (reversible) instead of pretending to uninstall;
- can retry elevated (Administrator, one UAC prompt) capturing the
  exit code via PowerShell Start-Process -Verb RunAs -Wait.

Pure logic here; process/service enumeration is injectable for tests.
"""
from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .apps import InstalledApp
from .processes import PROTECTED_PROCESSES, can_close

# Exit codes with a known plain meaning.
SUCCESS_CODES = {0}
REBOOT_CODES = {3010, 1641}          # success, restart needed
CANCELLED_CODES = {1602, 1223, 2}    # user cancelled (MSI/UAC); 2 ambiguous, see below
ACCESS_CODES = {5, 740, 1603}        # access denied / elevation required / MSI fatal (often permission)
NOT_FOUND_CODES = {1605, 1610, 1638} # MSI: product not installed / corrupt config
IN_USE_CODES = {32, 33, 1618}        # sharing violation / another install running


@dataclass
class UninstallPlan:
    command: str            # full command line shown/logged
    argv: list[str]
    silent: bool
    source: str             # quiet | msi-silent | inno-silent | nsis-silent | normal
    exe_path: str = ""      # resolved uninstaller exe ("" for MSI)


@dataclass
class UninstallResult:
    ok: bool
    app_name: str
    command: str
    silent: bool = False
    elevated: bool = False
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    category: str = "failed"   # success|reboot|cancelled|access_denied|in_use|not_found|missing_uninstaller|timeout|failed
    reason_bn: str = ""
    reason_en: str = ""

    @property
    def log_line(self) -> str:
        return (f"Uninstall {self.app_name!r} cmd={self.command!r} "
                f"silent={self.silent} elevated={self.elevated} "
                f"exit={self.exit_code} category={self.category} "
                f"stderr={self.stderr.strip()[:300]!r}")


def split_windows_command(command: str) -> list[str]:
    """Split a Windows command line respecting quotes (no shell)."""
    out, cur, in_quotes = [], [], False
    i = 0
    s = (command or "").strip()
    while i < len(s):
        ch = s[i]
        if ch == '"':
            in_quotes = not in_quotes
            i += 1
            continue
        if ch in " \t" and not in_quotes:
            if cur:
                out.append("".join(cur)); cur = []
            i += 1
            continue
        cur.append(ch); i += 1
    if cur:
        out.append("".join(cur))
    return out


def _exe_of(argv: list[str]) -> str:
    return argv[0] if argv else ""


def _win_basename(path: str) -> str:
    return (path or "").replace("/", "\\").rstrip("\\").split("\\")[-1].lower()


def plan_uninstall(app: InstalledApp, prefer_silent: bool = True) -> UninstallPlan | None:
    """Choose the uninstall command. Silent only where it is a known,
    documented form — never invent flags for unknown uninstallers."""
    quiet = (getattr(app, "quiet_uninstall_command", "") or "").strip()
    normal = (app.uninstall_command or "").strip()
    if prefer_silent and quiet:
        argv = split_windows_command(quiet)
        return UninstallPlan(quiet, argv, True, "quiet", _exe_of(argv))
    if not normal:
        if quiet:
            argv = split_windows_command(quiet)
            return UninstallPlan(quiet, argv, True, "quiet", _exe_of(argv))
        return None
    argv = split_windows_command(normal)
    exe = _exe_of(argv)
    base = _win_basename(exe)
    if prefer_silent:
        # MSI: MsiExec.exe /I{GUID} -> /X{GUID} /qn /norestart
        if base == "msiexec.exe":
            joined = " ".join(argv[1:])
            m = re.search(r"/[IX]\s*(\{[0-9A-Fa-f-]+\})", joined)
            if m:
                new = [exe, f"/X{m.group(1)}", "/qn", "/norestart"]
                return UninstallPlan(" ".join(new), new, True, "msi-silent", exe)
        # Inno Setup: unins000.exe -> /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
        if re.fullmatch(r"unins\d*\.exe", base):
            flags = [f for f in ("/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART")
                     if f.lower() not in " ".join(argv).lower()]
            new = argv + flags
            return UninstallPlan(" ".join(new), new, True, "inno-silent", exe)
        # NSIS: uninstall.exe / Uninstall.exe -> /S (documented silent)
        if base in ("uninstall.exe", "uninst.exe", "uninstaller.exe"):
            if "/s" not in [a.lower() for a in argv[1:]]:
                new = argv + ["/S"]
                return UninstallPlan(" ".join(new), new, True, "nsis-silent", exe)
    return UninstallPlan(normal, argv, False, "normal", exe)


def uninstaller_problem(plan: UninstallPlan, exists=None, size=None) -> str:
    """'' if the uninstaller looks usable, else a plain reason key:
    missing | empty | not_exe. MSI (msiexec) is a Windows component and
    is never judged here. Injectable exists/size for tests."""
    exe = plan.exe_path or ""
    if not exe or _win_basename(exe) == "msiexec.exe":
        return ""
    if not exe.lower().endswith((".exe", ".msi", ".bat", ".cmd")):
        return "not_exe"
    exists = exists or (lambda p: Path(p).is_file())
    size = size or (lambda p: Path(p).stat().st_size)
    try:
        if not exists(exe):
            return "missing"
        if size(exe) == 0:
            return "empty"
    except OSError:
        return "missing"
    return ""


def explain_result(exit_code, stdout="", stderr="") -> tuple[str, str, str]:
    """(category, reason_bn, reason_en) — real reason, plain words."""
    err = (stderr or "").strip()
    low = (err + " " + (stdout or "")).lower()
    if exit_code in SUCCESS_CODES:
        return ("success", "✅ Uninstall হয়ে গেছে।",
                "Uninstalled successfully.")
    if exit_code in REBOOT_CODES:
        return ("reboot", "✅ Uninstall হয়েছে, PC restart করলে পুরোপুরি শেষ হবে।",
                "Uninstalled; restart the PC to finish.")
    if exit_code in (1602, 1223) or "cancel" in low:
        return ("cancelled", "আপনি মাঝপথে cancel করেছেন, তাই uninstall হয়নি।",
                "Cancelled before it finished.")
    if exit_code in ACCESS_CODES or "access is denied" in low or \
            "requires elevation" in low or "administrator" in low:
        return ("access_denied",
                "🔐 Permission পায়নি। Administrator হিসেবে আবার চেষ্টা করুন — "
                "নিচের button-এ চাপলেই হবে, একবার Yes দিতে হবে।",
                "Permission denied. Retry as Administrator.")
    if exit_code in IN_USE_CODES or "in use" in low or \
            "being used by another process" in low or "sharing violation" in low:
        return ("in_use",
                "⚠ App-টা এখনো চলছে, তাই file আটকে আছে। App বন্ধ করে "
                "আবার চেষ্টা করুন — নিচের button-এ চাপলে WinCare বন্ধ করে দেবে।",
                "The app is still running and locking its files. Close it and retry.")
    if exit_code in NOT_FOUND_CODES or "not found" in low or \
            "cannot find" in low or "no such file" in low:
        return ("not_found",
                "⚠ App-এর uninstaller খুঁজে পাওয়া যাচ্ছে না — হয়তো আগেই "
                "মুছে গেছে বা নষ্ট। নিচে leftover পরিষ্কারের option আছে।",
                "The uninstaller is missing or corrupt.")
    detail = err.splitlines()[-1][:200] if err else ""
    return ("failed",
            f"❌ Uninstall হয়নি (exit code {exit_code})।"
            + (f" App বলেছে: {detail}" if detail else
               " App কোনো কারণ জানায়নি। Administrator হিসেবে বা app বন্ধ করে আবার চেষ্টা করুন।"),
            f"Uninstall failed (exit code {exit_code})." + (f" {detail}" if detail else ""))


def _ps_quote(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def elevated_argv(plan: UninstallPlan) -> list[str]:
    """PowerShell Start-Process -Verb RunAs -Wait: one UAC prompt,
    exit code captured. Stderr of an elevated GUI uninstaller cannot
    be redirected, so the exit code is the evidence there."""
    exe, args = plan.argv[0], plan.argv[1:]
    arg_list = ""
    if args:
        arg_list = " -ArgumentList " + ",".join(_ps_quote(a) for a in args)
    script = (f"$p = Start-Process -FilePath {_ps_quote(exe)}{arg_list} "
              f"-Verb RunAs -Wait -PassThru; exit $p.ExitCode")
    return ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
            "-Command", script]


def run_uninstall(app: InstalledApp, prefer_silent: bool = True,
                  elevated: bool = False, runner=None,
                  timeout: int = 900, exists=None, size=None) -> UninstallResult:
    """Run the uninstaller and wait for the real outcome. `runner`
    is injectable (argv, timeout) -> CompletedProcess-like."""
    plan = plan_uninstall(app, prefer_silent=prefer_silent)
    if plan is None:
        return UninstallResult(
            False, app.name, "", category="not_found",
            reason_bn="⚠ এই app-এর কোনো uninstaller Windows-এ registered নেই। "
                      "নিচে leftover পরিষ্কারের option আছে।",
            reason_en="No uninstaller is registered for this app.")
    problem = uninstaller_problem(plan, exists=exists, size=size)
    if problem:
        bn = {
            "missing": "⚠ App-এর uninstaller file-টাই নেই (মুছে গেছে)। "
                       "Windows Settings দিয়েও হবে না। নিচে leftover "
                       "পরিষ্কার করে জায়গা খালি করতে পারবেন।",
            "empty": "⚠ App-এর uninstaller file নষ্ট (0 byte)। Windows "
                     "Settings দিয়েও হবে না। নিচে leftover পরিষ্কারের "
                     "option আছে।",
            "not_exe": "⚠ App-এর uninstaller ঠিকমতো registered নেই। "
                       "নিচে leftover পরিষ্কারের option আছে।",
        }[problem]
        return UninstallResult(
            False, app.name, plan.command, plan.silent, elevated,
            category="missing_uninstaller", reason_bn=bn,
            reason_en=f"Uninstaller is {problem}: {plan.exe_path}")
    argv = elevated_argv(plan) if elevated else plan.argv
    runner = runner or (lambda a, t: subprocess.run(
        a, capture_output=True, text=True, timeout=t))
    try:
        proc = runner(argv, timeout)
    except subprocess.TimeoutExpired:
        return UninstallResult(
            False, app.name, plan.command, plan.silent, elevated,
            category="timeout",
            reason_bn="⏳ Uninstaller অনেকক্ষণ ধরে আটকে আছে। App বন্ধ করে "
                      "আবার চেষ্টা করুন।",
            reason_en="The uninstaller timed out.")
    except OSError as exc:
        cat, bn, en = explain_result(getattr(exc, "winerror", None) or 5,
                                     "", str(exc))
        return UninstallResult(False, app.name, plan.command, plan.silent,
                               elevated, category=cat, stderr=str(exc),
                               reason_bn=bn, reason_en=en)
    code = proc.returncode
    stdout = getattr(proc, "stdout", "") or ""
    stderr = getattr(proc, "stderr", "") or ""
    cat, bn, en = explain_result(code, stdout, stderr)
    return UninstallResult(cat in ("success", "reboot"), app.name,
                           plan.command, plan.silent, elevated, code,
                           stdout, stderr, cat, bn, en)


# ------------------------------------------------- running processes/services
@dataclass
class RunningPiece:
    kind: str          # process | service
    name: str
    pid: int | None = None
    exe: str = ""
    service_name: str = ""


def _norm_path(p: str) -> str:
    return (p or "").replace("/", "\\").rstrip("\\").lower()


def match_running(app: InstalledApp, processes: list[dict],
                  services: list[dict] | None = None) -> list[RunningPiece]:
    """Processes/services belonging to this app: exe under the install
    folder, or service binary under it. Name-only matching is NOT used
    (too easy to close the wrong thing); protected processes and
    WinCare itself are never offered."""
    install = _norm_path(app.install_location)
    if not install:
        # Fall back to the uninstaller's folder.
        plan = plan_uninstall(app)
        if plan and plan.exe_path:
            install = _norm_path(plan.exe_path.replace("/", "\\").rsplit("\\", 1)[0])
    out: list[RunningPiece] = []
    if not install:
        return out
    prefix = install + "\\"
    for proc in processes or []:
        exe = _norm_path(proc.get("exe") or "")
        name = (proc.get("name") or "").strip()
        if not exe.startswith(prefix):
            continue
        bare = name.lower()[:-4] if name.lower().endswith(".exe") else name.lower()
        if bare in PROTECTED_PROCESSES or not can_close(name):
            continue
        out.append(RunningPiece("process", name, proc.get("pid"),
                                proc.get("exe") or ""))
    for svc in services or []:
        binpath = _norm_path(split_windows_command(svc.get("binpath") or "")[0]
                             if svc.get("binpath") else "")
        if binpath.startswith(prefix):
            out.append(RunningPiece("service", svc.get("display") or svc.get("name") or "",
                                    svc.get("pid"), svc.get("binpath") or "",
                                    svc.get("name") or ""))
    return out


def leftover_paths(app: InstalledApp, exists=None) -> list[str]:
    """Folders left behind when the uninstaller is broken/missing:
    the install folder only (never Documents/Desktop/user folders).
    GUI moves these to quarantine — reversible, never permanent."""
    loc = (app.install_location or "").strip().strip('"')
    if not loc:
        return []
    low = _norm_path(loc)
    # Refuse drive roots and obvious user/system folders.
    if re.fullmatch(r"[a-z]:", low) or low in (
            "c:\\windows", "c:\\program files", "c:\\program files (x86)"):
        return []
    if "\\users\\" in low and not ("\\appdata\\" in low):
        return []
    exists = exists or (lambda p: Path(p).is_dir())
    return [loc] if exists(loc) else []


# ------------------------------------------------------- force uninstall
# Last resort when the app's own uninstaller AND Windows Settings /
# Control Panel both fail (user's Wondershare Filmora 889 MB, service
# already disabled, still failing). Force = stop its processes/services,
# move its folder to quarantine (reversible), remove its uninstall +
# startup registry entries (backed up to a JSON file first). The GUI
# confirm dialog lists EXACTLY what will happen before anything runs.

FORCE_BLOCKED_NAME = ("wincare", "windows", "microsoft edge", "microsoft office",
                      "visual c++", "microsoft .net", "windows sdk",
                      "security update", "update for")
FORCE_BLOCKED_PATH_PARTS = ("system32", "winsxs", "syswow64", "windowsapps")


@dataclass
class ForcePlan:
    app_name: str
    allowed: bool
    block_reason_bn: str = ""
    stop_pieces: list = field(default_factory=list)   # RunningPiece
    quarantine_folders: list = field(default_factory=list)
    registry_keys: list = field(default_factory=list)  # uninstall entry
    startup_entries: list = field(default_factory=list)  # dicts hive/key/name/value
    warning_bn: str = (
        "⚠ Force Uninstall শেষ উপায়। করার আগে Windows Restore Point "
        "বানিয়ে নেওয়া ভালো (Settings → System → About → System "
        "protection)। WinCare registry entry-র backup রাখবে আর folder "
        "quarantine-এ যাবে (restore করা যাবে), তবু app-এর ভেতরের "
        "project/save file থাকলে আগে copy করে নিন।")

    def confirm_text_bn(self) -> str:
        lines = [f"🧨 Force Uninstall: {self.app_name}", ""]
        if self.stop_pieces:
            lines.append("বন্ধ হবে:")
            lines += [f"  • {p.name}" + (" (service)" if p.kind == "service" else "")
                      for p in self.stop_pieces]
        if self.quarantine_folders:
            lines.append("Quarantine-এ যাবে (restore করা যাবে):")
            lines += [f"  • {f}" for f in self.quarantine_folders]
        if self.registry_keys:
            lines.append("Registry থেকে মুছবে (backup রাখা হবে):")
            lines += [f"  • {k}" for k in self.registry_keys]
        if self.startup_entries:
            lines.append("Startup entry মুছবে:")
            lines += [f"  • {e['name']} ({e['hive']})" for e in self.startup_entries]
        lines += ["", self.warning_bn, "", "ঠিক এগুলোই হবে। করবেন?"]
        return "\n".join(lines)


def build_force_plan(app: InstalledApp, pieces=None,
                     startup_entries=None, exists=None) -> ForcePlan:
    name_low = (app.name or "").lower()
    loc_low = _norm_path(app.install_location)
    parts = tuple(p for p in loc_low.split("\\") if p)
    def blocked(reason):
        return ForcePlan(app.name, False, reason)
    if any(frag in name_low for frag in FORCE_BLOCKED_NAME):
        return blocked("⛔ এই app Force Uninstall করা যাবে না — Windows-এর "
                       "জরুরি অংশ হতে পারে।")
    if not loc_low or re.fullmatch(r"[a-z]:", loc_low):
        return blocked("⛔ App-এর folder জানা নেই, তাই Force Uninstall নিরাপদ নয়।")
    if any(p in parts for p in FORCE_BLOCKED_PATH_PARTS) or \
            loc_low.startswith("c:\\windows"):
        return blocked("⛔ Windows-এর folder-এ Force Uninstall করা যাবে না।")
    if loc_low in ("c:\\program files", "c:\\program files (x86)"):
        return blocked("⛔ এই folder-টা সব app-এর, Force Uninstall করা যাবে না।")
    if "\\users\\" in loc_low and "\\appdata\\" not in loc_low:
        return blocked("⛔ আপনার personal folder-এ Force Uninstall করা যাবে না।")
    folders = leftover_paths(app, exists=exists)
    # Startup entries only when their command points into this app folder.
    prefix = loc_low + "\\"
    startups = [e for e in (startup_entries or [])
                if _norm_path(split_windows_command(e.get("value") or "")[0]
                              if e.get("value") else "").startswith(prefix)]
    return ForcePlan(
        app.name, True,
        stop_pieces=list(pieces or []),
        quarantine_folders=folders,
        registry_keys=[app.registry_key] if app.registry_key else [],
        startup_entries=startups)
