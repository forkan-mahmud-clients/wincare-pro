from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass

# Startup entries the product never lets the user switch off.
PROTECTED_STARTUP = {
    "securityhealth",
    "securityhealthsystray",
    "rtkauduservice",
    "windows security",
    "msmpeng",
    "windows defender",
    "microsoft defender antivirus",
}

# Recommendation levels shown as colored badges in the Startup page.
ESSENTIAL = "essential"      # 🔴 keep ON — security / drivers the PC needs
RECOMMENDED = "recommended"  # 🟡 keep ON if you use it
SAFE = "safe"                # 🟢 safe to turn OFF — no problem
UNKNOWN = "unknown"          # ⏸ not recognized — leave it ON

BADGES = {
    ESSENTIAL: "🔴 Essential — keep ON",
    RECOMMENDED: "🟡 Recommended",
    SAFE: "🟢 Safe to OFF",
    UNKNOWN: "⏸ Leave it — not sure",
}


@dataclass
class Recommendation:
    level: str
    reason: str

    @property
    def badge(self) -> str:
        return BADGES[self.level]


@dataclass
class StartupItem:
    kind: str  # Run | Folder | Task | Service
    name: str
    command: str
    exe: str = ""
    enabled: bool = True
    protected: bool = False
    recommendation: str = UNKNOWN
    reason: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def exe_from_command(command: str) -> str:
    """Extract the executable path from a Windows startup command line."""
    if not command:
        return ""
    c = command.strip()
    if c.startswith('"'):
        exe = c[1:].split('"')[0]
    else:
        m = re.match(r"^(.+?\.exe)", c, re.IGNORECASE)
        exe = m.group(1) if m else c.split(" ")[0]
    return os.path.expandvars(exe)


# Ordered classification rules: (level, regex over "name exe command", reason).
# First match wins, so security/driver rules run before vendor-bloat rules and
# specific updaters (Adobe/Office) run before generic "update helper" rules.
# Anything unmatched is UNKNOWN — never labelled safe.
_RULES: list[tuple[str, str, str]] = [
    # ---- 🔴 Essential: security ----
    (ESSENTIAL, r"securityhealth|msmpeng|windows defender|microsoft defender|"
                r"windows security|defender antivirus",
     "Keep ON — protects your PC from viruses."),
    (ESSENTIAL, r"\b(avast|avg|bitdefender|kaspersky|norton|eset|mcafee|"
                r"malwarebytes|avira|trend micro|sophos|crowdstrike)\b",
     "Keep ON — your antivirus protection."),
    (ESSENTIAL, r"firewall|endpoint security|device security",
     "Keep ON — security protection."),
    # ---- 🔴 Essential: audio / graphics / input drivers ----
    (ESSENTIAL, r"rtkaud|realtek.*(audio|hd)|audio.*(service|driver)|"
                r"waves (maxx|audio)|dolby|nahimic|sonic studio",
     "Keep ON — needed for sound to work properly."),
    (ESSENTIAL, r"igfx|intel.*graphics|graphics.*(driver|command center)|"
                r"nvcontainer|nvidia.*(container|display)|amd.*(software|"
                r"radeon|fendr)|atieclxx|amdfendr",
     "Keep ON — graphics driver, needed for the display."),
    (ESSENTIAL, r"synaptics|elan.*(touchpad|smart)|touchpad|precision touch|"
                r"hotkey.*(driver|service)|keyboard.*(driver|service)",
     "Keep ON — touchpad/keyboard driver."),
    (ESSENTIAL, r"\b(ctfmon|conhost|fontdrvhost|sihost|taskhostw|dwm|"
                r"explorer\.exe|userinit|winlogon)\b",
     "Keep ON — part of Windows itself."),
    # ---- 🟢 Safe: known auto-start bloat (before generic update rule) ----
    (SAFE, r"adobe|acrobat|creative cloud",
     "Safe to OFF — Adobe still opens normally when you click it."),
    (SAFE, r"officebackgroundtask|office.*(update|click.?to.?run.*update)|"
           r"microsoft office.*(upload|telemetry)",
     "Safe to OFF — Office still works and updates when opened."),
    (SAFE, r"\b(spotify|discord|steam|epic games|battle\.net|riot client|"
           r"ea app|origin|ubisoft|gog galaxy|rockstar games)\b",
     "Safe to OFF — only auto-starts the app; open it yourself when needed."),
    (SAFE, r"microsoft teams|ms-teams|\bteams\b.*(auto|startup)|skype|"
           r"\bzoom\b|webex|gotomeeting",
     "Safe to OFF — meetings still work; the app opens when you click it."),
    (SAFE, r"googlechromeautolaunch|chrome.*auto.?launch|"
           r"microsoftedgeautolaunch|edge.*auto.?launch|"
           r"browser.*auto.?launch|opera.*auto|brave.*auto",
     "Safe to OFF — stops the browser opening by itself at login."),
    (SAFE, r"\b(hp|canon|epson|brother)\b.*(tray|helper|monitor|status|"
           r"support|smart|scan)|printer.*(tray|helper|monitor)",
     "Safe to OFF — printing still works without this helper."),
    (SAFE, r"itunes|quicktime|java.*update|jusched|lenovo vantage|"
           r"dell.*(update|supportassist)|hp support assistant|"
           r"myasus|armoury crate|msi center|dragon center",
     "Safe to OFF — vendor helper; nothing breaks without it."),
    (SAFE, r"\b(cortana|your phone|phone link|widgets|news and interests|"
           r"xbox|game bar|gameinput)\b",
     "Safe to OFF — optional Windows extra, not needed for daily work."),
    # ---- 🟡 Recommended: keep ON if you use it ----
    (RECOMMENDED, r"onedrive|google ?drive|googledrivefs|dropbox|icloud|"
                  r"box sync|mega sync|pcloud",
     "Keep ON if you use it — your files sync automatically."),
    (RECOMMENDED, r"whatsapp|telegram|signal|slack|messenger|viber|imo\b",
     "Keep ON if you use it — messages arrive without opening the app."),
    (RECOMMENDED, r"1password|bitwarden|lastpass|keepass|dashlane|nordpass",
     "Keep ON if you use it — password manager stays ready."),
    (RECOMMENDED, r"\bvpn\b|nordvpn|expressvpn|proton ?vpn|wireguard|"
                  r"openvpn|tailscale|cloudflare warp",
     "Keep ON if you use it — your VPN connection."),
    (RECOMMENDED, r"\bdocker\b|ollama|grammarly|\bobs\b|notion|todoist|"
                  r"autohotkey|powertoys|everything search|listary|"
                  r"sharex|greenshot|lightshot|clipboard",
     "Keep ON if you use it — a tool you may rely on daily."),
    (RECOMMENDED, r"google ?update|googleupdate|microsoft edge update|"
                  r"edgeupdate|mozilla.*(update|maintenance)|firefox.*update",
     "Keep ON — keeps your browser updated and safe."),
    (RECOMMENDED, r"update.*(helper|service|checker)|updater|"
                  r"software update|app update",
     "Keep ON if you use the app — it checks for updates."),
    (RECOMMENDED, r"lenovo|dell|hp\b|asus|acer|msi|gigabyte",
     "Keep ON if unsure — laptop maker utility (battery/fan/hotkeys)."),
    (RECOMMENDED, r"intel|nvidia|amd|realtek|microsoft",
     "Keep ON if unsure — from a hardware/Windows maker."),
]


def classify_startup(name: str, exe: str = "", command: str = "",
                     protected: bool = False) -> Recommendation:
    """Classify one startup entry: essential / recommended / safe / unknown."""
    if protected or name.strip().lower() in PROTECTED_STARTUP:
        return Recommendation(
            ESSENTIAL, "Keep ON — protected. WinCare will not turn this off.")
    haystack = f"{name} {exe} {command}".lower()
    for level, pattern, reason in _RULES:
        if re.search(pattern, haystack):
            return Recommendation(level, reason)
    return Recommendation(
        UNKNOWN, "Not recognized — leave it on — not sure what it is before turning it OFF.")


def make_startup_item(kind: str, name: str, command: str, enabled: bool = True) -> StartupItem:
    exe = exe_from_command(command)
    protected = name.strip().lower() in PROTECTED_STARTUP
    rec = classify_startup(name, exe, command, protected)
    return StartupItem(
        kind=kind,
        name=name,
        command=command,
        exe=exe,
        enabled=enabled,
        protected=protected,
        recommendation=rec.level,
        reason=rec.reason,
    )


def can_toggle(item: StartupItem) -> bool:
    """Protected entries (security/audio) can never be switched off."""
    return not item.protected


def safe_to_disable(items: list[StartupItem]) -> list[StartupItem]:
    """Enabled items the one-click batch may turn off: 🟢 safe only.

    Essential, Recommended and Unknown items are never included.
    """
    return [i for i in items
            if i.enabled and not i.protected and i.recommendation == SAFE]


def startup_approved_enabled(value: bytes | None) -> bool:
    """Decode a StartupApproved registry value (Task Manager's switch)."""
    if not value:
        return True
    return value[0] % 2 == 0
