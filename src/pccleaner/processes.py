"""Running-process classification for the RAM Booster page.

Same badge idea as the Startup page (startup.py), applied to apps that are
running right now: which ones are essential (never close), which to keep
while in use (closing may lose unsaved work), which are unnecessary and
safe to close to free RAM, and which are unknown. Anything unrecognized
is UNKNOWN — never labelled safe.

Closing an app only frees its RAM; it never deletes or uninstalls it.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .startup import ESSENTIAL, RECOMMENDED, SAFE, UNKNOWN

# RAM-page wording of the shared levels.
PROCESS_BADGES = {
    ESSENTIAL: "🔴 Essential — do not close",
    RECOMMENDED: "🟡 Keep if using",
    SAFE: "🟢 Unnecessary — safe to close",
    UNKNOWN: "⏸ Leave it — not sure",
}

SAFE_REASON = ("Safe to close — frees RAM, app can be reopened anytime. "
               "Nothing is deleted.")
UNKNOWN_REASON = "Leave it — WinCare is not sure what this is, so it stays untouched."


@dataclass
class ProcessAdvice:
    level: str
    reason: str
    protected: bool = False

    @property
    def badge(self) -> str:
        return PROCESS_BADGES[self.level]


def _norm(name: str) -> str:
    n = (name or "").strip().lower()
    return n[:-4] if n.endswith(".exe") else n


# Windows core / security / driver processes WinCare never closes.
PROTECTED_PROCESSES = {
    "system", "registry", "system idle process", "memory compression",
    "csrss", "wininit", "winlogon", "lsass", "services", "svchost", "dwm",
    "explorer", "audiodg", "fontdrvhost", "sihost", "taskhostw",
    "runtimebroker", "searchhost", "searchindexer", "searchprotocolhost",
    "searchfilterhost", "startmenuexperiencehost", "shellexperiencehost",
    "textinputhost", "ctfmon", "conhost", "smss", "spoolsv",
    "msmpeng", "securityhealthservice", "securityhealthsystray", "nissrv",
    "mssense", "wincare pro", "memcompression", "chxsmartscreen",
    "cxaudiosvc", "dllhost",
}

# Ordered rules: (level, regex over normalized process name, reason).
# First match wins: essential first, then known unnecessary background
# apps/updaters, then keep-if-using work apps. Unmatched = UNKNOWN.
_RULES: list[tuple[str, str, str]] = [
    # ---- 🔴 Essential: security ----
    (ESSENTIAL, r"^(msmpeng|securityhealth|nissrv|mssense|mpdefender)",
     "Do not close — Windows Defender protects your PC."),
    (ESSENTIAL, r"(avast|avg|bitdefender|kaspersky|norton|eset|mcafee|"
                r"malwarebytes|avira|trendmicro|sophos|crowdstrike|csagent)",
     "Do not close — your antivirus protection."),

    # ---- 🔴 Essential: Windows system internals (real-PC sightings) ----
    (ESSENTIAL, r"^(memcompression|memorycompression)$",
     "Do not close — Windows memory compression; it saves RAM, "
     "closing it is not possible and would hurt performance."),
    (ESSENTIAL, r"^(chxsmartscreen|smartscreen)$",
     "Do not close — Defender SmartScreen protects you from bad downloads."),
    (ESSENTIAL, r"^(dllhost|comhost|backgroundtaskhost|taskhost|"
                r"taskhostex|wudfhost|dasHost|dashost|ctfmon|"
                r"applicationframehost|systemsettings|"
                r"microsoftstore|winstore\.app|storebroker|"
                r"lockapp|logonui|userinit|dwm|csrss|winlogon|"
                r"lsass|services|svchost|sppsvc|trustedinstaller|"
                r"tiworker|vssvc|searchindexer|wmiprvse|wmiadap|"
                r"lsaiso|ngcsvc|ngctool|credentialuibroker|"
                r"consent|fontdrvhost|sihost|smss|wininit|"
                r"audiodg|wlanext|mpcmdrun|msmpengcp|"
                r"securityhealth|sechealthui|defrag|chkdsk|"
                r"mobsync|rasman|lsm|init|idle)$",
     "Do not close — part of Windows itself."),
    (ESSENTIAL, r"(cxaudio|conexant|smartaudio|rtkaud|realtek|"
                r"idt|idtng|beatsaudio|dts|dolby|nahimic|waves|"
                r"sonicstudio|creative.*audio|audiosrv)",
     "Do not close — audio driver service; needed for sound."),
    (ESSENTIAL, r"(igfx|igcc|intel.*(graphics|gfx|hdc|me|amt|"
                r"management|chipset|rst|optane)|nvcontainer|"
                r"nvdisplay|nvidia|atieclxx|atiesrxx|amdfendr|"
                r"amd.*(driver|graphics|chipset)|radeon)",
     "Do not close — graphics/chipset driver."),
    (ESSENTIAL, r"(synaptics|syntpenh|syntphelper|elan|etdservice|"
                r"touchpad|alps|fingerprint|biometric|"
                r"validity|goodix|egistec)",
     "Do not close — touchpad/fingerprint driver."),
    (ESSENTIAL, r"^(dell|hp|lenovo|asus|acer|msi|toshiba|"
                r"samsung|lg|huawei|honor).*(service|svc|support|"
                r"diagnostic|update|driver|thermal|power|battery|"
                r"hotkey|fn|utility|assistant|care|command|"
                r"vantage|optimus|myasus|armoury|dragon)",
     "Do not close — laptop maker's driver/support service."),
    (ESSENTIAL, r"(bluetooth|bth|wifisvc|wlan|network|ethernet|"
                r"realtek.*(network|ethernet|wifi|wireless)|"
                r"qualcomm|atheros|broadcom|mediatek|killer)",
     "Do not close — network/Bluetooth driver service."),
    # ---- 🟢 Unnecessary: Phone Link / cross-device / OEM extras ----
    (SAFE, r"^(crossdeviceservice|crossdevice|phoneexperiencehost|"
           r"yourphone|linktowindows)$",
     "Safe to close — Phone Link cross-device extra; reopen anytime. "
     "Nothing is deleted."),
    (SAFE, r"(cortana|widgets|widgetservice|newsandinterests|"
           r"xbox|gamebar|gamingservices|gameinput|"
           r"microsoft\.gaming|solitaire|skype|teams.*chat|"
           r"chat\.exe|clipchamp|todo|stickynotes)",
     SAFE_REASON),
    # ---- 🟡 Keep if using: WebView2 + common work apps ----
    (RECOMMENDED, r"^(msedgewebview2|webview2|msedgewebview)$",
     "Keep — many apps (Teams, Widgets, Office) run inside WebView2; "
     "closing it can break those apps."),
    (RECOMMENDED, r"^(explorer|taskmgr|regedit|mmc|cmd|powershell|"
                  r"windowsterminal|wt|conhost|windowspowershell)$",
     "Keep if using — closing may lose your place/work."),
    # ---- 🔴 Essential: drivers ----
    (ESSENTIAL, r"(rtkaud|realtek|waves|dolby|nahimic|sonicstudio|audiodg)",
     "Do not close — needed for sound to work properly."),
    (ESSENTIAL, r"^(igfx|intelcphecisvc|intelgraphics|nvcontainer|"
                r"nvdisplay|nvidia|atieclxx|atiesrxx|amdfendr|amdow)",
     "Do not close — graphics driver, needed for the display."),
    (ESSENTIAL, r"(syntpenh|syntphelper|synaptics|etdservice|elan|"
                r"touchpad|hotkey)",
     "Do not close — touchpad/keyboard driver."),
    (ESSENTIAL, r"^spoolsv$",
     "Do not close — Windows printing service; closing breaks printing."),
    # ---- 🟢 Unnecessary: background/updater/launcher bloat ----
    (SAFE, r"^(spotify|discord|steam|steamwebhelper|epicgameslauncher|"
           r"eadesktop|eaapp|origin|ubisoftconnect|upc|battle\.net|"
           r"riotclientservices|goggalaxy|rockstar|medal|overwolf)",
     SAFE_REASON),
    (SAFE, r"(adobe|creativecloud|ccxprocess|coresync|armsvc|acrobatupdate)",
     SAFE_REASON),
    (SAFE, r"(officeclicktorun|officebackgroundtask|office.*update|"
           r"googleupdate|edgeupdate|microsoftedgeupdate|jusched|jucheck|"
           r"java.*update|itunes|applemobiledevice|bonjour|skype)",
     SAFE_REASON),
    (SAFE, r"(grammarly|xbox|gamebar|gamingservices|gameinput|widgets|"
           r"widgetservice|phoneexperiencehost|yourphone|cortana)",
     SAFE_REASON),
    (SAFE, r"^(hp|canon|epson|brother).*(tray|helper|monitor|smart|status)|"
           r"printer.*(tray|helper|monitor)",
     SAFE_REASON),
    # ---- 🟡 Keep if using: unsaved work / live activity ----
    (RECOMMENDED, r"^(chrome|msedge|brave|firefox|opera|vivaldi|arc|"
                  r"waterfox|librewolf)$",
     "Keep if using — closing loses open tabs and unsaved form work."),
    (RECOMMENDED, r"^(code|devenv|notepad|notepad\+\+|sublime_text|"
                  r"pycharm|idea|webstorm|androidstudio|winword|excel|"
                  r"powerpnt|outlook|onenote|photoshop|illustrator|"
                  r"premiere|afterfx|figma|blender|acad|acrobat|"
                  r"python|pythonw)$",
     "Keep if using — closing may lose unsaved work."),
    (RECOMMENDED, r"^(zoom|teams|ms-teams|webex|gotomeeting|whatsapp|"
                  r"telegram|signal|slack|messenger|viber)$",
     "Keep if using — closing ends calls and stops new messages."),
    (RECOMMENDED, r"(onedrive|googledrivefs|google ?drive|dropbox|"
                  r"icloud|boxsync|megasync)",
     "Keep if using — closing pauses file syncing."),
    (RECOMMENDED, r"(docker|^obs(64)?$|ollama|vmware|virtualbox|"
                  r"vpn|nordvpn|expressvpn|wireguard|openvpn|tailscale)",
     "Keep if using — closing stops containers/recordings/connections."),
]


def classify_process(name: str) -> ProcessAdvice:
    """Classify one running process/app name for the RAM page."""
    n = _norm(name)
    if n in PROTECTED_PROCESSES:
        return ProcessAdvice(
            ESSENTIAL,
            "Do not close — part of Windows / protected. "
            "WinCare will not close it.",
            protected=True,
        )
    compact = n.replace(" ", "")  # "Creative Cloud" -> "creativecloud"
    for level, pattern, reason in _RULES:
        if re.search(pattern, compact):
            return ProcessAdvice(level, reason,
                                 protected=(level == ESSENTIAL))
    return ProcessAdvice(UNKNOWN, UNKNOWN_REASON)


def can_close(name: str) -> bool:
    """Essential/protected processes can never be closed from WinCare."""
    advice = classify_process(name)
    return not advice.protected and advice.level != ESSENTIAL


def annotate_processes(rows: list[dict]) -> list[dict]:
    """Add recommendation/reason/protected/badge to top_processes rows."""
    for row in rows:
        advice = classify_process(row.get("name", ""))
        row["recommendation"] = advice.level
        row["reason"] = advice.reason
        row["protected"] = advice.protected
        row["badge"] = advice.badge
    return rows


def unnecessary_processes(rows: list[dict]) -> list[dict]:
    """Rows the one-click batch may close: 🟢 unnecessary only.

    Essential, Keep-if-using and Unknown rows are never included.
    """
    return [r for r in rows
            if r.get("recommendation") == SAFE and not r.get("protected")]
