# WinCare Pro

**Clean • Optimize • Control** — free Windows PC cleaner + Android mobile
remote by Forkan Mahmud. No license, no activation, no paid plan: everyone
downloads and uses all features free.

## What it does
- **Dashboard** — formula-based PC health score, live CPU/RAM/disk, junk
  summary, mobile status, recent activity.
- **PC Cleaner** — junk scan by category with sizes; clean moves files to
  **quarantine** (preview → confirm → restore anytime), never permanent
  delete. Personal folders, system files and browser passwords/history are
  never touched.
- **RAM Booster** — real process/RAM view with the same clear badges as
  Startup: 🔴 Essential (do not close: Windows core, Defender, drivers,
  print spooler; locked), 🟡 Keep if using (browsers, Word/VS Code/
  Photoshop, Zoom/Teams, WhatsApp, sync apps, Docker/OBS — closing may
  lose unsaved work), 🟢 Unnecessary (safe to close, no problem: Spotify,
  Discord, Steam/game launchers, Adobe/Office updaters, Skype, iTunes,
  Grammarly, Xbox/Phone Link/Widgets, printer helpers…), ⚪ Unknown
  (check first — never labelled safe). Summary cards show how many
  unnecessary apps are running and how much RAM they use; filters, a
  one-click "Close all unnecessary apps" (never touches
  Essential/Keep-if-using/Unknown), and honest memory refresh (no fake
  "RAM cleared" claims). Closing only frees RAM — it never deletes or
  uninstalls an app.
- **App Manager** — installed apps with size and estimated last-used,
  unused-app filter, uninstall via each app's own uninstaller.
- **Startup** — its own menu: every program that starts with Windows gets a
  clear badge — 🔴 Essential (keep ON: security, audio/graphics/touchpad
  drivers; protected entries locked), 🟡 Recommended (keep ON if you use
  it: OneDrive/Google Drive sync, WhatsApp, Docker, Grammarly…), 🟢 Safe to
  OFF (no problem: Spotify, Discord, Steam, Teams, Adobe/Office updaters,
  browser auto-launch, printer helpers…), ⚪ Unknown (check before turning
  off — never labelled safe). Each row shows why, plus current RAM use.
  Summary cards, filters, reversible ON/OFF switches and a one-click
  "Turn OFF all safe ones" (never touches Essential/Recommended/Unknown).
- **Drive Cleaner** — all-drive overview + duplicate finder (content hash,
  one copy always kept, chosen copies quarantined).
- **PC Health** — documented score formula with deduction breakdown,
  detailed checks, system information.
- **Mobile Control** — control the PC from the Android app on home Wi-Fi:
  live screen, tap/hold/drag/two-finger scroll, keyboard, power, apps.
  Pairing uses a 6-digit one-time code; each phone gets a revocable token.
  Pairing is permanent until revoked on the PC — it survives PC/phone app
  updates, restarts and Wi-Fi reconnects; a dropped connection shows
  "Reconnecting…" and retries automatically, never asking for a new code
  unless the device was unpaired on the PC. Full-screen phone view
  defaults to Stretch (whole PC screen fills the entire phone, Start/
  taskbar + title bar visible), with Fit and Crop in the side menu.
  The PC page shows IP, Port and the full IP:port address separately with
  copy buttons; the phone accepts the full address pasted whole, with or
  without http:// and trailing slash.
  Installing an app on the PC no longer freezes the phone picture.
  Double-tap + Close app (0.3.2): in full screen (direct and
  trackpad) a second tap within 400 ms near the first is sent as
  one server-side double-click, so desktop/folder icons open apps
  like a real mouse double-click; the first tap is still an
  immediate single click. The side strip's orange "⏻ Close"
  button sends Alt+F4 to close the PC's front app (never
  auto-retried, distinct from the red ✕ fullscreen-exit).
  Install app (0.3.1): the phone's 📦 Install app button lists
  recent installers (.exe/.msi) in the PC's Downloads, Desktop and
  Downloads/WinCare Received folders; pick one, confirm, and the
  PC server launches it. In Administrator mode the server is
  elevated, so the installer opens with permission already
  granted — no Windows approve (UAC) screen appears at all — and
  Next/Finish are tapped from the phone: a full install from
  mobile. The UAC secure desktop itself is never captured or
  clicked (no SYSTEM service, by design); double-clicking an
  installer in Explorer can still show the approve screen on the
  PC, and without Administrator mode the phone warns in Bengali
  that the approve screen will appear on the PC. Only paired
  phones, only those three folders, only .exe/.msi, confirm
  required, every launch in the connection log. While an install/antivirus
  scan saturates the
  PC the stream slows to ~2 fps with a "PC busy/installing" notice
  instead of disconnecting; and if an update closes WinCare, it
  relaunches with Mobile Control back on and the phone reconnects
  to the same pairing.
  Self-healing (0.2.0): if capture stays dead after an install the
  watchdog restarts the background server by itself (a UAC pause is
  never restarted); if the PC's LAN IP changes the phone finds its
  own PC again on the subnet (identity check first, pairing token
  only to its own PC) and reconnects forever with a 5 s backoff cap;
  touch runs on a dedicated auto-recovering input thread, and the
  phone's "Test touch" button proves the input path; both PC and
  phone have a Copy-log button.
  Administrator mode (0.2.1): the background service runs elevated
  via a highest-privileges scheduled task (logon trigger, only
  while Mobile Control is ON; turning OFF deletes the task), so
  phone touch/keyboard works inside installer and other
  Administrator windows too — tapping an installer's Finish from
  the phone works. One Windows prompt at install/first enable,
  never per use. If registration is declined, Mobile Control
  falls back to non-elevated with a clear notice (touch then
  cannot enter Administrator windows).
  Guaranteed listening + discovery (0.2.2): Turn On and the
  installer verify a real listening socket locally before showing
  ON/IP/pairing code, falling back immediately (task -> watchdog
  -> server, clearing a zombie/old-version port holder) with the
  reason in the connection log; firewall rules are refreshed for
  the current exe (TCP+UDP, Private+Public, LocalSubnet only);
  the phone finds the PC by UDP broadcast with no IP typed
  (pairing screen auto-fills the address, code still required).
  Guaranteed elevation (0.2.4): Administrator mode is claimed only
  when the live server itself reports elevated=true. A listening
  non-elevated server (the silent update fallback) is restarted via
  the task/UAC helper until elevated, elevation transitions are
  logged, the installer restore verifies elevation, and if it
  cannot be achieved the PC shows a red Administrator OFF warning
  with a one-click Enable button instead of claiming ON.
  Install-freeze resilience (0.2.4): server/capture run at normal
  priority (below-normal starved under installer saturation),
  encode temporarily caps at 960/q55 while the PC is saturated so
  frames keep flowing (~3 fps) and HD restores itself afterwards,
  frame age is honest (unchanged screens refresh, stale frames are
  reported screen_busy instead of frozen-live 304s), and the
  watchdog restarts a capture with no successful frame for 15 s
  while the phone watches — resume is automatic.
  Integrity-true input block (0.2.5): touch is refused only when
  the foreground app's Windows integrity level is really above
  WinCare's (equal levels — Explorer, or an installer vs the
  Administrator-mode server — are allowed); unknown levels never
  block pre-emptively, self/foreground process + integrity level
  are in /api/health and the connection log, and the phone shows
  the Administrator notice only for a real foreground_elevated
  block (busy-PC input failures say PC busy instead).
  No password, no public tunnel, no link file.
- **Send Files (phone ⇄ PC)** — two-way file transfer when the phone is
  paired: pick any files in the Android app (Send Files icon) and they land
  in `Downloads/WinCare Received` on the PC; on the PC use Mobile Control →
  "Send file to phone" and the phone downloads automatically into
  `Downloads/WinCare`. Direct on home Wi-Fi, no cloud/internet hop, raw
  binary streaming with 1 MiB buffers (no base64/compression), live MB/s +
  ETA on both sides, cancel supported, never overwrites (auto-rename
  `name (1).ext`), 10 GB limit per file. Live-screen polling pauses during
  a transfer so the file gets all the bandwidth. Real speed is bounded by
  Wi-Fi — 5 GHz is much faster than 2.4 GHz. PC→phone files queue for up
  to 24 h if the phone is away; only paired phones can send/receive.
- **App Manager uninstall (0.2.6)** — WinCare has no ads; an ad-filled
  failure popup is the app's own uninstaller. WinCare now prefers the
  registered QuietUninstallString / known silent forms (MSI /qn, Inno
  /VERYSILENT, NSIS /S) so those screens usually never appear, waits for
  the uninstaller and reports the real exit code + reason in plain
  Bengali (permission / app still running / cancelled / missing or
  corrupt uninstaller), detects the app's running processes and related
  services and offers close/stop + retry, offers Administrator retry
  (one UAC prompt), and when the uninstaller is broken/missing offers
  leftover-folder cleanup into quarantine (reversible, never permanent
  delete). Every attempt is logged (app, command, exit code).
  **Force Uninstall** (last resort, e.g. an app whose uninstaller and
  Windows Settings/Control Panel both fail): a confirm dialog lists
  exactly what will happen — stop the app's processes/services,
  quarantine its folder, remove its uninstall + startup registry
  entries (JSON backup first) — with a restore-point warning; Windows
  system apps/folders, WinCare itself and personal folders are blocked.
- **About** — same About page as The Hunter Pro.

## Updates never lose user data
All user data (settings, pairing devices, quarantine + restore list, logs)
lives outside the install folder (`%LOCALAPPDATA%\WinCarePro` on Windows,
app-private storage on Android with the same package + signing key).
Installer upgrades in place and never touches it; settings migrate with
automatic backup and rollback. See `RELEASE_CHECKLIST.md`.

## Run (development)
```bash
pip install -r requirements.txt
PYTHONPATH=src python3 app_entry.py            # GUI
PYTHONPATH=src python3 app_entry.py scan       # CLI scan (read-only)
PYTHONPATH=src python3 app_entry.py health
```

## Tests
```bash
python3 -m unittest discover -s tests -v
```

## Build
- Windows: GitHub Actions `windows-latest` runs tests, builds the app with
  PyInstaller (PySide6 GUI), smoke-tests it, and compiles the Inno Setup
  installer (`installer/WinCarePro.iss`) → `WinCare Pro 0.2.6.exe`.
- Android: `android/build.sh` (aapt2 → kotlinc → d8 → zipalign →
  apksigner) → `WinCare Pro Mobile 0.2.6.apk`, release-signed with the
  keystore kept outside this public repo. CI compile-checks Android only.

Design: `DESIGN_SPEC.md` + `design/`. Product plan: `PRODUCT_BLUEPRINT.md`.
Original-script audit: `FULL_SCRIPT_AUDIT.md` (originals stay local, never
pushed to the public repo).
