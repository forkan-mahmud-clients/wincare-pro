# WinCare Pro — Product Blueprint

Status: Product direction approved by Forkan Mahmud on 2026-12-18. FREE product for everyone (no license/activation/paid plan), modelled on The Hunter Pro release system. Original scripts received and audited (FULL_SCRIPT_AUDIT.md); v0.1.0 Windows GUI + Android app built.

## Product promise
One Windows app that safely cleans junk, frees storage, manages unused apps, reports PC health, and pairs with an Android app so the owner can view and control the Windows desktop from the phone (touch, scroll, click, keyboard, files, power actions).

Product name: **WinCare Pro** (Clean • Optimize • Control), from the 6 design screens supplied 2026-12-18; see DESIGN_SPEC.md and design/.

## Platforms and distribution
- Windows 10/11 installer (.exe), install-over-old updates preserving pairing and settings.
- Android app (.apk direct download first; Play Store .aab later if wanted).
- Source in the PUBLIC GitHub repository forkan-mahmud-clients/wincare-pro (no secrets/keystores/personal logs/original personal scripts). Users receive only the two direct install files (.exe + .apk), never GitHub/ZIP, following the Hunter rule.
- Product page on forkanmahmud.com later, with version on every download button; old release files removed when a new version ships.
- Windows code-signing certificate would reduce SmartScreen warnings (paid; needs his approval).

## Core modules
1. Dashboard: health score, storage, RAM/CPU/disk live use, junk found, last clean, paired phone status.
2. Cleaner: temp, cache, Recycle Bin, thumbnail/icon cache, crash dumps, logs, Windows Update cache, browser caches, delivery optimisation and other known junk locations across all drives. Scan first with item count and size; delete only after confirmation.
3. Storage analyser: biggest folders/files per drive, old installers, duplicate files (hash-verified), leftover folders from uninstalled apps.
4. App manager: installed apps with size, install date and best-effort last-used signal; long-unused apps highlighted; uninstall through the app's own uninstaller, then leftover scan with confirmation.
5. Performance: startup apps, heavy processes, Explorer refresh, safe memory optimisation. No fake "RAM fully cleared" claims.
6. PC health: disk/SMART where available, battery, Windows Update state, driver/problem-device flags, restore point status.
7. Mobile remote: live Windows screen on Android, touch-to-mouse, scroll, click/right-click/drag, on-screen keyboard and shortcuts, file transfer both ways, clipboard sync (opt-in), app launch, lock/sleep/restart/shutdown.
8. Scheduler: optional weekly scan report; auto-delete only for categories the user explicitly enables.

## Safety rules (non-negotiable)
- Dry-run scan and preview before every destructive action; nothing personal or system-critical is auto-deleted.
- Hard blocklist: Windows system folders, user documents/photos, browser passwords/profiles, app data of installed apps still in use.
- Quarantine with restore for uncertain leftovers; full action log; restore point before registry/leftover changes.
- Registry cleaning, if included at all, is conservative, backed up, and off by default.
- Remote access requires device pairing (QR/short code) plus encryption; per-device revoke; no open password-only internet access; visible "phone connected" indicator on Windows; session log.

## Pricing
FREE for everyone (decided 2026-12-18). No license, no activation, no paid plan, no feature locks. Everyone downloads the Windows installer and Android app free and uses all features. Mobile pairing security remains (device security, not licensing).

## Build phases
- Phase 0: receive and audit his Python scripts; map each script to a module; flag unsafe deletions.
- Phase 1 (v0.1): Windows app shell + read-only scan reports (no deletion) for his PC test.
- Phase 2 (v0.2): confirmed safe cleaning + quarantine/log.
- Phase 3 (v0.3): app manager/uninstaller + leftover scan.
- Phase 4 (v0.4): Android pairing + remote screen/control on same Wi-Fi.
- Phase 5 (v0.5): secure remote access outside home network, file transfer, update system.
- Phase 6 (v1.0): signed installer, product page, direct downloads, update system.

## Release gates
- Unit tests for scan/delete rules on fixture folders; never test deletion first on his real C drive.
- GitHub Actions Windows build; install-over-old preserves pairing/settings.
- Real-device proof: his Windows PC + his Android phone screenshots/video before calling any version fixed.
- Each release: version on file names and buttons, old files deleted, SHA256 recorded, changelog in Bengali for him and English for customers.

## Inputs needed from Forkan Mahmud
1. ZIP of the Python scripts (+ requirements.txt if any).
2. Screenshot/video of how he currently controls Windows from mobile.
3. Product name.

