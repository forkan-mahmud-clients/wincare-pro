# WinCare Pro — Design Specification

Design images supplied by Forkan Mahmud on 2026-12-18 (6 screens, saved in
`design/`). Product name: **WinCare Pro**. Tagline: **Clean • Optimize •
Control**.

## Screens supplied
1. `06-dashboard.png` — health ring (98%), One-Click Optimize, CPU/RAM/Disk
   usage cards, Quick Tools (PC Cleaner, RAM Booster, App Manager, Deep
   Drive Cleaner, PC Health), Junk Files Found, RAM Status, Mobile Remote
   Control connected card, Installed Apps, Recent Activity, Upgrade to Pro.
2. `05-pc-cleaner.png` — disk/junk/cache/temp stat cards, scanning progress
   ring + bar with current path and Cancel, scan results with checkboxes and
   sizes, Clean Now / Analyze Again, last cleaned + space freed.
3. `04-app-manager.png` — installed/total size/free space stats, tabs (All,
   Unused, Large, Recently Installed), search, app table (icon, name,
   publisher, size, last used, Uninstall), Unused Apps Found panel with
   Remove Selected, Quick Actions (Uninstall Selected, Install Apps from
   Store, Clear App Cache, Manage Startup).
4. `02-drive-cleaner.png` — disk space donut, tabs (Junk, Temporary,
   Browser Data, System Cache, Recycle Bin, Large Files), scan results,
   selectable rows with Safe badges, Advanced Options, Safety Features
   (preview, restore point, safe mode), Restore Option panel.
5. `01-pc-health.png` — overall health ring, CPU/RAM/Disk health + temperature
   cards, detailed check results, performance monitor graph (1h/1d/1w),
   system information, quick actions.
6. `03-mobile-control.png` — Phone Control: connected device card (name,
   battery, Wi-Fi, IP), Mouse/Keyboard/Scroll/Screen/Advanced tabs, mouse
   pad with click toggles, on-screen keyboard, scroll speed, screen preview
   with Screenshot/Lock/Turn Off/Restart, Pair New Device, Send Files,
   Notification Mirror, Share Clipboard.

## Shared layout
- Left sidebar (dark navy): logo + WinCare Pro + tagline; Dashboard,
  PC Cleaner, RAM Booster, App Manager, Drive Cleaner, PC Health,
  Mobile Control, Settings, About; bottom "Keep Your PC in Top Shape!"
  card with Upgrade to Pro button.
- Top bar: Pro Version badge, Settings, Help, minimize/maximize/close.
- Bottom status strip: safety message, last scan/connection time, free
  space or temperature, primary action button.
- Palette: deep navy background, royal blue cards/buttons, green primary
  actions and success states, yellow Upgrade accents, white text on dark.
- Rounded cards, soft glow, shield/broom/rocket iconography.

## Corrections when building (design is reference, data must be real)
- One consistent theme: Dashboard/Health/Drive/Mobile screens are dark,
  PC Cleaner/App Manager are light. Build dark navy throughout (sidebar
  already dark on every screen) so the app does not change theme per page.
- "Pro Version" badge and "Upgrade to Pro" button appear together; the product is FREE with no license (decided 2026-12-18): remove Upgrade buttons and Pro upsell badges entirely; a simple "Free" badge is fine. No feature locks.
- All numbers in the mockups are sample data. The app shows only measured
  values; health % must come from a documented formula (junk size, disk
  free %, RAM pressure, startup load, unused apps), never a fixed 98%.
- Temperature, GPU and CPU model come from the real PC; hide temperature
  when the sensor is unavailable instead of inventing 42°C.
- "Last Used: Never" and unused durations are estimates (see audit);
  label them as estimated.
- Missing screens to design in the same style: RAM Booster, Settings,
  About, pairing (QR/code), duplicate finder, startup manager,
  quarantine/restore list, Android app screens.
- Windows logo inside the shield and third-party app icons: use the real
  app icons from the PC at runtime; do not ship Microsoft/third-party
  artwork in the installer.

## Drive
- Google Drive folder "WinCare Pro" created by Forkan Mahmud
  (contains the 6 design PNGs). `Installer` subfolder created 2026-12-18
  for release files, Hunter-style: only the current version's Windows
  installer + Android APK, Anyone-with-link viewer, old version removed
  on each release, direct download links with version on every button.
