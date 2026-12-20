# WinCare Pro — Android app

Free companion app for WinCare Pro on Windows (Clean • Optimize • Control).
No license, no activation, no paid plan — all features unlocked for everyone.
Pairing security stays: the phone pairs with the PC using the 6-digit code
shown on the PC, and every request after that carries the pairing token.

- Package: `com.dgrowth.wincarepro` · versionName 0.3.1 · versionCode 23
- minSdk 26, targetSdk 34, native Kotlin, single Activity, no AndroidX.
- Dark navy (#071633) / royal blue cards / green (#22C55E) accents.
- Home is a Windows-style desktop (in-app launcher feel only — it does NOT
  register as the phone's default home launcher): original navy WinCare
  wallpaper, desktop icons (This PC, PC Cleaner, App Manager, Drive Cleaner,
  PC Health, Mobile Control, Recycle Bin, Settings, About), bottom taskbar
  with Start button, pinned icons, Wi-Fi/battery tray and live clock/date.
  The Start menu shows the Forkan Mahmud profile, app list and PC power
  options (Lock/Sleep/Restart/Shut down, with confirmations). Tools open as
  Windows-style window panels (title bar, minimize/close X) over the desktop;
  tools needing PC data show live /api/status and /api/apps data or a clear
  connect-first panel — never fake data. Mobile Control opens the live PC
  screen full-screen (~6 fps, tap / long-press right-click / drag /
  two-finger scroll, keyboard, launchers, running apps, power, disconnect).
  Full-screen display mode (side handle button, persisted): **Stretch**
  (default — whole PC screen stretched to fill the entire phone, Start/
  taskbar and title bar always visible, no black bars), Fit (true aspect,
  black bars) or Crop (fills phone, edges cut off);
  if not paired it shows the pairing form (PC IP/host + port, default 8765;
  the host box also accepts a pasted full address like 192.168.1.10:8765 or
  http://192.168.1.10:8765/ — a :port there wins and syncs the Port box,
  6-digit code, device name) as a window over the desktop. About is reachable
  from the desktop, Start menu, pairing and control screens. All icons are
  original — no Microsoft artwork or logos.

## Updates never lose user data

Host, port, pairing token and device name live in app-private
SharedPreferences. Every release must keep the **same package name and the
same signing key**, so installing the new APK over the old one preserves all
settings and the pairing. Never clear app data on update.

## Build

Manual pipeline (no Gradle): aapt2 → kotlinc → d8 → zipalign → apksigner.

```bash
./build.sh
```

Needs the Android SDK (platforms/android-34, build-tools/34.0.0), JDK 17 and
`kotlinc` (PATH, `$KOTLINC`, or `/tmp/kotlinc/bin/kotlinc`).
Release signing reads `~/workspace/wincare-signing/keystore.properties`
(`storeFile`, `storePassword`, `keyAlias`, `keyPassword`). The keystore and
passwords live **outside this repo** and must never be committed — this repo
is public. Without that file the script falls back to a throwaway debug key
and says so loudly.

Output: `build/WinCare-Pro-0.2.0.apk`.

## Server API (LAN HTTP, port 8765, JSON)

- `POST /api/pair {code, device_name}` → `{token, device_id}` or 403
- All other endpoints: `Authorization: Bearer <token>` (401 → back to pairing)
- `GET /screen.jpg?w=720&q=55`, `GET /api/status`, `GET /api/apps`,
  `GET /api/launchers`
- `POST /api/click|move|moveto|mouse|scroll|key|type|power|launch|close`

Cleartext HTTP is allowed for the LAN (`usesCleartextTraffic`); the pairing
code + token are the security boundary. Keep the PC server LAN-only.
