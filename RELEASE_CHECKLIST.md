# WinCare Pro — Release Checklist

WinCare Pro is **free for everyone**: no license, activation or paid plan.
Delivery is ONLY two install files with the version in the name:
`WinCare Pro <version>.exe` (Windows installer) and
`WinCare Pro Mobile <version>.apk` (Android). No ZIP, no GitHub download
route for users — GitHub is code/build only, and the repo is **public**
(no secrets, keystores, personal logs or original personal scripts, ever).

## Update rule (every release)
1. Bump version everywhere consistently (app, installer, APK
   versionName/versionCode, file names).
2. Build + run all tests; smoke-test the installer exe and APK.
3. Upload the NEW version files to Drive `WinCare Pro/Installer`
   (Anyone-with-link viewer) and verify the direct download links work.
4. **Only after the new version is verified**, delete the old version
   files from: Drive Installer folder, GitHub releases/artifacts, and
   local `release/` folders. Keep only the current version everywhere.
5. User data must never be lost: Windows data lives in
   `%LOCALAPPDATA%\WinCarePro` (outside the install folder; installer and
   uninstaller never touch it), Android keeps the same package
   `com.dgrowth.wincarepro` + same signing key, settings migrate with
   automatic backup + rollback. Run the upgrade test before release.

## Signing
- Android release keystore lives OUTSIDE the repo
  (`~/workspace/wincare-signing/`), never committed. Same key every release.
- Windows installer is unsigned in 0.1.0 (SmartScreen may warn); a
  code-signing certificate is a later, paid decision for Forkan Mahmud.

## File transfer checks (before release)
- Phone → PC: send a photo + a large video from the app; confirm progress
  %, MB/s and ETA on phone and PC, file lands in
  `Downloads/WinCare Received`, same-name file auto-renames, cancel leaves
  no partial file.
- PC → Phone: queue a file from Mobile Control; confirm the phone
  downloads it into `Downloads/WinCare` with progress/speed, queue clears
  after download, and an un-downloaded file expires after 24 h.
- Speed is Wi-Fi bound (5 GHz >> 2.4 GHz); loopback test
  (`test_loopback_throughput_64mb`) is only a code sanity check.
