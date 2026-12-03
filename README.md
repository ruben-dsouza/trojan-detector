# Trojan Detector (Windows Post-Incident Quarantine & Cleanup)

A lightweight, offline-capable PowerShell & Batch utility for **Windows 10/11** to contain and clean up after **Discord token grabbers, infostealers, and bundled adware installers** (such as `SuspInnoOffer` / fake mod installers).

## Features
- **Process Shutdown:** Gracefully closes Brave, Chrome, Edge, Opera, Firefox, Discord, and Telegram so locked database files can be cleared.
- **Chromium Bookmarks Backup:** Automatically backs up `Bookmarks` JSON files from Brave, Chrome, and Edge to `Desktop\Browser_Bookmarks_Backup_<timestamp>` before touching any profile.
- **Session Token Purge (Interactive `Y/N`):** Prompts before wiping local browser profiles and session cookies (`Default`, `Profile *`, Firefox `cookies.sqlite`/`logins.json`, Opera cookies) to invalidate stolen session cookies.
- **Safe Desktop Quarantine:** Scans `%TEMP%`, `C:\Windows\Temp`, `%APPDATA%`, `%LOCALAPPDATA%`, `C:\ProgramData`, and `Downloads` for Inno Setup temp folders (`is-*.tmp`) and executable/script files modified in the last 72 hours. Moves flagged files to `Desktop\Quarantine_Review_<timestamp>\Moved_Files` and appends `.quarantined` so they cannot execute accidentally.
- **Persistence Audit:** Logs all non-Microsoft Scheduled Tasks and Registry `Run` keys to `Audit_Report.txt`, disables suspicious tasks pointing to `AppData`/`Temp`/scripts, and isolates Startup folder items.
- **Discord & Defender Hardening:** Verifies Discord's `discord_desktop_core\index.js` integrity, ensures Windows Defender Real-Time Monitoring and Potentially Unwanted App (PUA) blocking are enabled, and flushes DNS.

## How to Use
1. Disconnect the affected Windows PC from the internet.
2. Download this repository (via **Code > Download ZIP** or `git clone`) and extract it.
3. Right-click **`Run-Quarantine-Sweep.bat`** and select **Run as administrator**.
4. Review **`Audit_Report.txt`** inside `Desktop\Quarantine_Review_<timestamp>`.
5. Once verified, select `Quarantine_Review_<timestamp>` and press **`Shift + Delete`** to permanently remove the quarantined items.
6. Reconnect to the internet, rotate passwords from a clean device, and enable 2FA on affected accounts.

## Disclaimer
Provided as-is for post-incident triage and cleanup. If a deep kernel-level rootkit is suspected, perform a clean Windows installation from verified installation media.
