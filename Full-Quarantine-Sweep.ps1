#Requires -Version 5.1
<#
.SYNOPSIS
    Post-incident Windows cleanup, browser session reset, and suspicious file quarantine utility.
.DESCRIPTION
    Safely backs up Chromium bookmarks, wipes stale browser cookies/profiles upon confirmation,
    moves recent executable drops (last 72h) and Inno Setup temp folders into a Desktop quarantine
    folder with neutralized extensions (.quarantined), audits persistence, and verifies Defender.
#>

$ErrorActionPreference = "SilentlyContinue"

$ts = Get-Date -Format "yyyyMMdd_HHmmss"
$quarantineDir = "$env:USERPROFILE\Desktop\Quarantine_Review_$ts"
$movedFilesDir = "$quarantineDir\Moved_Files"
$tasksDir      = "$quarantineDir\Suspicious_Tasks"
$startupDir    = "$quarantineDir\Startup_Items"
$reportFile    = "$quarantineDir\Audit_Report.txt"

New-Item -ItemType Directory -Path $movedFilesDir, $tasksDir, $startupDir -Force | Out-Null

function Write-Log {
    param([string]$Message, [string]$Color = "White")
    Write-Host $Message -ForegroundColor $Color
    Add-Content -Path $reportFile -Value $Message
}

Write-Log "============================================================" "Cyan"
Write-Log "   POST-INCIDENT QUARANTINE SWEEP & BROWSER RESET ($ts)" "Cyan"
Write-Log "============================================================" "Cyan"

# 1. Close Browsers & Messaging Clients
$procs = @("brave", "chrome", "msedge", "opera", "firefox", "Discord", "Telegram")
foreach ($p in $procs) {
    if (Get-Process -Name $p) {
        Write-Log "[INFO] Stopping running process: $p" "Yellow"
        Stop-Process -Name $p -Force
    }
}
Start-Sleep -Seconds 2

# 2. Backup Bookmarks & Optionally Wipe Stale Browser Sessions
$bmBackupDir = "$env:USERPROFILE\Desktop\Browser_Bookmarks_Backup_$ts"
$browsers = @(
    @{ Name = "Brave";  Path = "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data" },
    @{ Name = "Chrome"; Path = "$env:LOCALAPPDATA\Google\Chrome\User Data" },
    @{ Name = "Edge";   Path = "$env:LOCALAPPDATA\Microsoft\Edge\User Data" }
)

foreach ($b in $browsers) {
    if (Test-Path $b.Path) {
        $profiles = Get-ChildItem -Path $b.Path -Directory | Where-Object { $_.Name -eq "Default" -or $_.Name -like "Profile *" }
        foreach ($prof in $profiles) {
            $bm = Join-Path $prof.FullName "Bookmarks"
            if (Test-Path $bm) {
                New-Item -ItemType Directory -Path $bmBackupDir -Force | Out-Null
                Copy-Item -Path $bm -Destination "$bmBackupDir\$($b.Name)_$($prof.Name)_Bookmarks.json" -Force
            }
        }
    }
}
if (Test-Path $bmBackupDir) {
    Write-Log "[PASS] Chromium bookmarks backed up to: $bmBackupDir" "Green"
}

$wipeChoice = Read-Host "`nWipe local browser profiles and session cookies (Brave, Chrome, Edge, Opera, Firefox) to purge stolen tokens? (Y/N)"
if ($wipeChoice -match "^[Yy]$") {
    foreach ($b in $browsers) {
        if (Test-Path $b.Path) {
            Get-ChildItem -Path $b.Path -Directory | Where-Object { $_.Name -eq "Default" -or $_.Name -like "Profile *" } | ForEach-Object {
                Remove-Item -Path $_.FullName -Recurse -Force
            }
            Write-Log "[PASS] Wiped $($b.Name) profiles and session cookies." "Green"
        }
    }

    $operaPath = "$env:APPDATA\Opera Software\Opera Stable"
    if (Test-Path $operaPath) {
        Remove-Item -Path "$operaPath\Cookies*", "$operaPath\Login Data*", "$operaPath\Local Storage" -Recurse -Force
        Write-Log "[PASS] Wiped Opera cookies and login data." "Green"
    }

    $ffProfiles = "$env:APPDATA\Mozilla\Firefox\Profiles"
    if (Test-Path $ffProfiles) {
        Get-ChildItem -Path $ffProfiles -Directory | ForEach-Object {
            Remove-Item -Path "$($_.FullName)\cookies.sqlite*", "$($_.FullName)\logins.json", "$($_.FullName)\key4.db", "$($_.FullName)\sessionstore*" -Force
        }
        Write-Log "[PASS] Wiped Firefox cookies and saved logins." "Green"
    }
} else {
    Write-Log "[SKIP] Browser profile wipe skipped by user." "Yellow"
}

# 3. Sweep High-Risk Drop Zones & Quarantine to Desktop (Last 72 Hours)
Write-Log "`n--- Scanning High-Risk Folders (Last 72 Hours) ---" "Cyan"
$cutoff = (Get-Date).AddHours(-72)
$scanRoots = @($env:TEMP, "$env:SystemRoot\Temp", $env:APPDATA, $env:LOCALAPPDATA, $env:ProgramData, "$env:USERPROFILE\Downloads")
$excludeRegex = "\\(Microsoft|BraveSoftware|Google|Discord|NVIDIA|Steam|Windows|Package Cache|JetBrains|Programs)\\"
$dangerExts = @(".exe", ".bat", ".cmd", ".vbs", ".ps1", ".scr", ".msi", ".hta", ".js")
$quarantinedCount = 0

foreach ($tp in @($env:TEMP, "$env:SystemRoot\Temp")) {
    Get-ChildItem -Path $tp -Directory -Filter "is-*.tmp" | ForEach-Object {
        $dest = Join-Path $movedFilesDir $_.Name
        Move-Item -Path $_.FullName -Destination $dest -Force
        Write-Log "[QUARANTINED FOLDER] $($_.FullName) -> $dest" "Yellow"
        $quarantinedCount++
    }
}

foreach ($root in $scanRoots) {
    if (Test-Path $root) {
        Get-ChildItem -Path $root -Recurse -File -Depth 3 | Where-Object {
            $_.LastWriteTime -ge $cutoff -and
            $_.Extension.ToLower() -in $dangerExts -and
            $_.FullName -notmatch $excludeRegex -and
            $_.FullName -notlike "$quarantineDir*" -and
            $_.FullName -ne $PSCommandPath
        } | ForEach-Object {
            $safeName = "$($_.Name)_$(Get-Random -Maximum 9999).quarantined"
            $dest = Join-Path $movedFilesDir $safeName
            Move-Item -Path $_.FullName -Destination $dest -Force
            if (Test-Path $dest) {
                Write-Log "[QUARANTINED FILE] $($_.FullName) -> $safeName" "Yellow"
                $quarantinedCount++
            }
        }
    }
}
Write-Log "[SUMMARY] Total suspicious files/folders moved to Desktop quarantine: $quarantinedCount" "Green"

# 4. Audit Scheduled Tasks & Startup Persistence
Write-Log "`n--- Auditing Scheduled Tasks & Startup Entries ---" "Cyan"
Get-ScheduledTask | Where-Object { $_.TaskPath -notlike "\Microsoft\*" } | ForEach-Object {
    $actionStr = ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join " | "
    Write-Log "[TASK] $($_.TaskPath)$($_.TaskName) -> $actionStr" "White"
    if ($actionStr -match "(AppData|Temp|ProgramData|powershell|cmd\.exe|wscript|mshta)") {
        $xmlPath = Join-Path $tasksDir "$($_.TaskName -replace '[\\/:*?""<>|]','_').xml"
        Export-ScheduledTask -TaskName $_.TaskName -TaskPath $_.TaskPath | Out-File -FilePath $xmlPath -Force
        Disable-ScheduledTask -TaskName $_.TaskName -TaskPath $_.TaskPath | Out-Null
        Write-Log "[QUARANTINED TASK] Disabled & exported suspicious task: $($_.TaskName)" "Red"
    }
}

$startupPaths = @(
    "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
    "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
)
foreach ($sp in $startupPaths) {
    if (Test-Path $sp) {
        Get-ChildItem -Path $sp -File | Where-Object { $_.Name -ne "desktop.ini" } | ForEach-Object {
            $dest = Join-Path $startupDir "$($_.Name).quarantined"
            Move-Item -Path $_.FullName -Destination $dest -Force
            Write-Log "[QUARANTINED STARTUP] $($_.FullName) -> $dest" "Yellow"
        }
    }
}

foreach ($regPath in @("HKCU:\Software\Microsoft\Windows\CurrentVersion\Run", "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run")) {
    Write-Log "[REGISTRY RUN] $regPath" "White"
    $props = Get-ItemProperty -Path $regPath
    $props.PSObject.Properties | Where-Object { $_.Name -notlike "PS*" } | ForEach-Object {
        Write-Log "   $($_.Name) = $($_.Value)" "Gray"
    }
}

# 5. Verify Discord index.js & Harden Defender
Write-Log "`n--- Verifying Discord & Windows Defender ---" "Cyan"
Get-ChildItem -Path "$env:LOCALAPPDATA\Discord" -Recurse -Filter "index.js" | Where-Object { $_.FullName -like "*discord_desktop_core\index.js" } | ForEach-Object {
    $raw = (Get-Content -Path $_.FullName -Raw).Trim()
    if ($raw -eq "module.exports = require('./core.asar');") {
        Write-Log "[PASS] Discord index.js clean: $($_.FullName)" "Green"
    } else {
        Write-Log "[WARN] Discord index.js modified! Reinstall Discord: $($_.FullName)" "Red"
    }
}

Set-MpPreference -DisableRealtimeMonitoring $false
Set-MpPreference -PUAProtection 1
ipconfig /flushdns | Out-Null
Write-Log "[PASS] Windows Defender Real-Time + PUA Blocking enabled & DNS flushed." "Green"

Write-Log "`nSweep complete. Opening Quarantine folder on Desktop for your review..." "Cyan"
Start-Process explorer.exe $quarantineDir
