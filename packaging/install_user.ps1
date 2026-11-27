<#
.SYNOPSIS
    Installs ClipShield per-user (no Administrator / UAC prompt required).
.DESCRIPTION
    Copies ClipShield binaries and docs into $InstallDir (default: %LOCALAPPDATA%\Programs\ClipShield),
    creates a Start Menu shortcut, and registers standard per-user Uninstall metadata.
    Stops only clipshield_daemon.exe processes running from inside $InstallDir before updating.
#>
[CmdletBinding()]
param(
    [string]$SourceDir = $PSScriptRoot,
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "Programs\ClipShield"),
    [string]$ShortcutPath = (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\ClipShield.lnk"),
    [string]$UninstallRegistryPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\ClipShield",
    [switch]$LaunchAfterInstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Get-CanonicalPath {
    param([string]$RawPath)
    if ([string]::IsNullOrWhiteSpace($RawPath)) {
        return ""
    }
    $clean = $RawPath.Trim().Trim('"')
    try {
        return [System.IO.Path]::GetFullPath($clean).TrimEnd('\', '/')
    } catch {
        return $clean.TrimEnd('\', '/')
    }
}

function Stop-ScopedDaemonProcess {
    param([string]$TargetExePath)
    $fullTarget = Get-CanonicalPath $TargetExePath
    $procs = Get-Process -Name "clipshield_daemon" -ErrorAction SilentlyContinue
    foreach ($proc in $procs) {
        $procPath = $null
        try { $procPath = $proc.Path } catch {}
        if (-not [string]::IsNullOrWhiteSpace($procPath)) {
            $fullProc = Get-CanonicalPath $procPath
            if ([System.StringComparer]::OrdinalIgnoreCase.Equals($fullProc, $fullTarget)) {
                Write-Output "[install_user] Stopping existing installed daemon (PID $($proc.Id))..."
                Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
                try { Wait-Process -Id $proc.Id -Timeout 5 -ErrorAction SilentlyContinue } catch {}
            }
        }
    }
}

$srcDaemon = Join-Path $SourceDir "clipshield_daemon.exe"
$srcCli = Join-Path $SourceDir "clipshield.exe"
if (-not (Test-Path $srcDaemon) -or -not (Test-Path $srcCli)) {
    throw "Required binaries clipshield_daemon.exe and clipshield.exe were not found in '$SourceDir'."
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$canonicalInstallDir = Get-CanonicalPath $InstallDir
$destDaemon = Join-Path $canonicalInstallDir "clipshield_daemon.exe"

Stop-ScopedDaemonProcess -TargetExePath $destDaemon

$filesToCopy = @(
    "clipshield_daemon.exe",
    "clipshield.exe",
    "README.md",
    "LICENSE",
    "THIRD_PARTY_NOTICES.md",
    "uninstall_user.ps1"
)
foreach ($fileName in $filesToCopy) {
    $srcPath = Join-Path $SourceDir $fileName
    if (Test-Path $srcPath) {
        Copy-Item -Path $srcPath -Destination (Join-Path $canonicalInstallDir $fileName) -Force
    }
}

$shortcutDir = Split-Path -Parent $ShortcutPath
if (-not [string]::IsNullOrWhiteSpace($shortcutDir)) {
    New-Item -ItemType Directory -Force -Path $shortcutDir | Out-Null
}

$wshShell = $null
$shortcut = $null
try {
    $wshShell = New-Object -ComObject WScript.Shell
    $shortcut = $wshShell.CreateShortcut($ShortcutPath)
    $shortcut.TargetPath = $destDaemon
    $shortcut.WorkingDirectory = $canonicalInstallDir
    $shortcut.IconLocation = "$destDaemon,0"
    $shortcut.Description = "ClipShield Offline Clipboard Protector"
    $shortcut.Save()
}
finally {
    if ($null -ne $shortcut) {
        [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($shortcut)
    }
    if ($null -ne $wshShell) {
        [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($wshShell)
    }
}

$installedUninstaller = Join-Path $canonicalInstallDir "uninstall_user.ps1"
$uninstallCmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$installedUninstaller`" -InstallDir `"$canonicalInstallDir`" -ShortcutPath `"$ShortcutPath`" -UninstallRegistryPath `"$UninstallRegistryPath`""

New-Item -Path $UninstallRegistryPath -Force | Out-Null
New-ItemProperty -Path $UninstallRegistryPath -Name "DisplayName" -Value "ClipShield" -PropertyType String -Force | Out-Null
New-ItemProperty -Path $UninstallRegistryPath -Name "DisplayVersion" -Value "1.0.0.0" -PropertyType String -Force | Out-Null
New-ItemProperty -Path $UninstallRegistryPath -Name "Publisher" -Value "ClipShield Project" -PropertyType String -Force | Out-Null
New-ItemProperty -Path $UninstallRegistryPath -Name "InstallLocation" -Value $canonicalInstallDir -PropertyType String -Force | Out-Null
New-ItemProperty -Path $UninstallRegistryPath -Name "DisplayIcon" -Value "$destDaemon,0" -PropertyType String -Force | Out-Null
New-ItemProperty -Path $UninstallRegistryPath -Name "UninstallString" -Value $uninstallCmd -PropertyType String -Force | Out-Null
New-ItemProperty -Path $UninstallRegistryPath -Name "NoModify" -Value 1 -PropertyType DWord -Force | Out-Null
New-ItemProperty -Path $UninstallRegistryPath -Name "NoRepair" -Value 1 -PropertyType DWord -Force | Out-Null

if ($LaunchAfterInstall) {
    Start-Process -FilePath $destDaemon
}

Write-Output "[install_user] Installed ClipShield into '$canonicalInstallDir' (no UAC required)."
