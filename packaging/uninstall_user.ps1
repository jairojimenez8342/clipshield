<#
.SYNOPSIS
    Uninstalls per-user ClipShield cleanly without touching unrelated instances or user config.json.
.DESCRIPTION
    Stops only clipshield_daemon.exe running from inside $InstallDir, deletes Start Menu shortcut,
    Uninstall registry entry, Run startup entry (only if it points to $InstallDir), WebView2 cache,
    and $InstallDir. Preserves $ConfigFilePath unless -PurgeConfig is explicitly supplied.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "Programs\ClipShield"),
    [string]$ShortcutPath = (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\ClipShield.lnk"),
    [string]$UninstallRegistryPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\ClipShield",
    [string]$RunRegistryPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    [string]$RunValueName = "ClipShield",
    [string]$WebViewCacheDir = (Join-Path $env:LOCALAPPDATA "ClipShield\WebView2"),
    [string]$ConfigFilePath = (Join-Path $env:LOCALAPPDATA "ClipShield\config.json"),
    [switch]$PurgeConfig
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

$fullInstallDir = Get-CanonicalPath $InstallDir
$fullTargetDaemon = Get-CanonicalPath (Join-Path $fullInstallDir "clipshield_daemon.exe")

$procs = Get-Process -Name "clipshield_daemon" -ErrorAction SilentlyContinue
foreach ($proc in $procs) {
    $procPath = $null
    try { $procPath = $proc.Path } catch {}
    if (-not [string]::IsNullOrWhiteSpace($procPath)) {
        $fullProc = Get-CanonicalPath $procPath
        if ([System.StringComparer]::OrdinalIgnoreCase.Equals($fullProc, $fullTargetDaemon)) {
            Write-Output "[uninstall_user] Stopping installed daemon (PID $($proc.Id))..."
            Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
            try { Wait-Process -Id $proc.Id -Timeout 5 -ErrorAction SilentlyContinue } catch {}
        }
    }
}

if (Test-Path $ShortcutPath) {
    Remove-Item -Path $ShortcutPath -Force
}

if (Test-Path $UninstallRegistryPath) {
    Remove-Item -Path $UninstallRegistryPath -Recurse -Force
}

if (Test-Path $RunRegistryPath) {
    $runItem = Get-ItemProperty -Path $RunRegistryPath -ErrorAction SilentlyContinue
    if ($null -ne $runItem -and ($runItem.PSObject.Properties.Name -contains $RunValueName)) {
        $canonicalRunVal = Get-CanonicalPath ([string]$runItem.$RunValueName)
        $matchExe = [System.StringComparer]::OrdinalIgnoreCase.Equals($canonicalRunVal, $fullTargetDaemon)
        $matchDir = $canonicalRunVal.StartsWith($fullInstallDir + "\", [System.StringComparison]::OrdinalIgnoreCase)
        if ($matchExe -or $matchDir) {
            Remove-ItemProperty -Path $RunRegistryPath -Name $RunValueName -ErrorAction SilentlyContinue
        }
    }
}

if (-not [string]::IsNullOrWhiteSpace($WebViewCacheDir) -and (Test-Path $WebViewCacheDir)) {
    Remove-Item -Path $WebViewCacheDir -Recurse -Force -ErrorAction SilentlyContinue
}

if (Test-Path $fullInstallDir) {
    Remove-Item -Path $fullInstallDir -Recurse -Force
}

if ($PurgeConfig -and -not [string]::IsNullOrWhiteSpace($ConfigFilePath) -and (Test-Path $ConfigFilePath)) {
    Remove-Item -Path $ConfigFilePath -Force
    $cfgParent = Split-Path -Parent $ConfigFilePath
    if ((Test-Path $cfgParent) -and @(Get-ChildItem -Path $cfgParent -Force).Count -eq 0) {
        Remove-Item -Path $cfgParent -Force
    }
}

Write-Output "[uninstall_user] Uninstalled ClipShield cleanly (config preserved=$(-not $PurgeConfig))."
