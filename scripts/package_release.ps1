<#
.SYNOPSIS
    Builds ClipShield Release x64 with static CRT (/MT), runs ctest, enforces the
    zero-network & zero-redistributable hard gate, and emits a reproducible portable ZIP
    + SHA256SUMS.txt in dist/.
#>
[CmdletBinding()]
param(
    [string]$Version = "1.0.0",
    [string]$BuildDir = "build_release_static",
    [string]$DistDir = "dist",
    [string]$WebView2Dir = "",
    [string]$Generator = "",
    [switch]$KeepBuildDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($Version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+([\-\+][0-9A-Za-z.\-]+)?$') {
    throw "Invalid semantic version '$Version'. Expected e.g. 1.0.0 or 1.0.0-rc.1."
}

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    $resolvedBuildDir = if ([System.IO.Path]::IsPathRooted($BuildDir)) { $BuildDir } else { Join-Path $repoRoot $BuildDir }
    $resolvedDistDir = if ([System.IO.Path]::IsPathRooted($DistDir)) { $DistDir } else { Join-Path $repoRoot $DistDir }

    if ([string]::IsNullOrWhiteSpace($WebView2Dir)) {
        $localCachedWv2 = Join-Path $repoRoot "build\_deps\webview2\build\native"
        if (Test-Path (Join-Path $localCachedWv2 "include\WebView2.h")) {
            $WebView2Dir = $localCachedWv2
        }
    }

    $selectedGenerator = $Generator
    if ([string]::IsNullOrWhiteSpace($selectedGenerator)) {
        $hasCl = $null -ne (Get-Command "cl.exe" -ErrorAction SilentlyContinue)
        $hasNinja = $null -ne (Get-Command "ninja.exe" -ErrorAction SilentlyContinue)
        if ($hasCl -and $hasNinja) {
            $selectedGenerator = "Ninja Multi-Config"
        }
    }

    $cmakeArgs = @(
        "-S", $repoRoot,
        "-B", $resolvedBuildDir,
        "-DCLIPSHIELD_STATIC_CRT=ON",
        "-DCLIPSHIELD_ENABLE_ASAN=OFF"
    )
    if ([string]::IsNullOrWhiteSpace($selectedGenerator)) {
        # Let CMake choose the host's installed Visual Studio generator rather than pinning a single version.
        $cmakeArgs += @("-A", "x64")
    } else {
        $cmakeArgs += @("-G", $selectedGenerator)
        if ($selectedGenerator -like "Visual Studio*") {
            $cmakeArgs += @("-A", "x64")
        } elseif ($selectedGenerator -like "Ninja*") {
            # Force MSVC cl.exe so MinGW c++.exe in PATH is never selected instead.
            $cmakeArgs += "-DCMAKE_CXX_COMPILER=cl"
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($WebView2Dir)) {
        $cmakeArgs += "-DCLIPSHIELD_WEBVIEW2_DIR=$WebView2Dir"
    }

    Write-Output "[package_release] Configuring static CRT (/MT) Release x64..."
    & cmake @cmakeArgs
    if ($LASTEXITCODE -ne 0) { throw "CMake configure failed ($LASTEXITCODE)" }

    Write-Output "[package_release] Building Release..."
    & cmake --build $resolvedBuildDir --config Release
    if ($LASTEXITCODE -ne 0) { throw "CMake build failed ($LASTEXITCODE)" }

    Write-Output "[package_release] Running CTest gate..."
    & ctest --test-dir $resolvedBuildDir -C Release --output-on-failure
    if ($LASTEXITCODE -ne 0) { throw "CTest failed ($LASTEXITCODE)" }

    $daemonExe = Join-Path $resolvedBuildDir "Release\clipshield_daemon.exe"
    $cliExe = Join-Path $resolvedBuildDir "Release\clipshield.exe"
    $verifyScript = Join-Path $PSScriptRoot "verify_binary_imports.ps1"

    Write-Output "[package_release] Enforcing hard import security gate (0 network, 0 dynamic CRT)..."
    & $verifyScript -BinaryPath $daemonExe -ForbidDynamicCrt
    if ($LASTEXITCODE -ne 0) { throw "Import security gate failed on clipshield_daemon.exe" }

    & $verifyScript -BinaryPath $cliExe -ForbidDynamicCrt
    if ($LASTEXITCODE -ne 0) { throw "Import security gate failed on clipshield.exe" }

    New-Item -ItemType Directory -Force -Path $resolvedDistDir | Out-Null
    $stageName = "ClipShield-$Version-win-x64"
    $stageDir = Join-Path $resolvedDistDir "_stage_$stageName"
    if (Test-Path $stageDir) {
        Remove-Item -Recurse -Force $stageDir
    }
    New-Item -ItemType Directory -Force -Path $stageDir | Out-Null

    $rootArtifacts = @(
        $daemonExe,
        $cliExe,
        (Join-Path $repoRoot "README.md"),
        (Join-Path $repoRoot "LICENSE"),
        (Join-Path $repoRoot "THIRD_PARTY_NOTICES.md"),
        (Join-Path $repoRoot "packaging\install_user.ps1"),
        (Join-Path $repoRoot "packaging\uninstall_user.ps1")
    )
    foreach ($item in $rootArtifacts) {
        if (-not (Test-Path $item)) {
            throw "Missing required release artifact: $item"
        }
        Copy-Item -Path $item -Destination $stageDir -Force
    }

    $zipName = "$stageName-portable.zip"
    $zipPath = Join-Path $resolvedDistDir $zipName
    $distDaemon = Join-Path $resolvedDistDir "clipshield_daemon.exe"
    $distCli = Join-Path $resolvedDistDir "clipshield.exe"
    Copy-Item -Path $daemonExe -Destination $distDaemon -Force
    Copy-Item -Path $cliExe -Destination $distCli -Force

    if (Test-Path $zipPath) {
        Remove-Item -Force $zipPath
    }
    Compress-Archive -Path (Join-Path $stageDir "*") -DestinationPath $zipPath -CompressionLevel Optimal -Force
    Remove-Item -Recurse -Force $stageDir

    $sumLines = @(
        $zipPath,
        $distDaemon,
        $distCli
    ) | ForEach-Object {
        $hash = (Get-FileHash -Path $_ -Algorithm SHA256).Hash.ToLowerInvariant()
        "$hash  $(Split-Path -Leaf $_)"
    }
    $sumFile = Join-Path $resolvedDistDir "SHA256SUMS.txt"
    [System.IO.File]::WriteAllText(
        $sumFile,
        ($sumLines -join "`n") + "`n",
        [System.Text.Encoding]::ASCII
    )

    Write-Output "[package_release] Created $zipPath and $sumFile"
    $sumLines | ForEach-Object { Write-Output "  $_" }
}
finally {
    if (-not $KeepBuildDir) {
        $cleanupDir = if ([System.IO.Path]::IsPathRooted($BuildDir)) { $BuildDir } else { Join-Path $repoRoot $BuildDir }
        if (Test-Path $cleanupDir) {
            Remove-Item -Recurse -Force $cleanupDir
        }
    }
    Pop-Location
}
