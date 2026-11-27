<#
.SYNOPSIS
    Hard security gate verifying imported DLLs of a ClipShield PE binary.
.DESCRIPTION
    Parses dumpbin /IMPORTS (including standard and delay-load imports) or an injected
    -SimulatedImports list for deterministic negative testing.
    Fails immediately (exit code 1) if zero DLLs are parsed (anti-silence gate),
    if any networking DLL appears, or if -ForbidDynamicCrt is set and dynamic VC++ CRT DLLs appear.
#>
[CmdletBinding()]
param(
    [string]$BinaryPath = "",
    [AllowEmptyCollection()]
    [string[]]$SimulatedImports,
    [switch]$ForbidDynamicCrt
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Resolve-DumpbinPath {
    $cmd = Get-Command "dumpbin.exe" -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }

    $vswhereCandidates = @(
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe",
        "$env:ProgramFiles\Microsoft Visual Studio\Installer\vswhere.exe"
    )
    foreach ($vswhere in $vswhereCandidates) {
        if (-not (Test-Path $vswhere)) {
            continue
        }
        $installPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
        if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($installPath)) {
            $msvcRoot = Join-Path $installPath "VC\Tools\MSVC"
            if (Test-Path $msvcRoot) {
                $bins = Get-ChildItem -Path $msvcRoot -Directory |
                    Sort-Object Name -Descending |
                    ForEach-Object { Join-Path $_.FullName "bin\Hostx64\x64\dumpbin.exe" } |
                    Where-Object { Test-Path $_ }
                if ($bins) {
                    return ($bins | Select-Object -First 1)
                }
            }
        }
    }

    throw "dumpbin.exe was not found in PATH or via vswhere.exe."
}

$useSimulated = $PSBoundParameters.ContainsKey("SimulatedImports")
$parsedDlls = @()

if ($useSimulated) {
    if ($null -ne $SimulatedImports) {
        $parsedDlls = @(
            $SimulatedImports |
                ForEach-Object { $_ -split ',' } |
                ForEach-Object { $_.Trim() } |
                Where-Object { $_ -ne "" } |
                Select-Object -Unique
        )
    }
} else {
    if ([string]::IsNullOrWhiteSpace($BinaryPath) -or -not (Test-Path $BinaryPath)) {
        Write-Error "[verify_binary_imports] Target binary does not exist: '$BinaryPath'"
        exit 1
    }

    $dumpbin = Resolve-DumpbinPath
    $rawLines = & $dumpbin /IMPORTS $BinaryPath 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-Error "[verify_binary_imports] dumpbin /IMPORTS failed with exit code $LASTEXITCODE"
        exit 1
    }

    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $list = [System.Collections.Generic.List[string]]::new()
    foreach ($line in $rawLines) {
        $text = [string]$line
        if ($text -match '^\s+([A-Za-z0-9._+\-]+\.dll)\s*$') {
            $dll = $Matches[1]
            if ($seen.Add($dll)) {
                $list.Add($dll)
            }
        }
    }
    $parsedDlls = $list.ToArray()
}

if ($parsedDlls.Count -eq 0) {
    Write-Error "[verify_binary_imports] Anti-silence failure: 0 imported DLLs parsed."
    exit 1
}

$forbiddenNetworkPatterns = @(
    '^WS2_32\.dll$',
    '^WSOCK32\.dll$',
    '^WINHTTP\.dll$',
    '^WININET\.dll$',
    '^URLMON\.dll$',
    '^DNSAPI\.dll$',
    '^WINBIO\.dll$',
    '^MSWSOCK\.dll$',
    '^IPHLPAPI\.dll$',
    '^HTTPAPI\.dll$',
    '^WINNSI\.dll$',
    '^libcurl.*\.dll$'
)

$forbiddenCrtPatterns = @(
    '^MSVCP140.*\.dll$',
    '^VCRUNTIME140.*\.dll$',
    '^ucrtbase.*\.dll$',
    '^api-ms-win-crt-.*\.dll$',
    '^CONCRT140.*\.dll$'
)

$violations = [System.Collections.Generic.List[string]]::new()
foreach ($dll in $parsedDlls) {
    foreach ($pat in $forbiddenNetworkPatterns) {
        if ($dll -imatch $pat) {
            $violations.Add("NETWORK_DLL:$dll")
        }
    }
    if ($ForbidDynamicCrt) {
        foreach ($pat in $forbiddenCrtPatterns) {
            if ($dll -imatch $pat) {
                $violations.Add("DYNAMIC_CRT_DLL:$dll")
            }
        }
    }
}

$targetLabel = if ($useSimulated) { "<simulated>" } else { (Split-Path -Leaf $BinaryPath) }
if ($violations.Count -gt 0) {
    Write-Error "[verify_binary_imports] FAIL on $targetLabel -> Forbidden imports: $($violations -join ', ')"
    exit 1
}

Write-Output "[verify_binary_imports] PASS on $targetLabel ($($parsedDlls.Count) OS DLLs, 0 network DLLs$(if ($ForbidDynamicCrt) { ', 0 dynamic CRT DLLs' } else { '' })):"
foreach ($dll in $parsedDlls) {
    Write-Output "    $dll"
}
exit 0
