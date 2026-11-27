# Security Policy

## Reporting a Vulnerability

ClipShield handles sensitive secrets and PII in local memory. If you discover a detection bypass, memory-safety bug, UI CSP bypass, or privilege/path issue:

1. **Do not open a public GitHub issue with an active exploit.**
2. Report privately via GitHub Security Advisories (*Security -> Advisories -> Report a vulnerability*) or contact the repository maintainers directly.
3. Include minimal non-secret reproduction steps, affected version/commit hash, and Windows/compiler details if applicable.

---

## Offline Threat Model & Architectural Guarantees

ClipShield is built on a verifiable **zero-networking** security model:

- **Zero networking libraries in native binaries:** Neither `clipshield_daemon.exe` nor `clipshield.exe` links `WS2_32.dll`, `WINHTTP.dll`, `WININET.dll`, `URLMON.dll`, `DNSAPI.dll`, or `libcurl`. Every CI build and release package enforces this via `scripts/verify_binary_imports.ps1`.
- **WebView2 UI triple offline shield:**
  1. Static `WebView2LoaderStatic.lib` (zero networking DLLs, lazy-loaded only when Settings opens, completely destroyed on close).
  2. Strict HTML Content Security Policy (`default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;`) with zero `innerHTML` usage.
  3. Native C++ interception (`add_NavigationStarting`, `add_WebResourceRequested` returning `403 Forbidden` to remote requests, `add_NewWindowRequested` blocked, `AreHostObjectsAllowed = FALSE`).
- **Ephemeral secret handling in RAM:**
  - ClipShield **never writes secrets to disk** (neither logs nor `config.json`).
  - Temporary UTF-8/UTF-16 clipboard buffers and the `RestoreMap` vault are scrubbed with `SecureZeroMemory` / compiler-barrier `SecureWipe` before release.
  - Locking the session (`Win + L`, console disconnect, remote disconnect) or vault timer expiration immediately wipes both protected clipboard contents and the RAM restore vault.
- **Process boundary & fail-safe rules:**
  - Elevated UAC windows cannot be queried via `PROCESS_QUERY_LIMITED_INFORMATION` from a standard-user (`asInvoker`) process; `GetClipboardSourceProcessName()` fails safe to `std::nullopt` so excluded-app rules never accidentally disable protection on unknown or elevated sources.
  - Clipboard payloads above `2 MB` and `config.json` files above `256 KB` (or JSON nesting depth `> 16`) are rejected in `O(1)` before scanning or parsing.

## Release Binary Verification & Code Signing Notice

- **Authenticode signing status (`v1.0.0`):** Prebuilt binaries attached to GitHub Releases (`v1.0.0`) are currently **unsigned** (no paid Authenticode EV/OV certificate yet), so Windows SmartScreen may display an "Unknown publisher" prompt on first launch.
- **Independent verification:** Before executing any downloaded archive, verify `SHA256SUMS.txt` and inspect `dumpbin /IMPORTS` locally (or compile from source with `CLIPSHIELD_STATIC_CRT=ON`):
  ```powershell
  Get-FileHash .\ClipShield-1.0.0-win-x64-portable.zip -Algorithm SHA256
  .\scripts\verify_binary_imports.ps1 -BinaryPath .\clipshield_daemon.exe -ForbidDynamicCrt
  ```
- **Observed `/MT` static-CRT `dumpbin /IMPORTS` (`clipshield_daemon.exe`):** verified in `README.md` with 0 networking DLLs and 0 VC++ Redistributable DLLs.
