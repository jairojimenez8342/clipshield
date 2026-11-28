# ClipShield

[![ClipShield CI](https://github.com/jairojimenez8342/clipshield/actions/workflows/ci.yml/badge.svg)](https://github.com/jairojimenez8342/clipshield/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
![Platform: Windows 11 x64](https://img.shields.io/badge/Windows%2011-x64%20%7C%20Static%20%2FMT-0078D6)
![Network Imports: Zero](https://img.shields.io/badge/Network%20DLLs-0%20Verified-2EA44F)

**100% offline Windows 11 clipboard privacy guard and reversible secret sanitizer.**

> [Download Releases](https://github.com/jairojimenez8342/clipshield/releases) · [Security Threat Model](SECURITY.md) · [Architecture](ARCHITECTURE.md) · [CI Builds](https://github.com/jairojimenez8342/clipshield/actions/workflows/ci.yml)

Copying an API key, `.env` credential, JWT, IBAN, or connection string in Windows normally saves it into **Windows Clipboard History (`Win + V`)**, **Cloud Clipboard sync**, and makes it trivial to leak verbatim when pasting prompts into ChatGPT, Claude, Gemini, or Slack.

ClipShield sits quietly in your Windows 11 system tray (`asInvoker`, zero Admin rights, **zero networking libraries**):
1. **Auto-Shield on copy:** Detects secrets/PII in `< 1 ms` and attaches `CanIncludeInClipboardHistory = 0` + `CanUploadToCloudClipboard = 0` flags so Windows suppresses the copy from `Win + V` and Cloud Sync, with automatic clipboard wipe after `45s` (configurable) and immediate wipe on `Win + L`.
2. **Sanitize & Paste (`Ctrl + Alt + V`):** Replaces detected secrets in-place with deterministic collision-free placeholders (`[API_KEY_1]`, `[URI_CREDENTIAL_1]`, `[EMAIL_1]`), pastes safely into any app, and keeps originals only in an ephemeral scrubbed RAM `RestoreMap` vault (`300s` default timeout).
3. **Restore AI Reply (`Ctrl + Alt + R`):** Restores placeholders in an AI response back to real secrets on a **Win+V-protected clipboard** (hidden from clipboard history and auto-cleared after timeout).
4. **0 MB WebView2 in idle:** Settings run inside a local WebView2 dashboard loaded on demand via `NavigateToString` and completely torn down (`0` `msedgewebview2.exe` child processes) when closed.

https://github.com/user-attachments/assets/ee87ee93-0473-428f-b316-ce2ff55271c3

### Workflow at a Glance

```text
1. Copy:        postgres://admin:s3cr3t@db.internal:5432/app   (Auto-shielded: hidden from Win + V)
2. Ctrl+Alt+V:  postgres://[URI_CREDENTIAL_1]@db.internal:5432/app   (Pasted safely to AI chat)
3. Ctrl+Alt+R:  Restores AI's updated config snippet back with real secret on protected clipboard
4. Win + L:     Instant SecureZeroMemory wipe of protected clipboard + RAM vault
```

---

## Verifiable Offline Proof (`dumpbin /IMPORTS`)

Every Release build compiles with `/W4 /WX /utf-8` and static VC++ runtime (`CLIPSHIELD_STATIC_CRT=ON`, `/MT`), requiring **no Visual C++ Redistributable** on clean Windows 11 installations and linking **zero networking libraries** (`WS2_32`, `WINHTTP`, `WININET`, `URLMON`, `DNSAPI`, `curl`):

```powershell
dumpbin /IMPORTS .\dist\clipshield_daemon.exe
```

```text
    ADVAPI32.dll
    USER32.dll
    WTSAPI32.dll
    SHELL32.dll
    ole32.dll
    KERNEL32.dll
```

You can verify any binary locally using:
```powershell
.\scripts\verify_binary_imports.ps1 -BinaryPath .\dist\clipshield_daemon.exe -ForbidDynamicCrt
```

---

## Built-in Detectors & Custom Rules

Deterministic linear C++20 scanning (`clipshield_core`, zero `std::regex` backtracking, `< 1 ms` average on ~8 KB payloads):

| Detector | `FindingType` | Placeholder Format | Validation / Guardrails |
| :--- | :--- | :--- | :--- |
| **PEM / SSH Private Key** | `PEM / SSH Private Key` | `[PRIVATE_KEY_N]` | Matches `-----BEGIN ... PRIVATE KEY-----` and OpenSSH blocks |
| **API Key** | `API Key` | `[API_KEY_N]` | Vendor prefixes (`sk-`, `sk_live_`, `ghp_`, `AKIA`, `AIza`, etc.) |
| **JWT Token** | `JWT Token` | `[JWT_N]` | 3 Base64Url segments starting with `eyJ...` JSON header |
| **Bearer Token** | `Bearer Token` | `[BEARER_TOKEN_N]` | `Authorization: Bearer ...` with Shannon entropy threshold |
| **Basic Auth Credential** | `Basic Auth Credential` | `[BASIC_AUTH_N]` | `Authorization: Basic <base64>` header credential |
| **URI Credential** | `URI Credential` | `[URI_CREDENTIAL_N]` | `scheme://user:password@host` (outranks embedded email match) |
| **Environment Secret** | `Environment Secret` | `[ENV_SECRET_N]` | Sensitive `KEY=value` context with entropy & placeholder guards |
| **Credit Card** | `Credit Card` | `[CARD_N]` | PAN format + strict **Luhn** check |
| **IBAN** | `IBAN` | `[IBAN_N]` | Country length rules + **ISO 7064 Mod 97-10** validation |
| **Spanish DNI / NIE** | `Spanish DNI/NIE` | `[DNI_NIE_N]` | Official **Mod 23** check letter validation |
| **Email** | `Email` | `[EMAIL_N]` | Syntactic email matching outside URI credentials |
| **Phone Number** | `Phone Number` | `[PHONE_N]` | International / local phone pattern validation |
| **Custom Rules** | `Custom Rule` | `[CUSTOM_SECRET_N]` | User prefix + charset (`Alnum`, `Hex`, `Base64Url`, `PrintableNoSpace`) + bounds |

Non-secret technical text such as Git SHA-256 commits, RFC 4122 UUIDs, ISO timestamps, JSON payloads, and C++ identifiers pass with zero false positives.

---

## Shortcuts, Settings & Configuration

- **`Ctrl + Alt + V`**: Sanitize sensitive text on the clipboard into `[PLACEHOLDER_N]` tags, store mappings in ephemeral RAM vault, and paste.
- **`Ctrl + Alt + R`**: Restore `[PLACEHOLDER_N]` tags in clipboard back to protected clipboard (`Win + V` & Cloud sync disabled, auto-clear timer armed).
- **System Tray (Right-click or Double-click shield)**:
  - **Settings...** (lazy WebView2 window; supports General/Timers, Custom Rules CRUD, Excluded Apps like `keepassxc.exe`, Allowlist Literals, live status sync, and opt-in **Start with Windows** via `HKCU\...\Run`).
  - **Pause / Resume Protection**, **Clear Restore Vault**, **Clear Clipboard Now**, **Exit**.
- **Configuration file:** `%LOCALAPPDATA%\ClipShield\config.json` (written atomically via temp file + `FlushFileBuffers` + `MoveFileExW`). Pass `--config <path>` to override.

---

## Quick Start & Installation

### Portable ZIP (`win-x64`)
1. Download `ClipShield-1.0.0-win-x64-portable.zip` and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/jairojimenez8342/clipshield/releases).
2. Verify SHA-256 checksum:
   ```powershell
   Get-FileHash .\ClipShield-1.0.0-win-x64-portable.zip -Algorithm SHA256
   ```
3. Extract anywhere and double-click `clipshield_daemon.exe` (no VC++ Redistributable required; runs without any console window), or install per-user (Start Menu shortcut, Uninstall entry, zero UAC) via:
   ```powershell
   .\install_user.ps1
   ```
   To uninstall cleanly later (preserving `config.json` unless `-PurgeConfig` is passed):
   ```powershell
   .\uninstall_user.ps1
   ```

> **Code Signing Note (`v1.0.0`):** Prebuilt binaries in `v1.0.0` are currently **unsigned** (no Authenticode certificate yet), so Windows SmartScreen may warn on first download. Verify `SHA256SUMS.txt` and `dumpbin /IMPORTS` directly, or build locally from source below.

---

## Build from Source & Package Reproducibly

### Windows (MSVC 2022 x64)
```powershell
# Reproducible static-CRT (/MT) portable ZIP + SHA256SUMS.txt + security import gate:
.\scripts\package_release.ps1
```

Or configure manually:
```powershell
cmake -S . -B build -A x64 -DCLIPSHIELD_STATIC_CRT=ON
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

*(Note: during configure on Windows, CMake uses `-DCLIPSHIELD_WEBVIEW2_DIR=<path>` if provided or downloads the pinned `Microsoft.Web.WebView2` NuGet SDK `1.0.4370.26` verified against its exact SHA-256 checksum.)*

### Linux (`clipshield_core` & `clipshield` CLI)
```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

### CLI Usage
```powershell
.\clipshield.exe --scan "Authorization: Bearer tok_9f8a7b6c5d4e3f2a1b0c contact@acme.com"
.\clipshield.exe --sanitize "postgres://admin:s3cr3t@db.internal:5432/app"
```

---

## Feedback, Roadmap & Contributing

- **Bugs or false positives:** Open a [Bug Report](https://github.com/jairojimenez8342/clipshield/issues/new?template=bug_report.yml) (please use dummy values, never real secrets).
- **Feature requests, custom detectors & Pro/Teams ideas:** Join [GitHub Discussions](https://github.com/jairojimenez8342/clipshield/discussions).
- **Security vulnerabilities:** Report privately via [GitHub Security Advisories](https://github.com/jairojimenez8342/clipshield/security/advisories/new).
- **WinGet status:** Initial `v1.0.0` submission is tracked in [microsoft/winget-pkgs#491863](https://github.com/microsoft/winget-pkgs/pull/491863).

---

## License

Licensed under the [Apache License 2.0](LICENSE). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and [SECURITY.md](SECURITY.md).
