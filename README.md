# ClipShield

Local-first Windows 11 privacy & secret guard for your clipboard. Detects API keys, SSH/PEM private keys, Bearer tokens, JWTs, URI credentials, sensitive `.env` secrets, IBANs, credit cards, Spanish DNI/NIEs, and emails **100% offline**, and rewrites text with deterministic reversible placeholders (`[API_KEY_1]`, `[EMAIL_1]`) before you paste into AI tools or chats.

## Strict Modular Architecture
See [ARCHITECTURE.md](ARCHITECTURE.md) for all non-negotiable engineering rules.

- `core/` — Pure C++20 static library (`clipshield_core`) with **zero `<windows.h>` / Win32 dependencies**
- `cli/` — Portable CLI binary (`clipshield`) for scanning/sanitizing text or stdin
- `daemon/` — *(Mission 2)* Native Windows 11 clipboard listener (`AddClipboardFormatListener`, `Ctrl+Alt+V`, `SecureZeroMemory`, zero networking code)
- `ui/` — *(Mission 3)* WebView2 HTML/CSS/JS local dashboard
- `tests/` — Unit tests, false-positive negative suite (Git hashes, UUIDs, JSON, C++), and `< 5 ms` benchmark

## Build & Run Tests (Windows / MSVC)

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

## Quick CLI Usage

```powershell
# Scan text for sensitive items
.\build\Release\clipshield.exe --scan "Authorization: Bearer tok_9f8a7b6c5d4e3f2a1b0c contact@acme.com"

# Anonymize text for safe AI pasting
.\build\Release\clipshield.exe --sanitize "Connect to postgres://admin:s3cr3t@db.internal:5432/app"
```
