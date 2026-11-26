# ClipShield Windows 11 Daemon (Mission 2)

Native Win32 background agent (`clipshield_daemon`).

## Mandatory Rules (see `../ARCHITECTURE.md`)
- Event-driven clipboard listener via `AddClipboardFormatListener` (no polling loop)
- Fast filter first: `IsClipboardFormatAvailable(CF_UNICODETEXT)` and ignore payloads > 2 MB, images, or files
- Loop prevention via `GetClipboardSequenceNumber()` / internal write guard
- Configurable global hotkey defaulting to `Ctrl + Alt + V` (never hijack `Ctrl + Shift + V`)
- In-memory restore map wiped with `SecureZeroMemory` on inactivity timeout and immediately on `WM_WTSSESSION_CHANGE` (`WTS_SESSION_LOCK` / logoff)
- **Zero networking code**: no WinHTTP, WinINet, or Winsock dependencies
