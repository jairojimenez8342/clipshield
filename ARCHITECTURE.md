# ClipShield — Architecture & Non-Negotiable Engineering Rules

This document defines the mandatory technical rules for **ClipShield**. No new feature, refactor, or pull request may bypass these constraints.

---

## 1. Strict Module & Directory Separation

The repository must maintain hard boundaries between the core logic engine and operating-system layers:

```text
clipshield/
├── CMakeLists.txt
├── ARCHITECTURE.md
├── RULES.md
├── README.md
├── .github/workflows/       # Reproducible CI on every push/PR
├── core/                    # Static library clipshield_core (PURE C++20)
│   ├── include/clipshield/  # Public engine headers
│   └── src/                 # Validators, entropy, scanner, sanitizer, secure wipe
├── cli/                     # Portable CLI executable (links core/)
├── daemon/                  # Native Windows 11 tray/service (Win32 API, links core/)
├── ui/                      # HTML/CSS/JS interface hosted in WebView2 (talks to daemon/)
└── tests/                   # Unit tests, negative corpus, and benchmark (< 5 ms)
```

### Hard Dependency Rules
* **`core/` is STRICTLY FORBIDDEN from including `<windows.h>` or any Win32/GUI API.** Standard C++20 only.
* **`tests/` links directly against `clipshield_core`**, allowing the entire accuracy and latency suite to execute in milliseconds locally and in CI without a graphical environment.
* All builds must compile cleanly with **`/W4 /WX /utf-8`** (MSVC) and **`-Wall -Wextra -Wpedantic -Werror`** (GCC/Clang).

---

## 2. Detection Accuracy (Zero False Positives)

Users will uninstall the tool if it corrupts source code, hashes, or normal prose during copy/paste. **Precision takes absolute priority over recall.**

1. **No aggressive generic regexes** for phone numbers, arbitrary numeric IDs, or unanchored tokens that collide with Git commit hashes, UUIDs, timestamps, or source code.
2. **Mandatory verification layers:**
   * **Known prefixes & clean token boundaries:** `sk-proj-`, `sk-ant-`, `sk_live_`, `ghp_`, `github_pat_`, `AKIA`, `AIza`, `Authorization: Bearer `, PEM/OpenSSH private key headers.
   * **Deterministic mathematical validators:** Luhn for payment cards, ISO 13616 Mod-97 for IBANs, official control letter for Spanish DNI/NIE, 3-segment base64url structure for JWTs.
   * **Shannon entropy:** applied only in constrained sensitive contexts (never over raw unstructured prose).
   * **Explicit context (`.env` / configs):** require strict `KEY=value` assignment where the key name indicates sensitivity (`SECRET`, `TOKEN`, `PASSWORD`, `API_KEY`, `PRIVATE_KEY`, etc.) and the value passes length, placeholder, and entropy checks.
3. **Mandatory test coverage in `tests/`:**
   * **Fixed negative corpus:** SHA-1 (40 hex) and SHA-256 (64 hex) hashes, UUIDs v4, normal JSON payloads, C++ code snippets, Unix/ISO timestamps, and benign `.env` entries. **None may trigger false positives.**
   * **Latency budget (Benchmark):** scanning + sanitizing a typical clipboard payload must execute in **< 5 ms** (enforced in `tests/`).
   * **Input size cap:** `core/` enforces a configurable maximum input size (default **2 MB**) in `O(1)` before scanning.

---

## 3. Native Windows 11 Daemon Rules (`daemon/`)

### 3.1 Keyboard Shortcuts (Frictionless UX)
* **NEVER hijack `Ctrl + Shift + V`** (used natively by browsers, VS Code, Slack, and Discord for "Paste without formatting").
* Default global hotkey must be free and user-configurable (e.g., **`Ctrl + Alt + V`**).

### 3.2 Fast Input Filtering (Zero Clipboard Freezes)
Upon receiving `WM_CLIPBOARDUPDATE` (via `AddClipboardFormatListener`):
1. Check **`IsClipboardFormatAvailable(CF_UNICODETEXT)`** first. If Unicode text is absent (images, file drops, audio), **return immediately without opening or locking the clipboard**.
2. Check text byte length: ignore payloads exceeding **2 MB** so large copies never stall the user's clipboard.

### 3.3 Infinite Loop Guard
* Whenever ClipShield modifies or clears the clipboard, Windows emits `WM_CLIPBOARDUPDATE` again.
* Mandatory loop guard using **`GetClipboardSequenceNumber()`** (recording the sequence number created by our own write) and/or an internal write flag to ignore self-triggered updates.

### 3.4 Strict RAM & Session Protection
* The temporary restoration map (`[API_KEY_1] -> original value`) lives **exclusively in RAM** (never written in plaintext to disk).
* Sensitive buffers in RAM must be scrubbed via `SecureZeroMemory` / portable `SecureWipe` before deallocation or overwrite.
* **Inactivity expiration:** automatically wipe the restoration map after **X configurable minutes of inactivity**.
* **Immediate lock-screen wipe:** subscribe via `WTSRegisterSessionNotification` to **`WM_WTSSESSION_CHANGE`** and immediately scrub all secrets on `WTS_SESSION_LOCK`, `WTS_SESSION_LOGOFF`, or equivalent session change events.
* When secrets are detected on the clipboard, apply standard Windows clipboard hints to suppress local history (`CanIncludeInClipboardHistory = 0`) and cloud sync (`CanUploadToCloudClipboard = 0`).

---

## 4. Security, Trust & SmartScreen / AV Mitigation

An unsigned binary installing clipboard listeners (`AddClipboardFormatListener`) and global hotkeys (`RegisterHotKey`) resembles clipper malware heuristically. To earn developer trust and avoid false-positive AV flags:

1. **Zero networking code in the project:** Never link or invoke WinHTTP, WinINet, Winsock, `curl`, or telemetry. ClipShield must be provably 100% offline.
2. **100% Open-Source core & reproducible CI builds:** `core/`, `cli/`, and `daemon/` build reproducibly in GitHub Actions with published SHA-256 checksums.
3. **Signed distribution at age 18:** Prioritize **MSIX packaging via the Microsoft Store** (Microsoft handles package signing and eliminates SmartScreen download warnings).

---

## 5. Product Scope Discipline
* **Second product frozen:** No second product repository or code may be started until ClipShield is stable, free of critical bugs, and generating real sales.
