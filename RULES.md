# ClipShield — Engineering Rules & Workflow Protocol

All contributors and coding agents working on ClipShield must strictly follow these engineering standards.

---

## 1. Mandatory 4-Phase Workflow

No production file may be modified without an approved plan (`APROBADO`):

1. **Phase 1 — Plan (Read-Only):** List exact files to create/modify, public `.hpp` signatures, false-positive/memory safeguards, and critical edge cases. Wait for explicit approval.
2. **Phase 2 — Atomic Implementation:** Apply only the approved scoped changes. Every new public feature must include at least **2 positive tests** and **2 negative (trap) tests** in `tests/`.
3. **Phase 3 — Local Verification:** Build cleanly with strict warnings (`/W4 /WX` on MSVC, `-Wall -Wextra -Wpedantic -Werror` on GCC/Clang) and pass the full `ctest` suite.
4. **Phase 4 — Audit Report:** Report touched files, concise technical summary, exact build/test counts and timings, and any open risks or technical debt.

---

## 2. Non-Negotiable C++20 & Win32 Rules

1. **Strict Module Boundaries:** `core/` (`clipshield_core`) is pure standard C++20 and must NEVER include `<windows.h>` or Win32 APIs.
2. **Zero Networking:** Never link or use `WinHTTP`, `WinINet`, `Winsock`, `curl`, or any network/telemetry code.
3. **Anti Over-Engineering:** Prefer plain structs, free functions, `std::string_view`, and `std::span` over unnecessary abstract class hierarchies or Factory patterns.
4. **Memory Safety & Mandatory RAII:**
   * No manual `new` / `delete`.
   * Every Win32 resource (`OpenClipboard`/`CloseClipboard`, `GlobalLock`/`GlobalUnlock`, `HANDLE`, `HGLOBAL`) must be managed by an RAII wrapper.
   * No empty `catch (...) {}` blocks. Always inspect Win32 errors (`GetLastError()`).
   * All in-memory secret buffers and restoration maps must be securely zeroed (`SecureWipe` / `SecureZeroMemory`) on `Clear()`, destruction, inactivity timeout, and `WM_WTSSESSION_CHANGE`.
5. **Performance & Precision:**
   * Avoid complex `std::regex` prone to catastrophic backtracking; prefer linear deterministic scanning, known prefixes, mathematical validators, context, and Shannon entropy.
   * Target analysis latency in `core/`: **< 5 ms** on typical payloads.
   * Enforce a **2 MB** max payload limit before scanning.
6. **Windows 11 Coexistence:**
   * Never hijack `Ctrl + Shift + V`. Default global hotkey must be free and configurable (e.g. `Ctrl + Alt + V`).
   * Use `GetClipboardSequenceNumber()` loop protection when modifying the clipboard.
7. **Language Standard:** All source code, comments, commit messages, tests, and technical documentation (`README.md`, `ARCHITECTURE.md`, `RULES.md`) must be written in **English**.

---

## 3. Anti-Loop Debugging Rule

If a compile error, crash, or test failure is not resolved after **2 attempts**, **STOP immediately**:
1. Do not apply blind patches.
2. State the hypothesis and why it failed.
3. Propose a minimal isolated test reproducing the failure and explain the root cause in <= 3 lines before touching production code.
