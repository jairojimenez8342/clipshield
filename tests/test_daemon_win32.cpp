#include "clipboard_daemon.hpp"
#include "clipshield/detector.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>

namespace {

int g_failures = 0;

void Expect(bool condition, const char* label) {
    if (!condition) {
        std::cerr << "[FAIL] " << label << "\n";
        ++g_failures;
    }
}

void TestUniqueHGlobalAndGlobalLockGuard() {
    using namespace clipshield::daemon;

    UniqueHGlobal empty_handle;
    Expect(!empty_handle, "Default UniqueHGlobal is empty");
    {
        GlobalLockGuard empty_lock(empty_handle.Get());
        Expect(empty_lock.Data() == nullptr, "GlobalLockGuard on null returns nullptr");
    }

    UniqueHGlobal mem(::GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, sizeof(DWORD)));
    Expect(static_cast<bool>(mem), "GlobalAlloc allocates valid handle");
    {
        GlobalLockGuard lock(mem.Get());
        Expect(lock.Data() != nullptr, "GlobalLockGuard locks valid handle");
        Expect(lock.ByteSize() >= sizeof(DWORD), "GlobalSize reports at least sizeof(DWORD)");
        if (lock.Data() != nullptr) {
            *static_cast<DWORD*>(lock.Data()) = 0x12345678U;
        }
    } // GlobalUnlock occurs here before any ownership transfer.

    {
        GlobalLockGuard relock(mem.Get());
        Expect(relock.Data() != nullptr, "Handle remains valid and unlockable");
        if (relock.Data() != nullptr) {
            Expect(*static_cast<const DWORD*>(relock.Data()) == 0x12345678U, "Written DWORD persisted");
        }
    }

    HGLOBAL raw = mem.Release();
    Expect(!mem && raw != nullptr, "Release transfers ownership cleanly");
    if (raw != nullptr) {
        ::GlobalFree(raw);
    }
}

void TestScopedWStringWipe() {
    using namespace clipshield::daemon;

    std::wstring secret = std::wstring(L"sk") + L"_live_secret_utf16_payload";
    {
        ScopedWStringWipe guard(secret);
        Expect(!secret.empty(), "Buffer stays populated inside scope");
    }
    Expect(secret.empty(), "ScopedWStringWipe clears wstring on exit");

    std::wstring buf = L"SensitiveWideText";
    SecureZeroWString(buf);
    Expect(buf.empty(), "SecureZeroWString clears active buffer");
}

void TestUtf16Utf8Conversions() {
    using namespace clipshield::daemon;

    // Positive: ASCII and UTF-8 Spanish accents.
    const std::string utf8_in = "M\xC3\x93VIL: 612 345 678";
    std::wstring w_out;
    Expect(Utf8ToUtf16(utf8_in, w_out), "Utf8ToUtf16 converts accented UTF-8");
    Expect(!w_out.empty(), "Converted UTF-16 is non-empty");

    std::string utf8_roundtrip;
    Expect(
        Utf16BufferToUtf8(w_out.c_str(), w_out.size() + 1, utf8_roundtrip),
        "Utf16BufferToUtf8 converts bounded NUL-terminated buffer");
    Expect(utf8_roundtrip == utf8_in, "UTF-16 <-> UTF-8 round-trip exact");

    // Positive: empty NUL-terminated buffer.
    const wchar_t empty_w[] = L"";
    Expect(Utf16BufferToUtf8(empty_w, 1, utf8_roundtrip), "Empty NUL-terminated UTF-16 succeeds");
    Expect(utf8_roundtrip.empty(), "Empty UTF-16 produces empty UTF-8");

    // Negative / trap cases: null, zero max_wchars, missing NUL terminator inside bounds.
    Expect(!Utf16BufferToUtf8(nullptr, 10, utf8_roundtrip), "Null UTF-16 pointer rejected");
    Expect(!Utf16BufferToUtf8(empty_w, 0, utf8_roundtrip), "Zero max_wchars rejected");

    const wchar_t unterminated[4] = {L'A', L'B', L'C', L'D'};
    Expect(
        !Utf16BufferToUtf8(unterminated, 4, utf8_roundtrip),
        "Unterminated UTF-16 buffer within max_wchars must fail without overreading");
}

void TestDaemonPolicyStateMachine() {
    using namespace clipshield::daemon;

    DaemonPolicyState policy;
    Expect(!policy.ProtectedSequence().has_value(), "Initially no protected sequence");

    // Positive: protected write suppresses self-triggered WM_CLIPBOARDUPDATE loop.
    policy.OnProtectedWrite(100);
    Expect(policy.ShouldIgnoreSequence(100), "Protected sequence ignored to prevent infinite loop");
    Expect(policy.ShouldClearOnTimer(100), "Timer clears matching protected sequence");
    Expect(
        policy.ShouldClearOnSessionEvent(WTS_SESSION_LOCK, 100),
        "WTS_SESSION_LOCK wipes matching protected sequence");
    Expect(
        policy.ShouldClearOnSessionEvent(WTS_CONSOLE_DISCONNECT, 100),
        "WTS_CONSOLE_DISCONNECT wipes matching protected sequence");
    Expect(
        policy.ShouldClearOnSessionEvent(WTS_REMOTE_DISCONNECT, 100),
        "WTS_REMOTE_DISCONNECT wipes matching protected sequence");

    // Positive: cleared by daemon records post-clear seq to ignore self EmptyClipboard event.
    policy.OnClearedByDaemon(101);
    Expect(!policy.ProtectedSequence().has_value(), "Protected sequence cleared after wipe");
    Expect(policy.ShouldIgnoreSequence(101), "Post-clear sequence ignored to avoid self-loop");
    Expect(!policy.ShouldClearOnTimer(101), "Timer does not re-clear post-clear sequence");

    // Negative / trap cases: user copies newer item (seq=105), non-lock event, size > 2 MB.
    policy.OnProtectedWrite(104);
    Expect(!policy.ShouldIgnoreSequence(105), "External new sequence 105 is NOT ignored");
    Expect(!policy.ShouldClearOnTimer(105), "Old timer must NOT wipe newer user clipboard 105");
    Expect(!policy.ShouldClearOnSessionEvent(WTS_SESSION_LOCK, 105), "Lock must NOT wipe newer seq 105");
    Expect(!policy.ShouldClearOnSessionEvent(WTS_SESSION_UNLOCK, 104), "Session unlock must NOT wipe");

    Expect(policy.ShouldIgnoreByteSize(0), "Zero byte clipboard rejected");
    Expect(!policy.ShouldIgnoreByteSize(clipshield::kDefaultMaxInputBytes), "Exact 2 MB allowed");
    Expect(policy.ShouldIgnoreByteSize(clipshield::kDefaultMaxInputBytes + 1), "Over 2 MB rejected");
}

void TestAntiLoopPostCloseSynthesisAndOwnership() {
    using namespace clipshield::daemon;

    DaemonPolicyState policy;

    // 1. Positive: post-CloseClipboard synthesized seq (e.g., 107687 -> 107690) is ignored
    //    and remains aligned with timer and session-lock TOCTOU checks.
    policy.OnProtectedWrite(107690);
    Expect(policy.HasActiveProtection(), "Active protection set on OnProtectedWrite");
    Expect(policy.ShouldIgnoreSequence(107690), "Post-CloseClipboard seq ignored cleanly");
    Expect(policy.ShouldClearOnTimer(107690), "Timer TOCTOU matches post-CloseClipboard seq");
    Expect(
        policy.ShouldClearOnSessionEvent(WTS_SESSION_LOCK, 107690),
        "Session lock matches post-CloseClipboard seq");

    // 2. Positive: delayed owned update while still owner absorbs bump without dropping protection.
    Expect(policy.HandleOwnedUpdate(true, 107693), "Owned update absorbed when protection is active");
    Expect(policy.ProtectedSequence() == DWORD{107693}, "Protected seq updated to 107693");
    Expect(policy.ShouldIgnoreSequence(107693), "Updated owned seq also ignored");
    Expect(policy.ShouldClearOnTimer(107693), "Timer tracks updated owned seq");

    // 3. Positive: external already-suppressed secret (e.g., Bitwarden) adopts seq and ignores duplicates.
    policy.OnExternalProtectedObserved(108000);
    Expect(policy.HasActiveProtection(), "External suppressed secret activates protection");
    Expect(policy.ProtectedSequence() == DWORD{108000}, "External protected seq recorded");
    Expect(policy.ShouldIgnoreSequence(108000), "Duplicate event for adopted seq ignored");
    Expect(policy.ShouldClearOnTimer(108000), "Timer clears adopted seq if unchanged");

    // 4. Negative traps: non-owner update must not be absorbed; external change invalidates timer.
    Expect(!policy.HandleOwnedUpdate(false, 108005), "Non-owner update must NOT be absorbed");
    Expect(policy.ProtectedSequence() == DWORD{108000}, "Failed HandleOwnedUpdate does not mutate state");
    Expect(!policy.ShouldClearOnTimer(108005), "Timer must NOT clear newer external seq 108005");

    // 5. Negative trap post-clear: after EmptyClipboard(), HWND may still be owner,
    //    but HasActiveProtection() is false so HandleOwnedUpdate(true, ...) MUST return false.
    policy.OnClearedByDaemon(107700);
    Expect(!policy.HasActiveProtection(), "HasActiveProtection false after OnClearedByDaemon");
    Expect(policy.ShouldIgnoreSequence(107700), "Exact post-clear seq 107700 is ignored");
    Expect(!policy.HandleOwnedUpdate(true, 107701), "Owned update after clear must NOT be absorbed");
    Expect(!policy.ShouldIgnoreSequence(107701), "Subsequent seq 107701 after clear is NOT ignored");

    // 6. Negative: OnCleanClipboard clears both protected_seq_ and ignored_seq_.
    policy.OnExternalProtectedObserved(109000);
    policy.OnCleanClipboard();
    Expect(!policy.HasActiveProtection(), "OnCleanClipboard clears active protection");
    Expect(!policy.ShouldIgnoreSequence(109000), "OnCleanClipboard clears ignored sequence");
}

void TestParseDaemonArgsValidation() {
    using namespace clipshield::daemon;

    DaemonConfig cfg;
    bool help = false;
    std::string err;

    // Positive: --clear-seconds 0 disables timer; --clear-seconds 5 --verbose accepted.
    {
        char arg0[] = "clipshield_daemon";
        char arg1[] = "--clear-seconds";
        char arg2[] = "0";
        std::array<char*, 3> argv = {arg0, arg1, arg2};
        Expect(ParseDaemonArgs(3, argv.data(), cfg, help, err), "clear-seconds 0 is valid");
        Expect(cfg.clear_after_seconds == 0 && !help, "clear-seconds 0 sets 0 cleanly");
    }
    {
        char arg0[] = "clipshield_daemon";
        char arg1[] = "--clear-seconds";
        char arg2[] = "5";
        char arg3[] = "--verbose";
        std::array<char*, 4> argv = {arg0, arg1, arg2, arg3};
        Expect(ParseDaemonArgs(4, argv.data(), cfg, help, err), "clear-seconds 5 + verbose valid");
        Expect(cfg.clear_after_seconds == 5 && cfg.verbose, "Parsed 5s and verbose=true");
    }

    // Negative / trap cases: non-numeric, negative, > 86400, missing value, unknown flag.
    {
        char arg0[] = "clipshield_daemon";
        char arg1[] = "--clear-seconds";
        char arg2[] = "abc";
        std::array<char*, 3> argv = {arg0, arg1, arg2};
        Expect(!ParseDaemonArgs(3, argv.data(), cfg, help, err), "Non-numeric clear-seconds rejected");
    }
    {
        char arg0[] = "clipshield_daemon";
        char arg1[] = "--clear-seconds";
        char arg2[] = "-5";
        std::array<char*, 3> argv = {arg0, arg1, arg2};
        Expect(!ParseDaemonArgs(3, argv.data(), cfg, help, err), "Negative clear-seconds rejected");
    }
    {
        char arg0[] = "clipshield_daemon";
        char arg1[] = "--clear-seconds";
        char arg2[] = "86401";
        std::array<char*, 3> argv = {arg0, arg1, arg2};
        Expect(!ParseDaemonArgs(3, argv.data(), cfg, help, err), "Overflow >86400 clear-seconds rejected");
    }
    {
        char arg0[] = "clipshield_daemon";
        char arg1[] = "--bogus";
        std::array<char*, 2> argv = {arg0, arg1};
        Expect(!ParseDaemonArgs(2, argv.data(), cfg, help, err), "Unknown CLI flag rejected");
    }
}

} // namespace

int main() {
    TestUniqueHGlobalAndGlobalLockGuard();
    TestScopedWStringWipe();
    TestUtf16Utf8Conversions();
    TestDaemonPolicyStateMachine();
    TestAntiLoopPostCloseSynthesisAndOwnership();
    TestParseDaemonArgsValidation();

    if (g_failures == 0) {
        std::cout << "All ClipShield daemon unit tests passed.\n";
        return EXIT_SUCCESS;
    }
    std::cerr << g_failures << " test(s) failed.\n";
    return EXIT_FAILURE;
}
