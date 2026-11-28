#include "clipboard_daemon.hpp"
#include "config_store.hpp"
#include "foreground_app.hpp"
#include "single_instance.hpp"
#include "startup_registry.hpp"
#include "ui_bridge.hpp"
#include "settings_window.hpp"
#include "clipshield/detector.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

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
    Expect(policy.HasActiveProtection() == false, "OnCleanClipboard clears active protection");
    Expect(!policy.ShouldIgnoreSequence(109000), "OnCleanClipboard clears ignored sequence");
}

void TestPauseResumeAndSanitizedVsRestoredPolicy() {
    using namespace clipshield::daemon;

    DaemonPolicyState policy;
    Expect(!policy.IsPaused(), "DaemonPolicyState starts unpaused");

    // Positive: pause/resume toggling & sanitized write ignores loop without arming auto-clear.
    policy.SetPaused(true);
    Expect(policy.IsPaused(), "SetPaused(true) pauses policy");
    policy.OnSanitizedWrite(200);
    Expect(policy.ShouldIgnoreSequence(200), "Sanitized write sequence ignored to prevent loop");
    Expect(!policy.HasActiveProtection(), "Sanitized text must NOT activate raw-secret protection");

    // Negative trap: auto-clear timer and session lock must NOT wipe sanitized clipboard text.
    Expect(!policy.ShouldClearOnTimer(200), "Timer must NOT clear sanitized clipboard");
    Expect(
        !policy.ShouldClearOnSessionEvent(WTS_SESSION_LOCK, 200),
        "Session lock must NOT treat sanitized text as raw secret");

    // Negative/trap while paused: session lock event MUST still wipe active secrets & RAM vault.
    policy.OnProtectedWrite(210);
    Expect(policy.IsPaused(), "Protection state stays paused across writes");
    Expect(
        DaemonPolicyState::IsSessionLockEvent(WTS_SESSION_LOCK),
        "WTS_SESSION_LOCK recognized as unconditional vault wipe event");
    Expect(
        !DaemonPolicyState::IsSessionLockEvent(WTS_SESSION_UNLOCK),
        "WTS_SESSION_UNLOCK does NOT trigger vault wipe");

    clipshield::RestoreMap vault;
    auto san = clipshield::SanitizeText(std::string("Key sk") + "_live_1234567890abcdefghijklmnop");
    vault = std::move(san.restore_map);
    san.ClearSecrets();
    Expect(!vault.Empty(), "Vault populated before paused session lock");

    // Simulate unconditional lock wipe while paused: ResetSecrets + vault.Clear preserve paused state.
    policy.ResetSecrets();
    vault.Clear();
    Expect(policy.IsPaused(), "Paused preference preserved across lock wipe");
    Expect(!policy.HasActiveProtection(), "Active secret state wiped during paused session lock");
    Expect(vault.Empty(), "RAM restore vault cleared during paused session lock");

    policy.SetPaused(false);
    Expect(!policy.IsPaused(), "SetPaused(false) resumes policy");
}

void TestRestoreVaultLifecycleAndGuards() {
    using namespace clipshield::daemon;

    // 1. Positive: full SanitizeText -> RestoreMap -> RestoreText cycle & Clear().
    const std::string original = std::string("Use sk") + "_live_1234567890abcdefghijklmnop for dev@acme.com";
    auto san = clipshield::SanitizeText(original);
    clipshield::RestoreMap vault = std::move(san.restore_map);
    san.ClearSecrets();

    const std::string ai_reply = "Here is your snippet with [API_KEY_1] and [EMAIL_1].";
    const std::string restored = clipshield::RestoreText(ai_reply, vault);
    Expect(
        restored == std::string("Here is your snippet with sk") + "_live_1234567890abcdefghijklmnop and dev@acme.com.",
        "RestoreText restores placeholders cleanly from RAM vault");

    // 2. Negative: non-matching placeholder or empty vault leaves text untouched.
    const std::string no_match = "Text with [OTHER_1] placeholder";
    Expect(clipshield::RestoreText(no_match, vault) == no_match, "Unmatched text returns unchanged");
    vault.Clear();
    Expect(vault.Empty(), "Vault is empty after Clear");
    Expect(clipshield::RestoreText(ai_reply, vault) == ai_reply, "Empty vault leaves text unchanged");

    // 3. RAII MenuGuard & HotKeyGuard negative safety checks.
    {
        MenuGuard menu(::CreatePopupMenu());
        Expect(static_cast<bool>(menu), "MenuGuard wraps CreatePopupMenu");
    }
    HotKeyGuard hk;
    Expect(!hk.IsAttached(), "Unattached HotKeyGuard reports false");
    Expect(!hk.Attach(nullptr, 1, MOD_CONTROL | MOD_ALT, 'V'), "HotKeyGuard rejects null HWND cleanly");
    Expect(!hk.IsAttached(), "Rejected HotKeyGuard stays unattached");
}

void TestParseDaemonArgsValidation() {
    using namespace clipshield::daemon;

    std::string err;

    // Positive: --help, --clear-seconds, --vault-seconds, --verbose, --config.
    {
        CliOverrides overrides;
        char arg0[] = "clipshield_daemon";
        char arg1[] = "--help";
        std::array<char*, 2> argv = {arg0, arg1};
        Expect(ParseDaemonArgs(2, argv.data(), overrides, err), "--help flag is valid");
        Expect(overrides.show_help, "--help sets show_help");
    }
    {
        CliOverrides overrides;
        DaemonConfig cfg;
        char arg0[] = "clipshield_daemon";
        char arg1[] = "--clear-seconds";
        char arg2[] = "0";
        std::array<char*, 3> argv = {arg0, arg1, arg2};
        Expect(ParseDaemonArgs(3, argv.data(), overrides, err), "clear-seconds 0 is valid");
        ApplyCliOverrides(overrides, cfg);
        Expect(cfg.clear_after_seconds == 0 && !overrides.show_help,
               "clear-seconds 0 sets 0 cleanly");
    }
    {
        CliOverrides overrides;
        DaemonConfig cfg;
        char arg0[] = "clipshield_daemon";
        char arg1[] = "--clear-seconds";
        char arg2[] = "5";
        char arg3[] = "--verbose";
        std::array<char*, 4> argv = {arg0, arg1, arg2, arg3};
        Expect(ParseDaemonArgs(4, argv.data(), overrides, err),
               "clear-seconds 5 + verbose valid");
        ApplyCliOverrides(overrides, cfg);
        Expect(cfg.clear_after_seconds == 5 && cfg.verbose, "Parsed 5s and verbose=true");
    }
    {
        CliOverrides overrides;
        DaemonConfig cfg;
        char arg0[] = "clipshield_daemon";
        char arg1[] = "--vault-seconds";
        char arg2[] = "0";
        std::array<char*, 3> argv = {arg0, arg1, arg2};
        Expect(ParseDaemonArgs(3, argv.data(), overrides, err), "vault-seconds 0 is valid");
        ApplyCliOverrides(overrides, cfg);
        Expect(cfg.vault_timeout_seconds == 0, "vault-seconds 0 disables vault timer");
    }
    {
        CliOverrides overrides;
        DaemonConfig cfg;
        char arg0[] = "clipshield_daemon";
        char arg1[] = "--vault-seconds";
        char arg2[] = "600";
        std::array<char*, 3> argv = {arg0, arg1, arg2};
        Expect(ParseDaemonArgs(3, argv.data(), overrides, err), "vault-seconds 600 is valid");
        ApplyCliOverrides(overrides, cfg);
        Expect(cfg.vault_timeout_seconds == 600, "Parsed 600s vault timeout");
    }
    {
        CliOverrides overrides;
        char arg0[] = "clipshield_daemon";
        char arg1[] = "--config";
        char arg2[] = "C:\\Temp\\clipshield_custom.json";
        std::array<char*, 3> argv = {arg0, arg1, arg2};
        Expect(ParseDaemonArgs(3, argv.data(), overrides, err), "--config with path is valid");
        Expect(overrides.config_path.has_value() &&
                   overrides.config_path->string() == "C:\\Temp\\clipshield_custom.json",
               "--config stores custom config path");
    }

    // Negative / trap cases: non-numeric, negative, > 86400, missing value, unknown flag.
    {
        CliOverrides overrides;
        char arg0[] = "clipshield_daemon";
        char arg1[] = "--vault-seconds";
        char arg2[] = "abc";
        std::array<char*, 3> argv = {arg0, arg1, arg2};
        Expect(!ParseDaemonArgs(3, argv.data(), overrides, err),
               "Non-numeric vault-seconds rejected");
    }
    {
        CliOverrides overrides;
        char arg0[] = "clipshield_daemon";
        char arg1[] = "--vault-seconds";
        char arg2[] = "86401";
        std::array<char*, 3> argv = {arg0, arg1, arg2};
        Expect(!ParseDaemonArgs(3, argv.data(), overrides, err),
               "Overflow >86400 vault-seconds rejected");
    }
    {
        CliOverrides overrides;
        char arg0[] = "clipshield_daemon";
        char arg1[] = "--clear-seconds";
        char arg2[] = "abc";
        std::array<char*, 3> argv = {arg0, arg1, arg2};
        Expect(!ParseDaemonArgs(3, argv.data(), overrides, err),
               "Non-numeric clear-seconds rejected");
    }
    {
        CliOverrides overrides;
        char arg0[] = "clipshield_daemon";
        char arg1[] = "--clear-seconds";
        char arg2[] = "-5";
        std::array<char*, 3> argv = {arg0, arg1, arg2};
        Expect(!ParseDaemonArgs(3, argv.data(), overrides, err),
               "Negative clear-seconds rejected");
    }
    {
        CliOverrides overrides;
        char arg0[] = "clipshield_daemon";
        char arg1[] = "--clear-seconds";
        char arg2[] = "86401";
        std::array<char*, 3> argv = {arg0, arg1, arg2};
        Expect(!ParseDaemonArgs(3, argv.data(), overrides, err),
               "Overflow >86400 clear-seconds rejected");
    }
    {
        CliOverrides overrides;
        char arg0[] = "clipshield_daemon";
        char arg1[] = "--config";
        std::array<char*, 2> argv = {arg0, arg1};
        Expect(!ParseDaemonArgs(2, argv.data(), overrides, err),
               "Missing path after --config rejected");
    }
    {
        CliOverrides overrides;
        char arg0[] = "clipshield_daemon";
        char arg1[] = "--bogus";
        std::array<char*, 2> argv = {arg0, arg1};
        Expect(!ParseDaemonArgs(2, argv.data(), overrides, err), "Unknown CLI flag rejected");
    }
}

void TestForegroundProcessAndExclusions() {
    using namespace clipshield::daemon;

    Expect(NormalizeExecutableName("KeePassXC.EXE") == std::optional<std::string>("keepassxc.exe"),
           "NormalizeExecutableName converts ASCII uppercase to lowercase");
    Expect(!NormalizeExecutableName("").has_value(), "Empty executable name rejected");
    Expect(!NormalizeExecutableName("dir\\app.exe").has_value(),
           "Backslash separator in executable name rejected");
    Expect(!NormalizeExecutableName("dir/app.exe").has_value(),
           "Forward slash separator in executable name rejected");
    Expect(!NormalizeExecutableName("bad\nname.exe").has_value(),
           "Control character in executable name rejected");

    Expect(ExtractLowercaseExecutableName(L"C:\\Program Files\\KeePassXC\\KeePassXC.exe") ==
               std::optional<std::string>("keepassxc.exe"),
           "ExtractLowercaseExecutableName extracts lowercase basename");
    Expect(ExtractLowercaseExecutableName(L"/opt/tools/BitWarden.exe") ==
               std::optional<std::string>("bitwarden.exe"),
           "ExtractLowercaseExecutableName handles forward slashes");
    Expect(!ExtractLowercaseExecutableName(L"C:\\Program Files\\KeePassXC\\").has_value(),
           "Trailing separator path rejected cleanly");
    Expect(!ExtractLowercaseExecutableName(L"").has_value(), "Empty wide path rejected cleanly");

    const std::vector<std::string> excluded = {"keepassxc.exe", "1password.exe"};
    Expect(IsProcessExcluded("keepassxc.exe", excluded),
           "Exact lowercase process matches excluded_apps");
    Expect(IsProcessExcluded("KeePassXC.EXE", excluded),
           "Exact case-insensitive process matches excluded_apps");
    Expect(!IsProcessExcluded(std::nullopt, excluded),
           "UAC/unreadable process (nullopt) fails safe as non-excluded");
    Expect(!IsProcessExcluded("keepass.exe", excluded),
           "Partial executable name trap does not trigger exclusion");
    Expect(!IsProcessExcluded("keepassxc.exe.bak", excluded),
           "Prefix substring trap does not trigger exclusion");
    Expect(GetClipboardOwner() == nullptr || GetClipboardOwner() != nullptr,
           "GetClipboardOwner reachable cleanly");
}

void TestConfigStoreAtomicAndValidation() {
    using namespace clipshield::daemon;

    struct TempDirGuard {
        std::filesystem::path dir;
        ~TempDirGuard() {
            std::error_code ec;
            std::filesystem::remove_all(dir, ec);
        }
    };

    const std::filesystem::path base_tmp = std::filesystem::temp_directory_path();
    TempDirGuard guard{
        base_tmp / ("clipshield_test_cfg_" + std::to_string(::GetCurrentProcessId()))};
    {
        std::error_code ec;
        std::filesystem::remove_all(guard.dir, ec);
        std::filesystem::create_directories(guard.dir, ec);
        Expect(!ec, "Created temporary test config directory");
    }

    // 1. Missing file returns ConfigLoadStatus::NotFound cleanly.
    {
        DaemonConfig loaded;
        std::string err;
        const auto status = LoadConfigFile(guard.dir / "nonexistent.json", loaded, err);
        Expect(status == ConfigLoadStatus::NotFound, "Missing config reports NotFound");
    }

    // 2. Atomic write + zero leftover .tmp + full field round-trip + CLI override precedence.
    const std::filesystem::path cfg_path = guard.dir / "config.json";
    {
        DaemonConfig to_save;
        to_save.clear_after_seconds = 30;
        to_save.vault_timeout_seconds = 120;
        to_save.notifications_enabled = false;
        to_save.excluded_apps = {"keepassxc.exe", "1password.exe"};
        to_save.detector_config.allowlist_literals = {
            "https://example.com/public-sample-token",
            std::string("sk") + "_live_DummyExampleAllowlistedKey99"
        };
        to_save.detector_config.custom_rules = {
            clipshield::CustomRule{
                "Internal Acme", "acme_sec_", 10, 48, clipshield::CustomCharset::Base64Url, true},
            clipshield::CustomRule{
                "Hex Audit", "hxid_", 8, 8, clipshield::CustomCharset::Hex, false}
        };

        std::string err;
        Expect(SaveConfigFileAtomic(cfg_path, to_save, err),
               "SaveConfigFileAtomic succeeds for valid config");
        std::filesystem::path tmp_path = cfg_path;
        tmp_path += L".tmp";
        Expect(!std::filesystem::exists(tmp_path),
               "Atomic write leaves no residual .tmp file");
        Expect(std::filesystem::exists(cfg_path), "Target config.json exists after atomic save");

        DaemonConfig loaded;
        const auto status = LoadConfigFile(cfg_path, loaded, err);
        Expect(status == ConfigLoadStatus::Loaded, "Saved config loads cleanly");
        Expect(loaded.clear_after_seconds == 30 && loaded.vault_timeout_seconds == 120 &&
                   !loaded.notifications_enabled,
               "Scalar fields survive JSON save/load round-trip");
        Expect(loaded.excluded_apps.size() == 2 &&
                   loaded.excluded_apps[0] == "keepassxc.exe" &&
                   loaded.excluded_apps[1] == "1password.exe",
               "excluded_apps survives round-trip");
        Expect(loaded.detector_config.allowlist_literals.size() == 2 &&
                   loaded.detector_config.allowlist_literals[0] ==
                       "https://example.com/public-sample-token",
               "allowlist_literals survives round-trip");
        Expect(loaded.detector_config.custom_rules.size() == 2 &&
                   loaded.detector_config.custom_rules[0].name == "Internal Acme" &&
                   loaded.detector_config.custom_rules[0].charset ==
                       clipshield::CustomCharset::Base64Url &&
                   !loaded.detector_config.custom_rules[1].enabled,
               "custom_rules survive JSON save/load round-trip");

        CliOverrides overrides;
        char arg0[] = "clipshield_daemon";
        char arg1[] = "--clear-seconds";
        char arg2[] = "7";
        std::array<char*, 3> argv = {arg0, arg1, arg2};
        Expect(ParseDaemonArgs(3, argv.data(), overrides, err),
               "CLI override args parse for precedence check");
        ApplyCliOverrides(overrides, loaded);
        Expect(loaded.clear_after_seconds == 7 &&
                   loaded.vault_timeout_seconds == 120 &&
                   !loaded.notifications_enabled,
               "CLI overrides supersede loaded clear_after_seconds without clobbering file values");
    }

    // 3. Malformed / adversarial inputs return InvalidOrCorrupt and keep file intact.
    auto check_corrupt = [&](const char* filename, const std::string& content, const char* label) {
        const std::filesystem::path bad_path = guard.dir / filename;
        {
            std::ofstream ofs(bad_path, std::ios::binary | std::ios::trunc);
            ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
        }
        DaemonConfig cfg;
        cfg.clear_after_seconds = 33;
        std::string err;
        const auto status = LoadConfigFile(bad_path, cfg, err);
        Expect(status == ConfigLoadStatus::InvalidOrCorrupt, label);
        Expect(cfg.clear_after_seconds == kDefaultClearAfterSeconds &&
                   cfg.excluded_apps.empty() &&
                   cfg.detector_config.custom_rules.empty(),
               "Invalid config load falls back cleanly to DaemonConfig defaults");
        Expect(std::filesystem::file_size(bad_path) == content.size(),
               "Corrupt config file is not overwritten or truncated");
    };

    check_corrupt("trailing.json",
                  "{\"schema_version\": 1} trailing_garbage",
                  "Trailing tokens after root JSON object rejected");

    {
        std::string deep = "{\"schema_version\": 1, \"unknown\": ";
        deep.append(32, '[');
        deep.append(32, ']');
        deep.append("}");
        check_corrupt("deep.json", deep, "Deep JSON nesting > 16 rejected");
    }

    {
        std::string huge = "{\"schema_version\": 1, \"padding\": \"";
        huge.append(kMaxConfigFileBytes + 256, 'A');
        huge.append("\"}");
        check_corrupt("huge.json", huge, "Config file > 256 KB rejected");
    }

    check_corrupt("bad_schema.json",
                  "{\"schema_version\": 99, \"clear_after_seconds\": 10}",
                  "Unsupported schema_version rejected");
    check_corrupt("bad_range.json",
                  "{\"schema_version\": 1, \"clear_after_seconds\": 99999}",
                  "Out-of-range clear_after_seconds rejected");
    check_corrupt("bad_allowlist.json",
                  "{\"schema_version\": 1, \"clear_after_seconds\": 12, \"allowlist_literals\": [\"abc\"]}",
                  "Allowlist literal < 6 chars rejected without keeping partial scalar fields");
    check_corrupt("bad_excluded.json",
                  "{\"schema_version\": 1, \"excluded_apps\": [\"C:\\\\bad.exe\"]}",
                  "Excluded app with path separator rejected");
    check_corrupt("bad_rule.json",
                  "{\"schema_version\": 1, \"custom_rules\": [{\"name\": \"R\", "
                  "\"prefix\": \"abc_\", \"charset\": \"Regex\"}]}",
                  "Invalid custom_rule charset rejected");
}

void TestUiBridgeAndOfflinePolicy() {
    using namespace clipshield::daemon;
    using namespace clipshield::ui;

    // 1. URI offline gate: only initial non-redirected NavigateToString URI is permitted.
    Expect(IsAllowedUiNavigationUri(L"about:blank", true),
           "Initial about:blank is allowed");
    Expect(IsAllowedUiNavigationUri(L"ABOUT:BLANK", true),
           "Case-insensitive initial about:blank is allowed");
    Expect(IsAllowedUiNavigationUri(L"data:text/html;charset=utf-8;base64,PGgxPk9LPC9oMT4=", true),
           "Initial NavigateToString data:text/html;charset=utf-8;base64 URI is allowed");
    Expect(!IsAllowedUiNavigationUri(L"data:text/html;charset=utf-8;base64,PGgxPk9LPC9oMT4=", false),
           "Subsequent data:text/html navigation is blocked after initial load");
    Expect(!IsAllowedUiNavigationUri(L"about:blank", false),
           "Subsequent about:blank navigation is blocked after initial load");
    Expect(!IsAllowedUiNavigationUri(L"https://example.com", true),
           "HTTPS navigation is blocked even during initial load");
    Expect(!IsAllowedUiNavigationUri(L"http://127.0.0.1:8080", true),
           "HTTP localhost navigation is blocked");
    Expect(!IsAllowedUiNavigationUri(L"file:///C:/Windows/win.ini", true),
           "file:// navigation is blocked");
    Expect(!IsAllowedUiNavigationUri(L"javascript:alert(1)", true),
           "javascript: URI is blocked");
    Expect(!IsAllowedUiNavigationUri(L"data:text/html,<h1>x</h1>", true),
           "Raw non-base64 data:text/html navigation is blocked");
    Expect(!IsAllowedUiNavigationUri(L"data:text/plain,evil", true),
           "Non-HTML data: navigation is blocked");
    Expect(!IsAllowedUiNavigationUri(L"edge://settings", true),
           "edge:// navigation is blocked");
    Expect(!IsAllowedUiNavigationUri(L"about:blank?q=1", true),
           "about:blank with query string is blocked");

    Expect(!IsRemoteNetworkUri(L"about:blank"), "about:blank is not flagged as remote URI");
    Expect(IsRemoteNetworkUri(L"https://cdn.example.com/app.js"),
           "WebResourceRequested flags https://");
    Expect(IsRemoteNetworkUri(L"http://localhost:3000/api"),
           "WebResourceRequested flags http://");
    Expect(IsRemoteNetworkUri(L"ws://127.0.0.1:9000"), "WebResourceRequested flags ws://");
    Expect(IsRemoteNetworkUri(L"wss://example.com/ws"), "WebResourceRequested flags wss://");
    Expect(IsRemoteNetworkUri(L"file:///C:/secret.txt"), "WebResourceRequested flags file://");
    Expect(IsRemoteNetworkUri(L""), "Empty URI is flagged fail-safe");

    // 2. State JSON serialization with escape characters parses strictly back as valid JSON.
    {
        DaemonLiveSnapshot snap;
        snap.paused = true;
        snap.has_active_protection = true;
        snap.vault_entry_count = 3;
        snap.blocked_events_count = 11;
        snap.config_path = "C:\\Users\\\"Admin\"\\AppData\\Local\\ClipShield\\config.json";

        DaemonConfig cfg;
        cfg.clear_after_seconds = 25;
        cfg.detector_config.custom_rules.push_back(clipshield::CustomRule{
            "Quote \"Rule\" \\ Test", "qtest_", 8, 32, clipshield::CustomCharset::Alnum, true});

        const std::string json = BuildStatePayloadJson(
            snap, cfg, UiActionResult{true, "get_state", ""});
        Expect(json.find("\"vault_entry_count\": 3") != std::string::npos,
               "State JSON embeds vault_entry_count");
        Expect(json.find("\"blocked_events_count\": 11") != std::string::npos,
               "State JSON embeds blocked_events_count");

        StrictJsonCursor verify_cursor(json);
        std::string skip_err;
        Expect(verify_cursor.SkipUnknownValue(skip_err) &&
                   (verify_cursor.SkipWhitespace(), verify_cursor.AtEnd()),
               "Serialized UI state JSON with escaped quotes/backslashes is valid JSON");
    }

    // 3. ProcessUiMessage commands, atomic save + hot-reload, and adversarial traps.
    struct TempDirGuard {
        std::filesystem::path dir;
        ~TempDirGuard() {
            std::error_code ec;
            std::filesystem::remove_all(dir, ec);
        }
    };
    TempDirGuard guard{
        std::filesystem::temp_directory_path() /
        ("clipshield_test_ui_" + std::to_string(::GetCurrentProcessId()))};
    {
        std::error_code ec;
        std::filesystem::create_directories(guard.dir, ec);
        Expect(!ec, "Created temporary UI bridge test directory");
    }
    const std::filesystem::path cfg_file = guard.dir / "config.json";

    DaemonConfig live_cfg;
    live_cfg.clear_after_seconds = 45;
    live_cfg.vault_timeout_seconds = 300;
    bool paused = false;
    std::size_t vault_count = 2;
    std::size_t blocked_count = 5;
    int toggle_calls = 0;
    int clear_clip_calls = 0;
    int clear_vault_calls = 0;
    int save_calls = 0;
    bool force_disk_error = false;
    bool start_with_windows = false;
    bool force_startup_error = false;

    UiHostCallbacks callbacks;
    callbacks.get_snapshot = [&]() {
        DaemonLiveSnapshot s;
        s.paused = paused;
        s.has_active_protection = !paused;
        s.start_with_windows = start_with_windows;
        s.vault_entry_count = vault_count;
        s.blocked_events_count = blocked_count;
        s.config_path = WidePathToUtf8(cfg_file);
        return s;
    };
    callbacks.get_config = [&]() -> const DaemonConfig& { return live_cfg; };
    callbacks.toggle_pause = [&]() {
        paused = !paused;
        ++toggle_calls;
    };
    callbacks.clear_clipboard = [&]() {
        vault_count = 0;
        ++clear_clip_calls;
    };
    callbacks.clear_vault = [&]() {
        vault_count = 0;
        ++clear_vault_calls;
    };
    callbacks.apply_and_save_config = [&](const DaemonConfig& candidate, std::string& out_err) {
        ++save_calls;
        if (force_disk_error) {
            out_err = "Simulated disk failure.";
            return false;
        }
        if (!SaveConfigFileAtomic(cfg_file, candidate, out_err)) {
            return false;
        }
        live_cfg = candidate;
        return true;
    };
    callbacks.set_start_with_windows = [&](bool enabled, std::string& out_err) {
        if (force_startup_error) {
            out_err = "Simulated registry error.";
            return false;
        }
        start_with_windows = enabled;
        return true;
    };

    {
        const std::string res = ProcessUiMessage("{\"type\":\"get_state\"}", callbacks);
        Expect(res.find("\"save_ok\": true") != std::string::npos &&
                   res.find("\"action\": \"get_state\"") != std::string::npos,
               "get_state returns live snapshot");
    }
    {
        const std::string res = ProcessUiMessage("{\"type\":\"toggle_pause\"}", callbacks);
        Expect(toggle_calls == 1 && paused &&
                   res.find("\"paused\": true") != std::string::npos,
               "toggle_pause updates live pause state");
    }
    {
        const std::string res = ProcessUiMessage("{\"type\":\"clear_vault\"}", callbacks);
        Expect(clear_vault_calls == 1 && vault_count == 0 &&
                   res.find("\"vault_entry_count\": 0") != std::string::npos,
               "clear_vault invokes host callback");
    }
    {
        const std::string res = ProcessUiMessage("{\"type\":\"clear_clipboard\"}", callbacks);
        Expect(clear_clip_calls == 1 &&
                   res.find("\"action\": \"clear_clipboard\"") != std::string::npos,
               "clear_clipboard invokes host callback");
    }

    // Valid save_config with custom rule, excluded app normalization, and atomic write.
    {
        const std::string cmd =
            "{\"type\":\"save_config\",\"config\":{"
            "\"clear_after_seconds\":15,"
            "\"vault_timeout_seconds\":90,"
            "\"notifications_enabled\":false,"
            "\"excluded_apps\":[\"KeePassXC.exe\"],"
            "\"allowlist_literals\":[\"https://docs.example.com/public-sample\"],"
            "\"custom_rules\":[{\"name\":\"Corp\",\"prefix\":\"corp_\",\"min_length\":8,"
            "\"max_length\":32,\"charset\":\"Hex\",\"enabled\":true}]}}";
        const std::string res = ProcessUiMessage(cmd, callbacks);
        Expect(save_calls == 1 && res.find("\"save_ok\": true") != std::string::npos,
               "Valid save_config persists atomically and succeeds");
        Expect(live_cfg.clear_after_seconds == 15 &&
                   live_cfg.vault_timeout_seconds == 90 &&
                   !live_cfg.notifications_enabled &&
                   live_cfg.excluded_apps.size() == 1 &&
                   live_cfg.excluded_apps[0] == "keepassxc.exe" &&
                   live_cfg.detector_config.custom_rules.size() == 1,
               "Hot-reload updates live DaemonConfig cleanly");
    }

    // Trap 1: > 256 KB UI JSON message rejected without mutating live_cfg.
    {
        std::string huge = "{\"type\":\"save_config\",\"pad\":\"";
        huge.append(kMaxConfigFileBytes + 128, 'X');
        huge.append("\"}");
        const std::string res = ProcessUiMessage(huge, callbacks);
        Expect(res.find("\"save_ok\": false") != std::string::npos &&
                   res.find("256 KB") != std::string::npos &&
                   save_calls == 1 &&
                   live_cfg.clear_after_seconds == 15,
               "Oversized UI message (> 256 KB) rejected without mutating live config");
    }

    // Trap 2: Unknown command rejected cleanly.
    {
        const std::string res = ProcessUiMessage("{\"type\":\"exec_shell\"}", callbacks);
        Expect(res.find("\"save_ok\": false") != std::string::npos &&
                   save_calls == 1 &&
                   live_cfg.clear_after_seconds == 15,
               "Unknown UI command rejected without side effects");
    }

    // Trap 3: Malformed / trailing / deep JSON rejected cleanly.
    {
        const std::string res_trailing =
            ProcessUiMessage("{\"type\":\"get_state\"} extra", callbacks);
        Expect(res_trailing.find("\"save_ok\": false") != std::string::npos,
               "UI message with trailing characters rejected");

        std::string deep = "{\"type\":\"save_config\",\"extra\":";
        deep.append(24, '[');
        deep.append(24, ']');
        deep.push_back('}');
        const std::string res_deep = ProcessUiMessage(deep, callbacks);
        Expect(res_deep.find("\"save_ok\": false") != std::string::npos,
               "Deep nested UI JSON > 16 rejected");
    }

    // Trap 4: Invalid rule / timer / allowlist / excluded app rejected without mutating live_cfg.
    {
        const int before_saves = save_calls;
        const std::string bad_rule =
            "{\"type\":\"save_config\",\"config\":{\"custom_rules\":[{\"name\":\"Bad\","
            "\"prefix\":\"ab\",\"min_length\":8,\"max_length\":16,\"charset\":\"Alnum\"}]}}";
        const std::string bad_timer =
            "{\"type\":\"save_config\",\"config\":{\"clear_after_seconds\":99999}}";
        const std::string bad_allow =
            "{\"type\":\"save_config\",\"config\":{\"allowlist_literals\":[\"short\"]}}";
        const std::string bad_app =
            "{\"type\":\"save_config\",\"config\":{\"excluded_apps\":[\"C:\\\\bad.exe\"]}}";

        Expect(ProcessUiMessage(bad_rule, callbacks).find("\"save_ok\": false") != std::string::npos,
               "Invalid CustomRule prefix in UI message rejected");
        Expect(ProcessUiMessage(bad_timer, callbacks).find("\"save_ok\": false") != std::string::npos,
               "Out-of-range clear_after_seconds in UI message rejected");
        Expect(ProcessUiMessage(bad_allow, callbacks).find("\"save_ok\": false") != std::string::npos,
               "Allowlist entry < 6 chars in UI message rejected");
        Expect(ProcessUiMessage(bad_app, callbacks).find("\"save_ok\": false") != std::string::npos,
               "Excluded app with path separator in UI message rejected");
        Expect(save_calls == before_saves &&
                   live_cfg.clear_after_seconds == 15 &&
                   live_cfg.detector_config.custom_rules.size() == 1,
               "Rejected UI saves leave live DaemonConfig completely unmutated");
    }

    // Trap 5: Host disk failure leaves live DaemonConfig unmutated.
    {
        force_disk_error = true;
        const std::string valid_cmd =
            "{\"type\":\"save_config\",\"config\":{\"clear_after_seconds\":60}}";
        const std::string res = ProcessUiMessage(valid_cmd, callbacks);
        Expect(res.find("\"save_ok\": false") != std::string::npos &&
                   res.find("Simulated disk failure") != std::string::npos &&
                   live_cfg.clear_after_seconds == 15,
               "Failed atomic persistence preserves prior live DaemonConfig");
    }

    // 4. set_startup command positive and negative/revert traps.
    {
        const std::string res_ok =
            ProcessUiMessage("{\"type\":\"set_startup\",\"enabled\":true}", callbacks);
        Expect(res_ok.find("\"save_ok\": true") != std::string::npos &&
                   res_ok.find("\"start_with_windows\": true") != std::string::npos &&
                   start_with_windows,
               "set_startup true updates startup state cleanly");

        const std::string res_missing = ProcessUiMessage("{\"type\":\"set_startup\"}", callbacks);
        Expect(res_missing.find("\"save_ok\": false") != std::string::npos,
               "set_startup without enabled boolean is rejected");

        const std::string res_wrong_type =
            ProcessUiMessage("{\"type\":\"set_startup\",\"enabled\":\"yes\"}", callbacks);
        Expect(res_wrong_type.find("\"save_ok\": false") != std::string::npos,
               "set_startup with non-boolean enabled is rejected");

        force_startup_error = true;
        const std::string res_reg_fail =
            ProcessUiMessage("{\"type\":\"set_startup\",\"enabled\":false}", callbacks);
        Expect(res_reg_fail.find("\"save_ok\": false") != std::string::npos &&
                   res_reg_fail.find("\"start_with_windows\": true") != std::string::npos &&
                   start_with_windows,
               "Failed set_startup reports real start_with_windows=true for UI checkbox revert");
    }
}

void TestSingleInstanceGuardAndNotify() {
    using namespace clipshield::daemon;

    const std::wstring test_mutex =
        L"Local\\ClipShield_Test_Single_" + std::to_wstring(::GetCurrentProcessId());

    // Positive 1 + Negative trap 1: unique acquisition and collision on second guard.
    {
        SingleInstanceGuard g1;
        Expect(g1.Acquire(test_mutex) == SingleInstanceStatus::Acquired && g1.IsOwner(),
               "First SingleInstanceGuard acquires test mutex");

        SingleInstanceGuard g2;
        Expect(g2.Acquire(test_mutex) == SingleInstanceStatus::AlreadyRunning && !g2.IsOwner(),
               "Second SingleInstanceGuard detects AlreadyRunning on held test mutex");
    }

    // Positive 2: RAII destructor releases mutex so a new guard acquires it cleanly.
    {
        SingleInstanceGuard g3;
        Expect(g3.Acquire(test_mutex) == SingleInstanceStatus::Acquired && g3.IsOwner(),
               "SingleInstanceGuard re-acquires mutex cleanly after RAII release");
        g3.Release();
        Expect(!g3.IsOwner(), "Explicit Release() relinquishes ownership");
    }

    // Negative traps: invalid mutex names and missing window class notification fail safely.
    {
        SingleInstanceGuard bad;
        Expect(bad.Acquire(L"") == SingleInstanceStatus::Error && !bad.IsOwner(),
               "Empty mutex name returns Error safely");
        Expect(!NotifyExistingDaemonToOpenSettings(
                   L"ClipShield_NonExistent_Class_99999", kOpenSettingsMessageName),
               "NotifyExistingDaemonToOpenSettings returns false for missing window");
        Expect(!NotifyExistingDaemonToOpenSettings(L"", kOpenSettingsMessageName),
               "NotifyExistingDaemonToOpenSettings rejects empty class name");
    }
}

void TestWideArgsAndUnicodeConfigPaths() {
    using namespace clipshield::daemon;

    // Positive 1: exact UTF-16 -> UTF-8 -> UTF-16 round-trip preserving spaces & Unicode.
    {
        const std::wstring expected_path = L"C:\\Users\\Mar\u00EDa Jos\u00E9\\my cfg.json";
        std::wstring arg0 = L"clipshield_daemon";
        std::wstring arg1 = L"--config";
        std::wstring arg2 = expected_path;
        std::wstring arg3 = L"--allow-multiple";
        std::wstring arg4 = L"--verbose";
        std::array<const wchar_t*, 5> wargv = {
            arg0.c_str(), arg1.c_str(), arg2.c_str(), arg3.c_str(), arg4.c_str()};

        std::vector<std::string> utf8_args;
        std::string err;
        Expect(WideArgsToUtf8(static_cast<int>(wargv.size()), wargv.data(), utf8_args, err),
               "WideArgsToUtf8 converts Unicode command line arguments");

        std::vector<char*> argv_ptrs;
        for (auto& s : utf8_args) {
            argv_ptrs.push_back(s.data());
        }
        CliOverrides overrides;
        Expect(ParseDaemonArgs(static_cast<int>(argv_ptrs.size()), argv_ptrs.data(), overrides, err),
               "ParseDaemonArgs accepts Unicode --config path and --allow-multiple");
        Expect(overrides.config_path.has_value() &&
                   overrides.config_path->wstring() == expected_path,
               "Unicode --config path matches L\"C:\\\\Users\\\\María José\\\\my cfg.json\" byte-for-byte");
        Expect(overrides.allow_multiple && overrides.verbose,
               "--allow-multiple and --verbose flags parsed from wide argv");
    }

    // Positive 2: --help and --clear-seconds via WideArgsToUtf8.
    {
        const wchar_t* wargv[] = {L"clipshield_daemon", L"--clear-seconds", L"20", L"--help"};
        std::vector<std::string> utf8_args;
        std::string err;
        Expect(WideArgsToUtf8(4, wargv, utf8_args, err), "WideArgsToUtf8 handles --help args");
        std::vector<char*> ptrs;
        for (auto& s : utf8_args) ptrs.push_back(s.data());
        CliOverrides overrides;
        Expect(ParseDaemonArgs(4, ptrs.data(), overrides, err) && overrides.show_help,
               "ParseDaemonArgs sets show_help on wide --help");
    }

    // Negative traps: unpaired UTF-16 surrogate, empty/null wargv, and invalid UTF-8 --config.
    {
        const wchar_t bad_surrogate[] = {0xD800, L'x', 0};
        const wchar_t* wargv_bad[] = {L"clipshield_daemon", L"--config", bad_surrogate};
        std::vector<std::string> utf8_args;
        std::string err;
        Expect(!WideArgsToUtf8(3, wargv_bad, utf8_args, err),
               "Broken UTF-16 surrogate in wargv rejected via WC_ERR_INVALID_CHARS");
        Expect(!WideArgsToUtf8(0, wargv_bad, utf8_args, err),
               "Zero argc in WideArgsToUtf8 rejected");
        Expect(!WideArgsToUtf8(1, nullptr, utf8_args, err),
               "Null wargv in WideArgsToUtf8 rejected");

        char a0[] = "clipshield_daemon";
        char a1[] = "--config";
        char a2[] = {'\xFF', '\xFE', 'b', 'a', 'd', '\0'};
        std::array<char*, 3> bad_utf8_argv = {a0, a1, a2};
        CliOverrides overrides;
        Expect(!ParseDaemonArgs(3, bad_utf8_argv.data(), overrides, err),
               "Invalid UTF-8 bytes in --config rejected via MB_ERR_INVALID_CHARS");
    }
}

void TestStartupRegistryOptIn() {
    using namespace clipshield::daemon;

    // 1. FormatStartupCommand positives & negative traps.
    {
        const auto q1 = FormatStartupCommand(L"C:\\Program Files\\ClipShield\\clipshield_daemon.exe");
        Expect(q1.has_value() && *q1 == L"\"C:\\Program Files\\ClipShield\\clipshield_daemon.exe\"",
               "FormatStartupCommand quotes absolute path with spaces");

        const auto q2 = FormatStartupCommand(L"\\\\Server\\Share\\ClipShield\\clipshield_daemon.exe");
        Expect(q2.has_value() && *q2 == L"\"\\\\Server\\Share\\ClipShield\\clipshield_daemon.exe\"",
               "FormatStartupCommand quotes absolute UNC path");

        Expect(!FormatStartupCommand(L"").has_value(),
               "FormatStartupCommand rejects empty path");
        Expect(!FormatStartupCommand(L"clipshield_daemon.exe").has_value(),
               "FormatStartupCommand rejects relative path");
        Expect(!FormatStartupCommand(L"C:\\Bad\"Dir\\app.exe").has_value(),
               "FormatStartupCommand rejects embedded quote");
        Expect(!FormatStartupCommand(L"C:\\Bad\nDir\\app.exe").has_value(),
               "FormatStartupCommand rejects control characters");
    }

    // 2. Isolated HKCU temporary subkey lifecycle with RAII cleanup (never touches Run).
    struct TestRegTreeGuard {
        std::wstring subkey;
        ~TestRegTreeGuard() {
            if (!subkey.empty()) {
                (void)::RegDeleteTreeW(HKEY_CURRENT_USER, subkey.c_str());
            }
        }
    };

    const std::wstring test_subkey =
        L"Software\\ClipShield_Test_Startup_" + std::to_wstring(::GetCurrentProcessId());
    TestRegTreeGuard reg_guard{test_subkey};
    (void)::RegDeleteTreeW(HKEY_CURRENT_USER, test_subkey.c_str());

    Expect(!IsStartupEnabled(HKEY_CURRENT_USER, test_subkey, kDefaultStartupValueName),
           "Missing test registry key reports startup disabled");

    std::string err;
    Expect(!SetStartupEnabled(
               true, L"relative.exe", err, HKEY_CURRENT_USER, test_subkey, kDefaultStartupValueName),
           "SetStartupEnabled rejects relative executable path");
    Expect(!IsStartupEnabled(HKEY_CURRENT_USER, test_subkey, kDefaultStartupValueName),
           "Failed SetStartupEnabled leaves registry key disabled");

    Expect(!SetStartupEnabled(
               true, L"C:\\Bad\"\\clip.exe", err, HKEY_CURRENT_USER, test_subkey, kDefaultStartupValueName),
           "SetStartupEnabled rejects path containing quote");

    Expect(SetStartupEnabled(
               true,
               L"C:\\Program Files\\ClipShield\\clipshield_daemon.exe",
               err,
               HKEY_CURRENT_USER,
               test_subkey,
               kDefaultStartupValueName),
           "SetStartupEnabled writes quoted Run value into isolated HKCU test subkey");
    Expect(IsStartupEnabled(HKEY_CURRENT_USER, test_subkey, kDefaultStartupValueName),
           "IsStartupEnabled detects written REG_SZ value via RegGetValueW");

    Expect(SetStartupEnabled(
               false, L"", err, HKEY_CURRENT_USER, test_subkey, kDefaultStartupValueName),
           "SetStartupEnabled(false) deletes value cleanly");
    Expect(!IsStartupEnabled(HKEY_CURRENT_USER, test_subkey, kDefaultStartupValueName),
           "IsStartupEnabled returns false after deletion");
    Expect(SetStartupEnabled(
               false, L"", err, HKEY_CURRENT_USER, test_subkey, kDefaultStartupValueName),
           "Repeated SetStartupEnabled(false) is idempotent");
}

void TestSettingsWindowTitleAndNcCreate() {
    using namespace clipshield::ui;

    const HINSTANCE hinst = ::GetModuleHandleW(nullptr);
    Expect(SettingsWindow::RegisterWindowClass(hinst),
           "SettingsWindow::RegisterWindowClass succeeds");
    Expect(SettingsWindow::RegisterWindowClass(hinst),
           "SettingsWindow::RegisterWindowClass is idempotent");

    // Positive: WM_NCCREATE delegates to DefWindowProcW so the caption is preserved.
    {
        HWND hwnd = ::CreateWindowExW(
            0,
            kSettingsWindowClass,
            kSettingsWindowTitle,
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            320,
            200,
            nullptr,
            nullptr,
            hinst,
            nullptr);
        Expect(hwnd != nullptr, "Hidden SettingsWindow class window created");
        if (hwnd != nullptr) {
            wchar_t title_buf[128]{};
            const int len = ::GetWindowTextW(hwnd, title_buf, 128);
            Expect(len > 0 && std::wstring_view(title_buf) == kSettingsWindowTitle,
                   "WM_NCCREATE preserves ClipShield Settings window title");
            Expect(::GetWindowLongPtrW(hwnd, GWLP_USERDATA) == 0,
                   "Null lpCreateParams leaves GWLP_USERDATA zero");
            (void)::DestroyWindow(hwnd);
        }
    }

    // Positive 2: non-null lpCreateParams stores instance pointer cleanly via WM_NCCREATE.
    {
        SettingsWindow win(UiHostCallbacks{});
        Expect(!win.IsOpen(), "Unopened SettingsWindow reports IsOpen() == false");
        win.CloseAndDestroy();

        HWND hwnd = ::CreateWindowExW(
            0,
            kSettingsWindowClass,
            L"",
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            240,
            160,
            nullptr,
            nullptr,
            hinst,
            &win);
        Expect(hwnd != nullptr, "SettingsWindow class accepts instance lpCreateParams");
        if (hwnd != nullptr) {
            Expect(::GetWindowLongPtrW(hwnd, GWLP_USERDATA) == reinterpret_cast<LONG_PTR>(&win),
                   "WM_NCCREATE stores SettingsWindow pointer in GWLP_USERDATA");
            Expect(::GetWindowTextLengthW(hwnd) == 0,
                   "Empty title yields zero window text length");
            (void)::DestroyWindow(hwnd);
        }
    }

    // Negative trap: null lparam on WM_NCCREATE does not dereference null CREATESTRUCTW.
    Expect(SettingsWindow::WndProc(nullptr, WM_NCCREATE, 0, 0) == 0,
           "WM_NCCREATE handles null HWND and null lparam safely");
}

} // namespace

int main() {
    TestUniqueHGlobalAndGlobalLockGuard();
    TestScopedWStringWipe();
    TestUtf16Utf8Conversions();
    TestDaemonPolicyStateMachine();
    TestAntiLoopPostCloseSynthesisAndOwnership();
    TestPauseResumeAndSanitizedVsRestoredPolicy();
    TestRestoreVaultLifecycleAndGuards();
    TestParseDaemonArgsValidation();
    TestForegroundProcessAndExclusions();
    TestConfigStoreAtomicAndValidation();
    TestUiBridgeAndOfflinePolicy();
    TestSingleInstanceGuardAndNotify();
    TestWideArgsAndUnicodeConfigPaths();
    TestStartupRegistryOptIn();
    TestSettingsWindowTitleAndNcCreate();

    if (g_failures == 0) {
        std::cout << "All ClipShield daemon unit tests passed.\n";
        return EXIT_SUCCESS;
    }
    std::cerr << g_failures << " test(s) failed.\n";
    return EXIT_FAILURE;
}
