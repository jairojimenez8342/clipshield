#pragma once

#include "win32_raii.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace clipshield::daemon {

inline constexpr std::uint32_t kDefaultClearAfterSeconds = 45;
inline constexpr std::uint32_t kMaxClearAfterSeconds = 86400;

struct DaemonConfig {
    std::uint32_t clear_after_seconds = kDefaultClearAfterSeconds;
    bool verbose = false;
};

/** Parses daemon CLI arguments strictly; rejects invalid or overflowing values. */
[[nodiscard]] bool ParseDaemonArgs(
    int argc,
    char* argv[],
    DaemonConfig& out_config,
    bool& out_show_help,
    std::string& out_error);

/**
 * Pure deterministic policy state controlling clipboard loop avoidance,
 * payload size gates, auto-clear timer eligibility, and lock-screen wipes.
 */
class DaemonPolicyState {
public:
    [[nodiscard]] bool ShouldIgnoreSequence(DWORD seq) const noexcept;
    [[nodiscard]] bool ShouldIgnoreByteSize(std::size_t byte_size) const noexcept;
    [[nodiscard]] bool HasActiveProtection() const noexcept;

    void OnCleanClipboard() noexcept;
    void OnProtectedWrite(DWORD protected_seq) noexcept;

    /**
     * Absorbs a sequence bump while our hidden HWND owns an actively protected
     * clipboard, updating both protected_seq_ and ignored_seq_ without mutating timers.
     */
    [[nodiscard]] bool HandleOwnedUpdate(bool is_clipboard_owner, DWORD current_seq) noexcept;

    /**
     * Adopts an externally suppressed clipboard (both flags == 0) when a secret
     * is detected, updating protected_seq_ and ignored_seq_ without re-writing.
     */
    void OnExternalProtectedObserved(DWORD seq) noexcept;

    [[nodiscard]] bool ShouldClearOnTimer(DWORD current_seq) const noexcept;
    [[nodiscard]] bool ShouldClearOnSessionEvent(WPARAM session_event, DWORD current_seq) const noexcept;
    void OnClearedByDaemon(DWORD post_clear_seq) noexcept;
    void ResetSecrets() noexcept;

    [[nodiscard]] std::optional<DWORD> ProtectedSequence() const noexcept;

private:
    std::optional<DWORD> protected_seq_;
    std::optional<DWORD> ignored_seq_;
};

/**
 * Converts a NUL-terminated UTF-16 buffer bounded by max_wchars into UTF-8.
 * Returns false if data is null, max_wchars == 0, NUL is missing within bounds,
 * or size exceeds INT_MAX.
 */
[[nodiscard]] bool Utf16BufferToUtf8(
    const wchar_t* data,
    std::size_t max_wchars,
    std::string& out_utf8);

/** Converts UTF-8 string into UTF-16 wstring safely within INT_MAX limits. */
[[nodiscard]] bool Utf8ToUtf16(std::string_view utf8, std::wstring& out_utf16);

/**
 * Native Windows 11 message-only clipboard protector daemon.
 * Zero networking dependencies; never logs clipboard payload or secret text.
 */
class ClipboardDaemon {
public:
    explicit ClipboardDaemon(DaemonConfig config);
    ~ClipboardDaemon() noexcept;

    ClipboardDaemon(const ClipboardDaemon&) = delete;
    ClipboardDaemon& operator=(const ClipboardDaemon&) = delete;

    [[nodiscard]] int Run();

private:
    static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam);
    LRESULT HandleMessage(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam);

    void HandleClipboardUpdate();
    void HandleAutoClearTimer();
    void HandleSessionChange(WPARAM session_event);
    void HandleDestroy() noexcept;

    [[nodiscard]] bool WriteProtectedClipboardWithFlags(
        std::wstring_view wtext,
        DWORD expected_seq,
        DWORD& out_new_seq);
    [[nodiscard]] bool ClearClipboardIfSequenceMatches(DWORD expected_seq);
    void ArmAutoClearTimer();
    void LogMetadata(std::string_view message) const;

    DaemonConfig config_;
    DaemonPolicyState policy_;
    UINT fmt_history_ = 0;
    UINT fmt_cloud_ = 0;

    // Ordered for strict reverse destruction before HWND is destroyed.
    WindowHandleGuard window_;
    ClipboardListenerGuard clipboard_listener_;
    WtsSessionGuard wts_session_;
    TimerGuard clear_timer_;
};

} // namespace clipshield::daemon
