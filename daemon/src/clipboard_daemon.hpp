#pragma once

#include "config_store.hpp"
#include "settings_window.hpp"
#include "win32_raii.hpp"
#include "clipshield/detector.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace clipshield::daemon {

/**
 * Pure deterministic policy state controlling clipboard loop avoidance,
 * payload size gates, pause mode, auto-clear timer eligibility, and lock wipes.
 */
class DaemonPolicyState {
public:
    void SetPaused(bool paused) noexcept;
    [[nodiscard]] bool IsPaused() const noexcept;

    [[nodiscard]] bool ShouldIgnoreSequence(DWORD seq) const noexcept;
    [[nodiscard]] bool ShouldIgnoreByteSize(std::size_t byte_size) const noexcept;
    [[nodiscard]] bool HasActiveProtection() const noexcept;

    void OnCleanClipboard() noexcept;
    void OnProtectedWrite(DWORD protected_seq) noexcept;
    void OnSanitizedWrite(DWORD sanitized_seq) noexcept;

    [[nodiscard]] bool HandleOwnedUpdate(bool is_clipboard_owner, DWORD current_seq) noexcept;
    void OnExternalProtectedObserved(DWORD seq) noexcept;

    [[nodiscard]] bool ShouldClearOnTimer(DWORD current_seq) const noexcept;
    [[nodiscard]] bool ShouldClearOnSessionEvent(WPARAM session_event, DWORD current_seq) const noexcept;
    [[nodiscard]] static bool IsSessionLockEvent(WPARAM session_event) noexcept;
    void OnClearedByDaemon(DWORD post_clear_seq) noexcept;
    void ResetSecrets() noexcept;

    [[nodiscard]] std::optional<DWORD> ProtectedSequence() const noexcept;

private:
    std::optional<DWORD> protected_seq_;
    std::optional<DWORD> ignored_seq_;
    bool paused_ = false;
};

[[nodiscard]] bool Utf16BufferToUtf8(
    const wchar_t* data,
    std::size_t max_wchars,
    std::string& out_utf8);

[[nodiscard]] bool Utf8ToUtf16(std::string_view utf8, std::wstring& out_utf16);

/**
 * Native Windows 11 top-level hidden clipboard protector daemon with system tray,
 * global hotkeys (Ctrl+Alt+V / Ctrl+Alt+R), per-app exclusions, lazy WebView2 Settings UI,
 * and RAM RestoreMap vault. Zero networking dependencies; never logs secret values.
 */
class ClipboardDaemon {
public:
    explicit ClipboardDaemon(
        DaemonConfig config,
        std::optional<std::filesystem::path> config_path = std::nullopt);
    ~ClipboardDaemon() noexcept;

    ClipboardDaemon(const ClipboardDaemon&) = delete;
    ClipboardDaemon& operator=(const ClipboardDaemon&) = delete;

    [[nodiscard]] int Run();

private:
    static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam);
    LRESULT HandleMessage(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam);

    void HandleClipboardUpdate();
    void HandleAutoClearTimer();
    void HandleVaultExpireTimer();
    void HandlePasteDispatchTimer();
    void HandleSessionChange(WPARAM session_event);
    void HandleHotKey(int hotkey_id);
    void HandleTrayCallback(LPARAM lparam);
    void HandleDestroy() noexcept;

    void HandleSanitizeAndPaste();
    void HandleRestoreFromClipboard();
    void TogglePauseProtection();
    void ClearRestoreVault(bool notify_user);
    void ClearClipboardAndVaultNow();
    void ShowTrayContextMenu();

    void OpenSettingsWindow();
    [[nodiscard]] clipshield::ui::DaemonLiveSnapshot BuildLiveSnapshot() const;
    void PushLiveStateToUi();
    [[nodiscard]] bool ApplyAndSaveConfigFromUi(
        const DaemonConfig& candidate,
        std::string& out_error);

    void StartPasteSequence();
    void InjectCleanPasteInput(bool force_release_modifiers);

    [[nodiscard]] bool WriteSuppressedClipboard(
        std::wstring_view wtext,
        std::optional<DWORD> expected_seq,
        DWORD& out_new_seq);
    [[nodiscard]] bool ClearClipboardIfSequenceMatches(DWORD expected_seq);
    void ClearClipboardUnconditional();
    void ArmAutoClearTimer();
    void ArmVaultExpireTimer();
    void NotifyInfo(const wchar_t* title, const wchar_t* body) noexcept;
    void LogMetadata(std::string_view message) const;

    DaemonConfig config_;
    std::optional<std::filesystem::path> config_path_;
    DaemonPolicyState policy_;
    UINT fmt_history_ = 0;
    UINT fmt_cloud_ = 0;
    UINT msg_taskbar_created_ = 0;
    UINT msg_open_settings_ = 0;
    int paste_wait_ticks_ = 0;
    bool pending_paste_ = false;
    std::size_t blocked_events_count_ = 0;

    // Ordered for strict reverse destruction before HWND / COM apartment shutdown.
    WindowHandleGuard window_;
    ClipboardListenerGuard clipboard_listener_;
    WtsSessionGuard wts_session_;
    HotKeyGuard paste_hotkey_;
    HotKeyGuard restore_hotkey_;
    TrayIconGuard tray_icon_;
    TimerGuard clear_timer_;
    TimerGuard vault_timer_;
    TimerGuard paste_dispatch_timer_;
    clipshield::RestoreMap restore_vault_;
    std::unique_ptr<clipshield::ui::SettingsWindow> settings_window_;
};

} // namespace clipshield::daemon
