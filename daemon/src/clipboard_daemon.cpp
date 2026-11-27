#include "clipboard_daemon.hpp"
#include "foreground_app.hpp"
#include "resource.h"
#include "single_instance.hpp"
#include "startup_registry.hpp"

#include <array>
#include <atomic>
#include <cstring>
#include <cwchar>
#include <iostream>
#include <limits>
#include <string>

namespace clipshield::daemon {

namespace {

constexpr UINT_PTR kAutoClearTimerId = 1;
constexpr UINT_PTR kVaultExpireTimerId = 2;
constexpr UINT_PTR kPasteDispatchTimerId = 3;

constexpr UINT kPastePollIntervalMs = 15;
constexpr int kPasteMaxWaitTicks = 40; // 40 * 15 ms = 600 ms

constexpr int kHotkeySanitizePasteId = 1001;
constexpr int kHotkeyRestoreId = 1002;

constexpr UINT kTrayIconUid = 1;
constexpr UINT kTrayCallbackMsg = WM_APP + 1;

constexpr UINT kMenuCmdOpenSettings = 2000;
constexpr UINT kMenuCmdTogglePause = 2001;
constexpr UINT kMenuCmdRestore = 2002;
constexpr UINT kMenuCmdClearVault = 2003;
constexpr UINT kMenuCmdClearClipboard = 2004;
constexpr UINT kMenuCmdExit = 2005;

std::atomic<HWND> g_daemon_hwnd{nullptr};

BOOL WINAPI ConsoleCtrlHandler(DWORD ctrl_type) noexcept {
    switch (ctrl_type) {
        case CTRL_C_EVENT:
        case CTRL_BREAK_EVENT:
        case CTRL_CLOSE_EVENT:
        case CTRL_LOGOFF_EVENT:
        case CTRL_SHUTDOWN_EVENT: {
            const HWND hwnd = g_daemon_hwnd.load(std::memory_order_acquire);
            if (hwnd != nullptr) {
                (void)::PostMessageW(hwnd, WM_CLOSE, 0, 0);
            }
            return TRUE;
        }
        default:
            return FALSE;
    }
}

class ScopedStringWipeLocal {
public:
    explicit ScopedStringWipeLocal(std::string& target) noexcept
        : target_(target) {}

    ~ScopedStringWipeLocal() noexcept {
        clipshield::SecureWipeString(target_);
    }

    ScopedStringWipeLocal(const ScopedStringWipeLocal&) = delete;
    ScopedStringWipeLocal& operator=(const ScopedStringWipeLocal&) = delete;

private:
    std::string& target_;
};

UniqueHGlobal MakeUnicodeTextHandle(std::wstring_view wtext) {
    const std::size_t char_count = wtext.size() + 1;
    if (char_count > (std::numeric_limits<std::size_t>::max)() / sizeof(wchar_t)) {
        return UniqueHGlobal{};
    }
    const std::size_t bytes = char_count * sizeof(wchar_t);
    UniqueHGlobal mem(::GlobalAlloc(GMEM_MOVEABLE, bytes));
    if (!mem) {
        return mem;
    }

    {
        GlobalLockGuard lock(mem.Get());
        if (lock.Data() == nullptr) {
            return UniqueHGlobal{};
        }
        if (!wtext.empty()) {
            std::memcpy(lock.Data(), wtext.data(), wtext.size() * sizeof(wchar_t));
        }
        static_cast<wchar_t*>(lock.Data())[wtext.size()] = L'\0';
    } // GlobalUnlock strictly runs before returning handle to SetClipboardData.

    return mem;
}

UniqueHGlobal MakeDwordFlagHandle(DWORD value) {
    UniqueHGlobal mem(::GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, sizeof(DWORD)));
    if (!mem) {
        return mem;
    }

    {
        GlobalLockGuard lock(mem.Get());
        if (lock.Data() == nullptr) {
            return UniqueHGlobal{};
        }
        *static_cast<DWORD*>(lock.Data()) = value;
    } // GlobalUnlock strictly runs before returning handle to SetClipboardData.

    return mem;
}

bool IsFormatZeroDword(UINT fmt) noexcept {
    if (fmt == 0 || ::IsClipboardFormatAvailable(fmt) == FALSE) {
        return false;
    }
    HANDLE handle = ::GetClipboardData(fmt);
    if (handle == nullptr || ::GlobalSize(handle) < sizeof(DWORD)) {
        return false;
    }
    GlobalLockGuard lock(handle);
    if (lock.Data() == nullptr) {
        return false;
    }
    DWORD value = 1;
    std::memcpy(&value, lock.Data(), sizeof(DWORD));
    return value == 0;
}

bool IsClipboardAlreadySuppressed(UINT fmt_history, UINT fmt_cloud) noexcept {
    return IsFormatZeroDword(fmt_history) && IsFormatZeroDword(fmt_cloud);
}

bool IsKeyDown(int vk) noexcept {
    return (::GetAsyncKeyState(vk) & 0x8000) != 0;
}

bool ArePasteModifiersOrKeyDown() noexcept {
    return IsKeyDown(VK_CONTROL) || IsKeyDown(VK_LCONTROL) || IsKeyDown(VK_RCONTROL) ||
           IsKeyDown(VK_MENU) || IsKeyDown(VK_LMENU) || IsKeyDown(VK_RMENU) ||
           IsKeyDown('V');
}

INPUT MakeKeyInput(WORD vk, DWORD flags) noexcept {
    INPUT input{};
    input.type = INPUT_KEYBOARD;
    input.ki.wVk = vk;
    input.ki.dwFlags = flags;
    return input;
}

} // namespace

void DaemonPolicyState::SetPaused(bool paused) noexcept {
    paused_ = paused;
}

bool DaemonPolicyState::IsPaused() const noexcept {
    return paused_;
}

bool DaemonPolicyState::ShouldIgnoreSequence(DWORD seq) const noexcept {
    return (protected_seq_.has_value() && *protected_seq_ == seq) ||
           (ignored_seq_.has_value() && *ignored_seq_ == seq);
}

bool DaemonPolicyState::ShouldIgnoreByteSize(std::size_t byte_size) const noexcept {
    return byte_size == 0 || byte_size > clipshield::kDefaultMaxInputBytes;
}

bool DaemonPolicyState::HasActiveProtection() const noexcept {
    return protected_seq_.has_value();
}

void DaemonPolicyState::OnCleanClipboard() noexcept {
    protected_seq_.reset();
    ignored_seq_.reset();
}

void DaemonPolicyState::OnProtectedWrite(DWORD protected_seq) noexcept {
    protected_seq_ = protected_seq;
    ignored_seq_ = protected_seq;
}

void DaemonPolicyState::OnSanitizedWrite(DWORD sanitized_seq) noexcept {
    protected_seq_.reset();
    ignored_seq_ = sanitized_seq;
}

bool DaemonPolicyState::HandleOwnedUpdate(bool is_clipboard_owner, DWORD current_seq) noexcept {
    if (!is_clipboard_owner || !protected_seq_.has_value()) {
        return false;
    }
    protected_seq_ = current_seq;
    ignored_seq_ = current_seq;
    return true;
}

void DaemonPolicyState::OnExternalProtectedObserved(DWORD seq) noexcept {
    protected_seq_ = seq;
    ignored_seq_ = seq;
}

bool DaemonPolicyState::ShouldClearOnTimer(DWORD current_seq) const noexcept {
    return protected_seq_.has_value() && *protected_seq_ == current_seq;
}

bool DaemonPolicyState::IsSessionLockEvent(WPARAM session_event) noexcept {
    return session_event == WTS_SESSION_LOCK ||
           session_event == WTS_CONSOLE_DISCONNECT ||
           session_event == WTS_REMOTE_DISCONNECT;
}

bool DaemonPolicyState::ShouldClearOnSessionEvent(WPARAM session_event, DWORD current_seq) const noexcept {
    if (!protected_seq_.has_value() || *protected_seq_ != current_seq) {
        return false;
    }
    return IsSessionLockEvent(session_event);
}

void DaemonPolicyState::OnClearedByDaemon(DWORD post_clear_seq) noexcept {
    protected_seq_.reset();
    ignored_seq_ = post_clear_seq;
}

void DaemonPolicyState::ResetSecrets() noexcept {
    protected_seq_.reset();
    ignored_seq_.reset();
}

std::optional<DWORD> DaemonPolicyState::ProtectedSequence() const noexcept {
    return protected_seq_;
}

bool Utf16BufferToUtf8(
    const wchar_t* data,
    std::size_t max_wchars,
    std::string& out_utf8) {
    out_utf8.clear();
    if (data == nullptr || max_wchars == 0) {
        return false;
    }

    const std::size_t wlen = ::wcsnlen(data, max_wchars);
    if (wlen == max_wchars) {
        return false;
    }
    if (wlen == 0) {
        return true;
    }
    if (wlen > static_cast<std::size_t>((std::numeric_limits<int>::max)())) {
        return false;
    }

    const int src_len = static_cast<int>(wlen);
    const int needed = ::WideCharToMultiByte(
        CP_UTF8, 0, data, src_len, nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return false;
    }

    out_utf8.resize(static_cast<std::size_t>(needed));
    const int written = ::WideCharToMultiByte(
        CP_UTF8, 0, data, src_len, out_utf8.data(), needed, nullptr, nullptr);
    if (written != needed) {
        clipshield::SecureWipeString(out_utf8);
        return false;
    }
    return true;
}

bool Utf8ToUtf16(std::string_view utf8, std::wstring& out_utf16) {
    SecureZeroWString(out_utf16);
    if (utf8.empty()) {
        return true;
    }
    if (utf8.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)())) {
        return false;
    }

    const int src_len = static_cast<int>(utf8.size());
    const int needed = ::MultiByteToWideChar(
        CP_UTF8, 0, utf8.data(), src_len, nullptr, 0);
    if (needed <= 0) {
        return false;
    }

    out_utf16.resize(static_cast<std::size_t>(needed));
    const int written = ::MultiByteToWideChar(
        CP_UTF8, 0, utf8.data(), src_len, out_utf16.data(), needed);
    if (written != needed) {
        SecureZeroWString(out_utf16);
        return false;
    }
    return true;
}

ClipboardDaemon::ClipboardDaemon(
    DaemonConfig config,
    std::optional<std::filesystem::path> config_path)
    : config_(std::move(config)),
      config_path_(std::move(config_path)) {
    if (!config_path_.has_value()) {
        config_path_ = GetDefaultConfigPath();
    }
}

ClipboardDaemon::~ClipboardDaemon() noexcept {
    if (settings_window_) {
        settings_window_->CloseAndDestroy();
        settings_window_.reset();
    }
    g_daemon_hwnd.store(nullptr, std::memory_order_release);
    paste_dispatch_timer_.Stop();
    vault_timer_.Stop();
    clear_timer_.Stop();
    restore_vault_.Clear();
    tray_icon_.Remove();
    restore_hotkey_.Reset();
    paste_hotkey_.Reset();
    wts_session_.Reset();
    clipboard_listener_.Reset();
    window_.Reset();
    policy_.ResetSecrets();
}

int ClipboardDaemon::Run() {
    ComInitGuard com_init(COINIT_APARTMENTTHREADED);
    if (!com_init.Succeeded()) {
        LogMetadata("CoInitializeEx(STA) warning hr=" + std::to_string(static_cast<long>(com_init.Result())));
    }

    // Guarantees SettingsWindow COM/WebView2 objects tear down strictly BEFORE CoUninitialize().
    struct SettingsShutdownGuard {
        std::unique_ptr<clipshield::ui::SettingsWindow>& window_ref;
        ~SettingsShutdownGuard() noexcept {
            if (window_ref) {
                window_ref->CloseAndDestroy();
                window_ref.reset();
            }
        }
    } settings_shutdown{settings_window_};

    fmt_history_ = ::RegisterClipboardFormatW(L"CanIncludeInClipboardHistory");
    if (fmt_history_ == 0) {
        std::cerr << "[ClipShield Daemon] RegisterClipboardFormatW(CanIncludeInClipboardHistory) failed: "
                  << ::GetLastError() << "\n";
        return 1;
    }
    fmt_cloud_ = ::RegisterClipboardFormatW(L"CanUploadToCloudClipboard");
    if (fmt_cloud_ == 0) {
        std::cerr << "[ClipShield Daemon] RegisterClipboardFormatW(CanUploadToCloudClipboard) failed: "
                  << ::GetLastError() << "\n";
        return 1;
    }
    msg_taskbar_created_ = ::RegisterWindowMessageW(L"TaskbarCreated");
    msg_open_settings_ = ::RegisterWindowMessageW(kOpenSettingsMessageName);

    const HINSTANCE hinstance = ::GetModuleHandleW(nullptr);
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = &ClipboardDaemon::WndProc;
    wc.hInstance = hinstance;
    wc.lpszClassName = kDaemonWindowClassName;

    if (::RegisterClassExW(&wc) == 0) {
        const DWORD err = ::GetLastError();
        if (err != ERROR_CLASS_ALREADY_EXISTS) {
            std::cerr << "[ClipShield Daemon] RegisterClassExW failed: " << err << "\n";
            return 1;
        }
    }

    // Hidden top-level tool window: supports TaskbarCreated broadcasts and TrackPopupMenuEx.
    HWND raw_hwnd = ::CreateWindowExW(
        WS_EX_TOOLWINDOW,
        kDaemonWindowClassName,
        L"ClipShield Clipboard Daemon",
        WS_POPUP,
        0, 0, 0, 0,
        nullptr,
        nullptr,
        hinstance,
        this);
    if (raw_hwnd == nullptr) {
        std::cerr << "[ClipShield Daemon] CreateWindowExW failed: " << ::GetLastError() << "\n";
        return 1;
    }

    window_.Reset(raw_hwnd);
    g_daemon_hwnd.store(raw_hwnd, std::memory_order_release);

    if (::SetConsoleCtrlHandler(&ConsoleCtrlHandler, TRUE) == FALSE) {
        std::cerr << "[ClipShield Daemon] SetConsoleCtrlHandler failed: " << ::GetLastError() << "\n";
        return 1;
    }

    if (!clipboard_listener_.Attach(raw_hwnd)) {
        std::cerr << "[ClipShield Daemon] AddClipboardFormatListener failed: "
                  << clipboard_listener_.LastError() << "\n";
        (void)::SetConsoleCtrlHandler(&ConsoleCtrlHandler, FALSE);
        return 1;
    }

    if (!wts_session_.Attach(raw_hwnd, NOTIFY_FOR_THIS_SESSION)) {
        std::cerr << "[ClipShield Daemon] WTSRegisterSessionNotification failed: "
                  << wts_session_.LastError() << "\n";
        (void)::SetConsoleCtrlHandler(&ConsoleCtrlHandler, FALSE);
        return 1;
    }

    if (!paste_hotkey_.Attach(raw_hwnd, kHotkeySanitizePasteId, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, 'V')) {
        LogMetadata("RegisterHotKey(Ctrl+Alt+V) failed err=" + std::to_string(paste_hotkey_.LastError()));
    }
    if (!restore_hotkey_.Attach(raw_hwnd, kHotkeyRestoreId, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, 'R')) {
        LogMetadata("RegisterHotKey(Ctrl+Alt+R) failed err=" + std::to_string(restore_hotkey_.LastError()));
    }

    HICON shared_icon = reinterpret_cast<HICON>(::LoadImageW(
        hinstance,
        MAKEINTRESOURCEW(IDI_CLIPSHIELD_APP),
        IMAGE_ICON,
        ::GetSystemMetrics(SM_CXSMICON),
        ::GetSystemMetrics(SM_CYSMICON),
        LR_SHARED));
    if (shared_icon == nullptr) {
        shared_icon = ::LoadIconW(nullptr, MAKEINTRESOURCEW(32518)); // IDI_SHIELD
    }
    if (shared_icon == nullptr) {
        shared_icon = ::LoadIconW(nullptr, MAKEINTRESOURCEW(32512)); // IDI_APPLICATION
    }
    if (!tray_icon_.Add(raw_hwnd, kTrayIconUid, kTrayCallbackMsg, shared_icon, L"ClipShield - Active")) {
        LogMetadata("Shell_NotifyIconW(NIM_ADD) failed err=" + std::to_string(tray_icon_.LastError()));
    }

    LogMetadata("Daemon started (clear_seconds=" + std::to_string(config_.clear_after_seconds) +
                ", vault_seconds=" + std::to_string(config_.vault_timeout_seconds) + ")");

    MSG msg{};
    BOOL gm_res = 0;
    while ((gm_res = ::GetMessageW(&msg, nullptr, 0, 0)) > 0) {
        ::TranslateMessage(&msg);
        ::DispatchMessageW(&msg);
    }

    const int exit_code = (gm_res == -1) ? 1 : 0;
    if (gm_res == -1) {
        std::cerr << "[ClipShield Daemon] GetMessageW failed: " << ::GetLastError() << "\n";
    }

    (void)::SetConsoleCtrlHandler(&ConsoleCtrlHandler, FALSE);
    g_daemon_hwnd.store(nullptr, std::memory_order_release);
    LogMetadata("Daemon stopped cleanly");
    return exit_code;
}

LRESULT CALLBACK ClipboardDaemon::WndProc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    if (msg == WM_NCCREATE) {
        const auto* cs = reinterpret_cast<const CREATESTRUCTW*>(lparam);
        if (cs != nullptr && cs->lpCreateParams != nullptr) {
            ::SetWindowLongPtrW(
                hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
        }
        return ::DefWindowProcW(hwnd, msg, wparam, lparam);
    }

    auto* self = reinterpret_cast<ClipboardDaemon*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (self != nullptr) {
        return self->HandleMessage(hwnd, msg, wparam, lparam);
    }
    return ::DefWindowProcW(hwnd, msg, wparam, lparam);
}

LRESULT ClipboardDaemon::HandleMessage(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    if (msg_taskbar_created_ != 0 && msg == msg_taskbar_created_) {
        if (tray_icon_.Recreate()) {
            LogMetadata("Tray icon recreated after TaskbarCreated");
        }
        return 0;
    }
    if (msg_open_settings_ != 0 && msg == msg_open_settings_) {
        OpenSettingsWindow();
        return 0;
    }

    switch (msg) {
        case WM_CLIPBOARDUPDATE:
            HandleClipboardUpdate();
            return 0;

        case WM_TIMER:
            if (wparam == kAutoClearTimerId) {
                HandleAutoClearTimer();
            } else if (wparam == kVaultExpireTimerId) {
                HandleVaultExpireTimer();
            } else if (wparam == kPasteDispatchTimerId) {
                HandlePasteDispatchTimer();
            }
            return 0;

        case WM_WTSSESSION_CHANGE:
            HandleSessionChange(wparam);
            return 0;

        case WM_HOTKEY:
            HandleHotKey(static_cast<int>(wparam));
            return 0;

        case kTrayCallbackMsg:
            HandleTrayCallback(lparam);
            return 0;

        case WM_CLOSE:
            (void)::DestroyWindow(hwnd);
            return 0;

        case WM_DESTROY:
            HandleDestroy();
            ::PostQuitMessage(0);
            return 0;

        default:
            return ::DefWindowProcW(hwnd, msg, wparam, lparam);
    }
}

void ClipboardDaemon::HandleClipboardUpdate() {
    const DWORD current_seq = ::GetClipboardSequenceNumber();
    if (policy_.ShouldIgnoreSequence(current_seq)) {
        return;
    }
    if (policy_.HandleOwnedUpdate(::GetClipboardOwner() == window_.Get(), current_seq)) {
        LogMetadata("Absorbed owned clipboard update seq=" + std::to_string(current_seq));
        return;
    }

    if (policy_.IsPaused()) {
        clear_timer_.Stop();
        return;
    }

    const auto source_app = GetClipboardSourceProcessName();
    if (IsProcessExcluded(source_app, config_.excluded_apps)) {
        clear_timer_.Stop();
        policy_.OnCleanClipboard();
        LogMetadata("Skipped clipboard from excluded process: " + *source_app);
        PushLiveStateToUi();
        return;
    }

    // Any new external clipboard update cancels a pending clear timer from prior secrets.
    clear_timer_.Stop();

    if (::IsClipboardFormatAvailable(CF_UNICODETEXT) == FALSE) {
        policy_.OnCleanClipboard();
        LogMetadata("Clipboard seq=" + std::to_string(current_seq) + " ignored (non-Unicode format)");
        PushLiveStateToUi();
        return;
    }

    std::wstring wtext;
    ScopedWStringWipe wtext_wipe{wtext};
    std::string utf8_text;
    ScopedStringWipeLocal utf8_wipe{utf8_text};
    DWORD observed_seq = current_seq;
    bool already_suppressed = false;

    {
        ClipboardGuard clip(window_.Get());
        if (!clip.IsOpen()) {
            LogMetadata("OpenClipboard failed err=" + std::to_string(clip.LastError()));
            return;
        }

        observed_seq = ::GetClipboardSequenceNumber();
        if (policy_.ShouldIgnoreSequence(observed_seq)) {
            return;
        }
        if (policy_.HandleOwnedUpdate(::GetClipboardOwner() == window_.Get(), observed_seq)) {
            LogMetadata("Absorbed owned clipboard update seq=" + std::to_string(observed_seq));
            return;
        }

        HANDLE hdata = ::GetClipboardData(CF_UNICODETEXT);
        if (hdata == nullptr) {
            policy_.OnCleanClipboard();
            return;
        }

        const SIZE_T byte_size = ::GlobalSize(hdata);
        if (policy_.ShouldIgnoreByteSize(static_cast<std::size_t>(byte_size))) {
            policy_.OnCleanClipboard();
            LogMetadata("Clipboard seq=" + std::to_string(observed_seq) +
                        " skipped (bytes=" + std::to_string(byte_size) + ")");
            return;
        }

        GlobalLockGuard lock(hdata);
        if (lock.Data() == nullptr) {
            LogMetadata("GlobalLock failed err=" + std::to_string(lock.LastError()));
            return;
        }

        const std::size_t max_wchars = lock.ByteSize() / sizeof(wchar_t);
        const wchar_t* raw_wstr = static_cast<const wchar_t*>(lock.Data());
        if (!Utf16BufferToUtf8(raw_wstr, max_wchars, utf8_text)) {
            policy_.OnCleanClipboard();
            LogMetadata("Clipboard seq=" + std::to_string(observed_seq) + " skipped (invalid UTF-16)");
            return;
        }
        const std::size_t wlen = ::wcsnlen(raw_wstr, max_wchars);
        wtext.assign(raw_wstr, wlen);
        already_suppressed = IsClipboardAlreadySuppressed(fmt_history_, fmt_cloud_);
    } // ClipboardGuard & GlobalLockGuard released before scanning.

    if (utf8_text.empty()) {
        policy_.OnCleanClipboard();
        return;
    }

    const auto scan_res = clipshield::ScanText(utf8_text, config_.detector_config);
    if (scan_res.skipped_too_large || scan_res.findings.empty()) {
        policy_.OnCleanClipboard();
        clear_timer_.Stop();
        PushLiveStateToUi();
        return;
    }

    if (config_.verbose) {
        std::string summary = "Clipboard seq=" + std::to_string(observed_seq) +
                              " detected findings=" + std::to_string(scan_res.findings.size()) + " [";
        for (std::size_t i = 0; i < scan_res.findings.size(); ++i) {
            if (i > 0) {
                summary.append(", ");
            }
            summary.append(clipshield::FindingTypeLabel(scan_res.findings[i].type));
        }
        summary.push_back(']');
        LogMetadata(summary);
    }

    if (already_suppressed) {
        policy_.OnExternalProtectedObserved(observed_seq);
        ++blocked_events_count_;
        LogMetadata("Already protected via Win+V/Cloud flags; skipping re-write seq=" +
                    std::to_string(observed_seq));
        ArmAutoClearTimer();
        PushLiveStateToUi();
        return;
    }

    DWORD protected_seq = 0;
    if (!WriteSuppressedClipboard(wtext, observed_seq, protected_seq)) {
        policy_.OnCleanClipboard();
        clear_timer_.Stop();
        PushLiveStateToUi();
        return;
    }

    policy_.OnProtectedWrite(protected_seq);
    ++blocked_events_count_;
    LogMetadata("Applied Win+V/Cloud suppression protected_seq=" + std::to_string(protected_seq));
    ArmAutoClearTimer();
    PushLiveStateToUi();

    const std::wstring msg =
        L"Protected " + std::to_wstring(scan_res.findings.size()) +
        L" secret(s) (hidden from Win+V). Use Ctrl+Alt+V to sanitize & paste.";
    NotifyInfo(L"ClipShield", msg.c_str());
}

void ClipboardDaemon::HandleAutoClearTimer() {
    clear_timer_.Stop();
    const DWORD current_seq = ::GetClipboardSequenceNumber();
    if (!policy_.ShouldClearOnTimer(current_seq)) {
        return;
    }

    if (ClearClipboardIfSequenceMatches(current_seq)) {
        LogMetadata("Auto-clear wiped protected clipboard");
        PushLiveStateToUi();
    }
}

void ClipboardDaemon::HandleVaultExpireTimer() {
    vault_timer_.Stop();
    if (!restore_vault_.Empty()) {
        restore_vault_.Clear();
        LogMetadata("Restore vault expired and scrubbed from RAM");
        PushLiveStateToUi();
    }
}

void ClipboardDaemon::HandlePasteDispatchTimer() {
    if (!pending_paste_) {
        paste_dispatch_timer_.Stop();
        return;
    }

    if (!ArePasteModifiersOrKeyDown()) {
        pending_paste_ = false;
        paste_dispatch_timer_.Stop();
        InjectCleanPasteInput(false);
        return;
    }

    ++paste_wait_ticks_;
    if (paste_wait_ticks_ >= kPasteMaxWaitTicks) {
        pending_paste_ = false;
        paste_dispatch_timer_.Stop();
        InjectCleanPasteInput(true);
    }
}

void ClipboardDaemon::HandleSessionChange(WPARAM session_event) {
    if (!DaemonPolicyState::IsSessionLockEvent(session_event)) {
        return;
    }

    // Unconditional vault wipe on lock/disconnect even if protection is paused.
    vault_timer_.Stop();
    if (!restore_vault_.Empty()) {
        restore_vault_.Clear();
        LogMetadata("Session lock/disconnect wiped RAM restore vault");
    }

    const DWORD current_seq = ::GetClipboardSequenceNumber();
    if (policy_.ShouldClearOnSessionEvent(session_event, current_seq)) {
        clear_timer_.Stop();
        if (ClearClipboardIfSequenceMatches(current_seq)) {
            LogMetadata("Session lock/disconnect wiped protected clipboard");
        }
    } else {
        clear_timer_.Stop();
        policy_.ResetSecrets();
    }
    PushLiveStateToUi();
}

void ClipboardDaemon::HandleHotKey(int hotkey_id) {
    if (hotkey_id == kHotkeySanitizePasteId) {
        HandleSanitizeAndPaste();
    } else if (hotkey_id == kHotkeyRestoreId) {
        HandleRestoreFromClipboard();
    }
}

void ClipboardDaemon::HandleTrayCallback(LPARAM lparam) {
    if (lparam == WM_RBUTTONUP) {
        ShowTrayContextMenu();
    } else if (lparam == WM_LBUTTONDBLCLK) {
        OpenSettingsWindow();
    }
}

void ClipboardDaemon::HandleDestroy() noexcept {
    if (settings_window_) {
        settings_window_->CloseAndDestroy();
        settings_window_.reset();
    }
    g_daemon_hwnd.store(nullptr, std::memory_order_release);
    pending_paste_ = false;
    paste_dispatch_timer_.Stop();
    vault_timer_.Stop();
    clear_timer_.Stop();
    restore_vault_.Clear();
    tray_icon_.Remove();
    restore_hotkey_.Reset();
    paste_hotkey_.Reset();
    wts_session_.Reset();
    clipboard_listener_.Reset();
    (void)window_.Release();
    policy_.ResetSecrets();
}

void ClipboardDaemon::HandleSanitizeAndPaste() {
    if (::IsClipboardFormatAvailable(CF_UNICODETEXT) == FALSE) {
        LogMetadata("Ctrl+Alt+V: non-Unicode clipboard; pasting unchanged");
        StartPasteSequence();
        return;
    }

    std::wstring wtext;
    ScopedWStringWipe wtext_wipe{wtext};
    std::string utf8_text;
    ScopedStringWipeLocal utf8_wipe{utf8_text};
    DWORD observed_seq = 0;

    {
        ClipboardGuard clip(window_.Get());
        if (!clip.IsOpen()) {
            LogMetadata("Ctrl+Alt+V: OpenClipboard failed err=" + std::to_string(clip.LastError()));
            return;
        }

        observed_seq = ::GetClipboardSequenceNumber();
        HANDLE hdata = ::GetClipboardData(CF_UNICODETEXT);
        if (hdata == nullptr) {
            return;
        }

        const SIZE_T byte_size = ::GlobalSize(hdata);
        if (policy_.ShouldIgnoreByteSize(static_cast<std::size_t>(byte_size))) {
            LogMetadata("Ctrl+Alt+V: skipped oversized/empty payload");
            StartPasteSequence();
            return;
        }

        GlobalLockGuard lock(hdata);
        if (lock.Data() == nullptr) {
            LogMetadata("Ctrl+Alt+V: GlobalLock failed err=" + std::to_string(lock.LastError()));
            return;
        }

        const std::size_t max_wchars = lock.ByteSize() / sizeof(wchar_t);
        const wchar_t* raw_wstr = static_cast<const wchar_t*>(lock.Data());
        if (!Utf16BufferToUtf8(raw_wstr, max_wchars, utf8_text)) {
            LogMetadata("Ctrl+Alt+V: invalid UTF-16 skipped");
            return;
        }
    } // ClipboardGuard & GlobalLockGuard released before sanitizing.

    if (utf8_text.empty()) {
        StartPasteSequence();
        return;
    }

    auto san_res = clipshield::SanitizeText(utf8_text, config_.detector_config);
    if (san_res.skipped_too_large || san_res.findings.empty()) {
        san_res.ClearSecrets();
        LogMetadata("Ctrl+Alt+V: no secrets found; pasting unchanged");
        StartPasteSequence();
        return;
    }

    const std::size_t finding_count = san_res.findings.size();
    std::wstring wsanitized;
    ScopedWStringWipe wsan_wipe{wsanitized};
    if (!Utf8ToUtf16(san_res.sanitized_text, wsanitized)) {
        san_res.ClearSecrets();
        LogMetadata("Ctrl+Alt+V: Utf8ToUtf16 failed");
        return;
    }

    DWORD sanitized_seq = 0;
    if (!WriteSuppressedClipboard(wsanitized, observed_seq, sanitized_seq)) {
        san_res.ClearSecrets();
        NotifyInfo(L"ClipShield", L"Clipboard changed during sanitize; paste cancelled.");
        return;
    }

    clear_timer_.Stop();
    restore_vault_.Clear();
    restore_vault_ = std::move(san_res.restore_map);
    san_res.ClearSecrets();

    policy_.OnSanitizedWrite(sanitized_seq);
    ++blocked_events_count_;
    ArmVaultExpireTimer();
    PushLiveStateToUi();

    LogMetadata("Ctrl+Alt+V: sanitized items=" + std::to_string(finding_count) +
                " seq=" + std::to_string(sanitized_seq));

    const std::wstring msg =
        L"Sanitized " + std::to_wstring(finding_count) +
        L" secret(s) and pasted safely. Use Ctrl+Alt+R to restore AI replies.";
    NotifyInfo(L"ClipShield", msg.c_str());

    StartPasteSequence();
}

void ClipboardDaemon::HandleRestoreFromClipboard() {
    if (restore_vault_.Empty()) {
        LogMetadata("Restore requested with empty RAM vault");
        NotifyInfo(L"ClipShield", L"No active restore vault in RAM.");
        return;
    }

    if (::IsClipboardFormatAvailable(CF_UNICODETEXT) == FALSE) {
        LogMetadata("Restore requested on non-Unicode clipboard");
        NotifyInfo(L"ClipShield", L"Clipboard has no text to restore.");
        return;
    }

    std::string utf8_text;
    ScopedStringWipeLocal utf8_wipe{utf8_text};
    DWORD observed_seq = 0;

    {
        ClipboardGuard clip(window_.Get());
        if (!clip.IsOpen()) {
            LogMetadata("Restore: OpenClipboard failed err=" + std::to_string(clip.LastError()));
            return;
        }

        observed_seq = ::GetClipboardSequenceNumber();
        HANDLE hdata = ::GetClipboardData(CF_UNICODETEXT);
        if (hdata == nullptr) {
            return;
        }

        const SIZE_T byte_size = ::GlobalSize(hdata);
        if (policy_.ShouldIgnoreByteSize(static_cast<std::size_t>(byte_size))) {
            LogMetadata("Restore: skipped oversized/empty payload");
            return;
        }

        GlobalLockGuard lock(hdata);
        if (lock.Data() == nullptr) {
            LogMetadata("Restore: GlobalLock failed err=" + std::to_string(lock.LastError()));
            return;
        }

        const std::size_t max_wchars = lock.ByteSize() / sizeof(wchar_t);
        const wchar_t* raw_wstr = static_cast<const wchar_t*>(lock.Data());
        if (!Utf16BufferToUtf8(raw_wstr, max_wchars, utf8_text)) {
            LogMetadata("Restore: invalid UTF-16 skipped");
            return;
        }
    }

    std::string restored = clipshield::RestoreText(utf8_text, restore_vault_);
    ScopedStringWipeLocal restored_wipe{restored};

    if (restored == utf8_text) {
        LogMetadata("Restore: no matching placeholders found in clipboard");
        NotifyInfo(L"ClipShield", L"No matching placeholders found in clipboard.");
        return;
    }

    std::wstring wrestored;
    ScopedWStringWipe wrestored_wipe{wrestored};
    if (!Utf8ToUtf16(restored, wrestored)) {
        LogMetadata("Restore: Utf8ToUtf16 failed");
        return;
    }

    DWORD protected_seq = 0;
    if (!WriteSuppressedClipboard(wrestored, observed_seq, protected_seq)) {
        NotifyInfo(L"ClipShield", L"Clipboard changed during restore; cancelled.");
        return;
    }

    policy_.OnProtectedWrite(protected_seq);
    ArmAutoClearTimer();
    PushLiveStateToUi();
    LogMetadata("Restored secrets to protected clipboard protected_seq=" + std::to_string(protected_seq));

    if (config_.clear_after_seconds > 0) {
        const std::wstring msg =
            L"Restored secrets to protected clipboard (auto-clear in " +
            std::to_wstring(config_.clear_after_seconds) + L"s).";
        NotifyInfo(L"ClipShield", msg.c_str());
    } else {
        NotifyInfo(L"ClipShield", L"Restored secrets to protected clipboard.");
    }
}

void ClipboardDaemon::TogglePauseProtection() {
    const bool next_paused = !policy_.IsPaused();
    policy_.SetPaused(next_paused);
    if (next_paused) {
        clear_timer_.Stop();
        tray_icon_.SetTooltip(L"ClipShield - Paused");
        NotifyInfo(L"ClipShield", L"Automatic clipboard protection paused.");
        LogMetadata("Protection paused by user");
    } else {
        tray_icon_.SetTooltip(L"ClipShield - Active");
        NotifyInfo(L"ClipShield", L"Automatic clipboard protection resumed.");
        LogMetadata("Protection resumed by user");
    }
    PushLiveStateToUi();
}

void ClipboardDaemon::ClearRestoreVault(bool notify_user) {
    vault_timer_.Stop();
    restore_vault_.Clear();
    LogMetadata("RAM restore vault cleared");
    if (notify_user) {
        NotifyInfo(L"ClipShield", L"RAM restore vault cleared.");
        PushLiveStateToUi();
    }
}

void ClipboardDaemon::ClearClipboardAndVaultNow() {
    clear_timer_.Stop();
    ClearRestoreVault(false);
    ClearClipboardUnconditional();
    NotifyInfo(L"ClipShield", L"Clipboard and RAM restore vault cleared.");
    PushLiveStateToUi();
}

void ClipboardDaemon::ShowTrayContextMenu() {
    MenuGuard menu(::CreatePopupMenu());
    if (!menu) {
        return;
    }

    const wchar_t* pause_label = policy_.IsPaused()
        ? L"Resume Protection"
        : L"Pause Protection";
    const UINT vault_flags = restore_vault_.Empty()
        ? (MF_STRING | MF_GRAYED)
        : MF_STRING;

    (void)::AppendMenuW(menu.Get(), MF_STRING, kMenuCmdOpenSettings, L"Settings...");
    (void)::SetMenuDefaultItem(menu.Get(), kMenuCmdOpenSettings, FALSE);
    (void)::AppendMenuW(menu.Get(), MF_SEPARATOR, 0, nullptr);
    (void)::AppendMenuW(menu.Get(), MF_STRING, kMenuCmdTogglePause, pause_label);
    (void)::AppendMenuW(menu.Get(), MF_SEPARATOR, 0, nullptr);
    (void)::AppendMenuW(menu.Get(), vault_flags, kMenuCmdRestore, L"Restore AI Response from Clipboard");
    (void)::AppendMenuW(menu.Get(), vault_flags, kMenuCmdClearVault, L"Clear Restore Vault");
    (void)::AppendMenuW(menu.Get(), MF_STRING, kMenuCmdClearClipboard, L"Clear Clipboard Now");
    (void)::AppendMenuW(menu.Get(), MF_SEPARATOR, 0, nullptr);
    (void)::AppendMenuW(menu.Get(), MF_STRING, kMenuCmdExit, L"Exit");

    POINT pt{};
    (void)::GetCursorPos(&pt);
    (void)::SetForegroundWindow(window_.Get());

    const UINT cmd = static_cast<UINT>(::TrackPopupMenuEx(
        menu.Get(),
        TPM_RIGHTALIGN | TPM_BOTTOMALIGN | TPM_RETURNCMD | TPM_NONOTIFY,
        pt.x,
        pt.y,
        window_.Get(),
        nullptr));
    (void)::PostMessageW(window_.Get(), WM_NULL, 0, 0);

    switch (cmd) {
        case kMenuCmdOpenSettings:
            OpenSettingsWindow();
            break;
        case kMenuCmdTogglePause:
            TogglePauseProtection();
            break;
        case kMenuCmdRestore:
            HandleRestoreFromClipboard();
            break;
        case kMenuCmdClearVault:
            ClearRestoreVault(true);
            break;
        case kMenuCmdClearClipboard:
            ClearClipboardAndVaultNow();
            break;
        case kMenuCmdExit:
            (void)::PostMessageW(window_.Get(), WM_CLOSE, 0, 0);
            break;
        default:
            break;
    }
}

void ClipboardDaemon::OpenSettingsWindow() {
    if (!settings_window_) {
        clipshield::ui::UiHostCallbacks callbacks;
        callbacks.get_snapshot = [this]() { return BuildLiveSnapshot(); };
        callbacks.get_config = [this]() -> const DaemonConfig& { return config_; };
        callbacks.toggle_pause = [this]() { TogglePauseProtection(); };
        callbacks.clear_clipboard = [this]() { ClearClipboardAndVaultNow(); };
        callbacks.clear_vault = [this]() { ClearRestoreVault(true); };
        callbacks.apply_and_save_config = [this](const DaemonConfig& candidate, std::string& err) {
            return ApplyAndSaveConfigFromUi(candidate, err);
        };
        callbacks.set_start_with_windows = [this](bool enabled, std::string& err) {
            const auto exe_path = GetCurrentExecutablePath();
            if (!exe_path.has_value()) {
                err = "Failed to determine current executable path.";
                return false;
            }
            const bool ok = SetStartupEnabled(enabled, *exe_path, err);
            if (ok) {
                LogMetadata(std::string("Updated Start with Windows enabled=") +
                            (enabled ? "true" : "false"));
            }
            return ok;
        };
        settings_window_ = std::make_unique<clipshield::ui::SettingsWindow>(std::move(callbacks));
    }
    settings_window_->OpenOrFocus();
}

clipshield::ui::DaemonLiveSnapshot ClipboardDaemon::BuildLiveSnapshot() const {
    clipshield::ui::DaemonLiveSnapshot snap;
    snap.paused = policy_.IsPaused();
    snap.has_active_protection = policy_.HasActiveProtection();
    snap.start_with_windows = IsStartupEnabled();
    snap.vault_entry_count = restore_vault_.Size();
    snap.blocked_events_count = blocked_events_count_;
    if (config_path_.has_value()) {
        snap.config_path = WidePathToUtf8(*config_path_);
    }
    return snap;
}

void ClipboardDaemon::PushLiveStateToUi() {
    if (settings_window_) {
        settings_window_->PushStateIfOpen(BuildLiveSnapshot(), config_);
    }
}

bool ClipboardDaemon::ApplyAndSaveConfigFromUi(
    const DaemonConfig& candidate,
    std::string& out_error) {
    const std::optional<std::filesystem::path> target_path =
        config_path_.has_value() ? config_path_ : GetDefaultConfigPath();
    if (!target_path.has_value()) {
        out_error = "LocalAppData directory unavailable; pass --config <path> on launch.";
        return false;
    }

    DaemonConfig to_apply = candidate;
    to_apply.verbose = config_.verbose;

    if (!SaveConfigFileAtomic(*target_path, to_apply, out_error)) {
        return false;
    }

    config_ = std::move(to_apply);
    config_path_ = target_path;

    if (config_.clear_after_seconds == 0) {
        clear_timer_.Stop();
    } else if (policy_.HasActiveProtection()) {
        clear_timer_.Stop();
        ArmAutoClearTimer();
    }

    vault_timer_.Stop();
    if (config_.vault_timeout_seconds > 0 && !restore_vault_.Empty()) {
        ArmVaultExpireTimer();
    }

    LogMetadata("Hot-reloaded config from Settings UI (custom_rules=" +
                std::to_string(config_.detector_config.custom_rules.size()) +
                ", excluded_apps=" + std::to_string(config_.excluded_apps.size()) +
                ", allowlist=" + std::to_string(config_.detector_config.allowlist_literals.size()) +
                ", clear_seconds=" + std::to_string(config_.clear_after_seconds) +
                ", vault_seconds=" + std::to_string(config_.vault_timeout_seconds) + ")");
    return true;
}

void ClipboardDaemon::StartPasteSequence() {
    if (!ArePasteModifiersOrKeyDown()) {
        pending_paste_ = false;
        paste_dispatch_timer_.Stop();
        InjectCleanPasteInput(false);
        return;
    }

    pending_paste_ = true;
    paste_wait_ticks_ = 0;
    if (!paste_dispatch_timer_.Start(window_.Get(), kPasteDispatchTimerId, kPastePollIntervalMs)) {
        pending_paste_ = false;
        InjectCleanPasteInput(true);
    }
}

void ClipboardDaemon::InjectCleanPasteInput(bool force_release_modifiers) {
    if (!force_release_modifiers) {
        std::array<INPUT, 4> inputs = {{
            MakeKeyInput(VK_LCONTROL, 0),
            MakeKeyInput('V', 0),
            MakeKeyInput('V', KEYEVENTF_KEYUP),
            MakeKeyInput(VK_LCONTROL, KEYEVENTF_KEYUP),
        }};
        (void)::SendInput(static_cast<UINT>(inputs.size()), inputs.data(), sizeof(INPUT));
        return;
    }

    // Timeout path: temporarily suspend Ctrl+Alt+V hotkey to avoid re-triggering.
    paste_hotkey_.Reset();

    const bool rctrl_down = IsKeyDown(VK_RCONTROL);
    const bool lalt_down = IsKeyDown(VK_LMENU);
    const bool ralt_down = IsKeyDown(VK_RMENU);
    const bool v_down = IsKeyDown('V');

    std::array<INPUT, 9> inputs{};
    UINT count = 0;

    // Put VK_LCONTROL down first so releasing Alt does not focus the target window's menu bar.
    inputs[count++] = MakeKeyInput(VK_LCONTROL, 0);
    if (lalt_down) {
        inputs[count++] = MakeKeyInput(VK_LMENU, KEYEVENTF_KEYUP);
    }
    if (ralt_down) {
        inputs[count++] = MakeKeyInput(VK_RMENU, KEYEVENTF_KEYUP | KEYEVENTF_EXTENDEDKEY);
    }
    if (rctrl_down) {
        inputs[count++] = MakeKeyInput(VK_RCONTROL, KEYEVENTF_KEYUP | KEYEVENTF_EXTENDEDKEY);
    }
    if (v_down) {
        inputs[count++] = MakeKeyInput('V', KEYEVENTF_KEYUP);
    }

    inputs[count++] = MakeKeyInput('V', 0);
    inputs[count++] = MakeKeyInput('V', KEYEVENTF_KEYUP);
    inputs[count++] = MakeKeyInput(VK_LCONTROL, KEYEVENTF_KEYUP);

    (void)::SendInput(count, inputs.data(), sizeof(INPUT));

    if (!paste_hotkey_.Attach(window_.Get(), kHotkeySanitizePasteId, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, 'V')) {
        LogMetadata("Re-registering Ctrl+Alt+V hotkey failed err=" + std::to_string(paste_hotkey_.LastError()));
    }
}

bool ClipboardDaemon::WriteSuppressedClipboard(
    std::wstring_view wtext,
    std::optional<DWORD> expected_seq,
    DWORD& out_new_seq) {
    UniqueHGlobal h_text = MakeUnicodeTextHandle(wtext);
    UniqueHGlobal h_history = MakeDwordFlagHandle(0);
    UniqueHGlobal h_cloud = MakeDwordFlagHandle(0);
    if (!h_text || !h_history || !h_cloud) {
        LogMetadata("GlobalAlloc failed while preparing suppressed clipboard");
        return false;
    }

    {
        ClipboardGuard clip(window_.Get());
        if (!clip.IsOpen()) {
            LogMetadata("OpenClipboard failed err=" + std::to_string(clip.LastError()));
            return false;
        }

        if (expected_seq.has_value() && ::GetClipboardSequenceNumber() != *expected_seq) {
            LogMetadata("Skipped clipboard write because content changed during operation");
            return false;
        }

        if (::EmptyClipboard() == FALSE) {
            LogMetadata("EmptyClipboard failed err=" + std::to_string(::GetLastError()));
            return false;
        }

        if (::SetClipboardData(CF_UNICODETEXT, h_text.Get()) != nullptr) {
            (void)h_text.Release();
        } else {
            LogMetadata("SetClipboardData(CF_UNICODETEXT) failed err=" + std::to_string(::GetLastError()));
            return false;
        }

        if (::SetClipboardData(fmt_history_, h_history.Get()) != nullptr) {
            (void)h_history.Release();
        } else {
            LogMetadata("SetClipboardData(CanIncludeInClipboardHistory) failed err=" +
                        std::to_string(::GetLastError()));
        }

        if (::SetClipboardData(fmt_cloud_, h_cloud.Get()) != nullptr) {
            (void)h_cloud.Release();
        } else {
            LogMetadata("SetClipboardData(CanUploadToCloudClipboard) failed err=" +
                        std::to_string(::GetLastError()));
        }
    } // CloseClipboard() completes and Windows finishes legacy format synthesis.

    if (::GetClipboardOwner() != window_.Get()) {
        LogMetadata("Clipboard ownership changed right after CloseClipboard; skipping lock");
        return false;
    }

    out_new_seq = ::GetClipboardSequenceNumber();
    return true;
}

bool ClipboardDaemon::ClearClipboardIfSequenceMatches(DWORD expected_seq) {
    {
        ClipboardGuard clip(window_.Get());
        if (!clip.IsOpen()) {
            LogMetadata("OpenClipboard failed during wipe err=" + std::to_string(clip.LastError()));
            return false;
        }

        if (::GetClipboardSequenceNumber() != expected_seq) {
            policy_.OnCleanClipboard();
            LogMetadata("Skipped wipe because user copied new clipboard content");
            return false;
        }

        if (::EmptyClipboard() == FALSE) {
            LogMetadata("EmptyClipboard failed during wipe err=" + std::to_string(::GetLastError()));
            return false;
        }
    } // CloseClipboard() completes before capturing final sequence number.

    const DWORD post_clear_seq = ::GetClipboardSequenceNumber();
    policy_.OnClearedByDaemon(post_clear_seq);
    return true;
}

void ClipboardDaemon::ClearClipboardUnconditional() {
    {
        ClipboardGuard clip(window_.Get());
        if (!clip.IsOpen()) {
            LogMetadata("ClearClipboardNow: OpenClipboard failed err=" + std::to_string(clip.LastError()));
            return;
        }
        if (::EmptyClipboard() == FALSE) {
            LogMetadata("ClearClipboardNow: EmptyClipboard failed err=" + std::to_string(::GetLastError()));
            return;
        }
    }
    const DWORD post_clear_seq = ::GetClipboardSequenceNumber();
    policy_.OnClearedByDaemon(post_clear_seq);
}

void ClipboardDaemon::ArmAutoClearTimer() {
    if (config_.clear_after_seconds == 0) {
        return;
    }
    const UINT ms = static_cast<UINT>(config_.clear_after_seconds * 1000U);
    if (clear_timer_.Start(window_.Get(), kAutoClearTimerId, ms)) {
        LogMetadata("Auto-clear timer armed seconds=" + std::to_string(config_.clear_after_seconds));
    } else {
        LogMetadata("SetTimer failed err=" + std::to_string(clear_timer_.LastError()));
    }
}

void ClipboardDaemon::ArmVaultExpireTimer() {
    vault_timer_.Stop();
    if (config_.vault_timeout_seconds == 0) {
        return;
    }
    const UINT ms = static_cast<UINT>(config_.vault_timeout_seconds * 1000U);
    if (vault_timer_.Start(window_.Get(), kVaultExpireTimerId, ms)) {
        LogMetadata("Vault expiration timer armed seconds=" + std::to_string(config_.vault_timeout_seconds));
    } else {
        LogMetadata("Vault SetTimer failed err=" + std::to_string(vault_timer_.LastError()));
    }
}

void ClipboardDaemon::NotifyInfo(const wchar_t* title, const wchar_t* body) noexcept {
    if (config_.notifications_enabled) {
        tray_icon_.ShowBalloonInfo(title, body);
    }
}

void ClipboardDaemon::LogMetadata(std::string_view message) const {
    if (config_.verbose) {
        std::cout << "[ClipShield Daemon] " << message << "\n";
    }
}

} // namespace clipshield::daemon
