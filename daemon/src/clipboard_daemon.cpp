#include "clipboard_daemon.hpp"
#include "clipshield/detector.hpp"

#include <atomic>
#include <cstring>
#include <cwchar>
#include <iostream>
#include <limits>
#include <string>

namespace clipshield::daemon {

namespace {

constexpr UINT_PTR kAutoClearTimerId = 1;
constexpr wchar_t kDaemonWindowClass[] = L"ClipShieldDaemonMessageWindow";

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

bool ParseStrictUint32(std::string_view raw, std::uint32_t max_val, std::uint32_t& out) noexcept {
    if (raw.empty()) {
        return false;
    }
    std::uint64_t acc = 0;
    for (char ch : raw) {
        if (ch < '0' || ch > '9') {
            return false;
        }
        acc = acc * 10ULL + static_cast<std::uint64_t>(ch - '0');
        if (acc > max_val) {
            return false;
        }
    }
    out = static_cast<std::uint32_t>(acc);
    return true;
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
    } // GlobalUnlock strictly runs before SetClipboardData.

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

} // namespace

bool ParseDaemonArgs(
    int argc,
    char* argv[],
    DaemonConfig& out_config,
    bool& out_show_help,
    std::string& out_error) {
    out_config = DaemonConfig{};
    out_show_help = false;
    out_error.clear();

    for (int i = 1; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        if (arg == "--help" || arg == "-h") {
            out_show_help = true;
            return true;
        }
        if (arg == "--verbose" || arg == "-v") {
            out_config.verbose = true;
            continue;
        }
        if (arg == "--clear-seconds") {
            if (i + 1 >= argc) {
                out_error = "Missing value for --clear-seconds.";
                return false;
            }
            std::uint32_t seconds = 0;
            if (!ParseStrictUint32(argv[++i], kMaxClearAfterSeconds, seconds)) {
                out_error = "Invalid --clear-seconds value (expected integer 0..86400).";
                return false;
            }
            out_config.clear_after_seconds = seconds;
            continue;
        }
        out_error = "Unknown argument: " + std::string(arg);
        return false;
    }

    return true;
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

bool DaemonPolicyState::ShouldClearOnSessionEvent(WPARAM session_event, DWORD current_seq) const noexcept {
    if (!protected_seq_.has_value() || *protected_seq_ != current_seq) {
        return false;
    }
    return session_event == WTS_SESSION_LOCK ||
           session_event == WTS_CONSOLE_DISCONNECT ||
           session_event == WTS_REMOTE_DISCONNECT;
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
        // NUL terminator missing inside the GlobalSize-bounded buffer.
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

ClipboardDaemon::ClipboardDaemon(DaemonConfig config)
    : config_(config) {}

ClipboardDaemon::~ClipboardDaemon() noexcept {
    g_daemon_hwnd.store(nullptr, std::memory_order_release);
    clear_timer_.Stop();
    wts_session_.Reset();
    clipboard_listener_.Reset();
    window_.Reset();
    policy_.ResetSecrets();
}

int ClipboardDaemon::Run() {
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

    const HINSTANCE hinstance = ::GetModuleHandleW(nullptr);
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = &ClipboardDaemon::WndProc;
    wc.hInstance = hinstance;
    wc.lpszClassName = kDaemonWindowClass;

    if (::RegisterClassExW(&wc) == 0) {
        const DWORD err = ::GetLastError();
        if (err != ERROR_CLASS_ALREADY_EXISTS) {
            std::cerr << "[ClipShield Daemon] RegisterClassExW failed: " << err << "\n";
            return 1;
        }
    }

    HWND raw_hwnd = ::CreateWindowExW(
        0,
        kDaemonWindowClass,
        L"ClipShield Clipboard Daemon",
        0,
        0, 0, 0, 0,
        HWND_MESSAGE,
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

    LogMetadata("Daemon started (clear_seconds=" + std::to_string(config_.clear_after_seconds) + ")");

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
    switch (msg) {
        case WM_CLIPBOARDUPDATE:
            HandleClipboardUpdate();
            return 0;

        case WM_TIMER:
            if (wparam == kAutoClearTimerId) {
                HandleAutoClearTimer();
            }
            return 0;

        case WM_WTSSESSION_CHANGE:
            HandleSessionChange(wparam);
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

    // Any new external clipboard update cancels a pending clear timer from prior secrets.
    clear_timer_.Stop();

    if (::IsClipboardFormatAvailable(CF_UNICODETEXT) == FALSE) {
        policy_.OnCleanClipboard();
        LogMetadata("Clipboard seq=" + std::to_string(current_seq) + " ignored (non-Unicode format)");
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

    const auto scan_res = clipshield::ScanText(utf8_text);
    if (scan_res.skipped_too_large || scan_res.findings.empty()) {
        policy_.OnCleanClipboard();
        clear_timer_.Stop();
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
        LogMetadata("Already protected via Win+V/Cloud flags; skipping re-write seq=" +
                    std::to_string(observed_seq));
        ArmAutoClearTimer();
        return;
    }

    DWORD protected_seq = 0;
    if (!WriteProtectedClipboardWithFlags(wtext, observed_seq, protected_seq)) {
        policy_.OnCleanClipboard();
        clear_timer_.Stop();
        return;
    }

    policy_.OnProtectedWrite(protected_seq);
    LogMetadata("Applied Win+V/Cloud suppression protected_seq=" + std::to_string(protected_seq));
    ArmAutoClearTimer();
}

void ClipboardDaemon::HandleAutoClearTimer() {
    clear_timer_.Stop();
    const DWORD current_seq = ::GetClipboardSequenceNumber();
    if (!policy_.ShouldClearOnTimer(current_seq)) {
        return;
    }

    if (ClearClipboardIfSequenceMatches(current_seq)) {
        LogMetadata("Auto-clear wiped protected clipboard");
    }
}

void ClipboardDaemon::HandleSessionChange(WPARAM session_event) {
    const DWORD current_seq = ::GetClipboardSequenceNumber();
    if (!policy_.ShouldClearOnSessionEvent(session_event, current_seq)) {
        return;
    }

    clear_timer_.Stop();
    if (ClearClipboardIfSequenceMatches(current_seq)) {
        LogMetadata("Session lock/disconnect wiped protected clipboard");
    }
}

void ClipboardDaemon::HandleDestroy() noexcept {
    g_daemon_hwnd.store(nullptr, std::memory_order_release);
    clear_timer_.Stop();
    wts_session_.Reset();
    clipboard_listener_.Reset();
    (void)window_.Release();
    policy_.ResetSecrets();
}

bool ClipboardDaemon::WriteProtectedClipboardWithFlags(
    std::wstring_view wtext,
    DWORD expected_seq,
    DWORD& out_new_seq) {
    UniqueHGlobal h_text = MakeUnicodeTextHandle(wtext);
    UniqueHGlobal h_history = MakeDwordFlagHandle(0);
    UniqueHGlobal h_cloud = MakeDwordFlagHandle(0);
    if (!h_text || !h_history || !h_cloud) {
        LogMetadata("GlobalAlloc failed while preparing protected clipboard");
        return false;
    }

    {
        ClipboardGuard clip(window_.Get());
        if (!clip.IsOpen()) {
            LogMetadata("OpenClipboard failed for protection err=" + std::to_string(clip.LastError()));
            return false;
        }

        // TOCTOU check: abort if another app replaced clipboard during scan.
        if (::GetClipboardSequenceNumber() != expected_seq) {
            LogMetadata("Skipped re-write because clipboard changed during scan");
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
    } // CloseClipboard() completes and Windows finishes legacy format synthesis (CF_LOCALE/TEXT/OEMTEXT).

    // Verify ownership AFTER CloseClipboard() so we never latch onto another app's newer write.
    if (::GetClipboardOwner() != window_.Get()) {
        LogMetadata("Clipboard ownership changed right after CloseClipboard; skipping protection lock");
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

void ClipboardDaemon::LogMetadata(std::string_view message) const {
    if (config_.verbose) {
        std::cout << "[ClipShield Daemon] " << message << "\n";
    }
}

} // namespace clipshield::daemon
