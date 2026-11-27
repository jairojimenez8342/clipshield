#include "foreground_app.hpp"

#include <limits>

namespace clipshield::daemon {

namespace {

char ToLowerAsciiSafe(char ch) noexcept {
    if (ch >= 'A' && ch <= 'Z') {
        return static_cast<char>(ch + ('a' - 'A'));
    }
    return ch;
}

bool WideToUtf8Simple(std::wstring_view wstr, std::string& out) {
    out.clear();
    if (wstr.empty()) {
        return true;
    }
    if (wstr.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)())) {
        return false;
    }
    const int src_len = static_cast<int>(wstr.size());
    const int needed = ::WideCharToMultiByte(
        CP_UTF8, 0, wstr.data(), src_len, nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return false;
    }
    out.resize(static_cast<std::size_t>(needed));
    const int written = ::WideCharToMultiByte(
        CP_UTF8, 0, wstr.data(), src_len, out.data(), needed, nullptr, nullptr);
    if (written != needed) {
        out.clear();
        return false;
    }
    return true;
}

} // namespace

std::optional<std::string> NormalizeExecutableName(std::string_view name) {
    if (name.empty() || name.size() > 260) {
        return std::nullopt;
    }

    std::string normalized;
    normalized.reserve(name.size());
    for (char ch : name) {
        const unsigned char uch = static_cast<unsigned char>(ch);
        if (uch < 0x20 || uch == 0x7F || ch == '\\' || ch == '/') {
            return std::nullopt;
        }
        normalized.push_back(ToLowerAsciiSafe(ch));
    }
    return normalized;
}

std::optional<std::string> ExtractLowercaseExecutableName(std::wstring_view full_path) {
    if (full_path.empty()) {
        return std::nullopt;
    }
    if (full_path.back() == L'\\' || full_path.back() == L'/') {
        return std::nullopt;
    }

    const std::size_t slash_pos = full_path.find_last_of(L"\\/");
    const std::wstring_view filename = (slash_pos == std::wstring_view::npos)
        ? full_path
        : full_path.substr(slash_pos + 1);
    if (filename.empty()) {
        return std::nullopt;
    }

    std::string utf8_name;
    if (!WideToUtf8Simple(filename, utf8_name)) {
        return std::nullopt;
    }
    return NormalizeExecutableName(utf8_name);
}

std::optional<std::string> GetProcessNameForWindow(HWND hwnd) noexcept {
    if (hwnd == nullptr) {
        return std::nullopt;
    }

    DWORD pid = 0;
    (void)::GetWindowThreadProcessId(hwnd, &pid);
    if (pid == 0) {
        return std::nullopt;
    }

    KernelHandleGuard process(::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!process) {
        // Fail-safe on ERROR_ACCESS_DENIED (e.g., elevated UAC process).
        return std::nullopt;
    }

    wchar_t stack_buf[1024]{};
    DWORD len = static_cast<DWORD>(sizeof(stack_buf) / sizeof(stack_buf[0]));
    if (::QueryFullProcessImageNameW(process.Get(), 0, stack_buf, &len) != FALSE && len > 0) {
        return ExtractLowercaseExecutableName(std::wstring_view(stack_buf, len));
    }

    if (::GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
        std::wstring long_buf(4096, L'\0');
        DWORD long_len = static_cast<DWORD>(long_buf.size());
        if (::QueryFullProcessImageNameW(process.Get(), 0, long_buf.data(), &long_len) != FALSE &&
            long_len > 0) {
            return ExtractLowercaseExecutableName(std::wstring_view(long_buf.data(), long_len));
        }
    }

    return std::nullopt;
}

std::optional<std::string> GetForegroundProcessName() noexcept {
    return GetProcessNameForWindow(::GetForegroundWindow());
}

std::optional<std::string> GetClipboardSourceProcessName() noexcept {
    if (auto owner_name = GetProcessNameForWindow(::GetClipboardOwner())) {
        return owner_name;
    }
    return GetForegroundProcessName();
}

bool IsProcessExcluded(
    std::optional<std::string_view> process_name,
    const std::vector<std::string>& excluded_apps) noexcept {
    if (!process_name.has_value() || process_name->empty() || excluded_apps.empty()) {
        return false;
    }

    for (const std::string& excluded : excluded_apps) {
        if (excluded.size() != process_name->size()) {
            continue;
        }
        bool match = true;
        for (std::size_t i = 0; i < excluded.size(); ++i) {
            if (ToLowerAsciiSafe((*process_name)[i]) != ToLowerAsciiSafe(excluded[i])) {
                match = false;
                break;
            }
        }
        if (match) {
            return true;
        }
    }
    return false;
}

} // namespace clipshield::daemon
