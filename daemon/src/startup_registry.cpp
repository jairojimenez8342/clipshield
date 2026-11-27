#include "startup_registry.hpp"

#include <vector>

namespace clipshield::daemon {

namespace {

bool IsAsciiAlphaWide(wchar_t ch) noexcept {
    return (ch >= L'A' && ch <= L'Z') || (ch >= L'a' && ch <= L'z');
}

bool IsAbsoluteWindowsPath(std::wstring_view path) noexcept {
    if (path.size() >= 3 && IsAsciiAlphaWide(path[0]) && path[1] == L':' &&
        (path[2] == L'\\' || path[2] == L'/')) {
        return true;
    }
    if (path.size() >= 5 && path[0] == L'\\' && path[1] == L'\\' && path[2] != L'\\') {
        return true;
    }
    return false;
}

} // namespace

std::optional<std::wstring> FormatStartupCommand(std::wstring_view executable_path) {
    if (executable_path.empty() || executable_path.size() > 32767) {
        return std::nullopt;
    }

    for (wchar_t ch : executable_path) {
        if (ch < 0x20 || ch == 0x7F || ch == L'"') {
            return std::nullopt;
        }
    }

    if (!IsAbsoluteWindowsPath(executable_path)) {
        return std::nullopt;
    }

    std::wstring quoted;
    quoted.reserve(executable_path.size() + 2);
    quoted.push_back(L'"');
    quoted.append(executable_path);
    quoted.push_back(L'"');
    return quoted;
}

std::optional<std::wstring> GetCurrentExecutablePath() {
    std::wstring buf(1024, L'\0');
    for (int attempt = 0; attempt < 6; ++attempt) {
        const DWORD cap = static_cast<DWORD>(buf.size());
        ::SetLastError(NO_ERROR);
        const DWORD written = ::GetModuleFileNameW(nullptr, buf.data(), cap);
        const DWORD err = ::GetLastError();
        if (written == 0) {
            return std::nullopt;
        }
        if (written < cap && err != ERROR_INSUFFICIENT_BUFFER) {
            buf.resize(written);
            return buf;
        }
        if (buf.size() >= 32768) {
            return std::nullopt;
        }
        buf.resize(buf.size() * 2);
    }
    return std::nullopt;
}

bool IsStartupEnabled(
    HKEY root_key,
    std::wstring_view subkey,
    std::wstring_view value_name) noexcept {
    if (subkey.empty() || value_name.empty()) {
        return false;
    }

    const std::wstring subkey_str(subkey);
    const std::wstring value_str(value_name);

    DWORD cb_bytes = 0;
    const LONG query_res = ::RegGetValueW(
        root_key,
        subkey_str.c_str(),
        value_str.c_str(),
        RRF_RT_REG_SZ,
        nullptr,
        nullptr,
        &cb_bytes);
    if (query_res != ERROR_SUCCESS || cb_bytes <= sizeof(wchar_t)) {
        return false;
    }

    std::wstring value_buf(cb_bytes / sizeof(wchar_t) + 1, L'\0');
    DWORD read_bytes = static_cast<DWORD>(value_buf.size() * sizeof(wchar_t));
    const LONG read_res = ::RegGetValueW(
        root_key,
        subkey_str.c_str(),
        value_str.c_str(),
        RRF_RT_REG_SZ,
        nullptr,
        value_buf.data(),
        &read_bytes);
    return read_res == ERROR_SUCCESS && !value_buf.empty() && value_buf[0] != L'\0';
}

bool SetStartupEnabled(
    bool enabled,
    std::wstring_view executable_path,
    std::string& out_error,
    HKEY root_key,
    std::wstring_view subkey,
    std::wstring_view value_name) {
    out_error.clear();
    if (subkey.empty() || value_name.empty()) {
        out_error = "Startup registry subkey or value name is empty.";
        return false;
    }

    const std::wstring subkey_str(subkey);
    const std::wstring value_str(value_name);

    if (enabled) {
        const auto quoted_cmd = FormatStartupCommand(executable_path);
        if (!quoted_cmd.has_value()) {
            out_error = "Invalid executable path for Windows startup registration.";
            return false;
        }

        RegKeyGuard key;
        const LONG open_res = ::RegCreateKeyExW(
            root_key,
            subkey_str.c_str(),
            0,
            nullptr,
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            nullptr,
            key.Put(),
            nullptr);
        if (open_res != ERROR_SUCCESS) {
            out_error = "RegCreateKeyExW failed err=" + std::to_string(open_res);
            return false;
        }

        const DWORD byte_count = static_cast<DWORD>((quoted_cmd->size() + 1) * sizeof(wchar_t));
        const LONG set_res = ::RegSetValueExW(
            key.Get(),
            value_str.c_str(),
            0,
            REG_SZ,
            reinterpret_cast<const BYTE*>(quoted_cmd->c_str()),
            byte_count);
        if (set_res != ERROR_SUCCESS) {
            out_error = "RegSetValueExW failed err=" + std::to_string(set_res);
            return false;
        }
        return true;
    }

    RegKeyGuard key;
    const LONG open_res = ::RegOpenKeyExW(
        root_key,
        subkey_str.c_str(),
        0,
        KEY_SET_VALUE,
        key.Put());
    if (open_res == ERROR_FILE_NOT_FOUND || open_res == ERROR_PATH_NOT_FOUND) {
        return true;
    }
    if (open_res != ERROR_SUCCESS) {
        out_error = "RegOpenKeyExW failed err=" + std::to_string(open_res);
        return false;
    }

    const LONG del_res = ::RegDeleteValueW(key.Get(), value_str.c_str());
    if (del_res != ERROR_SUCCESS && del_res != ERROR_FILE_NOT_FOUND) {
        out_error = "RegDeleteValueW failed err=" + std::to_string(del_res);
        return false;
    }
    return true;
}

} // namespace clipshield::daemon
