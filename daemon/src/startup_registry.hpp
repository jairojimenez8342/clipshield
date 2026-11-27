#pragma once

#include "win32_raii.hpp"

#include <optional>
#include <string>
#include <string_view>

namespace clipshield::daemon {

inline constexpr wchar_t kDefaultStartupRunSubkey[] =
    L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
inline constexpr wchar_t kDefaultStartupValueName[] = L"ClipShield";

/**
 * Formats an absolute Windows executable path cleanly inside double quotes for Run registry entries.
 * Rejects empty, relative, embedded-quote, or control-character paths.
 */
[[nodiscard]] std::optional<std::wstring> FormatStartupCommand(std::wstring_view executable_path);

/** Queries the full Win32 executable path of the current process cleanly (supports > MAX_PATH). */
[[nodiscard]] std::optional<std::wstring> GetCurrentExecutablePath();

/**
 * Safely checks via RegGetValueW(..., RRF_RT_REG_SZ, ...) whether the startup Run entry exists
 * as a non-empty REG_SZ string. Injectable root/subkey/value_name support isolated testing.
 */
[[nodiscard]] bool IsStartupEnabled(
    HKEY root_key = HKEY_CURRENT_USER,
    std::wstring_view subkey = kDefaultStartupRunSubkey,
    std::wstring_view value_name = kDefaultStartupValueName) noexcept;

/**
 * Opt-in Windows user-level startup registration without Admin privileges.
 * Idempotent when disabling missing values/keys.
 */
[[nodiscard]] bool SetStartupEnabled(
    bool enabled,
    std::wstring_view executable_path,
    std::string& out_error,
    HKEY root_key = HKEY_CURRENT_USER,
    std::wstring_view subkey = kDefaultStartupRunSubkey,
    std::wstring_view value_name = kDefaultStartupValueName);

} // namespace clipshield::daemon
