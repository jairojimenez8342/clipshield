#pragma once

#include "win32_raii.hpp"

#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace clipshield::daemon {

/**
 * Normalizes an executable filename to lowercase ASCII without invoking signed-char UB.
 * Rejects control characters or path separators.
 */
[[nodiscard]] std::optional<std::string> NormalizeExecutableName(std::string_view name);

/**
 * Extracts the lowercase executable filename (e.g. "keepassxc.exe") from a Win32 path.
 * Returns std::nullopt on empty strings or paths ending with a separator.
 */
[[nodiscard]] std::optional<std::string> ExtractLowercaseExecutableName(std::wstring_view full_path);

/**
 * Queries the lowercase executable filename owning the given HWND.
 * Fail-safe: returns std::nullopt if the process is elevated (ERROR_ACCESS_DENIED)
 * or cannot be queried.
 */
[[nodiscard]] std::optional<std::string> GetProcessNameForWindow(HWND hwnd) noexcept;

/** Returns the lowercase executable filename of the current foreground window. */
[[nodiscard]] std::optional<std::string> GetForegroundProcessName() noexcept;

/**
 * Returns the source process of the current clipboard (GetClipboardOwner first,
 * falling back to GetForegroundWindow when owner is null or unavailable).
 */
[[nodiscard]] std::optional<std::string> GetClipboardSourceProcessName() noexcept;

/**
 * Exact case-insensitive executable filename check against excluded_apps.
 * Returns false (fail-safe protected) when process_name is std::nullopt.
 */
[[nodiscard]] bool IsProcessExcluded(
    std::optional<std::string_view> process_name,
    const std::vector<std::string>& excluded_apps) noexcept;

} // namespace clipshield::daemon
