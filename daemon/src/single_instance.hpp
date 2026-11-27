#pragma once

#include "win32_raii.hpp"

#include <string_view>

namespace clipshield::daemon {

inline constexpr wchar_t kDaemonWindowClassName[] = L"ClipShieldDaemonHiddenWindow";
inline constexpr wchar_t kOpenSettingsMessageName[] = L"ClipShield_OpenSettings";
inline constexpr wchar_t kDefaultSingleInstanceMutexName[] = L"Local\\ClipShield_SingleInstance_v1";

enum class SingleInstanceStatus {
    Acquired,
    AlreadyRunning,
    Error
};

/**
 * RAII session-scoped single-instance mutex guard.
 * Injectable mutex name supports deterministic unit testing without touching the live daemon.
 */
class SingleInstanceGuard {
public:
    SingleInstanceGuard() noexcept = default;
    ~SingleInstanceGuard() noexcept = default;

    SingleInstanceGuard(const SingleInstanceGuard&) = delete;
    SingleInstanceGuard& operator=(const SingleInstanceGuard&) = delete;

    SingleInstanceGuard(SingleInstanceGuard&&) noexcept = default;
    SingleInstanceGuard& operator=(SingleInstanceGuard&&) noexcept = default;

    [[nodiscard]] SingleInstanceStatus Acquire(
        std::wstring_view mutex_name = kDefaultSingleInstanceMutexName) noexcept;

    void Release() noexcept;

    [[nodiscard]] bool IsOwner() const noexcept;
    [[nodiscard]] SingleInstanceStatus Status() const noexcept;
    [[nodiscard]] DWORD LastError() const noexcept;

private:
    KernelHandleGuard mutex_;
    SingleInstanceStatus status_ = SingleInstanceStatus::Error;
    DWORD last_error_ = NO_ERROR;
};

/**
 * Locates an existing ClipShield hidden daemon window and posts kOpenSettingsMessageName
 * so the running instance opens or focuses SettingsWindow cleanly.
 */
[[nodiscard]] bool NotifyExistingDaemonToOpenSettings(
    std::wstring_view window_class = kDaemonWindowClassName,
    std::wstring_view message_name = kOpenSettingsMessageName) noexcept;

} // namespace clipshield::daemon
