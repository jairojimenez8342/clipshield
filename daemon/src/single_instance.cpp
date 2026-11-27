#include "single_instance.hpp"

#include <string>

namespace clipshield::daemon {

SingleInstanceStatus SingleInstanceGuard::Acquire(std::wstring_view mutex_name) noexcept {
    Release();
    if (mutex_name.empty() || mutex_name.find(L'\0') != std::wstring_view::npos) {
        last_error_ = ERROR_INVALID_PARAMETER;
        status_ = SingleInstanceStatus::Error;
        return status_;
    }

    const std::wstring name_buf(mutex_name);
    ::SetLastError(NO_ERROR);
    KernelHandleGuard candidate(::CreateMutexW(nullptr, FALSE, name_buf.c_str()));
    const DWORD err = ::GetLastError();

    if (!candidate) {
        last_error_ = err;
        // Elevated prior instance in the same desktop causes ERROR_ACCESS_DENIED on CreateMutexW.
        status_ = (err == ERROR_ACCESS_DENIED)
            ? SingleInstanceStatus::AlreadyRunning
            : SingleInstanceStatus::Error;
        return status_;
    }

    if (err == ERROR_ALREADY_EXISTS) {
        last_error_ = err;
        status_ = SingleInstanceStatus::AlreadyRunning;
        return status_;
    }

    mutex_ = std::move(candidate);
    last_error_ = NO_ERROR;
    status_ = SingleInstanceStatus::Acquired;
    return status_;
}

void SingleInstanceGuard::Release() noexcept {
    mutex_.Reset();
    status_ = SingleInstanceStatus::Error;
    last_error_ = NO_ERROR;
}

bool SingleInstanceGuard::IsOwner() const noexcept {
    return static_cast<bool>(mutex_) && status_ == SingleInstanceStatus::Acquired;
}

SingleInstanceStatus SingleInstanceGuard::Status() const noexcept {
    return status_;
}

DWORD SingleInstanceGuard::LastError() const noexcept {
    return last_error_;
}

bool NotifyExistingDaemonToOpenSettings(
    std::wstring_view window_class,
    std::wstring_view message_name) noexcept {
    if (window_class.empty() || message_name.empty()) {
        return false;
    }

    const std::wstring cls_buf(window_class);
    const std::wstring msg_buf(message_name);
    const UINT open_msg = ::RegisterWindowMessageW(msg_buf.c_str());
    if (open_msg == 0) {
        return false;
    }

    HWND existing = nullptr;
    for (int attempt = 0; attempt < 5; ++attempt) {
        existing = ::FindWindowW(cls_buf.c_str(), nullptr);
        if (existing != nullptr) {
            break;
        }
        ::Sleep(30);
    }

    if (existing == nullptr) {
        return false;
    }

    DWORD pid = 0;
    (void)::GetWindowThreadProcessId(existing, &pid);
    if (pid != 0) {
        (void)::AllowSetForegroundWindow(pid);
    }

    return ::PostMessageW(existing, open_msg, 0, 0) != FALSE;
}

} // namespace clipshield::daemon
