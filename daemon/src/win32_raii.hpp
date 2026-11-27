#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <objbase.h>
#include <shellapi.h>
#include <wtsapi32.h>

#include <cstddef>
#include <cwchar>
#include <string>

namespace clipshield::daemon {

/** Zeroes active wchar_t contents of a std::wstring safely and clears it. */
inline void SecureZeroWString(std::wstring& value) noexcept {
    if (!value.empty()) {
        ::SecureZeroMemory(value.data(), value.size() * sizeof(wchar_t));
        value.clear();
    }
}

class ScopedWStringWipe {
public:
    explicit ScopedWStringWipe(std::wstring& target) noexcept
        : target_(target) {}

    ~ScopedWStringWipe() noexcept {
        SecureZeroWString(target_);
    }

    ScopedWStringWipe(const ScopedWStringWipe&) = delete;
    ScopedWStringWipe& operator=(const ScopedWStringWipe&) = delete;

private:
    std::wstring& target_;
};

/**
 * Owns an HGLOBAL allocated with GlobalAlloc until ownership is transferred
 * via Release() (only after SetClipboardData succeeds).
 */
class UniqueHGlobal {
public:
    explicit UniqueHGlobal(HGLOBAL handle = nullptr) noexcept
        : handle_(handle) {}

    ~UniqueHGlobal() noexcept {
        Reset();
    }

    UniqueHGlobal(const UniqueHGlobal&) = delete;
    UniqueHGlobal& operator=(const UniqueHGlobal&) = delete;

    UniqueHGlobal(UniqueHGlobal&& other) noexcept
        : handle_(other.Release()) {}

    UniqueHGlobal& operator=(UniqueHGlobal&& other) noexcept {
        if (this != &other) {
            Reset(other.Release());
        }
        return *this;
    }

    void Reset(HGLOBAL new_handle = nullptr) noexcept {
        if (handle_ != nullptr) {
            ::GlobalFree(handle_);
        }
        handle_ = new_handle;
    }

    [[nodiscard]] HGLOBAL Get() const noexcept {
        return handle_;
    }

    [[nodiscard]] HGLOBAL Release() noexcept {
        HGLOBAL h = handle_;
        handle_ = nullptr;
        return h;
    }

    explicit operator bool() const noexcept {
        return handle_ != nullptr;
    }

private:
    HGLOBAL handle_ = nullptr;
};

/**
 * Pairs GlobalLock with GlobalUnlock in RAII scope.
 * Must always be destroyed before passing handle to SetClipboardData.
 */
class GlobalLockGuard {
public:
    explicit GlobalLockGuard(HGLOBAL handle) noexcept
        : handle_(handle) {
        if (handle_ != nullptr) {
            byte_size_ = ::GlobalSize(handle_);
            ::SetLastError(NO_ERROR);
            data_ = ::GlobalLock(handle_);
            if (data_ == nullptr) {
                last_error_ = ::GetLastError();
            }
        }
    }

    ~GlobalLockGuard() noexcept {
        if (data_ != nullptr && handle_ != nullptr) {
            ::SetLastError(NO_ERROR);
            (void)::GlobalUnlock(handle_);
        }
    }

    GlobalLockGuard(const GlobalLockGuard&) = delete;
    GlobalLockGuard& operator=(const GlobalLockGuard&) = delete;

    [[nodiscard]] void* Data() const noexcept {
        return data_;
    }

    [[nodiscard]] std::size_t ByteSize() const noexcept {
        return byte_size_;
    }

    [[nodiscard]] DWORD LastError() const noexcept {
        return last_error_;
    }

private:
    HGLOBAL handle_ = nullptr;
    void* data_ = nullptr;
    std::size_t byte_size_ = 0;
    DWORD last_error_ = NO_ERROR;
};

/**
 * Opens the system clipboard with bounded retries to handle transient locks
 * from browsers/IDEs during Ctrl+C, and closes it deterministically.
 */
class ClipboardGuard {
public:
    explicit ClipboardGuard(
        HWND owner,
        int max_attempts = 5,
        DWORD retry_delay_ms = 10) noexcept {
        for (int attempt = 0; attempt < max_attempts; ++attempt) {
            ::SetLastError(NO_ERROR);
            if (::OpenClipboard(owner) != FALSE) {
                is_open_ = true;
                last_error_ = NO_ERROR;
                return;
            }
            last_error_ = ::GetLastError();
            if (attempt + 1 < max_attempts) {
                ::Sleep(retry_delay_ms);
            }
        }
    }

    ~ClipboardGuard() noexcept {
        if (is_open_) {
            (void)::CloseClipboard();
        }
    }

    ClipboardGuard(const ClipboardGuard&) = delete;
    ClipboardGuard& operator=(const ClipboardGuard&) = delete;

    [[nodiscard]] bool IsOpen() const noexcept {
        return is_open_;
    }

    [[nodiscard]] DWORD LastError() const noexcept {
        return last_error_;
    }

private:
    bool is_open_ = false;
    DWORD last_error_ = NO_ERROR;
};

class WindowHandleGuard {
public:
    WindowHandleGuard() = default;
    explicit WindowHandleGuard(HWND hwnd) noexcept
        : hwnd_(hwnd) {}

    ~WindowHandleGuard() noexcept {
        Reset();
    }

    WindowHandleGuard(const WindowHandleGuard&) = delete;
    WindowHandleGuard& operator=(const WindowHandleGuard&) = delete;

    void Reset(HWND new_hwnd = nullptr) noexcept {
        if (hwnd_ != nullptr && ::IsWindow(hwnd_) != FALSE) {
            (void)::DestroyWindow(hwnd_);
        }
        hwnd_ = new_hwnd;
    }

    HWND Release() noexcept {
        HWND h = hwnd_;
        hwnd_ = nullptr;
        return h;
    }

    [[nodiscard]] HWND Get() const noexcept {
        return hwnd_;
    }

    explicit operator bool() const noexcept {
        return hwnd_ != nullptr;
    }

private:
    HWND hwnd_ = nullptr;
};

class ClipboardListenerGuard {
public:
    ClipboardListenerGuard() = default;
    ~ClipboardListenerGuard() noexcept {
        Reset();
    }

    ClipboardListenerGuard(const ClipboardListenerGuard&) = delete;
    ClipboardListenerGuard& operator=(const ClipboardListenerGuard&) = delete;

    [[nodiscard]] bool Attach(HWND hwnd) noexcept {
        Reset();
        if (hwnd == nullptr) {
            return false;
        }
        ::SetLastError(NO_ERROR);
        if (::AddClipboardFormatListener(hwnd) == FALSE) {
            last_error_ = ::GetLastError();
            return false;
        }
        hwnd_ = hwnd;
        last_error_ = NO_ERROR;
        return true;
    }

    void Reset() noexcept {
        if (hwnd_ != nullptr && ::IsWindow(hwnd_) != FALSE) {
            (void)::RemoveClipboardFormatListener(hwnd_);
        }
        hwnd_ = nullptr;
    }

    [[nodiscard]] DWORD LastError() const noexcept {
        return last_error_;
    }

private:
    HWND hwnd_ = nullptr;
    DWORD last_error_ = NO_ERROR;
};

class WtsSessionGuard {
public:
    WtsSessionGuard() = default;
    ~WtsSessionGuard() noexcept {
        Reset();
    }

    WtsSessionGuard(const WtsSessionGuard&) = delete;
    WtsSessionGuard& operator=(const WtsSessionGuard&) = delete;

    [[nodiscard]] bool Attach(HWND hwnd, DWORD flags = NOTIFY_FOR_THIS_SESSION) noexcept {
        Reset();
        if (hwnd == nullptr) {
            return false;
        }
        ::SetLastError(NO_ERROR);
        if (::WTSRegisterSessionNotification(hwnd, flags) == FALSE) {
            last_error_ = ::GetLastError();
            return false;
        }
        hwnd_ = hwnd;
        last_error_ = NO_ERROR;
        return true;
    }

    void Reset() noexcept {
        if (hwnd_ != nullptr && ::IsWindow(hwnd_) != FALSE) {
            (void)::WTSUnRegisterSessionNotification(hwnd_);
        }
        hwnd_ = nullptr;
    }

    [[nodiscard]] DWORD LastError() const noexcept {
        return last_error_;
    }

private:
    HWND hwnd_ = nullptr;
    DWORD last_error_ = NO_ERROR;
};

class TimerGuard {
public:
    TimerGuard() = default;
    ~TimerGuard() noexcept {
        Stop();
    }

    TimerGuard(const TimerGuard&) = delete;
    TimerGuard& operator=(const TimerGuard&) = delete;

    [[nodiscard]] bool Start(HWND hwnd, UINT_PTR timer_id, UINT elapsed_ms) noexcept {
        Stop();
        if (hwnd == nullptr || elapsed_ms == 0) {
            return false;
        }
        ::SetLastError(NO_ERROR);
        if (::SetTimer(hwnd, timer_id, elapsed_ms, nullptr) == 0) {
            last_error_ = ::GetLastError();
            return false;
        }
        hwnd_ = hwnd;
        timer_id_ = timer_id;
        active_ = true;
        last_error_ = NO_ERROR;
        return true;
    }

    void Stop() noexcept {
        if (active_ && hwnd_ != nullptr && ::IsWindow(hwnd_) != FALSE) {
            (void)::KillTimer(hwnd_, timer_id_);
        }
        active_ = false;
        hwnd_ = nullptr;
        timer_id_ = 0;
    }

    [[nodiscard]] bool IsActive() const noexcept {
        return active_;
    }

    [[nodiscard]] DWORD LastError() const noexcept {
        return last_error_;
    }

private:
    HWND hwnd_ = nullptr;
    UINT_PTR timer_id_ = 0;
    bool active_ = false;
    DWORD last_error_ = NO_ERROR;
};

class MenuGuard {
public:
    explicit MenuGuard(HMENU menu = nullptr) noexcept
        : menu_(menu) {}

    ~MenuGuard() noexcept {
        if (menu_ != nullptr) {
            (void)::DestroyMenu(menu_);
        }
    }

    MenuGuard(const MenuGuard&) = delete;
    MenuGuard& operator=(const MenuGuard&) = delete;

    [[nodiscard]] HMENU Get() const noexcept {
        return menu_;
    }

    explicit operator bool() const noexcept {
        return menu_ != nullptr;
    }

private:
    HMENU menu_ = nullptr;
};

class HotKeyGuard {
public:
    HotKeyGuard() = default;
    ~HotKeyGuard() noexcept {
        Reset();
    }

    HotKeyGuard(const HotKeyGuard&) = delete;
    HotKeyGuard& operator=(const HotKeyGuard&) = delete;

    [[nodiscard]] bool Attach(HWND hwnd, int id, UINT modifiers, UINT vk) noexcept {
        Reset();
        if (hwnd == nullptr) {
            last_error_ = ERROR_INVALID_WINDOW_HANDLE;
            return false;
        }
        ::SetLastError(NO_ERROR);
        if (::RegisterHotKey(hwnd, id, modifiers, vk) == FALSE) {
            last_error_ = ::GetLastError();
            return false;
        }
        hwnd_ = hwnd;
        id_ = id;
        attached_ = true;
        last_error_ = NO_ERROR;
        return true;
    }

    void Reset() noexcept {
        if (attached_ && hwnd_ != nullptr && ::IsWindow(hwnd_) != FALSE) {
            (void)::UnregisterHotKey(hwnd_, id_);
        }
        attached_ = false;
        hwnd_ = nullptr;
        id_ = 0;
    }

    [[nodiscard]] bool IsAttached() const noexcept {
        return attached_;
    }

    [[nodiscard]] DWORD LastError() const noexcept {
        return last_error_;
    }

private:
    HWND hwnd_ = nullptr;
    int id_ = 0;
    bool attached_ = false;
    DWORD last_error_ = NO_ERROR;
};

class TrayIconGuard {
public:
    TrayIconGuard() = default;
    ~TrayIconGuard() noexcept {
        Remove();
    }

    TrayIconGuard(const TrayIconGuard&) = delete;
    TrayIconGuard& operator=(const TrayIconGuard&) = delete;

    [[nodiscard]] bool Add(
        HWND hwnd,
        UINT uid,
        UINT callback_msg,
        HICON shared_icon,
        const wchar_t* tooltip) noexcept {
        Remove();
        if (hwnd == nullptr) {
            last_error_ = ERROR_INVALID_WINDOW_HANDLE;
            return false;
        }
        hwnd_ = hwnd;
        uid_ = uid;
        callback_msg_ = callback_msg;
        icon_ = shared_icon; // System shared icon; never call DestroyIcon on it.
        tooltip_ = (tooltip != nullptr) ? tooltip : L"ClipShield";
        return AddInternal();
    }

    [[nodiscard]] bool Recreate() noexcept {
        if (hwnd_ == nullptr) {
            return false;
        }
        added_ = false;
        return AddInternal();
    }

    void SetTooltip(const wchar_t* tooltip) noexcept {
        tooltip_ = (tooltip != nullptr) ? tooltip : L"ClipShield";
        if (!added_ || hwnd_ == nullptr) {
            return;
        }
        NOTIFYICONDATAW nid{};
        nid.cbSize = sizeof(nid);
        nid.hWnd = hwnd_;
        nid.uID = uid_;
        nid.uFlags = NIF_TIP;
        (void)::wcsncpy_s(nid.szTip, tooltip_.c_str(), _TRUNCATE);
        (void)::Shell_NotifyIconW(NIM_MODIFY, &nid);
    }

    void ShowBalloonInfo(const wchar_t* title, const wchar_t* body) noexcept {
        if (!added_ || hwnd_ == nullptr || title == nullptr || body == nullptr) {
            return;
        }
        NOTIFYICONDATAW nid{};
        nid.cbSize = sizeof(nid);
        nid.hWnd = hwnd_;
        nid.uID = uid_;
        nid.uFlags = NIF_INFO;
        nid.dwInfoFlags = NIIF_INFO | NIIF_NOSOUND;
        (void)::wcsncpy_s(nid.szInfoTitle, title, _TRUNCATE);
        (void)::wcsncpy_s(nid.szInfo, body, _TRUNCATE);
        (void)::Shell_NotifyIconW(NIM_MODIFY, &nid);
    }

    void Remove() noexcept {
        if (added_ && hwnd_ != nullptr) {
            NOTIFYICONDATAW nid{};
            nid.cbSize = sizeof(nid);
            nid.hWnd = hwnd_;
            nid.uID = uid_;
            (void)::Shell_NotifyIconW(NIM_DELETE, &nid);
        }
        added_ = false;
    }

    [[nodiscard]] bool IsAdded() const noexcept {
        return added_;
    }

    [[nodiscard]] DWORD LastError() const noexcept {
        return last_error_;
    }

private:
    bool AddInternal() noexcept {
        NOTIFYICONDATAW nid{};
        nid.cbSize = sizeof(nid);
        nid.hWnd = hwnd_;
        nid.uID = uid_;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = callback_msg_;
        nid.hIcon = icon_;
        (void)::wcsncpy_s(nid.szTip, tooltip_.c_str(), _TRUNCATE);

        ::SetLastError(NO_ERROR);
        if (::Shell_NotifyIconW(NIM_ADD, &nid) == FALSE) {
            last_error_ = ::GetLastError();
            added_ = false;
            return false;
        }
        added_ = true;
        last_error_ = NO_ERROR;
        return true;
    }

    HWND hwnd_ = nullptr;
    UINT uid_ = 0;
    UINT callback_msg_ = 0;
    HICON icon_ = nullptr;
    std::wstring tooltip_;
    bool added_ = false;
    DWORD last_error_ = NO_ERROR;
};

/** RAII wrapper for Win32 kernel HANDLEs (process, file, etc.) via CloseHandle. */
class KernelHandleGuard {
public:
    explicit KernelHandleGuard(HANDLE handle = nullptr) noexcept
        : handle_(handle) {}

    ~KernelHandleGuard() noexcept {
        Reset();
    }

    KernelHandleGuard(const KernelHandleGuard&) = delete;
    KernelHandleGuard& operator=(const KernelHandleGuard&) = delete;

    KernelHandleGuard(KernelHandleGuard&& other) noexcept
        : handle_(other.Release()) {}

    KernelHandleGuard& operator=(KernelHandleGuard&& other) noexcept {
        if (this != &other) {
            Reset(other.Release());
        }
        return *this;
    }

    void Reset(HANDLE new_handle = nullptr) noexcept {
        if (handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE) {
            (void)::CloseHandle(handle_);
        }
        handle_ = new_handle;
    }

    [[nodiscard]] HANDLE Get() const noexcept {
        return handle_;
    }

    [[nodiscard]] HANDLE Release() noexcept {
        HANDLE h = handle_;
        handle_ = nullptr;
        return h;
    }

    explicit operator bool() const noexcept {
        return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE;
    }

private:
    HANDLE handle_ = nullptr;
};

/** RAII wrapper for COM task memory allocated by Shell APIs (CoTaskMemFree). */
class CoTaskMemGuard {
public:
    explicit CoTaskMemGuard(PWSTR ptr = nullptr) noexcept
        : ptr_(ptr) {}

    ~CoTaskMemGuard() noexcept {
        if (ptr_ != nullptr) {
            ::CoTaskMemFree(ptr_);
        }
    }

    CoTaskMemGuard(const CoTaskMemGuard&) = delete;
    CoTaskMemGuard& operator=(const CoTaskMemGuard&) = delete;

    [[nodiscard]] PWSTR* OutPtr() noexcept {
        return &ptr_;
    }

    [[nodiscard]] PWSTR Get() const noexcept {
        return ptr_;
    }

private:
    PWSTR ptr_ = nullptr;
};

/**
 * RAII STA COM apartment initializer for the main Win32 UI/daemon thread.
 * Must be destroyed strictly after all COM/WebView2 objects are closed and released.
 */
class ComInitGuard {
public:
    explicit ComInitGuard(DWORD coinit = COINIT_APARTMENTTHREADED) noexcept {
        hr_ = ::CoInitializeEx(nullptr, coinit);
        should_uninit_ = (hr_ == S_OK || hr_ == S_FALSE);
    }

    ~ComInitGuard() noexcept {
        if (should_uninit_) {
            ::CoUninitialize();
        }
    }

    ComInitGuard(const ComInitGuard&) = delete;
    ComInitGuard& operator=(const ComInitGuard&) = delete;

    [[nodiscard]] bool Succeeded() const noexcept {
        return SUCCEEDED(hr_);
    }

    [[nodiscard]] HRESULT Result() const noexcept {
        return hr_;
    }

private:
    HRESULT hr_ = E_FAIL;
    bool should_uninit_ = false;
};

/** RAII wrapper for memory returned by Win32 LocalAlloc-family APIs (e.g. CommandLineToArgvW). */
template <typename T>
class LocalFreeGuard {
public:
    explicit LocalFreeGuard(T ptr = nullptr) noexcept
        : ptr_(ptr) {}

    ~LocalFreeGuard() noexcept {
        Reset();
    }

    LocalFreeGuard(const LocalFreeGuard&) = delete;
    LocalFreeGuard& operator=(const LocalFreeGuard&) = delete;

    LocalFreeGuard(LocalFreeGuard&& other) noexcept
        : ptr_(other.Release()) {}

    LocalFreeGuard& operator=(LocalFreeGuard&& other) noexcept {
        if (this != &other) {
            Reset(other.Release());
        }
        return *this;
    }

    void Reset(T new_ptr = nullptr) noexcept {
        if (ptr_ != nullptr) {
            (void)::LocalFree(static_cast<HLOCAL>(ptr_));
        }
        ptr_ = new_ptr;
    }

    [[nodiscard]] T Get() const noexcept {
        return ptr_;
    }

    [[nodiscard]] T Release() noexcept {
        T p = ptr_;
        ptr_ = nullptr;
        return p;
    }

    explicit operator bool() const noexcept {
        return ptr_ != nullptr;
    }

private:
    T ptr_ = nullptr;
};

/** RAII wrapper for Windows Registry HKEY handles closed via RegCloseKey. */
class RegKeyGuard {
public:
    explicit RegKeyGuard(HKEY key = nullptr) noexcept
        : key_(key) {}

    ~RegKeyGuard() noexcept {
        Reset();
    }

    RegKeyGuard(const RegKeyGuard&) = delete;
    RegKeyGuard& operator=(const RegKeyGuard&) = delete;

    RegKeyGuard(RegKeyGuard&& other) noexcept
        : key_(other.Release()) {}

    RegKeyGuard& operator=(RegKeyGuard&& other) noexcept {
        if (this != &other) {
            Reset(other.Release());
        }
        return *this;
    }

    void Reset(HKEY new_key = nullptr) noexcept {
        if (key_ != nullptr) {
            (void)::RegCloseKey(key_);
        }
        key_ = new_key;
    }

    [[nodiscard]] HKEY* Put() noexcept {
        Reset();
        return &key_;
    }

    [[nodiscard]] HKEY Get() const noexcept {
        return key_;
    }

    [[nodiscard]] HKEY Release() noexcept {
        HKEY k = key_;
        key_ = nullptr;
        return k;
    }

    explicit operator bool() const noexcept {
        return key_ != nullptr;
    }

private:
    HKEY key_ = nullptr;
};

} // namespace clipshield::daemon
