#pragma once

#include "ui_bridge.hpp"
#include "win32_raii.hpp"

#ifdef _MSC_VER
#pragma warning(push, 3)
#endif
#include "WebView2.h"
#ifdef _MSC_VER
#pragma warning(pop)
#endif

#include <atomic>
#include <memory>

namespace clipshield::ui {

inline constexpr wchar_t kSettingsWindowClass[] = L"ClipShieldSettingsWindowClass";
inline constexpr wchar_t kSettingsWindowTitle[] = L"ClipShield Settings (100% Offline)";

/**
 * Lazy-instantiated Win32 + Microsoft Edge WebView2 Settings window.
 * Zero WebView2 resources exist until OpenOrFocus() is invoked; closing the window
 * tears down the controller and HWND completely so WebView2 memory returns to 0 MB.
 */
class SettingsWindow {
public:
    explicit SettingsWindow(UiHostCallbacks callbacks);
    ~SettingsWindow() noexcept;

    SettingsWindow(const SettingsWindow&) = delete;
    SettingsWindow& operator=(const SettingsWindow&) = delete;

    /** Opens Settings window on demand or focuses the existing one. */
    void OpenOrFocus();

    /** Pushes fresh daemon state metadata immediately if the WebView2 UI is open. */
    void PushStateIfOpen(
        const DaemonLiveSnapshot& snapshot,
        const clipshield::daemon::DaemonConfig& config);

    /**
     * Closes WebView2 controller, releases COM pointers, invalidates async alive token,
     * and destroys HWND before CoUninitialize runs.
     */
    void CloseAndDestroy() noexcept;

    [[nodiscard]] bool IsOpen() const noexcept;

    /** Registers the Win32 Settings window class (idempotent if already registered). */
    [[nodiscard]] static bool RegisterWindowClass(HINSTANCE hinstance) noexcept;

    /** Win32 window procedure; handles WM_NCCREATE via DefWindowProcW so titlebar caption persists. */
    static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam);

private:
    template <typename T>
    class ComRef {
    public:
        ComRef() noexcept = default;
        ~ComRef() noexcept { Reset(); }

        ComRef(const ComRef& other) noexcept : ptr_(other.ptr_) {
            if (ptr_ != nullptr) {
                ptr_->AddRef();
            }
        }
        ComRef& operator=(const ComRef& other) noexcept {
            if (this != &other) {
                CopyFrom(other.ptr_);
            }
            return *this;
        }
        ComRef(ComRef&& other) noexcept : ptr_(other.ptr_) {
            other.ptr_ = nullptr;
        }
        ComRef& operator=(ComRef&& other) noexcept {
            if (this != &other) {
                Reset();
                ptr_ = other.ptr_;
                other.ptr_ = nullptr;
            }
            return *this;
        }

        void Reset() noexcept {
            if (ptr_ != nullptr) {
                ptr_->Release();
                ptr_ = nullptr;
            }
        }

        void CopyFrom(T* raw) noexcept {
            if (raw != nullptr) {
                raw->AddRef();
            }
            Reset();
            ptr_ = raw;
        }

        void Attach(T* raw) noexcept {
            Reset();
            ptr_ = raw;
        }

        [[nodiscard]] T* Get() const noexcept { return ptr_; }
        [[nodiscard]] T** Put() noexcept {
            Reset();
            return &ptr_;
        }
        T* operator->() const noexcept { return ptr_; }
        explicit operator bool() const noexcept { return ptr_ != nullptr; }

    private:
        T* ptr_ = nullptr;
    };

    void ResizeWebViewToClient() noexcept;
    void StartWebViewInitialization();
    void AttachControllerAndNavigate(ICoreWebView2Controller* controller);
    void HandleWebMessage(ICoreWebView2WebMessageReceivedEventArgs* args);
    void ShowWebViewUnavailableMessage(HRESULT hr) noexcept;

    UiHostCallbacks callbacks_;
    HWND hwnd_ = nullptr;
    std::shared_ptr<std::atomic<bool>> alive_token_;
    bool allow_initial_navigation_ = false;
    bool allow_initial_resource_ = false;

    ComRef<ICoreWebView2Environment> environment_;
    ComRef<ICoreWebView2Controller> controller_;
    ComRef<ICoreWebView2> webview_;

    EventRegistrationToken nav_starting_token_{};
    EventRegistrationToken nav_completed_token_{};
    EventRegistrationToken web_resource_token_{};
    EventRegistrationToken new_window_token_{};
    EventRegistrationToken web_message_token_{};
    bool has_nav_starting_token_ = false;
    bool has_nav_completed_token_ = false;
    bool has_web_resource_token_ = false;
    bool has_new_window_token_ = false;
    bool has_web_message_token_ = false;
};

} // namespace clipshield::ui
