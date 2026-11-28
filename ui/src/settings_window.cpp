#include "settings_window.hpp"
#include "resource.h"
#include "ui_settings_html.hpp"

#ifndef WM_DPICHANGED
#define WM_DPICHANGED 0x02E0
#endif

#include <filesystem>
#include <functional>
#include <limits>
#include <string>
#include <string_view>

namespace clipshield::ui {

namespace {

template <typename Interface, typename... Args>
class ComCallback final : public Interface {
public:
    using Fn = std::function<HRESULT(Args...)>;

    explicit ComCallback(Fn fn)
        : fn_(std::move(fn)) {}

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (ppv == nullptr) {
            return E_POINTER;
        }
        if (riid == __uuidof(IUnknown) || riid == __uuidof(Interface)) {
            *ppv = static_cast<Interface*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return ref_count_.fetch_add(1, std::memory_order_relaxed) + 1;
    }

    ULONG STDMETHODCALLTYPE Release() override {
        const ULONG next = ref_count_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (next == 0) {
            delete this;
        }
        return next;
    }

    HRESULT STDMETHODCALLTYPE Invoke(Args... args) override {
        return fn_ ? fn_(args...) : S_OK;
    }

private:
    ~ComCallback() = default;
    std::atomic<ULONG> ref_count_{1};
    Fn fn_;
};

bool Utf8ToWideLocal(std::string_view utf8, std::wstring& out) {
    out.clear();
    if (utf8.empty()) {
        return true;
    }
    if (utf8.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)())) {
        return false;
    }
    const int src_len = static_cast<int>(utf8.size());
    const int needed = ::MultiByteToWideChar(CP_UTF8, 0, utf8.data(), src_len, nullptr, 0);
    if (needed <= 0) {
        return false;
    }
    out.resize(static_cast<std::size_t>(needed));
    const int written = ::MultiByteToWideChar(
        CP_UTF8, 0, utf8.data(), src_len, out.data(), needed);
    if (written != needed) {
        out.clear();
        return false;
    }
    return true;
}

bool WideToUtf8Local(std::wstring_view wide, std::string& out) {
    out.clear();
    if (wide.empty()) {
        return true;
    }
    if (wide.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)())) {
        return false;
    }
    const int src_len = static_cast<int>(wide.size());
    const int needed = ::WideCharToMultiByte(
        CP_UTF8, 0, wide.data(), src_len, nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return false;
    }
    out.resize(static_cast<std::size_t>(needed));
    const int written = ::WideCharToMultiByte(
        CP_UTF8, 0, wide.data(), src_len, out.data(), needed, nullptr, nullptr);
    if (written != needed) {
        out.clear();
        return false;
    }
    return true;
}

HICON LoadSettingsAppIcon(HINSTANCE hinstance, int cx, int cy) noexcept {
    HICON icon = reinterpret_cast<HICON>(::LoadImageW(
        hinstance,
        MAKEINTRESOURCEW(IDI_CLIPSHIELD_APP),
        IMAGE_ICON,
        cx,
        cy,
        LR_SHARED));
    if (icon == nullptr) {
        icon = ::LoadIconW(nullptr, MAKEINTRESOURCEW(32518)); // IDI_SHIELD
    }
    if (icon == nullptr) {
        icon = ::LoadIconW(nullptr, MAKEINTRESOURCEW(32512)); // IDI_APPLICATION
    }
    return icon;
}

} // namespace

SettingsWindow::SettingsWindow(UiHostCallbacks callbacks)
    : callbacks_(std::move(callbacks)) {}

SettingsWindow::~SettingsWindow() noexcept {
    CloseAndDestroy();
}

bool SettingsWindow::IsOpen() const noexcept {
    return hwnd_ != nullptr && ::IsWindow(hwnd_) != FALSE;
}

bool SettingsWindow::RegisterWindowClass(HINSTANCE hinstance) noexcept {
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = &SettingsWindow::WndProc;
    wc.hInstance = hinstance;
    wc.hIcon = LoadSettingsAppIcon(
        hinstance, ::GetSystemMetrics(SM_CXICON), ::GetSystemMetrics(SM_CYICON));
    wc.hIconSm = LoadSettingsAppIcon(
        hinstance, ::GetSystemMetrics(SM_CXSMICON), ::GetSystemMetrics(SM_CYSMICON));
    wc.hCursor = ::LoadCursorW(nullptr, MAKEINTRESOURCEW(32512)); // IDC_ARROW
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOWTEXT + 1);
    wc.lpszClassName = kSettingsWindowClass;

    return ::RegisterClassExW(&wc) != 0 || ::GetLastError() == ERROR_CLASS_ALREADY_EXISTS;
}

void SettingsWindow::OpenOrFocus() {
    if (IsOpen()) {
        if (::IsIconic(hwnd_) != FALSE) {
            (void)::ShowWindow(hwnd_, SW_RESTORE);
        }
        (void)::SetForegroundWindow(hwnd_);
        if (callbacks_.get_snapshot && callbacks_.get_config) {
            PushStateIfOpen(callbacks_.get_snapshot(), callbacks_.get_config());
        }
        return;
    }

    const HINSTANCE hinstance = ::GetModuleHandleW(nullptr);
    if (!RegisterWindowClass(hinstance)) {
        ShowWebViewUnavailableMessage(HRESULT_FROM_WIN32(::GetLastError()));
        return;
    }

    const int width = 960;
    const int height = 680;
    const int screen_w = ::GetSystemMetrics(SM_CXSCREEN);
    const int screen_h = ::GetSystemMetrics(SM_CYSCREEN);
    const int x = (screen_w > width) ? ((screen_w - width) / 2) : CW_USEDEFAULT;
    const int y = (screen_h > height) ? ((screen_h - height) / 2) : CW_USEDEFAULT;

    alive_token_ = std::make_shared<std::atomic<bool>>(true);

    hwnd_ = ::CreateWindowExW(
        0,
        kSettingsWindowClass,
        kSettingsWindowTitle,
        WS_OVERLAPPEDWINDOW,
        x, y, width, height,
        nullptr,
        nullptr,
        hinstance,
        this);

    if (hwnd_ == nullptr) {
        const HRESULT hr = HRESULT_FROM_WIN32(::GetLastError());
        CloseAndDestroy();
        ShowWebViewUnavailableMessage(hr);
        return;
    }

    (void)::ShowWindow(hwnd_, SW_SHOW);
    (void)::UpdateWindow(hwnd_);
    StartWebViewInitialization();
}

void SettingsWindow::PushStateIfOpen(
    const DaemonLiveSnapshot& snapshot,
    const clipshield::daemon::DaemonConfig& config) {
    if (!webview_ || !alive_token_ || !alive_token_->load(std::memory_order_acquire)) {
        return;
    }
    const std::string json = BuildStatePayloadJson(
        snapshot, config, UiActionResult{true, "live_sync", ""});
    std::wstring wjson;
    if (Utf8ToWideLocal(json, wjson)) {
        (void)webview_->PostWebMessageAsJson(wjson.c_str());
    }
}

void SettingsWindow::CloseAndDestroy() noexcept {
    if (alive_token_) {
        alive_token_->store(false, std::memory_order_release);
        alive_token_.reset();
    }
    allow_initial_navigation_ = false;
    allow_initial_resource_ = false;

    if (webview_) {
        if (has_nav_starting_token_) {
            (void)webview_->remove_NavigationStarting(nav_starting_token_);
            has_nav_starting_token_ = false;
        }
        if (has_nav_completed_token_) {
            (void)webview_->remove_NavigationCompleted(nav_completed_token_);
            has_nav_completed_token_ = false;
        }
        if (has_web_resource_token_) {
            (void)webview_->remove_WebResourceRequested(web_resource_token_);
            has_web_resource_token_ = false;
        }
        if (has_new_window_token_) {
            (void)webview_->remove_NewWindowRequested(new_window_token_);
            has_new_window_token_ = false;
        }
        if (has_web_message_token_) {
            (void)webview_->remove_WebMessageReceived(web_message_token_);
            has_web_message_token_ = false;
        }
        webview_.Reset();
    }

    if (controller_) {
        (void)controller_->Close();
        controller_.Reset();
    }
    environment_.Reset();

    HWND hwnd_to_destroy = hwnd_;
    hwnd_ = nullptr;
    if (hwnd_to_destroy != nullptr && ::IsWindow(hwnd_to_destroy) != FALSE) {
        (void)::SetWindowLongPtrW(hwnd_to_destroy, GWLP_USERDATA, 0);
        (void)::DestroyWindow(hwnd_to_destroy);
    }
}

LRESULT CALLBACK SettingsWindow::WndProc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    if (msg == WM_NCCREATE) {
        const auto* cs = reinterpret_cast<const CREATESTRUCTW*>(lparam);
        if (cs != nullptr && cs->lpCreateParams != nullptr) {
            (void)::SetWindowLongPtrW(
                hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
        }
        return ::DefWindowProcW(hwnd, msg, wparam, lparam);
    }

    auto* self = reinterpret_cast<SettingsWindow*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (self == nullptr) {
        return ::DefWindowProcW(hwnd, msg, wparam, lparam);
    }

    switch (msg) {
        case WM_SIZE:
            self->ResizeWebViewToClient();
            return 0;

        case WM_DPICHANGED: {
            const RECT* suggested = reinterpret_cast<const RECT*>(lparam);
            if (suggested != nullptr) {
                (void)::SetWindowPos(
                    hwnd,
                    nullptr,
                    suggested->left,
                    suggested->top,
                    suggested->right - suggested->left,
                    suggested->bottom - suggested->top,
                    SWP_NOZORDER | SWP_NOACTIVATE);
            }
            self->ResizeWebViewToClient();
            return 0;
        }

        case WM_CLOSE:
            self->CloseAndDestroy();
            return 0;

        case WM_DESTROY:
            (void)::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            if (self->alive_token_) {
                self->alive_token_->store(false, std::memory_order_release);
            }
            self->hwnd_ = nullptr;
            // Never call PostQuitMessage(0); closing Settings leaves daemon running.
            return 0;

        default:
            return ::DefWindowProcW(hwnd, msg, wparam, lparam);
    }
}

void SettingsWindow::ResizeWebViewToClient() noexcept {
    if (!controller_ || hwnd_ == nullptr) {
        return;
    }
    RECT bounds{};
    if (::GetClientRect(hwnd_, &bounds) != FALSE) {
        (void)controller_->put_Bounds(bounds);
    }
}

void SettingsWindow::StartWebViewInitialization() {
    const auto data_dir = clipshield::daemon::GetClipShieldDataDir();
    if (!data_dir.has_value()) {
        CloseAndDestroy();
        ShowWebViewUnavailableMessage(E_FAIL);
        return;
    }

    const std::filesystem::path user_data_dir = *data_dir / L"WebView2";
    std::error_code ec;
    std::filesystem::create_directories(user_data_dir, ec);

    std::shared_ptr<std::atomic<bool>> alive = alive_token_;
    HWND target_hwnd = hwnd_;
    SettingsWindow* self = this;

    using EnvHandler = ComCallback<
        ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler,
        HRESULT,
        ICoreWebView2Environment*>;

    ComRef<EnvHandler> env_handler;
    env_handler.Attach(new EnvHandler(
        [alive, target_hwnd, self](HRESULT env_hr, ICoreWebView2Environment* env) -> HRESULT {
            if (!alive || !alive->load(std::memory_order_acquire) ||
                ::IsWindow(target_hwnd) == FALSE) {
                return S_OK;
            }
            if (FAILED(env_hr) || env == nullptr) {
                self->CloseAndDestroy();
                self->ShowWebViewUnavailableMessage(env_hr);
                return S_OK;
            }

            self->environment_.CopyFrom(env);

            using CtrlHandler = ComCallback<
                ICoreWebView2CreateCoreWebView2ControllerCompletedHandler,
                HRESULT,
                ICoreWebView2Controller*>;

            ComRef<CtrlHandler> ctrl_handler;
            ctrl_handler.Attach(new CtrlHandler(
                [alive, target_hwnd, self](
                    HRESULT ctrl_hr, ICoreWebView2Controller* controller) -> HRESULT {
                    if (!alive || !alive->load(std::memory_order_acquire) ||
                        ::IsWindow(target_hwnd) == FALSE) {
                        if (controller != nullptr) {
                            (void)controller->Close();
                        }
                        return S_OK;
                    }
                    if (FAILED(ctrl_hr) || controller == nullptr) {
                        self->CloseAndDestroy();
                        self->ShowWebViewUnavailableMessage(ctrl_hr);
                        return S_OK;
                    }

                    self->AttachControllerAndNavigate(controller);
                    return S_OK;
                }));

            const HRESULT create_ctrl_hr =
                env->CreateCoreWebView2Controller(target_hwnd, ctrl_handler.Get());
            if (FAILED(create_ctrl_hr)) {
                self->CloseAndDestroy();
                self->ShowWebViewUnavailableMessage(create_ctrl_hr);
            }
            return S_OK;
        }));

    const HRESULT hr = ::CreateCoreWebView2EnvironmentWithOptions(
        nullptr,
        user_data_dir.c_str(),
        nullptr,
        env_handler.Get());
    if (FAILED(hr)) {
        CloseAndDestroy();
        ShowWebViewUnavailableMessage(hr);
    }
}

void SettingsWindow::AttachControllerAndNavigate(ICoreWebView2Controller* controller) {
    controller_.CopyFrom(controller);
    if (FAILED(controller_->get_CoreWebView2(webview_.Put())) || !webview_) {
        CloseAndDestroy();
        ShowWebViewUnavailableMessage(E_FAIL);
        return;
    }

    ResizeWebViewToClient();
    (void)controller_->put_IsVisible(TRUE);

    ComRef<ICoreWebView2Settings> settings;
    if (SUCCEEDED(webview_->get_Settings(settings.Put())) && settings) {
        (void)settings->put_IsScriptEnabled(TRUE);
        (void)settings->put_IsWebMessageEnabled(TRUE);
        (void)settings->put_AreHostObjectsAllowed(FALSE);
        (void)settings->put_IsStatusBarEnabled(FALSE);
        (void)settings->put_AreDefaultContextMenusEnabled(FALSE);
        (void)settings->put_IsBuiltInErrorPageEnabled(FALSE);
        (void)settings->put_IsZoomControlEnabled(FALSE);
#ifdef NDEBUG
        (void)settings->put_AreDevToolsEnabled(FALSE);
#endif
    }

    std::shared_ptr<std::atomic<bool>> alive = alive_token_;
    HWND target_hwnd = hwnd_;
    SettingsWindow* self = this;

    (void)webview_->AddWebResourceRequestedFilter(L"*", COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL);

    using ResourceHandler = ComCallback<
        ICoreWebView2WebResourceRequestedEventHandler,
        ICoreWebView2*,
        ICoreWebView2WebResourceRequestedEventArgs*>;
    ComRef<ResourceHandler> res_handler;
    res_handler.Attach(new ResourceHandler(
        [alive, target_hwnd, self](
            ICoreWebView2* /*sender*/,
            ICoreWebView2WebResourceRequestedEventArgs* args) -> HRESULT {
            if (!alive || !alive->load(std::memory_order_acquire) ||
                ::IsWindow(target_hwnd) == FALSE || args == nullptr || !self->environment_) {
                return S_OK;
            }
            ComRef<ICoreWebView2WebResourceRequest> request;
            if (FAILED(args->get_Request(request.Put())) || !request) {
                return S_OK;
            }
            clipshield::daemon::CoTaskMemGuard uri;
            if (FAILED(request->get_Uri(uri.OutPtr()))) {
                return S_OK;
            }
            const std::wstring_view uri_view = uri.Get() ? std::wstring_view(uri.Get()) : L"";
            COREWEBVIEW2_WEB_RESOURCE_CONTEXT ctx = COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL;
            (void)args->get_ResourceContext(&ctx);
            const bool is_initial_doc =
                self->allow_initial_resource_ &&
                ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_DOCUMENT &&
                IsAllowedUiNavigationUri(uri_view, true);
            if (is_initial_doc) {
                self->allow_initial_resource_ = false;
                return S_OK;
            }
            if (IsRemoteNetworkUri(uri_view)) {
                ComRef<ICoreWebView2WebResourceResponse> forbidden;
                if (SUCCEEDED(self->environment_->CreateWebResourceResponse(
                        nullptr,
                        403,
                        L"Forbidden",
                        L"Content-Type: text/plain\r\n",
                        forbidden.Put())) &&
                    forbidden) {
                    (void)args->put_Response(forbidden.Get());
                }
            }
            return S_OK;
        }));
    has_web_resource_token_ = SUCCEEDED(
        webview_->add_WebResourceRequested(res_handler.Get(), &web_resource_token_));

    using NavStartingHandler = ComCallback<
        ICoreWebView2NavigationStartingEventHandler,
        ICoreWebView2*,
        ICoreWebView2NavigationStartingEventArgs*>;
    ComRef<NavStartingHandler> nav_start_handler;
    nav_start_handler.Attach(new NavStartingHandler(
        [alive, target_hwnd, self](
            ICoreWebView2* /*sender*/,
            ICoreWebView2NavigationStartingEventArgs* args) -> HRESULT {
            if (!alive || !alive->load(std::memory_order_acquire) ||
                ::IsWindow(target_hwnd) == FALSE || args == nullptr) {
                return S_OK;
            }
            BOOL redirected = FALSE;
            (void)args->get_IsRedirected(&redirected);
            clipshield::daemon::CoTaskMemGuard uri;
            (void)args->get_Uri(uri.OutPtr());
            const std::wstring_view uri_view = uri.Get() ? std::wstring_view(uri.Get()) : L"";
            const bool allow = (redirected == FALSE) &&
                IsAllowedUiNavigationUri(uri_view, self->allow_initial_navigation_);
            self->allow_initial_navigation_ = false;
            if (!allow) {
                (void)args->put_Cancel(TRUE);
            }
            return S_OK;
        }));
    has_nav_starting_token_ = SUCCEEDED(
        webview_->add_NavigationStarting(nav_start_handler.Get(), &nav_starting_token_));

    using NavCompletedHandler = ComCallback<
        ICoreWebView2NavigationCompletedEventHandler,
        ICoreWebView2*,
        ICoreWebView2NavigationCompletedEventArgs*>;
    ComRef<NavCompletedHandler> nav_comp_handler;
    nav_comp_handler.Attach(new NavCompletedHandler(
        [alive, target_hwnd, self](
            ICoreWebView2* /*sender*/,
            ICoreWebView2NavigationCompletedEventArgs* /*args*/) -> HRESULT {
            if (!alive || !alive->load(std::memory_order_acquire) ||
                ::IsWindow(target_hwnd) == FALSE) {
                return S_OK;
            }
            self->allow_initial_navigation_ = false;
            self->allow_initial_resource_ = false;
            if (self->callbacks_.get_snapshot && self->callbacks_.get_config) {
                const std::string json = BuildStatePayloadJson(
                    self->callbacks_.get_snapshot(),
                    self->callbacks_.get_config(),
                    UiActionResult{true, "get_state", ""});
                std::wstring wjson;
                if (Utf8ToWideLocal(json, wjson)) {
                    (void)self->webview_->PostWebMessageAsJson(wjson.c_str());
                }
            }
            return S_OK;
        }));
    has_nav_completed_token_ = SUCCEEDED(
        webview_->add_NavigationCompleted(nav_comp_handler.Get(), &nav_completed_token_));

    using NewWindowHandler = ComCallback<
        ICoreWebView2NewWindowRequestedEventHandler,
        ICoreWebView2*,
        ICoreWebView2NewWindowRequestedEventArgs*>;
    ComRef<NewWindowHandler> new_win_handler;
    new_win_handler.Attach(new NewWindowHandler(
        [](ICoreWebView2* /*sender*/, ICoreWebView2NewWindowRequestedEventArgs* args) -> HRESULT {
            if (args != nullptr) {
                (void)args->put_Handled(TRUE);
            }
            return S_OK;
        }));
    has_new_window_token_ = SUCCEEDED(
        webview_->add_NewWindowRequested(new_win_handler.Get(), &new_window_token_));

    using WebMsgHandler = ComCallback<
        ICoreWebView2WebMessageReceivedEventHandler,
        ICoreWebView2*,
        ICoreWebView2WebMessageReceivedEventArgs*>;
    ComRef<WebMsgHandler> msg_handler;
    msg_handler.Attach(new WebMsgHandler(
        [alive, target_hwnd, self](
            ICoreWebView2* /*sender*/,
            ICoreWebView2WebMessageReceivedEventArgs* args) -> HRESULT {
            if (!alive || !alive->load(std::memory_order_acquire) ||
                ::IsWindow(target_hwnd) == FALSE || args == nullptr) {
                return S_OK;
            }
            self->HandleWebMessage(args);
            return S_OK;
        }));
    has_web_message_token_ = SUCCEEDED(
        webview_->add_WebMessageReceived(msg_handler.Get(), &web_message_token_));

    std::wstring whtml;
    if (!Utf8ToWideLocal(assets::SettingsHtmlUtf8(), whtml)) {
        CloseAndDestroy();
        ShowWebViewUnavailableMessage(E_OUTOFMEMORY);
        return;
    }

    allow_initial_navigation_ = true;
    allow_initial_resource_ = true;
    const HRESULT nav_hr = webview_->NavigateToString(whtml.c_str());
    if (FAILED(nav_hr)) {
        allow_initial_navigation_ = false;
        allow_initial_resource_ = false;
        CloseAndDestroy();
        ShowWebViewUnavailableMessage(nav_hr);
    }
}

void SettingsWindow::HandleWebMessage(ICoreWebView2WebMessageReceivedEventArgs* args) {
    if (!webview_) {
        return;
    }
    clipshield::daemon::CoTaskMemGuard raw_json;
    if (FAILED(args->get_WebMessageAsJson(raw_json.OutPtr())) || raw_json.Get() == nullptr) {
        return;
    }

    std::string utf8_msg;
    if (!WideToUtf8Local(raw_json.Get(), utf8_msg)) {
        return;
    }

    const std::string reply_json = ProcessUiMessage(utf8_msg, callbacks_);
    std::wstring wreply;
    if (Utf8ToWideLocal(reply_json, wreply)) {
        (void)webview_->PostWebMessageAsJson(wreply.c_str());
    }
}

void SettingsWindow::ShowWebViewUnavailableMessage(HRESULT hr) noexcept {
    std::wstring cfg_path_w = L"(AppData config path unavailable)";
    if (callbacks_.get_snapshot) {
        const DaemonLiveSnapshot snap = callbacks_.get_snapshot();
        if (!snap.config_path.empty()) {
            std::wstring converted;
            if (Utf8ToWideLocal(snap.config_path, converted)) {
                cfg_path_w = std::move(converted);
            }
        }
    }

    const std::wstring text =
        L"Microsoft Edge WebView2 Runtime could not be initialized (HRESULT=0x" +
        std::to_wstring(static_cast<unsigned long>(hr)) +
        L").\n\nClipShield clipboard protection remains active in the system tray.\n"
        L"You can edit settings manually at:\n" + cfg_path_w;
    (void)::MessageBoxW(
        nullptr,
        text.c_str(),
        L"ClipShield Settings",
        MB_OK | MB_ICONWARNING);
}

} // namespace clipshield::ui
