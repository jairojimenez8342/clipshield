#pragma once

#include "config_store.hpp"

#include <cstddef>
#include <functional>
#include <string>
#include <string_view>

namespace clipshield::ui {

struct DaemonLiveSnapshot {
    bool paused = false;
    bool has_active_protection = false;
    bool start_with_windows = false;
    std::size_t vault_entry_count = 0;
    std::size_t blocked_events_count = 0;
    std::string config_path;
};

struct UiActionResult {
    bool save_ok = true;
    std::string action;
    std::string error_message;
};

struct UiHostCallbacks {
    std::function<DaemonLiveSnapshot()> get_snapshot;
    std::function<const clipshield::daemon::DaemonConfig&()> get_config;
    std::function<void()> toggle_pause;
    std::function<void()> clear_clipboard;
    std::function<void()> clear_vault;
    std::function<bool(const clipshield::daemon::DaemonConfig& candidate, std::string& out_error)>
        apply_and_save_config;
    std::function<bool(bool enabled, std::string& out_error)> set_start_with_windows;
};

/**
 * NavigationStarting URI policy:
 * Permits ONLY exact "about:blank" or WebView2 NavigateToString's
 * "data:text/html;charset=utf-8;base64,..." payload during initial NavigateToString load;
 * blocks any later navigation (even about:blank / data:) and all external/non-HTML schemes.
 */
[[nodiscard]] bool IsAllowedUiNavigationUri(
    std::wstring_view uri,
    bool allow_initial_navigation) noexcept;

/**
 * WebResourceRequested offline policy:
 * Flags any network or non-initial scheme (http, https, ws, wss, ftp, file, //, edge, etc.)
 * so native WebResourceRequested answers immediately with 403 Forbidden.
 */
[[nodiscard]] bool IsRemoteNetworkUri(std::wstring_view uri) noexcept;

/** Serializes live daemon metadata + DaemonConfig into a WebView2 WebMessage JSON string. */
[[nodiscard]] std::string BuildStatePayloadJson(
    const DaemonLiveSnapshot& snapshot,
    const clipshield::daemon::DaemonConfig& config,
    const UiActionResult& result = {});

/**
 * Strictly parses and validates an inbound JSON message from WebView2 (<= kMaxConfigFileBytes).
 * Unknown commands, malformed JSON, oversized payloads (> 256 KB), or invalid config rules
 * return a structured error payload without mutating live configuration.
 */
[[nodiscard]] std::string ProcessUiMessage(
    std::string_view raw_json,
    const UiHostCallbacks& callbacks);

} // namespace clipshield::ui
