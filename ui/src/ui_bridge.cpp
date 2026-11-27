#include "ui_bridge.hpp"

#include <cwctype>

namespace clipshield::ui {

namespace {

bool EqualsIgnoreCaseAsciiWide(std::wstring_view a, std::wstring_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        wchar_t ca = a[i];
        wchar_t cb = b[i];
        if (ca >= L'A' && ca <= L'Z') ca = static_cast<wchar_t>(ca + (L'a' - L'A'));
        if (cb >= L'A' && cb <= L'Z') cb = static_cast<wchar_t>(cb + (L'a' - L'A'));
        if (ca != cb) {
            return false;
        }
    }
    return true;
}

bool StartsWithIgnoreCaseAsciiWide(std::wstring_view s, std::wstring_view prefix) noexcept {
    if (s.size() < prefix.size()) {
        return false;
    }
    return EqualsIgnoreCaseAsciiWide(s.substr(0, prefix.size()), prefix);
}

bool IsNavigateToStringUri(std::wstring_view uri) noexcept {
    if (EqualsIgnoreCaseAsciiWide(uri, L"about:blank")) {
        return true;
    }
    // WebView2 NavigateToString generates "data:text/html;charset=utf-8;base64,<payload>".
    constexpr std::wstring_view kDataHtmlPrefix = L"data:text/html;charset=utf-8;base64,";
    if (StartsWithIgnoreCaseAsciiWide(uri, kDataHtmlPrefix) &&
        uri.size() > kDataHtmlPrefix.size()) {
        return true;
    }
    return false;
}

std::string MakeErrorEnvelope(
    const UiHostCallbacks& callbacks,
    std::string_view action,
    std::string_view error_message) {
    UiActionResult result;
    result.save_ok = false;
    result.action = std::string(action);
    result.error_message = std::string(error_message);

    DaemonLiveSnapshot snapshot = callbacks.get_snapshot
        ? callbacks.get_snapshot()
        : DaemonLiveSnapshot{};
    const clipshield::daemon::DaemonConfig fallback_cfg;
    const clipshield::daemon::DaemonConfig& cfg = callbacks.get_config
        ? callbacks.get_config()
        : fallback_cfg;
    return BuildStatePayloadJson(snapshot, cfg, result);
}

std::string MakeSuccessEnvelope(
    const UiHostCallbacks& callbacks,
    std::string_view action) {
    const DaemonLiveSnapshot snap = callbacks.get_snapshot
        ? callbacks.get_snapshot()
        : DaemonLiveSnapshot{};
    const clipshield::daemon::DaemonConfig fallback_cfg;
    const clipshield::daemon::DaemonConfig& cfg = callbacks.get_config
        ? callbacks.get_config()
        : fallback_cfg;
    return BuildStatePayloadJson(snap, cfg, UiActionResult{true, std::string(action), ""});
}

} // namespace

bool IsAllowedUiNavigationUri(
    std::wstring_view uri,
    bool allow_initial_navigation) noexcept {
    if (!allow_initial_navigation) {
        return false;
    }
    return IsNavigateToStringUri(uri);
}

bool IsRemoteNetworkUri(std::wstring_view uri) noexcept {
    if (uri.empty()) {
        return true;
    }
    if (EqualsIgnoreCaseAsciiWide(uri, L"about:blank")) {
        return false;
    }
    return true;
}

std::string BuildStatePayloadJson(
    const DaemonLiveSnapshot& snapshot,
    const clipshield::daemon::DaemonConfig& config,
    const UiActionResult& result) {
    std::string out;
    out.reserve(768);
    out.append("{\n");
    out.append("  \"type\": \"state\",\n");
    out.append("  \"schema_version\": " +
               std::to_string(clipshield::daemon::kConfigSchemaVersion) + ",\n");
    out.append("  \"paused\": ");
    out.append(snapshot.paused ? "true,\n" : "false,\n");
    out.append("  \"has_active_protection\": ");
    out.append(snapshot.has_active_protection ? "true,\n" : "false,\n");
    out.append("  \"start_with_windows\": ");
    out.append(snapshot.start_with_windows ? "true,\n" : "false,\n");
    out.append("  \"vault_entry_count\": " + std::to_string(snapshot.vault_entry_count) + ",\n");
    out.append("  \"blocked_events_count\": " + std::to_string(snapshot.blocked_events_count) + ",\n");
    out.append("  \"config_path\": ");
    clipshield::daemon::AppendEscapedJsonString(snapshot.config_path, out);
    out.append(",\n  \"action\": ");
    clipshield::daemon::AppendEscapedJsonString(result.action, out);
    out.append(",\n  \"save_ok\": ");
    out.append(result.save_ok ? "true,\n" : "false,\n");
    out.append("  \"error_message\": ");
    clipshield::daemon::AppendEscapedJsonString(result.error_message, out);
    out.append(",\n  \"config\": ");
    clipshield::daemon::AppendDaemonConfigJson(config, out);
    out.append("\n}");
    return out;
}

std::string ProcessUiMessage(
    std::string_view raw_json,
    const UiHostCallbacks& callbacks) {
    if (raw_json.empty()) {
        return MakeErrorEnvelope(callbacks, "invalid", "Empty UI message payload.");
    }
    if (raw_json.size() > clipshield::daemon::kMaxConfigFileBytes) {
        return MakeErrorEnvelope(
            callbacks, "invalid", "UI message exceeds 256 KB maximum limit.");
    }

    clipshield::daemon::StrictJsonCursor cursor(raw_json);
    cursor.SkipWhitespace();
    if (!cursor.Consume('{')) {
        return MakeErrorEnvelope(callbacks, "invalid", "Expected root JSON object.");
    }
    std::string parse_err;
    if (!cursor.EnterDepth(parse_err)) {
        return MakeErrorEnvelope(callbacks, "invalid", parse_err);
    }

    std::string msg_type;
    bool saw_type = false;
    bool saw_config = false;
    bool saw_enabled = false;
    bool enabled_arg = false;
    clipshield::daemon::DaemonConfig candidate_cfg;

    cursor.SkipWhitespace();
    if (!cursor.Consume('}')) {
        for (;;) {
            cursor.SkipWhitespace();
            std::string key;
            if (!cursor.ParseString(key)) {
                return MakeErrorEnvelope(callbacks, "invalid", "Expected JSON key in UI command.");
            }
            cursor.SkipWhitespace();
            if (!cursor.Consume(':')) {
                return MakeErrorEnvelope(callbacks, "invalid", "Expected ':' after JSON key.");
            }
            cursor.SkipWhitespace();

            if (key == "type") {
                if (!cursor.ParseString(msg_type)) {
                    return MakeErrorEnvelope(callbacks, "invalid", "Command 'type' must be a string.");
                }
                saw_type = true;
            } else if (key == "config") {
                if (!clipshield::daemon::ParseDaemonConfigObject(
                        cursor, false, candidate_cfg, parse_err)) {
                    return MakeErrorEnvelope(callbacks, "save_config", parse_err);
                }
                saw_config = true;
            } else if (key == "enabled") {
                if (!cursor.ParseBool(enabled_arg)) {
                    return MakeErrorEnvelope(
                        callbacks, "set_startup", "Field 'enabled' must be a boolean.");
                }
                saw_enabled = true;
            } else {
                if (!cursor.SkipUnknownValue(parse_err)) {
                    return MakeErrorEnvelope(callbacks, "invalid", parse_err);
                }
            }

            cursor.SkipWhitespace();
            if (cursor.Consume(',')) {
                continue;
            }
            if (cursor.Consume('}')) {
                break;
            }
            return MakeErrorEnvelope(callbacks, "invalid", "Expected ',' or '}' in UI command.");
        }
    }
    cursor.LeaveDepth();

    cursor.SkipWhitespace();
    if (!cursor.AtEnd()) {
        return MakeErrorEnvelope(
            callbacks, "invalid", "Unexpected trailing characters after UI JSON message.");
    }

    if (!saw_type) {
        return MakeErrorEnvelope(callbacks, "invalid", "Missing 'type' field in UI command.");
    }

    if (msg_type == "get_state") {
        return MakeSuccessEnvelope(callbacks, "get_state");
    }

    if (msg_type == "toggle_pause") {
        if (callbacks.toggle_pause) {
            callbacks.toggle_pause();
        }
        return MakeSuccessEnvelope(callbacks, "toggle_pause");
    }

    if (msg_type == "clear_clipboard") {
        if (callbacks.clear_clipboard) {
            callbacks.clear_clipboard();
        }
        return MakeSuccessEnvelope(callbacks, "clear_clipboard");
    }

    if (msg_type == "clear_vault") {
        if (callbacks.clear_vault) {
            callbacks.clear_vault();
        }
        return MakeSuccessEnvelope(callbacks, "clear_vault");
    }

    if (msg_type == "save_config") {
        if (!saw_config) {
            return MakeErrorEnvelope(
                callbacks, "save_config", "Missing 'config' object in save_config command.");
        }
        std::string save_err;
        bool applied = false;
        if (callbacks.apply_and_save_config) {
            applied = callbacks.apply_and_save_config(candidate_cfg, save_err);
        } else {
            save_err = "Daemon host save callback is not attached.";
        }

        if (!applied) {
            return MakeErrorEnvelope(
                callbacks,
                "save_config",
                save_err.empty() ? "Failed to apply or persist configuration." : save_err);
        }

        return MakeSuccessEnvelope(callbacks, "save_config");
    }

    if (msg_type == "set_startup") {
        if (!saw_enabled) {
            return MakeErrorEnvelope(
                callbacks, "set_startup", "Missing 'enabled' boolean in set_startup command.");
        }
        std::string startup_err;
        bool updated = false;
        if (callbacks.set_start_with_windows) {
            updated = callbacks.set_start_with_windows(enabled_arg, startup_err);
        } else {
            startup_err = "Startup registry callback is not attached.";
        }
        if (!updated) {
            return MakeErrorEnvelope(
                callbacks,
                "set_startup",
                startup_err.empty() ? "Failed to update Windows startup setting." : startup_err);
        }
        return MakeSuccessEnvelope(callbacks, "set_startup");
    }

    return MakeErrorEnvelope(callbacks, "unknown", "Unknown UI command.");
}

} // namespace clipshield::ui
