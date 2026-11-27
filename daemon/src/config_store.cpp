#include "config_store.hpp"
#include "foreground_app.hpp"
#include "win32_raii.hpp"

#include <shlobj.h>

#include <algorithm>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>

namespace clipshield::daemon {

namespace {

bool ParseStrictUint32(std::string_view raw, std::uint32_t max_val, std::uint32_t& out) noexcept {
    if (raw.empty()) {
        return false;
    }
    std::uint64_t acc = 0;
    for (char ch : raw) {
        if (ch < '0' || ch > '9') {
            return false;
        }
        acc = acc * 10ULL + static_cast<std::uint64_t>(ch - '0');
        if (acc > max_val) {
            return false;
        }
    }
    out = static_cast<std::uint32_t>(acc);
    return true;
}

bool Utf8PathToWide(std::string_view utf8, std::filesystem::path& out_path) {
    if (utf8.empty() || utf8.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)())) {
        return false;
    }
    const int src_len = static_cast<int>(utf8.size());
    const int needed = ::MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), src_len, nullptr, 0);
    if (needed <= 0) {
        return false;
    }
    std::wstring wide(static_cast<std::size_t>(needed), L'\0');
    const int written = ::MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), src_len, wide.data(), needed);
    if (written != needed) {
        return false;
    }
    out_path = std::filesystem::path(std::move(wide));
    return true;
}

std::string CharsetToString(clipshield::CustomCharset charset) {
    switch (charset) {
        case clipshield::CustomCharset::Alnum: return "Alnum";
        case clipshield::CustomCharset::Hex: return "Hex";
        case clipshield::CustomCharset::Base64Url: return "Base64Url";
        case clipshield::CustomCharset::PrintableNoSpace: return "PrintableNoSpace";
    }
    return "Alnum";
}

bool EqualsIgnoreCaseAscii(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        char ca = a[i];
        char cb = b[i];
        if (ca >= 'A' && ca <= 'Z') ca = static_cast<char>(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z') cb = static_cast<char>(cb + ('a' - 'A'));
        if (ca != cb) {
            return false;
        }
    }
    return true;
}

bool StringToCharset(std::string_view s, clipshield::CustomCharset& out) noexcept {
    if (EqualsIgnoreCaseAscii(s, "Alnum")) {
        out = clipshield::CustomCharset::Alnum;
        return true;
    }
    if (EqualsIgnoreCaseAscii(s, "Hex")) {
        out = clipshield::CustomCharset::Hex;
        return true;
    }
    if (EqualsIgnoreCaseAscii(s, "Base64Url")) {
        out = clipshield::CustomCharset::Base64Url;
        return true;
    }
    if (EqualsIgnoreCaseAscii(s, "PrintableNoSpace")) {
        out = clipshield::CustomCharset::PrintableNoSpace;
        return true;
    }
    return false;
}

void AppendCodePointUtf8(std::uint32_t cp, std::string& out) {
    if (cp <= 0x7F) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | ((cp >> 6) & 0x1F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xE0 | ((cp >> 12) & 0x0F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

bool ParseExcludedAppsArray(
    StrictJsonCursor& cursor,
    std::vector<std::string>& out,
    std::string& out_error) {
    out.clear();
    if (!cursor.Consume('[')) {
        out_error = "Expected array for excluded_apps.";
        return false;
    }
    if (!cursor.EnterDepth(out_error)) {
        return false;
    }

    cursor.SkipWhitespace();
    if (!cursor.Consume(']')) {
        for (;;) {
            cursor.SkipWhitespace();
            std::string raw_app;
            if (!cursor.ParseString(raw_app)) {
                out_error = "Expected string element in excluded_apps.";
                return false;
            }
            const auto normalized = NormalizeExecutableName(raw_app);
            if (!normalized.has_value()) {
                out_error = "Invalid executable name in excluded_apps.";
                return false;
            }
            if (out.size() >= kMaxExcludedApps) {
                out_error = "Too many entries in excluded_apps (max 128).";
                return false;
            }
            out.push_back(*normalized);

            cursor.SkipWhitespace();
            if (cursor.Consume(',')) {
                continue;
            }
            if (cursor.Consume(']')) {
                break;
            }
            out_error = "Expected ',' or ']' in excluded_apps.";
            return false;
        }
    }
    cursor.LeaveDepth();
    return true;
}

bool ParseAllowlistArray(
    StrictJsonCursor& cursor,
    std::vector<std::string>& out,
    std::string& out_error) {
    out.clear();
    if (!cursor.Consume('[')) {
        out_error = "Expected array for allowlist_literals.";
        return false;
    }
    if (!cursor.EnterDepth(out_error)) {
        return false;
    }

    cursor.SkipWhitespace();
    if (!cursor.Consume(']')) {
        for (;;) {
            cursor.SkipWhitespace();
            std::string lit;
            if (!cursor.ParseString(lit)) {
                out_error = "Expected string element in allowlist_literals.";
                return false;
            }
            if (lit.size() < clipshield::kMinAllowlistLiteralLen ||
                lit.size() > clipshield::kMaxAllowlistLiteralLen) {
                out_error = "Invalid allowlist_literals entry length (expected 6..512).";
                return false;
            }
            if (out.size() >= clipshield::kMaxAllowlistLiterals) {
                out_error = "Too many entries in allowlist_literals (max 128).";
                return false;
            }
            out.push_back(std::move(lit));

            cursor.SkipWhitespace();
            if (cursor.Consume(',')) {
                continue;
            }
            if (cursor.Consume(']')) {
                break;
            }
            out_error = "Expected ',' or ']' in allowlist_literals.";
            return false;
        }
    }
    cursor.LeaveDepth();
    return true;
}

bool ParseSingleCustomRule(
    StrictJsonCursor& cursor,
    clipshield::CustomRule& out_rule,
    std::string& out_error) {
    if (!cursor.Consume('{')) {
        out_error = "Expected object inside custom_rules.";
        return false;
    }
    if (!cursor.EnterDepth(out_error)) {
        return false;
    }

    clipshield::CustomRule rule;
    bool saw_name = false;
    bool saw_prefix = false;

    cursor.SkipWhitespace();
    if (!cursor.Consume('}')) {
        for (;;) {
            cursor.SkipWhitespace();
            std::string key;
            if (!cursor.ParseString(key)) {
                out_error = "Expected key inside custom_rule object.";
                return false;
            }
            cursor.SkipWhitespace();
            if (!cursor.Consume(':')) {
                out_error = "Expected ':' inside custom_rule object.";
                return false;
            }
            cursor.SkipWhitespace();

            if (key == "name") {
                if (!cursor.ParseString(rule.name)) {
                    out_error = "Invalid custom_rule.name.";
                    return false;
                }
                saw_name = true;
            } else if (key == "prefix") {
                if (!cursor.ParseString(rule.prefix)) {
                    out_error = "Invalid custom_rule.prefix.";
                    return false;
                }
                saw_prefix = true;
            } else if (key == "min_length") {
                std::uint32_t v = 0;
                if (!cursor.ParseUint32Bounded(
                        static_cast<std::uint32_t>(clipshield::kMaxCustomTokenSuffixLen), v)) {
                    out_error = "Invalid custom_rule.min_length.";
                    return false;
                }
                rule.min_length = v;
            } else if (key == "max_length") {
                std::uint32_t v = 0;
                if (!cursor.ParseUint32Bounded(
                        static_cast<std::uint32_t>(clipshield::kMaxCustomTokenSuffixLen), v)) {
                    out_error = "Invalid custom_rule.max_length.";
                    return false;
                }
                rule.max_length = v;
            } else if (key == "charset") {
                std::string cs;
                if (!cursor.ParseString(cs) || !StringToCharset(cs, rule.charset)) {
                    out_error = "Invalid custom_rule.charset.";
                    return false;
                }
            } else if (key == "enabled") {
                if (!cursor.ParseBool(rule.enabled)) {
                    out_error = "Invalid custom_rule.enabled.";
                    return false;
                }
            } else {
                if (!cursor.SkipUnknownValue(out_error)) {
                    return false;
                }
            }

            cursor.SkipWhitespace();
            if (cursor.Consume(',')) {
                continue;
            }
            if (cursor.Consume('}')) {
                break;
            }
            out_error = "Expected ',' or '}' in custom_rule object.";
            return false;
        }
    }
    cursor.LeaveDepth();

    if (!saw_name || !saw_prefix || !clipshield::IsValidCustomRule(rule)) {
        out_error = "Custom rule failed validation.";
        return false;
    }

    out_rule = std::move(rule);
    return true;
}

bool ParseCustomRulesArray(
    StrictJsonCursor& cursor,
    std::vector<clipshield::CustomRule>& out,
    std::string& out_error) {
    out.clear();
    if (!cursor.Consume('[')) {
        out_error = "Expected array for custom_rules.";
        return false;
    }
    if (!cursor.EnterDepth(out_error)) {
        return false;
    }

    cursor.SkipWhitespace();
    if (!cursor.Consume(']')) {
        for (;;) {
            cursor.SkipWhitespace();
            clipshield::CustomRule rule;
            if (!ParseSingleCustomRule(cursor, rule, out_error)) {
                return false;
            }
            if (out.size() >= clipshield::kMaxCustomRules) {
                out_error = "Too many custom_rules (max 64).";
                return false;
            }
            out.push_back(std::move(rule));

            cursor.SkipWhitespace();
            if (cursor.Consume(',')) {
                continue;
            }
            if (cursor.Consume(']')) {
                break;
            }
            out_error = "Expected ',' or ']' in custom_rules.";
            return false;
        }
    }
    cursor.LeaveDepth();
    return true;
}

} // namespace

void AppendEscapedJsonString(std::string_view s, std::string& out) {
    out.push_back('"');
    for (char ch : s) {
        const unsigned char uch = static_cast<unsigned char>(ch);
        switch (ch) {
            case '"': out.append("\\\""); break;
            case '\\': out.append("\\\\"); break;
            case '\b': out.append("\\b"); break;
            case '\f': out.append("\\f"); break;
            case '\n': out.append("\\n"); break;
            case '\r': out.append("\\r"); break;
            case '\t': out.append("\\t"); break;
            default:
                if (uch < 0x20) {
                    static constexpr char kHex[] = "0123456789abcdef";
                    out.append("\\u00");
                    out.push_back(kHex[(uch >> 4) & 0x0F]);
                    out.push_back(kHex[uch & 0x0F]);
                } else {
                    out.push_back(ch);
                }
                break;
        }
    }
    out.push_back('"');
}

void StrictJsonCursor::SkipWhitespace() noexcept {
    while (pos_ < src_.size()) {
        const char ch = src_[pos_];
        if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
            ++pos_;
        } else {
            break;
        }
    }
}

bool StrictJsonCursor::AtEnd() const noexcept {
    return pos_ == src_.size();
}

bool StrictJsonCursor::Peek(char expected) const noexcept {
    return pos_ < src_.size() && src_[pos_] == expected;
}

bool StrictJsonCursor::Consume(char expected) noexcept {
    if (Peek(expected)) {
        ++pos_;
        return true;
    }
    return false;
}

bool StrictJsonCursor::EnterDepth(std::string& out_error) noexcept {
    ++depth_;
    if (depth_ > kMaxJsonDepth) {
        out_error = "Maximum JSON nesting depth exceeded.";
        return false;
    }
    return true;
}

void StrictJsonCursor::LeaveDepth() noexcept {
    --depth_;
}

bool StrictJsonCursor::ParseString(std::string& out) {
    out.clear();
    if (!Consume('"')) {
        return false;
    }
    while (pos_ < src_.size()) {
        const char ch = src_[pos_++];
        if (ch == '"') {
            return true;
        }
        if (static_cast<unsigned char>(ch) < 0x20) {
            return false;
        }
        if (ch == '\\') {
            if (pos_ >= src_.size()) {
                return false;
            }
            const char esc = src_[pos_++];
            switch (esc) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    if (pos_ + 4 > src_.size()) {
                        return false;
                    }
                    std::uint32_t cp = 0;
                    for (int k = 0; k < 4; ++k) {
                        const char h = src_[pos_++];
                        cp <<= 4U;
                        if (h >= '0' && h <= '9') cp |= static_cast<std::uint32_t>(h - '0');
                        else if (h >= 'a' && h <= 'f') cp |= static_cast<std::uint32_t>(h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F') cp |= static_cast<std::uint32_t>(h - 'A' + 10);
                        else return false;
                    }
                    if (cp == 0) {
                        return false;
                    }
                    AppendCodePointUtf8(cp, out);
                    break;
                }
                default:
                    return false;
            }
        } else {
            out.push_back(ch);
        }
    }
    return false;
}

bool StrictJsonCursor::ParseBool(bool& out) noexcept {
    if (src_.substr(pos_).starts_with("true")) {
        pos_ += 4;
        out = true;
        return true;
    }
    if (src_.substr(pos_).starts_with("false")) {
        pos_ += 5;
        out = false;
        return true;
    }
    return false;
}

bool StrictJsonCursor::ParseUint32Bounded(std::uint32_t max_val, std::uint32_t& out) noexcept {
    if (pos_ >= src_.size()) {
        return false;
    }
    const char first = src_[pos_];
    if (first < '0' || first > '9') {
        return false;
    }
    std::uint64_t acc = 0;
    const std::size_t start = pos_;
    while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') {
        acc = acc * 10ULL + static_cast<std::uint64_t>(src_[pos_] - '0');
        if (acc > max_val) {
            return false;
        }
        ++pos_;
    }
    if (pos_ - start > 1 && first == '0') {
        return false;
    }
    if (pos_ < src_.size() && (src_[pos_] == '.' || src_[pos_] == 'e' || src_[pos_] == 'E')) {
        return false;
    }
    out = static_cast<std::uint32_t>(acc);
    return true;
}

bool StrictJsonCursor::SkipUnknownValue(std::string& out_error) {
    SkipWhitespace();
    if (pos_ >= src_.size()) {
        out_error = "Unexpected end of JSON.";
        return false;
    }

    const char ch = src_[pos_];
    if (ch == '"') {
        std::string tmp;
        if (!ParseString(tmp)) {
            out_error = "Invalid string in JSON value.";
            return false;
        }
        return true;
    }
    if (ch == '{') {
        (void)Consume('{');
        if (!EnterDepth(out_error)) {
            return false;
        }
        SkipWhitespace();
        if (!Consume('}')) {
            for (;;) {
                SkipWhitespace();
                std::string k;
                if (!ParseString(k)) {
                    out_error = "Invalid key in nested JSON object.";
                    return false;
                }
                SkipWhitespace();
                if (!Consume(':')) {
                    out_error = "Expected ':' in nested JSON object.";
                    return false;
                }
                if (!SkipUnknownValue(out_error)) {
                    return false;
                }
                SkipWhitespace();
                if (Consume(',')) {
                    continue;
                }
                if (Consume('}')) {
                    break;
                }
                out_error = "Expected ',' or '}' in nested JSON object.";
                return false;
            }
        }
        LeaveDepth();
        return true;
    }
    if (ch == '[') {
        (void)Consume('[');
        if (!EnterDepth(out_error)) {
            return false;
        }
        SkipWhitespace();
        if (!Consume(']')) {
            for (;;) {
                if (!SkipUnknownValue(out_error)) {
                    return false;
                }
                SkipWhitespace();
                if (Consume(',')) {
                    continue;
                }
                if (Consume(']')) {
                    break;
                }
                out_error = "Expected ',' or ']' in nested JSON array.";
                return false;
            }
        }
        LeaveDepth();
        return true;
    }
    if (src_.substr(pos_).starts_with("true")) {
        pos_ += 4;
        return true;
    }
    if (src_.substr(pos_).starts_with("false")) {
        pos_ += 5;
        return true;
    }
    if (src_.substr(pos_).starts_with("null")) {
        pos_ += 4;
        return true;
    }
    if (ch == '-' || (ch >= '0' && ch <= '9')) {
        if (src_[pos_] == '-') {
            ++pos_;
        }
        if (pos_ >= src_.size() || src_[pos_] < '0' || src_[pos_] > '9') {
            out_error = "Malformed JSON number.";
            return false;
        }
        while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') {
            ++pos_;
        }
        if (pos_ < src_.size() && src_[pos_] == '.') {
            ++pos_;
            if (pos_ >= src_.size() || src_[pos_] < '0' || src_[pos_] > '9') {
                out_error = "Malformed JSON fraction.";
                return false;
            }
            while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') {
                ++pos_;
            }
        }
        if (pos_ < src_.size() && (src_[pos_] == 'e' || src_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < src_.size() && (src_[pos_] == '+' || src_[pos_] == '-')) {
                ++pos_;
            }
            if (pos_ >= src_.size() || src_[pos_] < '0' || src_[pos_] > '9') {
                out_error = "Malformed JSON exponent.";
                return false;
            }
            while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') {
                ++pos_;
            }
        }
        return true;
    }

    out_error = "Invalid JSON token.";
    return false;
}

bool ParseDaemonConfigObject(
    StrictJsonCursor& cursor,
    bool require_schema_version,
    DaemonConfig& out_config,
    std::string& out_error) {
    DaemonConfig cfg;
    bool saw_schema_version = false;
    std::uint32_t schema_version = kConfigSchemaVersion;

    cursor.SkipWhitespace();
    if (!cursor.Consume('{')) {
        out_error = "Expected JSON object for configuration.";
        return false;
    }
    if (!cursor.EnterDepth(out_error)) {
        return false;
    }

    cursor.SkipWhitespace();
    if (!cursor.Consume('}')) {
        for (;;) {
            cursor.SkipWhitespace();
            std::string key;
            if (!cursor.ParseString(key)) {
                out_error = "Expected JSON key string in configuration object.";
                return false;
            }
            cursor.SkipWhitespace();
            if (!cursor.Consume(':')) {
                out_error = "Expected ':' after configuration JSON key.";
                return false;
            }
            cursor.SkipWhitespace();

            if (key == "schema_version") {
                if (!cursor.ParseUint32Bounded(1000, schema_version)) {
                    out_error = "Invalid schema_version.";
                    return false;
                }
                saw_schema_version = true;
            } else if (key == "clear_after_seconds") {
                if (!cursor.ParseUint32Bounded(kMaxClearAfterSeconds, cfg.clear_after_seconds)) {
                    out_error = "Invalid clear_after_seconds (expected 0..86400).";
                    return false;
                }
            } else if (key == "vault_timeout_seconds") {
                if (!cursor.ParseUint32Bounded(kMaxVaultTimeoutSeconds, cfg.vault_timeout_seconds)) {
                    out_error = "Invalid vault_timeout_seconds (expected 0..86400).";
                    return false;
                }
            } else if (key == "notifications_enabled") {
                if (!cursor.ParseBool(cfg.notifications_enabled)) {
                    out_error = "Invalid notifications_enabled boolean.";
                    return false;
                }
            } else if (key == "excluded_apps") {
                if (!ParseExcludedAppsArray(cursor, cfg.excluded_apps, out_error)) {
                    return false;
                }
            } else if (key == "allowlist_literals") {
                if (!ParseAllowlistArray(cursor, cfg.detector_config.allowlist_literals, out_error)) {
                    return false;
                }
            } else if (key == "custom_rules") {
                if (!ParseCustomRulesArray(cursor, cfg.detector_config.custom_rules, out_error)) {
                    return false;
                }
            } else {
                if (!cursor.SkipUnknownValue(out_error)) {
                    return false;
                }
            }

            cursor.SkipWhitespace();
            if (cursor.Consume(',')) {
                continue;
            }
            if (cursor.Consume('}')) {
                break;
            }
            out_error = "Expected ',' or '}' in configuration object.";
            return false;
        }
    }
    cursor.LeaveDepth();

    if (require_schema_version && (!saw_schema_version || schema_version != kConfigSchemaVersion)) {
        out_error = "Missing or unsupported schema_version (expected 1).";
        return false;
    }
    if (saw_schema_version && schema_version != kConfigSchemaVersion) {
        out_error = "Unsupported schema_version (expected 1).";
        return false;
    }

    out_config = std::move(cfg);
    return true;
}

void AppendDaemonConfigJson(const DaemonConfig& config, std::string& out) {
    out.append("{\n");
    out.append("  \"schema_version\": " + std::to_string(kConfigSchemaVersion) + ",\n");
    out.append("  \"clear_after_seconds\": " + std::to_string(config.clear_after_seconds) + ",\n");
    out.append("  \"vault_timeout_seconds\": " + std::to_string(config.vault_timeout_seconds) + ",\n");
    out.append("  \"notifications_enabled\": ");
    out.append(config.notifications_enabled ? "true,\n" : "false,\n");

    out.append("  \"excluded_apps\": [");
    bool first_app = true;
    std::size_t app_count = 0;
    for (const auto& raw_app : config.excluded_apps) {
        if (app_count >= kMaxExcludedApps) {
            break;
        }
        const auto norm = NormalizeExecutableName(raw_app);
        if (!norm.has_value()) {
            continue;
        }
        if (!first_app) {
            out.append(", ");
        }
        AppendEscapedJsonString(*norm, out);
        first_app = false;
        ++app_count;
    }
    out.append("],\n");

    out.append("  \"allowlist_literals\": [");
    bool first_lit = true;
    std::size_t lit_count = 0;
    for (const auto& lit : config.detector_config.allowlist_literals) {
        if (lit_count >= clipshield::kMaxAllowlistLiterals) {
            break;
        }
        if (lit.size() < clipshield::kMinAllowlistLiteralLen ||
            lit.size() > clipshield::kMaxAllowlistLiteralLen) {
            continue;
        }
        if (!first_lit) {
            out.append(", ");
        }
        AppendEscapedJsonString(lit, out);
        first_lit = false;
        ++lit_count;
    }
    out.append("],\n");

    out.append("  \"custom_rules\": [");
    bool first_rule = true;
    std::size_t rule_count = 0;
    for (const auto& rule : config.detector_config.custom_rules) {
        if (rule_count >= clipshield::kMaxCustomRules) {
            break;
        }
        if (!clipshield::IsValidCustomRule(rule)) {
            continue;
        }
        if (!first_rule) {
            out.append(",");
        }
        out.append("\n    {\n");
        out.append("      \"name\": ");
        AppendEscapedJsonString(rule.name, out);
        out.append(",\n      \"prefix\": ");
        AppendEscapedJsonString(rule.prefix, out);
        out.append(",\n      \"min_length\": " + std::to_string(rule.min_length) + ",\n");
        out.append("      \"max_length\": " + std::to_string(rule.max_length) + ",\n");
        out.append("      \"charset\": ");
        AppendEscapedJsonString(CharsetToString(rule.charset), out);
        out.append(",\n      \"enabled\": ");
        out.append(rule.enabled ? "true\n" : "false\n");
        out.append("    }");
        first_rule = false;
        ++rule_count;
    }
    if (!first_rule) {
        out.append("\n  ");
    }
    out.append("]\n}");
}

std::string WidePathToUtf8(const std::filesystem::path& path) {
    const std::wstring& w = path.native();
    if (w.empty() || w.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)())) {
        return {};
    }
    const int src_len = static_cast<int>(w.size());
    const int needed = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), src_len, nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return {};
    }
    std::string out(static_cast<std::size_t>(needed), '\0');
    const int written = ::WideCharToMultiByte(
        CP_UTF8, 0, w.data(), src_len, out.data(), needed, nullptr, nullptr);
    if (written != needed) {
        return {};
    }
    return out;
}

bool WideArgsToUtf8(
    int argc,
    const wchar_t* const* wargv,
    std::vector<std::string>& out_args,
    std::string& out_error) {
    out_args.clear();
    out_error.clear();
    if (argc <= 0 || wargv == nullptr) {
        out_error = "Empty command line arguments.";
        return false;
    }

    out_args.reserve(static_cast<std::size_t>(argc));
    for (int i = 0; i < argc; ++i) {
        const wchar_t* warg = wargv[i];
        if (warg == nullptr) {
            out_args.clear();
            out_error = "Null command line argument.";
            return false;
        }
        const std::size_t wlen = std::wcslen(warg);
        if (wlen == 0) {
            out_args.emplace_back();
            continue;
        }
        if (wlen > static_cast<std::size_t>((std::numeric_limits<int>::max)())) {
            out_args.clear();
            out_error = "Command line argument exceeds maximum length.";
            return false;
        }
        const int src_len = static_cast<int>(wlen);
        const int needed = ::WideCharToMultiByte(
            CP_UTF8, WC_ERR_INVALID_CHARS, warg, src_len, nullptr, 0, nullptr, nullptr);
        if (needed <= 0) {
            out_args.clear();
            out_error = "Invalid UTF-16 sequence in command line arguments.";
            return false;
        }
        std::string utf8(static_cast<std::size_t>(needed), '\0');
        const int written = ::WideCharToMultiByte(
            CP_UTF8, WC_ERR_INVALID_CHARS, warg, src_len, utf8.data(), needed, nullptr, nullptr);
        if (written != needed) {
            out_args.clear();
            out_error = "Failed to encode UTF-16 command line argument as UTF-8.";
            return false;
        }
        out_args.push_back(std::move(utf8));
    }
    return true;
}

bool ParseDaemonArgs(
    int argc,
    char* argv[],
    CliOverrides& out_overrides,
    std::string& out_error) {
    out_overrides = CliOverrides{};
    out_error.clear();

    for (int i = 1; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        if (arg == "--help" || arg == "-h") {
            out_overrides.show_help = true;
            return true;
        }
        if (arg == "--verbose" || arg == "-v") {
            out_overrides.verbose = true;
            continue;
        }
        if (arg == "--allow-multiple") {
            out_overrides.allow_multiple = true;
            continue;
        }
        if (arg == "--clear-seconds") {
            if (i + 1 >= argc) {
                out_error = "Missing value for --clear-seconds.";
                return false;
            }
            std::uint32_t seconds = 0;
            if (!ParseStrictUint32(argv[++i], kMaxClearAfterSeconds, seconds)) {
                out_error = "Invalid --clear-seconds value (expected integer 0..86400).";
                return false;
            }
            out_overrides.clear_after_seconds = seconds;
            continue;
        }
        if (arg == "--vault-seconds") {
            if (i + 1 >= argc) {
                out_error = "Missing value for --vault-seconds.";
                return false;
            }
            std::uint32_t seconds = 0;
            if (!ParseStrictUint32(argv[++i], kMaxVaultTimeoutSeconds, seconds)) {
                out_error = "Invalid --vault-seconds value (expected integer 0..86400).";
                return false;
            }
            out_overrides.vault_timeout_seconds = seconds;
            continue;
        }
        if (arg == "--config") {
            if (i + 1 >= argc) {
                out_error = "Missing path for --config.";
                return false;
            }
            std::filesystem::path cfg_path;
            if (!Utf8PathToWide(argv[++i], cfg_path)) {
                out_error = "Invalid --config path.";
                return false;
            }
            out_overrides.config_path = std::move(cfg_path);
            continue;
        }
        out_error = "Unknown argument: " + std::string(arg);
        return false;
    }

    return true;
}

void ApplyCliOverrides(const CliOverrides& overrides, DaemonConfig& config) noexcept {
    if (overrides.clear_after_seconds.has_value()) {
        config.clear_after_seconds = *overrides.clear_after_seconds;
    }
    if (overrides.vault_timeout_seconds.has_value()) {
        config.vault_timeout_seconds = *overrides.vault_timeout_seconds;
    }
    if (overrides.verbose) {
        config.verbose = true;
    }
}

std::optional<std::filesystem::path> GetClipShieldDataDir() {
    CoTaskMemGuard known_path;
    if (SUCCEEDED(::SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, known_path.OutPtr())) &&
        known_path.Get() != nullptr) {
        return std::filesystem::path(known_path.Get()) / L"ClipShield";
    }

    const DWORD needed = ::GetEnvironmentVariableW(L"LOCALAPPDATA", nullptr, 0);
    if (needed > 1) {
        std::wstring env_val(needed, L'\0');
        const DWORD written = ::GetEnvironmentVariableW(L"LOCALAPPDATA", env_val.data(), needed);
        if (written > 0 && written < needed) {
            env_val.resize(written);
            return std::filesystem::path(env_val) / L"ClipShield";
        }
    }
    return std::nullopt;
}

std::optional<std::filesystem::path> GetDefaultConfigPath() {
    if (auto dir = GetClipShieldDataDir()) {
        return *dir / L"config.json";
    }
    return std::nullopt;
}

ConfigLoadStatus LoadConfigFile(
    const std::filesystem::path& path,
    DaemonConfig& out_config,
    std::string& out_error) {
    out_config = DaemonConfig{};
    out_error.clear();

    const DWORD attrs = ::GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        const DWORD err = ::GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
            return ConfigLoadStatus::NotFound;
        }
        out_error = "Failed to query config file attributes err=" + std::to_string(err);
        return ConfigLoadStatus::InvalidOrCorrupt;
    }
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        out_error = "Config path points to a directory.";
        return ConfigLoadStatus::InvalidOrCorrupt;
    }

    KernelHandleGuard file(::CreateFileW(
        path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr));
    if (!file) {
        const DWORD err = ::GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
            return ConfigLoadStatus::NotFound;
        }
        out_error = "Failed to open config file err=" + std::to_string(err);
        return ConfigLoadStatus::InvalidOrCorrupt;
    }

    LARGE_INTEGER file_size{};
    if (::GetFileSizeEx(file.Get(), &file_size) == FALSE) {
        out_error = "GetFileSizeEx failed err=" + std::to_string(::GetLastError());
        return ConfigLoadStatus::InvalidOrCorrupt;
    }
    if (file_size.QuadPart < 0 ||
        static_cast<std::uint64_t>(file_size.QuadPart) > kMaxConfigFileBytes) {
        out_error = "Config file exceeds 256 KB maximum limit.";
        return ConfigLoadStatus::InvalidOrCorrupt;
    }

    const std::size_t total_bytes = static_cast<std::size_t>(file_size.QuadPart);
    std::string content(total_bytes, '\0');
    std::size_t offset = 0;
    while (offset < total_bytes) {
        const DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(
            total_bytes - offset,
            static_cast<std::size_t>((std::numeric_limits<DWORD>::max)())));
        DWORD bytes_read = 0;
        if (::ReadFile(file.Get(), content.data() + offset, chunk, &bytes_read, nullptr) == FALSE) {
            out_error = "ReadFile failed err=" + std::to_string(::GetLastError());
            return ConfigLoadStatus::InvalidOrCorrupt;
        }
        if (bytes_read == 0) {
            break;
        }
        offset += bytes_read;
    }
    content.resize(offset);

    StrictJsonCursor cursor(content);
    DaemonConfig parsed;
    if (!ParseDaemonConfigObject(cursor, true, parsed, out_error)) {
        out_config = DaemonConfig{};
        return ConfigLoadStatus::InvalidOrCorrupt;
    }
    cursor.SkipWhitespace();
    if (!cursor.AtEnd()) {
        out_config = DaemonConfig{};
        out_error = "Unexpected trailing characters after root JSON object.";
        return ConfigLoadStatus::InvalidOrCorrupt;
    }

    out_config = std::move(parsed);
    return ConfigLoadStatus::Loaded;
}

bool SaveConfigFileAtomic(
    const std::filesystem::path& path,
    const DaemonConfig& config,
    std::string& out_error) {
    out_error.clear();
    if (path.empty()) {
        out_error = "Config output path is empty.";
        return false;
    }

    if (path.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(path.parent_path(), ec);
        if (ec) {
            out_error = "Failed to create config parent directory: " + ec.message();
            return false;
        }
    }

    std::string json;
    json.reserve(512);
    AppendDaemonConfigJson(config, json);
    json.push_back('\n');
    if (json.size() > kMaxConfigFileBytes) {
        out_error = "Serialized config exceeds 256 KB limit.";
        return false;
    }

    std::filesystem::path tmp_path = path;
    tmp_path += L".tmp";

    {
        KernelHandleGuard file(::CreateFileW(
            tmp_path.c_str(),
            GENERIC_WRITE,
            0,
            nullptr,
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH,
            nullptr));
        if (!file) {
            out_error = "Failed to create temp config file err=" + std::to_string(::GetLastError());
            return false;
        }

        std::size_t offset = 0;
        while (offset < json.size()) {
            const DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(
                json.size() - offset,
                static_cast<std::size_t>((std::numeric_limits<DWORD>::max)())));
            DWORD written = 0;
            if (::WriteFile(file.Get(), json.data() + offset, chunk, &written, nullptr) == FALSE ||
                written == 0) {
                out_error = "WriteFile failed on temp config err=" + std::to_string(::GetLastError());
                file.Reset();
                (void)::DeleteFileW(tmp_path.c_str());
                return false;
            }
            offset += written;
        }

        if (::FlushFileBuffers(file.Get()) == FALSE) {
            out_error = "FlushFileBuffers failed err=" + std::to_string(::GetLastError());
            file.Reset();
            (void)::DeleteFileW(tmp_path.c_str());
            return false;
        }
    } // KernelHandleGuard closes temp handle strictly before MoveFileExW.

    if (::MoveFileExW(
            tmp_path.c_str(),
            path.c_str(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) == FALSE) {
        out_error = "MoveFileExW failed err=" + std::to_string(::GetLastError());
        (void)::DeleteFileW(tmp_path.c_str());
        return false;
    }

    return true;
}

} // namespace clipshield::daemon
