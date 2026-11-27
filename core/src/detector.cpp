#include "clipshield/detector.hpp"
#include "validators.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <map>
#include <unordered_map>
#include <unordered_set>

namespace clipshield {

namespace {

using namespace detail;

struct Candidate {
    Finding finding;
    int priority = 0;
};

struct ApiPrefixRule {
    std::string_view prefix;
    std::string_view rule_name;
    std::size_t min_total_length;
    bool exact_length = false;
    bool upper_alnum_body = false;
    bool require_digit = false;
};

constexpr std::array<ApiPrefixRule, 20> kApiRules = {{
    {"github_pat_", "GitHub Fine-Grained PAT", 30, false, false, false},
    {"ghp_", "GitHub Personal Access Token", 20, false, false, false},
    {"gho_", "GitHub OAuth Token", 20, false, false, false},
    {"ghu_", "GitHub User Token", 20, false, false, false},
    {"ghs_", "GitHub Server Token", 20, false, false, false},
    {"ghr_", "GitHub Refresh Token", 20, false, false, false},
    {"sk_live_", "Stripe Live Secret Key", 20, false, false, false},
    {"rk_live_", "Stripe Live Restricted Key", 20, false, false, false},
    {"sk_test_", "Stripe Test Secret Key", 20, false, false, false},
    {"rk_test_", "Stripe Test Restricted Key", 20, false, false, false},
    {"sk-proj-", "OpenAI Project Key", 24, false, false, false},
    {"sk-ant-", "Anthropic API Key", 24, false, false, false},
    {"sk-", "Secret API Key (sk-)", 24, false, false, true},
    {"AIza", "Google API Key", 35, false, false, false},
    {"AKIA", "AWS Access Key ID", 20, true, true, false},
    {"ASIA", "AWS Temporary Key ID", 20, true, true, false},
    {"xoxb-", "Slack Bot Token", 20, false, false, false},
    {"xoxp-", "Slack User Token", 20, false, false, false},
    {"xoxa-", "Slack App Token", 20, false, false, false},
    {"xoxr-", "Slack Refresh Token", 20, false, false, false},
}};

char ToLowerAscii(char ch) noexcept {
    if (ch >= 'A' && ch <= 'Z') {
        return static_cast<char>(ch + ('a' - 'A'));
    }
    return ch;
}

bool EqualsIgnoreCase(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (ToLowerAscii(a[i]) != ToLowerAscii(b[i])) {
            return false;
        }
    }
    return true;
}

bool StartsWithIgnoreCase(std::string_view text, std::string_view prefix) noexcept {
    if (text.size() < prefix.size()) {
        return false;
    }
    return EqualsIgnoreCase(text.substr(0, prefix.size()), prefix);
}

bool ContainsIgnoreCase(std::string_view text, std::string_view needle) noexcept {
    if (needle.empty() || text.size() < needle.size()) {
        return false;
    }
    for (std::size_t i = 0; i + needle.size() <= text.size(); ++i) {
        if (EqualsIgnoreCase(text.substr(i, needle.size()), needle)) {
            return true;
        }
    }
    return false;
}

bool HasLeftBoundary(std::string_view text, std::size_t pos) noexcept {
    return pos == 0 || !IsTokenChar(text[pos - 1]);
}

bool HasRightBoundary(std::string_view text, std::size_t end_pos) noexcept {
    return end_pos >= text.size() || !IsTokenChar(text[end_pos]);
}

bool HasDigit(std::string_view sv) noexcept {
    return std::any_of(sv.begin(), sv.end(), [](char c) { return IsAsciiDigit(c); });
}

bool IsPlaceholderValue(std::string_view value) noexcept {
    if (value.empty()) {
        return true;
    }
    const char front = value.front();
    if (front == '$' || front == '{' || front == '<') {
        return true;
    }

    static constexpr std::array<std::string_view, 11> kPlaceholders = {
        "changeme", "placeholder", "example", "your_", "my_secret",
        "token_here", "api_key_here", "replace_me", "null", "true", "false"
    };
    for (std::string_view p : kPlaceholders) {
        if (ContainsIgnoreCase(value, p)) {
            return true;
        }
    }
    return false;
}

void ScanPemKeys(std::string_view text, std::vector<Candidate>& out) {
    static constexpr std::string_view kBeginPrefix = "-----BEGIN ";
    static constexpr std::string_view kKeySuffix = "PRIVATE KEY-----";
    static constexpr std::string_view kPgpSuffix = "PRIVATE KEY BLOCK-----";
    static constexpr std::string_view kEndPrefix = "-----END ";
    static constexpr std::size_t kMaxBlockBytes = 16384;

    auto has_private_key_suffix = [](std::string_view tag) noexcept {
        return tag.ends_with(kKeySuffix) || tag.ends_with(kPgpSuffix);
    };

    std::size_t pos = 0;
    while (pos < text.size()) {
        const std::size_t begin_pos = text.find(kBeginPrefix, pos);
        if (begin_pos == std::string_view::npos) {
            break;
        }
        const std::size_t header_end = text.find("-----", begin_pos + kBeginPrefix.size());
        if (header_end == std::string_view::npos) {
            break;
        }
        const std::size_t full_header_end = header_end + 5;
        const std::string_view header = text.substr(begin_pos, full_header_end - begin_pos);
        if (!has_private_key_suffix(header)) {
            pos = full_header_end;
            continue;
        }

        std::size_t match_end = full_header_end;
        const std::size_t search_limit = std::min(text.size(), begin_pos + kMaxBlockBytes);
        const std::string_view window = text.substr(full_header_end, search_limit - full_header_end);
        const std::size_t end_rel = window.find(kEndPrefix);
        if (end_rel != std::string_view::npos) {
            const std::size_t end_close_rel = window.find("-----", end_rel + kEndPrefix.size());
            if (end_close_rel != std::string_view::npos) {
                const std::string_view footer = window.substr(end_rel, end_close_rel + 5 - end_rel);
                if (has_private_key_suffix(footer)) {
                    match_end = full_header_end + end_close_rel + 5;
                }
            }
        }

        const std::size_t len = match_end - begin_pos;
        out.push_back(Candidate{
            Finding{
                FindingType::PemPrivateKey,
                Severity::High,
                begin_pos,
                len,
                "PEM / SSH Private Key",
                std::string(text.substr(begin_pos, len))
            },
            100
        });
        pos = match_end;
    }
}

void ScanApiKeys(std::string_view text, std::vector<Candidate>& out) {
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (!HasLeftBoundary(text, i)) {
            continue;
        }
        const std::string_view tail = text.substr(i);
        for (const auto& rule : kApiRules) {
            if (!tail.starts_with(rule.prefix)) {
                continue;
            }
            std::size_t end = i + rule.prefix.size();
            while (end < text.size()) {
                const char ch = text[end];
                const bool valid_char = rule.upper_alnum_body
                    ? (IsAsciiUpper(ch) || IsAsciiDigit(ch))
                    : IsTokenChar(ch);
                if (!valid_char) {
                    break;
                }
                ++end;
            }

            const std::size_t len = end - i;
            if (!HasRightBoundary(text, end)) {
                break;
            }
            if (rule.exact_length ? (len != rule.min_total_length) : (len < rule.min_total_length)) {
                break;
            }

            const std::string_view matched = text.substr(i, len);
            if (rule.require_digit && !HasDigit(matched.substr(rule.prefix.size()))) {
                break;
            }

            out.push_back(Candidate{
                Finding{
                    FindingType::ApiKey,
                    Severity::High,
                    i,
                    len,
                    std::string(rule.rule_name),
                    std::string(matched)
                },
                95
            });
            i = end - 1;
            break;
        }
    }
}

void ScanJwts(std::string_view text, std::vector<Candidate>& out) {
    std::size_t pos = 0;
    while (pos < text.size()) {
        const std::size_t hit = text.find("eyJ", pos);
        if (hit == std::string_view::npos) {
            break;
        }
        if (!HasLeftBoundary(text, hit)) {
            pos = hit + 3;
            continue;
        }

        std::size_t end = hit;
        while (end < text.size() && (IsBase64UrlChar(text[end]) || text[end] == '.')) {
            ++end;
        }
        while (end > hit && text[end - 1] == '.') {
            --end;
        }

        const std::size_t len = end - hit;
        const std::string_view candidate = text.substr(hit, len);
        if (HasRightBoundary(text, end) && IsValidJwtStructure(candidate)) {
            out.push_back(Candidate{
                Finding{
                    FindingType::JwtToken,
                    Severity::High,
                    hit,
                    len,
                    "JSON Web Token (JWT)",
                    std::string(candidate)
                },
                90
            });
        }
        pos = std::max(end, hit + 3);
    }
}

bool IsBearerTokenChar(char ch) noexcept {
    return IsAsciiAlnum(ch) || ch == '-' || ch == '.' || ch == '_' ||
           ch == '~' || ch == '+' || ch == '/' || ch == '=';
}

bool IsBase64TokenChar(char ch) noexcept {
    return IsAsciiAlnum(ch) || ch == '+' || ch == '/' || ch == '=';
}

void ScanAuthorizationHeaders(
    std::string_view text,
    bool detect_bearer,
    bool detect_basic,
    double min_bearer_entropy,
    std::vector<Candidate>& out) {
    static constexpr std::string_view kHeader = "Authorization";

    for (std::size_t i = 0; i + kHeader.size() < text.size(); ++i) {
        if (!HasLeftBoundary(text, i) || !StartsWithIgnoreCase(text.substr(i), kHeader)) {
            continue;
        }

        std::size_t cursor = i + kHeader.size();
        while (cursor < text.size() && (text[cursor] == ' ' || text[cursor] == '\t')) {
            ++cursor;
        }
        if (cursor >= text.size() || (text[cursor] != ':' && text[cursor] != '=')) {
            continue;
        }
        ++cursor;
        while (cursor < text.size() && (text[cursor] == ' ' || text[cursor] == '\t')) {
            ++cursor;
        }
        if (cursor < text.size() && (text[cursor] == '"' || text[cursor] == '\'')) {
            ++cursor;
        }

        const std::string_view after_header = text.substr(cursor);
        bool is_bearer = false;
        bool is_basic = false;
        if (detect_bearer && StartsWithIgnoreCase(after_header, "Bearer")) {
            is_bearer = true;
            cursor += 6;
        } else if (detect_basic && StartsWithIgnoreCase(after_header, "Basic")) {
            is_basic = true;
            cursor += 5;
        } else {
            continue;
        }

        if (cursor >= text.size() || (text[cursor] != ' ' && text[cursor] != '\t')) {
            continue;
        }
        while (cursor < text.size() && (text[cursor] == ' ' || text[cursor] == '\t')) {
            ++cursor;
        }

        const std::size_t token_start = cursor;
        if (is_bearer) {
            while (cursor < text.size() && IsBearerTokenChar(text[cursor])) {
                ++cursor;
            }
            while (cursor > token_start && text[cursor - 1] == '.') {
                --cursor;
            }

            const std::size_t token_len = cursor - token_start;
            if (token_len < 16) {
                continue;
            }

            const std::string_view token = text.substr(token_start, token_len);
            if (IsPlaceholderValue(token) || IsUuidLike(token)) {
                continue;
            }
            if (ComputeShannonEntropy(token) < min_bearer_entropy) {
                continue;
            }

            out.push_back(Candidate{
                Finding{
                    FindingType::BearerToken,
                    Severity::High,
                    token_start,
                    token_len,
                    "Authorization Bearer Token",
                    std::string(token)
                },
                88
            });
            i = cursor;
        } else if (is_basic) {
            while (cursor < text.size() && IsBase64TokenChar(text[cursor])) {
                ++cursor;
            }

            const std::size_t token_len = cursor - token_start;
            if (token_len < 8 || !HasRightBoundary(text, cursor)) {
                continue;
            }

            const std::string_view token = text.substr(token_start, token_len);
            if (!IsValidBasicAuthPayload(token)) {
                continue;
            }

            out.push_back(Candidate{
                Finding{
                    FindingType::BasicAuth,
                    Severity::High,
                    token_start,
                    token_len,
                    "Authorization Basic Credential",
                    std::string(token)
                },
                89
            });
            i = cursor;
        }
    }
}

void ScanUriCredentials(std::string_view text, std::vector<Candidate>& out) {
    static constexpr std::array<std::string_view, 12> kSchemes = {
        "https://", "http://", "postgresql://", "postgres://",
        "mongodb+srv://", "mongodb://", "mysql://", "rediss://",
        "redis://", "amqps://", "amqp://", "sftp://"
    };

    for (std::size_t i = 0; i < text.size(); ++i) {
        const std::string_view tail = text.substr(i);
        std::size_t scheme_len = 0;
        for (std::string_view scheme : kSchemes) {
            if (tail.starts_with(scheme)) {
                scheme_len = scheme.size();
                break;
            }
        }
        if (scheme_len == 0) {
            continue;
        }

        const std::size_t auth_start = i + scheme_len;
        std::size_t cursor = auth_start;
        std::size_t last_at_pos = std::string_view::npos;
        while (cursor < text.size()) {
            const char ch = text[cursor];
            if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' ||
                ch == '"' || ch == '\'' || ch == '<' || ch == '>' ||
                ch == '/' || ch == '?' || ch == '#') {
                break;
            }
            if (ch == '@') {
                last_at_pos = cursor;
            }
            ++cursor;
        }

        if (last_at_pos != std::string_view::npos && last_at_pos > auth_start) {
            const std::string_view userinfo = text.substr(auth_start, last_at_pos - auth_start);
            const std::size_t colon = userinfo.rfind(':');
            if (colon != std::string_view::npos && colon > 0 && colon + 1 < userinfo.size()) {
                out.push_back(Candidate{
                    Finding{
                        FindingType::UriCredential,
                        Severity::High,
                        auth_start,
                        userinfo.size(),
                        "URI Embedded Credentials",
                        std::string(userinfo)
                    },
                    92
                });
            }
        }
        i = std::max(i, cursor);
    }
}

bool IsSensitiveEnvKeyName(std::string_view key) noexcept {
    static constexpr std::array<std::string_view, 14> kSensitiveParts = {
        "SECRET", "TOKEN", "PASSWORD", "PASSWD", "API_KEY", "APIKEY",
        "PRIVATE_KEY", "ACCESS_KEY", "CLIENT_SECRET", "SIGNING_KEY",
        "ENCRYPTION_KEY", "WEBHOOK_SECRET", "AUTH_KEY", "MASTER_KEY"
    };
    for (std::string_view part : kSensitiveParts) {
        if (key.find(part) != std::string_view::npos) {
            return true;
        }
    }
    return false;
}

void ScanEnvSecrets(
    std::string_view text,
    double min_entropy,
    std::vector<Candidate>& out) {
    std::size_t line_start = 0;
    while (line_start < text.size()) {
        std::size_t line_end = text.find('\n', line_start);
        if (line_end == std::string_view::npos) {
            line_end = text.size();
        }
        std::size_t trimmed_end = line_end;
        if (trimmed_end > line_start && text[trimmed_end - 1] == '\r') {
            --trimmed_end;
        }

        std::size_t cursor = line_start;
        while (cursor < trimmed_end && (text[cursor] == ' ' || text[cursor] == '\t')) {
            ++cursor;
        }

        if (cursor < trimmed_end && text[cursor] != '#') {
            if (text.substr(cursor, trimmed_end - cursor).starts_with("export ")) {
                cursor += 7;
                while (cursor < trimmed_end && (text[cursor] == ' ' || text[cursor] == '\t')) {
                    ++cursor;
                }
            }

            const std::size_t key_start = cursor;
            while (cursor < trimmed_end &&
                   (IsAsciiUpper(text[cursor]) || IsAsciiDigit(text[cursor]) || text[cursor] == '_')) {
                ++cursor;
            }
            const std::string_view key = text.substr(key_start, cursor - key_start);

            // Require strict ENV assignment KEY=value (no whitespace before '=') to avoid code expressions.
            if (key.size() >= 3 && IsAsciiUpper(key.front()) &&
                cursor < trimmed_end && text[cursor] == '=' &&
                IsSensitiveEnvKeyName(key)) {
                std::size_t val_start = cursor + 1;
                std::size_t val_end = trimmed_end;
                while (val_end > val_start && (text[val_end - 1] == ' ' || text[val_end - 1] == '\t')) {
                    --val_end;
                }

                if (val_end > val_start) {
                    const char q = text[val_start];
                    if (q == '"' || q == '\'') {
                        std::size_t close_q = std::string_view::npos;
                        for (std::size_t p = val_start + 1; p < val_end; ++p) {
                            if (text[p] == q && text[p - 1] != '\\') {
                                close_q = p;
                                break;
                            }
                        }
                        if (close_q != std::string_view::npos) {
                            ++val_start;
                            val_end = close_q;
                        }
                    } else {
                        // Strip unquoted trailing comment ` # ...`.
                        for (std::size_t p = val_start + 1; p < val_end; ++p) {
                            if (text[p] == '#' && (text[p - 1] == ' ' || text[p - 1] == '\t')) {
                                val_end = p;
                                while (val_end > val_start &&
                                       (text[val_end - 1] == ' ' || text[val_end - 1] == '\t')) {
                                    --val_end;
                                }
                                break;
                            }
                        }
                    }
                }

                const std::size_t val_len = (val_end > val_start) ? (val_end - val_start) : 0;
                const std::string_view val = text.substr(val_start, val_len);
                if (val_len >= 12 &&
                    !IsPlaceholderValue(val) &&
                    !IsUuidLike(val) &&
                    ComputeShannonEntropy(val) >= min_entropy) {
                    out.push_back(Candidate{
                        Finding{
                            FindingType::EnvSecret,
                            Severity::High,
                            val_start,
                            val_len,
                            ".env Sensitive Variable",
                            std::string(val)
                        },
                        80
                    });
                }
            }
        }

        line_start = (line_end < text.size()) ? (line_end + 1) : text.size();
    }
}

void ScanCreditCards(std::string_view text, std::vector<Candidate>& out) {
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (!IsAsciiDigit(text[i])) {
            continue;
        }
        if (i > 0 && (IsAsciiAlnum(text[i - 1]) || text[i - 1] == '-' || text[i - 1] == '.')) {
            continue;
        }

        std::size_t end = i;
        std::size_t digit_count = 0;
        while (end < text.size()) {
            const char ch = text[end];
            if (IsAsciiDigit(ch)) {
                ++digit_count;
                ++end;
            } else if ((ch == ' ' || ch == '-') && end + 1 < text.size() && IsAsciiDigit(text[end + 1])) {
                ++end;
            } else {
                break;
            }
            if (digit_count > 19) {
                break;
            }
        }

        if (digit_count >= 13 && digit_count <= 19) {
            const bool clean_right = (end >= text.size()) ||
                (!IsAsciiAlnum(text[end]) && text[end] != '-' && text[end] != '.');
            if (clean_right) {
                const std::string_view candidate = text.substr(i, end - i);
                const std::string digits = ExtractDigits(candidate);
                if (IsValidLuhn(digits)) {
                    out.push_back(Candidate{
                        Finding{
                            FindingType::CreditCard,
                            Severity::High,
                            i,
                            end - i,
                            "Payment Card (Luhn)",
                            std::string(candidate)
                        },
                        85
                    });
                    i = end - 1;
                    continue;
                }
            }
        }

        while (i + 1 < text.size() && IsAsciiDigit(text[i + 1])) {
            ++i;
        }
    }
}

std::size_t ExpectedIbanLength(std::string_view country) noexcept {
    struct CountryLen { std::string_view code; std::size_t len; };
    static constexpr std::array<CountryLen, 22> kLengths = {{
        {"ES", 24}, {"DE", 22}, {"FR", 27}, {"GB", 22}, {"IT", 27}, {"PT", 25},
        {"NL", 18}, {"BE", 16}, {"CH", 21}, {"AT", 20}, {"IE", 22}, {"PL", 28},
        {"SE", 24}, {"NO", 15}, {"DK", 18}, {"FI", 18}, {"LU", 20}, {"GR", 27},
        {"CZ", 24}, {"RO", 24}, {"HU", 28}, {"SK", 24}
    }};
    for (const auto& entry : kLengths) {
        if (entry.code == country) {
            return entry.len;
        }
    }
    return 0;
}

bool IsNextSpaceGroupPureUpperAlnum(std::string_view text, std::size_t space_pos) noexcept {
    std::size_t p = space_pos + 1;
    if (p >= text.size()) {
        return false;
    }
    std::size_t group_len = 0;
    while (p < text.size() && IsTokenChar(text[p])) {
        if (!IsAsciiDigit(text[p]) && !IsAsciiUpper(text[p])) {
            return false;
        }
        ++group_len;
        ++p;
    }
    return group_len >= 1 && group_len <= 4;
}

void ScanIbans(std::string_view text, std::vector<Candidate>& out) {
    for (std::size_t i = 0; i + 15 <= text.size(); ++i) {
        if (!HasLeftBoundary(text, i)) {
            continue;
        }
        if (!IsAsciiUpper(text[i]) || !IsAsciiUpper(text[i + 1]) ||
            !IsAsciiDigit(text[i + 2]) || !IsAsciiDigit(text[i + 3])) {
            continue;
        }

        const std::size_t expected_len = ExpectedIbanLength(text.substr(i, 2));
        const std::size_t max_compact = (expected_len > 0) ? expected_len : 34;

        std::size_t end = i + 4;
        std::size_t compact_len = 4;
        while (end < text.size() && compact_len < max_compact) {
            const char ch = text[end];
            if (IsAsciiDigit(ch) || IsAsciiUpper(ch)) {
                ++compact_len;
                ++end;
            } else if (ch == ' ' && IsNextSpaceGroupPureUpperAlnum(text, end)) {
                ++end;
            } else {
                break;
            }
        }

        const bool len_matches = (expected_len > 0)
            ? (compact_len == expected_len)
            : (compact_len >= 15 && compact_len <= 34);

        if (len_matches && HasRightBoundary(text, end)) {
            const std::string_view candidate = text.substr(i, end - i);
            if (IsValidIban(candidate)) {
                out.push_back(Candidate{
                    Finding{
                        FindingType::Iban,
                        Severity::High,
                        i,
                        end - i,
                        "IBAN (ISO 13616)",
                        std::string(candidate)
                    },
                    84
                });
                i = end - 1;
            }
        }
    }
}

void ScanSpanishDniNie(std::string_view text, std::vector<Candidate>& out) {
    for (std::size_t i = 0; i + 9 <= text.size(); ++i) {
        if (!HasLeftBoundary(text, i)) {
            continue;
        }
        const char first = text[i];
        const bool is_nie = (first == 'X' || first == 'Y' || first == 'Z');
        if (!is_nie && !IsAsciiDigit(first)) {
            continue;
        }

        std::size_t cursor = i + 1;
        if (is_nie && cursor < text.size() && (text[cursor] == '-' || text[cursor] == ' ')) {
            ++cursor;
        }

        constexpr std::size_t kRemainingDigits = 7;
        if (cursor + kRemainingDigits >= text.size()) {
            continue;
        }
        bool digits_ok = true;
        for (std::size_t d = 0; d < kRemainingDigits; ++d) {
            if (!IsAsciiDigit(text[cursor + d])) {
                digits_ok = false;
                break;
            }
        }
        if (!digits_ok) {
            continue;
        }
        cursor += kRemainingDigits;

        if (cursor < text.size() && (text[cursor] == '-' || text[cursor] == ' ')) {
            ++cursor;
        }
        if (cursor >= text.size() || !IsAsciiUpper(text[cursor])) {
            continue;
        }
        const std::size_t end = cursor + 1;
        if (!HasRightBoundary(text, end)) {
            continue;
        }

        const std::string_view candidate = text.substr(i, end - i);
        if (IsValidSpanishDniNie(candidate)) {
            out.push_back(Candidate{
                Finding{
                    FindingType::SpanishDniNie,
                    Severity::High,
                    i,
                    end - i,
                    "Spanish DNI/NIE",
                    std::string(candidate)
                },
                82
            });
            i = end - 1;
        }
    }
}

bool IsEmailLocalChar(char ch) noexcept {
    return IsAsciiAlnum(ch) || ch == '.' || ch == '_' || ch == '%' || ch == '+' || ch == '-';
}

bool IsEmailDomainChar(char ch) noexcept {
    return IsAsciiAlnum(ch) || ch == '.' || ch == '-';
}

void ScanEmails(std::string_view text, std::vector<Candidate>& out) {
    for (std::size_t at = 0; at < text.size(); ++at) {
        if (text[at] != '@') {
            continue;
        }

        std::size_t start = at;
        while (start > 0 && IsEmailLocalChar(text[start - 1])) {
            --start;
        }
        std::size_t end = at + 1;
        while (end < text.size() && IsEmailDomainChar(text[end])) {
            ++end;
        }
        while (end > at + 1 && text[end - 1] == '.') {
            --end;
        }

        if (start == at || end <= at + 1) {
            continue;
        }
        const std::string_view local = text.substr(start, at - start);
        const std::string_view domain = text.substr(at + 1, end - (at + 1));
        if (local.front() == '.' || local.back() == '.' || local.find("..") != std::string_view::npos) {
            continue;
        }
        const std::size_t last_dot = domain.rfind('.');
        if (last_dot == std::string_view::npos || last_dot == 0 ||
            domain.front() == '.' || domain.find("..") != std::string_view::npos) {
            continue;
        }
        const std::string_view tld = domain.substr(last_dot + 1);
        if (tld.size() < 2 || !std::all_of(tld.begin(), tld.end(), [](char c) { return IsAsciiAlpha(c); })) {
            continue;
        }

        out.push_back(Candidate{
            Finding{
                FindingType::Email,
                Severity::Medium,
                start,
                end - start,
                "Email Address",
                std::string(text.substr(start, end - start))
            },
            50
        });
    }
}

bool HasCleanPhoneLeftBoundary(std::string_view text, std::size_t pos) noexcept {
    if (pos == 0) {
        return true;
    }
    const char prev = text[pos - 1];
    return !IsAsciiAlnum(prev) && prev != '.' && prev != '+' &&
           prev != '-' && prev != '*' && prev != '/';
}

bool HasCleanPhoneRightBoundary(std::string_view text, std::size_t end_pos) noexcept {
    if (end_pos >= text.size()) {
        return true;
    }
    const char next = text[end_pos];
    if (IsAsciiAlnum(next)) {
        return false;
    }
    if ((next == '.' || next == '-' || next == '+') &&
        end_pos + 1 < text.size() && IsAsciiDigit(text[end_pos + 1])) {
        return false;
    }
    return true;
}

std::size_t MatchPhoneContextLabelEnd(std::string_view text, std::size_t pos) noexcept {
    if (pos > 0) {
        const unsigned char prev = static_cast<unsigned char>(text[pos - 1]);
        if (IsAsciiAlnum(static_cast<char>(prev)) || prev >= 0x80) {
            return 0;
        }
    }

    const std::string_view tail = text.substr(pos);
    static constexpr std::array<std::string_view, 6> kAsciiLabels = {
        "whatsapp:", "phone:", "movil:", "telf:", "tel:", "tlf:"
    };
    for (std::string_view label : kAsciiLabels) {
        if (StartsWithIgnoreCase(tail, label)) {
            return pos + label.size();
        }
    }

    // Handle UTF-8 accented Spanish "móvil:" / "MÓVIL:" (U+00F3 = C3 B3, U+00D3 = C3 93).
    if (tail.size() >= 7 && ToLowerAscii(tail[0]) == 'm' &&
        static_cast<unsigned char>(tail[1]) == 0xC3 &&
        (static_cast<unsigned char>(tail[2]) == 0xB3 ||
         static_cast<unsigned char>(tail[2]) == 0x93) &&
        EqualsIgnoreCase(tail.substr(3, 4), "vil:")) {
        return pos + 7;
    }
    return 0;
}

void ScanPhoneNumbers(std::string_view text, std::vector<Candidate>& out) {
    // Branch A: Explicit E.164 international phone numbers starting with '+'.
    for (std::size_t i = 0; i + 8 < text.size(); ++i) {
        if (text[i] != '+' || !HasCleanPhoneLeftBoundary(text, i)) {
            continue;
        }
        const char first_digit = text[i + 1];
        if (first_digit < '1' || first_digit > '9') {
            continue;
        }

        std::size_t cursor = i + 1;
        std::size_t digit_count = 0;
        int open_parens = 0;
        bool prev_was_sep = false;
        bool too_many_digits = false;
        std::size_t last_valid_end = i + 1;

        while (cursor < text.size()) {
            const char ch = text[cursor];
            if (ch == '\r' || ch == '\n') {
                break;
            }
            if (IsAsciiDigit(ch)) {
                ++digit_count;
                if (digit_count > 15) {
                    too_many_digits = true;
                    break;
                }
                prev_was_sep = false;
                ++cursor;
                last_valid_end = cursor;
            } else if (ch == '(') {
                if (open_parens > 0 || digit_count == 0 || digit_count > 4 ||
                    cursor + 1 >= text.size() || !IsAsciiDigit(text[cursor + 1])) {
                    break;
                }
                ++open_parens;
                prev_was_sep = true;
                ++cursor;
            } else if (ch == ')') {
                if (open_parens == 0 || prev_was_sep) {
                    break;
                }
                --open_parens;
                prev_was_sep = false;
                ++cursor;
                last_valid_end = cursor;
            } else if (ch == ' ' || ch == '-') {
                if (prev_was_sep || digit_count == 0) {
                    break;
                }
                prev_was_sep = true;
                ++cursor;
            } else {
                break;
            }
        }

        if (!too_many_digits && open_parens == 0 &&
            digit_count >= 8 && digit_count <= 15 &&
            HasCleanPhoneRightBoundary(text, last_valid_end)) {
            const std::size_t len = last_valid_end - i;
            out.push_back(Candidate{
                Finding{
                    FindingType::PhoneNumber,
                    Severity::Medium,
                    i,
                    len,
                    "International Phone (E.164)",
                    std::string(text.substr(i, len))
                },
                45
            });
            i = last_valid_end - 1;
        }
    }

    // Branch B: Local 9-digit Spanish numbers only with explicit same-line context.
    for (std::size_t i = 0; i < text.size(); ++i) {
        const std::size_t label_end = MatchPhoneContextLabelEnd(text, i);
        if (label_end == 0) {
            continue;
        }

        std::size_t cursor = label_end;
        while (cursor < text.size() && (text[cursor] == ' ' || text[cursor] == '\t')) {
            ++cursor;
        }
        if (cursor >= text.size()) {
            break;
        }

        // International numbers starting with '+' are already handled by Branch A.
        const char first_digit = text[cursor];
        if (first_digit < '6' || first_digit > '9') {
            i = label_end - 1;
            continue;
        }

        const std::size_t num_start = cursor;
        std::size_t digit_count = 0;
        bool prev_was_sep = false;
        bool too_many_digits = false;
        std::size_t last_digit_end = cursor;

        while (cursor < text.size()) {
            const char ch = text[cursor];
            if (ch == '\r' || ch == '\n') {
                break;
            }
            if (IsAsciiDigit(ch)) {
                ++digit_count;
                if (digit_count > 9) {
                    too_many_digits = true;
                    break;
                }
                prev_was_sep = false;
                ++cursor;
                last_digit_end = cursor;
            } else if ((ch == ' ' || ch == '-') && !prev_was_sep) {
                prev_was_sep = true;
                ++cursor;
            } else {
                break;
            }
        }

        if (!too_many_digits && digit_count == 9 &&
            HasCleanPhoneRightBoundary(text, last_digit_end)) {
            const std::size_t len = last_digit_end - num_start;
            out.push_back(Candidate{
                Finding{
                    FindingType::PhoneNumber,
                    Severity::Medium,
                    num_start,
                    len,
                    "Spanish Phone Number",
                    std::string(text.substr(num_start, len))
                },
                45
            });
            i = last_digit_end - 1;
        } else {
            i = label_end - 1;
        }
    }
}

bool MatchesCustomCharset(char ch, CustomCharset charset) noexcept {
    switch (charset) {
        case CustomCharset::Alnum:
            return IsAsciiAlnum(ch);
        case CustomCharset::Hex:
            return IsAsciiHex(ch);
        case CustomCharset::Base64Url:
            return IsBase64UrlChar(ch);
        case CustomCharset::PrintableNoSpace: {
            const unsigned char uch = static_cast<unsigned char>(ch);
            return uch > 0x20 && uch < 0x7F;
        }
    }
    return false;
}

void ScanCustomRules(
    std::string_view text,
    const std::vector<CustomRule>& rules,
    std::vector<Candidate>& out) {
    if (rules.empty() || text.empty()) {
        return;
    }

    std::array<std::vector<const CustomRule*>, 256> by_first_byte;
    std::size_t active_count = 0;
    for (const auto& rule : rules) {
        if (active_count >= kMaxCustomRules) {
            break;
        }
        if (!rule.enabled || !IsValidCustomRule(rule)) {
            continue;
        }
        by_first_byte[static_cast<unsigned char>(rule.prefix.front())].push_back(&rule);
        ++active_count;
    }
    if (active_count == 0) {
        return;
    }
    for (auto& bucket : by_first_byte) {
        if (bucket.size() > 1) {
            std::sort(bucket.begin(), bucket.end(), [](const CustomRule* a, const CustomRule* b) {
                return a->prefix.size() > b->prefix.size();
            });
        }
    }

    for (std::size_t i = 0; i < text.size(); ++i) {
        const auto& bucket = by_first_byte[static_cast<unsigned char>(text[i])];
        if (bucket.empty()) {
            continue;
        }

        const std::string_view tail = text.substr(i);
        for (const CustomRule* rule : bucket) {
            if (!tail.starts_with(rule->prefix)) {
                continue;
            }
            if (IsTokenChar(rule->prefix.front()) && !HasLeftBoundary(text, i)) {
                continue;
            }

            std::size_t cursor = i + rule->prefix.size();
            std::size_t suffix_len = 0;
            bool exceeded_max = false;
            while (cursor < text.size() && MatchesCustomCharset(text[cursor], rule->charset)) {
                ++suffix_len;
                ++cursor;
                if (suffix_len > rule->max_length) {
                    exceeded_max = true;
                    break;
                }
            }

            if (exceeded_max || suffix_len < rule->min_length) {
                continue;
            }
            if (rule->charset != CustomCharset::PrintableNoSpace && !HasRightBoundary(text, cursor)) {
                continue;
            }

            const std::size_t total_len = cursor - i;
            out.push_back(Candidate{
                Finding{
                    FindingType::CustomRule,
                    Severity::High,
                    i,
                    total_len,
                    rule->name,
                    std::string(text.substr(i, total_len))
                },
                96
            });
            i = cursor - 1;
            break;
        }
    }
}

bool IsFindingAllowlisted(
    std::string_view text,
    const Finding& finding,
    const std::vector<std::string_view>& valid_allowlist) noexcept {
    const std::size_t start = finding.start;
    const std::size_t end = start + finding.length;

    for (std::string_view allowed : valid_allowlist) {
        if (finding.matched_text == allowed) {
            return true;
        }
        if (allowed.size() < finding.length) {
            continue;
        }

        const std::size_t L = allowed.size();
        const std::size_t window_start = (end > L) ? (end - L) : 0;
        const std::size_t window_end = std::min(text.size(), start + L);
        if (window_end - window_start < L) {
            continue;
        }

        const std::string_view window = text.substr(window_start, window_end - window_start);
        std::size_t search_pos = 0;
        while ((search_pos = window.find(allowed, search_pos)) != std::string_view::npos) {
            const std::size_t abs_start = window_start + search_pos;
            const std::size_t abs_end = abs_start + L;
            if (abs_start <= start && abs_end >= end) {
                return true;
            }
            ++search_pos;
        }
    }
    return false;
}

std::string_view PlaceholderTag(FindingType type) noexcept {
    switch (type) {
        case FindingType::PemPrivateKey: return "PRIVATE_KEY";
        case FindingType::ApiKey: return "API_KEY";
        case FindingType::JwtToken: return "JWT";
        case FindingType::BearerToken: return "BEARER_TOKEN";
        case FindingType::BasicAuth: return "BASIC_AUTH";
        case FindingType::UriCredential: return "URI_CREDENTIAL";
        case FindingType::EnvSecret: return "ENV_SECRET";
        case FindingType::CreditCard: return "CARD";
        case FindingType::Iban: return "IBAN";
        case FindingType::SpanishDniNie: return "DNI_NIE";
        case FindingType::Email: return "EMAIL";
        case FindingType::PhoneNumber: return "PHONE";
        case FindingType::CustomRule: return "CUSTOM_SECRET";
    }
    return "SECRET";
}

std::unordered_set<std::string_view> CollectExistingBracketTokens(std::string_view text) {
    std::unordered_set<std::string_view> existing;
    if (text.find('[') == std::string_view::npos) {
        return existing;
    }

    constexpr std::size_t kMaxTagLength = 40;
    std::size_t pos = 0;
    while (pos < text.size()) {
        const std::size_t open_pos = text.find('[', pos);
        if (open_pos == std::string_view::npos) {
            break;
        }
        const std::size_t limit = std::min(text.size(), open_pos + kMaxTagLength);
        bool nested_open = false;
        std::size_t close_pos = std::string_view::npos;
        for (std::size_t p = open_pos + 1; p < limit; ++p) {
            const char ch = text[p];
            if (ch == '[') {
                pos = p;
                nested_open = true;
                break;
            }
            if (ch == ']') {
                close_pos = p;
                break;
            }
        }
        if (nested_open) {
            continue;
        }
        if (close_pos != std::string_view::npos) {
            existing.insert(text.substr(open_pos, close_pos - open_pos + 1));
            pos = close_pos + 1;
        } else {
            pos = open_pos + 1;
        }
    }
    return existing;
}

} // namespace

void SecureWipe(void* ptr, std::size_t size) noexcept {
    if (ptr == nullptr || size == 0) {
        return;
    }
    volatile unsigned char* p = static_cast<volatile unsigned char*>(ptr);
    for (std::size_t i = 0; i < size; ++i) {
        p[i] = 0;
    }
    std::atomic_signal_fence(std::memory_order_seq_cst);
}

void SecureWipeString(std::string& value) noexcept {
    if (!value.empty()) {
        SecureWipe(value.data(), value.size());
        value.clear();
    }
}

RestoreMap::~RestoreMap() noexcept {
    Clear();
}

RestoreMap& RestoreMap::operator=(const RestoreMap& other) {
    if (this == &other) {
        return *this;
    }
    Clear();
    entries_ = other.entries_;
    return *this;
}

RestoreMap& RestoreMap::operator=(RestoreMap&& other) noexcept {
    if (this == &other) {
        return *this;
    }
    Clear();
    entries_ = std::move(other.entries_);
    return *this;
}

void RestoreMap::Add(ReplacementEntry entry) {
    entries_.push_back(std::move(entry));
}

void RestoreMap::Clear() noexcept {
    for (auto& entry : entries_) {
        SecureWipeString(entry.original_value);
        SecureWipeString(entry.placeholder);
    }
    entries_.clear();
}

bool RestoreMap::Empty() const noexcept {
    return entries_.empty();
}

std::size_t RestoreMap::Size() const noexcept {
    return entries_.size();
}

const std::vector<ReplacementEntry>& RestoreMap::Entries() const noexcept {
    return entries_;
}

std::string RestoreMap::Restore(std::string_view sanitized_text) const {
    if (entries_.empty() || sanitized_text.empty()) {
        return std::string(sanitized_text);
    }

    std::unordered_map<std::string_view, std::string_view> lookup;
    lookup.reserve(entries_.size());
    std::size_t max_placeholder_len = 0;
    for (const auto& entry : entries_) {
        if (!entry.placeholder.empty()) {
            lookup.emplace(entry.placeholder, entry.original_value);
            max_placeholder_len = std::max(max_placeholder_len, entry.placeholder.size());
        }
    }
    if (lookup.empty()) {
        return std::string(sanitized_text);
    }

    std::string restored;
    restored.reserve(sanitized_text.size());

    std::size_t cursor = 0;
    while (cursor < sanitized_text.size()) {
        const std::size_t open_pos = sanitized_text.find('[', cursor);
        if (open_pos == std::string_view::npos) {
            restored.append(sanitized_text.substr(cursor));
            break;
        }

        if (open_pos > cursor) {
            restored.append(sanitized_text.substr(cursor, open_pos - cursor));
        }

        const std::size_t scan_limit = std::min(sanitized_text.size(), open_pos + max_placeholder_len);
        std::size_t close_pos = std::string_view::npos;
        bool saw_nested_open = false;

        for (std::size_t p = open_pos + 1; p < scan_limit; ++p) {
            const char ch = sanitized_text[p];
            if (ch == '[') {
                restored.append(sanitized_text.substr(open_pos, p - open_pos));
                cursor = p;
                saw_nested_open = true;
                break;
            }
            if (ch == ']') {
                close_pos = p;
                break;
            }
        }

        if (saw_nested_open) {
            continue;
        }

        if (close_pos != std::string_view::npos) {
            const std::size_t span_len = close_pos - open_pos + 1;
            const std::string_view candidate = sanitized_text.substr(open_pos, span_len);
            const auto it = lookup.find(candidate);
            if (it != lookup.end()) {
                restored.append(it->second);
                cursor = close_pos + 1;
                continue;
            }
        }

        restored.push_back('[');
        cursor = open_pos + 1;
    }

    return restored;
}

void SanitizeResult::ClearSecrets() noexcept {
    for (auto& finding : findings) {
        SecureWipeString(finding.matched_text);
    }
    findings.clear();
    restore_map.Clear();
}

bool IsValidCustomRule(const CustomRule& rule) noexcept {
    if (rule.name.empty() || rule.name.size() > kMaxCustomRuleNameLen) {
        return false;
    }
    for (char ch : rule.name) {
        const unsigned char uch = static_cast<unsigned char>(ch);
        if (uch < 0x20 || uch == 0x7F) {
            return false;
        }
    }

    if (rule.prefix.size() < kMinCustomRulePrefixLen || rule.prefix.size() > kMaxCustomRulePrefixLen) {
        return false;
    }
    for (char ch : rule.prefix) {
        const unsigned char uch = static_cast<unsigned char>(ch);
        if (uch <= 0x20 || uch == 0x7F) {
            return false;
        }
    }

    if (rule.min_length == 0 || rule.max_length < rule.min_length ||
        rule.max_length > kMaxCustomTokenSuffixLen) {
        return false;
    }
    return true;
}

std::string_view FindingTypeLabel(FindingType type) noexcept {
    switch (type) {
        case FindingType::PemPrivateKey: return "PEM / SSH Private Key";
        case FindingType::ApiKey: return "API Key";
        case FindingType::JwtToken: return "JWT Token";
        case FindingType::BearerToken: return "Bearer Token";
        case FindingType::BasicAuth: return "Basic Auth Credential";
        case FindingType::UriCredential: return "URI Credential";
        case FindingType::EnvSecret: return "Environment Secret";
        case FindingType::CreditCard: return "Credit Card";
        case FindingType::Iban: return "IBAN";
        case FindingType::SpanishDniNie: return "Spanish DNI/NIE";
        case FindingType::Email: return "Email";
        case FindingType::PhoneNumber: return "Phone Number";
        case FindingType::CustomRule: return "Custom Rule";
    }
    return "Unknown";
}

std::string_view SeverityLabel(Severity severity) noexcept {
    switch (severity) {
        case Severity::Low: return "LOW";
        case Severity::Medium: return "MEDIUM";
        case Severity::High: return "HIGH";
    }
    return "UNKNOWN";
}

std::string MaskPreview(std::string_view value) {
    if (value.size() <= 8) {
        return std::string(value.size(), '*');
    }
    std::string preview;
    preview.append(value.substr(0, 4));
    preview.append("...");
    preview.append(value.substr(value.size() - 4));
    return preview;
}

ScanResult ScanText(std::string_view text, const DetectorConfig& config) {
    ScanResult result;
    if (config.max_input_bytes > 0 && text.size() > config.max_input_bytes) {
        result.skipped_too_large = true;
        return result;
    }

    std::vector<Candidate> candidates;
    if (!config.custom_rules.empty()) ScanCustomRules(text, config.custom_rules, candidates);
    if (config.detect_pem_keys) ScanPemKeys(text, candidates);
    if (config.detect_api_keys) ScanApiKeys(text, candidates);
    if (config.detect_jwts) ScanJwts(text, candidates);
    if (config.detect_bearer_tokens || config.detect_basic_auth) {
        ScanAuthorizationHeaders(
            text,
            config.detect_bearer_tokens,
            config.detect_basic_auth,
            config.min_bearer_entropy,
            candidates);
    }
    if (config.detect_uri_credentials) ScanUriCredentials(text, candidates);
    if (config.detect_env_secrets) ScanEnvSecrets(text, config.min_env_entropy, candidates);
    if (config.detect_credit_cards) ScanCreditCards(text, candidates);
    if (config.detect_ibans) ScanIbans(text, candidates);
    if (config.detect_spanish_dni_nie) ScanSpanishDniNie(text, candidates);
    if (config.detect_emails) ScanEmails(text, candidates);
    if (config.detect_phones) ScanPhoneNumbers(text, candidates);

    std::vector<std::string_view> valid_allowlist;
    if (!config.allowlist_literals.empty()) {
        valid_allowlist.reserve(std::min(config.allowlist_literals.size(), kMaxAllowlistLiterals));
        for (const auto& entry : config.allowlist_literals) {
            if (valid_allowlist.size() >= kMaxAllowlistLiterals) {
                break;
            }
            if (entry.size() >= kMinAllowlistLiteralLen && entry.size() <= kMaxAllowlistLiteralLen) {
                valid_allowlist.emplace_back(entry);
            }
        }
    }

    std::sort(candidates.begin(), candidates.end(), [](const Candidate& a, const Candidate& b) {
        if (a.priority != b.priority) {
            return a.priority > b.priority;
        }
        if (a.finding.length != b.finding.length) {
            return a.finding.length > b.finding.length;
        }
        return a.finding.start < b.finding.start;
    });

    for (auto& cand : candidates) {
        if (!valid_allowlist.empty() && IsFindingAllowlisted(text, cand.finding, valid_allowlist)) {
            continue;
        }
        const std::size_t cand_start = cand.finding.start;
        const std::size_t cand_end = cand_start + cand.finding.length;
        const bool overlaps = std::any_of(result.findings.begin(), result.findings.end(), [&](const Finding& existing) {
            const std::size_t ex_start = existing.start;
            const std::size_t ex_end = ex_start + existing.length;
            return cand_start < ex_end && ex_start < cand_end;
        });
        if (!overlaps) {
            result.findings.push_back(std::move(cand.finding));
        }
    }

    std::sort(result.findings.begin(), result.findings.end(), [](const Finding& a, const Finding& b) {
        return a.start < b.start;
    });
    return result;
}

SanitizeResult SanitizeText(std::string_view text, const DetectorConfig& config) {
    SanitizeResult result;
    auto scan = ScanText(text, config);
    if (scan.skipped_too_large) {
        result.skipped_too_large = true;
        return result;
    }

    result.findings = std::move(scan.findings);
    if (result.findings.empty()) {
        result.sanitized_text = std::string(text);
        return result;
    }

    const auto reserved_tokens = CollectExistingBracketTokens(text);
    std::map<FindingType, std::size_t> counters;
    std::unordered_map<std::string_view, std::string> value_to_placeholder;
    std::size_t cursor = 0;

    for (const auto& finding : result.findings) {
        if (finding.start > cursor) {
            result.sanitized_text.append(text.substr(cursor, finding.start - cursor));
        }

        std::string placeholder;
        const std::string_view secret_view(finding.matched_text);
        const auto existing = value_to_placeholder.find(secret_view);
        if (existing != value_to_placeholder.end()) {
            placeholder = existing->second;
        } else {
            const std::string_view tag = PlaceholderTag(finding.type);
            do {
                const std::size_t next_id = ++counters[finding.type];
                placeholder = "[" + std::string(tag) + "_" + std::to_string(next_id) + "]";
            } while (reserved_tokens.contains(placeholder));

            value_to_placeholder.emplace(secret_view, placeholder);
            result.restore_map.Add(ReplacementEntry{
                placeholder,
                finding.matched_text,
                finding.type
            });
        }

        result.sanitized_text.append(placeholder);
        cursor = finding.start + finding.length;
    }

    if (cursor < text.size()) {
        result.sanitized_text.append(text.substr(cursor));
    }

    return result;
}

std::string RestoreText(
    std::string_view sanitized_text,
    const RestoreMap& restore_map) {
    return restore_map.Restore(sanitized_text);
}

} // namespace clipshield
