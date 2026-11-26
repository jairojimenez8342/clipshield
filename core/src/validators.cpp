#include "validators.hpp"
#include "clipshield/detector.hpp"

#include <array>
#include <cmath>

namespace clipshield::detail {

bool IsAsciiDigit(char ch) noexcept {
    return ch >= '0' && ch <= '9';
}

bool IsAsciiUpper(char ch) noexcept {
    return ch >= 'A' && ch <= 'Z';
}

bool IsAsciiLower(char ch) noexcept {
    return ch >= 'a' && ch <= 'z';
}

bool IsAsciiAlpha(char ch) noexcept {
    return IsAsciiUpper(ch) || IsAsciiLower(ch);
}

bool IsAsciiAlnum(char ch) noexcept {
    return IsAsciiAlpha(ch) || IsAsciiDigit(ch);
}

bool IsAsciiHex(char ch) noexcept {
    return IsAsciiDigit(ch) || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
}

bool IsTokenChar(char ch) noexcept {
    return IsAsciiAlnum(ch) || ch == '_' || ch == '-';
}

bool IsBase64UrlChar(char ch) noexcept {
    return IsAsciiAlnum(ch) || ch == '-' || ch == '_';
}

double ComputeShannonEntropy(std::string_view sv) noexcept {
    if (sv.empty()) {
        return 0.0;
    }

    std::array<std::size_t, 256> counts{};
    for (char ch : sv) {
        ++counts[static_cast<unsigned char>(ch)];
    }

    const double len = static_cast<double>(sv.size());
    double entropy = 0.0;
    for (std::size_t count : counts) {
        if (count == 0) {
            continue;
        }
        const double p = static_cast<double>(count) / len;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

bool IsUuidLike(std::string_view sv) noexcept {
    if (sv.size() != 36) {
        return false;
    }
    for (std::size_t i = 0; i < sv.size(); ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (sv[i] != '-') {
                return false;
            }
        } else if (!IsAsciiHex(sv[i])) {
            return false;
        }
    }
    return true;
}

std::string ExtractDigits(std::string_view raw) {
    std::string digits;
    digits.reserve(raw.size());
    for (char ch : raw) {
        if (IsAsciiDigit(ch)) {
            digits.push_back(ch);
        }
    }
    return digits;
}

bool IsValidLuhn(std::string_view digits_only) noexcept {
    if (digits_only.size() < 13 || digits_only.size() > 19) {
        return false;
    }

    const char first = digits_only.front();
    bool all_same = true;
    for (char ch : digits_only) {
        if (!IsAsciiDigit(ch)) {
            return false;
        }
        if (ch != first) {
            all_same = false;
        }
    }
    if (all_same) {
        return false;
    }

    int sum = 0;
    bool should_double = false;
    for (std::size_t i = digits_only.size(); i > 0; --i) {
        int digit = digits_only[i - 1] - '0';
        if (should_double) {
            digit *= 2;
            if (digit > 9) {
                digit -= 9;
            }
        }
        sum += digit;
        should_double = !should_double;
    }
    return (sum % 10) == 0;
}

bool IsValidIban(std::string_view raw) noexcept {
    std::string compact;
    compact.reserve(raw.size());
    for (char ch : raw) {
        if (ch == ' ') {
            continue;
        }
        if (!IsAsciiDigit(ch) && !IsAsciiUpper(ch)) {
            return false;
        }
        compact.push_back(ch);
    }

    if (compact.size() < 15 || compact.size() > 34) {
        return false;
    }
    if (!IsAsciiUpper(compact[0]) || !IsAsciiUpper(compact[1]) ||
        !IsAsciiDigit(compact[2]) || !IsAsciiDigit(compact[3])) {
        return false;
    }

    // ISO 13616: move first 4 chars to the end, map A-Z -> 10..35, compute mod 97.
    int remainder = 0;
    for (std::size_t idx = 0; idx < compact.size(); ++idx) {
        const char ch = compact[(idx + 4) % compact.size()];
        if (IsAsciiDigit(ch)) {
            remainder = (remainder * 10 + (ch - '0')) % 97;
        } else {
            const int value = (ch - 'A') + 10;
            remainder = (remainder * 100 + value) % 97;
        }
    }
    return remainder == 1;
}

bool IsValidSpanishDniNie(std::string_view raw) noexcept {
    std::string compact;
    compact.reserve(raw.size());
    for (char ch : raw) {
        if (ch == '-' || ch == ' ') {
            continue;
        }
        compact.push_back(ch);
    }

    if (compact.size() != 9) {
        return false;
    }

    int number_part = 0;
    const char first = compact[0];
    if (first == 'X' || first == 'Y' || first == 'Z') {
        number_part = (first == 'X') ? 0 : (first == 'Y' ? 1 : 2);
        for (std::size_t i = 1; i < 8; ++i) {
            if (!IsAsciiDigit(compact[i])) {
                return false;
            }
            number_part = number_part * 10 + (compact[i] - '0');
        }
    } else {
        for (std::size_t i = 0; i < 8; ++i) {
            if (!IsAsciiDigit(compact[i])) {
                return false;
            }
            number_part = number_part * 10 + (compact[i] - '0');
        }
    }

    static constexpr std::string_view kControlLetters = "TRWAGMYFPDXBNJZSQVHLCKE";
    const char expected = kControlLetters[static_cast<std::size_t>(number_part % 23)];
    return compact[8] == expected;
}

bool IsValidJwtStructure(std::string_view token) noexcept {
    if (!token.starts_with("eyJ")) {
        return false;
    }

    std::array<std::size_t, 2> dots{};
    std::size_t dot_count = 0;
    for (std::size_t i = 0; i < token.size(); ++i) {
        const char ch = token[i];
        if (ch == '.') {
            if (dot_count >= 2) {
                return false;
            }
            dots[dot_count++] = i;
        } else if (!IsBase64UrlChar(ch)) {
            return false;
        }
    }

    if (dot_count != 2) {
        return false;
    }

    const std::size_t header_len = dots[0];
    const std::size_t payload_len = dots[1] - dots[0] - 1;
    const std::size_t sig_len = token.size() - dots[1] - 1;
    return header_len >= 8 && payload_len >= 8 && sig_len >= 8;
}

namespace {

int DecodeBase64Value(unsigned char ch) noexcept {
    if (ch >= 'A' && ch <= 'Z') return ch - 'A';
    if (ch >= 'a' && ch <= 'z') return (ch - 'a') + 26;
    if (ch >= '0' && ch <= '9') return (ch - '0') + 52;
    if (ch == '+') return 62;
    if (ch == '/') return 63;
    return -1;
}

char ToLowerAsciiLocal(char ch) noexcept {
    if (ch >= 'A' && ch <= 'Z') {
        return static_cast<char>(ch + ('a' - 'A'));
    }
    return ch;
}

bool EqualsIgnoreCaseLocal(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (ToLowerAsciiLocal(a[i]) != ToLowerAsciiLocal(b[i])) {
            return false;
        }
    }
    return true;
}

bool ContainsIgnoreCaseLocal(std::string_view text, std::string_view needle) noexcept {
    if (needle.empty() || text.size() < needle.size()) {
        return false;
    }
    for (std::size_t i = 0; i + needle.size() <= text.size(); ++i) {
        if (EqualsIgnoreCaseLocal(text.substr(i, needle.size()), needle)) {
            return true;
        }
    }
    return false;
}

struct ScopedWipeGuard {
    std::string& buffer;
    ~ScopedWipeGuard() noexcept {
        clipshield::SecureWipeString(buffer);
    }
};

} // namespace

bool IsValidBasicAuthPayload(std::string_view base64_token) {
    if (base64_token.size() < 8 || (base64_token.size() % 4) != 0) {
        return false;
    }

    std::size_t padding = 0;
    if (base64_token[base64_token.size() - 1] == '=') {
        ++padding;
        if (base64_token[base64_token.size() - 2] == '=') {
            ++padding;
        }
    }

    std::string decoded;
    decoded.reserve((base64_token.size() / 4) * 3);
    ScopedWipeGuard guard{decoded};

    for (std::size_t i = 0; i < base64_token.size(); i += 4) {
        const bool is_last = (i + 4 == base64_token.size());
        std::array<int, 4> vals{};
        for (std::size_t j = 0; j < 4; ++j) {
            const char ch = base64_token[i + j];
            if (ch == '=') {
                if (!is_last || (j < 2) || (j == 2 && base64_token[i + 3] != '=')) {
                    return false;
                }
                vals[j] = 0;
            } else {
                const int v = DecodeBase64Value(static_cast<unsigned char>(ch));
                if (v < 0) {
                    return false;
                }
                vals[j] = v;
            }
        }

        const unsigned int triple =
            (static_cast<unsigned int>(vals[0]) << 18U) |
            (static_cast<unsigned int>(vals[1]) << 12U) |
            (static_cast<unsigned int>(vals[2]) << 6U) |
            static_cast<unsigned int>(vals[3]);

        decoded.push_back(static_cast<char>((triple >> 16U) & 0xFFU));
        if (!is_last || padding < 2) {
            decoded.push_back(static_cast<char>((triple >> 8U) & 0xFFU));
        }
        if (!is_last || padding == 0) {
            decoded.push_back(static_cast<char>(triple & 0xFFU));
        }
    }

    if (decoded.size() < 6) {
        return false;
    }

    for (unsigned char ch : decoded) {
        if (ch < 0x20 || ch == 0x7F) {
            return false;
        }
    }

    const std::size_t colon = decoded.find(':');
    if (colon == std::string::npos) {
        return false;
    }

    const std::size_t left_len = colon;
    const std::size_t right_len = decoded.size() - colon - 1;
    if (left_len == 0 && right_len < 5) {
        return false;
    }
    if (right_len == 0 && left_len < 5) {
        return false;
    }

    static constexpr std::array<std::string_view, 7> kDummyPairs = {
        "user:pass", "user:password", "admin:admin", "admin:password",
        "foo:bar", "test:test", "username:password"
    };
    for (std::string_view dummy : kDummyPairs) {
        if (EqualsIgnoreCaseLocal(decoded, dummy)) {
            return false;
        }
    }

    static constexpr std::array<std::string_view, 7> kDummyWords = {
        "example", "changeme", "placeholder", "your_token", "your_pass",
        "<base64>", "${"
    };
    for (std::string_view word : kDummyWords) {
        if (ContainsIgnoreCaseLocal(decoded, word)) {
            return false;
        }
    }

    return true;
}

} // namespace clipshield::detail
