#pragma once

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace clipshield {

inline constexpr std::size_t kDefaultMaxInputBytes = 2ULL * 1024ULL * 1024ULL; // 2 MB
inline constexpr std::size_t kMaxCustomRules = 64;
inline constexpr std::size_t kMaxCustomRuleNameLen = 64;
inline constexpr std::size_t kMinCustomRulePrefixLen = 3;
inline constexpr std::size_t kMaxCustomRulePrefixLen = 64;
inline constexpr std::size_t kMaxCustomTokenSuffixLen = 256;
inline constexpr std::size_t kMaxAllowlistLiterals = 128;
inline constexpr std::size_t kMinAllowlistLiteralLen = 6;
inline constexpr std::size_t kMaxAllowlistLiteralLen = 512;

/**
 * Portable compiler-barrier-safe zeroing for sensitive RAM buffers (pure C++20).
 */
void SecureWipe(void* ptr, std::size_t size) noexcept;

/**
 * Zeroes the active contents of a std::string [0, size()) safely under ASan,
 * then clears the string without touching uninitialized capacity bytes.
 */
void SecureWipeString(std::string& value) noexcept;

enum class FindingType {
    PemPrivateKey,
    ApiKey,
    JwtToken,
    BearerToken,
    BasicAuth,
    UriCredential,
    EnvSecret,
    CreditCard,
    Iban,
    SpanishDniNie,
    Email,
    PhoneNumber,
    CustomRule
};

enum class CustomCharset {
    Alnum,
    Hex,
    Base64Url,
    PrintableNoSpace
};

struct CustomRule {
    std::string name;
    std::string prefix;
    std::size_t min_length = 8;
    std::size_t max_length = 128;
    CustomCharset charset = CustomCharset::Alnum;
    bool enabled = true;
};

[[nodiscard]] bool IsValidCustomRule(const CustomRule& rule) noexcept;

enum class Severity {
    Low,
    Medium,
    High
};

struct Finding {
    FindingType type;
    Severity severity;
    std::size_t start = 0;
    std::size_t length = 0;
    std::string rule_name;
    std::string matched_text;
};

struct ReplacementEntry {
    std::string placeholder;
    std::string original_value;
    FindingType type;
};

/**
 * RAII restoration table that securely wipes stored secrets on Clear() and destruction.
 */
class RestoreMap {
public:
    RestoreMap() = default;
    ~RestoreMap() noexcept;

    RestoreMap(const RestoreMap&) = default;
    RestoreMap& operator=(const RestoreMap& other);
    RestoreMap(RestoreMap&& other) noexcept = default;
    RestoreMap& operator=(RestoreMap&& other) noexcept;

    void Add(ReplacementEntry entry);
    void Clear() noexcept;

    [[nodiscard]] bool Empty() const noexcept;
    [[nodiscard]] std::size_t Size() const noexcept;
    [[nodiscard]] const std::vector<ReplacementEntry>& Entries() const noexcept;
    [[nodiscard]] std::string Restore(std::string_view sanitized_text) const;

private:
    std::vector<ReplacementEntry> entries_;
};

struct DetectorConfig {
    bool detect_pem_keys = true;
    bool detect_api_keys = true;
    bool detect_jwts = true;
    bool detect_bearer_tokens = true;
    bool detect_basic_auth = true;
    bool detect_uri_credentials = true;
    bool detect_env_secrets = true;
    bool detect_credit_cards = true;
    bool detect_ibans = true;
    bool detect_spanish_dni_nie = true;
    bool detect_emails = true;
    bool detect_phones = true;
    double min_bearer_entropy = 2.6;
    double min_env_entropy = 2.6;
    std::size_t max_input_bytes = kDefaultMaxInputBytes; // 0 disables size cap
    std::vector<CustomRule> custom_rules;
    std::vector<std::string> allowlist_literals;
};

struct ScanResult {
    std::vector<Finding> findings;
    bool skipped_too_large = false;
};

/**
 * Result of SanitizeText.
 * NOTE: When skipped_too_large is true, sanitized_text is intentionally left empty
 * to avoid allocating/copying oversized buffers; callers must keep the original text.
 */
struct SanitizeResult {
    std::string sanitized_text;
    std::vector<Finding> findings;
    RestoreMap restore_map;
    bool skipped_too_large = false;

    void ClearSecrets() noexcept;
};

[[nodiscard]] std::string_view FindingTypeLabel(FindingType type) noexcept;
[[nodiscard]] std::string_view SeverityLabel(Severity severity) noexcept;
[[nodiscard]] std::string MaskPreview(std::string_view value);

/**
 * Scans input text for secrets and PII, returning non-overlapping findings
 * ordered by starting byte offset. Enforces max_input_bytes in O(1).
 */
[[nodiscard]] ScanResult ScanText(
    std::string_view text,
    const DetectorConfig& config = {});

/**
 * Replaces detected secrets and PII with deterministic collision-free placeholders
 * (e.g., [API_KEY_1], [EMAIL_1]), reusing the same placeholder for identical values.
 */
[[nodiscard]] SanitizeResult SanitizeText(
    std::string_view text,
    const DetectorConfig& config = {});

/**
 * Single-pass O(N) restoration of placeholders back to original values.
 */
[[nodiscard]] std::string RestoreText(
    std::string_view sanitized_text,
    const RestoreMap& restore_map);

} // namespace clipshield
