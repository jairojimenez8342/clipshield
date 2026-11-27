#include "clipshield/detector.hpp"
#include "../core/src/validators.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace {

#if defined(__SANITIZE_ADDRESS__)
constexpr bool kIsAsanBuild = true;
#elif defined(__has_feature)
#  if __has_feature(address_sanitizer)
constexpr bool kIsAsanBuild = true;
#  else
constexpr bool kIsAsanBuild = false;
#  endif
#else
constexpr bool kIsAsanBuild = false;
#endif

#if defined(NDEBUG)
constexpr bool kIsDebugBuild = false;
#else
constexpr bool kIsDebugBuild = true;
#endif

int g_failures = 0;

void Expect(bool condition, const char* label) {
    if (!condition) {
        std::cerr << "[FAIL] " << label << "\n";
        ++g_failures;
    }
}

void TestCleanTextHasNoFindings() {
    const std::string clean =
        "Hello world, building a C++20 desktop utility with WebView2 on Windows 11. "
        "Order ID 1234567890123456 is invalid Luhn and disk-management-tool is normal.";
    const auto res = clipshield::ScanText(clean);
    Expect(!res.skipped_too_large, "Clean short text should not skip");
    Expect(res.findings.empty(), "Clean technical text should produce zero findings");
}

void TestNegativeCasesZeroFalsePositives() {
    const std::string negative_corpus =
        "// C++ snippet\n"
        "#include <vector>\n"
        "const std::string git_sha1 = \"da39a3ee5e6b4b0d3255bfef95601890afd80709\";\n"
        "const std::string git_sha256 = \"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\";\n"
        "const std::string uuid_v4 = \"550e8400-e29b-41d4-a716-446655440000\";\n"
        "const std::string uuid_2 = \"f47ac10b-58cc-4372-a567-0e02b2c3d479\";\n"
        "const char* short_flag = \"sk-flag-short\";\n"
        "long ts = 1732657200;\n"
        "const char* iso = \"2026-11-26T22:55:00Z\";\n"
        "{\"id\":\"550e8400-e29b-41d4-a716-446655440000\",\"port\":8080,\"phone_ext\":\"612345678\",\"ok\":true}\n"
        "PORT=3000\n"
        "NODE_ENV=production\n"
        "APP_NAME=ClipShield\n"
        "API_KEY=${CLIPSHIELD_ENV_REF}\n"
        "SECRET_KEY=changeme_placeholder_value\n"
        "Authorization: Bearer <your_token_here>\n"
        "Authorization: Bearer 550e8400-e29b-41d4-a716-446655440000\n"
        "Authorization: Bearer aaaaaaaaaaaaaaaa\n";

    const auto res = clipshield::ScanText(negative_corpus);
    if (!res.findings.empty()) {
        for (const auto& f : res.findings) {
            std::cerr << "  Unexpected finding [" << clipshield::FindingTypeLabel(f.type)
                      << "]: " << f.matched_text << "\n";
        }
    }
    Expect(res.findings.empty(), "Negative corpus (hashes, UUIDs, JSON, C++, placeholders) must yield 0 findings");
}

void TestApiKeysAndJwt() {
    const std::string text =
        std::string("OPENAI=sk-") + "proj-abc1234567890XYZ987654321 " +
        "GH=gh" + "p_1234567890abcdef1234567890abcdef " +
        "AWS=AKIA" + "IOSFODNN7EXAMPLE " +
        "JWT=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

    const auto res = clipshield::ScanText(text);
    Expect(res.findings.size() == 4, "Should detect OpenAI, GitHub, AWS, and JWT");
    if (res.findings.size() == 4) {
        Expect(res.findings[0].type == clipshield::FindingType::ApiKey, "First should be API key");
        Expect(res.findings[1].type == clipshield::FindingType::ApiKey, "Second should be GitHub key");
        Expect(res.findings[2].type == clipshield::FindingType::ApiKey, "Third should be AWS key");
        Expect(res.findings[3].type == clipshield::FindingType::JwtToken, "Fourth should be JWT");
    }
}

void TestBearerTokensAndOpenSshKeys() {
    const std::string text =
        "Header:\nAuthorization: Bearer tok_9f8a7b6c5d4e3f2a1b0c998877\n"
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
        "-----END OPENSSH PRIVATE KEY-----\n";

    const auto res = clipshield::ScanText(text);
    Expect(res.findings.size() == 2, "Should detect Bearer token and OpenSSH private key");
    if (res.findings.size() == 2) {
        Expect(res.findings[0].type == clipshield::FindingType::BearerToken, "First is BearerToken");
        Expect(res.findings[0].matched_text == "tok_9f8a7b6c5d4e3f2a1b0c998877", "Exact Bearer token span");
        Expect(res.findings[1].type == clipshield::FindingType::PemPrivateKey, "Second is OpenSSH private key");
    }
}

void TestEnvSecretsContext() {
    const std::string env_file =
        "# Local env\n"
        "PORT=8080\n"
        "export JWT_SECRET=\"x9K#mP2qL8vR4nT7wZ1b\" # inline\n"
        "DB_PASSWORD=S3cur3Prod!Pass2026\n"
        + std::string("OPENAI_API_KEY=sk-") + "proj-abc1234567890XYZ987654321\n";

    const auto res = clipshield::SanitizeText(env_file);
    Expect(res.findings.size() == 3, "Should detect 2 contextual .env secrets + 1 OpenAI key");
    if (res.findings.size() == 3) {
        Expect(res.findings[0].type == clipshield::FindingType::EnvSecret, "JWT_SECRET matched");
        Expect(res.findings[1].type == clipshield::FindingType::EnvSecret, "DB_PASSWORD matched");
        Expect(res.findings[2].type == clipshield::FindingType::ApiKey, "OPENAI_API_KEY matched as ApiKey");
    }
    Expect(
        res.sanitized_text ==
            "# Local env\n"
            "PORT=8080\n"
            "export JWT_SECRET=\"[ENV_SECRET_1]\" # inline\n"
            "DB_PASSWORD=[ENV_SECRET_2]\n"
            "OPENAI_API_KEY=[API_KEY_1]\n",
        ".env sanitization preserves variable names and quotes");
}

void TestPemPrivateKeyBlock() {
    const std::string pem =
        "Config:\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIBOgIBAAJBALe7fakekeydata1234567890==\n"
        "-----END RSA PRIVATE KEY-----\n"
        "End";
    const auto res = clipshield::ScanText(pem);
    Expect(res.findings.size() == 1, "Should detect single PEM private key block");
    if (res.findings.size() == 1) {
        Expect(res.findings[0].type == clipshield::FindingType::PemPrivateKey, "Type is PemPrivateKey");
    }
}

void TestCreditCardLuhnValidation() {
    const std::string valid_and_invalid =
        "Valid: 4111-1111-1111-1111 Bad: 4111-1111-1111-1112 Zeros: 0000000000000000";
    const auto res = clipshield::ScanText(valid_and_invalid);
    Expect(res.findings.size() == 1, "Only valid Luhn card should match");
    if (res.findings.size() == 1) {
        Expect(res.findings[0].matched_text == "4111-1111-1111-1111", "Exact card slice preserved");
    }
}

void TestIbanMod97Validation() {
    const std::string text =
        "Valid IBAN: ES91 2100 0418 4502 0005 1332 "
        "Invalid IBAN: ES91 2100 0418 4502 0005 1333";
    const auto res = clipshield::ScanText(text);
    Expect(res.findings.size() == 1, "Only valid Mod-97 IBAN should match");
    if (res.findings.size() == 1) {
        Expect(res.findings[0].type == clipshield::FindingType::Iban, "Type is IBAN");
    }
}

void TestSpanishDniNieValidation() {
    const std::string text =
        "DNI=12345678Z BAD_DNI=12345678A NIE=X-1234567-L BAD_NIE=X-1234567-A";
    const auto res = clipshield::ScanText(text);
    Expect(res.findings.size() == 2, "Only valid Spanish DNI and NIE checksums should match");
    if (res.findings.size() == 2) {
        Expect(res.findings[0].matched_text == "12345678Z", "Valid DNI matched");
        Expect(res.findings[1].matched_text == "X-1234567-L", "Valid NIE matched");
    }
}

void TestUriCredentialBeatsEmailOverlap() {
    const std::string email_user_uri =
        "Connect via postgres://alice@corp.com:SuperSecret99@db.example.com:5432/prod";
    const auto f_email_user = clipshield::ScanText(email_user_uri);
    Expect(f_email_user.findings.size() == 1, "Email-like URI username should still match single UriCredential");
    if (f_email_user.findings.size() == 1) {
        Expect(f_email_user.findings[0].type == clipshield::FindingType::UriCredential, "Single UriCredential");
        Expect(f_email_user.findings[0].matched_text == "alice@corp.com:SuperSecret99", "Full user:pass matched");
    }

    const std::string clean_uri =
        "Connect via postgres://dbuser:SuperSecret99@db.example.com:5432/prod "
        "or email support@example.com";

    const auto f1 = clipshield::ScanText(clean_uri);
    Expect(f1.findings.size() == 2, "Should detect URI credential and email without overlap");
    if (f1.findings.size() == 2) {
        Expect(f1.findings[0].type == clipshield::FindingType::UriCredential, "First is UriCredential");
        Expect(f1.findings[0].matched_text == "dbuser:SuperSecret99", "Only user:pass is matched");
        Expect(f1.findings[1].type == clipshield::FindingType::Email, "Second is Email");
    }
}

void TestSanitizeDeduplicationAndRestoreRoundTrip() {
    const std::string original =
        std::string("Send invoice from alice@example.com to bob@example.com. ") +
        "CC alice@example.com with key sk" + "_live_1234567890abcdefghijklmnop.";

    const auto res = clipshield::SanitizeText(original);
    Expect(res.findings.size() == 4, "Should report all 4 occurrences");
    Expect(res.restore_map.Size() == 3, "Duplicate alice@example.com shares one placeholder");
    Expect(
        res.sanitized_text ==
            "Send invoice from [EMAIL_1] to [EMAIL_2]. "
            "CC [EMAIL_1] with key [API_KEY_1].",
        "Sanitized text uses deterministic consistent placeholders");

    const std::string restored = clipshield::RestoreText(res.sanitized_text, res.restore_map);
    Expect(restored == original, "RestoreText recovers exact original text");
}

void TestShannonEntropyAndUuidValidators() {
    using namespace clipshield::detail;

    // Shannon entropy positive & edge/negative checks
    Expect(ComputeShannonEntropy("") == 0.0, "Empty string entropy must be 0.0");
    Expect(ComputeShannonEntropy("aaaaaaaaaa") == 0.0, "Repeated char entropy must be 0.0");
    Expect(std::abs(ComputeShannonEntropy("01010101") - 1.0) < 1e-6, "Balanced binary string entropy is 1.0");
    Expect(ComputeShannonEntropy("x9K#mP2qL8vR4nT7wZ1b") > 3.5, "Random secret entropy > 3.5");

    // UUID positive & negative checks
    Expect(IsUuidLike("550e8400-e29b-41d4-a716-446655440000"), "Valid lowercase UUID");
    Expect(IsUuidLike("550E8400-E29B-41D4-A716-446655440000"), "Valid uppercase UUID");
    Expect(!IsUuidLike("550e8400-e29b-41d4-a716-44665544000"), "Truncated UUID rejected");
    Expect(!IsUuidLike("550e8400xe29b-41d4-a716-446655440000"), "Missing hyphen UUID rejected");
    Expect(!IsUuidLike("550e8400-e29b-41d4-a716-44665544000g"), "Non-hex UUID char rejected");
}

void TestMaxInputSizeLimit() {
    const std::string secret_prefix = std::string("sk") + "_live_1234567890abcdefghijklmnop ";

    // Exact 2 MB boundary must scan normally.
    std::string exact_2mb(clipshield::kDefaultMaxInputBytes, ' ');
    std::copy(secret_prefix.begin(), secret_prefix.end(), exact_2mb.begin());
    const auto exact_scan = clipshield::ScanText(exact_2mb);
    Expect(!exact_scan.skipped_too_large, "Exact 2 MB input should not be skipped");
    Expect(exact_scan.findings.size() == 1, "Exact 2 MB input detects secret");

    // 2 MB + 1 byte must skip immediately in O(1) with empty sanitized_text.
    std::string over_2mb(clipshield::kDefaultMaxInputBytes + 1, ' ');
    std::copy(secret_prefix.begin(), secret_prefix.end(), over_2mb.begin());
    const auto over_scan = clipshield::ScanText(over_2mb);
    Expect(over_scan.skipped_too_large, "Over 2 MB ScanText sets skipped_too_large");
    Expect(over_scan.findings.empty(), "Over 2 MB ScanText returns empty findings");

    const auto over_san = clipshield::SanitizeText(over_2mb);
    Expect(over_san.skipped_too_large, "Over 2 MB SanitizeText sets skipped_too_large");
    Expect(over_san.sanitized_text.empty(), "Over 2 MB SanitizeText leaves sanitized_text empty");
    Expect(over_san.restore_map.Empty(), "Over 2 MB SanitizeText leaves restore_map empty");

    // Custom smaller config limit positive & negative.
    clipshield::DetectorConfig custom_cfg;
    custom_cfg.max_input_bytes = 64;
    const auto under_custom = clipshield::ScanText(secret_prefix, custom_cfg);
    Expect(!under_custom.skipped_too_large && under_custom.findings.size() == 1, "Under custom limit scans");
    const std::string over_custom_text = secret_prefix + std::string(64, 'x');
    const auto over_custom = clipshield::ScanText(over_custom_text, custom_cfg);
    Expect(over_custom.skipped_too_large && over_custom.findings.empty(), "Over custom limit skips");
}

void TestPlaceholderCollisionAvoidance() {
    const std::string original =
        std::string("Literal [API_KEY_1] and [EMAIL_1] [EMAIL_2] with sk") +
        "_live_1234567890abcdefghijklmnop and dev@acme.com and ops@acme.com";

    const auto res = clipshield::SanitizeText(original);
    Expect(res.findings.size() == 3, "Should detect 1 API key and 2 emails");
    Expect(
        res.sanitized_text ==
            "Literal [API_KEY_1] and [EMAIL_1] [EMAIL_2] with [API_KEY_2] "
            "and [EMAIL_3] and [EMAIL_4]",
        "Collision avoidance skips existing literal placeholders");

    const std::string restored = clipshield::RestoreText(res.sanitized_text, res.restore_map);
    Expect(restored == original, "Restore preserves original literal markers alongside restored secrets");
}

void TestSinglePassRestoreAndUnclosedBrackets() {
    // 1. Chained replacement immunity: ENV_SECRET_1 value literally contains "[EMAIL_1]".
    const std::string chained_original =
        "JWT_SECRET=tok_[EMAIL_1]_xyz\nContact dev@acme.com";
    const auto chained_san = clipshield::SanitizeText(chained_original);
    Expect(chained_san.findings.size() == 2, "Should detect env secret and email");
    const std::string chained_restored =
        clipshield::RestoreText(chained_san.sanitized_text, chained_san.restore_map);
    Expect(chained_restored == chained_original, "Single-pass restore prevents chained replacement");

    // 2. Prefix disambiguation ([API_KEY_1] vs [API_KEY_10]) and double brackets [[API_KEY_1]].
    clipshield::RestoreMap map;
    map.Add({"[API_KEY_1]", "FIRST_SECRET", clipshield::FindingType::ApiKey});
    map.Add({"[API_KEY_10]", "TENTH_SECRET", clipshield::FindingType::ApiKey});
    const std::string bracketed = "[[API_KEY_1]] and [API_KEY_10] and [API_KEY_1]";
    Expect(
        map.Restore(bracketed) == "[FIRST_SECRET] and TENTH_SECRET and FIRST_SECRET",
        "Prefix and double-bracket placeholders restore accurately in single pass");

    // 3. Unclosed '[' brackets (single and long runs) must remain O(N) and intact.
    const std::string unclosed =
        std::string(5000, '[') + " plain text [unclosed [API_KEY_1] trailing [";
    const std::string unclosed_restored = map.Restore(unclosed);
    Expect(
        unclosed_restored ==
            std::string(5000, '[') + " plain text [unclosed FIRST_SECRET trailing [",
        "Unclosed '[' brackets preserve text and do not break restoration");

    const std::string unclosed_long_gap =
        "[" + std::string(20000, 'a') + " [API_KEY_1]";
    Expect(
        map.Restore(unclosed_long_gap) == "[" + std::string(20000, 'a') + " FIRST_SECRET",
        "Long unclosed bracket span remains linear and restores subsequent placeholder");
}

void TestSecureWipeAndRestoreMapClear() {
    std::string secret = "SuperSecretValue123!";
    clipshield::SecureWipeString(secret);
    Expect(secret.empty(), "SecureWipeString clears string length to 0");

    std::string raw_buf = "SensitiveBufferBytes";
    clipshield::SecureWipe(raw_buf.data(), raw_buf.size());
    const bool all_zero = std::all_of(raw_buf.begin(), raw_buf.end(), [](char c) { return c == '\0'; });
    Expect(all_zero, "SecureWipe zeroes every byte in buffer");

    auto san = clipshield::SanitizeText(std::string("Email dev@acme.com key sk") + "_live_1234567890abcdefghijklmnop");
    Expect(!san.restore_map.Empty() && san.restore_map.Size() == 2, "RestoreMap populated before Clear");

    // Copy and move self-assignment safety.
    clipshield::RestoreMap& alias = san.restore_map;
    san.restore_map = alias;
    Expect(san.restore_map.Size() == 2, "Copy self-assignment preserves entries");
    san.restore_map = std::move(alias);
    Expect(san.restore_map.Size() == 2, "Move self-assignment preserves entries");

    san.ClearSecrets();
    Expect(san.restore_map.Empty() && san.restore_map.Size() == 0, "ClearSecrets wipes restore_map");
    Expect(san.findings.empty(), "ClearSecrets clears findings");
}

void TestBasicAuthDetection() {
    // Positive cases: standard user:pass, lowercase/quoted API key:, and ":pat" empty user.
    const std::string valid_headers =
        "Authorization: Basic YWRtaW46UzNjcjN0UGFzczk5\n"
        "authorization = \"basic c2tfbGl2ZV9rZXk6\"\n"
        "Authorization: Basic Om15X3NlY3JldF9wYXRfMTIz\n";

    const auto san = clipshield::SanitizeText(valid_headers);
    Expect(san.findings.size() == 3, "Should detect 3 valid BasicAuth credentials including :pat");
    if (san.findings.size() == 3) {
        Expect(san.findings[0].type == clipshield::FindingType::BasicAuth, "First is BasicAuth");
        Expect(san.findings[1].type == clipshield::FindingType::BasicAuth, "Second is BasicAuth");
        Expect(san.findings[2].type == clipshield::FindingType::BasicAuth, "Third (:pat) is BasicAuth");
    }
    Expect(
        san.sanitized_text ==
            "Authorization: Basic [BASIC_AUTH_1]\n"
            "authorization = \"basic [BASIC_AUTH_2]\"\n"
            "Authorization: Basic [BASIC_AUTH_3]\n",
        "BasicAuth sanitization preserves header prefix and quotes");
    Expect(
        clipshield::RestoreText(san.sanitized_text, san.restore_map) == valid_headers,
        "BasicAuth restore round-trip exact");

    // Negative / trap cases: prose, dummy docs examples, missing ':', placeholder, bad length.
    const std::string negative_basic =
        "Authorization: Basic authentication\n"
        "Authorization: Basic dXNlcjpwYXNz\n"
        "Authorization: Basic YWRtaW46YWRtaW4=\n"
        "Authorization: Basic SGVsbG9Xb3JsZDEy\n"
        "Authorization: Basic <base64>\n"
        "Authorization: Basic Og==\n";
    const auto neg = clipshield::ScanText(negative_basic);
    Expect(neg.findings.empty(), "Dummy/prose/non-credential Basic headers must yield 0 findings");
}

void TestPhoneNumberDetection() {
    // Positive cases: international E.164 (with trailing sentence paren) + contextual Spanish locals + UTF-8 MÓVIL.
    const std::string positive_phones =
        "Call (call +34 612 345 678) or +1 (555) 234-5678 or +44 20 7946 0958.\n"
        "tel: 612 345 678\n"
        "M\xC3\x93VIL: 699-123-456\n"
        "m\xC3\xB3vil: 711 22 33 44\n"
        "whatsapp: 965123456\n";

    const auto san = clipshield::SanitizeText(positive_phones);
    Expect(san.findings.size() == 7, "Should detect 3 international and 4 contextual Spanish phones");
    Expect(
        san.sanitized_text ==
            "Call (call [PHONE_1]) or [PHONE_2] or [PHONE_3].\n"
            "tel: [PHONE_4]\n"
            "M\xC3\x93VIL: [PHONE_5]\n"
            "m\xC3\xB3vil: [PHONE_6]\n"
            "whatsapp: [PHONE_7]\n",
        "Phone sanitization preserves outer parentheses, punctuation, and labels");
    Expect(
        clipshield::RestoreText(san.sanitized_text, san.restore_map) == positive_phones,
        "Phone restore round-trip exact");

    // Negative / trap cases: bare numbers, hotel: trap, newline break, invalid prefix, 10-digit local, coords, math.
    const std::string negative_phones =
        "Bare numbers: 612345678, 912 345 678, 1732657200, order 9876543210\n"
        "hotel: 612345678\n"
        "tel:\n612345678\n"
        "tel: 512345678\n"
        "tel: 6123456789\n"
        "+34612345678901234\n"
        "+3412345\n"
        "+012345678\n"
        "+38.34521234\n"
        "sum+12345678\n"
        "+1732657200ms\n"
        "+1 (555 234-5678\n";
    const auto neg = clipshield::ScanText(negative_phones);
    Expect(neg.findings.empty(), "Phone trap corpus must yield 0 findings");
}

void TestCustomRulesAndAllowlist() {
    using namespace clipshield;

    const CustomRule valid_rule{
        "Internal Token", "acme_sec_", 8, 64, CustomCharset::Alnum, true};
    Expect(IsValidCustomRule(valid_rule), "Valid Alnum CustomRule is accepted");

    {
        CustomRule bad_empty_name = valid_rule;
        bad_empty_name.name.clear();
        Expect(!IsValidCustomRule(bad_empty_name), "Empty CustomRule name rejected");

        CustomRule bad_long_name = valid_rule;
        bad_long_name.name.assign(kMaxCustomRuleNameLen + 1, 'n');
        Expect(!IsValidCustomRule(bad_long_name), "CustomRule name > 64 bytes rejected");

        CustomRule bad_ctrl_name = valid_rule;
        bad_ctrl_name.name = "Bad\nName";
        Expect(!IsValidCustomRule(bad_ctrl_name), "CustomRule name with newline rejected");

        CustomRule bad_del_name = valid_rule;
        bad_del_name.name = "Bad\x7fName";
        Expect(!IsValidCustomRule(bad_del_name), "CustomRule name with DEL rejected");

        CustomRule bad_nul_name = valid_rule;
        bad_nul_name.name = std::string("Null\0Name", 9);
        Expect(!IsValidCustomRule(bad_nul_name), "CustomRule name with NUL rejected");
    }

    {
        CustomRule bad_space_prefix = valid_rule;
        bad_space_prefix.prefix = "acme sec_";
        Expect(!IsValidCustomRule(bad_space_prefix), "CustomRule prefix with space rejected");

        CustomRule bad_ctrl_prefix = valid_rule;
        bad_ctrl_prefix.prefix = "acme\t_";
        Expect(!IsValidCustomRule(bad_ctrl_prefix), "CustomRule prefix with tab rejected");

        CustomRule bad_nul_prefix = valid_rule;
        bad_nul_prefix.prefix = std::string("ac\0me_", 6);
        Expect(!IsValidCustomRule(bad_nul_prefix), "CustomRule prefix with NUL rejected");

        CustomRule bad_short_prefix = valid_rule;
        bad_short_prefix.prefix = "ab";
        Expect(!IsValidCustomRule(bad_short_prefix), "CustomRule prefix < 3 bytes rejected");

        CustomRule bad_long_prefix = valid_rule;
        bad_long_prefix.prefix.assign(kMaxCustomRulePrefixLen + 1, 'p');
        Expect(!IsValidCustomRule(bad_long_prefix), "CustomRule prefix > 64 bytes rejected");

        CustomRule bad_zero_min = valid_rule;
        bad_zero_min.min_length = 0;
        Expect(!IsValidCustomRule(bad_zero_min), "CustomRule min_length == 0 rejected");

        CustomRule bad_min_gt_max = valid_rule;
        bad_min_gt_max.min_length = 20;
        bad_min_gt_max.max_length = 10;
        Expect(!IsValidCustomRule(bad_min_gt_max), "CustomRule min_length > max_length rejected");

        CustomRule bad_huge_max = valid_rule;
        bad_huge_max.max_length = kMaxCustomTokenSuffixLen + 1;
        Expect(!IsValidCustomRule(bad_huge_max), "CustomRule max_length > 256 rejected");
    }

    DetectorConfig cfg;
    cfg.custom_rules = {
        CustomRule{"Acme Token", "acme_tok_", 8, 16, CustomCharset::Alnum, true},
        CustomRule{"Hex Digest", "hex_", 8, 8, CustomCharset::Hex, true},
        CustomRule{"B64U Key", "b64u_", 8, 32, CustomCharset::Base64Url, true},
        CustomRule{"Printable Secret", "pns_", 6, 24, CustomCharset::PrintableNoSpace, true},
        CustomRule{"Disabled Rule", "dis_", 6, 32, CustomCharset::Alnum, false},
        CustomRule{"Corp GitHub", "ghp_", 16, 64, CustomCharset::Alnum, true}
    };

    {
        const std::string input = "t1=acme_tok_AbCd1234 ";
        const auto scan = ScanText(input, cfg);
        Expect(scan.findings.size() == 1 &&
                   scan.findings[0].type == FindingType::CustomRule,
               "Alnum custom rule matches exact finding type");
        Expect(FindingTypeLabel(FindingType::CustomRule) == "Custom Rule",
               "CustomRule label matches expected metadata string");

        const auto sanitized = SanitizeText(input, cfg);
        Expect(sanitized.sanitized_text == "t1=[CUSTOM_SECRET_1] ",
               "CustomRule uses [CUSTOM_SECRET_N] placeholder");
        Expect(RestoreText(sanitized.sanitized_text, sanitized.restore_map) == input,
               "CustomRule sanitize+restore round-trip preserves original text");
    }

    {
        const auto hex_ok = ScanText("h=hex_deadbeef ", cfg);
        Expect(hex_ok.findings.size() == 1 &&
                   hex_ok.findings[0].type == FindingType::CustomRule,
               "Hex custom rule matches exact 8-hex-digit token");

        // HasRightBoundary trap: invalid 'g' adjacent to hex token must not truncate or match.
        const auto hex_trap = ScanText("h=hex_deadbeefg ", cfg);
        Expect(hex_trap.findings.empty(),
               "Hex custom rule rejects non-hex alphanumeric suffix without truncating");

        const auto hex_over_max = ScanText("h=hex_deadbeef00 ", cfg);
        Expect(hex_over_max.findings.empty(),
               "Hex custom rule rejects token longer than max_length");
    }

    {
        const auto b64u_ok = ScanText("b=b64u_aB3_-z9Q0 ", cfg);
        Expect(b64u_ok.findings.size() == 1 &&
                   b64u_ok.findings[0].type == FindingType::CustomRule,
               "Base64Url custom rule matches [-_A-Za-z0-9]");

        const auto pns_ok = SanitizeText("p=pns_a!@#12 next", cfg);
        Expect(pns_ok.findings.size() == 1 &&
                   pns_ok.sanitized_text == "p=[CUSTOM_SECRET_1] next",
               "PrintableNoSpace custom rule stops at whitespace");

        const auto alnum_too_short = ScanText("acme_tok_1234567 ", cfg);
        Expect(alnum_too_short.findings.empty(),
               "CustomRule shorter than min_length is ignored");

        const auto alnum_too_long = ScanText("acme_tok_12345678901234567 ", cfg);
        Expect(alnum_too_long.findings.empty(),
               "CustomRule exceeding max_length is rejected without truncating");

        const auto disabled = ScanText("dis_AbCd123456 ", cfg);
        Expect(disabled.findings.empty(),
               "Disabled CustomRule does not trigger findings");
    }

    {
        const auto override_scan = ScanText(std::string("token=gh") + "p_CustomRuleOverrideToken12345", cfg);
        Expect(override_scan.findings.size() == 1 &&
                   override_scan.findings[0].type == FindingType::CustomRule,
               "CustomRule priority outranks generic ApiKey on overlapping prefix");
    }

    {
        DetectorConfig allow_cfg;
        allow_cfg.allowlist_literals = {
            std::string("sk") + "_live_DummyAllowlisted123456",
            "postgres://demo:DemoPass99@localhost:5432/app",
            "bad",
            std::string(600, 'Z') + "sk" + "_live_OversizedEntrySecret999"
        };

        Expect(ScanText(std::string("key=sk") + "_live_DummyAllowlisted123456", allow_cfg).findings.empty(),
               "Exact allowlist literal suppresses finding");

        Expect(ScanText("dsn=postgres://demo:DemoPass99@localhost:5432/app ok", allow_cfg)
                   .findings.empty(),
               "Enclosing allowlist literal suppresses contained URI credential");

        const auto mixed = ScanText(
            std::string("dsn=postgres://demo:DemoPass99@localhost:5432/app real=sk") + "_live_RealProdSecret987654",
            allow_cfg);
        Expect(mixed.findings.size() == 1 && mixed.findings[0].type == FindingType::ApiKey,
               "Non-allowlisted secret in same text remains detected");

        const auto oversized_ignored = ScanText(
            std::string("ctx bad sk") + "_live_OversizedEntrySecret999", allow_cfg);
        Expect(oversized_ignored.findings.size() == 1 &&
                   oversized_ignored.findings[0].type == FindingType::ApiKey,
               "Allowlist entries < 6 or > 512 bytes are safely ignored");
    }
}

void TestPerformanceUnderFiveMilliseconds() {
    std::string payload;
    payload.reserve(8192);
    const std::string block =
        "2026-11-26T22:55:00Z INFO request_id=550e8400-e29b-41d4-a716-446655440000 "
        "sha=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 status=200\n";
    while (payload.size() < 7500) {
        payload.append(block);
    }
    payload.append(
        "Authorization: Bearer tok_9f8a7b6c5d4e3f2a1b0c998877\n"
        "DB_PASSWORD=S3cur3Prod!Pass2026\n"
        "postgres://dbuser:SuperSecret99@db.example.com:5432/prod\n"
        "contact@example.com ES91 2100 0418 4502 0005 1332 12345678Z\n");

    clipshield::DetectorConfig perf_cfg;
    for (int i = 0; i < 16; ++i) {
        perf_cfg.custom_rules.push_back(clipshield::CustomRule{
            "Rule " + std::to_string(i),
            "crule_" + std::to_string(i) + "_",
            8,
            64,
            clipshield::CustomCharset::Alnum,
            true});
    }
    for (int i = 0; i < 32; ++i) {
        perf_cfg.allowlist_literals.push_back(
            "https://allow.example.com/static/sample-token-" + std::to_string(i));
    }

    volatile std::size_t sink = clipshield::SanitizeText(payload, perf_cfg).findings.size();
    (void)sink;

    constexpr int kIterations = 50;
    const auto start = std::chrono::steady_clock::now();
    for (int i = 0; i < kIterations; ++i) {
        const auto res = clipshield::SanitizeText(payload, perf_cfg);
        sink += res.findings.size();
    }
    const auto end = std::chrono::steady_clock::now();

    const double total_ms = std::chrono::duration<double, std::milli>(end - start).count();
    const double avg_ms = total_ms / static_cast<double>(kIterations);
    constexpr double kMaxAllowedMs = (kIsAsanBuild || kIsDebugBuild) ? 25.0 : 5.0;
    std::cout << "[Benchmark] ~8 KB payload SanitizeText avg (16 rules + 32 allowlist): "
              << avg_ms << " ms (limit: " << kMaxAllowedMs << " ms)\n";
    Expect(avg_ms < kMaxAllowedMs, "Average clipboard event analysis must remain within latency budget");
}

} // namespace

int main() {
    TestCleanTextHasNoFindings();
    TestNegativeCasesZeroFalsePositives();
    TestApiKeysAndJwt();
    TestBearerTokensAndOpenSshKeys();
    TestEnvSecretsContext();
    TestPemPrivateKeyBlock();
    TestCreditCardLuhnValidation();
    TestIbanMod97Validation();
    TestSpanishDniNieValidation();
    TestUriCredentialBeatsEmailOverlap();
    TestSanitizeDeduplicationAndRestoreRoundTrip();
    TestShannonEntropyAndUuidValidators();
    TestMaxInputSizeLimit();
    TestPlaceholderCollisionAvoidance();
    TestSinglePassRestoreAndUnclosedBrackets();
    TestSecureWipeAndRestoreMapClear();
    TestBasicAuthDetection();
    TestPhoneNumberDetection();
    TestCustomRulesAndAllowlist();
    TestPerformanceUnderFiveMilliseconds();

    if (g_failures == 0) {
        std::cout << "All ClipShield unit tests passed.\n";
        return EXIT_SUCCESS;
    }
    std::cerr << g_failures << " test(s) failed.\n";
    return EXIT_FAILURE;
}
