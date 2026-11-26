#pragma once

#include <string>
#include <string_view>

namespace clipshield::detail {

[[nodiscard]] bool IsAsciiDigit(char ch) noexcept;
[[nodiscard]] bool IsAsciiUpper(char ch) noexcept;
[[nodiscard]] bool IsAsciiLower(char ch) noexcept;
[[nodiscard]] bool IsAsciiAlpha(char ch) noexcept;
[[nodiscard]] bool IsAsciiAlnum(char ch) noexcept;
[[nodiscard]] bool IsAsciiHex(char ch) noexcept;
[[nodiscard]] bool IsTokenChar(char ch) noexcept;
[[nodiscard]] bool IsBase64UrlChar(char ch) noexcept;

/** Computes Shannon entropy in bits per byte/character (0.0 for empty strings). */
[[nodiscard]] double ComputeShannonEntropy(std::string_view sv) noexcept;

/** Returns true if formatted as an 8-4-4-4-12 UUID string. */
[[nodiscard]] bool IsUuidLike(std::string_view sv) noexcept;

/** Validates a 13-19 digit sequence (digits only) with the Luhn checksum. */
[[nodiscard]] bool IsValidLuhn(std::string_view digits_only) noexcept;

/** Validates an IBAN string (spaces allowed) using ISO 13616 Mod-97. */
[[nodiscard]] bool IsValidIban(std::string_view raw) noexcept;

/** Validates a Spanish DNI or NIE (optional separator before check letter). */
[[nodiscard]] bool IsValidSpanishDniNie(std::string_view raw) noexcept;

/** Checks whether a candidate string has three valid base64url JWT segments. */
[[nodiscard]] bool IsValidJwtStructure(std::string_view token) noexcept;

/**
 * Validates strict Base64 encoding and verifies that the decoded HTTP Basic Auth
 * payload contains printable "user:password" credentials (including ":pat" style).
 */
[[nodiscard]] bool IsValidBasicAuthPayload(std::string_view base64_token);

/** Strips non-digit characters into a compact string. */
[[nodiscard]] std::string ExtractDigits(std::string_view raw);

} // namespace clipshield::detail
