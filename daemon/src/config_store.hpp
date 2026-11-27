#pragma once

#include "clipshield/detector.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace clipshield::daemon {

inline constexpr std::uint32_t kConfigSchemaVersion = 1;
inline constexpr std::size_t kMaxConfigFileBytes = 256ULL * 1024ULL;
inline constexpr std::size_t kMaxExcludedApps = 128;
inline constexpr int kMaxJsonDepth = 16;

inline constexpr std::uint32_t kDefaultClearAfterSeconds = 45;
inline constexpr std::uint32_t kMaxClearAfterSeconds = 86400;
inline constexpr std::uint32_t kDefaultVaultTimeoutSeconds = 300;
inline constexpr std::uint32_t kMaxVaultTimeoutSeconds = 86400;

struct DaemonConfig {
    std::uint32_t clear_after_seconds = kDefaultClearAfterSeconds;
    std::uint32_t vault_timeout_seconds = kDefaultVaultTimeoutSeconds;
    bool notifications_enabled = true;
    bool verbose = false;
    std::vector<std::string> excluded_apps;
    clipshield::DetectorConfig detector_config;
};

struct CliOverrides {
    std::optional<std::uint32_t> clear_after_seconds;
    std::optional<std::uint32_t> vault_timeout_seconds;
    std::optional<std::filesystem::path> config_path;
    bool verbose = false;
    bool show_help = false;
    bool allow_multiple = false;
};

enum class ConfigLoadStatus {
    Loaded,
    NotFound,
    InvalidOrCorrupt
};

/** Appends a JSON-escaped, double-quoted string to out. */
void AppendEscapedJsonString(std::string_view s, std::string& out);

/**
 * Bounded recursive-descent JSON lexer shared by config persistence and the UI bridge.
 * Enforces kMaxJsonDepth (16) and rejects control characters or null codepoints.
 */
class StrictJsonCursor {
public:
    explicit StrictJsonCursor(std::string_view src) noexcept
        : src_(src) {}

    void SkipWhitespace() noexcept;
    [[nodiscard]] bool AtEnd() const noexcept;
    [[nodiscard]] bool Peek(char expected) const noexcept;
    [[nodiscard]] bool Consume(char expected) noexcept;
    [[nodiscard]] bool EnterDepth(std::string& out_error) noexcept;
    void LeaveDepth() noexcept;

    [[nodiscard]] bool ParseString(std::string& out);
    [[nodiscard]] bool ParseBool(bool& out) noexcept;
    [[nodiscard]] bool ParseUint32Bounded(std::uint32_t max_val, std::uint32_t& out) noexcept;
    [[nodiscard]] bool SkipUnknownValue(std::string& out_error);

private:
    std::string_view src_;
    std::size_t pos_ = 0;
    int depth_ = 0;
};

/**
 * Parses and validates a JSON object representing DaemonConfig (bounds, CustomRule,
 * allowlist_literals 6..512, normalized excluded_apps). Never mutates out_config on failure.
 */
[[nodiscard]] bool ParseDaemonConfigObject(
    StrictJsonCursor& cursor,
    bool require_schema_version,
    DaemonConfig& out_config,
    std::string& out_error);

/** Appends a formatted JSON object representation of config to out. */
void AppendDaemonConfigJson(const DaemonConfig& config, std::string& out);

/** Converts a Windows std::filesystem::path safely to UTF-8. */
[[nodiscard]] std::string WidePathToUtf8(const std::filesystem::path& path);

/**
 * Converts Windows UTF-16 command-line arguments strictly to UTF-8 strings
 * (rejecting broken UTF-16 surrogates via WC_ERR_INVALID_CHARS).
 */
[[nodiscard]] bool WideArgsToUtf8(
    int argc,
    const wchar_t* const* wargv,
    std::vector<std::string>& out_args,
    std::string& out_error);

/** Parses daemon CLI arguments strictly; rejects invalid or overflowing values. */
[[nodiscard]] bool ParseDaemonArgs(
    int argc,
    char* argv[],
    CliOverrides& out_overrides,
    std::string& out_error);

/** Applies explicit CLI overrides on top of file-loaded/default DaemonConfig. */
void ApplyCliOverrides(const CliOverrides& overrides, DaemonConfig& config) noexcept;

/**
 * Resolves %LOCALAPPDATA%\ClipShield via SHGetKnownFolderPath(FOLDERID_LocalAppData)
 * with fallback to LOCALAPPDATA environment variable.
 */
[[nodiscard]] std::optional<std::filesystem::path> GetClipShieldDataDir();

/** Resolves %LOCALAPPDATA%\ClipShield\config.json via GetClipShieldDataDir(). */
[[nodiscard]] std::optional<std::filesystem::path> GetDefaultConfigPath();

/**
 * Loads and strictly validates config.json within kMaxConfigFileBytes (256 KB) and
 * max nesting depth. Never overwrites a corrupt file.
 */
[[nodiscard]] ConfigLoadStatus LoadConfigFile(
    const std::filesystem::path& path,
    DaemonConfig& out_config,
    std::string& out_error);

/**
 * Atomically writes DaemonConfig to <path>.tmp with FlushFileBuffers and replaces target via
 * MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH).
 */
[[nodiscard]] bool SaveConfigFileAtomic(
    const std::filesystem::path& path,
    const DaemonConfig& config,
    std::string& out_error);

} // namespace clipshield::daemon
