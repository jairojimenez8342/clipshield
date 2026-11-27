#pragma once

#include "clipshield/detector.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace clipshield::daemon {

inline constexpr std::uint32_t kConfigSchemaVersion = 1;
inline constexpr std::size_t kMaxConfigFileBytes = 256ULL * 1024ULL;
inline constexpr std::size_t kMaxExcludedApps = 128;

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
};

enum class ConfigLoadStatus {
    Loaded,
    NotFound,
    InvalidOrCorrupt
};

/** Parses daemon CLI arguments strictly; rejects invalid or overflowing values. */
[[nodiscard]] bool ParseDaemonArgs(
    int argc,
    char* argv[],
    CliOverrides& out_overrides,
    std::string& out_error);

/** Applies explicit CLI overrides on top of file-loaded/default DaemonConfig. */
void ApplyCliOverrides(const CliOverrides& overrides, DaemonConfig& config) noexcept;

/**
 * Resolves %LOCALAPPDATA%\ClipShield\config.json via SHGetKnownFolderPath(FOLDERID_LocalAppData)
 * with fallback to LOCALAPPDATA environment variable.
 */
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
