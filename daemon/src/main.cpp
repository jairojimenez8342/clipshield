#include "clipboard_daemon.hpp"
#include "config_store.hpp"

#include <iostream>
#include <string>

namespace {

void PrintUsage() {
    std::cout
        << "ClipShield Daemon v0.1.0 - Offline Windows 11 clipboard guard\n"
        << "Usage:\n"
        << "  clipshield_daemon [options]\n\n"
        << "Options:\n"
        << "  --config <path>      Load config JSON from path (default: %LOCALAPPDATA%\\ClipShield\\config.json)\n"
        << "  --clear-seconds <N>  Auto-clear protected clipboard after N seconds "
        << "(default: 45, 0 disables timer, max: 86400)\n"
        << "  --vault-seconds <N>  Auto-wipe RAM restore vault after N seconds "
        << "(default: 300, 0 disables timer, max: 86400)\n"
        << "  --verbose, -v        Print non-sensitive metadata logs\n"
        << "  --help, -h           Show this help message\n";
}

} // namespace

int main(int argc, char* argv[]) {
    clipshield::daemon::CliOverrides overrides;
    std::string error;

    if (!clipshield::daemon::ParseDaemonArgs(argc, argv, overrides, error)) {
        std::cerr << "[ClipShield Daemon] " << error << "\n";
        PrintUsage();
        return 1;
    }

    if (overrides.show_help) {
        PrintUsage();
        return 0;
    }

    clipshield::daemon::DaemonConfig config;
    const auto cfg_path = overrides.config_path.has_value()
        ? overrides.config_path
        : clipshield::daemon::GetDefaultConfigPath();

    if (cfg_path.has_value()) {
        std::string load_err;
        const auto status = clipshield::daemon::LoadConfigFile(*cfg_path, config, load_err);
        if (status == clipshield::daemon::ConfigLoadStatus::InvalidOrCorrupt) {
            std::cerr << "[ClipShield Daemon] Config warning (" << load_err
                      << "); falling back to defaults without overwriting file.\n";
        } else if (status == clipshield::daemon::ConfigLoadStatus::Loaded && overrides.verbose) {
            std::cout << "[ClipShield Daemon] Config loaded (custom_rules="
                      << config.detector_config.custom_rules.size()
                      << ", excluded_apps=" << config.excluded_apps.size()
                      << ", allowlist=" << config.detector_config.allowlist_literals.size()
                      << ", notifications=" << (config.notifications_enabled ? "on" : "off")
                      << ")\n";
        }
    }

    clipshield::daemon::ApplyCliOverrides(overrides, config);

    clipshield::daemon::ClipboardDaemon daemon(std::move(config), cfg_path);
    return daemon.Run();
}
