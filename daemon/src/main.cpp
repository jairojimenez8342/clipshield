#include "clipboard_daemon.hpp"

#include <iostream>
#include <string>

namespace {

void PrintUsage() {
    std::cout
        << "ClipShield Daemon v0.1.0 - Offline Windows 11 clipboard guard\n"
        << "Usage:\n"
        << "  clipshield_daemon [options]\n\n"
        << "Options:\n"
        << "  --clear-seconds <N>  Auto-clear protected clipboard after N seconds "
        << "(default: 45, 0 disables timer, max: 86400)\n"
        << "  --vault-seconds <N>  Auto-wipe RAM restore vault after N seconds "
        << "(default: 300, 0 disables timer, max: 86400)\n"
        << "  --verbose, -v        Print non-sensitive metadata logs\n"
        << "  --help, -h           Show this help message\n";
}

} // namespace

int main(int argc, char* argv[]) {
    clipshield::daemon::DaemonConfig config;
    bool show_help = false;
    std::string error;

    if (!clipshield::daemon::ParseDaemonArgs(argc, argv, config, show_help, error)) {
        std::cerr << "[ClipShield Daemon] " << error << "\n";
        PrintUsage();
        return 1;
    }

    if (show_help) {
        PrintUsage();
        return 0;
    }

    clipshield::daemon::ClipboardDaemon daemon(config);
    return daemon.Run();
}
