#include "clipboard_daemon.hpp"
#include "config_store.hpp"
#include "single_instance.hpp"
#include "win32_raii.hpp"

#include <shellapi.h>

#include <cstdio>
#include <iostream>
#include <string>
#include <vector>

namespace {

void PrintUsage() {
    std::cout
        << "ClipShield v1.0.0 - Offline Windows 11 clipboard guard\n"
        << "Usage:\n"
        << "  clipshield_daemon [options]\n\n"
        << "Options:\n"
        << "  --config <path>      Load config JSON from path (default: %LOCALAPPDATA%\\ClipShield\\config.json)\n"
        << "  --clear-seconds <N>  Auto-clear protected clipboard after N seconds "
        << "(default: 45, 0 disables timer, max: 86400)\n"
        << "  --vault-seconds <N>  Auto-wipe RAM restore vault after N seconds "
        << "(default: 300, 0 disables timer, max: 86400)\n"
        << "  --allow-multiple     Bypass single-instance mutex (diagnostics only)\n"
        << "  --verbose, -v        Attach to parent console and log non-sensitive metadata\n"
        << "  --help, -h           Show this help message\n";
}

/**
 * Attaches cleanly to parent terminal ONLY when CLI flags request console output
 * (--help, --verbose, or CLI error). Never allocates a console window on double-click.
 */
class ConsoleAttachGuard {
public:
    explicit ConsoleAttachGuard(bool enable) noexcept {
        if (!enable) {
            return;
        }
        if (::AttachConsole(ATTACH_PARENT_PROCESS) != FALSE) {
            attached_ = true;
            ReopenIfNoInheritedPipe(STD_OUTPUT_HANDLE, stdout);
            ReopenIfNoInheritedPipe(STD_ERROR_HANDLE, stderr);
            std::cout.clear();
            std::cerr.clear();
        }
    }

    ~ConsoleAttachGuard() noexcept {
        if (attached_) {
            std::cout.flush();
            std::cerr.flush();
            (void)::FreeConsole();
        }
    }

    ConsoleAttachGuard(const ConsoleAttachGuard&) = delete;
    ConsoleAttachGuard& operator=(const ConsoleAttachGuard&) = delete;

private:
    static void ReopenIfNoInheritedPipe(DWORD std_handle_id, FILE* stream) noexcept {
        const HANDLE h = ::GetStdHandle(std_handle_id);
        if (h == nullptr || h == INVALID_HANDLE_VALUE || ::GetFileType(h) == FILE_TYPE_UNKNOWN) {
            FILE* reopened = nullptr;
            (void)::freopen_s(&reopened, "CONOUT$", "w", stream);
        }
    }

    bool attached_ = false;
};

} // namespace

int WINAPI wWinMain(
    HINSTANCE /*hinstance*/,
    HINSTANCE /*prev_hinstance*/,
    PWSTR /*cmd_line*/,
    int /*show_cmd*/) {
    int wide_argc = 0;
    clipshield::daemon::LocalFreeGuard<LPWSTR*> wide_argv(
        ::CommandLineToArgvW(::GetCommandLineW(), &wide_argc));

    std::vector<std::string> utf8_args;
    std::string encode_error;
    bool args_ok = false;
    clipshield::daemon::CliOverrides overrides;
    std::string parse_error;

    if (!wide_argv ||
        !clipshield::daemon::WideArgsToUtf8(wide_argc, wide_argv.Get(), utf8_args, encode_error)) {
        parse_error = encode_error.empty()
            ? "Failed to read Windows command line arguments."
            : encode_error;
    } else {
        std::vector<char*> argv_ptrs;
        argv_ptrs.reserve(utf8_args.size());
        for (auto& s : utf8_args) {
            argv_ptrs.push_back(s.data());
        }
        args_ok = clipshield::daemon::ParseDaemonArgs(
            static_cast<int>(argv_ptrs.size()), argv_ptrs.data(), overrides, parse_error);
    }

    const bool wants_console = !args_ok || overrides.show_help || overrides.verbose;
    ConsoleAttachGuard console_guard(wants_console);

    if (!args_ok) {
        std::cerr << "[ClipShield Daemon] " << parse_error << "\n";
        PrintUsage();
        return 1;
    }

    if (overrides.show_help) {
        PrintUsage();
        return 0;
    }

    clipshield::daemon::SingleInstanceGuard single_instance;
    if (!overrides.allow_multiple) {
        const auto inst_status = single_instance.Acquire();
        if (inst_status == clipshield::daemon::SingleInstanceStatus::AlreadyRunning) {
            (void)clipshield::daemon::NotifyExistingDaemonToOpenSettings();
            if (overrides.verbose) {
                std::cout << "[ClipShield Daemon] Existing instance notified to open Settings.\n";
            }
            return 0;
        }
        if (inst_status == clipshield::daemon::SingleInstanceStatus::Error) {
            std::cerr << "[ClipShield Daemon] SingleInstanceGuard failed err="
                      << single_instance.LastError() << "\n";
            return 1;
        }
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
