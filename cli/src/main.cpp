#include "clipshield/detector.hpp"

#include <iostream>
#include <iterator>
#include <string>
#include <string_view>

namespace {

void PrintUsage() {
    std::cout
        << "ClipShield CLI v0.1.0 - Local-first secret & PII detector\n"
        << "Usage:\n"
        << "  clipshield --scan <text>       Scan text and list detected secrets/PII\n"
        << "  clipshield --sanitize <text>   Rewrite text with safe placeholders\n"
        << "  clipshield --stdin --scan      Read input from stdin and scan\n"
        << "  clipshield --stdin --sanitize  Read input from stdin and sanitize\n";
}

std::string ReadStdin() {
    return std::string(
        (std::istreambuf_iterator<char>(std::cin)),
        std::istreambuf_iterator<char>());
}

} // namespace

int main(int argc, char* argv[]) {
    if (argc < 2) {
        PrintUsage();
        return 1;
    }

    bool mode_scan = false;
    bool mode_sanitize = false;
    bool use_stdin = false;
    std::string inline_input;

    for (int i = 1; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        if (arg == "--help" || arg == "-h") {
            PrintUsage();
            return 0;
        } else if (arg == "--scan") {
            mode_scan = true;
        } else if (arg == "--sanitize") {
            mode_sanitize = true;
        } else if (arg == "--stdin") {
            use_stdin = true;
        } else {
            if (!inline_input.empty()) {
                inline_input.push_back(' ');
            }
            inline_input.append(arg);
        }
    }

    if (!mode_scan && !mode_sanitize) {
        PrintUsage();
        return 1;
    }

    const std::string input = use_stdin ? ReadStdin() : inline_input;

    if (mode_sanitize) {
        auto res = clipshield::SanitizeText(input);
        if (res.skipped_too_large) {
            std::cout << input << "\n";
            std::cerr << "[ClipShield] Skipped: input exceeds max size limit ("
                      << clipshield::kDefaultMaxInputBytes << " bytes).\n";
            return 0;
        }
        std::cout << res.sanitized_text << "\n";
        if (!res.findings.empty()) {
            std::cerr << "[ClipShield] Protected " << res.findings.size()
                      << " sensitive item(s).\n";
        }
        res.ClearSecrets();
        return 0;
    }

    const auto scan_res = clipshield::ScanText(input);
    if (scan_res.skipped_too_large) {
        std::cerr << "[ClipShield] Skipped: input exceeds max size limit ("
                  << clipshield::kDefaultMaxInputBytes << " bytes).\n";
        return 0;
    }
    if (scan_res.findings.empty()) {
        std::cout << "No secrets or PII detected.\n";
        return 0;
    }

    std::cout << "Detected " << scan_res.findings.size() << " sensitive item(s):\n";
    for (const auto& f : scan_res.findings) {
        std::cout << "  - [" << clipshield::SeverityLabel(f.severity) << "] "
                  << f.rule_name << " (" << clipshield::FindingTypeLabel(f.type) << ") "
                  << "at offset " << f.start << ": "
                  << clipshield::MaskPreview(f.matched_text) << "\n";
    }
    return 0;
}
