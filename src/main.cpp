// binscope: security triage for ELF and PE binaries.
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include <unistd.h>

#include "bs/binary.hpp"

using namespace bs;

namespace {

bool g_color = false;

const char* paint(const char* code) { return g_color ? code : ""; }

std::string mark(Tri t, bool good_is_yes = true) {
    bool good = (t == Tri::Yes) == good_is_yes;
    if (t == Tri::NotApplicable) return std::string(paint("\033[90m")) + "  n/a  " + paint("\033[0m");
    if (t == Tri::Partial) return std::string(paint("\033[33m")) + "partial" + paint("\033[0m");
    return std::string(paint(good ? "\033[32m" : "\033[31m")) + (t == Tri::Yes ? "  yes  " : "  no   ") + paint("\033[0m");
}

std::string json_str(const std::string& s) {
    std::string o = "\"";
    for (char c : s) {
        if (c == '"' || c == '\\') { o += '\\'; o += c; }
        else if (static_cast<unsigned char>(c) < 0x20 || static_cast<unsigned char>(c) > 0x7e) { char b[8]; std::snprintf(b, sizeof b, "\\u%04x", static_cast<unsigned char>(c)); o += b; }
        else o += c;
    }
    return o + "\"";
}

void print_text(const std::string& path, const Report& r, bool show_imports) {
    std::printf("%s%s%s\n", paint("\033[1m"), path.c_str(), paint("\033[0m"));
    std::printf("  %s %u-bit %s, %s, %s endian, entry 0x%llx, %llu bytes, entropy %.2f\n",
                r.format == Format::ELF ? "ELF" : "PE", r.bits, r.arch.c_str(), r.kind.c_str(),
                r.little_endian ? "little" : "big", (unsigned long long)r.entry, (unsigned long long)r.file_size, r.file_entropy);
    if (!r.interpreter.empty()) std::printf("  interpreter: %s\n", r.interpreter.c_str());

    const Hardening& h = r.hardening;
    std::printf("\n  Hardening\n");
    std::printf("    %s  %s\n", mark(h.pie).c_str(), r.format == Format::PE ? "ASLR (DYNAMIC_BASE)" : "PIE");
    std::printf("    %s  %s\n", mark(h.nx).c_str(), r.format == Format::PE ? "DEP (NX_COMPAT)" : "NX stack");
    if (r.format == Format::ELF) {
        std::printf("    %s  RELRO\n", mark(h.relro).c_str());
        std::printf("    %s  stack canary\n", mark(h.canary).c_str());
        std::printf("    %s  FORTIFY_SOURCE\n", mark(h.fortify).c_str());
        std::printf("    %s  RPATH / RUNPATH\n", mark(h.rpath ? Tri::Yes : Tri::No, false).c_str());
        std::printf("    %s  symbols stripped\n", mark(h.stripped ? Tri::Yes : Tri::No, false).c_str());
    } else {
        std::printf("    %s  /GS security cookie\n", mark(h.canary).c_str());
        std::printf("    %s  Control Flow Guard\n", mark(h.cfg).c_str());
    }

    std::printf("\n  Sections%*s size      entropy  flags\n", 14, "");
    for (const auto& s : r.sections) {
        bool hot = s.entropy > 7.2 && s.size > 1024;
        std::printf("    %-20s %9llu   %s%5.2f%s    %c%c%c%s\n", s.name.c_str(), (unsigned long long)s.size,
                    hot ? paint("\033[31m") : "", s.entropy, hot ? paint("\033[0m") : "",
                    s.readable ? 'r' : '-', s.writable ? 'w' : '-', s.executable ? 'x' : '-',
                    s.writable && s.executable ? "  <- W+X" : "");
    }

    if (!r.libraries.empty()) {
        std::printf("\n  Libraries:");
        for (const auto& l : r.libraries) std::printf(" %s", l.c_str());
        std::printf("\n");
    }
    std::printf("  Imports: %zu functions%s\n", r.imports.size(), show_imports ? "" : " (--imports to list)");
    if (show_imports) for (const auto& i : r.imports) std::printf("    %s\n", i.c_str());

    const char* level = r.risk >= 60 ? "\033[1;97;41m" : r.risk >= 30 ? "\033[31m" : r.risk >= 10 ? "\033[33m" : "\033[32m";
    std::printf("\n  Risk score: %s %d/100 %s\n", paint(level), r.risk, paint("\033[0m"));
    for (const auto& f : r.findings) std::printf("    +%-3d %s\n", f.score, f.message.c_str());
    std::printf("\n");
}

void print_json(const std::string& path, const Report& r) {
    const Hardening& h = r.hardening;
    std::printf("{\"file\":%s,\"format\":\"%s\",\"arch\":%s,\"bits\":%u,\"kind\":%s,\"entry\":%llu,\"size\":%llu,"
                "\"entropy\":%.3f,\"hardening\":{\"pie\":\"%s\",\"nx\":\"%s\",\"relro\":\"%s\",\"canary\":\"%s\","
                "\"fortify\":\"%s\",\"cfg\":\"%s\",\"stripped\":%s,\"rpath\":%s,\"wx\":%s},\"sections\":[",
                json_str(path).c_str(), r.format == Format::ELF ? "ELF" : "PE", json_str(r.arch).c_str(), r.bits,
                json_str(r.kind).c_str(), (unsigned long long)r.entry, (unsigned long long)r.file_size, r.file_entropy,
                tri_name(h.pie), tri_name(h.nx), tri_name(h.relro), tri_name(h.canary), tri_name(h.fortify), tri_name(h.cfg),
                h.stripped ? "true" : "false", h.rpath ? "true" : "false", h.wx_segment ? "true" : "false");
    for (std::size_t i = 0; i < r.sections.size(); ++i) {
        const auto& s = r.sections[i];
        std::printf("%s{\"name\":%s,\"size\":%llu,\"entropy\":%.3f,\"flags\":\"%c%c%c\"}", i ? "," : "",
                    json_str(s.name).c_str(), (unsigned long long)s.size, s.entropy,
                    s.readable ? 'r' : '-', s.writable ? 'w' : '-', s.executable ? 'x' : '-');
    }
    std::printf("],\"libraries\":[");
    for (std::size_t i = 0; i < r.libraries.size(); ++i) std::printf("%s%s", i ? "," : "", json_str(r.libraries[i]).c_str());
    std::printf("],\"imports\":%zu,\"risk\":%d,\"findings\":[", r.imports.size(), r.risk);
    for (std::size_t i = 0; i < r.findings.size(); ++i)
        std::printf("%s{\"score\":%d,\"message\":%s}", i ? "," : "", r.findings[i].score, json_str(r.findings[i].message).c_str());
    std::printf("]}\n");
}

}  // namespace

int main(int argc, char** argv) {
    std::vector<std::string> files;
    bool json = false, imports = false;
    int fail_above = -1;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--json") json = true;
        else if (a == "--imports") imports = true;
        else if (a == "--fail-above" && i + 1 < argc) fail_above = std::stoi(argv[++i]);
        else if (a == "-h" || a == "--help") {
            std::cout << "usage: binscope [--json] [--imports] [--fail-above N] <binary>...\n"
                         "  --fail-above N   exit with code 1 if any file scores above N (for CI)\n";
            return 0;
        } else files.push_back(a);
    }
    if (files.empty()) {
        std::cerr << "usage: binscope [--json] [--imports] <binary>...\n";
        return 2;
    }
    g_color = ::isatty(1) && !json;

    int worst = 0, errors = 0;
    for (const auto& path : files) {
        std::error_code ec;
        if (!std::filesystem::is_regular_file(path, ec)) { std::cerr << path << ": not a regular file\n"; continue; }
        try {
            std::ifstream in(path, std::ios::binary);
            if (!in) throw std::runtime_error("cannot open");
            in.seekg(0, std::ios::end);
            std::vector<std::uint8_t> data(static_cast<std::size_t>(in.tellg()));
            in.seekg(0);
            in.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(data.size()));
            Report r = analyze(data);
            worst = std::max(worst, r.risk);
            if (json) print_json(path, r);
            else print_text(path, r, imports);
        } catch (const std::exception& e) {
            std::cerr << path << ": " << e.what() << "\n";
            ++errors;
        }
    }
    if (errors) return 2;
    return fail_above >= 0 && worst > fail_above ? 1 : 0;
}
