#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <map>
#include <set>

#include "bs/binary.hpp"

namespace bs {

double entropy(std::span<const std::uint8_t> data) {
    if (data.empty()) return 0;
    std::array<std::uint64_t, 256> freq{};
    for (auto b : data) ++freq[b];
    double h = 0;
    for (auto f : freq) {
        if (!f) continue;
        double p = double(f) / double(data.size());
        h -= p * std::log2(p);
    }
    return h;
}

const char* tri_name(Tri t) {
    switch (t) {
        case Tri::No: return "no";
        case Tri::Partial: return "partial";
        case Tri::Yes: return "yes";
        case Tri::NotApplicable: return "n/a";
    }
    return "?";
}

Report analyze(std::span<const std::uint8_t> d) {
    if (d.size() >= 4 && d[0] == 0x7f && d[1] == 'E' && d[2] == 'L' && d[3] == 'F') return analyze_elf(d);
    if (d.size() >= 2 && d[0] == 'M' && d[1] == 'Z') return analyze_pe(d);
    throw ParseError("not an ELF or PE file");
}

namespace {

// Imports that are common in malware or that deserve a look in an unknown binary.
// Grouped by what they enable; a single one means little, combinations mean more.
const std::map<std::string, std::string>& suspicious_imports() {
    static const std::map<std::string, std::string> m = {
        // process injection (Windows)
        {"VirtualAllocEx", "injection"}, {"WriteProcessMemory", "injection"}, {"CreateRemoteThread", "injection"},
        {"NtUnmapViewOfSection", "injection"}, {"QueueUserAPC", "injection"}, {"SetThreadContext", "injection"},
        // keylogging / spying
        {"SetWindowsHookExA", "spying"}, {"SetWindowsHookExW", "spying"}, {"GetAsyncKeyState", "spying"},
        {"GetForegroundWindow", "spying"},
        // anti-analysis
        {"IsDebuggerPresent", "anti-debug"}, {"CheckRemoteDebuggerPresent", "anti-debug"}, {"ptrace", "anti-debug"},
        // privilege / persistence
        {"AdjustTokenPrivileges", "privilege"}, {"setuid", "privilege"}, {"setgid", "privilege"},
        {"RegSetValueExA", "persistence"}, {"RegSetValueExW", "persistence"}, {"CreateServiceA", "persistence"},
        // runtime code loading
        {"mprotect", "code-loading"}, {"dlopen", "code-loading"}, {"VirtualProtect", "code-loading"},
        {"LoadLibraryA", "code-loading"}, {"GetProcAddress", "code-loading"},
        // execution
        {"execve", "execution"}, {"system", "execution"}, {"popen", "execution"}, {"WinExec", "execution"},
        {"ShellExecuteA", "execution"}, {"CreateProcessA", "execution"},
        // network
        {"socket", "network"}, {"connect", "network"}, {"InternetOpenA", "network"}, {"URLDownloadToFileA", "network"},
        {"WSAStartup", "network"},
    };
    return m;
}

}  // namespace

void assess(Report& r) {
    auto add = [&](int score, std::string msg) { r.findings.push_back({score, std::move(msg)}); };
    const Hardening& h = r.hardening;
    bool is_program = r.kind.find("executable") != std::string::npos || r.kind == "DLL" || r.kind == "shared library";

    if (is_program) {
        if (h.nx == Tri::No) add(15, r.format == Format::PE ? "DEP (NX_COMPAT) disabled" : "executable stack (no NX)");
        if (h.pie == Tri::No) add(8, r.format == Format::PE ? "ASLR (DYNAMIC_BASE) disabled" : "not position independent (no PIE): fixed load address");
        if (r.format == Format::ELF && h.relro == Tri::No) add(5, "no RELRO: GOT is writable");
        if (r.format == Format::ELF && h.canary == Tri::No && !r.imports.empty()) add(5, "no stack canary");
        if (h.rpath) add(5, "RPATH/RUNPATH set: libraries may be loaded from unexpected directories");
    }
    if (h.wx_segment) add(20, "memory region that is both writable and executable (W^X violation)");

    for (const auto& s : r.sections) {
        if (s.writable && s.executable) add(15, "section " + s.name + " is writable and executable");
        if (s.size > 1024 && s.entropy > 7.2 && s.executable) {
            char buf[64];
            std::snprintf(buf, sizeof buf, "%.2f", s.entropy);
            add(15, "section " + s.name + " has very high entropy (" + buf + "): compressed or encrypted code");
        }
        static const std::set<std::string> packers = {"UPX0", "UPX1", "UPX2", ".aspack", ".adata", ".petite", ".nsp0", ".MPRESS1", ".themida", ".vmp0"};
        if (packers.count(s.name)) add(20, "packer section name: " + s.name);
    }
    if (r.file_size > 4096 && r.file_entropy > 7.5) add(10, "whole file looks compressed or encrypted");

    std::map<std::string, std::vector<std::string>> groups;
    for (const auto& imp : r.imports) {
        auto it = suspicious_imports().find(imp);
        if (it != suspicious_imports().end()) groups[it->second].push_back(imp);
    }
    if (groups.count("injection") && groups["injection"].size() >= 2) add(25, "process injection API combination");
    for (const auto& [group, names] : groups) {
        std::string list;
        for (const auto& n : names) list += (list.empty() ? "" : ", ") + n;
        add(group == "injection" || group == "spying" ? 10 : 3, group + " imports: " + list);
    }
    if (is_program && r.imports.size() > 0 && r.imports.size() <= 3 && r.libraries.size() <= 1)
        add(10, "very few imports: typical of packed or hand-crafted binaries");

    int total = 0;
    for (const auto& f : r.findings) total += f.score;
    r.risk = std::min(total, 100);
    std::stable_sort(r.findings.begin(), r.findings.end(), [](auto& a, auto& b) { return a.score > b.score; });
}

}  // namespace bs
