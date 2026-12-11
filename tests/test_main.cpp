#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <random>
#include <string>
#include <vector>

#include "bs/binary.hpp"
#include "pe_builder.hpp"

namespace fs = std::filesystem;
using namespace bs;

static int failures = 0;
static std::vector<std::pair<const char*, std::function<void()>>>& registry() {
    static std::vector<std::pair<const char*, std::function<void()>>> r;
    return r;
}
struct Register { Register(const char* n, std::function<void()> f) { registry().emplace_back(n, std::move(f)); } };
#define TEST(name) static void name(); static Register reg_##name(#name, name); static void name()
#define CHECK(c) do { if (!(c)) { std::cerr << "  FAIL " << __LINE__ << ": " #c "\n"; ++failures; } } while (0)

static std::vector<std::uint8_t> read(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), {}};
}

static bool has_finding(const Report& r, const std::string& fragment) {
    for (auto& f : r.findings) if (f.message.find(fragment) != std::string::npos) return true;
    return false;
}

// Compiles a tiny C program with the given flags; returns an empty path if no compiler is available.
static fs::path compile(const std::string& name, const std::string& flags) {
    fs::path dir = fs::temp_directory_path() / "binscope-tests";
    fs::create_directories(dir);
    fs::path src = dir / "prog.c", out = dir / name;
    std::ofstream(src) << "#include <stdio.h>\n#include <string.h>\n"
                          "int main(int c, char** v) { char buf[64]; strcpy(buf, c > 1 ? v[1] : \"hi\"); printf(\"%s\\n\", buf); return 0; }\n";
    std::string cmd = "cc -O2 " + flags + " " + src.string() + " -o " + out.string() + " 2>/dev/null";
    return std::system(cmd.c_str()) == 0 ? out : fs::path{};
}

// --- ELF ---------------------------------------------------------------------------

TEST(hardened_elf) {
    auto bin = compile("hardened", "-fPIE -pie -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wl,-z,relro,-z,now");
    if (bin.empty()) { std::cout << "    (no C compiler, skipped)\n"; return; }
    Report r = analyze(read(bin));
    CHECK(r.format == Format::ELF);
    CHECK(r.hardening.pie == Tri::Yes);
    CHECK(r.hardening.nx == Tri::Yes);
    CHECK(r.hardening.relro == Tri::Yes);
    CHECK(r.hardening.canary == Tri::Yes);
    CHECK(r.hardening.fortify == Tri::Yes);
    CHECK(!r.interpreter.empty());
    bool libc = false;
    for (auto& l : r.libraries) libc |= l.rfind("libc.so", 0) == 0;
    CHECK(libc);
    CHECK(r.risk < 10);
}

TEST(weak_elf) {
    auto bin = compile("weak", "-no-pie -fno-stack-protector -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -Wl,-z,norelro -z execstack");
    if (bin.empty()) { std::cout << "    (no C compiler, skipped)\n"; return; }
    Report r = analyze(read(bin));
    CHECK(r.hardening.pie == Tri::No);
    CHECK(r.hardening.nx == Tri::No);
    CHECK(r.hardening.relro == Tri::No);
    CHECK(r.hardening.canary == Tri::No);
    CHECK(has_finding(r, "executable stack"));
    CHECK(r.risk >= 30);
}

TEST(partial_relro_and_stripped) {
    auto bin = compile("partial", "-Wl,-z,relro,-z,lazy -s");
    if (bin.empty()) { std::cout << "    (no C compiler, skipped)\n"; return; }
    Report r = analyze(read(bin));
    CHECK(r.hardening.relro == Tri::Partial);
    CHECK(r.hardening.stripped);
}

TEST(system_binary) {
    if (!fs::exists("/bin/ls")) return;
    Report r = analyze(read("/bin/ls"));
    CHECK(r.format == Format::ELF);
    CHECK(r.bits == 64 || r.bits == 32);
    CHECK(!r.sections.empty());
    CHECK(!r.imports.empty());
}

TEST(truncated_and_garbage_elf_is_rejected_cleanly) {
    std::vector<std::uint8_t> data = fs::exists("/bin/ls") ? read("/bin/ls") : std::vector<std::uint8_t>{0x7f, 'E', 'L', 'F', 2, 1};
    std::mt19937 rng(5);
    for (std::size_t cut : {5ul, 16ul, 63ul, 64ul, 200ul, 4096ul}) {
        if (cut >= data.size()) continue;
        std::vector<std::uint8_t> part(data.begin(), data.begin() + long(cut));
        try { analyze(part); } catch (const std::exception&) {}
    }
    for (int i = 0; i < 300; ++i) {  // random corruption of headers must never crash (ASan in CI)
        auto copy = data;
        for (int k = 0; k < 8; ++k) copy[rng() % std::min<std::size_t>(copy.size(), 256)] = std::uint8_t(rng());
        try { analyze(copy); } catch (const std::exception&) {}
    }
}

// --- PE ------------------------------------------------------------------------------

TEST(pe_hardened_with_imports) {
    pe::Options o;
    o.imports = {{"KERNEL32.dll", {"CreateFileW", "ReadFile", "CloseHandle"}}, {"USER32.dll", {"MessageBoxW"}}};
    Report r = analyze(pe::build(o));
    CHECK(r.format == Format::PE);
    CHECK(r.bits == 64 && r.arch == "x86-64");
    CHECK(r.hardening.pie == Tri::Yes);
    CHECK(r.hardening.nx == Tri::Yes);
    CHECK(r.hardening.cfg == Tri::Yes);
    CHECK(r.libraries.size() == 2 && r.libraries[0] == "KERNEL32.dll");
    CHECK(r.imports.size() == 4);
    CHECK(r.risk < 10);
}

TEST(pe_injection_imports_and_packer) {
    pe::Options o;
    o.dll_characteristics = 0;  // no ASLR, no DEP
    o.text_name = "UPX1";
    o.text_characteristics = 0xE0000020;  // read + write + execute
    std::mt19937 rng(9);
    o.code.resize(4096);
    for (auto& b : o.code) b = std::uint8_t(rng());  // random bytes: entropy close to 8
    o.imports = {{"KERNEL32.dll", {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "LoadLibraryA"}}};
    Report r = analyze(pe::build(o));
    CHECK(r.hardening.pie == Tri::No && r.hardening.nx == Tri::No);
    CHECK(has_finding(r, "process injection"));
    CHECK(has_finding(r, "packer section name: UPX1"));
    CHECK(has_finding(r, "writable and executable"));
    CHECK(has_finding(r, "very high entropy"));
    CHECK(r.risk == 100);
}

TEST(pe_garbage_never_crashes) {
    pe::Options o;
    o.imports = {{"A.dll", {"f"}}};
    auto base = pe::build(o);
    std::mt19937 rng(11);
    for (int i = 0; i < 2000; ++i) {
        auto copy = base;
        for (int k = 0; k < 6; ++k) copy[rng() % 0x400] = std::uint8_t(rng());
        try { analyze(copy); } catch (const std::exception&) {}
    }
}

TEST(entropy_values) {
    std::vector<std::uint8_t> zeros(1000, 0), all(256);
    for (int i = 0; i < 256; ++i) all[i] = std::uint8_t(i);
    CHECK(entropy(zeros) == 0.0);
    CHECK(entropy(all) > 7.999 && entropy(all) <= 8.0);
}

int main() {
    for (auto& [name, fn] : registry()) {
        int before = failures;
        fn();
        std::cout << (failures == before ? "  ok   " : "  FAIL ") << name << "\n";
    }
    std::cout << registry().size() << " tests, " << failures << " failure(s)\n";
    return failures ? 1 : 0;
}
