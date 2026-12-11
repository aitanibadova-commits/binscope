#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace bs {

enum class Format { Unknown, ELF, PE };

struct Section {
    std::string name;
    std::uint64_t offset = 0, size = 0, vaddr = 0;
    bool readable = false, writable = false, executable = false;
    double entropy = 0;
};

enum class Tri { No, Partial, Yes, NotApplicable };

struct Hardening {
    Tri pie = Tri::No;            // ELF: ET_DYN executable · PE: DYNAMIC_BASE (ASLR)
    Tri nx = Tri::No;             // ELF: non-exec GNU_STACK · PE: NX_COMPAT (DEP)
    Tri relro = Tri::No;          // ELF only: partial / full
    Tri canary = Tri::No;         // ELF: __stack_chk_fail · PE: /GS cookie (load config)
    Tri fortify = Tri::No;        // ELF only: *_chk functions
    Tri cfg = Tri::NotApplicable; // PE only: Control Flow Guard
    bool stripped = false;
    bool rpath = false;           // ELF RPATH/RUNPATH: library search path hijacking risk
    bool wx_segment = false;      // a segment that is both writable and executable
};

struct Finding {
    int score;            // contribution to the risk score
    std::string message;
};

struct Report {
    Format format = Format::Unknown;
    std::string arch;
    std::string kind;             // executable, shared library, relocatable, DLL...
    unsigned bits = 0;
    bool little_endian = true;
    std::uint64_t entry = 0;
    std::uint64_t file_size = 0;
    double file_entropy = 0;
    std::string interpreter;      // ELF dynamic loader
    std::vector<Section> sections;
    std::vector<std::string> libraries;   // DT_NEEDED / imported DLLs
    std::vector<std::string> imports;     // imported function names
    Hardening hardening;
    std::vector<Finding> findings;
    int risk = 0;                 // 0..100
};

struct ParseError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

Report analyze(std::span<const std::uint8_t> data);   // detects the format
Report analyze_elf(std::span<const std::uint8_t> data);
Report analyze_pe(std::span<const std::uint8_t> data);

double entropy(std::span<const std::uint8_t> data);   // Shannon entropy, bits per byte (0..8)

// Adds heuristic findings (suspicious imports, packing, W+X...) and computes the risk score.
void assess(Report& r);

const char* tri_name(Tri t);

}  // namespace bs
