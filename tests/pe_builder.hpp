// Builds a minimal but structurally valid PE32+ image in memory for tests:
// DOS header, PE header, optional header, one .text section, optional imports.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace pe {

struct Options {
    std::uint16_t dll_characteristics = 0x0160 | 0x4000;  // HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | GUARD_CF
    std::uint32_t text_characteristics = 0x60000020;       // code, execute, read
    std::string text_name = ".text";
    std::vector<std::pair<std::string, std::vector<std::string>>> imports;
    std::vector<std::uint8_t> code = std::vector<std::uint8_t>(512, 0x90);
};

inline void put16(std::vector<std::uint8_t>& b, std::size_t o, std::uint16_t v) { b[o] = std::uint8_t(v); b[o + 1] = std::uint8_t(v >> 8); }
inline void put32(std::vector<std::uint8_t>& b, std::size_t o, std::uint32_t v) { for (int i = 0; i < 4; ++i) b[o + i] = std::uint8_t(v >> (8 * i)); }
inline void put64(std::vector<std::uint8_t>& b, std::size_t o, std::uint64_t v) { for (int i = 0; i < 8; ++i) b[o + i] = std::uint8_t(v >> (8 * i)); }

inline std::vector<std::uint8_t> build(const Options& opt) {
    const std::uint32_t pe_off = 0x80, text_raw = 0x200, text_rva = 0x1000;
    const std::uint32_t idata_raw = text_raw + 0x1000, idata_rva = 0x2000;
    std::vector<std::uint8_t> b(idata_raw + 0x1000, 0);

    b[0] = 'M'; b[1] = 'Z';
    put32(b, 0x3c, pe_off);
    put32(b, pe_off, 0x00004550);
    const std::size_t coff = pe_off + 4;
    put16(b, coff, 0x8664);
    put16(b, coff + 2, 2);           // sections
    put16(b, coff + 16, 240);        // optional header size
    put16(b, coff + 18, 0x0022);     // executable, large address aware
    const std::size_t opt_h = coff + 20;
    put16(b, opt_h, 0x20b);          // PE32+
    put32(b, opt_h + 16, text_rva);  // entry point
    put16(b, opt_h + 70, opt.dll_characteristics);
    put32(b, opt_h + 108, 16);       // number of data directories
    const std::size_t dirs = opt_h + 112;

    // section table
    const std::size_t sh = opt_h + 240;
    for (std::size_t i = 0; i < opt.text_name.size() && i < 8; ++i) b[sh + i] = std::uint8_t(opt.text_name[i]);
    put32(b, sh + 8, 0x1000);
    put32(b, sh + 12, text_rva);
    put32(b, sh + 16, 0x1000);
    put32(b, sh + 20, text_raw);
    put32(b, sh + 36, opt.text_characteristics);
    const char idata[] = ".idata";
    for (int i = 0; i < 6; ++i) b[sh + 40 + i] = std::uint8_t(idata[i]);
    put32(b, sh + 48, 0x1000);
    put32(b, sh + 52, idata_rva);
    put32(b, sh + 56, 0x1000);
    put32(b, sh + 60, idata_raw);
    put32(b, sh + 76, 0xC0000040);   // initialized data, read, write

    for (std::size_t i = 0; i < opt.code.size() && i < 0x1000; ++i) b[text_raw + i] = opt.code[i];

    // import table: descriptors first, then names and thunks
    if (!opt.imports.empty()) {
        put32(b, dirs + 8, idata_rva);
        put32(b, dirs + 12, std::uint32_t(20 * (opt.imports.size() + 1)));
        std::uint32_t cursor = std::uint32_t(20 * (opt.imports.size() + 1));
        for (std::size_t d = 0; d < opt.imports.size(); ++d) {
            const auto& [dll, funcs] = opt.imports[d];
            std::uint32_t thunk_rva = idata_rva + cursor;
            cursor += std::uint32_t(8 * (funcs.size() + 1));
            std::vector<std::uint32_t> name_rvas;
            for (const auto& fn : funcs) {
                name_rvas.push_back(idata_rva + cursor);
                cursor += 2;  // hint
                for (char c : fn) b[idata_raw + cursor++] = std::uint8_t(c);
                b[idata_raw + cursor++] = 0;
            }
            std::uint32_t dll_rva = idata_rva + cursor;
            for (char c : dll) b[idata_raw + cursor++] = std::uint8_t(c);
            b[idata_raw + cursor++] = 0;
            for (std::size_t k = 0; k < name_rvas.size(); ++k) put64(b, idata_raw + (thunk_rva - idata_rva) + 8 * k, name_rvas[k]);
            const std::size_t desc = idata_raw + 20 * d;
            put32(b, desc, thunk_rva);       // OriginalFirstThunk
            put32(b, desc + 12, dll_rva);    // Name
            put32(b, desc + 16, thunk_rva);  // FirstThunk
        }
    }
    return b;
}

}  // namespace pe
