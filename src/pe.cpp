// Portable Executable (PE32 / PE32+). Reference: Microsoft "PE Format" documentation.
#include <algorithm>
#include <map>

#include "bs/binary.hpp"

namespace bs {
namespace {

constexpr std::uint16_t DLLCHAR_HIGH_ENTROPY_VA = 0x0020, DLLCHAR_DYNAMIC_BASE = 0x0040, DLLCHAR_NX_COMPAT = 0x0100,
                        DLLCHAR_GUARD_CF = 0x4000;
constexpr std::uint32_t SCN_MEM_EXECUTE = 0x20000000, SCN_MEM_READ = 0x40000000, SCN_MEM_WRITE = 0x80000000;

class Le {
public:
    explicit Le(std::span<const std::uint8_t> d) : d_(d) {}
    std::uint64_t u(std::uint64_t off, unsigned n) const {
        if (off > d_.size() || d_.size() - off < n) throw ParseError("read past end of file at offset " + std::to_string(off));
        std::uint64_t v = 0;
        for (unsigned i = 0; i < n; ++i) v |= std::uint64_t(d_[off + i]) << (8 * i);
        return v;
    }
    std::string cstr(std::uint64_t off, std::size_t max) const {
        std::string s;
        for (std::uint64_t i = off; i < d_.size() && s.size() < max && d_[i]; ++i) s.push_back(static_cast<char>(d_[i]));
        return s;
    }
    std::span<const std::uint8_t> slice(std::uint64_t off, std::uint64_t size) const {
        if (off > d_.size()) return {};
        return d_.subspan(off, std::min<std::uint64_t>(size, d_.size() - off));
    }
private:
    std::span<const std::uint8_t> d_;
};

struct RawSection { std::string name; std::uint32_t vaddr, vsize, raw_off, raw_size, chars; };

}  // namespace

Report analyze_pe(std::span<const std::uint8_t> data) {
    Le f(data);
    Report r;
    r.format = Format::PE;
    r.file_size = data.size();
    r.file_entropy = entropy(data);
    r.hardening.relro = Tri::NotApplicable;
    r.hardening.fortify = Tri::NotApplicable;

    const std::uint64_t pe = f.u(0x3c, 4);
    if (pe > data.size() || f.u(pe, 4) != 0x00004550) throw ParseError("missing PE signature");
    const std::uint64_t coff = pe + 4;
    std::uint64_t machine = f.u(coff, 2);
    std::uint64_t nsections = f.u(coff + 2, 2);
    std::uint64_t opt_size = f.u(coff + 16, 2);
    std::uint64_t characteristics = f.u(coff + 18, 2);
    if (nsections > 96) throw ParseError("implausible section count");

    static const std::map<std::uint64_t, std::string> machines = {{0x14c, "x86"}, {0x8664, "x86-64"}, {0xaa64, "ARM64"}, {0x1c4, "ARM"}};
    auto m = machines.find(machine);
    r.arch = m == machines.end() ? "machine 0x" + std::to_string(machine) : m->second;
    r.kind = (characteristics & 0x2000) ? "DLL" : "executable";

    const std::uint64_t opt = coff + 20;
    std::uint64_t magic = f.u(opt, 2);
    if (magic != 0x10b && magic != 0x20b) throw ParseError("unknown optional header magic");
    bool plus = magic == 0x20b;
    r.bits = plus ? 64 : 32;
    r.entry = f.u(opt + 16, 4);
    std::uint64_t dllchar = f.u(opt + (plus ? 70 : 70), 2);
    std::uint64_t ndirs = f.u(opt + (plus ? 108 : 92), 4);
    std::uint64_t dirs = opt + (plus ? 112 : 96);

    Hardening& h = r.hardening;
    h.pie = (dllchar & DLLCHAR_DYNAMIC_BASE) ? ((plus && !(dllchar & DLLCHAR_HIGH_ENTROPY_VA)) ? Tri::Partial : Tri::Yes) : Tri::No;
    h.nx = (dllchar & DLLCHAR_NX_COMPAT) ? Tri::Yes : Tri::No;
    h.cfg = (dllchar & DLLCHAR_GUARD_CF) ? Tri::Yes : Tri::No;

    // --- sections -------------------------------------------------------------------
    std::vector<RawSection> secs;
    std::uint64_t sh = opt + opt_size;
    for (std::uint64_t i = 0; i < nsections; ++i) {
        std::uint64_t o = sh + i * 40;
        RawSection s;
        s.name = f.cstr(o, 8);
        s.vsize = static_cast<std::uint32_t>(f.u(o + 8, 4));
        s.vaddr = static_cast<std::uint32_t>(f.u(o + 12, 4));
        s.raw_size = static_cast<std::uint32_t>(f.u(o + 16, 4));
        s.raw_off = static_cast<std::uint32_t>(f.u(o + 20, 4));
        s.chars = static_cast<std::uint32_t>(f.u(o + 36, 4));
        secs.push_back(s);

        Section out;
        out.name = s.name;
        out.offset = s.raw_off;
        out.size = s.raw_size;
        out.vaddr = s.vaddr;
        out.readable = s.chars & SCN_MEM_READ;
        out.writable = s.chars & SCN_MEM_WRITE;
        out.executable = s.chars & SCN_MEM_EXECUTE;
        out.entropy = entropy(f.slice(s.raw_off, s.raw_size));
        if (out.writable && out.executable) h.wx_segment = true;
        r.sections.push_back(out);
    }

    auto rva_to_off = [&](std::uint64_t rva) -> std::uint64_t {
        for (const auto& s : secs) {
            std::uint64_t span = std::max(s.vsize, s.raw_size);
            if (rva >= s.vaddr && rva < s.vaddr + span) return rva - s.vaddr + s.raw_off;
        }
        throw ParseError("RVA outside of every section");
    };

    // --- imports (data directory 1) ---------------------------------------------------
    if (ndirs > 1) {
        std::uint64_t imp_rva = f.u(dirs + 8, 4);
        if (imp_rva) {
            std::uint64_t desc = rva_to_off(imp_rva);
            for (int n = 0; n < 512; ++n, desc += 20) {
                std::uint64_t ilt = f.u(desc, 4), name_rva = f.u(desc + 12, 4), iat = f.u(desc + 16, 4);
                if (!ilt && !name_rva && !iat) break;
                r.libraries.push_back(f.cstr(rva_to_off(name_rva), 256));
                std::uint64_t thunk = rva_to_off(ilt ? ilt : iat);
                const unsigned tsize = plus ? 8 : 4;
                const std::uint64_t ordinal_flag = plus ? (1ull << 63) : (1ull << 31);
                for (int k = 0; k < 4096; ++k, thunk += tsize) {
                    std::uint64_t v = f.u(thunk, tsize);
                    if (!v) break;
                    if (v & ordinal_flag) continue;  // imported by ordinal: no name
                    r.imports.push_back(f.cstr(rva_to_off(v & 0x7fffffff) + 2, 256));  // skip the hint
                }
            }
        }
    }
    // /GS: the load configuration directory (10) has a security cookie pointer
    if (ndirs > 10) {
        std::uint64_t lc_rva = f.u(dirs + 10 * 8, 4);
        if (lc_rva) {
            std::uint64_t lc = rva_to_off(lc_rva);
            std::uint64_t cookie = plus ? f.u(lc + 88, 8) : f.u(lc + 60, 4);
            h.canary = cookie ? Tri::Yes : Tri::No;
        }
    }
    std::sort(r.imports.begin(), r.imports.end());
    r.imports.erase(std::unique(r.imports.begin(), r.imports.end()), r.imports.end());

    assess(r);
    return r;
}

}  // namespace bs
