// ELF32/ELF64, little and big endian. Reference: System V ABI, "ELF-64 Object File Format".
#include <algorithm>
#include <cstring>
#include <map>

#include "bs/binary.hpp"

namespace bs {
namespace {

constexpr std::uint32_t PT_LOAD = 1, PT_DYNAMIC = 2, PT_INTERP = 3, PT_GNU_STACK = 0x6474e551, PT_GNU_RELRO = 0x6474e552;
constexpr std::uint32_t PF_X = 1, PF_W = 2, PF_R = 4;
constexpr std::uint32_t SHT_SYMTAB = 2, SHT_DYNSYM = 11, SHT_NOBITS = 8;
constexpr std::uint64_t SHF_WRITE = 1, SHF_ALLOC = 2, SHF_EXECINSTR = 4;
constexpr std::int64_t DT_NULL = 0, DT_NEEDED = 1, DT_STRTAB = 5, DT_RPATH = 15, DT_BIND_NOW = 24, DT_RUNPATH = 29,
                       DT_FLAGS = 30, DT_FLAGS_1 = 0x6ffffffb;
constexpr std::uint64_t DF_BIND_NOW = 8, DF_1_NOW = 1, DF_1_PIE = 0x08000000;

class Elf {
public:
    explicit Elf(std::span<const std::uint8_t> d) : d_(d) {
        if (d.size() < 16) throw ParseError("truncated ELF identification");
        if (d[4] != 1 && d[4] != 2) throw ParseError("bad ELF class");
        if (d[5] != 1 && d[5] != 2) throw ParseError("bad ELF data encoding");
        is64_ = d[4] == 2;
        le_ = d[5] == 1;
    }

    bool is64() const { return is64_; }
    bool le() const { return le_; }

    std::uint64_t u(std::uint64_t off, unsigned n) const {
        if (off > d_.size() || d_.size() - off < n) throw ParseError("read past end of file at offset " + std::to_string(off));
        std::uint64_t v = 0;
        for (unsigned i = 0; i < n; ++i) {
            std::uint64_t b = d_[off + i];
            v |= le_ ? b << (8 * i) : b << (8 * (n - 1 - i));
        }
        return v;
    }
    std::uint64_t word(std::uint64_t off) const { return u(off, is64_ ? 8 : 4); }

    std::string cstr(std::uint64_t off, std::size_t max = 4096) const {
        std::string s;
        for (std::uint64_t i = off; i < d_.size() && s.size() < max; ++i) {
            if (!d_[i]) return s;
            s.push_back(static_cast<char>(d_[i]));
        }
        return s;
    }

    std::span<const std::uint8_t> slice(std::uint64_t off, std::uint64_t size) const {
        if (off > d_.size()) return {};
        return d_.subspan(off, std::min<std::uint64_t>(size, d_.size() - off));
    }

    std::size_t size() const { return d_.size(); }

private:
    std::span<const std::uint8_t> d_;
    bool is64_ = true, le_ = true;
};

std::string machine_name(std::uint64_t m) {
    static const std::map<std::uint64_t, std::string> names = {
        {3, "x86"}, {8, "MIPS"}, {20, "PowerPC"}, {21, "PowerPC64"}, {40, "ARM"}, {62, "x86-64"},
        {183, "AArch64"}, {243, "RISC-V"}, {258, "LoongArch"}};
    auto it = names.find(m);
    return it == names.end() ? "machine " + std::to_string(m) : it->second;
}

struct Seg { std::uint32_t type, flags; std::uint64_t offset, vaddr, filesz; };

}  // namespace

Report analyze_elf(std::span<const std::uint8_t> data) {
    Elf e(data);
    Report r;
    r.format = Format::ELF;
    r.bits = e.is64() ? 64 : 32;
    r.little_endian = e.le();
    r.file_size = data.size();
    r.file_entropy = entropy(data);

    std::uint64_t type = e.u(16, 2);
    r.arch = machine_name(e.u(18, 2));
    r.entry = e.word(24);
    const std::uint64_t phoff = e.is64() ? e.u(32, 8) : e.u(28, 4);
    const std::uint64_t shoff = e.is64() ? e.u(40, 8) : e.u(32, 4);
    const unsigned base = e.is64() ? 54 : 42;
    const std::uint64_t phentsize = e.u(base, 2), phnum = e.u(base + 2, 2);
    const std::uint64_t shentsize = e.u(base + 4, 2), shnum = e.u(base + 6, 2), shstrndx = e.u(base + 8, 2);

    if (phnum && phentsize < (e.is64() ? 56u : 32u)) throw ParseError("bad program header size");
    if (shnum && shentsize < (e.is64() ? 64u : 40u)) throw ParseError("bad section header size");
    if (phnum > 4096 || shnum > 65280) throw ParseError("implausible header count");

    // --- program headers (segments) -------------------------------------------------
    std::vector<Seg> segs;
    for (std::uint64_t i = 0; i < phnum; ++i) {
        std::uint64_t o = phoff + i * phentsize;
        Seg s{};
        s.type = static_cast<std::uint32_t>(e.u(o, 4));
        if (e.is64()) {
            s.flags = static_cast<std::uint32_t>(e.u(o + 4, 4));
            s.offset = e.u(o + 8, 8);
            s.vaddr = e.u(o + 16, 8);
            s.filesz = e.u(o + 32, 8);
        } else {
            s.offset = e.u(o + 4, 4);
            s.vaddr = e.u(o + 8, 4);
            s.filesz = e.u(o + 16, 4);
            s.flags = static_cast<std::uint32_t>(e.u(o + 24, 4));
        }
        segs.push_back(s);
    }

    Hardening& h = r.hardening;
    bool has_stack_hdr = false, has_interp = false;
    const Seg* dynamic = nullptr;
    for (const auto& s : segs) {
        if (s.type == PT_GNU_STACK) { has_stack_hdr = true; h.nx = (s.flags & PF_X) ? Tri::No : Tri::Yes; }
        if (s.type == PT_GNU_RELRO) h.relro = Tri::Partial;
        if (s.type == PT_INTERP) { has_interp = true; r.interpreter = e.cstr(s.offset, 256); }
        if (s.type == PT_DYNAMIC) dynamic = &s;
        if (s.type == PT_LOAD && (s.flags & PF_W) && (s.flags & PF_X)) h.wx_segment = true;
    }
    if (!has_stack_hdr && !segs.empty()) h.nx = Tri::No;  // no GNU_STACK header: the stack is executable by default

    // --- dynamic section --------------------------------------------------------------
    std::uint64_t strtab_vaddr = 0;
    std::vector<std::uint64_t> needed_offsets;
    bool pie_flag = false;
    if (dynamic) {
        const unsigned ent = e.is64() ? 16 : 8;
        for (std::uint64_t o = dynamic->offset; o + ent <= dynamic->offset + dynamic->filesz && o + ent <= e.size(); o += ent) {
            auto tag = static_cast<std::int64_t>(e.word(o));
            std::uint64_t val = e.word(o + ent / 2);
            if (tag == DT_NULL) break;
            if (tag == DT_NEEDED) needed_offsets.push_back(val);
            else if (tag == DT_STRTAB) strtab_vaddr = val;
            else if (tag == DT_RPATH || tag == DT_RUNPATH) h.rpath = true;
            else if (tag == DT_BIND_NOW) { if (h.relro == Tri::Partial) h.relro = Tri::Yes; }
            else if (tag == DT_FLAGS && (val & DF_BIND_NOW)) { if (h.relro == Tri::Partial) h.relro = Tri::Yes; }
            else if (tag == DT_FLAGS_1) {
                if ((val & DF_1_NOW) && h.relro == Tri::Partial) h.relro = Tri::Yes;
                if (val & DF_1_PIE) pie_flag = true;
            }
        }
        // DT_STRTAB holds a virtual address: map it to a file offset through the PT_LOAD segments
        for (const auto& s : segs) {
            if (s.type == PT_LOAD && strtab_vaddr >= s.vaddr && strtab_vaddr < s.vaddr + s.filesz) {
                std::uint64_t strtab = strtab_vaddr - s.vaddr + s.offset;
                for (auto off : needed_offsets) r.libraries.push_back(e.cstr(strtab + off, 256));
                break;
            }
        }
    }

    if (type == 1) r.kind = "relocatable object";
    else if (type == 2) r.kind = "executable";
    else if (type == 3) r.kind = (has_interp || pie_flag) ? "executable (PIE)" : "shared library";
    else if (type == 4) r.kind = "core dump";
    else r.kind = "type " + std::to_string(type);
    h.pie = type == 3 ? Tri::Yes : (type == 2 ? Tri::No : Tri::NotApplicable);

    // --- section headers ----------------------------------------------------------------
    struct RawSec { std::uint32_t name, type; std::uint64_t flags, addr, offset, size, link, entsize; };
    std::vector<RawSec> raw;
    for (std::uint64_t i = 0; i < shnum; ++i) {
        std::uint64_t o = shoff + i * shentsize;
        RawSec s{};
        s.name = static_cast<std::uint32_t>(e.u(o, 4));
        s.type = static_cast<std::uint32_t>(e.u(o + 4, 4));
        if (e.is64()) {
            s.flags = e.u(o + 8, 8); s.addr = e.u(o + 16, 8); s.offset = e.u(o + 24, 8);
            s.size = e.u(o + 32, 8); s.link = e.u(o + 40, 4); s.entsize = e.u(o + 56, 8);
        } else {
            s.flags = e.u(o + 8, 4); s.addr = e.u(o + 12, 4); s.offset = e.u(o + 16, 4);
            s.size = e.u(o + 20, 4); s.link = e.u(o + 24, 4); s.entsize = e.u(o + 36, 4);
        }
        raw.push_back(s);
    }
    std::uint64_t shstr = shstrndx < raw.size() ? raw[shstrndx].offset : 0;
    bool has_symtab = false;
    for (const auto& s : raw) {
        if (s.type == SHT_SYMTAB) has_symtab = true;
        if (!(s.flags & SHF_ALLOC) && s.type != SHT_SYMTAB) continue;
        Section sec;
        sec.name = shstr ? e.cstr(shstr + s.name, 64) : "";
        sec.offset = s.offset;
        sec.size = s.size;
        sec.vaddr = s.addr;
        sec.readable = (s.flags & SHF_ALLOC) != 0;
        sec.writable = (s.flags & SHF_WRITE) != 0;
        sec.executable = (s.flags & SHF_EXECINSTR) != 0;
        if (s.type != SHT_NOBITS) sec.entropy = entropy(e.slice(s.offset, s.size));
        if (!sec.name.empty()) r.sections.push_back(sec);
    }
    h.stripped = !has_symtab;

    // imported functions: undefined symbols in .dynsym
    for (const auto& s : raw) {
        if (s.type != SHT_DYNSYM || s.link >= raw.size()) continue;
        const std::uint64_t strtab = raw[s.link].offset;
        const std::uint64_t ent = s.entsize ? s.entsize : (e.is64() ? 24 : 16);
        for (std::uint64_t o = s.offset + ent; o + ent <= s.offset + s.size && o + ent <= e.size(); o += ent) {
            std::uint32_t name = static_cast<std::uint32_t>(e.u(o, 4));
            std::uint64_t shndx = e.is64() ? e.u(o + 6, 2) : e.u(o + 14, 2);
            if (shndx != 0 || !name) continue;  // defined symbol, not an import
            std::string n = e.cstr(strtab + name, 256);
            if (auto at = n.find('@'); at != std::string::npos) n.resize(at);
            r.imports.push_back(n);
        }
    }
    std::sort(r.imports.begin(), r.imports.end());
    r.imports.erase(std::unique(r.imports.begin(), r.imports.end()), r.imports.end());

    auto has_import = [&](const std::string& n) { return std::binary_search(r.imports.begin(), r.imports.end(), n); };
    h.canary = has_import("__stack_chk_fail") ? Tri::Yes : Tri::No;
    h.fortify = std::any_of(r.imports.begin(), r.imports.end(), [](const std::string& n) {
        return n.size() > 6 && n.rfind("__", 0) == 0 && n.compare(n.size() - 4, 4, "_chk") == 0 && n != "__stack_chk_fail";
    }) ? Tri::Yes : Tri::No;

    assess(r);
    return r;
}

}  // namespace bs
