# 🔬 binscope

**Security triage for ELF and PE binaries, in C++20 with no dependencies.**
Point it at an executable and get the exploit mitigations it was built with, its sections and their entropy,
the libraries and functions it imports, and a risk score that explains itself.

![C++20](https://img.shields.io/badge/C%2B%2B-20-00599C?logo=cplusplus&logoColor=white)
![CI](https://github.com/aitanibadova-commits/binscope/actions/workflows/ci.yml/badge.svg)
![Formats](https://img.shields.io/badge/formats-ELF32%2F64%20%C2%B7%20PE32%2F32%2B-informational)
![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)

```text
$ binscope ./vuln
./vuln
  ELF 64-bit x86-64, executable, little endian, entry 0x4010b0, 12568 bytes, entropy 1.75
  interpreter: /lib64/ld-linux-x86-64.so.2

  Hardening
      no     PIE
      no     NX stack
      no     RELRO
      no     stack canary
      no     FORTIFY_SOURCE
      no     RPATH / RUNPATH
      no     symbols stripped

  Sections               size      entropy  flags
    .text                      294    5.20    r-x
    .data                       16    0.00    rw-
    ...
  Libraries: libc.so.6
  Imports: 4 functions (--imports to list)

  Risk score:  33/100
    +15  executable stack (no NX)
    +8   not position independent (no PIE): fixed load address
    +5   no RELRO: GOT is writable
    +5   no stack canary
```

A well-built system binary for comparison: `binscope /usr/bin/ls` → PIE, NX, full RELRO, canary, FORTIFY, **risk 0/100**.

## What it checks

### Exploit mitigations

| | ELF (Linux) | PE (Windows) |
|---|---|---|
| Address randomization | **PIE** (`ET_DYN` + interpreter / `DF_1_PIE`) | **ASLR** (`DYNAMIC_BASE`, partial without `HIGH_ENTROPY_VA` on 64-bit) |
| Non-executable memory | **NX** (`PT_GNU_STACK` without `X`; missing header = executable stack) | **DEP** (`NX_COMPAT`) |
| GOT protection | **RELRO**: partial (`PT_GNU_RELRO`) or full (+ `BIND_NOW`) | — |
| Stack smashing | **canary** (`__stack_chk_fail` imported) | **/GS** (security cookie in the load config) |
| Buffer overflow checks | **FORTIFY_SOURCE** (`__*_chk` functions) | — |
| Control flow | — | **CFG** (`GUARD_CF`) |
| Library hijacking | **RPATH / RUNPATH** present | — |

### Heuristics → risk score (0–100)

- segments or sections that are both **writable and executable** (W^X violation)
- **high-entropy executable sections** (> 7.2 bits/byte): compressed or encrypted code
- **packer section names**: UPX, ASPack, MPRESS, Themida, VMProtect…
- **suspicious import combinations**: process injection (`VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread`),
  keylogging hooks, anti-debugging, persistence, runtime code loading, process execution, networking
- **very few imports**: typical of packed or hand-crafted binaries
- missing mitigations on programs

Every point of the score is listed with its reason, so the number is never a black box.

## Build & use

```bash
git clone https://github.com/aitanibadova-commits/binscope && cd binscope
cmake -S . -B build && cmake --build build -j
./build/binscope /usr/bin/* --json | jq -s 'map(select(.hardening.nx=="no")) | .[].file'
```

```text
binscope [--json] [--imports] [--fail-above N] <binary>...
  --imports        list every imported function
  --fail-above N   exit 1 if any file scores above N
```

### Use it in CI to keep your own builds hardened

```yaml
- run: binscope build/myserver --fail-above 9
```

The build fails as soon as someone drops `-fstack-protector-strong` or links with an executable stack.

## Parsing untrusted binaries safely

Malware authors corrupt headers on purpose to crash analysis tools. binscope:

- reads every field through a bounds-checked accessor that throws instead of reading past the file;
- sanity-checks header sizes and counts (`e_phentsize`, `e_shnum`, number of PE sections) before using them;
- maps PE RVAs to file offsets through the section table and rejects addresses outside every section;
- caps loops over imports and dynamic entries.

The tests corrupt random header bytes of real binaries thousands of times, and run under
**AddressSanitizer + UBSan** in CI.

## How it works

```mermaid
flowchart LR
    F[file] --> D{magic}
    D -->|7F 45 4C 46| E[ELF parser<br/>32/64-bit, LE/BE]
    D -->|MZ … PE\0\0| P[PE parser<br/>PE32 / PE32+]
    E --> E1[program headers<br/>GNU_STACK, RELRO, INTERP, W+X]
    E --> E2[dynamic section<br/>NEEDED, BIND_NOW, RPATH]
    E --> E3[section headers + .dynsym<br/>entropy, imports]
    P --> P1[DllCharacteristics<br/>ASLR, DEP, CFG]
    P --> P2[section table<br/>entropy, RWX, packer names]
    P --> P3[import directory<br/>DLLs, functions]
    P --> P4[load config<br/>/GS cookie]
    E1 & E2 & E3 & P1 & P2 & P3 & P4 --> A[assess&#40;&#41;<br/>findings + risk score]
    A --> O[text / JSON]
```

```
include/bs/binary.hpp   report model, public API
src/elf.cpp             ELF parser
src/pe.cpp              PE parser
src/common.cpp          entropy, heuristics, risk score
src/main.cpp            command line
tests/                  9 tests: real binaries compiled with and without
                        hardening flags, PE images built in memory, fuzzing
```

The tests compile the same C program with and without `-fPIE -pie -fstack-protector-strong -D_FORTIFY_SOURCE=2
-Wl,-z,relro,-z,now` and check that every flag is detected, and build PE images byte by byte (sections, import
table) to test the Windows side on Linux.

## Roadmap

- [ ] Mach-O (macOS)
- [ ] PE: Authenticode signature presence, resources, TLS callbacks
- [ ] ELF: detect `-fcf-protection` (CET) from `.note.gnu.property`

## License

MIT
