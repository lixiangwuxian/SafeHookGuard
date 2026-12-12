#include "patcher.hpp"

#include <algorithm>
#include <chrono>
#include <cinttypes>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <errno.h>
#include <limits>
#include <mutex>

#if defined(__linux__) || defined(__ANDROID__)
#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <link.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#endif

#if defined(__ANDROID__)
#include <android/log.h>
#define SHG_LOGI(...) __android_log_print(ANDROID_LOG_INFO, "SafeHookGuard", __VA_ARGS__)
#define SHG_LOGW(...) __android_log_print(ANDROID_LOG_WARN, "SafeHookGuard", __VA_ARGS__)
#define SHG_LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "SafeHookGuard", __VA_ARGS__)
#else
#define SHG_LOGI(fmt, ...) std::fprintf(stderr, "[SafeHookGuard][I] " fmt "\n" __VA_OPT__(, ) __VA_ARGS__)
#define SHG_LOGW(fmt, ...) std::fprintf(stderr, "[SafeHookGuard][W] " fmt "\n" __VA_OPT__(, ) __VA_ARGS__)
#define SHG_LOGE(fmt, ...) std::fprintf(stderr, "[SafeHookGuard][E] " fmt "\n" __VA_OPT__(, ) __VA_ARGS__)
#endif

namespace SafeHookGuard {

namespace {

// ARM64 instruction encodings used by And64InlineHook:
//   1. `sbfx wD, wN, #3, #21`           -> 0x13035C00 | (Rn << 5) | Rd
//   2. Context anchors before `sbfx`:
//      - `mov wD, #7`                   -> 0x528000E0 | Rd
//      - `mov wD, #0x00ffffff`          -> 0x12BFE000 | Rd
//      - `mov wD, #0x10000000`          -> 0x52A20000 | Rd
//   3. Low-2-bit alignment / insertion:
//      - `and wD, wN, #0xfffffffc`      -> 0x121E7400 | (Rn << 5) | Rd
//      - `and xD, xN, #0xfffffffc`      -> 0x927E7400 | (Rn << 5) | Rd
//      - `bfxil wD, wN, #29, #2`        -> 0x331D7800 | (Rn << 5) | Rd
//      - `bfxil xD, xN, #29, #2`        -> 0xB35D7800 | (Rn << 5) | Rd
//   4. Sign-extension & target add / cmp:
//      - `sxtw xD, wN`                  -> 0x93407C00 | (Rn << 5) | Rd
//      - `add xD, xN, xM` (unshifted)   -> 0x8B000000 (mask 0xFFE0FC00)
//      - `add/adds xD, xN, wM, sxtw`    -> 0x8B20C000 (mask 0xDFE0E000)
//      - `cmp xN, xM` (unshifted)       -> 0xEB00001F (mask 0xFFE0FC1F)
constexpr uint32_t kRegPairMask = 0xFFFFFC00u;
constexpr uint32_t kSbfxImm3Width21 = 0x13035C00u;

constexpr uint32_t kMovRegMask = 0xFFFFFFE0u;
constexpr uint32_t kMovW7 = 0x528000E0u;
constexpr uint32_t kMovW00FFFFFF = 0x12BFE000u;
constexpr uint32_t kMovW10000000 = 0x52A20000u;

constexpr uint32_t kAndWAlign4 = 0x121E7400u;
constexpr uint32_t kAndXAlign4 = 0x927E7400u;
constexpr uint32_t kBfxilW29_2 = 0x331D7800u;
constexpr uint32_t kBfxilX29_2 = 0xB35D7800u;
constexpr uint32_t kSxtwOp = 0x93407C00u;

constexpr uint32_t kAddShifted64Mask = 0xFFE0FC00u;
constexpr uint32_t kAddShifted64Op = 0x8B000000u;
constexpr uint32_t kAddOrAddsSxtwMask = 0xDFE0E000u;
constexpr uint32_t kAddOrAddsSxtwOp = 0x8B20C000u;
constexpr uint32_t kCmpShifted64Mask = 0xFFE0FC1Fu;
constexpr uint32_t kCmpShifted64Op = 0xEB00001Fu;

#if defined(__aarch64__) && (defined(__linux__) || defined(__ANDROID__))
#ifndef PROT_BTI
constexpr int kProtBti = 0x10;
#else
constexpr int kProtBti = PROT_BTI;
#endif
#ifndef PROT_MTE
constexpr int kProtMte = 0x20;
#else
constexpr int kProtMte = PROT_MTE;
#endif
#endif

constexpr uint32_t GprBit(uint8_t reg) noexcept {
    return (reg < 31u) ? (uint32_t{1} << reg) : 0u;
}

template <unsigned Bits>
constexpr int64_t SignExtend(uint32_t value) noexcept {
    static_assert(Bits >= 2u && Bits <= 31u);
    constexpr uint32_t mask = (uint32_t{1} << Bits) - 1u;
    constexpr uint32_t sign_bit = uint32_t{1} << (Bits - 1u);
    const uint32_t masked = value & mask;
    if ((masked & sign_bit) != 0u) {
        return static_cast<int64_t>(masked) - (int64_t{1} << Bits);
    }
    return static_cast<int64_t>(masked);
}

constexpr bool IsConditionalBranch(uint32_t insn) noexcept {
    if ((insn & 0xFF000010u) == 0x54000000u) {
        return (insn & 0xFu) < 0xEu;
    }
    return ((insn & 0x7E000000u) == 0x34000000u) ||  // CBZ / CBNZ
           ((insn & 0x7E000000u) == 0x36000000u);    // TBZ / TBNZ
}

constexpr bool IsUnconditionalControlFlow(uint32_t insn) noexcept {
    if ((insn & 0xFF000000u) == 0x54000000u) {
        return ((insn & 0x10u) != 0u) || ((insn & 0xFu) >= 0xEu);
    }
    return ((insn & 0x7C000000u) == 0x14000000u) ||  // B / BL
           ((insn & 0xFE000000u) == 0xD6000000u) ||  // BR / BLR / RET / ERET / PAC branches
           ((insn & 0xFF000000u) == 0xD4000000u) ||  // SVC / HVC / SMC / BRK / HLT
           ((insn & 0xFFFF0000u) == 0x00000000u);    // UDF
}

constexpr bool IsControlFlowInsn(uint32_t insn) noexcept {
    return IsConditionalBranch(insn) || IsUnconditionalControlFlow(insn);
}

constexpr bool TryDecodeDirectBranchWordDelta(uint32_t insn, int64_t& out_word_delta) noexcept {
    if ((insn & 0x7C000000u) == 0x14000000u) {
        out_word_delta = SignExtend<26>(insn & 0x03FFFFFFu);
        return true;
    }
    if ((insn & 0xFF000000u) == 0x54000000u) {
        out_word_delta = SignExtend<19>((insn >> 5) & 0x7FFFFu);
        return true;
    }
    if ((insn & 0x7E000000u) == 0x34000000u) {
        out_word_delta = SignExtend<19>((insn >> 5) & 0x7FFFFu);
        return true;
    }
    if ((insn & 0x7E000000u) == 0x36000000u) {
        out_word_delta = SignExtend<14>((insn >> 5) & 0x3FFFu);
        return true;
    }
    return false;
}

/// Returns true if any PC-relative direct branch across the module targets a virtual address
/// strictly inside `(range_start_vaddr_excl, range_end_vaddr_incl]`.
bool HasExternalBranchIntoVaddrRange(const CodeSectionView* sections,
                                     size_t section_count,
                                     uint64_t range_start_vaddr_excl,
                                     uint64_t range_end_vaddr_incl) noexcept {
    for (size_t s = 0u; s < section_count; ++s) {
        const CodeSectionView& sec = sections[s];
        if (sec.words == nullptr || sec.word_count == 0u) {
            continue;
        }
        for (size_t idx = 0u; idx < sec.word_count; ++idx) {
            int64_t word_delta = 0;
            if (!TryDecodeDirectBranchWordDelta(sec.words[idx], word_delta)) {
                continue;
            }
            const uint64_t offset_bytes = static_cast<uint64_t>(idx) * 4u;
            if (sec.vaddr > UINT64_MAX - offset_bytes) {
                continue;
            }
            const uint64_t pc = sec.vaddr + offset_bytes;
            const int64_t byte_delta = word_delta * 4;
            uint64_t target = 0u;
            if (byte_delta >= 0) {
                const uint64_t udelta = static_cast<uint64_t>(byte_delta);
                if (pc > UINT64_MAX - udelta) {
                    continue;
                }
                target = pc + udelta;
            } else {
                const uint64_t udelta = static_cast<uint64_t>(-byte_delta);
                if (pc < udelta) {
                    continue;
                }
                target = pc - udelta;
            }
            if (target > range_start_vaddr_excl && target <= range_end_vaddr_incl) {
                return true;
            }
        }
    }
    return false;
}

/// Conservative GPR-write decoder for standard non-branch AArch64 instructions that appear in
/// Clang-compiled `And64InlineHook` basic blocks (data-processing, loads/stores, hints).
/// Returns false on control-flow, traps, or unrecognized opcodes so callers abort safely.
constexpr bool TryGetWrittenGprMask(uint32_t insn, uint32_t& out_mask) noexcept {
    out_mask = 0u;
    if (IsControlFlowInsn(insn)) {
        return false;
    }

    // Hints (`NOP`, `BTI`, etc.): no GPR writes.
    if ((insn & 0xFFFFF01Fu) == 0xD503201Fu) {
        return true;
    }

    const uint8_t op0 = static_cast<uint8_t>((insn >> 25) & 0xFu);
    const uint8_t rd = static_cast<uint8_t>(insn & 0x1Fu);

    // Data Processing — Immediate (`ADR/ADRP`, `ADD/SUB`, `AND/ORR/EOR`, `MOVZ/MOVN/MOVK`,
    // `SBFM/BFM/UBFM`, `EXTR`).
    if ((op0 & 0xEu) == 0x8u) {
        const uint8_t op1 = static_cast<uint8_t>((insn >> 23) & 0x7u);
        if (op1 == 3u) {
            return false;
        }
        out_mask = GprBit(rd);
        return true;
    }

    // Data Processing — Register (`ADD/SUB`, `AND/ORR/EOR`, `ADC/SBC`, `CCMN/CCMP`,
    // `CSEL/CSINC/CSINV/CSNEG`, `MADD/MSUB/DIV/SHIFT/...`).
    if ((op0 & 0x7u) == 0x5u) {
        // `CCMN` / `CCMP` write only NZCV flags (bits [4:0] hold `nzcv`, not `Rd`).
        if ((insn & 0x1FE00C10u) == 0x1A400000u) {
            out_mask = 0u;
            return true;
        }
        out_mask = GprBit(rd);
        return true;
    }

    // Loads and Stores:
    if ((op0 & 0x5u) == 0x4u) {
        // Load/Store Register Pair (`LDP` / `STP`, offset / pre-index / post-index / non-temporal).
        if ((insn & 0x3A000000u) == 0x28000000u) {
            const bool is_simd = (insn & (uint32_t{1} << 26)) != 0u;
            const bool is_load = (insn & (uint32_t{1} << 22)) != 0u;
            const uint8_t mode = static_cast<uint8_t>((insn >> 23) & 0x3u);
            const bool is_writeback = (mode == 1u || mode == 3u);
            const uint8_t rn = static_cast<uint8_t>((insn >> 5) & 0x1Fu);
            const uint8_t rt2 = static_cast<uint8_t>((insn >> 10) & 0x1Fu);
            if (!is_simd && is_load) {
                out_mask |= GprBit(rd) | GprBit(rt2);
            }
            if (is_writeback) {
                out_mask |= GprBit(rn);
            }
            return true;
        }
        // Load/Store Register (unsigned offset, unscaled/pre/post-index, register offset).
        const bool is_uimm = (insn & 0x3B000000u) == 0x39000000u;
        const bool is_unscaled_or_idx = (insn & 0x3B200000u) == 0x38000000u;
        const bool is_regoff = (insn & 0x3B200C00u) == 0x38200800u;
        if (is_uimm || is_unscaled_or_idx || is_regoff) {
            const bool is_simd = (insn & (uint32_t{1} << 26)) != 0u;
            const uint8_t size = static_cast<uint8_t>((insn >> 30) & 0x3u);
            const uint8_t opc = static_cast<uint8_t>((insn >> 22) & 0x3u);
            const bool is_prefetch = (!is_simd && size == 3u && opc == 2u);
            const bool is_load = is_simd ? ((opc & 1u) != 0u) : (opc != 0u && !is_prefetch);
            const uint8_t idx_mode = static_cast<uint8_t>((insn >> 10) & 0x3u);
            const bool is_writeback = is_unscaled_or_idx && (idx_mode == 1u || idx_mode == 3u);
            const uint8_t rn = static_cast<uint8_t>((insn >> 5) & 0x1Fu);
            if (!is_simd && is_load) {
                out_mask |= GprBit(rd);
            }
            if (is_writeback) {
                out_mask |= GprBit(rn);
            }
            return true;
        }
        // Load Register (literal).
        if ((insn & 0x3B000000u) == 0x18000000u) {
            const bool is_simd = (insn & (uint32_t{1} << 26)) != 0u;
            out_mask = is_simd ? 0u : GprBit(rd);
            return true;
        }
        return false;
    }

    return false;
}

constexpr bool IsSxtwSelf(uint32_t insn, uint8_t reg) noexcept {
    return (insn & kRegPairMask) == kSxtwOp &&
           (insn & 0x1Fu) == reg &&
           ((insn >> 5) & 0x1Fu) == reg;
}

constexpr bool IsAlreadyFixedAddSxtw(uint32_t insn, uint8_t offset_reg) noexcept {
    return (insn & kAddOrAddsSxtwMask) == kAddOrAddsSxtwOp &&
           ((insn >> 16) & 0x1Fu) == offset_reg;
}

/// Confirms a same-block `cmp xA, xB` (unshifted 64-bit `SUBS XZR, xA, xB`) consuming `add_rd`
/// within 4 instructions after `add_idx`, matching `And64InlineHook`'s bounds check
/// (`target >= current && target < end`).
bool FindSameBlockCmp(const uint32_t* words,
                      size_t word_count,
                      size_t add_idx,
                      uint8_t add_rd,
                      size_t& out_cmp_idx) noexcept {
    const size_t limit = std::min<size_t>(add_idx + 5u, word_count);
    for (size_t idx = add_idx + 1u; idx < limit; ++idx) {
        const uint32_t w = words[idx];
        if ((w & kCmpShifted64Mask) == kCmpShifted64Op) {
            const uint8_t rn = static_cast<uint8_t>((w >> 5) & 0x1Fu);
            const uint8_t rm = static_cast<uint8_t>((w >> 16) & 0x1Fu);
            if (rn < 31u && rm < 31u && rn != rm && (rn == add_rd || rm == add_rd)) {
                out_cmp_idx = idx;
                return true;
            }
        }
        uint32_t wmask = 0u;
        if (!TryGetWrittenGprMask(w, wmask)) {
            return false;
        }
        if ((wmask & GprBit(add_rd)) != 0u) {
            return false;
        }
    }
    return false;
}

void RecordPatchSite(PatchScanResult& result, const PatchSite& site) noexcept {
    if (result.overflowed) {
        return;
    }
    for (size_t i = 0u; i < result.count; ++i) {
        if (result.sites[i].vaddr == site.vaddr) {
            if (result.sites[i].new_insn != site.new_insn) {
                result.had_conflict = true;
            }
            return;
        }
    }
    if (result.count >= PatchScanResult::kMaxSitesPerSegment) {
        result.overflowed = true;
        result.count = 0u;
        return;
    }
    result.sites[result.count++] = site;
}

// -----------------------------------------------------------------------------
// Path & string utilities
// -----------------------------------------------------------------------------

bool StartsWith(const char* str, const char* prefix) noexcept {
    if (str == nullptr || prefix == nullptr) {
        return false;
    }
    while (*prefix != '\0') {
        if (*str++ != *prefix++) {
            return false;
        }
    }
    return true;
}

bool EndsWith(const char* str, const char* suffix) noexcept {
    if (str == nullptr || suffix == nullptr) {
        return false;
    }
    const size_t slen = std::strlen(str);
    const size_t xlen = std::strlen(suffix);
    if (slen < xlen) {
        return false;
    }
    return std::memcmp(str + (slen - xlen), suffix, xlen) == 0;
}

#if defined(__linux__) || defined(__ANDROID__)
const char* BaseName(const char* path) noexcept {
    if (path == nullptr) {
        return "";
    }
    const char* slash = std::strrchr(path, '/');
    return (slash != nullptr) ? (slash + 1) : path;
}
#endif

#if defined(__aarch64__) && (defined(__linux__) || defined(__ANDROID__))
bool HasWholeWordToken(const char* text, const char* token) noexcept {
    const size_t tlen = std::strlen(token);
    const char* p = text;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
            ++p;
        }
        const char* start = p;
        while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
            ++p;
        }
        if (static_cast<size_t>(p - start) == tlen && std::memcmp(start, token, tlen) == 0) {
            return true;
        }
    }
    return false;
}
#endif

bool HasDotDotComponent(const char* path) noexcept {
    const char* p = path;
    while (*p != '\0') {
        while (*p == '/') {
            ++p;
        }
        const char* start = p;
        while (*p != '\0' && *p != '/') {
            ++p;
        }
        if ((p - start) == 2 && start[0] == '.' && start[1] == '.') {
            return true;
        }
    }
    return false;
}

/// Extracts `<pkg>` from `/data/user/<digits>/<pkg>/files/...` or `/data/data/<pkg>/files/...`.
bool ExtractAppPackageSpan(const char* path,
                           const char* files_slash,
                           const char*& out_pkg_start,
                           size_t& out_pkg_len) noexcept {
    const char* pkg_start = nullptr;
    if (StartsWith(path, "/data/user/")) {
        const char* p = path + std::strlen("/data/user/");
        const char* uid_start = p;
        while (*p >= '0' && *p <= '9') {
            ++p;
        }
        if (p == uid_start || *p != '/') {
            return false;
        }
        pkg_start = p + 1;
    } else if (StartsWith(path, "/data/data/")) {
        pkg_start = path + std::strlen("/data/data/");
    } else {
        return false;
    }

    if (pkg_start >= files_slash) {
        return false;
    }
    for (const char* c = pkg_start; c < files_slash; ++c) {
        if (*c == '/' || *c == '\0') {
            return false;
        }
    }
    out_pkg_start = pkg_start;
    out_pkg_len = static_cast<size_t>(files_slash - pkg_start);
    return true;
}

#if defined(__linux__) || defined(__ANDROID__)
std::mutex g_scan_mutex;
std::mutex g_patch_mutex;
SnapshotTracker g_snapshot{};

bool ParseHexUint64(const char*& p, uint64_t& out) noexcept {
    uint64_t val = 0u;
    size_t digits = 0u;
    while (*p != '\0') {
        unsigned digit = 0u;
        if (*p >= '0' && *p <= '9') {
            digit = static_cast<unsigned>(*p - '0');
        } else if (*p >= 'a' && *p <= 'f') {
            digit = static_cast<unsigned>(*p - 'a' + 10);
        } else if (*p >= 'A' && *p <= 'F') {
            digit = static_cast<unsigned>(*p - 'A' + 10);
        } else {
            break;
        }
        if (digits >= 16u) {
            return false;
        }
        val = (val << 4) | digit;
        ++digits;
        ++p;
    }
    if (digits == 0u) {
        return false;
    }
    out = val;
    return true;
}

bool ParseDecUint64(const char*& p, uint64_t& out) noexcept {
    uint64_t val = 0u;
    size_t digits = 0u;
    while (*p >= '0' && *p <= '9') {
        const uint64_t d = static_cast<uint64_t>(*p - '0');
        if (val > (UINT64_MAX - d) / 10u) {
            return false;
        }
        val = val * 10u + d;
        ++digits;
        ++p;
    }
    if (digits == 0u) {
        return false;
    }
    out = val;
    return true;
}

struct VmaInfo {
    uintptr_t start = 0;
    uintptr_t end = 0;
    int prot = 0;
    bool is_private = false;
    bool has_file_identity = false;
    uint64_t file_offset = 0;
    unsigned int dev_major = 0;
    unsigned int dev_minor = 0;
    uint64_t inode = 0;
};

bool ParseVmaHeaderLine(const char* text, VmaInfo& out) noexcept {
    out = VmaInfo{};
    const char* p = text;
    uint64_t start64 = 0u;
    uint64_t end64 = 0u;
    if (!ParseHexUint64(p, start64) || *p != '-') {
        return false;
    }
    ++p;
    if (!ParseHexUint64(p, end64) || *p != ' ' || start64 >= end64) {
        return false;
    }
    ++p;
    if ((p[0] != 'r' && p[0] != '-') ||
        (p[1] != 'w' && p[1] != '-') ||
        (p[2] != 'x' && p[2] != '-') ||
        (p[3] != 'p' && p[3] != 's') ||
        p[4] != ' ') {
        return false;
    }
    int prot = 0;
    if (p[0] == 'r') prot |= PROT_READ;
    if (p[1] == 'w') prot |= PROT_WRITE;
    if (p[2] == 'x') prot |= PROT_EXEC;
    const bool is_private = (p[3] == 'p');
    p += 5;

    uint64_t off64 = 0u;
    uint64_t maj64 = 0u;
    uint64_t min64 = 0u;
    uint64_t ino64 = 0u;
    if (!ParseHexUint64(p, off64) || *p != ' ') return false;
    ++p;
    if (!ParseHexUint64(p, maj64) || *p != ':') return false;
    ++p;
    if (!ParseHexUint64(p, min64) || *p != ' ') return false;
    ++p;
    if (!ParseDecUint64(p, ino64) || (*p != ' ' && *p != '\t' && *p != '\r' && *p != '\0')) {
        return false;
    }

    out.start = static_cast<uintptr_t>(start64);
    out.end = static_cast<uintptr_t>(end64);
    out.prot = prot;
    out.is_private = is_private;
    out.has_file_identity = (ino64 != 0u);
    if (out.has_file_identity) {
        out.file_offset = off64;
        out.dev_major = static_cast<unsigned int>(maj64);
        out.dev_minor = static_cast<unsigned int>(min64);
        out.inode = ino64;
    }
    return true;
}

struct FileIdentity {
    bool check = false;
    unsigned int dev_major = 0;
    unsigned int dev_minor = 0;
    uint64_t inode = 0;
};

/// Verifies via `/proc/self/maps` that `[range_start, range_start + range_size)` is fully backed
/// by live readable+executable mappings matching the opened ELF's `(dev, inode, file_offset)`.
bool VerifyRangeReadableExec(uintptr_t range_start,
                             size_t range_size,
                             const FileIdentity& expected_file,
                             uint64_t expected_file_offset,
                             int* out_errno) noexcept {
    if (range_size == 0u || range_start > (static_cast<uintptr_t>(-1) - range_size)) {
        if (out_errno != nullptr) *out_errno = EINVAL;
        return false;
    }
    const uintptr_t range_end = range_start + range_size;
    const int fd = ::open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (out_errno != nullptr) *out_errno = errno;
        return false;
    }

    char buf[4096];
    char line[512];
    size_t line_len = 0u;
    bool line_truncated = false;
    uintptr_t covered = range_start;
    bool failed = false;

    auto process_line = [&](const char* text) noexcept {
        VmaInfo vma{};
        if (!ParseVmaHeaderLine(text, vma) || vma.end <= covered) {
            return;
        }
        if (vma.start > covered || (vma.prot & (PROT_READ | PROT_EXEC)) != (PROT_READ | PROT_EXEC)) {
            failed = true;
            return;
        }
        if (expected_file.check) {
            if (!vma.has_file_identity ||
                vma.dev_major != expected_file.dev_major ||
                vma.dev_minor != expected_file.dev_minor ||
                vma.inode != expected_file.inode) {
                failed = true;
                return;
            }
            const uint64_t vma_delta = static_cast<uint64_t>(covered - vma.start);
            const uint64_t range_delta = static_cast<uint64_t>(covered - range_start);
            if ((vma.file_offset + vma_delta) != (expected_file_offset + range_delta)) {
                failed = true;
                return;
            }
        }
        covered = vma.end;
    };

    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            if (out_errno != nullptr) *out_errno = errno;
            ::close(fd);
            return false;
        }
        if (n == 0) break;
        for (ssize_t i = 0; i < n && !failed && covered < range_end; ++i) {
            const char c = buf[i];
            if (c == '\n') {
                line[line_len] = '\0';
                process_line(line);
                line_len = 0u;
                line_truncated = false;
            } else if (!line_truncated) {
                if (line_len + 1u < sizeof(line)) {
                    line[line_len++] = c;
                } else {
                    line_truncated = true;
                }
            }
        }
        if (failed || covered >= range_end) break;
    }
    if (!failed && covered < range_end && line_len > 0u) {
        line[line_len] = '\0';
        process_line(line);
    }

    ::close(fd);
    if (failed || covered < range_end) {
        if (out_errno != nullptr) *out_errno = EACCES;
        return false;
    }
    return true;
}

struct PageProtInfo {
    int prot = 0;
    bool has_file_identity = false;
    uint64_t file_offset = 0;
    unsigned int dev_major = 0;
    unsigned int dev_minor = 0;
    uint64_t inode = 0;
};

bool SameMappingIdentity(const PageProtInfo& a, const PageProtInfo& b) noexcept {
    if (a.has_file_identity != b.has_file_identity) {
        return false;
    }
    if (!a.has_file_identity) {
        return true;
    }
    return a.dev_major == b.dev_major &&
           a.dev_minor == b.dev_minor &&
           a.inode == b.inode &&
           a.file_offset == b.file_offset;
}

/// Queries exact current permissions (including ARM64 `PROT_BTI`/`PROT_MTE` via `/proc/self/smaps`)
/// for `[page_start, page_start + page_size)`, rejecting `MAP_SHARED` mappings.
bool QueryPageProtInfo(uintptr_t page_start,
                       uintptr_t page_size,
                       PageProtInfo& out_info,
                       int* out_errno) noexcept {
    out_info = PageProtInfo{};
    if (out_errno != nullptr) *out_errno = 0;
    if (page_size == 0u || page_start > (static_cast<uintptr_t>(-1) - page_size)) {
        if (out_errno != nullptr) *out_errno = EINVAL;
        return false;
    }

    const uintptr_t page_end = page_start + page_size;
    const int fd = ::open("/proc/self/smaps", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (out_errno != nullptr) *out_errno = errno;
        return false;
    }

    char buf[4096];
    char line[512];
    size_t line_len = 0u;
    bool line_truncated = false;
    bool in_target_vma = false;
    bool found_vma = false;
    bool shared_rejected = false;
    bool saw_vmflags = false;
    bool done = false;
    PageProtInfo found_info{};

    auto process_line = [&](const char* text, bool was_truncated) noexcept {
        VmaInfo vma{};
        if (ParseVmaHeaderLine(text, vma)) {
            if (in_target_vma) {
                done = true;
                return;
            }
            if (vma.start <= page_start && page_end <= vma.end) {
                found_vma = true;
                if (!vma.is_private) {
                    shared_rejected = true;
                    done = true;
                    return;
                }
                found_info.prot = vma.prot;
                found_info.has_file_identity = vma.has_file_identity;
                if (vma.has_file_identity) {
                    found_info.file_offset = vma.file_offset + static_cast<uint64_t>(page_start - vma.start);
                    found_info.dev_major = vma.dev_major;
                    found_info.dev_minor = vma.dev_minor;
                    found_info.inode = vma.inode;
                }
                in_target_vma = true;
            }
            return;
        }
        if (in_target_vma && StartsWith(text, "VmFlags:")) {
            if (!was_truncated) {
                const char* flags = text + std::strlen("VmFlags:");
                while (*flags == ' ' || *flags == '\t') ++flags;
                if (*flags != '\0' && *flags != '\r' && *flags != '\n') {
                    saw_vmflags = true;
#if defined(__aarch64__)
                    if (HasWholeWordToken(flags, "bt")) found_info.prot |= kProtBti;
                    if (HasWholeWordToken(flags, "mt")) found_info.prot |= kProtMte;
#endif
                }
            }
            done = true;
        }
    };

    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            if (out_errno != nullptr) *out_errno = errno;
            ::close(fd);
            return false;
        }
        if (n == 0) break;
        for (ssize_t i = 0; i < n && !done; ++i) {
            const char c = buf[i];
            if (c == '\n') {
                line[line_len] = '\0';
                process_line(line, line_truncated);
                line_len = 0u;
                line_truncated = false;
            } else if (!line_truncated) {
                if (line_len + 1u < sizeof(line)) {
                    line[line_len++] = c;
                } else {
                    line_truncated = true;
                }
            }
        }
        if (done) break;
    }
    ::close(fd);

    if (!found_vma) {
        if (out_errno != nullptr) *out_errno = ENOENT;
        return false;
    }
    if (shared_rejected) {
        if (out_errno != nullptr) *out_errno = EACCES;
        return false;
    }
#if defined(__aarch64__)
    if (!saw_vmflags) {
        if (out_errno != nullptr) *out_errno = ENOTSUP;
        return false;
    }
#else
    (void)saw_vmflags;
#endif
    out_info = found_info;
    return true;
}

// Simple bounded retry queue for the unlikely case where restoring page protection fails.
struct PendingRestore {
    uintptr_t page_start = 0;
    uintptr_t page_size = 0;
    PageProtInfo expected{};
    int temp_prot = 0;
};

constexpr size_t kMaxPendingRestores = 16u;
PendingRestore g_pending_restores[kMaxPendingRestores]{};
size_t g_pending_restore_count = 0u;

void RecordPendingRestoreLocked(uintptr_t page_start,
                                uintptr_t page_size,
                                const PageProtInfo& expected,
                                int temp_prot) noexcept {
    for (size_t i = 0u; i < g_pending_restore_count; ++i) {
        if (g_pending_restores[i].page_start == page_start &&
            g_pending_restores[i].page_size == page_size) {
            return;
        }
    }
    if (g_pending_restore_count < kMaxPendingRestores) {
        g_pending_restores[g_pending_restore_count++] =
            PendingRestore{page_start, page_size, expected, temp_prot};
    }
}

size_t RetryPendingRestores(const char* phase_name,
                            size_t& out_failures,
                            size_t& out_restore_failures) noexcept {
    std::lock_guard<std::mutex> lock(g_patch_mutex);
    size_t i = 0u;
    while (i < g_pending_restore_count) {
        const PendingRestore& item = g_pending_restores[i];
        PageProtInfo cur{};
        int qerr = 0;
        if (!QueryPageProtInfo(item.page_start, item.page_size, cur, &qerr)) {
            if (qerr == ENOENT || qerr == EACCES) {
                g_pending_restores[i] = g_pending_restores[--g_pending_restore_count];
                continue;
            }
            out_failures++;
            out_restore_failures++;
            ++i;
            continue;
        }
        if (!SameMappingIdentity(cur, item.expected) || cur.prot == item.expected.prot) {
            g_pending_restores[i] = g_pending_restores[--g_pending_restore_count];
            continue;
        }
        if (cur.prot == item.temp_prot &&
            ::mprotect(reinterpret_cast<void*>(item.page_start),
                       static_cast<size_t>(item.page_size),
                       item.expected.prot) == 0) {
            SHG_LOGI("[%s] Recovered deferred page protection 0x%x on %p",
                     phase_name,
                     item.expected.prot,
                     reinterpret_cast<void*>(item.page_start));
            g_pending_restores[i] = g_pending_restores[--g_pending_restore_count];
            continue;
        }
        out_failures++;
        out_restore_failures++;
        ++i;
    }
    return g_pending_restore_count;
}

bool ExtractSelfPackage(const char* self_path, char* out_buf, size_t out_cap) noexcept {
    if (self_path == nullptr || out_buf == nullptr || out_cap == 0u) {
        return false;
    }
    const char* marker = std::strstr(self_path, "/files/");
    const char* pkg_start = nullptr;
    size_t pkg_len = 0u;
    if (marker == nullptr || !ExtractAppPackageSpan(self_path, marker, pkg_start, pkg_len) ||
        pkg_len + 1u > out_cap) {
        return false;
    }
    std::memcpy(out_buf, pkg_start, pkg_len);
    out_buf[pkg_len] = '\0';
    return true;
}

struct ExecRange {
    uint64_t vaddr = 0;
    uint64_t file_offset = 0;
    uint64_t size = 0;
};

bool PreadExact(int fd, void* dst, size_t len, uint64_t offset) noexcept {
    auto* out = static_cast<uint8_t*>(dst);
    size_t done = 0u;
    while (done < len) {
        const ssize_t n = ::pread(fd, out + done, len - done, static_cast<off_t>(offset + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

enum class SectionQueryResult : uint8_t {
    FoundSections,
    NoSectionHeaders,
    InvalidOrMismatch,
};

/// Reads ELF64 AArch64 `SHT_PROGBITS | SHF_ALLOC | SHF_EXECINSTR` section headers from
/// `info->dlpi_name`, verifying program headers and recording `(dev, inode)` identity.
SectionQueryResult CollectExecSectionsFromFile(const struct dl_phdr_info* info,
                                               ExecRange (&out_ranges)[kMaxExecSectionsPerModule],
                                               size_t& out_count,
                                               FileIdentity& out_file_id) noexcept {
    out_count = 0u;
    out_file_id = FileIdentity{};
    if (info == nullptr || info->dlpi_name == nullptr || info->dlpi_phdr == nullptr ||
        info->dlpi_phnum == 0u) {
        return SectionQueryResult::InvalidOrMismatch;
    }

    const int fd = ::open(info->dlpi_name, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return SectionQueryResult::InvalidOrMismatch;
    }

    struct stat st{};
    if (::fstat(fd, &st) != 0 || st.st_size < static_cast<off_t>(sizeof(Elf64_Ehdr))) {
        ::close(fd);
        return SectionQueryResult::InvalidOrMismatch;
    }
    const uint64_t file_size = static_cast<uint64_t>(st.st_size);
    out_file_id.check = true;
    out_file_id.dev_major = static_cast<unsigned int>(major(st.st_dev));
    out_file_id.dev_minor = static_cast<unsigned int>(minor(st.st_dev));
    out_file_id.inode = static_cast<uint64_t>(st.st_ino);

    Elf64_Ehdr ehdr{};
    if (!PreadExact(fd, &ehdr, sizeof(ehdr), 0u) ||
        std::memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 ||
        ehdr.e_ident[EI_CLASS] != ELFCLASS64 ||
        ehdr.e_ident[EI_DATA] != ELFDATA2LSB ||
        ehdr.e_type != ET_DYN ||
        ehdr.e_machine != EM_AARCH64 ||
        ehdr.e_phentsize != sizeof(Elf64_Phdr) ||
        ehdr.e_phnum != info->dlpi_phnum) {
        ::close(fd);
        return SectionQueryResult::InvalidOrMismatch;
    }

    const uint64_t ph_bytes =
        static_cast<uint64_t>(ehdr.e_phnum) * static_cast<uint64_t>(sizeof(Elf64_Phdr));
    if (ehdr.e_phoff < sizeof(Elf64_Ehdr) || ehdr.e_phoff > file_size ||
        ph_bytes > file_size - ehdr.e_phoff) {
        ::close(fd);
        return SectionQueryResult::InvalidOrMismatch;
    }
    for (ElfW(Half) p = 0; p < info->dlpi_phnum; ++p) {
        Elf64_Phdr file_phdr{};
        const uint64_t ph_off = ehdr.e_phoff + static_cast<uint64_t>(p) * sizeof(Elf64_Phdr);
        const ElfW(Phdr)& mem_phdr = info->dlpi_phdr[p];
        if (!PreadExact(fd, &file_phdr, sizeof(file_phdr), ph_off) ||
            file_phdr.p_type != mem_phdr.p_type ||
            file_phdr.p_flags != mem_phdr.p_flags ||
            file_phdr.p_offset != mem_phdr.p_offset ||
            file_phdr.p_vaddr != mem_phdr.p_vaddr ||
            file_phdr.p_filesz != mem_phdr.p_filesz ||
            file_phdr.p_memsz != mem_phdr.p_memsz) {
            ::close(fd);
            return SectionQueryResult::InvalidOrMismatch;
        }
    }

    if (ehdr.e_shnum == 0u && ehdr.e_shoff == 0u) {
        ::close(fd);
        return SectionQueryResult::NoSectionHeaders;
    }
    const uint64_t sh_bytes =
        static_cast<uint64_t>(ehdr.e_shnum) * static_cast<uint64_t>(sizeof(Elf64_Shdr));
    if (ehdr.e_shnum == 0u || ehdr.e_shoff < sizeof(Elf64_Ehdr) ||
        ehdr.e_shentsize != sizeof(Elf64_Shdr) ||
        ehdr.e_shoff > file_size || sh_bytes > file_size - ehdr.e_shoff) {
        ::close(fd);
        return SectionQueryResult::InvalidOrMismatch;
    }

    for (uint16_t i = 0; i < ehdr.e_shnum; ++i) {
        Elf64_Shdr shdr{};
        const uint64_t sh_off = ehdr.e_shoff + static_cast<uint64_t>(i) * sizeof(Elf64_Shdr);
        if (!PreadExact(fd, &shdr, sizeof(shdr), sh_off)) {
            ::close(fd);
            return SectionQueryResult::InvalidOrMismatch;
        }
        constexpr uint64_t kAllocExec = SHF_ALLOC | SHF_EXECINSTR;
        if (shdr.sh_type != SHT_PROGBITS || (shdr.sh_flags & kAllocExec) != kAllocExec ||
            shdr.sh_size == 0u) {
            continue;
        }
        if (shdr.sh_addr > UINT64_MAX - shdr.sh_size ||
            shdr.sh_offset > file_size ||
            shdr.sh_size > file_size - shdr.sh_offset) {
            ::close(fd);
            return SectionQueryResult::InvalidOrMismatch;
        }

        bool inside_rx_ptload = false;
        for (ElfW(Half) p = 0; p < info->dlpi_phnum; ++p) {
            const ElfW(Phdr)& phdr = info->dlpi_phdr[p];
            if (phdr.p_type != PT_LOAD || (phdr.p_flags & (PF_R | PF_X)) != (PF_R | PF_X)) {
                continue;
            }
            if (shdr.sh_addr >= phdr.p_vaddr &&
                shdr.sh_offset >= phdr.p_offset &&
                (shdr.sh_addr - phdr.p_vaddr) == (shdr.sh_offset - phdr.p_offset) &&
                (shdr.sh_addr - phdr.p_vaddr) <= phdr.p_filesz &&
                shdr.sh_size <= phdr.p_filesz - (shdr.sh_addr - phdr.p_vaddr)) {
                inside_rx_ptload = true;
                break;
            }
        }
        if (!inside_rx_ptload || out_count >= kMaxExecSectionsPerModule) {
            ::close(fd);
            return SectionQueryResult::InvalidOrMismatch;
        }
        out_ranges[out_count++] = ExecRange{shdr.sh_addr, shdr.sh_offset, shdr.sh_size};
    }

    ::close(fd);
    return SectionQueryResult::FoundSections;
}

struct IterateContext {
    uintptr_t self_base = 0;
    const char* expected_package = nullptr;
    const char* phase = "";
    bool check_snapshot_only = false;
    bool has_dlpi_counters = false;
    unsigned long long dlpi_adds = 0;
    unsigned long long dlpi_subs = 0;
    PatchStats stats{};
};

int PhdrCallback(struct dl_phdr_info* info, size_t size, void* data) {
    auto* ctx = static_cast<IterateContext*>(data);
    if (info == nullptr) {
        return 0;
    }

    if (size >= offsetof(struct dl_phdr_info, dlpi_subs) + sizeof(info->dlpi_subs) &&
        info->dlpi_adds > 0u) {
        ctx->has_dlpi_counters = true;
        ctx->dlpi_adds = info->dlpi_adds;
        ctx->dlpi_subs = info->dlpi_subs;
    }
    if (ctx->check_snapshot_only) {
        return 1;
    }

    const uintptr_t mod_base = static_cast<uintptr_t>(info->dlpi_addr);
    if (info->dlpi_name == nullptr || (ctx->self_base != 0u && mod_base == ctx->self_base)) {
        return 0;
    }
    if (!IsTargetModPath(info->dlpi_name, ctx->expected_package)) {
        return 0;
    }

    ctx->stats.modules_seen++;
    const char* short_name = BaseName(info->dlpi_name);

    ExecRange ranges[kMaxExecSectionsPerModule]{};
    size_t range_count = 0u;
    FileIdentity file_id{};
    const SectionQueryResult sec_res =
        CollectExecSectionsFromFile(info, ranges, range_count, file_id);
    if (sec_res == SectionQueryResult::InvalidOrMismatch) {
        ctx->stats.failures++;
        SHG_LOGE("[%s] Skipping %s: failed to verify ELF sections against mapped phdrs",
                 ctx->phase,
                 short_name);
        return 0;
    }
    if (sec_res == SectionQueryResult::NoSectionHeaders) {
        for (ElfW(Half) p = 0; p < info->dlpi_phnum; ++p) {
            const ElfW(Phdr)& phdr = info->dlpi_phdr[p];
            if (phdr.p_type != PT_LOAD || (phdr.p_flags & (PF_R | PF_X)) != (PF_R | PF_X) ||
                phdr.p_filesz == 0u) {
                continue;
            }
            if (phdr.p_filesz > phdr.p_memsz || range_count >= kMaxExecSectionsPerModule) {
                ctx->stats.failures++;
                return 0;
            }
            ranges[range_count++] = ExecRange{phdr.p_vaddr, phdr.p_offset, phdr.p_filesz};
        }
    }
    if (range_count == 0u) {
        return 0;
    }

    CodeSectionView views[kMaxExecSectionsPerModule]{};
    uintptr_t aligned_starts[kMaxExecSectionsPerModule]{};
    size_t view_count = 0u;

    for (size_t r = 0u; r < range_count; ++r) {
        if (ranges[r].size < 4u || ranges[r].size > static_cast<uint64_t>(SIZE_MAX) ||
            ranges[r].vaddr > static_cast<uint64_t>(UINTPTR_MAX)) {
            continue;
        }
        const size_t raw_size = static_cast<size_t>(ranges[r].size);
        const uintptr_t vaddr = static_cast<uintptr_t>(ranges[r].vaddr);
        if (mod_base > static_cast<uintptr_t>(-1) - vaddr) {
            ctx->stats.failures++;
            return 0;
        }
        const uintptr_t raw_start = mod_base + vaddr;
        if (raw_start > static_cast<uintptr_t>(-1) - raw_size ||
            raw_start > static_cast<uintptr_t>(-1) - 3u) {
            ctx->stats.failures++;
            return 0;
        }
        const uintptr_t aligned_start = (raw_start + 3u) & ~static_cast<uintptr_t>(3u);
        const size_t align_delta = static_cast<size_t>(aligned_start - raw_start);
        if (align_delta >= raw_size) continue;
        const size_t aligned_size = (raw_size - align_delta) & ~static_cast<size_t>(3u);
        if (aligned_size < 4u) continue;

        int map_err = 0;
        if (!VerifyRangeReadableExec(
                aligned_start, aligned_size, file_id, ranges[r].file_offset + align_delta, &map_err)) {
            ctx->stats.failures++;
            SHG_LOGE("[%s] Skipping %s: range @ +0x%" PRIxPTR " failed live RX check (errno=%d)",
                     ctx->phase,
                     short_name,
                     vaddr + align_delta,
                     map_err);
            return 0;
        }

        views[view_count].vaddr = ranges[r].vaddr + align_delta;
        views[view_count].words = reinterpret_cast<const uint32_t*>(aligned_start);
        views[view_count].word_count = aligned_size / sizeof(uint32_t);
        aligned_starts[view_count] = aligned_start;
        ++view_count;
    }
    if (view_count == 0u) {
        return 0;
    }

    ctx->stats.modules_scanned++;
    const PatchScanResult scan = ScanCodeSections(views, view_count);
    if (scan.overflowed || scan.had_conflict) {
        ctx->stats.failures++;
        SHG_LOGE("[%s] Refusing to patch %s: scan aborted (overflowed=%d had_conflict=%d)",
                 ctx->phase,
                 short_name,
                 scan.overflowed ? 1 : 0,
                 scan.had_conflict ? 1 : 0);
        return 0;
    }
    if (scan.count == 0u) {
        return 0;
    }

    bool module_patched = false;
    for (size_t idx = 0u; idx < scan.count; ++idx) {
        const PatchSite& site = scan.sites[idx];
        auto* target = reinterpret_cast<uint32_t*>(
            aligned_starts[site.section_index] + site.word_index * sizeof(uint32_t));

        int err = 0;
        const ApplyStatus status =
            ApplyPatchInMemory(target, site.old_insn, site.new_insn, &err);
        if (status == ApplyStatus::Patched) {
            module_patched = true;
            if (site.kind == PatchKind::FixLoadLit) {
                ctx->stats.loadlit_patched++;
            } else {
                ctx->stats.adr_patched++;
            }
            SHG_LOGI("[%s] Patched %s @ +0x%" PRIx64 " (%s): 0x%08" PRIx32 " -> 0x%08" PRIx32
                     " (add x%u, x%u, w%u, sxtw)",
                     ctx->phase,
                     short_name,
                     site.vaddr,
                     PatchKindName(site.kind),
                     site.old_insn,
                     site.new_insn,
                     static_cast<unsigned>(site.rd),
                     static_cast<unsigned>(site.base_reg),
                     static_cast<unsigned>(site.offset_reg));
        } else if (status == ApplyStatus::AlreadyPatched) {
            ctx->stats.already_patched++;
        } else {
            ctx->stats.failures++;
            if (status == ApplyStatus::RestoreFailed) {
                ctx->stats.restore_failures++;
            }
            SHG_LOGE("[%s] FAILED to patch %s @ +0x%" PRIx64 " (%s): status=%s errno=%d (%s)",
                     ctx->phase,
                     short_name,
                     site.vaddr,
                     PatchKindName(site.kind),
                     ApplyStatusName(status),
                     err,
                     std::strerror(err));
            break;
        }
    }

    if (module_patched) {
        ctx->stats.modules_patched++;
    }
    return 0;
}
#endif

}  // namespace

bool IsTargetModPath(const char* path, const char* expected_package) noexcept {
    if (path == nullptr || path[0] == '\0' || HasDotDotComponent(path)) {
        return false;
    }

    const char* files_slash = std::strstr(path, "/files/");
    const char* pkg_start = nullptr;
    size_t pkg_len = 0u;
    if (files_slash == nullptr || !ExtractAppPackageSpan(path, files_slash, pkg_start, pkg_len)) {
        return false;
    }
    if (expected_package != nullptr &&
        (std::strlen(expected_package) != pkg_len ||
         std::memcmp(pkg_start, expected_package, pkg_len) != 0)) {
        return false;
    }

    const char* after_files = files_slash + 7;
    const char* file_name = nullptr;
    if (StartsWith(after_files, "libs/")) {
        file_name = after_files + 5;
    } else if (StartsWith(after_files, "early_mods/")) {
        file_name = after_files + 11;
    } else if (StartsWith(after_files, "mods/")) {
        file_name = after_files + 5;
    } else {
        return false;
    }

    if (file_name[0] == '\0' || std::strchr(file_name, '/') != nullptr ||
        !StartsWith(file_name, "lib") || !EndsWith(file_name, ".so")) {
        return false;
    }
    if (std::strcmp(file_name, "libSafeHookGuard.so") == 0 ||
        std::strcmp(file_name, "libsl2.so") == 0) {
        return false;
    }
    return true;
}

PatchScanResult ScanCodeSections(const CodeSectionView* sections, size_t section_count) noexcept {
    PatchScanResult result{};
    if (sections == nullptr || section_count == 0u) {
        return result;
    }

    for (size_t sec_idx = 0u; sec_idx < section_count && !result.overflowed; ++sec_idx) {
        const CodeSectionView& sec = sections[sec_idx];
        const uint32_t* words = sec.words;
        const size_t word_count = sec.word_count;
        if (words == nullptr || word_count < 4u ||
            sec.vaddr > UINT64_MAX - static_cast<uint64_t>(word_count) * 4u) {
            continue;
        }

        for (size_t i = 0u; i < word_count && !result.overflowed; ++i) {
            const uint32_t insn = words[i];
            if ((insn & kRegPairMask) != kSbfxImm3Width21) {
                continue;
            }
            const uint8_t rd = static_cast<uint8_t>(insn & 0x1Fu);
            const uint8_t rn = static_cast<uint8_t>((insn >> 5) & 0x1Fu);
            if (rd >= 31u || rn >= 31u) {
                continue;
            }
            const uint64_t sbfx_va = sec.vaddr + static_cast<uint64_t>(i) * 4u;

            // -----------------------------------------------------------------
            // Case 1: And64InlineHook::__fix_loadlit
            // Anchors: `mov w?, #0x00ffffff` AND `mov w?, #7` within 8 insns before `sbfx`.
            // Pattern: sbfx w<rd>, w<rn>, #3, #21
            //          ...
            //          and  w<and_rd>, w<rd>, #0xfffffffc
            //          ...
            //          add  x<add_rd>, x<and_rd>, x<base>   (not preceded by `sxtw`)
            //          ...
            //          cmp  x<other>, x<add_rd>
            // -----------------------------------------------------------------
            bool has_mov_7 = false;
            bool has_mov_ffffff = false;
            const size_t lit_floor = (i >= 8u) ? (i - 8u) : 0u;
            for (size_t p = i; p > lit_floor; --p) {
                const uint32_t prev = words[p - 1u];
                if ((prev & 0x1Fu) < 31u) {
                    if ((prev & kMovRegMask) == kMovW7) has_mov_7 = true;
                    if ((prev & kMovRegMask) == kMovW00FFFFFF) has_mov_ffffff = true;
                }
                if (has_mov_7 && has_mov_ffffff) {
                    break;
                }
                if (IsControlFlowInsn(prev)) {
                    break;
                }
            }

            if (has_mov_7 && has_mov_ffffff) {
                const size_t and_limit = std::min<size_t>(i + 7u, word_count);
                for (size_t j = i + 1u; j < and_limit && !result.overflowed; ++j) {
                    const uint32_t wj = words[j];
                    if ((wj & kRegPairMask) == kAndWAlign4 &&
                        ((wj >> 5) & 0x1Fu) == rd &&
                        (wj & 0x1Fu) < 31u) {
                        const uint8_t and_rd = static_cast<uint8_t>(wj & 0x1Fu);
                        bool offset_is_sxtw = false;
                        const size_t add_limit = std::min<size_t>(j + 6u, word_count);
                        for (size_t k = j + 1u; k < add_limit && !result.overflowed; ++k) {
                            const uint32_t wk = words[k];
                            if (IsSxtwSelf(wk, and_rd)) {
                                offset_is_sxtw = true;
                                continue;
                            }
                            if (IsAlreadyFixedAddSxtw(wk, and_rd)) {
                                break;
                            }
                            if (!offset_is_sxtw && (wk & kAddShifted64Mask) == kAddShifted64Op) {
                                const uint8_t add_rd = static_cast<uint8_t>(wk & 0x1Fu);
                                const uint8_t add_rn = static_cast<uint8_t>((wk >> 5) & 0x1Fu);
                                const uint8_t add_rm = static_cast<uint8_t>((wk >> 16) & 0x1Fu);
                                if ((add_rn == and_rd || add_rm == and_rd) && add_rn != add_rm) {
                                    const uint8_t base_reg = (add_rn == and_rd) ? add_rm : add_rn;
                                    size_t cmp_idx = 0u;
                                    if (add_rd < 31u && base_reg < 31u &&
                                        FindSameBlockCmp(words, word_count, k, add_rd, cmp_idx)) {
                                        const uint64_t cmp_va =
                                            sec.vaddr + static_cast<uint64_t>(cmp_idx) * 4u;
                                        if (!HasExternalBranchIntoVaddrRange(
                                                sections, section_count, sbfx_va, cmp_va)) {
                                            PatchSite site{};
                                            site.section_index = sec_idx;
                                            site.word_index = k;
                                            site.vaddr = sec.vaddr + static_cast<uint64_t>(k) * 4u;
                                            site.old_insn = wk;
                                            site.new_insn = EncodeAddSxtw(add_rd, base_reg, and_rd);
                                            site.kind = PatchKind::FixLoadLit;
                                            site.rd = add_rd;
                                            site.base_reg = base_reg;
                                            site.offset_reg = and_rd;
                                            RecordPatchSite(result, site);
                                        }
                                        break;
                                    }
                                }
                            }
                            uint32_t wmask_k = 0u;
                            if (!TryGetWrittenGprMask(wk, wmask_k) ||
                                (wmask_k & GprBit(and_rd)) != 0u) {
                                break;
                            }
                        }
                        break;
                    }
                    if (IsSxtwSelf(wj, rd) || IsAlreadyFixedAddSxtw(wj, rd)) {
                        break;
                    }
                    uint32_t wmask = 0u;
                    if (!TryGetWrittenGprMask(wj, wmask) || (wmask & GprBit(rd)) != 0u) {
                        break;
                    }
                }
            }

            if (result.overflowed) {
                break;
            }

            // -----------------------------------------------------------------
            // Case 2: And64InlineHook::__fix_pcreladdr (case op_adr)
            // Anchor: `mov w?, #0x10000000` within 8 insns before `sbfx` (allowing `cmp; b.ne`).
            // Pattern: sbfx  w<rd>, w<rn>, #3, #21   (rd != rn)
            //          [and  w<rd>/x<rd>, ..., #0xfffffffc]
            //          bfxil w<rd>/x<rd>, w<rn>/x<rn>, #29, #2
            //          ...
            //          add   x<add_rd>, x<rd>, x<base>  (not preceded by `sxtw`)
            //          ...
            //          cmp   x<other>, x<add_rd>
            // -----------------------------------------------------------------
            if (rd == rn) {
                continue;
            }

            bool has_adr_anchor = false;
            const size_t adr_floor = (i >= 8u) ? (i - 8u) : 0u;
            for (size_t p = i; p > adr_floor; --p) {
                const uint32_t prev = words[p - 1u];
                if ((prev & 0x1Fu) < 31u && (prev & kMovRegMask) == kMovW10000000) {
                    has_adr_anchor = true;
                    break;
                }
                if (IsUnconditionalControlFlow(prev)) {
                    break;
                }
            }

            if (has_adr_anchor) {
                bool rd_is_sxtw = false;
                const size_t bfx_limit = std::min<size_t>(i + 8u, word_count);
                for (size_t j = i + 1u; j < bfx_limit && !result.overflowed; ++j) {
                    const uint32_t wj = words[j];
                    // Optional `and w<rd>/x<rd>, #0xfffffffc` before `bfxil`
                    if ((wj & kRegPairMask) == kAndWAlign4 &&
                        (wj & 0x1Fu) == rd && ((wj >> 5) & 0x1Fu) == rd) {
                        rd_is_sxtw = false;
                        continue;
                    }
                    if ((wj & kRegPairMask) == kAndXAlign4 &&
                        (wj & 0x1Fu) == rd && ((wj >> 5) & 0x1Fu) == rd) {
                        continue;
                    }
                    // Already-fixed pre-`bfxil` sign extension (`sxtw x<rd>, w<rd>`)
                    if (IsSxtwSelf(wj, rd)) {
                        rd_is_sxtw = true;
                        continue;
                    }

                    const bool is_bfxil_w = (wj & kRegPairMask) == kBfxilW29_2;
                    const bool is_bfxil_x = (wj & kRegPairMask) == kBfxilX29_2;
                    if ((is_bfxil_w || is_bfxil_x) &&
                        (wj & 0x1Fu) == rd &&
                        ((wj >> 5) & 0x1Fu) == rn) {
                        // 32-bit `bfxil w<rd>` zero-extends upper 32 bits; 64-bit `bfxil x<rd>` preserves them.
                        bool post_sxtw = is_bfxil_x ? rd_is_sxtw : false;
                        const size_t add_limit = std::min<size_t>(j + 6u, word_count);
                        for (size_t k = j + 1u; k < add_limit && !result.overflowed; ++k) {
                            const uint32_t wk = words[k];
                            if (IsSxtwSelf(wk, rd)) {
                                post_sxtw = true;
                                continue;
                            }
                            if (IsAlreadyFixedAddSxtw(wk, rd)) {
                                break;
                            }
                            if (!post_sxtw && (wk & kAddShifted64Mask) == kAddShifted64Op) {
                                const uint8_t add_rd = static_cast<uint8_t>(wk & 0x1Fu);
                                const uint8_t add_rn = static_cast<uint8_t>((wk >> 5) & 0x1Fu);
                                const uint8_t add_rm = static_cast<uint8_t>((wk >> 16) & 0x1Fu);
                                if ((add_rn == rd || add_rm == rd) && add_rn != add_rm) {
                                    const uint8_t base_reg = (add_rn == rd) ? add_rm : add_rn;
                                    size_t cmp_idx = 0u;
                                    if (add_rd < 31u && base_reg < 31u &&
                                        FindSameBlockCmp(words, word_count, k, add_rd, cmp_idx)) {
                                        const uint64_t cmp_va =
                                            sec.vaddr + static_cast<uint64_t>(cmp_idx) * 4u;
                                        if (!HasExternalBranchIntoVaddrRange(
                                                sections, section_count, sbfx_va, cmp_va)) {
                                            PatchSite site{};
                                            site.section_index = sec_idx;
                                            site.word_index = k;
                                            site.vaddr = sec.vaddr + static_cast<uint64_t>(k) * 4u;
                                            site.old_insn = wk;
                                            site.new_insn = EncodeAddSxtw(add_rd, base_reg, rd);
                                            site.kind = PatchKind::FixPcRelAddrAdr;
                                            site.rd = add_rd;
                                            site.base_reg = base_reg;
                                            site.offset_reg = rd;
                                            RecordPatchSite(result, site);
                                        }
                                        break;
                                    }
                                }
                            }
                            uint32_t wmask_k = 0u;
                            if (!TryGetWrittenGprMask(wk, wmask_k) ||
                                (wmask_k & GprBit(rd)) != 0u) {
                                break;
                            }
                        }
                        break;
                    }

                    uint32_t wmask = 0u;
                    if (!TryGetWrittenGprMask(wj, wmask) ||
                        (wmask & (GprBit(rd) | GprBit(rn))) != 0u) {
                        break;
                    }
                }
            }
        }
    }

    return result;
}

PatchScanResult ScanCodeWords(const uint32_t* words, size_t word_count) noexcept {
    if (words == nullptr || word_count == 0u) {
        return PatchScanResult{};
    }
    const CodeSectionView single{0u, words, word_count};
    return ScanCodeSections(&single, 1u);
}

ApplyStatus ApplyPatchInMemory(uint32_t* target,
                               uint32_t expected_old,
                               uint32_t new_insn,
                               int* out_errno) noexcept {
    if (out_errno != nullptr) {
        *out_errno = 0;
    }

#if defined(__linux__) || defined(__ANDROID__)
    if (target == nullptr || (reinterpret_cast<uintptr_t>(target) & 3u) != 0u) {
        if (out_errno != nullptr) *out_errno = EINVAL;
        return ApplyStatus::VerifyMismatch;
    }

    std::lock_guard<std::mutex> lock(g_patch_mutex);

    const long ps = ::sysconf(_SC_PAGESIZE);
    const uintptr_t page_size = (ps > 0) ? static_cast<uintptr_t>(ps) : 4096u;
    const uintptr_t addr = reinterpret_cast<uintptr_t>(target);
    const uintptr_t page_start = addr & ~(page_size - 1u);
    auto* page_ptr = reinterpret_cast<void*>(page_start);

    PageProtInfo orig_info{};
    int query_err = 0;
    if (!QueryPageProtInfo(page_start, page_size, orig_info, &query_err)) {
        if (out_errno != nullptr) *out_errno = query_err;
        return ApplyStatus::QueryProtFailed;
    }
    const int orig_prot = orig_info.prot;
    if ((orig_prot & (PROT_READ | PROT_EXEC)) != (PROT_READ | PROT_EXEC)) {
        if (out_errno != nullptr) *out_errno = EACCES;
        return ApplyStatus::QueryProtFailed;
    }

    const uint32_t pre_check = __atomic_load_n(target, __ATOMIC_ACQUIRE);
    if (pre_check == new_insn) {
        return ApplyStatus::AlreadyPatched;
    }
    if (pre_check != expected_old) {
        if (out_errno != nullptr) *out_errno = EINVAL;
        return ApplyStatus::VerifyMismatch;
    }

    const bool need_mprotect = (orig_prot & PROT_WRITE) == 0;
    const int temp_prot = orig_prot | PROT_WRITE;
    if (need_mprotect && ::mprotect(page_ptr, static_cast<size_t>(page_size), temp_prot) != 0) {
        if (out_errno != nullptr) *out_errno = errno;
        return ApplyStatus::ProtectFailed;
    }

    uint32_t expected = expected_old;
    const bool swapped = __atomic_compare_exchange_n(
        target, &expected, new_insn, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);

    if (swapped) {
        __builtin___clear_cache(reinterpret_cast<char*>(target),
                                reinterpret_cast<char*>(target) + sizeof(uint32_t));
    }

    if (need_mprotect) {
        bool restored = false;
        int restore_err = 0;
        for (int attempt = 0; attempt < 3; ++attempt) {
            if (::mprotect(page_ptr, static_cast<size_t>(page_size), orig_prot) == 0) {
                restored = true;
                break;
            }
            restore_err = errno;
        }
        if (!restored) {
            RecordPendingRestoreLocked(page_start, page_size, orig_info, temp_prot);
            if (out_errno != nullptr) *out_errno = restore_err;
            SHG_LOGE("CRITICAL: failed to restore page protection 0x%x on %p after 3 attempts: errno=%d (%s)",
                     orig_prot,
                     page_ptr,
                     restore_err,
                     std::strerror(restore_err));
            return ApplyStatus::RestoreFailed;
        }
    }

    if (!swapped) {
        if (expected == new_insn) {
            return ApplyStatus::AlreadyPatched;
        }
        if (out_errno != nullptr) *out_errno = EAGAIN;
        return ApplyStatus::VerifyMismatch;
    }

    return ApplyStatus::Patched;
#else
    (void)target;
    (void)expected_old;
    (void)new_insn;
    if (out_errno != nullptr) *out_errno = ENOTSUP;
    return ApplyStatus::Unsupported;
#endif
}

PatchStats PatchLoadedMods(const char* phase) noexcept {
    const auto t0 = std::chrono::steady_clock::now();
    const char* phase_name = (phase != nullptr && phase[0] != '\0') ? phase : "unknown";

#if defined(__linux__) || defined(__ANDROID__)
    std::lock_guard<std::mutex> lock(g_scan_mutex);

    IterateContext ctx{};
    ctx.phase = phase_name;

    size_t unresolved_restores =
        RetryPendingRestores(phase_name, ctx.stats.failures, ctx.stats.restore_failures);

    if (unresolved_restores == 0u &&
        g_snapshot.has_clean_snapshot && !g_snapshot.has_unresolved_restore_failure) {
        IterateContext probe{};
        probe.check_snapshot_only = true;
        ::dl_iterate_phdr(PhdrCallback, &probe);
        if (g_snapshot.ShouldSkip(probe.has_dlpi_counters, probe.dlpi_adds, probe.dlpi_subs)) {
            const auto t1 = std::chrono::steady_clock::now();
            ctx.stats.elapsed_us =
                std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count();
            ctx.stats.skipped_unchanged = true;
            SHG_LOGI("[%s] Summary: skipped (no dlopen/dlclose changes; adds=%llu subs=%llu) elapsed=%.2f ms",
                     phase_name,
                     probe.dlpi_adds,
                     probe.dlpi_subs,
                     static_cast<double>(ctx.stats.elapsed_us) / 1000.0);
            return ctx.stats;
        }
    }

    char self_package[192]{};
    Dl_info self_info{};
    const bool got_dladdr =
        (::dladdr(reinterpret_cast<const void*>(&PatchLoadedMods), &self_info) != 0);
    if (!got_dladdr || self_info.dli_fbase == nullptr ||
        !ExtractSelfPackage(self_info.dli_fname, self_package, sizeof(self_package))) {
        ctx.stats.failures++;
        g_snapshot.RecordPass(false, 0u, 0u, ctx.stats.failures, unresolved_restores);
        const auto t1 = std::chrono::steady_clock::now();
        ctx.stats.elapsed_us =
            std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count();
        SHG_LOGE("[%s] Aborting scan: failed to identify current app package from self path '%s'",
                 phase_name,
                 (got_dladdr && self_info.dli_fname != nullptr) ? self_info.dli_fname : "<null>");
        return ctx.stats;
    }

    ctx.self_base = reinterpret_cast<uintptr_t>(self_info.dli_fbase);
    ctx.expected_package = self_package;

    ::dl_iterate_phdr(PhdrCallback, &ctx);

    {
        std::lock_guard<std::mutex> plock(g_patch_mutex);
        unresolved_restores = g_pending_restore_count;
    }

    g_snapshot.RecordPass(ctx.has_dlpi_counters,
                          ctx.dlpi_adds,
                          ctx.dlpi_subs,
                          ctx.stats.failures,
                          unresolved_restores);

    const auto t1 = std::chrono::steady_clock::now();
    ctx.stats.elapsed_us =
        std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count();

    SHG_LOGI("[%s] Summary: seen=%zu scanned=%zu patched_mods=%zu "
             "(fix_loadlit=%zu, fix_pcreladdr_adr=%zu, already_patched=%zu) "
             "failures=%zu (restore_failures=%zu) elapsed=%.2f ms",
             phase_name,
             ctx.stats.modules_seen,
             ctx.stats.modules_scanned,
             ctx.stats.modules_patched,
             ctx.stats.loadlit_patched,
             ctx.stats.adr_patched,
             ctx.stats.already_patched,
             ctx.stats.failures,
             ctx.stats.restore_failures,
             static_cast<double>(ctx.stats.elapsed_us) / 1000.0);

    return ctx.stats;
#else
    PatchStats stats{};
    const auto t1 = std::chrono::steady_clock::now();
    stats.elapsed_us =
        std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count();
    SHG_LOGW("[%s] PatchLoadedMods is only supported on Linux/Android", phase_name);
    return stats;
#endif
}

}  // namespace SafeHookGuard
