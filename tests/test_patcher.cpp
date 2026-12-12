#include "patcher.hpp"

#include <cinttypes>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <vector>

#if defined(__linux__) || defined(__ANDROID__)
#include <elf.h>
#include <sys/mman.h>
#include <unistd.h>
#endif

namespace {

using namespace SafeHookGuard;

int g_failures = 0;

void CheckImpl(bool cond, int line, const char* fmt, ...) {
    if (cond) {
        return;
    }
    ++g_failures;
    std::fprintf(stderr, "FAIL (line %d): ", line);
    va_list ap;
    va_start(ap, fmt);
    std::vfprintf(stderr, fmt, ap);
    va_end(ap);
    std::fprintf(stderr, "\n");
}

#define CHECK(cond, ...) CheckImpl((cond), __LINE__, __VA_ARGS__)

constexpr uint32_t EncodeB(int32_t word_delta) noexcept {
    return 0x14000000u | (static_cast<uint32_t>(word_delta) & 0x03FFFFFFu);
}

// Applies all sites from `res` to a mutable copy of `words` and confirms re-scanning finds 0 sites.
void VerifyIdempotentPatch(const uint32_t* words, size_t count, const PatchScanResult& res) {
    std::vector<uint32_t> patched(words, words + count);
    for (size_t i = 0u; i < res.count; ++i) {
        const PatchSite& s = res.sites[i];
        CHECK(s.section_index == 0u && s.word_index < patched.size(),
              "patch site index out of range");
        CHECK(patched[s.word_index] == s.old_insn, "old_insn mismatch before apply");
        patched[s.word_index] = s.new_insn;
    }
    const PatchScanResult rescan = ScanCodeWords(patched.data(), patched.size());
    CHECK(!rescan.overflowed && !rescan.had_conflict && rescan.count == 0u,
          "re-scan after applying patches must yield 0 sites (got %zu)",
          rescan.count);
}

void TestEncodeAddSxtw() {
    CHECK(EncodeAddSxtw(1, 20, 12) == 0x8B2CC281u, "add x1, x20, w12, sxtw");
    CHECK(EncodeAddSxtw(10, 20, 10) == 0x8B2AC28Au, "add x10, x20, w10, sxtw");
    CHECK(EncodeAddSxtw(1, 19, 12) == 0x8B2CC261u, "add x1, x19, w12, sxtw");
    CHECK(EncodeAddSxtw(10, 19, 10) == 0x8B2AC26Au, "add x10, x19, w10, sxtw");
    CHECK(EncodeAddSxtw(1, 23, 12) == 0x8B2CC2E1u, "add x1, x23, w12, sxtw");
    CHECK(EncodeAddSxtw(8, 23, 8) == 0x8B28C2E8u, "add x8, x23, w8, sxtw");
    CHECK(EncodeAddSxtw(8, 19, 8) == 0x8B28C268u, "add x8, x19, w8, sxtw");
}

void TestPathFilter() {
    constexpr const char* kPkg = "com.beatgames.beatsaber";
    CHECK(IsTargetModPath("/data/user/0/com.beatgames.beatsaber/files/early_mods/libbsml.so", kPkg),
          "early_mods accepted");
    CHECK(IsTargetModPath("/data/user/0/com.beatgames.beatsaber/files/mods/libchroma.so", kPkg),
          "mods accepted");
    CHECK(IsTargetModPath("/data/user/0/com.beatgames.beatsaber/files/libs/libcustom-types.so", kPkg),
          "libs accepted");
    CHECK(IsTargetModPath("/data/data/com.beatgames.beatsaber/files/mods/libfoo.so", kPkg),
          "/data/data form accepted");
    CHECK(IsTargetModPath("/data/user/10/com.beatgames.beatsaber/files/mods/libfoo.so", kPkg),
          "multi-user uid accepted");

    CHECK(!IsTargetModPath("/data/user/0/com.beatgames.beatsaber/files/early_mods/libSafeHookGuard.so", kPkg),
          "self excluded");
    CHECK(!IsTargetModPath("/data/user/0/com.beatgames.beatsaber/files/libs/libsl2.so", kPkg),
          "libsl2 excluded");
    CHECK(!IsTargetModPath("/data/user/0/com.other.app/files/mods/libfoo.so", kPkg),
          "other package rejected");
    CHECK(!IsTargetModPath("/data/user/0/com.beatgames.beatsaber/files/shims/libqountersplusplus.so", kPkg),
          "shims dir rejected");
    CHECK(!IsTargetModPath("/data/user/0/com.beatgames.beatsaber/files/mods/sub/libfoo.so", kPkg),
          "nested subdir rejected");
    CHECK(!IsTargetModPath("/data/user/0/com.beatgames.beatsaber/files/mods/../mods/libfoo.so", kPkg),
          "dot-dot traversal rejected");
    CHECK(!IsTargetModPath("/data/user/0/com.beatgames.beatsaber/files/mods/foo.so", kPkg),
          "non-lib prefix rejected");
    CHECK(!IsTargetModPath("/data/user/0/com.beatgames.beatsaber/files/mods/libfoo.txt", kPkg),
          "non-.so suffix rejected");
    CHECK(!IsTargetModPath("/system/lib64/libc.so", kPkg), "system lib rejected");
    CHECK(!IsTargetModPath(nullptr, kPkg) && !IsTargetModPath("", kPkg), "null/empty rejected");
}

void TestSnapshotTracker() {
    SnapshotTracker tr{};
    CHECK(!tr.ShouldSkip(true, 10, 0), "fresh tracker must not skip");
    tr.RecordPass(true, 10, 0, 0, 0);
    CHECK(tr.ShouldSkip(true, 10, 0), "clean unchanged snapshot skips");
    CHECK(!tr.ShouldSkip(true, 11, 0), "new dlopen invalidates skip");
    CHECK(!tr.ShouldSkip(true, 10, 1), "dlclose invalidates skip");
    CHECK(!tr.ShouldSkip(false, 10, 0), "missing counters never skip");

    tr.RecordPass(true, 10, 0, 1, 0);
    CHECK(!tr.ShouldSkip(true, 10, 0), "failure invalidates snapshot");
    tr.RecordPass(true, 10, 0, 0, 1);
    CHECK(!tr.ShouldSkip(true, 10, 0), "unresolved restore invalidates snapshot");
}

void TestScanFixLoadLit() {
    // 1. Real Clang pattern from BeatTogether / BSML / CustomTypes / 117+ Quest mods
    {
        const uint32_t code[] = {
            0x12BFE00Au,  // mov  w10, #0xffffff
            0x528000E9u,  // mov  w9, #7
            0xF94017EBu,  // ldr  x11, [sp, #0x28]
            0x13035E6Cu,  // sbfx w12, w19, #3, #21
            0xCB0B0288u,  // sub  x8, x20, x11
            0x121E758Cu,  // and  w12, w12, #0xfffffffc
            0xD342FD0Fu,  // lsr  x15, x8, #2
            0x8B140181u,  // add  x1, x12, x20        <-- target (idx 7)
            0xEB01017Fu,  // cmp  x11, x1
        };
        const PatchScanResult res = ScanCodeWords(code, sizeof(code) / sizeof(code[0]));
        CHECK(!res.overflowed && !res.had_conflict && res.count == 1u,
              "standard fix_loadlit must match 1 site (got %zu)",
              res.count);
        if (res.count == 1u) {
            CHECK(res.sites[0].kind == PatchKind::FixLoadLit, "kind == FixLoadLit");
            CHECK(res.sites[0].word_index == 7u, "word_index == 7");
            CHECK(res.sites[0].new_insn == EncodeAddSxtw(1, 20, 12), "encoded add x1, x20, w12, sxtw");
            VerifyIdempotentPatch(code, sizeof(code) / sizeof(code[0]), res);
        }
    }

    // 2. Real Clang pattern from FakeId / HidePacks (`mov`+`movk` between `sbfx` and `and`)
    {
        const uint32_t code[] = {
            0x12BFE00Au,  // mov  w10, #0xffffff
            0x528000E9u,  // mov  w9, #7
            0xF94027EBu,  // ldr  x11, [sp, #0x48]
            0x13035F6Cu,  // sbfx w12, w27, #3, #21
            0x528403EFu,  // mov  w15, #0x201f
            0x72BAA06Fu,  // movk w15, #0xd503, lsl #16
            0xCB0B0268u,  // sub  x8, x19, x11
            0x121E758Cu,  // and  w12, w12, #0xfffffffc
            0xD342FD10u,  // lsr  x16, x8, #2
            0x8B130181u,  // add  x1, x12, x19        <-- target (idx 9)
            0xEB01017Fu,  // cmp  x11, x1
        };
        const PatchScanResult res = ScanCodeWords(code, sizeof(code) / sizeof(code[0]));
        CHECK(res.count == 1u && res.sites[0].word_index == 9u &&
                  res.sites[0].new_insn == EncodeAddSxtw(1, 19, 12),
              "FakeId/HidePacks fix_loadlit with mov+movk must match");
        VerifyIdempotentPatch(code, sizeof(code) / sizeof(code[0]), res);
    }

    // 3. Real Clang pattern from MappingExtensions (`cmp` at +2 after `add`, base = x23)
    {
        const uint32_t code[] = {
            0x12BFE00Au,  // mov  w10, #0xffffff
            0x528000E9u,  // mov  w9, #7
            0xF9401BEBu,  // ldr  x11, [sp, #0x30]
            0x13035F8Cu,  // sbfx w12, w28, #3, #21
            0x121E758Cu,  // and  w12, w12, #0xfffffffc
            0x8B170181u,  // add  x1, x12, x23        <-- target (idx 5)
            0xCB0B02E8u,  // sub  x8, x23, x11
            0xEB01017Fu,  // cmp  x11, x1
        };
        const PatchScanResult res = ScanCodeWords(code, sizeof(code) / sizeof(code[0]));
        CHECK(res.count == 1u && res.sites[0].word_index == 5u &&
                  res.sites[0].new_insn == EncodeAddSxtw(1, 23, 12),
              "MappingExtensions fix_loadlit with +2 cmp must match");
        VerifyIdempotentPatch(code, sizeof(code) / sizeof(code[0]), res);
    }

    // 4. Negative controls: missing anchor or missing `cmp` must NOT match
    {
        const uint32_t no_anchor[] = {
            0xD503201Fu,  // nop
            0x13035E6Cu,  // sbfx w12, w19, #3, #21
            0x121E758Cu,  // and  w12, w12, #0xfffffffc
            0x8B140181u,  // add  x1, x12, x20
            0xEB01017Fu,  // cmp  x11, x1
        };
        CHECK(ScanCodeWords(no_anchor, 5u).count == 0u, "fix_loadlit without anchors rejected");

        const uint32_t no_cmp[] = {
            0x12BFE00Au,  // mov  w10, #0xffffff
            0x528000E9u,  // mov  w9, #7
            0x13035E6Cu,  // sbfx w12, w19, #3, #21
            0x121E758Cu,  // and  w12, w12, #0xfffffffc
            0x8B140181u,  // add  x1, x12, x20
            0xD65F03C0u,  // ret
        };
        CHECK(ScanCodeWords(no_cmp, 6u).count == 0u, "fix_loadlit without cmp rejected");
    }
}

void TestScanFixPcRelAddrAdr() {
    // 1. Real 64-bit `and x + bfxil x` pattern (149/190 Quest mods)
    {
        const uint32_t code[] = {
            0x52A2000Bu,  // mov   w11, #0x10000000
            0x6B0B015Fu,  // cmp   w10, w11
            0x54000C21u,  // b.ne  +0x184
            0x13035E6Au,  // sbfx  w10, w19, #3, #21
            0xF9401BECu,  // ldr   x12, [sp, #0x30]
            0x927E754Au,  // and   x10, x10, #0xfffffffc
            0xB35D7A6Au,  // bfxil x10, x19, #29, #2
            0x8B14014Au,  // add   x10, x10, x20       <-- target (idx 7)
            0xEB0A013Fu,  // cmp   x9, x10
        };
        const PatchScanResult res = ScanCodeWords(code, sizeof(code) / sizeof(code[0]));
        CHECK(res.count == 1u && res.sites[0].kind == PatchKind::FixPcRelAddrAdr &&
                  res.sites[0].word_index == 7u &&
                  res.sites[0].new_insn == EncodeAddSxtw(10, 20, 10),
              "64-bit bfxil op_adr must match");
        VerifyIdempotentPatch(code, sizeof(code) / sizeof(code[0]), res);
    }

    // 2. Real 32-bit `bfxil w` pattern (41/190 Quest mods: CustomModels, Airbuds Search, etc.)
    {
        const uint32_t code[] = {
            0x52A2000Bu,  // mov   w11, #0x10000000
            0x6B0B015Fu,  // cmp   w10, w11
            0x54000C01u,  // b.ne  +0x180
            0x13035E6Au,  // sbfx  w10, w19, #3, #21
            0xF9401BECu,  // ldr   x12, [sp, #0x30]
            0x331D7A6Au,  // bfxil w10, w19, #29, #2
            0x8B14014Au,  // add   x10, x10, x20       <-- target (idx 6)
            0xEB0A013Fu,  // cmp   x9, x10
        };
        const PatchScanResult res = ScanCodeWords(code, sizeof(code) / sizeof(code[0]));
        CHECK(res.count == 1u && res.sites[0].kind == PatchKind::FixPcRelAddrAdr &&
                  res.sites[0].word_index == 6u &&
                  res.sites[0].new_insn == EncodeAddSxtw(10, 20, 10),
              "32-bit bfxil op_adr must match");
        VerifyIdempotentPatch(code, sizeof(code) / sizeof(code[0]), res);
    }

    // 3. Real CongXinJian / MappingExtensions pattern (`str` + `ldp` between `sbfx` and `and`)
    {
        const uint32_t code[] = {
            0x52A20009u,  // mov   w9, #0x10000000
            0x6B09011Fu,  // cmp   w8, w9
            0x54000841u,  // b.ne  +0x108
            0x13035EA8u,  // sbfx  w8, w21, #3, #21
            0xF90007FAu,  // str   x26, [sp, #8]
            0xA943ABE9u,  // ldp   x9, x10, [sp, #0x38]
            0x927E7508u,  // and   x8, x8, #0xfffffffc
            0xB35D7AA8u,  // bfxil x8, x21, #29, #2
            0x8B130108u,  // add   x8, x8, x19         <-- target (idx 8)
            0xEB08013Fu,  // cmp   x9, x8
        };
        const PatchScanResult res = ScanCodeWords(code, sizeof(code) / sizeof(code[0]));
        CHECK(res.count == 1u && res.sites[0].word_index == 8u &&
                  res.sites[0].new_insn == EncodeAddSxtw(8, 19, 8),
              "CongXinJian op_adr with str+ldp must match");
        VerifyIdempotentPatch(code, sizeof(code) / sizeof(code[0]), res);
    }

    // 4. Negative controls: rd == rn or missing anchor
    {
        const uint32_t self_rn[] = {
            0x52A2000Bu,  // mov   w11, #0x10000000
            0x13035D4Au,  // sbfx  w10, w10, #3, #21 (rd == rn)
            0x331D794Au,  // bfxil w10, w10, #29, #2
            0x8B14014Au,  // add   x10, x10, x20
            0xEB0A013Fu,  // cmp   x9, x10
        };
        CHECK(ScanCodeWords(self_rn, 5u).count == 0u, "op_adr with rd == rn rejected");
    }
}

void TestAlreadyFixedPatterns() {
    // 1. Fused `add ..., sxtw` (libCongXinJian.so / libjdfixer.so / libsongcore.so)
    {
        const uint32_t code[] = {
            0x12BFE00Au, 0x528000E9u, 0x13035F6Cu, 0x121E758Cu, 0x8B2CC301u, 0xEB01017Fu,
            0x52A2000Au, 0x13035F69u, 0x331D7B69u, 0x8B29C309u, 0xEB09011Fu,
        };
        CHECK(ScanCodeWords(code, sizeof(code) / sizeof(code[0])).count == 0u,
              "fused add ..., sxtw must report 0 sites");
    }

    // 2. Explicit `sxtw` before `add` / before 64-bit `bfxil` (BeatLeader 0.9.666 & libspotify-search.so)
    {
        const uint32_t bl_loadlit[] = {
            0x12BFE00Au,  // mov  w10, #0xffffff
            0x528000E9u,  // mov  w9, #7
            0xF94017EBu,  // ldr  x11, [sp, #0x28]
            0x13035E6Cu,  // sbfx w12, w19, #3, #21
            0x121E758Cu,  // and  w12, w12, #0xfffffffc
            0x93407D8Cu,  // sxtw x12, w12
            0x8B140181u,  // add  x1, x12, x20 (already sign-extended!)
            0xEB01017Fu,  // cmp  x11, x1
        };
        CHECK(ScanCodeWords(bl_loadlit, 8u).count == 0u,
              "BeatLeader 0.9.666 sxtw-fixed fix_loadlit must report 0 sites");

        const uint32_t bl_adr[] = {
            0x52A2000Bu,  // mov   w11, #0x10000000
            0x6B0B015Fu,  // cmp   w10, w11
            0x54000C41u,  // b.ne  +0x188
            0x13035E6Au,  // sbfx  w10, w19, #3, #21
            0x121E754Au,  // and   w10, w10, #0xfffffffc
            0x93407D4Au,  // sxtw  x10, w10
            0xB35D7A6Au,  // bfxil x10, x19, #29, #2 (preserves sign-extended upper 32 bits!)
            0x8B14014Au,  // add   x10, x10, x20
            0xEB0A013Fu,  // cmp   x9, x10
        };
        CHECK(ScanCodeWords(bl_adr, 9u).count == 0u,
              "BeatLeader 0.9.666 pre-bfxil sxtw-fixed op_adr must report 0 sites");

        // 3. `op_adrp` (`add x10, x11, x10, lsl #12`) from BeatLeader 0.9.666
        const uint32_t bl_adrp[] = {
            0x52A2000Bu,  // mov   w11, #0x10000000
            0x13035E6Au,  // sbfx  w10, w19, #3, #21
            0x9274CE8Bu,  // and   x11, x20, #~0xfff
            0x331D7A6Au,  // bfxil w10, w19, #29, #2
            0x93407D4Au,  // sxtw  x10, w10
            0x8B0A316Au,  // add   x10, x11, x10, lsl #12
            0xEB0A017Fu,  // cmp   x11, x10
        };
        CHECK(ScanCodeWords(bl_adrp, 7u).count == 0u, "op_adrp must report 0 sites");
    }

    // 4. `sxtw` followed by 32-bit `bfxil w10` wipes upper 32 bits -> STILL buggy and MUST match!
    {
        const uint32_t wiped_by_w32_bfxil[] = {
            0x52A2000Bu,  // mov   w11, #0x10000000
            0x13035E6Au,  // sbfx  w10, w19, #3, #21
            0x93407D4Au,  // sxtw  x10, w10
            0x331D7A6Au,  // bfxil w10, w19, #29, #2 (32-bit write zero-extends x10!)
            0x8B14014Au,  // add   x10, x10, x20
            0xEB0A013Fu,  // cmp   x9, x10
        };
        CHECK(ScanCodeWords(wiped_by_w32_bfxil, 6u).count == 1u,
              "32-bit bfxil clears upper 32 bits after sxtw and must still match");
    }
}

void TestControlFlowClobbersAndBranches() {
    // 1. Branch between `and` and `add` breaks basic block
    {
        const uint32_t code[] = {
            0x12BFE00Au, 0x528000E9u, 0x13035E6Cu, 0x121E758Cu,
            0x54000040u,  // b.eq +8
            0x8B140181u, 0xEB01017Fu,
        };
        CHECK(ScanCodeWords(code, 7u).count == 0u, "branch inside window rejected");
    }

    // 2. Clobbering `w12` before `add` rejects match
    {
        const uint32_t code[] = {
            0x12BFE00Au, 0x528000E9u, 0x13035E6Cu, 0x121E758Cu,
            0x5280002Cu,  // mov w12, #1 (clobbers offset!)
            0x8B140181u, 0xEB01017Fu,
        };
        CHECK(ScanCodeWords(code, 7u).count == 0u, "offset register clobber rejected");
    }

    // 3. Clobbering `rn` (w19) before `bfxil` rejects op_adr match
    {
        const uint32_t code[] = {
            0x52A2000Bu, 0x13035E6Au,
            0x52800033u,  // mov w19, #1 (clobbers instruction word!)
            0x331D7A6Au, 0x8B14014Au, 0xEB0A013Fu,
        };
        CHECK(ScanCodeWords(code, 6u).count == 0u, "rn clobber before bfxil rejected");
    }

    // 4. External branch jumping into `(sbfx_va, cmp_va]` (same section AND cross-section) rejected
    {
        const uint32_t same_sec[] = {
            EncodeB(4),   // jumps to index 4 (`and`), mid-sequence!
            0x12BFE00Au, 0x528000E9u, 0x13035E6Cu, 0x121E758Cu, 0x8B140181u, 0xEB01017Fu,
        };
        CHECK(ScanCodeWords(same_sec, 7u).count == 0u,
              "same-section external branch into mid-sequence rejected");

        const uint32_t sec0[] = { EncodeB(0x100 / 4 + 3) };  // vaddr 0x100 -> 0x20c (`and`)
        const uint32_t sec1[] = {
            0x12BFE00Au, 0x528000E9u, 0x13035E6Cu, 0x121E758Cu, 0x8B140181u, 0xEB01017Fu,
        };
        const CodeSectionView views[2] = {
            {0x100u, sec0, 1u},
            {0x200u, sec1, 6u},
        };
        CHECK(ScanCodeSections(views, 2u).count == 0u,
              "cross-section branch into mid-sequence rejected");
    }

    // 5. Overflow (> kMaxSitesPerSegment) fails closed with count == 0
    {
        std::vector<uint32_t> many;
        for (size_t n = 0u; n < PatchScanResult::kMaxSitesPerSegment + 1u; ++n) {
            many.push_back(0x12BFE00Au);
            many.push_back(0x528000E9u);
            many.push_back(0x13035E6Cu);
            many.push_back(0x121E758Cu);
            many.push_back(0x8B140181u);
            many.push_back(0xEB01017Fu);
        }
        const PatchScanResult res = ScanCodeWords(many.data(), many.size());
        CHECK(res.overflowed && res.count == 0u, "overflow must fail closed with count == 0");
    }
}

#if defined(__aarch64__) && (defined(__linux__) || defined(__ANDROID__))
void TestLiveMprotectAndExecute() {
    const long ps = ::sysconf(_SC_PAGESIZE);
    const size_t page_size = (ps > 0) ? static_cast<size_t>(ps) : 4096u;

    void* page = ::mmap(nullptr,
                        page_size,
                        PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS,
                        -1,
                        0);
    CHECK(page != MAP_FAILED, "mmap private code page");
    if (page == MAP_FAILED) {
        return;
    }

    // Tiny function: uint64_t fn(uint64_t base, uint32_t raw_off)
    //   and w1, w1, #0xfffffffc   ; clears upper 32 bits (buggy uint32_t zero-extension!)
    //   add x0, x0, x1            ; patched -> add x0, x0, w1, sxtw
    //   ret
    auto* code = static_cast<uint32_t*>(page);
    code[0] = 0x121E7421u;  // and w1, w1, #0xfffffffc
    code[1] = 0x8B010000u;  // add x0, x0, x1
    code[2] = 0xD65F03C0u;  // ret

    __builtin___clear_cache(reinterpret_cast<char*>(code), reinterpret_cast<char*>(code + 3));
    CHECK(::mprotect(page, page_size, PROT_READ | PROT_EXEC) == 0, "mprotect RX");

    using Fn = uint64_t (*)(uint64_t, uint32_t);
    auto fn = reinterpret_cast<Fn>(page);

    const uint64_t base = 0x0000007000001000ull;
    const uint32_t neg4 = 0xFFFFFFFCu;  // -4 as int32_t
    CHECK(fn(base, neg4) == base + 0xFFFFFFFCull, "before patch: buggy +4GB wrap reproduced");

    const uint32_t patched_insn = EncodeAddSxtw(0, 0, 1);
    int err = 0;
    CHECK(ApplyPatchInMemory(&code[1], 0x8B010000u, patched_insn, &err) == ApplyStatus::Patched,
          "live ApplyPatchInMemory succeeded (errno=%d)",
          err);
    CHECK(fn(base, neg4) == base - 4ull, "after patch: negative offset signs cleanly to base - 4");
    CHECK(ApplyPatchInMemory(&code[1], 0x8B010000u, patched_insn, &err) == ApplyStatus::AlreadyPatched,
          "second ApplyPatchInMemory returns AlreadyPatched");
    CHECK(ApplyPatchInMemory(&code[0], 0xD503201Fu, patched_insn, &err) == ApplyStatus::VerifyMismatch,
          "wrong expected_old on unpatched word returns VerifyMismatch");

    ::munmap(page, page_size);

    // MAP_SHARED page must be rejected by QueryPageProtInfo
    void* shared = ::mmap(nullptr,
                          page_size,
                          PROT_READ | PROT_WRITE,
                          MAP_SHARED | MAP_ANONYMOUS,
                          -1,
                          0);
    if (shared != MAP_FAILED) {
        auto* scode = static_cast<uint32_t*>(shared);
        scode[0] = 0x8B010000u;
        if (::mprotect(shared, page_size, PROT_READ | PROT_EXEC) == 0) {
            CHECK(ApplyPatchInMemory(&scode[0], 0x8B010000u, patched_insn, &err) ==
                      ApplyStatus::QueryProtFailed,
                  "MAP_SHARED RX page rejected");
        }
        ::munmap(shared, page_size);
    }
}
#endif

#if defined(__linux__) || defined(__ANDROID__)
int ScanElfBuffer(const uint8_t* data, size_t size, const char* label, size_t* out_total) {
    if (out_total != nullptr) {
        *out_total = 0u;
    }
    if (data == nullptr || size < sizeof(Elf64_Ehdr)) {
        return 1;
    }
    Elf64_Ehdr eh{};
    std::memcpy(&eh, data, sizeof(eh));
    if (std::memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
        eh.e_ident[EI_CLASS] != ELFCLASS64 ||
        eh.e_ident[EI_DATA] != ELFDATA2LSB ||
        eh.e_type != ET_DYN ||
        eh.e_machine != EM_AARCH64 ||
        eh.e_phentsize != sizeof(Elf64_Phdr) ||
        eh.e_phnum == 0u) {
        return 1;
    }

    const uint64_t ph_bytes =
        static_cast<uint64_t>(eh.e_phnum) * static_cast<uint64_t>(sizeof(Elf64_Phdr));
    if (eh.e_phoff < sizeof(Elf64_Ehdr) || eh.e_phoff > size || ph_bytes > size - eh.e_phoff) {
        return 1;
    }

    std::vector<Elf64_Phdr> phdrs(eh.e_phnum);
    std::memcpy(phdrs.data(), data + eh.e_phoff, static_cast<size_t>(ph_bytes));
    size_t pt_load_count = 0u;
    for (const Elf64_Phdr& ph : phdrs) {
        if (ph.p_type != PT_LOAD) continue;
        ++pt_load_count;
        if (ph.p_filesz > ph.p_memsz || ph.p_offset > size ||
            ph.p_filesz > size - ph.p_offset || ph.p_vaddr > UINT64_MAX - ph.p_memsz) {
            return 1;
        }
    }
    if (pt_load_count == 0u) {
        return 1;
    }

    struct Range {
        uint64_t vaddr;
        uint64_t offset;
        uint64_t size;
    };
    std::vector<Range> ranges;

    if (eh.e_shnum == 0u && eh.e_shoff == 0u) {
        for (const Elf64_Phdr& ph : phdrs) {
            if (ph.p_type == PT_LOAD && (ph.p_flags & (PF_R | PF_X)) == (PF_R | PF_X) &&
                ph.p_filesz >= 4u) {
                ranges.push_back(Range{ph.p_vaddr, ph.p_offset, ph.p_filesz});
            }
        }
    } else {
        const uint64_t sh_bytes =
            static_cast<uint64_t>(eh.e_shnum) * static_cast<uint64_t>(sizeof(Elf64_Shdr));
        if (eh.e_shnum == 0u || eh.e_shoff < sizeof(Elf64_Ehdr) ||
            eh.e_shentsize != sizeof(Elf64_Shdr) ||
            eh.e_shoff > size || sh_bytes > size - eh.e_shoff) {
            return 1;
        }
        for (uint16_t i = 0; i < eh.e_shnum; ++i) {
            Elf64_Shdr sh{};
            std::memcpy(&sh, data + eh.e_shoff + static_cast<size_t>(i) * sizeof(Elf64_Shdr), sizeof(sh));
            constexpr uint64_t kAllocExec = SHF_ALLOC | SHF_EXECINSTR;
            if (sh.sh_type != SHT_PROGBITS || (sh.sh_flags & kAllocExec) != kAllocExec ||
                sh.sh_size == 0u) {
                continue;
            }
            if (sh.sh_offset > size || sh.sh_size > size - sh.sh_offset) {
                return 1;
            }
            bool inside_rx = false;
            for (const Elf64_Phdr& ph : phdrs) {
                if (ph.p_type == PT_LOAD && (ph.p_flags & (PF_R | PF_X)) == (PF_R | PF_X) &&
                    sh.sh_addr >= ph.p_vaddr && sh.sh_offset >= ph.p_offset &&
                    (sh.sh_addr - ph.p_vaddr) == (sh.sh_offset - ph.p_offset) &&
                    (sh.sh_addr - ph.p_vaddr) <= ph.p_filesz &&
                    sh.sh_size <= ph.p_filesz - (sh.sh_addr - ph.p_vaddr)) {
                    inside_rx = true;
                    break;
                }
            }
            if (!inside_rx) {
                return 1;
            }
            ranges.push_back(Range{sh.sh_addr, sh.sh_offset, sh.sh_size});
        }
    }

    if (ranges.size() > kMaxExecSectionsPerModule) {
        return 1;
    }

    std::vector<std::vector<uint32_t>> buffers;
    std::vector<CodeSectionView> views;
    buffers.reserve(ranges.size());
    views.reserve(ranges.size());
    for (const Range& r : ranges) {
        const size_t align_delta = static_cast<size_t>((4u - (r.vaddr & 3u)) & 3u);
        if (align_delta >= r.size) continue;
        const size_t word_count = static_cast<size_t>((r.size - align_delta) / 4u);
        if (word_count == 0u) continue;
        buffers.emplace_back(word_count);
        std::memcpy(buffers.back().data(),
                    data + static_cast<size_t>(r.offset) + align_delta,
                    word_count * sizeof(uint32_t));
        views.push_back(CodeSectionView{r.vaddr + align_delta, buffers.back().data(), word_count});
    }

    const PatchScanResult res = ScanCodeSections(views.data(), views.size());
    if (res.overflowed || res.had_conflict) {
        return 1;
    }
    if (out_total != nullptr) {
        *out_total = res.count;
    }
    if (label != nullptr) {
        for (size_t i = 0u; i < res.count; ++i) {
            const PatchSite& s = res.sites[i];
            std::printf("%s: %s @ 0x%" PRIx64 " (0x%08" PRIx32 " -> 0x%08" PRIx32
                        " add x%u, x%u, w%u, sxtw)\n",
                        label,
                        PatchKindName(s.kind),
                        s.vaddr,
                        s.old_insn,
                        s.new_insn,
                        static_cast<unsigned>(s.rd),
                        static_cast<unsigned>(s.base_reg),
                        static_cast<unsigned>(s.offset_reg));
        }
    }
    return 0;
}

void TestElfSectionFiltering() {
    // ELF with shared RX PT_LOAD containing .rodata (with fake branch targeting .text) + .text:
    // .rodata must be excluded so the real site in .text matches cleanly.
    const uint64_t rodata_off = 0x100u;
    const uint64_t text_off = 0x120u;
    const uint64_t shdr_off = 0x180u;
    std::vector<uint8_t> elf(shdr_off + 3u * sizeof(Elf64_Shdr), 0);

    Elf64_Ehdr eh{};
    std::memcpy(eh.e_ident, ELFMAG, SELFMAG);
    eh.e_ident[EI_CLASS] = ELFCLASS64;
    eh.e_ident[EI_DATA] = ELFDATA2LSB;
    eh.e_ident[EI_VERSION] = EV_CURRENT;
    eh.e_type = ET_DYN;
    eh.e_machine = EM_AARCH64;
    eh.e_version = EV_CURRENT;
    eh.e_ehsize = sizeof(Elf64_Ehdr);
    eh.e_phoff = sizeof(Elf64_Ehdr);
    eh.e_phentsize = sizeof(Elf64_Phdr);
    eh.e_phnum = 1;
    eh.e_shoff = shdr_off;
    eh.e_shentsize = sizeof(Elf64_Shdr);
    eh.e_shnum = 3;

    Elf64_Phdr ph{};
    ph.p_type = PT_LOAD;
    ph.p_flags = PF_R | PF_X;
    ph.p_offset = 0u;
    ph.p_vaddr = 0u;
    ph.p_filesz = shdr_off;
    ph.p_memsz = shdr_off;

    const uint32_t fake_rodata_branch = EncodeB(12);  // 0x100 -> 0x130 (`and`)
    std::memcpy(elf.data() + rodata_off, &fake_rodata_branch, sizeof(fake_rodata_branch));

    const uint32_t text_words[6] = {
        0x12BFE00Au, 0x528000E9u, 0x13035E6Cu, 0x121E758Cu, 0x8B140181u, 0xEB01017Fu,
    };
    std::memcpy(elf.data() + text_off, text_words, sizeof(text_words));

    Elf64_Shdr sh_null{};
    Elf64_Shdr sh_rodata{};
    sh_rodata.sh_type = SHT_PROGBITS;
    sh_rodata.sh_flags = SHF_ALLOC;
    sh_rodata.sh_addr = rodata_off;
    sh_rodata.sh_offset = rodata_off;
    sh_rodata.sh_size = 16u;

    Elf64_Shdr sh_text{};
    sh_text.sh_type = SHT_PROGBITS;
    sh_text.sh_flags = SHF_ALLOC | SHF_EXECINSTR;
    sh_text.sh_addr = text_off;
    sh_text.sh_offset = text_off;
    sh_text.sh_size = sizeof(text_words);

    std::memcpy(elf.data(), &eh, sizeof(eh));
    std::memcpy(elf.data() + sizeof(eh), &ph, sizeof(ph));
    std::memcpy(elf.data() + shdr_off, &sh_null, sizeof(sh_null));
    std::memcpy(elf.data() + shdr_off + sizeof(Elf64_Shdr), &sh_rodata, sizeof(sh_rodata));
    std::memcpy(elf.data() + shdr_off + 2u * sizeof(Elf64_Shdr), &sh_text, sizeof(sh_text));

    size_t total = 0u;
    CHECK(ScanElfBuffer(elf.data(), elf.size(), nullptr, &total) == 0 && total == 1u,
          "ELF section filtering excludes .rodata and matches .text (total=%zu)",
          total);

    // Corrupt sh_text.sh_offset so (sh_addr - p_vaddr) != (sh_offset - p_offset) -> rejected
    sh_text.sh_offset = text_off + 4u;
    std::memcpy(elf.data() + shdr_off + 2u * sizeof(Elf64_Shdr), &sh_text, sizeof(sh_text));
    CHECK(ScanElfBuffer(elf.data(), elf.size(), nullptr, nullptr) != 0,
          "inconsistent SHF_EXECINSTR mapping rejected");
}

int ScanElfFile(const char* path) {
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs) {
        std::fprintf(stderr, "Cannot open %s\n", path);
        return 2;
    }
    const std::streampos end_pos = ifs.tellg();
    if (end_pos < 0) {
        std::fprintf(stderr, "Failed to query size of %s\n", path);
        return 2;
    }
    const auto size = static_cast<size_t>(end_pos);
    ifs.seekg(0, std::ios::beg);
    std::vector<uint8_t> buf(size);
    if (size > 0u && !ifs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(size))) {
        std::fprintf(stderr, "Read error on %s\n", path);
        return 2;
    }

    size_t total = 0u;
    const int rc = ScanElfBuffer(buf.data(), buf.size(), path, &total);
    if (rc != 0) {
        std::fprintf(stderr, "ELF scan failed (rc=%d) for %s\n", rc, path);
        return rc;
    }
    std::printf("TOTAL_SITES=%zu\n", total);
    return 0;
}
#endif

}  // namespace

int main(int argc, char** argv) {
    if (argc > 1) {
#if defined(__linux__) || defined(__ANDROID__)
        if (argc == 3 && std::strcmp(argv[1], "--scan-file") == 0) {
            return ScanElfFile(argv[2]);
        }
#endif
        std::fprintf(stderr, "Usage: %s [--scan-file <elf64-aarch64.so>]\n",
                     (argc > 0 && argv[0] != nullptr) ? argv[0] : "test_patcher");
        return 2;
    }

    TestEncodeAddSxtw();
    TestPathFilter();
    TestSnapshotTracker();
    TestScanFixLoadLit();
    TestScanFixPcRelAddrAdr();
    TestAlreadyFixedPatterns();
    TestControlFlowClobbersAndBranches();
#if defined(__linux__) || defined(__ANDROID__)
    TestElfSectionFiltering();
#endif
#if defined(__aarch64__) && (defined(__linux__) || defined(__ANDROID__))
    TestLiveMprotectAndExecute();
#endif

    if (g_failures == 0) {
        std::printf("ALL TESTS PASSED\n");
        return 0;
    }
    std::fprintf(stderr, "TESTS FAILED: %d failure(s)\n", g_failures);
    return 1;
}
