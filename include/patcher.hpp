#pragma once

#include <cstddef>
#include <cstdint>

namespace SafeHookGuard {

constexpr size_t kMaxExecSectionsPerModule = 32u;

enum class PatchKind : uint8_t {
    FixLoadLit,
    FixPcRelAddrAdr,
};

enum class ApplyStatus : uint8_t {
    Patched,          // Instruction patched and original page permissions restored.
    AlreadyPatched,   // Target instruction already equals new_insn; no write performed.
    VerifyMismatch,   // Target instruction did not match expected_old (pre- or post-mprotect).
    QueryProtFailed,  // Could not verify current RX/private/BTI mapping permissions.
    ProtectFailed,    // mprotect to RWX failed; original permissions untouched, no write performed.
    RestoreFailed,    // Restoring original page permissions failed (critical; target may or may not have been written).
    Unsupported,      // Platform does not support in-memory patching.
};

struct CodeSectionView {
    uint64_t vaddr = 0;  // ELF-relative virtual address corresponding to words[0] (4-byte aligned).
    const uint32_t* words = nullptr;
    size_t word_count = 0;
};

struct PatchSite {
    size_t section_index = 0;
    size_t word_index = 0;
    uint64_t vaddr = 0;
    uint32_t old_insn = 0;
    uint32_t new_insn = 0;
    PatchKind kind = PatchKind::FixLoadLit;
    uint8_t rd = 0;
    uint8_t base_reg = 0;
    uint8_t offset_reg = 0;
};

/// Fixed-capacity scan output (zero heap allocation; safe under -fno-exceptions).
/// If `overflowed` is true, `count` is guaranteed to be 0 so incomplete results are never applied.
struct PatchScanResult {
    static constexpr size_t kMaxSitesPerSegment = 32u;

    PatchSite sites[kMaxSitesPerSegment]{};
    size_t count = 0;
    bool overflowed = false;
    bool had_conflict = false;
};

/// Tracks `dlpi_adds`/`dlpi_subs` across passes to skip redundant scans only when no shared
/// library was loaded/unloaded, the prior pass had zero failures, and no page-protection
/// restore failure remains unresolved.
struct SnapshotTracker {
    bool has_clean_snapshot = false;
    bool has_unresolved_restore_failure = false;
    unsigned long long last_dlpi_adds = 0;
    unsigned long long last_dlpi_subs = 0;

    constexpr bool ShouldSkip(bool has_counters,
                              unsigned long long adds,
                              unsigned long long subs) const noexcept {
        return has_clean_snapshot &&
               !has_unresolved_restore_failure &&
               has_counters &&
               adds > 0u &&
               adds == last_dlpi_adds &&
               subs == last_dlpi_subs;
    }

    constexpr void RecordPass(bool has_counters,
                              unsigned long long adds,
                              unsigned long long subs,
                              size_t failures,
                              size_t unresolved_restore_count) noexcept {
        has_unresolved_restore_failure = (unresolved_restore_count > 0u);
        if (has_counters && adds > 0u && failures == 0u && !has_unresolved_restore_failure) {
            has_clean_snapshot = true;
            last_dlpi_adds = adds;
            last_dlpi_subs = subs;
        } else {
            has_clean_snapshot = false;
        }
    }
};

struct PatchStats {
    size_t modules_seen = 0;
    size_t modules_scanned = 0;
    size_t modules_patched = 0;
    size_t loadlit_patched = 0;
    size_t adr_patched = 0;
    size_t already_patched = 0;
    size_t failures = 0;
    size_t restore_failures = 0;
    int64_t elapsed_us = 0;
    bool skipped_unchanged = false;
};

/// Encode ARM64 `ADD (extended register)`: `add Xd, Xn, Wm, sxtw`.
/// Precondition: rd < 31, rn < 31, rm < 31.
constexpr uint32_t EncodeAddSxtw(uint8_t rd, uint8_t rn, uint8_t rm) noexcept {
    return 0x8B20C000u |
           (static_cast<uint32_t>(rm & 0x1Fu) << 16) |
           (static_cast<uint32_t>(rn & 0x1Fu) << 5) |
           static_cast<uint32_t>(rd & 0x1Fu);
}

/// Returns human-readable name of PatchKind.
constexpr const char* PatchKindName(PatchKind kind) noexcept {
    return kind == PatchKind::FixLoadLit ? "fix_loadlit" : "fix_pcreladdr_adr";
}

/// Returns human-readable name of ApplyStatus.
constexpr const char* ApplyStatusName(ApplyStatus status) noexcept {
    switch (status) {
        case ApplyStatus::Patched:
            return "patched";
        case ApplyStatus::AlreadyPatched:
            return "already_patched";
        case ApplyStatus::VerifyMismatch:
            return "verify_mismatch";
        case ApplyStatus::QueryProtFailed:
            return "query_prot_failed";
        case ApplyStatus::ProtectFailed:
            return "protect_failed";
        case ApplyStatus::RestoreFailed:
            return "restore_failed";
        case ApplyStatus::Unsupported:
            return "unsupported";
    }
    return "unknown";
}

/// Pure, zero-allocation AArch64 instruction scanner across all executable sections of a
/// module. Checks cross-section PC-relative direct branches (including sections smaller
/// than 16 bytes) by virtual address, basic-block boundaries, legal encodings, and
/// conservative GPR dataflow.
PatchScanResult ScanCodeSections(const CodeSectionView* sections, size_t section_count) noexcept;

/// Convenience single-section wrapper around `ScanCodeSections` starting at virtual address 0.
PatchScanResult ScanCodeWords(const uint32_t* words, size_t word_count) noexcept;

/// Returns true if `path` is a Quest scotland2 mod/library path directly under
/// `/data/(user/<uid>|data)/<pkg>/files/{libs,early_mods,mods}/lib*.so`, excluding
/// SafeHookGuard itself and scotland2 (`libsl2.so`).
/// If `expected_package` is non-null (e.g. `com.beatgames.beatsaber`), `<pkg>` must match it
/// across both `/data/user/<uid>/<pkg>/files/` and `/data/data/<pkg>/files/` forms.
bool IsTargetModPath(const char* path, const char* expected_package = nullptr) noexcept;

/// Queries current page permissions (including ARM64 BTI/MTE flags from `/proc/self/smaps`)
/// BEFORE any memory read, transitions `orig_prot | PROT_WRITE` (never dropping `PROT_EXEC`),
/// atomically compare-exchanges the 4-byte instruction, flushes instruction cache, and
/// restores exact `orig_prot`.
///
/// Concurrency contract: Calls are serialized by an internal mutex, but on ARM64
/// replacing a live ADD instruction is only architecturally sound when no other
/// thread is concurrently executing the target instruction (i.e. during mod-loading
/// phases before the target And64InlineHook routine is invoked).
ApplyStatus ApplyPatchInMemory(uint32_t* target,
                               uint32_t expected_old,
                               uint32_t new_insn,
                               int* out_errno = nullptr) noexcept;

/// Iterates currently loaded shared objects via `dl_iterate_phdr`, verifying the current
/// app package name, ELF file-to-memory identity (phdrs + dev/inode), and live RX mappings
/// before scanning scotland2 libs/early_mods/mods executable code sections and patching
/// buggy And64InlineHook instructions in place.
/// Only intended to be called during single-threaded mod-loading phases
/// (`setup`, `load`, `late_load`).
PatchStats PatchLoadedMods(const char* phase) noexcept;

}  // namespace SafeHookGuard
