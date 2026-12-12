#include <cstdint>

#include "patcher.hpp"

// Exact scotland2 C ABI (modloader.h v0.1.7) — zero external header dependency.
struct CModInfo {
    char const* id;
    char const* version;
    uint64_t version_long;
};

#ifndef MOD_ID
#define MOD_ID "SafeHookGuard"
#endif

#ifndef MOD_VERSION
#define MOD_VERSION "1.0.0"
#endif

#define SHG_EXPORT extern "C" __attribute__((visibility("default")))

// Phase 1: Called while scotland2 initializes early_mods (after all libs/ are dlopen'd).
SHG_EXPORT void setup(CModInfo* info) noexcept {
    if (info != nullptr) {
        info->id = MOD_ID;
        info->version = MOD_VERSION;
        info->version_long = 0;
    }
    SafeHookGuard::PatchLoadedMods("setup");
}

// Phase 2: Called after ALL early_mods/ are dlopen'd and setup(), before late mods load.
SHG_EXPORT void load() noexcept {
    SafeHookGuard::PatchLoadedMods("load");
}

// Phase 3: Called after ALL late mods/ are dlopen'd and setup(), BEFORE ANY late mod's late_load().
SHG_EXPORT void late_load() noexcept {
    SafeHookGuard::PatchLoadedMods("late_load");
}
