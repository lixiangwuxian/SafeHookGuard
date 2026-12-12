# SafeHookGuard

A zero-dependency Quest `scotland2` early mod that runtime-patches the ARM64 `And64InlineHook` unsigned offset zero-extension crash (`+4 GB SIGSEGV`) across loaded mods during startup.

## Root Cause

In older builds of `beatsaber-hook` / `And64InlineHook` statically linked into many Quest Beat Saber mods, PC-relative literal loads (`__fix_loadlit`) and `ADR` fixups (`__fix_pcreladdr`) compute the target address using an unsigned 32-bit masked offset:

```cpp
// __fix_loadlit: `imm` is int32_t, but `~3u` is unsigned int,
// promoting the result to uint32_t and zero-extending to uint64_t!
uintptr_t target = (uintptr_t)inpp + (imm & ~3u);
```

When a hooked function contains an `LDR (literal)` or `ADR` referencing a target located **before** the instruction (negative offset, e.g. `-0x38`), the 32-bit mask clears the upper 32 bits of the offset register, turning `-0x38` into `+0xFFFFFFC8` (~`+4 GB`). Adding that to `inpp` produces an unmapped address `inpp + 0xFFFFFFC8`, causing an immediate `SIGSEGV` (`SEGV_MAPERR`) during hook installation.

## How SafeHookGuard Works

1. **Zero external mod dependencies**: Links only standard Android system libraries (`libc`, `libdl`, `libm`, `liblog`) with static `libc++`, performs zero heap allocations in the runtime scanner/patcher path, and defines the 3-field `scotland2` `CModInfo` C ABI directly. The binary contains no Beat Saber version-specific symbols; `mod.json` is packaged and verified for Beat Saber `1.40.8_7379` on Meta Quest 3 (`scotland2 v0.1.7`).
2. **Lifecycle phases & scope**: Installed as a `scotland2` early mod (`early_mods/libSafeHookGuard.so`). Runs idempotent scans in all three entry points:
   - `setup()` — patches `libs/` and `early_mods/` mapped before early-mod `load()` begins
   - `load()` — retries if any previous phase failed or new libraries were loaded/unloaded
   - `late_load()` — runs after all `mods/` are `dlopen`'d and **before** any late mod's `late_load()` installs hooks
3. **In-memory ARM64 instruction patching**:
   - Uses `dl_iterate_phdr()` and verified ELF `SHT_PROGBITS | SHF_EXECINSTR` code sections (falling back to `PT_LOAD` `PF_R | PF_X` only when section headers are stripped) for libraries directly inside the current app's `/files/{libs,early_mods,mods}/lib*.so`, excluding `.rodata` and metadata from instruction scanning.
   - Verifies basic-block boundaries (including rejecting direct branches entering mid-sequence) and conservative GPR dataflow (aborting on branches, traps, unallocated opcodes, register clobbers, or already-fixed `sxtw` / `add ..., sxtw`) before matching `And64InlineHook::__fix_loadlit` and `__fix_pcreladdr` (`op_adr`).
   - Verifies live readable+executable mappings and file `dev`/`inode`/offset via `/proc/self/maps` before reading code, queries exact page permissions (including ARM64 `PROT_BTI`/`PROT_MTE` via `/proc/self/smaps`, refusing `MAP_SHARED`) before calling `mprotect`, requests `orig_prot | PROT_WRITE` (never dropping `PROT_EXEC`), atomically compare-exchanges `add xRes, xBase, xOff` into `add xRes, xBase, wOff, sxtw`, flushes instruction cache via `__builtin___clear_cache`, and restores exact `orig_prot`.

## Verified Ecosystem Coverage (`1.40.8_7379`)

Audited against all **236 `.qmod` packages** (**242 unique ARM64 `.so` binaries**) across `mods.bsquest.xyz/1.40.8_7379/`, official `bs-coremods`, and transitive dependencies:

- **190 / 190** affected `.so` binaries matched (**380 / 380** exact sites: 1 `__fix_loadlit` + 1 `__fix_pcreladdr` `op_adr` each)
- **52 / 52** unaffected or already `sxtw`-fixed `.so` binaries skipped cleanly (**0** false positives, **0** missed sites)
- **0 / 190** affected binaries invoke `And64InlineHook` prematurely during `.init_array` or `setup()`

## Known Design Limitations

- **Mod-loader phase boundaries**: As a standard `scotland2` early mod (rather than a loader-level hook inside `libsl2.so`), `SafeHookGuard` cannot intercept hooks installed earlier in ELF `.init_array` constructors, in an earlier-sorted early mod's `setup()`, or in a late mod's `setup()`. Standard Quest Beat Saber mods install hooks in `load()` / `late_load()`, which are fully covered.
- **Startup-only self-modifying code**: ARM64 instruction patching is only architecturally sound while target `And64InlineHook` instructions are not concurrently executing on another CPU core. `PatchLoadedMods()` is designed strictly for single-threaded `scotland2` startup phases.

## Building

Requires CMake 3.22+, Ninja, and Android NDK (r28c / 28.x recommended):

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1
```

Outputs:
- `dist/libSafeHookGuard.so` — stripped ARM64 early mod binary
- `dist/SafeHookGuard.qmod` — installable Quest mod package (MBF / QuestPatcher, targeting `1.40.8_7379`)
- `build/test_patcher` — ARM64 unit + live `mprotect`/execution test binary (runnable on device via `/data/local/tmp/test_patcher`)

## Inspecting Logs

```powershell
adb logcat -s SafeHookGuard:V
```
