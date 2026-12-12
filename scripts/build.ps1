param(
    [string]$NdkPath = "",
    [string]$BuildType = "Release",
    [switch]$Clean
)

$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
$BuildDir = Join-Path $RootDir "build"
$DistDir = Join-Path $RootDir "dist"

if ([string]::IsNullOrWhiteSpace($NdkPath)) {
    $Candidates = @(
        $env:ANDROID_NDK_HOME,
        $env:ANDROID_NDK_ROOT,
        (Join-Path $env:APPDATA "QPM-RS\ndk\android-ndk-r28c"),
        (Join-Path $env:LOCALAPPDATA "Android\Sdk\ndk\28.2.13676358")
    )
    foreach ($c in $Candidates) {
        if (-not [string]::IsNullOrWhiteSpace($c) -and (Test-Path (Join-Path $c "build\cmake\android.toolchain.cmake"))) {
            $NdkPath = $c
            break
        }
    }
}

if ([string]::IsNullOrWhiteSpace($NdkPath)) {
    throw "Android NDK not found. Pass -NdkPath or set ANDROID_NDK_HOME."
}

$Toolchain = Join-Path $NdkPath "build\cmake\android.toolchain.cmake"
$LlvmBin = Join-Path $NdkPath "toolchains\llvm\prebuilt\windows-x86_64\bin"
$StripExe = Join-Path $LlvmBin "llvm-strip.exe"

if (-not (Test-Path $StripExe)) {
    throw "Required tool llvm-strip.exe not found at: $StripExe"
}

$NinjaExe = (Get-Command ninja -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -ErrorAction SilentlyContinue)
if (-not $NinjaExe) {
    $SdkNinja = Join-Path $env:LOCALAPPDATA "Android\Sdk\cmake\3.22.1\bin\ninja.exe"
    if (Test-Path $SdkNinja) {
        $NinjaExe = $SdkNinja
    }
}
if ([string]::IsNullOrWhiteSpace($NinjaExe)) {
    throw "Ninja build tool not found. Install Ninja and add it to PATH (or Android SDK cmake)."
}

if ($Clean -and (Test-Path $BuildDir)) {
    Remove-Item -Recurse -Force $BuildDir
}

$CmakeArgs = @(
    "-S", $RootDir,
    "-B", $BuildDir,
    "-G", "Ninja",
    "-DCMAKE_MAKE_PROGRAM=$NinjaExe",
    "-DCMAKE_TOOLCHAIN_FILE=$Toolchain",
    "-DANDROID_ABI=arm64-v8a",
    "-DANDROID_PLATFORM=android-29",
    "-DANDROID_STL=c++_static",
    "-DCMAKE_BUILD_TYPE=$BuildType"
)

Write-Host "[SafeHookGuard] Configuring with NDK: $NdkPath"
& cmake @CmakeArgs
if ($LASTEXITCODE -ne 0) { throw "CMake configure failed ($LASTEXITCODE)" }

Write-Host "[SafeHookGuard] Building..."
& cmake --build $BuildDir --parallel
if ($LASTEXITCODE -ne 0) { throw "CMake build failed ($LASTEXITCODE)" }

New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

$BuiltSo = Join-Path $BuildDir "libSafeHookGuard.so"
if (-not (Test-Path $BuiltSo)) {
    throw "Expected build output missing: $BuiltSo"
}

$StrippedSo = Join-Path $DistDir "libSafeHookGuard.so"
$TempSo = "$StrippedSo.tmp"
if (Test-Path $TempSo) { Remove-Item -Force $TempSo }
try {
    Copy-Item -Force $BuiltSo $TempSo
    & $StripExe --strip-unneeded $TempSo
    if ($LASTEXITCODE -ne 0) { throw "llvm-strip failed ($LASTEXITCODE)" }
    if (Test-Path $StrippedSo) {
        [System.IO.File]::Replace($TempSo, $StrippedSo, [NullString]::Value)
    } else {
        [System.IO.File]::Move($TempSo, $StrippedSo)
    }
} catch {
    if (Test-Path $TempSo) { Remove-Item -Force $TempSo }
    throw
}

# Package SafeHookGuard.qmod atomically via temporary archive and entry verification
$QmodPath = Join-Path $DistDir "SafeHookGuard.qmod"
$TempQmod = "$QmodPath.tmp"
if (Test-Path $TempQmod) { Remove-Item -Force $TempQmod }

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

try {
    $Zip = [System.IO.Compression.ZipFile]::Open($TempQmod, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($Zip, (Join-Path $RootDir "mod.json"), "mod.json", [System.IO.Compression.CompressionLevel]::Optimal) | Out-Null
        [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($Zip, $StrippedSo, "libSafeHookGuard.so", [System.IO.Compression.CompressionLevel]::Optimal) | Out-Null
    } finally {
        $Zip.Dispose()
    }

    # Verify entries exist and have non-zero uncompressed sizes before replacing previous QMOD
    $VerifyZip = [System.IO.Compression.ZipFile]::OpenRead($TempQmod)
    try {
        $ModJsonEntry = $VerifyZip.GetEntry("mod.json")
        $SoEntry = $VerifyZip.GetEntry("libSafeHookGuard.so")
        if ($null -eq $ModJsonEntry -or $ModJsonEntry.Length -le 0) {
            throw "QMOD verification failed: missing or empty mod.json"
        }
        if ($null -eq $SoEntry -or $SoEntry.Length -le 0) {
            throw "QMOD verification failed: missing or empty libSafeHookGuard.so"
        }
    } finally {
        $VerifyZip.Dispose()
    }

    if (Test-Path $QmodPath) {
        [System.IO.File]::Replace($TempQmod, $QmodPath, [NullString]::Value)
    } else {
        [System.IO.File]::Move($TempQmod, $QmodPath)
    }
} catch {
    if (Test-Path $TempQmod) { Remove-Item -Force $TempQmod }
    throw
}

$SoSize = (Get-Item $StrippedSo).Length
$QmodSize = (Get-Item $QmodPath).Length
Write-Host "[SafeHookGuard] Done!"
Write-Host "  Stripped SO: $StrippedSo ($SoSize bytes)"
Write-Host "  QMod:        $QmodPath ($QmodSize bytes)"
