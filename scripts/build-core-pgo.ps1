<#
.SYNOPSIS
Reusable 2-stage LLVM PGO builder for Nexus Core on Windows x64 (x86_64-windows-msvc).
Preserves -Oz + LTO + PGO for full (profile-sidecar) or -ClientOnly builds.

.EXAMPLE
  .\scripts\build-core-pgo.ps1 -Out target\windows-x64\nexus.exe
  .\scripts\build-core-pgo.ps1 -ClientOnly -Out target\windows-x64\nexus-client.exe
#>
param(
    [ValidateSet("release", "size", "speed")]
    [string]$Profile = "release",
    [switch]$ClientOnly,
    [switch]$NoPgo,
    [switch]$Offline,
    [switch]$NoVerify,
    [switch]$DryRun,
    [string]$Out = "",
    [string]$McppHome = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$RepoRootFwd = $RepoRoot -replace '\\', '/'
if (-not $Out) {
    $Out = Join-Path $RepoRoot $(if ($ClientOnly) { "target\windows-x64\nexus-client.exe" } else { "target\windows-x64\nexus.exe" })
}
if (-not [System.IO.Path]::IsPathRooted($Out)) {
    $Out = Join-Path (Get-Location).Path $Out
}
if (-not $McppHome) {
    $McppHome = if ($env:MCPP_HOME) { $env:MCPP_HOME } else { Join-Path $HOME ".mcpp" }
}

if ($DryRun) {
    Write-Host "Nexus Windows x64 PGO build plan:"
    Write-Host "  target:      x86_64-windows-msvc"
    Write-Host "  profile:     $Profile (-Oz + LTO when release/size)"
    Write-Host "  client-only: $($ClientOnly.IsPresent)"
    Write-Host "  pgo:         $(-not $NoPgo.IsPresent) (2-stage generate -> loopback train -> llvm-profdata merge -> use)"
    Write-Host "  manifest:    $RepoRoot\mcpp\windows-x64\mcpp.toml"
    Write-Host "  out:         $Out"
    exit 0
}

function New-DirJunction([string]$Link, [string]$Target) {
    New-Item -ItemType Junction -Path $Link -Target $Target | Out-Null
}

function Link-OrCopyFile([string]$Src, [string]$Dst) {
    try {
        New-Item -ItemType HardLink -Path $Dst -Target $Src -ErrorAction Stop | Out-Null
    } catch {
        Copy-Item -Force $Src $Dst
    }
}

function Write-StagedWindowsManifest([string]$StagePkg) {
    New-Item -ItemType Directory -Force -Path $StagePkg | Out-Null
    if ($ClientOnly) {
        $manifest = @"
[package]
name = "nexus-windows-x64"
version = "0.1.0"
standard = "c++26"
mcpp = ">=2026.11.21.1"

[toolchain]
default = "llvm@23.1.6"

[target.x86_64-windows-msvc]
sysroot = "msvc@system"

[indices]
nexus = { path = "$RepoRootFwd/3rdparty/mcpp-index" }

[dependencies]
nexus = { path = "$RepoRootFwd", default-features = false, features = [
    "client-only", "http-connect-tls", "quic-sniff",
    "vless-client", "xhttp-vless-client", "grpc-vless-client",
    "trojan-client", "ss2022-client", "anytls-client",
    "hy2-client", "tuic-client", "masque-ip-endpoint",
    "wireguard-outbound", "ssh", "naive-client",
    "tls-resumption-client", "quic-resumption-client",
    "dns-https", "dns-quic-resumption", "dns-https3", "dns-fakeip", "dns-response",
    "http-client-h2", "http-client-h3", "srs", "control-http-json",
] }

[build]
sources = []

[profile.release]
opt = "z"
lto = true
strip = true

[profile.size]
opt = "z"
lto = true
strip = true

[profile.speed]
opt = 3
lto = true
strip = true

[targets.nexus]
kind = "bin"
main = { from = "nexus/nexus-cli" }
"@
    } else {
        $orig = Get-Content -Raw (Join-Path $RepoRoot "mcpp\windows-x64\mcpp.toml")
        $manifest = $orig.Replace('path = "../../3rdparty/mcpp-index"', "path = `"$RepoRootFwd/3rdparty/mcpp-index`"")
        $manifest = $manifest.Replace('path = "../.."', "path = `"$RepoRootFwd`"")
    }
    Set-Content -Path (Join-Path $StagePkg "mcpp.toml") -Value $manifest -Encoding UTF8
}

function Build-ClangWrapper([string]$RealClang, [string]$OutExe, [string]$CfgPath, [bool]$IsCxx) {
    $srcPath = "$OutExe.c"
    $realEsc = ($RealClang -replace '\\', '\\\\')
    $cfgEsc = (($CfgPath -replace '\\', '/') -replace '"', '\"')
    $drv = if ($IsCxx) { '--driver-mode=g++ ' } else { '' }
    $cCode = @"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wchar.h>
#include <stdlib.h>

static const wchar_t* skip_argv0(const wchar_t* cmd) {
    int in_q = 0;
    while (*cmd == L' ' || *cmd == L'\t') ++cmd;
    while (*cmd) {
        if (*cmd == L'"') in_q = !in_q;
        else if (!in_q && (*cmd == L' ' || *cmd == L'\t')) break;
        ++cmd;
    }
    while (*cmd == L' ' || *cmd == L'\t') ++cmd;
    return cmd;
}

int wmain(void) {
    const wchar_t* real_exe = L"$realEsc";
    const wchar_t* prefix = L"\"$realEsc\" ${drv}--config=\"$cfgEsc\" ";
    const wchar_t* tail = skip_argv0(GetCommandLineW());
    size_t len = wcslen(prefix) + wcslen(tail) + 1;
    wchar_t* buf = (wchar_t*)malloc(len * sizeof(wchar_t));
    if (!buf) return 1;
    wcscpy(buf, prefix);
    wcscat(buf, tail);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    ZeroMemory(&pi, sizeof(pi));
    if (!CreateProcessW(real_exe, buf, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        free(buf);
        return 127;
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    free(buf);
    return (int)code;
}
"@
    Set-Content -Path $srcPath -Value $cCode -Encoding Ascii
    & $RealClang -O2 -municode $srcPath -o $OutExe -lkernel32
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to compile Windows PGO clang wrapper $OutExe"
    }
    Remove-Item -Force $srcPath
}

function Prepare-WindowsShadowHome([string]$OrigReg, [string]$ShadowHome, [string]$PgoMode, [string]$PgoPath) {
    $llvmVer = "23.1.6"
    $origLlvm = Join-Path $OrigReg "data\xpkgs\xim-x-llvm\$llvmVer"
    if (-not (Test-Path $origLlvm -PathType Container)) {
        throw "Managed llvm@$llvmVer not found at $origLlvm"
    }
    $sReg = Join-Path $ShadowHome "registry"
    $sLlvm = Join-Path $sReg "data\xpkgs\xim-x-llvm\$llvmVer"
    if (Test-Path $ShadowHome) { Remove-Item -Recurse -Force $ShadowHome }
    New-Item -ItemType Directory -Force -Path (Join-Path $sLlvm "bin"), (Join-Path $sReg "data\xpkgs"), (Join-Path $sReg "data\runtimedir"), (Join-Path $sReg "data\roots"), (Join-Path $sReg "logs") | Out-Null

    foreach ($name in @("abi", "abi.gen", "abi.json", "bin")) {
        $src = Join-Path $OrigReg $name
        if (Test-Path $src -PathType Container) { New-DirJunction (Join-Path $sReg $name) $src }
        elseif (Test-Path $src -PathType Leaf) { Link-OrCopyFile $src (Join-Path $sReg $name) }
    }
    foreach ($name in @("config", "subos", ".xlings", ".xlings-home", ".xlings.json")) {
        $src = Join-Path $OrigReg $name
        if (Test-Path $src) { Copy-Item -Recurse -Force $src (Join-Path $sReg $name) }
    }
    Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $sReg "subos\.mcpp-state.lock"), (Join-Path $sReg "subos\.mcpp-state.lock.owner")
    foreach ($name in @("local-indexrepo", "xim-index-repos", "xim-pkgindex", "versions.json")) {
        $src = Join-Path $OrigReg "data\$name"
        if (Test-Path $src) { Copy-Item -Recurse -Force $src (Join-Path $sReg "data\$name") }
    }
    $mcppRoot = Join-Path $OrigReg "data\roots\mcpp"
    if (Test-Path $mcppRoot) { Copy-Item -Recurse -Force $mcppRoot (Join-Path $sReg "data\roots\mcpp") }

    foreach ($pkg in Get-ChildItem (Join-Path $OrigReg "data\xpkgs")) {
        if ($pkg.Name -eq "xim-x-llvm") { continue }
        if ($pkg.PSIsContainer) { New-DirJunction (Join-Path $sReg "data\xpkgs\$($pkg.Name)") $pkg.FullName }
    }
    foreach ($entry in Get-ChildItem -Force $origLlvm) {
        if ($entry.Name -eq "bin") { continue }
        if ($entry.PSIsContainer) { New-DirJunction (Join-Path $sLlvm $entry.Name) $entry.FullName }
        else { Link-OrCopyFile $entry.FullName (Join-Path $sLlvm $entry.Name) }
    }
    foreach ($binItem in Get-ChildItem -Force (Join-Path $origLlvm "bin")) {
        if ($binItem.Name -in @("clang.exe", "clang++.exe", "pgo.cfg")) { continue }
        if (-not $binItem.PSIsContainer) {
            Link-OrCopyFile $binItem.FullName (Join-Path $sLlvm "bin\$($binItem.Name)")
        }
    }

    $pgoFwd = $PgoPath -replace '\\', '/'
    $cfgPath = Join-Path $sLlvm "bin\pgo.cfg"
    if ($PgoMode -eq "generate") {
        $cfgText = "`"-fprofile-generate=$pgoFwd`"`n-fprofile-update=atomic`n-Qunused-arguments`n"
    } else {
        $cfgText = "`"-fprofile-use=$pgoFwd`"`n-Wno-profile-instr-out-of-date`n-Wno-profile-instr-unprofiled`n-Qunused-arguments`n"
    }
    Set-Content -Path $cfgPath -Value $cfgText -Encoding Ascii

    $realClang = Join-Path $origLlvm "bin\clang.exe"
    Build-ClangWrapper $realClang (Join-Path $sLlvm "bin\clang.exe") $cfgPath $false
    Build-ClangWrapper $realClang (Join-Path $sLlvm "bin\clang++.exe") $cfgPath $true
}

function Invoke-McppWindowsBuild([string]$UseMcppHome, [string]$StagePkg, [string]$DestExe) {
    $buildLog = Join-Path $StagePkg "mcpp-build.log"
    $args = @()
    if ($Offline) { $args += "--offline" }
    $args += @("build", "--profile", $Profile, "--print-fingerprint", "--cache=off", "nexus")
    $prevHome = $env:MCPP_HOME
    $env:MCPP_HOME = $UseMcppHome
    Push-Location $StagePkg
    try {
        & mcpp @args 2>&1 | Tee-Object -FilePath $buildLog
        if ($LASTEXITCODE -ne 0) { throw "mcpp build failed with exit code $LASTEXITCODE" }
    } finally {
        Pop-Location
        $env:MCPP_HOME = $prevHome
    }
    $lineageMatch = Select-String -Path $buildLog -Pattern '^Lineage:\s+(\S+)' | Select-Object -First 1
    if (-not $lineageMatch) { throw "Failed to extract mcpp Lineage from $buildLog" }
    $lineage = $lineageMatch.Matches[0].Groups[1].Value
    $built = Get-ChildItem -Path (Join-Path $StagePkg "target") -Recurse -Filter "nexus.exe" |
        Where-Object { $_.FullName -match [regex]::Escape($lineage) } | Select-Object -First 1
    if (-not $built) { throw "Built nexus.exe not found for lineage $lineage" }
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $DestExe) | Out-Null
    Copy-Item -Force $built.FullName $DestExe
}

function Find-LlvmProfdata([string]$OrigReg) {
    $managed = Join-Path $OrigReg "data\xpkgs\xim-x-llvm\23.1.6\bin\llvm-profdata.exe"
    if (Test-Path $managed -PathType Leaf) { return $managed }
    $cmd = Get-Command llvm-profdata -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    throw "llvm-profdata.exe not found in managed mcpp LLVM or PATH"
}

$workRoot = Join-Path $RepoRoot ("target\pgo-win-" + [System.Guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Force -Path $workRoot | Out-Null
try {
    $origReg = Join-Path $McppHome "registry"
    if ($NoPgo) {
        $stagePkg = Join-Path $workRoot "pkg"
        Write-StagedWindowsManifest $stagePkg
        Invoke-McppWindowsBuild $McppHome $stagePkg $Out
    } else {
        if (-not (Test-Path (Join-Path $origReg "data\xpkgs\xim-x-llvm\23.1.6") -PathType Container)) {
            $bootPkg = Join-Path $workRoot "boot"
            Write-StagedWindowsManifest $bootPkg
            Push-Location $bootPkg
            try { $env:MCPP_HOME = $McppHome; & mcpp fetch --profile $Profile | Out-Null } finally { Pop-Location }
        }
        $profdataBin = Find-LlvmProfdata $origReg
        $profrawDir = Join-Path $workRoot "profraw"
        $stage1Exe = Join-Path $workRoot "nexus-pgo-gen.exe"
        $mergedProf = Join-Path $workRoot "merged.profdata"
        New-Item -ItemType Directory -Force -Path $profrawDir | Out-Null

        Write-Host "==> [Windows PGO 1/3] Building Stage 1 instrumented nexus.exe..."
        $shadowGen = Join-Path $workRoot "shadow-gen"
        $pkgGen = Join-Path $workRoot "pkg-gen"
        Prepare-WindowsShadowHome $origReg $shadowGen "generate" $profrawDir
        Write-StagedWindowsManifest $pkgGen
        Invoke-McppWindowsBuild $shadowGen $pkgGen $stage1Exe

        Write-Host "==> [Windows PGO 2/3] Running cross-platform loopback PGO training workload..."
        $py = if (Get-Command python -ErrorAction SilentlyContinue) { "python" } else { "python3" }
        $trainArgs = @((Join-Path $RepoRoot "scripts\pgo-train-loopback.py"), $stage1Exe, "--profraw-dir", $profrawDir)
        if ($ClientOnly) { $trainArgs += "--client-only" }
        & $py @trainArgs
        if ($LASTEXITCODE -ne 0) { throw "PGO loopback training failed with exit code $LASTEXITCODE" }

        $profrawFiles = Get-ChildItem -Path $profrawDir -Filter "*.profraw" | Where-Object { $_.Length -gt 0 }
        if ($profrawFiles.Count -eq 0) { throw "Zero non-empty .profraw files generated in $profrawDir" }
        & $profdataBin merge "-output=$mergedProf" @($profrawFiles.FullName)
        if ($LASTEXITCODE -ne 0) { throw "llvm-profdata merge failed with exit code $LASTEXITCODE" }

        Write-Host "==> [Windows PGO 3/3] Building Stage 2 PGO-optimized nexus.exe ($Profile + LTO + PGO)..."
        $shadowUse = Join-Path $workRoot "shadow-use"
        $pkgUse = Join-Path $workRoot "pkg-use"
        Prepare-WindowsShadowHome $origReg $shadowUse "use" $mergedProf
        Write-StagedWindowsManifest $pkgUse
        Invoke-McppWindowsBuild $shadowUse $pkgUse $Out
    }

    if (-not $NoVerify) {
        & $Out --version --json
        if ($LASTEXITCODE -ne 0) { throw "nexus.exe --version --json failed" }
        $helpText = (& $Out --help) | Out-String
        if ($helpText -notmatch 'usage: nexus') { throw "nexus.exe --help missing usage banner" }
    }
    Write-Host "==> Built: $Out"
} finally {
    if (Test-Path $workRoot) { Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $workRoot }
}
