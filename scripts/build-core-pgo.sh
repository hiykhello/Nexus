#!/usr/bin/env bash
set -euo pipefail

# Reusable 2-stage LLVM PGO builder for Nexus Core on Linux (static musl+mimalloc+io_uring)
# and macOS (darwin-arm64, kqueue), preserving -Oz + LTO + PGO for full or --client-only builds.
#
# Usage:
#   ./scripts/build-core-pgo.sh [options]
#
# Options:
#   --target <auto|linux-musl|darwin-arm64> Target profile (default: auto from host OS)
#   --arch <x86_64|aarch64|arm64>           Target architecture (Linux musl only)
#   --profile <release|size|speed>          Build profile (default: release = -Oz + LTO)
#   --features <list>                       Extra comma-separated mcpp features
#   --client-only                           Build minimal client-only GUI sidecar core
#   --no-io-uring                           Disable default io-uring feature on Linux musl
#   --no-pgo                                Build single-stage profile without PGO training
#   --out <path>                            Output binary path
#   --engine <auto|podman|docker>           Container engine for Linux musl builds
#   --native | --container                  Linux musl execution mode
#   --offline                               Pass --offline to mcpp
#   --no-verify                             Skip post-build verification
#   --dry-run                               Print build plan without compiling

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="auto"
ARCH=""
PROFILE="release"
FEATURES=""
CLIENT_ONLY=0
IO_URING=1
USE_PGO=1
OUT_BIN=""
ENGINE="auto"
LINUX_MODE=""
OFFLINE=0
VERIFY=1
DRY_RUN=0

_cleanup_dirs=()
cleanup_tmp() {
    if [ "${#_cleanup_dirs[@]}" -gt 0 ]; then
        rm -rf "${_cleanup_dirs[@]}"
    fi
}
trap cleanup_tmp EXIT

resolve_abs_path() {
    case "$1" in
        /*) printf '%s\n' "$1" ;;
        *) printf '%s/%s\n' "$PWD" "$1" ;;
    esac
}

clang_cfg_quote() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    printf '"%s"' "$s"
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --target) TARGET="${2:?--target requires linux-musl or darwin-arm64}"; shift 2 ;;
        --target=*) TARGET="${1#*=}"; shift ;;
        --arch) ARCH="${2:?--arch requires a value}"; shift 2 ;;
        --arch=*) ARCH="${1#*=}"; shift ;;
        --profile) PROFILE="${2:?--profile requires release|size|speed}"; shift 2 ;;
        --profile=*) PROFILE="${1#*=}"; shift ;;
        --features) FEATURES="${2:?--features requires a list}"; shift 2 ;;
        --features=*) FEATURES="${1#*=}"; shift ;;
        --client-only) CLIENT_ONLY=1; shift ;;
        --no-io-uring) IO_URING=0; shift ;;
        --no-pgo) USE_PGO=0; shift ;;
        --out) OUT_BIN="${2:?--out requires a path}"; shift 2 ;;
        --out=*) OUT_BIN="${1#*=}"; shift ;;
        --engine) ENGINE="${2:?--engine requires auto|podman|docker}"; shift 2 ;;
        --engine=*) ENGINE="${1#*=}"; shift ;;
        --native) LINUX_MODE="--native"; shift ;;
        --container) LINUX_MODE="--container"; shift ;;
        --offline) OFFLINE=1; shift ;;
        --no-verify) VERIFY=0; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help)
            sed -n '4,22p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *) echo "error: unknown argument: $1" >&2; exit 2 ;;
    esac
done

if [ "$TARGET" = "auto" ]; then
    case "$(uname -s)" in
        Linux) TARGET="linux-musl" ;;
        Darwin) TARGET="darwin-arm64" ;;
        *) echo "error: unsupported host OS '$(uname -s)'; use scripts/build-core-pgo.ps1 on Windows" >&2; exit 2 ;;
    esac
fi

case "$PROFILE" in
    release|size|speed) ;;
    *) echo "error: unsupported --profile '$PROFILE' (expected release, size, or speed)" >&2; exit 2 ;;
esac

if [ "$TARGET" = "linux-musl" ]; then
    LINUX_FEATURES="$FEATURES"
    if [ "$IO_URING" -eq 1 ] && [[ ",$LINUX_FEATURES," != *",io-uring,"* ]]; then
        LINUX_FEATURES="${LINUX_FEATURES:+$LINUX_FEATURES,}io-uring"
    fi
    ARGS=(--profile "$PROFILE" --engine "$ENGINE")
    [ -n "$ARCH" ] && ARGS+=(--arch "$ARCH")
    [ -n "$LINUX_FEATURES" ] && ARGS+=(--features "$LINUX_FEATURES")
    [ "$CLIENT_ONLY" -eq 1 ] && ARGS+=(--client-only)
    [ "$USE_PGO" -eq 1 ] && ARGS+=(--pgo)
    [ -n "$OUT_BIN" ] && ARGS+=(--out "$OUT_BIN")
    [ -n "$LINUX_MODE" ] && ARGS+=("$LINUX_MODE")
    [ "$OFFLINE" -eq 1 ] && ARGS+=(--offline)
    [ "$VERIFY" -eq 0 ] && ARGS+=(--no-verify)
    [ "$DRY_RUN" -eq 1 ] && ARGS+=(--dry-run)
    exec bash "$ROOT/scripts/build-linux-musl-mimalloc.sh" "${ARGS[@]}"
fi

if [ "$TARGET" != "darwin-arm64" ]; then
    echo "error: unsupported --target '$TARGET' (expected linux-musl or darwin-arm64)" >&2
    exit 2
fi

OUT_BIN="${OUT_BIN:-$ROOT/target/darwin-arm64/nexus}"
OUT_BIN="$(resolve_abs_path "$OUT_BIN")"

if [ "$DRY_RUN" -eq 1 ]; then
    echo "Nexus macOS arm64 PGO build plan:"
    echo "  target:      darwin-arm64 (aarch64-macos)"
    echo "  profile:     $PROFILE (-Oz + LTO when release/size)"
    echo "  client-only: $CLIENT_ONLY"
    echo "  pgo:         $USE_PGO (2-stage generate -> loopback train -> llvm-profdata merge -> use)"
    echo "  features:    ${FEATURES:-<default>}"
    echo "  manifest:    $ROOT/mcpp/darwin-arm64/mcpp.toml"
    echo "  out:         $OUT_BIN"
    exit 0
fi

[ "$(uname -s)" = "Darwin" ] || { echo "error: darwin-arm64 build must run on macOS" >&2; exit 1; }
command -v mcpp >/dev/null 2>&1 || { echo "error: mcpp not found in PATH" >&2; exit 1; }

find_darwin_llvm_profdata() {
    local mhome="${MCPP_HOME:-$HOME/.mcpp}"
    local managed="$mhome/registry/data/xpkgs/xim-x-llvm/23.1.6/bin/llvm-profdata"
    if [ -x "$managed" ]; then
        printf '%s\n' "$managed"
        return 0
    fi
    if command -v xcrun >/dev/null 2>&1 && xcrun -f llvm-profdata >/dev/null 2>&1; then
        xcrun -f llvm-profdata
        return 0
    fi
    if command -v llvm-profdata >/dev/null 2>&1; then
        command -v llvm-profdata
        return 0
    fi
    return 1
}

prepare_darwin_shadow_home() {
    local orig_reg="$1" shadow_home="$2" pgo_mode="$3" pgo_path="$4"
    local sreg="$shadow_home/registry" llvm_ver="23.1.6"
    local ollvm="$orig_reg/data/xpkgs/xim-x-llvm/$llvm_ver"
    local sllvm="$sreg/data/xpkgs/xim-x-llvm/$llvm_ver"
    [ -d "$ollvm" ] || { echo "error: managed llvm@$llvm_ver not found at $ollvm" >&2; return 1; }

    rm -rf "$shadow_home"
    mkdir -p "$sllvm/bin" "$sreg/data/xpkgs" "$sreg/data/runtimedir" "$sreg/data/roots" "$sreg/logs"
    local f bn p
    for f in abi abi.gen abi.json bin; do
        [ -e "$orig_reg/$f" ] && ln -s "$orig_reg/$f" "$sreg/$f"
    done
    for f in config subos .xlings .xlings-home .xlings.json; do
        [ -e "$orig_reg/$f" ] && cp -a "$orig_reg/$f" "$sreg/$f"
    done
    rm -f "$sreg/subos/.mcpp-state.lock" "$sreg/subos/.mcpp-state.lock.owner"
    for f in local-indexrepo xim-index-repos xim-pkgindex versions.json; do
        [ -e "$orig_reg/data/$f" ] && cp -a "$orig_reg/data/$f" "$sreg/data/$f"
    done
    [ -e "$orig_reg/data/roots/mcpp" ] && cp -a "$orig_reg/data/roots/mcpp" "$sreg/data/roots/mcpp"
    for p in "$orig_reg/data/xpkgs"/*; do
        [ -e "$p" ] || continue
        bn="$(basename "$p")"
        [ "$bn" = "xim-x-llvm" ] && continue
        ln -s "$p" "$sreg/data/xpkgs/$bn"
    done
    for f in "$ollvm"/* "$ollvm"/.x*; do
        [ -e "$f" ] || continue
        bn="$(basename "$f")"
        [ "$bn" = "bin" ] && continue
        ln -s "$f" "$sllvm/$bn"
    done
    for f in "$ollvm/bin"/*; do
        [ -e "$f" ] || continue
        bn="$(basename "$f")"
        case "$bn" in clang|clang++|pgo.cfg) continue ;; esac
        ln -s "$f" "$sllvm/bin/$bn"
    done

    local real_clang="$ollvm/bin/clang-23"
    [ -x "$real_clang" ] || real_clang="$ollvm/bin/clang"
    local pgo_flag
    if [ "$pgo_mode" = "generate" ]; then
        pgo_flag="$(clang_cfg_quote "-fprofile-generate=$pgo_path")"
        printf '%s\n%s\n%s\n' "$pgo_flag" "-fprofile-update=atomic" "-Qunused-arguments" > "$sllvm/bin/pgo.cfg"
    else
        pgo_flag="$(clang_cfg_quote "-fprofile-use=$pgo_path")"
        printf '%s\n%s\n%s\n%s\n' "$pgo_flag" "-Wno-profile-instr-out-of-date" "-Wno-profile-instr-unprofiled" "-Qunused-arguments" > "$sllvm/bin/pgo.cfg"
    fi
    local tool drv
    for tool in clang clang++; do
        drv=""
        [ "$tool" = "clang++" ] && drv="--driver-mode=g++ "
        cat > "$sllvm/bin/$tool" <<EOF
#!/bin/sh
dir="\$(CDPATH= cd -- "\$(dirname -- "\$0")" && pwd)"
exec "$real_clang" ${drv}--config="\$dir/pgo.cfg" "\$@"
EOF
        chmod 0755 "$sllvm/bin/$tool"
    done
}

stage_darwin_pkg() {
    local stage_pkg="$1"
    mkdir -p "$stage_pkg"
    if [ "$CLIENT_ONLY" -eq 1 ]; then
        cat > "$stage_pkg/mcpp.toml" <<EOF
[package]
name = "nexus-darwin-arm64"
version = "0.1.0"
standard = "c++26"
mcpp = ">=2026.11.21.1"

[toolchain]
default = "llvm@23.1.6"

[target.aarch64-macos]
sysroot = "darwin@system"

[indices]
nexus = { path = "$ROOT/3rdparty/mcpp-index" }

[dependencies]
nexus = { path = "$ROOT", default-features = false, features = [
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
EOF
    else
        sed \
            -e "s|path = \"../../3rdparty/mcpp-index\"|path = \"$ROOT/3rdparty/mcpp-index\"|" \
            -e "s|path = \"../..\"|path = \"$ROOT\"|" \
            "$ROOT/mcpp/darwin-arm64/mcpp.toml" > "$stage_pkg/mcpp.toml"
    fi
}

build_darwin_stage() {
    local mcpp_home="$1" stage_pkg="$2" dest_bin="$3"
    local build_log="$stage_pkg/mcpp-build.log"
    local mcpp_flags=()
    [ "$OFFLINE" -eq 1 ] && mcpp_flags+=(--offline)
    local build_args=(build --profile "$PROFILE" --print-fingerprint --cache=off)
    [ -n "$FEATURES" ] && build_args+=(--features "$FEATURES")
    build_args+=(nexus)
    (
        cd "$stage_pkg"
        MCPP_HOME="$mcpp_home" mcpp "${mcpp_flags[@]}" "${build_args[@]}" 2>&1 | tee "$build_log"
    )
    local lineage built_bin
    lineage="$(awk '/^Lineage:[[:space:]]+/ { print $2; exit }' "$build_log")"
    [ -n "$lineage" ] || { echo "error: failed to extract mcpp lineage" >&2; return 1; }
    built_bin="$(find "$stage_pkg/target" -path "*/$lineage/bin/nexus" -type f -perm +111 | head -n 1)"
    [ -x "$built_bin" ] || { echo "error: built nexus binary not found for lineage $lineage" >&2; return 1; }
    mkdir -p "$(dirname "$dest_bin")"
    install -m 0755 "$built_bin" "$dest_bin"
}

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/nexus-darwin-pgo.XXXXXX")"
_cleanup_dirs+=("$WORK_DIR")
HOST_MCPP_HOME="${MCPP_HOME:-$HOME/.mcpp}"

if [ "$USE_PGO" -eq 0 ]; then
    stage_darwin_pkg "$WORK_DIR/pkg"
    build_darwin_stage "$HOST_MCPP_HOME" "$WORK_DIR/pkg" "$OUT_BIN"
else
    command -v python3 >/dev/null 2>&1 || { echo "error: python3 required for PGO training" >&2; exit 1; }
    if [ ! -d "$HOST_MCPP_HOME/registry/data/xpkgs/xim-x-llvm/23.1.6" ]; then
        stage_darwin_pkg "$WORK_DIR/boot"
        (cd "$WORK_DIR/boot" && MCPP_HOME="$HOST_MCPP_HOME" mcpp fetch --profile "$PROFILE" >/dev/null || true)
    fi
    PROFDATA_BIN="$(find_darwin_llvm_profdata)" || {
        echo "error: llvm-profdata not found (install llvm@23.1.6 via mcpp or Xcode Command Line Tools)" >&2
        exit 1
    }
    PROFRAW_DIR="$WORK_DIR/profraw"
    STAGE1_BIN="$WORK_DIR/nexus-pgo-gen"
    MERGED_PROF="$WORK_DIR/merged.profdata"
    mkdir -p "$PROFRAW_DIR"

    echo "==> [macOS PGO 1/3] Building Stage 1 instrumented binary..."
    prepare_darwin_shadow_home "$HOST_MCPP_HOME/registry" "$WORK_DIR/shadow-gen" "generate" "$PROFRAW_DIR"
    stage_darwin_pkg "$WORK_DIR/pkg-gen"
    build_darwin_stage "$WORK_DIR/shadow-gen" "$WORK_DIR/pkg-gen" "$STAGE1_BIN"

    echo "==> [macOS PGO 2/3] Running loopback PGO training workload..."
    TRAIN_ARGS=("$STAGE1_BIN" --profraw-dir "$PROFRAW_DIR")
    [ "$CLIENT_ONLY" -eq 1 ] && TRAIN_ARGS+=(--client-only)
    python3 "$ROOT/scripts/pgo-train-loopback.py" "${TRAIN_ARGS[@]}"

    PROFRAW_FILES=()
    for f in "$PROFRAW_DIR"/*.profraw; do
        [ -s "$f" ] && PROFRAW_FILES+=("$f")
    done
    [ "${#PROFRAW_FILES[@]}" -gt 0 ] || { echo "error: zero .profraw files produced" >&2; exit 1; }
    "$PROFDATA_BIN" merge -output="$MERGED_PROF" "${PROFRAW_FILES[@]}"

    echo "==> [macOS PGO 3/3] Building Stage 2 PGO-optimized binary ($PROFILE + LTO + PGO)..."
    prepare_darwin_shadow_home "$HOST_MCPP_HOME/registry" "$WORK_DIR/shadow-use" "use" "$MERGED_PROF"
    stage_darwin_pkg "$WORK_DIR/pkg-use"
    build_darwin_stage "$WORK_DIR/shadow-use" "$WORK_DIR/pkg-use" "$OUT_BIN"
fi

if [ "$VERIFY" -eq 1 ]; then
    "$OUT_BIN" --version --json
    "$OUT_BIN" --help | grep -q 'usage: nexus'
fi
echo "==> Built: $OUT_BIN"
