#!/usr/bin/env bash
# Shared helper functions sourced by scripts/build-linux-musl-mimalloc.sh.

normalize_arch() {
    case "$1" in
        x86_64|amd64) printf '%s\n' "x86_64" ;;
        aarch64|arm64) printf '%s\n' "aarch64" ;;
        *) return 1 ;;
    esac
}

resolve_abs_path() {
    case "$1" in
        /*) printf '%s\n' "$1" ;;
        *) printf '%s/%s\n' "$PWD" "$1" ;;
    esac
}

clang_cfg_quote() {
    local s="$1"
    case "$s" in
        *$'\n'*|*$'\r'*)
            echo "error: clang config path must not contain newline characters" >&2
            return 1
            ;;
    esac
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    printf '"%s"' "$s"
}

verify_binary() {
    local bin="$1"
    echo "==> Verifying static Linux musl + mimalloc binary: $bin"
    ls -lh "$bin"

    local file_out
    file_out="$(file "$bin")"
    echo "  file: $file_out"
    grep -q 'statically linked' <<< "$file_out" || {
        echo "FAIL: binary is not statically linked" >&2
        return 1
    }

    local phdrs
    phdrs="$(LC_ALL=C readelf -lW "$bin")"
    if grep -q 'INTERP' <<< "$phdrs"; then
        echo "FAIL: static binary must not contain PT_INTERP" >&2
        return 1
    fi
    grep -q 'GNU_RELRO' <<< "$phdrs" || {
        echo "FAIL: binary missing GNU_RELRO" >&2
        return 1
    }
    local stack_line stack_memsiz stack_flg
    stack_line="$(awk '$1 == "GNU_STACK" { print; exit }' <<< "$phdrs")"
    [ -n "$stack_line" ] || { echo "FAIL: missing GNU_STACK header" >&2; return 1; }
    stack_memsiz="$(awk '{ print $6 }' <<< "$stack_line")"
    stack_flg="$(awk '{ print $7 }' <<< "$stack_line")"
    echo "  GNU_STACK: MemSiz=$stack_memsiz Flg=$stack_flg"
    if [ "$stack_flg" != "RW" ]; then
        echo "FAIL: GNU_STACK must be non-executable (RW), got '$stack_flg'" >&2
        return 1
    fi
    if [ "$((stack_memsiz))" -lt 2097152 ]; then
        echo "FAIL: GNU_STACK MemSiz ($stack_memsiz) < 0x200000 (2 MiB)" >&2
        return 1
    fi

    if [ "$ARCH" = "$HOST_ARCH" ]; then
        local help_out
        help_out="$(LLVM_PROFILE_FILE=/dev/null MIMALLOC_SHOW_STATS=1 "$bin" --help 2>&1)"
        grep -q 'usage: nexus' <<< "$help_out" || {
            echo "FAIL: --help output missing usage banner" >&2
            return 1
        }
        grep -q 'arenas' <<< "$help_out" || {
            echo "FAIL: MIMALLOC_SHOW_STATS=1 did not report mimalloc heap stats" >&2
            return 1
        }
        echo "  MIMALLOC_SHOW_STATS=1 --help: PASS (mimalloc stats confirmed)"

        local ver_out
        ver_out="$(LLVM_PROFILE_FILE=/dev/null "$bin" --version --json)"
        echo "  --version: $ver_out"

        local cfg="$ROOT/docs/configuration/examples/socks5.kdl"
        if [ -f "$cfg" ]; then
            local check_out
            check_out="$(LLVM_PROFILE_FILE=/dev/null "$bin" check --config "$cfg")"
            grep -q 'configuration valid' <<< "$check_out" || {
                echo "FAIL: nexus check failed on $cfg" >&2
                return 1
            }
            echo "  nexus check socks5.kdl: PASS"
        fi
        LLVM_PROFILE_FILE=/dev/null "$bin" generate uuid >/dev/null
        echo "  nexus generate uuid: PASS"
    else
        echo "  (skipping live execution check for cross-arch $ARCH on $HOST_ARCH host)"
    fi
}

prepare_alpine_shadow_mcpp_home() {
    local orig_reg="$1"
    local shadow_home="$2"
    local pgo_mode="${3:-none}"
    local pgo_path="${4:-}"
    local sreg="$shadow_home/registry"
    local llvm_ver="23.1.6"
    local triple="${ARCH}-alpine-linux-musl"
    local gnu_triple="${ARCH}-unknown-linux-gnu"
    local ollvm="$orig_reg/data/xpkgs/xim-x-llvm/$llvm_ver"
    local sllvm="$sreg/data/xpkgs/xim-x-llvm/$llvm_ver"

    [ -d "$ollvm" ] || {
        echo "error: mcpp llvm@$llvm_ver payload not found at $ollvm" >&2
        return 1
    }

    rm -rf "$shadow_home"
    mkdir -p "$sllvm/bin" "$sllvm/include/c++" "$sllvm/lib/$gnu_triple" \
             "$sreg/data/runtimedir" "$sreg/data/roots" "$sreg/logs"

    local f bn p lib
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
        case "$bn" in bin|include|lib) continue ;; esac
        ln -s "$f" "$sllvm/$bn"
    done
    for f in "$ollvm/include"/*; do
        [ -e "$f" ] || continue
        bn="$(basename "$f")"
        [ "$bn" = "c++" ] && continue
        ln -s "$f" "$sllvm/include/$bn"
    done
    ln -s /usr/include/c++/v1 "$sllvm/include/c++/v1"
    for f in "$ollvm/lib"/*; do
        [ -e "$f" ] || continue
        bn="$(basename "$f")"
        case "$bn" in "$gnu_triple"|clang) continue ;; esac
        ln -s "$f" "$sllvm/lib/$bn"
    done
    for f in "$ollvm/lib/$gnu_triple"/*; do
        [ -e "$f" ] || continue
        bn="$(basename "$f")"
        case "$bn" in libc++.a|libc++abi.a|libunwind.a) continue ;; esac
        ln -s "$f" "$sllvm/lib/$gnu_triple/$bn"
    done
    for lib in libc++.a libc++abi.a libunwind.a; do
        ln -s "/usr/lib/$lib" "$sllvm/lib/$gnu_triple/$lib"
    done

    local builtin_lib resdir prof_lib="" clang_major musl_triple="${ARCH}-unknown-linux-musl" tdir
    builtin_lib="$(find /usr \( -name "libclang_rt.builtins-${ARCH}.a" -o -name 'libclang_rt.builtins.a' \) | awk 'NR==1{print}')"
    [ -n "$builtin_lib" ] || { echo "error: libclang_rt.builtins-${ARCH}.a not found under /usr (install Alpine compiler-rt)" >&2; return 1; }
    resdir="$(dirname "$builtin_lib")/../.."
    prof_lib="$(find "$resdir" \( -name "libclang_rt.profile-${ARCH}.a" -o -name 'libclang_rt.profile.a' \) | awk 'NR==1{print}')"
    if [ "$pgo_mode" = "generate" ] && [ -z "$prof_lib" ]; then
        echo "error: libclang_rt.profile-${ARCH}.a not found under $resdir (install Alpine compiler-rt)" >&2
        return 1
    fi

    clang_major="$(find "$ollvm/lib/clang" -mindepth 1 -maxdepth 1 -type d | awk 'NR==1{print}')"
    [ -n "$clang_major" ] || { echo "error: clang resource dir missing under $ollvm/lib/clang" >&2; return 1; }
    clang_major="$(basename "$clang_major")"
    mkdir -p "$sllvm/lib/clang/$clang_major/lib/$gnu_triple" \
             "$sllvm/lib/clang/$clang_major/lib/$musl_triple" \
             "$sllvm/lib/clang/$clang_major/lib/$triple"
    for f in "$ollvm/lib/clang/$clang_major"/*; do
        [ -e "$f" ] || continue
        bn="$(basename "$f")"
        [ "$bn" = "lib" ] && continue
        ln -s "$f" "$sllvm/lib/clang/$clang_major/$bn"
    done
    for f in "$ollvm/lib/clang/$clang_major/lib"/*; do
        [ -e "$f" ] || continue
        bn="$(basename "$f")"
        case "$bn" in "$gnu_triple"|"$musl_triple"|"$triple") continue ;; esac
        ln -s "$f" "$sllvm/lib/clang/$clang_major/lib/$bn"
    done
    for f in "$ollvm/lib/clang/$clang_major/lib/$gnu_triple"/*; do
        [ -e "$f" ] || continue
        bn="$(basename "$f")"
        case "$bn" in libclang_rt.builtins*.a|libclang_rt.profile*.a) continue ;; esac
        ln -s "$f" "$sllvm/lib/clang/$clang_major/lib/$gnu_triple/$bn"
    done
    for tdir in "$gnu_triple" "$musl_triple" "$triple"; do
        ln -sf "$builtin_lib" "$sllvm/lib/clang/$clang_major/lib/$tdir/libclang_rt.builtins.a"
        [ -n "$prof_lib" ] && ln -sf "$prof_lib" "$sllvm/lib/clang/$clang_major/lib/$tdir/libclang_rt.profile.a"
    done

    for f in "$ollvm/bin"/*; do
        [ -e "$f" ] || continue
        bn="$(basename "$f")"
        case "$bn" in clang|clang++|clang-23|clang.cfg|clang++.cfg|clang-23.cfg|pgo.cfg) continue ;; esac
        ln -s "$f" "$sllvm/bin/$bn"
    done
    cp -a "$ollvm/bin/clang-23" "$sllvm/bin/clang-23"
    printf '%s\n' "--target=$triple" "--sysroot=/" "-fuse-ld=lld" "--rtlib=compiler-rt" "--unwindlib=libunwind" > "$sllvm/bin/clang.cfg"
    cp "$sllvm/bin/clang.cfg" "$sllvm/bin/clang-23.cfg"
    { cat "$sllvm/bin/clang.cfg"; printf '%s\n' "-stdlib=libc++"; } > "$sllvm/bin/clang++.cfg"

    if [ "$pgo_mode" = "none" ]; then
        ln -s clang-23 "$sllvm/bin/clang"
        ln -s clang-23 "$sllvm/bin/clang++"
        return 0
    fi
    local pgo_flag
    if [ "$pgo_mode" = "generate" ]; then
        pgo_flag="$(clang_cfg_quote "-fprofile-generate=$pgo_path")" || return 1
        printf '%s\n%s\n%s\n' "$pgo_flag" "-fprofile-update=atomic" "-Qunused-arguments" > "$sllvm/bin/pgo.cfg"
    elif [ "$pgo_mode" = "use" ]; then
        [ -f "$pgo_path" ] && [ -s "$pgo_path" ] || { echo "error: --pgo-use profile data missing or empty: $pgo_path" >&2; return 1; }
        pgo_flag="$(clang_cfg_quote "-fprofile-use=$pgo_path")" || return 1
        printf '%s\n%s\n%s\n%s\n' "$pgo_flag" "-Wno-profile-instr-out-of-date" "-Wno-profile-instr-unprofiled" "-Qunused-arguments" > "$sllvm/bin/pgo.cfg"
    fi
    local tool drv cfg
    for tool in clang clang++; do
        drv=""; cfg="clang.cfg"
        [ "$tool" = "clang++" ] && { drv="--driver-mode=g++ "; cfg="clang++.cfg"; }
        cat > "$sllvm/bin/$tool" <<EOF
#!/bin/sh
dir="\$(CDPATH= cd -- "\$(dirname -- "\$0")" && pwd)"
for arg in "\$@"; do
    [ "\$arg" = "--no-default-config" ] && exec "\$dir/clang-23" ${drv}--config="\$dir/pgo.cfg" "\$@"
done
exec "\$dir/clang-23" ${drv}--no-default-config --config="\$dir/$cfg" --config="\$dir/pgo.cfg" "\$@"
EOF
        chmod +x "$sllvm/bin/$tool"
    done
}

prepare_staged_musl_pkg() {
    local root_dir="$1"
    local shadow_home="$2"
    local client_only="$3"
    local stage_root="$shadow_home/work"
    local stage_pkg="$stage_root/mcpp/linux-musl-mimalloc"
    local src_pkg="$root_dir/mcpp/linux-musl-mimalloc"

    mkdir -p "$stage_pkg" || return 1
    local entry bn
    for entry in "$root_dir"/*; do
        [ -e "$entry" ] || continue
        bn="$(basename "$entry")"
        case "$bn" in mcpp|target) continue ;; esac
        ln -s "$entry" "$stage_root/$bn" || return 1
    done
    cp -a "$src_pkg/mimalloc-dep" "$stage_pkg/mimalloc-dep" || return 1
    rm -rf "$stage_pkg/mimalloc-dep/target" || return 1
    if [ -d "$src_pkg/.mcpp" ]; then
        cp -a "$src_pkg/.mcpp" "$stage_pkg/.mcpp" || return 1
    fi

    if [ "$client_only" -eq 1 ]; then
        awk '
            BEGIN { sec = ""; in_nexus = 0; replaced = 0 }
            /^\[/ {
                if (in_nexus) exit 43
                sec = $0
            }
            sec == "[dependencies]" && /^nexus = \{/ {
                print "nexus = { path = \"../..\", default-features = false, features = [\"profile-client-only\"] }"
                replaced++
                if ($0 !~ /\] \}[[:space:]]*$/) in_nexus = 1
                next
            }
            in_nexus {
                if (/^\] \}[[:space:]]*$/) in_nexus = 0
                next
            }
            { print }
            END {
                if (in_nexus) exit 43
                if (replaced != 1) exit 42
            }
        ' "$src_pkg/mcpp.toml" > "$stage_pkg/mcpp.toml" || {
            echo "error: failed to rewrite [dependencies].nexus in $src_pkg/mcpp.toml (expected exactly 1 well-formed stanza)" >&2
            return 1
        }
        awk '
            BEGIN { skip = 0; removed = 0; skipped_lines = 0 }
            /^\[package\."nexus\.argon2-source"\]$/ {
                skip = 1
                removed++
                next
            }
            /^\[/ { skip = 0 }
            skip {
                if ($0 !~ /^[[:space:]]*$/) skipped_lines++
                next
            }
            { print }
            END {
                if (removed != 1 || skipped_lines == 0) exit 44
            }
        ' "$src_pkg/mcpp.lock" > "$stage_pkg/mcpp.lock" || {
            echo "error: failed to filter [package.\"nexus.argon2-source\"] from $src_pkg/mcpp.lock (expected exactly 1 non-empty stanza)" >&2
            return 1
        }
    else
        cp "$src_pkg/mcpp.toml" "$stage_pkg/mcpp.toml" || return 1
        cp "$src_pkg/mcpp.lock" "$stage_pkg/mcpp.lock" || return 1
    fi
}

bootstrap_host_mcpp_cache() {
    local host_home="$1"
    local mcpp_reg="$host_home/registry"
    local xpkg_cache="$host_home/musl-xpkgs"

    if [ ! -d "$mcpp_reg/data/xpkgs/xim-x-llvm/23.1.6" ] || [ ! -d "$mcpp_reg/data/xpkgs/xim-x-ninja" ]; then
        echo "==> Bootstrapping managed llvm@23.1.6 and ninja into $mcpp_reg..."
        local boot_dir
        boot_dir="$(mktemp -d "${TMPDIR:-/tmp}/nexus-mcpp-boot.XXXXXX")"
        _cleanup_dirs+=("$boot_dir")
        mkdir -p "$boot_dir/src"
        cat > "$boot_dir/mcpp.toml" <<'EOF'
[package]
name = "nexus-bootstrap"
version = "0.1.0"
standard = "c++26"
[toolchain]
default = "llvm@23.1.6"
[build]
sources = []
[targets.boot]
kind = "bin"
main = "src/main.c"
EOF
        printf 'int main(void) { return 0; }\n' > "$boot_dir/src/main.c"
        (cd "$boot_dir" && MCPP_HOME="$host_home" mcpp build --sysroot glibc@system boot >/dev/null)
        rm -rf "$boot_dir"
    fi

    local lock_stamp
    local expected_pkgs=(
        nexus-x-argon2-source nexus-x-beman-inplace-vector nexus-x-blake3-source
        nexus-x-boringssl-crypto-source nexus-x-capy-source nexus-x-corosio-source
        nexus-x-glaze-kdl nexus-x-mimalloc-source nexus-x-ngcpp-proxy
        nexus-x-nghttp2-source nexus-x-nghttp3-source nexus-x-ngtcp2-source
    )
    lock_stamp="$(sha256sum "$ROOT/mcpp/linux-musl-mimalloc/mcpp.lock" "$ROOT"/3rdparty/mcpp-index/pkgs/n/*.lua "$ROOT"/3rdparty/patches/*/*.patch | awk '{print $1}' | sha256sum | awk '{print $1}')"
    local missing=0 pkg
    if [ ! -f "$xpkg_cache/.lock-stamp" ] || [ "$(cat "$xpkg_cache/.lock-stamp")" != "$lock_stamp" ]; then
        missing=1
    else
        for pkg in "${expected_pkgs[@]}"; do
            if [ ! -d "$xpkg_cache/.mcpp/.xlings/data/xpkgs/$pkg" ]; then
                missing=1
                break
            fi
        done
    fi

    if [ "$missing" -eq 1 ]; then
        echo "==> Fetching pinned upstream source packages into $xpkg_cache..."
        local stage_dir
        stage_dir="$(mktemp -d "${TMPDIR:-/tmp}/nexus-musl-fetch.XXXXXX")"
        _cleanup_dirs+=("$stage_dir")
        tar -C "$ROOT" \
            --exclude='./target' --exclude='./mcpp/epoll/target' \
            --exclude='./mcpp/linux-musl-mimalloc/target' --exclude='./.git' \
            --exclude='./android' --exclude='./apple' --exclude='./desktop' \
            --exclude='./web' --exclude='./.mcpp' --exclude='./mcpp/linux-musl-mimalloc/.mcpp' \
            -cf - . | tar -C "$stage_dir" -xf -
        local rdir="$stage_dir/mcpp/linux-musl-mimalloc/.mcpp/.xlings/data/runtimedir"
        mkdir -p "$rdir"
        if [ -d "$ROOT/.mcpp/.xlings/data/runtimedir" ]; then
            cp "$ROOT/.mcpp/.xlings/data/runtimedir"/*.tar.gz \
               "$ROOT/.mcpp/.xlings/data/runtimedir"/*.tar.xz "$rdir/" 2>/dev/null || true
        fi
        if [ -d "$xpkg_cache/.mcpp/.xlings/data/runtimedir" ]; then
            cp "$xpkg_cache/.mcpp/.xlings/data/runtimedir"/*.tar.gz \
               "$xpkg_cache/.mcpp/.xlings/data/runtimedir"/*.tar.xz "$rdir/" 2>/dev/null || true
        fi
        (
            cd "$stage_dir/mcpp/linux-musl-mimalloc"
            MCPP_HOME="$host_home" mcpp --locked fetch --profile "$PROFILE"
        )
        rm -rf "$xpkg_cache/.mcpp" "$xpkg_cache/.lock-stamp"
        mkdir -p "$xpkg_cache"
        cp -a "$stage_dir/mcpp/linux-musl-mimalloc/.mcpp" "$xpkg_cache/.mcpp"
        printf '%s\n' "$lock_stamp" > "$xpkg_cache/.lock-stamp"
        rm -rf "$stage_dir"
    fi
}

find_llvm_profdata() {
    local host_home="${MCPP_HOME:-$HOME/.mcpp}"
    local managed="$host_home/registry/data/xpkgs/xim-x-llvm/23.1.6/bin/llvm-profdata"
    if [ -x "$managed" ]; then
        printf '%s\n' "$managed"
        return 0
    fi
    if command -v llvm-profdata >/dev/null 2>&1; then
        command -v llvm-profdata
        return 0
    fi
    return 1
}

run_pgo_pipeline() {
    local script_path="$1"
    if [ "$ARCH" != "$HOST_ARCH" ]; then
        echo "error: --pgo training requires target arch ($ARCH) to match host arch ($HOST_ARCH)" >&2
        exit 2
    fi
    command -v python3 >/dev/null 2>&1 || {
        echo "error: --pgo requires python3 for the self-contained loopback training workload" >&2
        exit 1
    }
    if [ "$CLIENT_ONLY" -eq 0 ]; then
        command -v openssl >/dev/null 2>&1 || {
            echo "error: --pgo requires openssl to generate an ephemeral localhost TLS cert for Hysteria2 training" >&2
            exit 1
        }
    fi
    if [ "$MODE" = "container" ]; then
        bootstrap_host_mcpp_cache "${MCPP_HOME:-$HOME/.mcpp}"
    fi
    local profdata_bin
    profdata_bin="$(find_llvm_profdata)" || {
        echo "error: llvm-profdata not found (install llvm@23.1.6 via mcpp or llvm-profdata in PATH)" >&2
        exit 1
    }

    local pgo_work
    pgo_work="$(mktemp -d "${TMPDIR:-/tmp}/nexus-pgo.XXXXXX")"
    _cleanup_dirs+=("$pgo_work")
    local profraw_dir="$pgo_work/profraw"
    local stage1_bin="$pgo_work/nexus-pgo-gen"
    local merged_profdata="$pgo_work/merged.profdata"
    mkdir -p "$profraw_dir"

    local common_args=(--arch "$ARCH" --profile "$PROFILE" --engine "$ENGINE" --image "$IMAGE")
    [ "$MODE" = "native" ] && common_args+=(--native) || common_args+=(--container)
    [ -n "$FEATURES" ] && common_args+=(--features "$FEATURES")
    [ "$CLIENT_ONLY" -eq 1 ] && common_args+=(--client-only)
    [ "$OFFLINE" -eq 1 ] && common_args+=(--offline)

    echo "==> [PGO 1/3] Building instrumented Stage 1 binary..."
    bash "$script_path" "${common_args[@]}" \
        --pgo-generate "$profraw_dir" --no-verify --out "$stage1_bin"

    echo "==> [PGO 2/3] Running loopback training workload (SOCKS5, HTTP, SS-2022, Hy2)..."
    local train_args=("$stage1_bin" --profraw-dir "$profraw_dir")
    [ "$CLIENT_ONLY" -eq 1 ] && train_args+=(--client-only)
    python3 "$ROOT/scripts/pgo-train-loopback.py" "${train_args[@]}"

    local profraw_files=()
    local f
    for f in "$profraw_dir"/*.profraw; do
        [ -s "$f" ] && profraw_files+=("$f")
    done
    if [ "${#profraw_files[@]}" -eq 0 ]; then
        echo "error: PGO training produced zero non-empty .profraw files in $profraw_dir" >&2
        exit 1
    fi
    echo "==> Merging ${#profraw_files[@]} .profraw file(s) with $profdata_bin..."
    "$profdata_bin" merge -output="$merged_profdata" "${profraw_files[@]}"
    ls -lh "$merged_profdata"

    echo "==> [PGO 3/3] Building Stage 2 PGO-optimized ($PROFILE + LTO) binary..."
    local stage2_args=("${common_args[@]}" --pgo-use "$merged_profdata" --out "$OUT_BIN")
    [ "$VERIFY" -eq 0 ] && stage2_args+=(--no-verify)
    bash "$script_path" "${stage2_args[@]}"
}
