#!/usr/bin/env bash
# Builds oi (and its per-target quickjs-ng static archive) using Grace.
#
# Usage:
#   bash scripts/build.sh [--release|--dev] [--target <target>] [-o <output>]
#
# Targets:
#   linux-x64, linux-arm64, linux-x64-musl, linux-arm64-musl,
#   macos-arm64, windows-x64, windows-arm64
#
# Env:
#   GRACE=<path>         Path to grace compiler binary
#   OI_VERSION=<ver>     Version string embedded into src/version.grace (default: dev)
#   OI_USE_ZIG_CC=1      Force `zig cc` even for native host (e.g. glibc 2.17 releases)
#   ZIG_CMD="..."        Override zig invocation (default: zig on PATH or mise zig)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [ -z "${GRACE:-}" ]; then
    if [ -x "$ROOT/../grace/build/grace" ]; then
        GRACE="$ROOT/../grace/build/grace"
    else
        GRACE=grace
    fi
fi
# Older compilers do not fail on today's sources: they loop and fill the memory
MIN_GRACE=0.5.7
have="$("$GRACE" --version 2>/dev/null | awk '{print $2; exit}')" || true
if [ "$(printf '%s\n' "$MIN_GRACE" "${have:-0}" | sort -V | head -1)" != "$MIN_GRACE" ]; then
    echo "build: oi needs Grace $MIN_GRACE or later, but $GRACE is ${have:-not installed}. Set GRACE=/path/to/grace." >&2
    exit 1
fi

detect_host_target() {
    local os arch
    case "$(uname -s)" in
        Linux)  os="linux" ;;
        Darwin) os="macos" ;;
        MINGW*|MSYS*|CYGWIN*) os="windows" ;;
        *) echo "build.sh: unsupported host OS: $(uname -s)" >&2; exit 1 ;;
    esac
    case "$(uname -m)" in
        x86_64|amd64)  arch="x64" ;;
        arm64|aarch64) arch="arm64" ;;
        *) echo "build.sh: unsupported host arch: $(uname -m)" >&2; exit 1 ;;
    esac
    printf '%s-%s' "$os" "$arch"
}

HOST_TARGET="$(detect_host_target)"
MODE="--release"
TARGET="$HOST_TARGET"
OUT=""
VERSION="${OI_VERSION:-dev}"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --release|--dev|-O0|-O1|-O2|-O3)
            MODE="$1"
            shift
            ;;
        --target)
            [ "$#" -ge 2 ] || { echo "build.sh: --target requires a value" >&2; exit 2; }
            TARGET="$2"
            shift 2
            ;;
        --target=*)
            TARGET="${1#--target=}"
            shift
            ;;
        -o|--out)
            [ "$#" -ge 2 ] || { echo "build.sh: -o requires a path" >&2; exit 2; }
            OUT="$2"
            shift 2
            ;;
        -o=*)
            OUT="${1#-o=}"
            shift
            ;;
        *)
            echo "build.sh: unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

case "$TARGET" in
    linux-x64)        ZIG_TRIPLE="x86_64-linux-gnu.2.17";  IS_WIN=0; IS_LINUX=1; DEFAULT_EXT="" ;;
    linux-arm64)      ZIG_TRIPLE="aarch64-linux-gnu.2.17"; IS_WIN=0; IS_LINUX=1; DEFAULT_EXT="" ;;
    linux-x64-musl)   ZIG_TRIPLE="x86_64-linux-musl";      IS_WIN=0; IS_LINUX=1; DEFAULT_EXT="" ;;
    linux-arm64-musl) ZIG_TRIPLE="aarch64-linux-musl";     IS_WIN=0; IS_LINUX=1; DEFAULT_EXT="" ;;
    macos-arm64)      ZIG_TRIPLE="aarch64-macos";          IS_WIN=0; IS_LINUX=0; DEFAULT_EXT="" ;;
    windows-x64)      ZIG_TRIPLE="x86_64-windows-gnu";     IS_WIN=1; IS_LINUX=0; DEFAULT_EXT=".exe" ;;
    windows-arm64)    ZIG_TRIPLE="aarch64-windows-gnu";    IS_WIN=1; IS_LINUX=0; DEFAULT_EXT=".exe" ;;
    *)
        echo "build.sh: unsupported target '$TARGET'" >&2
        exit 2
        ;;
esac

EXPLICIT_OUT=1
if [ -z "$OUT" ]; then
    EXPLICIT_OUT=0
    if [ "$TARGET" = "$HOST_TARGET" ]; then
        OUT="$ROOT/build/oi${DEFAULT_EXT}"
    else
        OUT="$ROOT/build/oi-${TARGET}${DEFAULT_EXT}"
    fi
fi

find_zig_cmd() {
    if [ -n "${ZIG_CMD:-}" ]; then
        printf '%s' "$ZIG_CMD"
        return 0
    fi
    if command -v zig >/dev/null 2>&1 && zig version >/dev/null 2>&1; then
        printf 'zig'
        return 0
    fi
    if command -v mise >/dev/null 2>&1; then
        local zver
        zver="$(mise ls zig 2>/dev/null | awk '{print $2}' | tail -n 1 || true)"
        if [ -n "$zver" ]; then
            printf 'mise x zig@%s -- zig' "$zver"
            return 0
        fi
    fi
    echo "build.sh: zig is required to cross-compile quickjs-ng for target '$TARGET' (set ZIG_CMD or install zig)" >&2
    exit 1
}

QJS_DIR="$ROOT/build/qjs/${TARGET}"
QJS_OBJ="$QJS_DIR/obj"
QJS_LIB="$QJS_DIR/libquickjs.a"
mkdir -p "$QJS_OBJ" "$ROOT/build/lib" "$ROOT/build/include"

# 1. Build per-target QuickJS-ng static archive (cached unless C sources or mode change)
USE_ZIG=0
if [ "$TARGET" != "$HOST_TARGET" ] || [ "${OI_USE_ZIG_CC:-0}" = "1" ]; then
    USE_ZIG=1
fi

QJS_STAMP="$QJS_DIR/.stamp"
WANT_STAMP="target=${TARGET};zig=${USE_ZIG};static_linux=${IS_LINUX}"
NEED_QJS=0
if [ ! -f "$QJS_LIB" ] || [ ! -f "$QJS_STAMP" ] || [ "$(cat "$QJS_STAMP")" != "$WANT_STAMP" ]; then
    NEED_QJS=1
else
    for f in quickjs.c libregexp.c libunicode.c dtoa.c quickjs.h qjs_win_ucrt.c qjs_linux_static.c; do
        if [ -f "$ROOT/third_party/quickjs-ng/$f" ] && [ "$ROOT/third_party/quickjs-ng/$f" -nt "$QJS_LIB" ]; then
            NEED_QJS=1
            break
        fi
    done
fi

if [ "$NEED_QJS" -eq 1 ]; then
    rm -f "$QJS_OBJ"/*.o "$QJS_LIB"
    QJS_SRCS=(quickjs libregexp libunicode dtoa)
    if [ "$IS_WIN" -eq 1 ]; then
        QJS_SRCS+=(qjs_win_ucrt)
    elif [ "$IS_LINUX" -eq 1 ]; then
        QJS_SRCS+=(qjs_linux_static)
    fi
    if [ "$USE_ZIG" -eq 1 ]; then
        read -r -a ZIG_ARR <<< "$(find_zig_cmd)"
        EXTRA_FLAGS=(-fPIC)
        if [ "$IS_WIN" -eq 1 ]; then
            EXTRA_FLAGS=(-D__USE_MINGW_ANSI_STDIO=0)
        fi
        for f in "${QJS_SRCS[@]}"; do
            FILE_FLAGS=(-Os)
            if [ "$f" = "qjs_linux_static" ]; then
                FILE_FLAGS=(-O2 -fno-builtin -fvisibility=hidden)
            fi
            "${ZIG_ARR[@]}" cc -target "$ZIG_TRIPLE" "${FILE_FLAGS[@]}" -g0 -DNDEBUG -D_GNU_SOURCE -w \
                -fno-stack-protector -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-exceptions \
                "${EXTRA_FLAGS[@]}" \
                -I "$ROOT/third_party/quickjs-ng" \
                -c "$ROOT/third_party/quickjs-ng/${f}.c" \
                -o "$QJS_OBJ/${f}.o"
        done
        "${ZIG_ARR[@]}" ar rcs "$QJS_LIB" "$QJS_OBJ"/*.o
    else
        EXTRA_FLAGS=(-fPIC)
        if [ "$IS_WIN" -eq 1 ]; then
            EXTRA_FLAGS=(-D__USE_MINGW_ANSI_STDIO=0)
        fi
        for f in "${QJS_SRCS[@]}"; do
            FILE_FLAGS=(-Os)
            if [ "$f" = "qjs_linux_static" ]; then
                FILE_FLAGS=(-O2 -fno-builtin -fvisibility=hidden)
            fi
            cc "${FILE_FLAGS[@]}" -DNDEBUG -D_GNU_SOURCE -w \
                -fno-stack-protector -fno-asynchronous-unwind-tables -fno-unwind-tables \
                "${EXTRA_FLAGS[@]}" \
                -I "$ROOT/third_party/quickjs-ng" \
                -c "$ROOT/third_party/quickjs-ng/${f}.c" \
                -o "$QJS_OBJ/${f}.o"
        done
        ar rcs "$QJS_LIB" "$QJS_OBJ"/*.o
    fi
    printf '%s' "$WANT_STAMP" > "$QJS_STAMP"
fi

# 2. Generate src/version.grace if version or web asset availability changed
WEB_PATH="web_placeholder.html"
WEB_GZIP="false"
if [ -f "$ROOT/web/dist/index.html.gz" ]; then
    WEB_PATH="../web/dist/index.html.gz"
    WEB_GZIP="true"
fi
WANT_VER="// Generated by scripts/build.sh — edit version via OI_VERSION env var.
pub const VERSION: str = \"${VERSION}\"
pub const WEB_UI_GZIP: bool = ${WEB_GZIP}
pub const WEB_UI_BYTES: Bytes = include_bytes(\"${WEB_PATH}\")
"
if [ ! -f "$ROOT/src/version.grace" ] || [ "$(cat "$ROOT/src/version.grace")" != "$WANT_VER" ]; then
    printf '%s' "$WANT_VER" > "$ROOT/src/version.grace"
fi

# 3. Build native or cross-target oi CLI binary (direct static linking via @link in src/plane/js.grace)
cd "$ROOT"
mkdir -p "$(dirname "$OUT")"
"$GRACE" build "$MODE" --target "$TARGET" -o "$OUT" src/main.grace

# 4. Build liboi.so shared library on native Linux x64 builds when not targeting an explicit output path
if [ "$EXPLICIT_OUT" -eq 0 ] && [ "$TARGET" = "linux-x64" ] && [ -f "$ROOT/src/lib.grace" ]; then
    "$GRACE" build "$MODE" --target "$TARGET" --emit shared -o "$ROOT/build/lib/liboi.so" src/lib.grace
    cp "$ROOT/include/oi.h" "$ROOT/build/include/oi.h"
fi
