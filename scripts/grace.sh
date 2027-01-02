#!/usr/bin/env bash
# Shared by build.sh and release.sh. Older compilers can hang on these sources.
MIN_GRACE=0.5.8

check_grace() {
    local have
    have=$("$1" --version 2>/dev/null | awk 'NR == 1 && $1 == "grace" {print $2}') || have=""
    if [ "$(printf '%s\n' "$MIN_GRACE" "${have:-0}" | sort -V | head -1)" != "$MIN_GRACE" ]; then
        echo "oi needs Grace $MIN_GRACE or later, but $1 is ${have:-not installed}. Set GRACE=/path/to/grace." >&2
        return 1
    fi
}

# Prefer the project pin unless the caller explicitly selected a compiler.
if [ -z "${GRACE:-}" ]; then
    GRACE=$(mise -C "$ROOT" which grace 2>/dev/null) || GRACE=""
fi
if [ -z "$GRACE" ]; then
    GRACE="$ROOT/../grace/build/grace"
    if ! check_grace "$GRACE" 2>/dev/null; then
        GRACE=grace
    fi
fi
check_grace "$GRACE"
export GRACE
