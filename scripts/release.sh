#!/usr/bin/env bash
# Single-host cross-platform local release script for oi.
# Builds the embedded web UI, cross-compiles all 5 release targets directly via
# Grace + zig cc (for vendored quickjs-ng), runs unit/E2E/smoke verification,
# writes checksums.txt + latest.json, tags git, and publishes to GitHub Releases.
#
# Usage:
#   scripts/release.sh <version> [options]
#
# Examples:
#   scripts/release.sh 0.2.0                         # build all 5 targets, verify, tag, and publish v0.2.0
#   scripts/release.sh 0.2.0 --dry-run               # build & verify all 5 targets locally without publishing
#   scripts/release.sh 0.2.0 --targets host          # build only the current host platform
#   scripts/release.sh 0.2.0 --targets linux-x64,macos-arm64 --clobber
#   scripts/release.sh 0.2.0-rc.1                    # publishes as GitHub prerelease
#
# Options:
#   --dry-run            Build, verify, and stage dist/ without git tag/push or gh release
#   --targets <list>     Comma-separated targets or `all` (default) or `host`
#                        Supported: linux-x64, linux-arm64, macos-arm64, windows-x64, windows-arm64
#   --skip-tests         Skip unit and E2E suites (host smoke test still runs)
#   --skip-web           Skip rebuilding web/dist/index.html.gz (uses existing if present)
#   --no-tag             Do not create or push a git tag
#   --clobber            Upload assets to an existing release and merge checksums.txt
#   --repo <o/r>         Override GitHub repository (default: inferred by gh)
#   -h, --help           Show this help
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

usage() {
    sed -n '2,26p' "$0" | sed 's/^# \{0,1\}//'
}

die() {
    printf 'release: %s\n' "$*" >&2
    exit 1
}

step() {
    printf '\n==> %s\n' "$*"
}

detect_host_target() {
    local os arch
    case "$(uname -s)" in
        Linux)  os="linux" ;;
        Darwin) os="macos" ;;
        MINGW*|MSYS*|CYGWIN*) os="windows" ;;
        *) die "unsupported host OS: $(uname -s)" ;;
    esac
    case "$(uname -m)" in
        x86_64|amd64)  arch="x64" ;;
        arm64|aarch64) arch="arm64" ;;
        *) die "unsupported host arch: $(uname -m)" ;;
    esac
    printf '%s-%s' "$os" "$arch"
}

target_asset_name() {
    case "$1" in
        linux-x64)     printf 'oi-linux-x64' ;;
        linux-arm64)   printf 'oi-linux-arm64' ;;
        macos-arm64)   printf 'oi-darwin-arm64' ;;
        windows-x64)   printf 'oi-windows-x64.exe' ;;
        windows-arm64) printf 'oi-windows-arm64.exe' ;;
        *) die "unsupported release target: '$1' (expected linux-x64, linux-arm64, macos-arm64, windows-x64, windows-arm64)" ;;
    esac
}

HOST_TARGET="$(detect_host_target)"
VERSION_RAW=""
TARGETS_RAW="all"
DRY_RUN=0
SKIP_TESTS=0
SKIP_WEB=0
NO_TAG=0
CLOBBER=0
REPO=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --targets)
            [ "$#" -ge 2 ] || die "--targets requires a value (all, host, or comma-separated list)"
            TARGETS_RAW="$2"
            shift 2
            ;;
        --targets=*)
            TARGETS_RAW="${1#--targets=}"
            shift
            ;;
        --skip-tests)
            SKIP_TESTS=1
            shift
            ;;
        --skip-web)
            SKIP_WEB=1
            shift
            ;;
        --no-tag)
            NO_TAG=1
            shift
            ;;
        --clobber)
            CLOBBER=1
            shift
            ;;
        --repo)
            [ "$#" -ge 2 ] || die "--repo requires owner/name"
            REPO="$2"
            shift 2
            ;;
        --repo=*)
            REPO="${1#--repo=}"
            shift
            ;;
        -*)
            die "unknown option: $1 (see --help)"
            ;;
        *)
            if [ -z "$VERSION_RAW" ]; then
                VERSION_RAW="$1"
            else
                die "unexpected argument: $1"
            fi
            shift
            ;;
    esac
done

[ -n "$VERSION_RAW" ] || { usage >&2; exit 2; }

VERSION="${VERSION_RAW#v}"
case "$VERSION" in
    ""|dev|*[[:space:]]*)
        die "invalid version: '$VERSION_RAW' (expected e.g. 0.2.0 or 0.2.0-rc.1)"
        ;;
esac
if ! printf '%s' "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([-.+][0-9A-Za-z.-]+)?$'; then
    die "invalid semver: '$VERSION_RAW' (expected e.g. 0.2.0 or 0.2.0-rc.1)"
fi
TAG="v${VERSION}"

TARGETS=()
if [ "$TARGETS_RAW" = "all" ]; then
    TARGETS=(linux-x64 linux-arm64 macos-arm64 windows-x64 windows-arm64)
elif [ "$TARGETS_RAW" = "host" ]; then
    TARGETS=("$HOST_TARGET")
else
    IFS=',' read -r -a TARGETS <<< "$TARGETS_RAW"
fi
[ "${#TARGETS[@]}" -gt 0 ] || die "no release targets specified"
for t in "${TARGETS[@]}"; do
    asset="$(target_asset_name "$t")"
    [ -n "$asset" ]
done

# ---- Locate tools & preflight checks ----

if [ -z "${GRACE:-}" ]; then
    if [ -x "$ROOT/../grace/build/grace" ]; then
        GRACE="$ROOT/../grace/build/grace"
    elif command -v grace >/dev/null 2>&1; then
        GRACE="$(command -v grace)"
    else
        die "grace compiler not found (set GRACE=/path/to/grace or install grace on PATH)"
    fi
fi
export GRACE

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{ print $1 }'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{ print $1 }'
    else
        die "sha256sum or shasum is required"
    fi
}

if [ "$SKIP_WEB" -eq 0 ]; then
    command -v bun >/dev/null 2>&1 || die "bun is required to build the embedded web UI (or pass --skip-web)"
fi

if [ "$DRY_RUN" -eq 0 ]; then
    command -v gh >/dev/null 2>&1 || die "gh CLI is required to publish GitHub Releases"
    gh auth status >/dev/null 2>&1 || die "gh is not authenticated (run: gh auth login)"
    if [ -n "$(git status --porcelain)" ]; then
        die "working tree is dirty; commit or stash changes before releasing (or use --dry-run)"
    fi
fi

# Preserve src/version.grace so releasing leaves a clean working tree
VER_FILE="$ROOT/src/version.grace"
VER_BACKUP=""
if [ -f "$VER_FILE" ]; then
    VER_BACKUP="$(mktemp "${TMPDIR:-/tmp}/oi-ver.XXXXXX")"
    cp "$VER_FILE" "$VER_BACKUP"
fi
cleanup() {
    if [ -n "$VER_BACKUP" ] && [ -f "$VER_BACKUP" ]; then
        cp "$VER_BACKUP" "$VER_FILE"
        rm -f "$VER_BACKUP"
    fi
}
trap cleanup EXIT

printf 'Release %s [%s] via %s\n' "$TAG" "${TARGETS[*]}" "$("$GRACE" --version)"

# ---- 1. Build embedded web UI ----

if [ "$SKIP_WEB" -eq 0 ]; then
    step "Building embedded web UI"
    bun install --frozen-lockfile
    bun run build:web
    bun --filter web typecheck
    [ -f "$ROOT/web/dist/index.html.gz" ] || die "web/dist/index.html.gz was not produced"
elif [ -f "$ROOT/web/dist/index.html.gz" ]; then
    step "Using existing web/dist/index.html.gz (--skip-web)"
else
    step "Skipping web UI build (--skip-web; placeholder page will be embedded)"
fi

# ---- 2. Cross-compile all release targets ----

REL_DIR="$ROOT/build/release/${TAG}"
DIST_DIR="${REL_DIR}/dist"
rm -rf "$REL_DIR"
mkdir -p "$DIST_DIR"

HOST_BIN=""
for t in "${TARGETS[@]}"; do
    asset="$(target_asset_name "$t")"
    out_path="${DIST_DIR}/${asset}"
    step "Building ${asset} (target ${t}, version ${VERSION})"
    # Use zig cc for portable glibc 2.17 on Linux releases as well as cross targets
    OI_VERSION="$VERSION" OI_USE_ZIG_CC=1 bash "$ROOT/scripts/build.sh" --release --target "$t" -o "$out_path"
    if [ "$t" != "windows-x64" ] && [ "$t" != "windows-arm64" ]; then
        chmod 755 "$out_path"
    fi
    if [ "$t" = "$HOST_TARGET" ]; then
        HOST_BIN="$out_path"
    fi
done

if command -v file >/dev/null 2>&1; then
    step "Inspecting staged binaries"
    file "${DIST_DIR}"/oi-*
fi

# ---- 3. Verify locally (check all targets, host smoke/unit/E2E, optional Docker ARM64 smoke) ----

if [ -n "$HOST_BIN" ]; then
    step "Smoke testing host binary (${HOST_TARGET})"
    bash "$ROOT/tests/smoke.sh" "$HOST_BIN" "$VERSION"
fi

if [ -f "${DIST_DIR}/oi-linux-arm64" ] && [ "$HOST_TARGET" = "linux-x64" ] && command -v docker >/dev/null 2>&1; then
    if docker image inspect debian:bookworm-slim >/dev/null 2>&1; then
        step "Smoke testing oi-linux-arm64 under Docker linux/arm64"
        docker run --rm --platform linux/arm64 \
            -v "${ROOT}:/work:ro" \
            -v "${DIST_DIR}:/dist:ro" \
            debian:bookworm-slim \
            bash /work/tests/smoke.sh /dist/oi-linux-arm64 "$VERSION"
    fi
fi

if [ "$SKIP_TESTS" -eq 0 ]; then
    step "Running cross-target typechecks, unit tests, and E2E suite"
    for t in "${TARGETS[@]}"; do
        "$GRACE" check --target "$t" "$ROOT/src/main.grace"
    done
    # Ensure native host archive exists for `grace test` and `liboi.so` for E2E
    OI_VERSION="$VERSION" bash "$ROOT/scripts/build.sh" --release
    "$GRACE" check "$ROOT/src/lib.grace"
    "$GRACE" test "$ROOT/src/main.grace"
    TEST_BIN="${HOST_BIN:-$ROOT/build/oi}"
    bash "$ROOT/tests/e2e.sh" "$TEST_BIN"
else
    step "Skipping unit & E2E tests (--skip-tests)"
fi

# ---- 4. Write checksums.txt and latest.json ----

step "Writing checksums.txt and latest.json"
: > "${DIST_DIR}/checksums.txt"
for t in "${TARGETS[@]}"; do
    asset="$(target_asset_name "$t")"
    hash="$(sha256_file "${DIST_DIR}/${asset}")"
    printf '%s  %s\n' "$hash" "$asset" >> "${DIST_DIR}/checksums.txt"
done
LC_ALL=C sort -k2 -o "${DIST_DIR}/checksums.txt" "${DIST_DIR}/checksums.txt"
printf '{"version":"%s"}\n' "$VERSION" > "${DIST_DIR}/latest.json"

ls -lh "$DIST_DIR"
cat "${DIST_DIR}/checksums.txt"
cat "${DIST_DIR}/latest.json"

if [ "$DRY_RUN" -eq 1 ]; then
    step "Dry run complete (staged in ${DIST_DIR}; no tag pushed or release published)"
    exit 0
fi

# ---- 5. Tag & push ----

GH_REPO_ARGS=()
if [ -n "$REPO" ]; then
    GH_REPO_ARGS=(-R "$REPO")
fi

if [ "$NO_TAG" -eq 0 ]; then
    step "Tagging and pushing ${TAG}"
    if git rev-parse -q --verify "refs/tags/${TAG}" >/dev/null; then
        TAG_SHA="$(git rev-list -n 1 "$TAG")"
        HEAD_SHA="$(git rev-parse HEAD)"
        if [ "$TAG_SHA" != "$HEAD_SHA" ]; then
            die "tag ${TAG} already exists at ${TAG_SHA} (HEAD is ${HEAD_SHA}); pass --no-tag or delete the tag first"
        fi
    else
        git tag -a "$TAG" -m "oi ${TAG}"
    fi
    git push origin HEAD "$TAG"
fi

# ---- 6. Publish to GitHub Releases ----

step "Publishing ${TAG} to GitHub Releases"
if gh release view "$TAG" "${GH_REPO_ARGS[@]}" >/dev/null 2>&1; then
    if [ "$CLOBBER" -eq 0 ]; then
        die "GitHub release ${TAG} already exists; re-run with --clobber to upload/merge assets"
    fi
    EXISTING_SUMS="${REL_DIR}/existing-checksums.txt"
    if gh release download "$TAG" "${GH_REPO_ARGS[@]}" -p "checksums.txt" -O "$EXISTING_SUMS" >/dev/null 2>&1; then
        MERGED="${REL_DIR}/merged-checksums.txt"
        cp "$EXISTING_SUMS" "$MERGED"
        for t in "${TARGETS[@]}"; do
            asset="$(target_asset_name "$t")"
            awk -v a="$asset" '$2 != a && $2 != "*"a' "$MERGED" > "${MERGED}.tmp"
            mv "${MERGED}.tmp" "$MERGED"
        done
        cat "${DIST_DIR}/checksums.txt" >> "$MERGED"
        LC_ALL=C sort -k2 "$MERGED" > "${DIST_DIR}/checksums.txt"
        printf 'Merged checksums.txt:\n'
        cat "${DIST_DIR}/checksums.txt"
    fi
    gh release upload "$TAG" "${GH_REPO_ARGS[@]}" "${DIST_DIR}"/* --clobber
else
    PRERELEASE_ARGS=()
    case "$TAG" in
        *-*) PRERELEASE_ARGS=(--prerelease) ;;
    esac
    gh release create "$TAG" "${GH_REPO_ARGS[@]}" "${DIST_DIR}"/* \
        --title "$TAG" \
        --generate-notes \
        "${PRERELEASE_ARGS[@]}"
fi

step "Verifying published release"
gh release view "$TAG" "${GH_REPO_ARGS[@]}"
