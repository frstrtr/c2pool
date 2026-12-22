#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Build the libsecp256k1 that the Linux release packages link, from
# bitcoin-core/secp256k1 at a pinned tag + commit, into <prefix>.
#
# The pin is the same as the macOS lane (scripts/ci/build_macos_deps.sh) and
# the Windows lane (release.yml / build.yml, "Build secp256k1"); change all
# three together. Before this script the Linux packages linked the runner's
# libsecp256k1-dev: 0.2.0 on the GitHub-hosted fallback (Ubuntu 24.04) and
# whatever the self-hosted host has installed.
#
# Modules: upstream defaults plus the recovery module, as on macOS and
# Windows (secp256k1_recovery.h is used by the share-message and wallet code).
#
# <prefix> receives include/ and lib/ with BOTH the shared library (what the
# coin binaries link; the release Package step bundles it into lib/ through
# ldd, as it did the distro .so) and the static archive (which the
# c2pool-v37-xmr web layer picks up next to the .so, as it did next to the
# distro's), and a .deps-key marker holding DEPS_KEY. A prefix whose marker
# matches is reused, any other is rebuilt.
#
#   usage: scripts/ci/build_linux_secp256k1.sh <prefix>
#          scripts/ci/build_linux_secp256k1.sh --key   (cache key for <prefix>)
#
# Configure c2pool with
#   -DSECP256K1_LIBRARIES=<prefix>/lib/libsecp256k1.so
#   -DSECP256K1_INCLUDE_DIRS=<prefix>/include
set -euo pipefail

SECP256K1_REPO="https://github.com/bitcoin-core/secp256k1.git"
SECP256K1_REF="v0.8.0"
SECP256K1_COMMIT="6e2c8bc4ecdc6e71dbe7a368f360d8d453ce435d"

# Bump when the way the library is built changes (options, flags), so every
# runner's prefix is rebuilt.
BUILD_REV=1
DEPS_KEY="secp256k1-${SECP256K1_REF}-${SECP256K1_COMMIT:0:12}+linux-x86_64+r${BUILD_REV}"

if [ "${1:-}" = "--key" ]; then
    echo "$DEPS_KEY"
    exit 0
fi
PREFIX="${1:?usage: build_linux_secp256k1.sh <prefix> | --key}"
case "$PREFIX" in
    /*) ;;
    *) echo "[build_linux_secp256k1] prefix must be an absolute path, got '$PREFIX'" >&2; exit 1 ;;
esac
[ "$PREFIX" != "/" ] || { echo "[build_linux_secp256k1] refusing prefix /" >&2; exit 1; }
[ "$(uname -s)" = "Linux" ] || { echo "[build_linux_secp256k1] Linux only" >&2; exit 1; }

if [ "$(cat "$PREFIX/.deps-key" 2>/dev/null || true)" = "$DEPS_KEY" ]; then
    echo "[build_linux_secp256k1] secp256k1 ${SECP256K1_REF} already at $PREFIX ($DEPS_KEY) - reusing"
    exit 0
fi

JOBS="${JOBS:-4}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/c2pool-secp256k1.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
echo "[build_linux_secp256k1] building secp256k1 ${SECP256K1_REF} into $PREFIX (key $DEPS_KEY)"

git clone --quiet --depth 1 --branch "$SECP256K1_REF" "$SECP256K1_REPO" "$WORK/src"
got="$(git -C "$WORK/src" rev-parse HEAD)"
if [ "$got" != "$SECP256K1_COMMIT" ]; then
    echo "[build_linux_secp256k1] secp256k1 $SECP256K1_REF resolved to $got, expected $SECP256K1_COMMIT" >&2
    exit 1
fi

rm -rf "$PREFIX"
mkdir -p "$PREFIX"
# Shared first, then static into the same prefix. lib, not lib64, so the
# paths above hold on every distro. The source path is mapped out of the
# objects, so no runner path ends up in a shipped library.
for shared in ON OFF; do
    cmake -S "$WORK/src" -B "$WORK/build-$shared" \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX="$PREFIX" \
        -DCMAKE_INSTALL_LIBDIR=lib \
        -DCMAKE_C_FLAGS="-ffile-prefix-map=$WORK=secp256k1-src" \
        -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
        -DBUILD_SHARED_LIBS="$shared" \
        -DSECP256K1_ENABLE_MODULE_RECOVERY=ON \
        -DSECP256K1_BUILD_TESTS=OFF \
        -DSECP256K1_BUILD_EXHAUSTIVE_TESTS=OFF \
        -DSECP256K1_BUILD_BENCHMARK=OFF \
        -DSECP256K1_BUILD_EXAMPLES=OFF
    cmake --build "$WORK/build-$shared" -j "$JOBS"
    cmake --install "$WORK/build-$shared"
done

fail=0
for f in "$PREFIX/lib/libsecp256k1.so" "$PREFIX/lib/libsecp256k1.a" \
         "$PREFIX/include/secp256k1.h" "$PREFIX/include/secp256k1_recovery.h" \
         "$PREFIX/include/secp256k1_schnorrsig.h" "$PREFIX/include/secp256k1_extrakeys.h"; do
    if [ -e "$f" ]; then echo "  ok   $f"; else echo "  MISS $f"; fail=1; fi
done
echo "  soname: $(objdump -p "$PREFIX/lib/libsecp256k1.so" | awk '$1=="SONAME"{print $2}')"
[ "$fail" -eq 0 ] || { echo "[build_linux_secp256k1] verification failed" >&2; exit 1; }
printf '%s\n' "$DEPS_KEY" > "$PREFIX/.deps-key"
echo "[build_linux_secp256k1] done: secp256k1 ${SECP256K1_REF} (${SECP256K1_COMMIT}) at $PREFIX"
