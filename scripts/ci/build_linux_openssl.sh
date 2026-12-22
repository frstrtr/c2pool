#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Build the OpenSSL that the Linux release packages link into the TLS stratum
# listener (C2POOL_STRATUM_TLS), as STATIC libraries, from a pinned release
# tarball checked against a pinned sha256, into <prefix>.
#
# Why not the distro's libssl-dev: the GitHub-hosted fallback runner
# (ubuntu-24.04) gives OpenSSL 3.0.x, a line that is out of upstream support,
# and the self-hosted c2pool-build host skips apt and links whatever libssl-dev
# it has, so the shipped OpenSSL depended on which runner took the job. With
# this script every Linux release binary links the same OpenSSL.
#
# The library is configured with fixed, neutral paths (--prefix
# /opt/c2pool/openssl, --openssldir /usr/lib/ssl) and staged with DESTDIR, so
# no runner path ends up in a shipped binary. /usr/lib/ssl is the OPENSSLDIR of
# Debian/Ubuntu's own libssl, the one the packages linked before: openssl.cnf
# and the system certificate directory are found where they were.
#
#   usage: scripts/ci/build_linux_openssl.sh <prefix>
#          scripts/ci/build_linux_openssl.sh --key       (cache key for <prefix>)
#          scripts/ci/build_linux_openssl.sh --version   (the pinned version)
#
# <prefix> receives include/ and lib/ (libssl.a, libcrypto.a, pkgconfig/) and a
# .deps-key marker holding DEPS_KEY; a prefix whose marker matches is reused,
# any other is rebuilt. Configure c2pool with
#   PKG_CONFIG_PATH=<prefix>/lib/pkgconfig cmake ... -DOPENSSL_ROOT_DIR=<prefix>
set -euo pipefail

# OpenSSL 3.5 is the current LTS line (supported until 2030-04-08); 3.0 went
# out of support on 2026-09-07. Re-pin by changing the version and sha256
# (the sha256 is the one published next to the tarball; openssl.org's
# Downloads page links the GitHub release assets).
OPENSSL_VERSION="3.5.10"
OPENSSL_SHA256="809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03"
OPENSSL_URL="https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz"
# OpenSSL writes "built on: <date>" into libcrypto (crypto/cversion.c), and
# the c2pool binaries link it through OpenSSL_version(). The date is
# SOURCE_DATE_EPOCH when set, the build time otherwise, so it is pinned here
# to the time of the tarball's top-level directory (fixed by its sha256);
# two builds of the same tag then link the same bytes. Re-pin with the version.
OPENSSL_SOURCE_DATE_EPOCH=1796135111

# Bump when the way the library is built changes (options, flags), so every
# runner's prefix is rebuilt.
BUILD_REV=2
DEPS_KEY="openssl-${OPENSSL_VERSION}-${OPENSSL_SHA256:0:12}+linux-x86_64+r${BUILD_REV}"

case "${1:-}" in
    --key)     echo "$DEPS_KEY"; exit 0 ;;
    --version) echo "$OPENSSL_VERSION"; exit 0 ;;
esac
PREFIX="${1:?usage: build_linux_openssl.sh <prefix> | --key | --version}"
case "$PREFIX" in
    /*) ;;
    *) echo "[build_linux_openssl] prefix must be an absolute path, got '$PREFIX'" >&2; exit 1 ;;
esac
[ "$PREFIX" != "/" ] || { echo "[build_linux_openssl] refusing prefix /" >&2; exit 1; }
[ "$(uname -s)" = "Linux" ] || { echo "[build_linux_openssl] Linux only" >&2; exit 1; }

if [ "$(cat "$PREFIX/.deps-key" 2>/dev/null || true)" = "$DEPS_KEY" ]; then
    echo "[build_linux_openssl] OpenSSL ${OPENSSL_VERSION} already at $PREFIX ($DEPS_KEY) - reusing"
    exit 0
fi

JOBS="${JOBS:-4}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/c2pool-openssl.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
echo "[build_linux_openssl] building OpenSSL ${OPENSSL_VERSION} into $PREFIX (key $DEPS_KEY)"

tarball="$WORK/openssl-${OPENSSL_VERSION}.tar.gz"
curl -fsSL --retry 3 --max-time 300 -o "$tarball" "$OPENSSL_URL"
echo "${OPENSSL_SHA256}  ${tarball}" | sha256sum -c -
tar -xzf "$tarball" -C "$WORK"

# no-shared: only libssl.a/libcrypto.a, so the packages gain no .so to bundle.
# -fPIC: the static libraries are linked into PIE executables.
# no-tests/no-docs: not needed to link, and they double the build time.
(
    cd "$WORK/openssl-${OPENSSL_VERSION}"
    export SOURCE_DATE_EPOCH="$OPENSSL_SOURCE_DATE_EPOCH"
    ./Configure linux-x86_64 \
        --prefix=/opt/c2pool/openssl \
        --openssldir=/usr/lib/ssl \
        --libdir=lib \
        no-shared no-tests no-docs \
        -fPIC
    make -j "$JOBS" build_sw
    make DESTDIR="$WORK/stage" install_sw
)

rm -rf "$PREFIX"
mkdir -p "$PREFIX"
cp -a "$WORK/stage/opt/c2pool/openssl/." "$PREFIX/"
# The installed .pc files name the neutral prefix; point them at <prefix> so
# the static-dependency probe in CMakeLists.txt reads this OpenSSL's
# Libs.private, not the host's.
sed -i "s|/opt/c2pool/openssl|$PREFIX|g" "$PREFIX"/lib/pkgconfig/*.pc

fail=0
for f in "$PREFIX/lib/libssl.a" "$PREFIX/lib/libcrypto.a" \
         "$PREFIX/include/openssl/ssl.h" "$PREFIX/include/openssl/opensslv.h"; do
    if [ -f "$f" ]; then echo "  ok   $f"; else echo "  MISS $f"; fail=1; fi
done
got="$(awk -F'"' '/# *define OPENSSL_VERSION_STR /{print $2}' "$PREFIX/include/openssl/opensslv.h")"
echo "  opensslv.h: OPENSSL_VERSION_STR=$got"
[ "$got" = "$OPENSSL_VERSION" ] || { echo "  WRONG VERSION (want $OPENSSL_VERSION)"; fail=1; }
want_built_on="built on: $(LC_ALL=C date -u -d "@$OPENSSL_SOURCE_DATE_EPOCH" '+%a %b %e %H:%M:%S %Y') UTC"
got_built_on="$(LC_ALL=C strings -a "$PREFIX/lib/libcrypto.a" | grep '^built on: ' | sort -u)"
echo "  libcrypto: $got_built_on"
[ "$got_built_on" = "$want_built_on" ] || { echo "  WRONG BUILD DATE (want '$want_built_on')"; fail=1; }
[ "$fail" -eq 0 ] || { echo "[build_linux_openssl] verification failed" >&2; exit 1; }
printf '%s\n' "$DEPS_KEY" > "$PREFIX/.deps-key"
echo "[build_linux_openssl] done: OpenSSL ${OPENSSL_VERSION} at $PREFIX"
