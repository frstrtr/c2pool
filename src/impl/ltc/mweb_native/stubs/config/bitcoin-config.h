// SPDX-License-Identifier: AGPL-3.0-or-later
// Stands in for the bitcoin-config.h that Litecoin's configure generates.
// Values for Linux with glibc, the one platform MWEB native code builds on
// (the vendored compat headers read them).
#pragma once

#define HAVE_BYTESWAP_H 1
#define HAVE_ENDIAN_H 1
#define HAVE_DECL_BSWAP_16 1
#define HAVE_DECL_BSWAP_32 1
#define HAVE_DECL_BSWAP_64 1
#define HAVE_DECL_HTOBE16 1
#define HAVE_DECL_HTOBE32 1
#define HAVE_DECL_HTOBE64 1
#define HAVE_DECL_HTOLE16 1
#define HAVE_DECL_HTOLE32 1
#define HAVE_DECL_HTOLE64 1
#define HAVE_DECL_BE16TOH 1
#define HAVE_DECL_BE32TOH 1
#define HAVE_DECL_BE64TOH 1
#define HAVE_DECL_LE16TOH 1
#define HAVE_DECL_LE32TOH 1
#define HAVE_DECL_LE64TOH 1
#define HAVE_DECL_STRNLEN 1

// configure.ac of v0.21.5.8 (clientversion.h, primitives/block.cpp).
#define CLIENT_VERSION_MAJOR 0
#define CLIENT_VERSION_MINOR 21
#define CLIENT_VERSION_REVISION 5
#define CLIENT_VERSION_BUILD 8
#define CLIENT_VERSION_IS_RELEASE true
#define COPYRIGHT_YEAR 2026
