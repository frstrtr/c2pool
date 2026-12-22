# Vendored code: Dash Core v23.1.7 (with two v23.1.9 changes)

Upstream: https://github.com/dashpay/dash
Tag: `v23.1.7` (annotated), commit `01fc719f9088c7ec3d14cfb04a1a8bd296537934`
(2026-06-30). Two files carry the packing part of the v23.1.9 consensus fix
"reject negative transaction nVersion after DIP3" (commit `07494dd628`, tag
`v23.1.9`, commit `67c106f1c7de80a22ee1c9b9a42a87d2eea96afe`, 2026-10-29);
they are marked below. Every file in the "Unchanged" table is byte-identical
to `v23.1.7`; all of them except `script/interpreter.h` are also unchanged in
`v23.1.8`, `v23.1.9` and `v23.1.10` (`v23.1.9` adds the `CheckDataSig`
declarations of Dash #7850 to it, not taken).

License: MIT (the Bitcoin Core / Dash Core copyright headers are kept in
every vendored file). `secp256k1/include/` is libsecp256k1, also MIT.

Upstream paths are relative to the Dash Core `src/` directory; c2pool paths
are relative to `src/impl/dash/coin/vendor/dashscript/`.

Unchanged from `v23.1.7`:

| c2pool file | upstream file |
|---|---|
| `attributes.h` | `attributes.h` |
| `compat/byteswap.h`, `compat/endian.h` | same paths |
| `consensus/amount.h` | `consensus/amount.h` |
| `crypto/common.h` | `crypto/common.h` |
| `crypto/hmac_sha256.{h,cpp}`, `crypto/hmac_sha512.{h,cpp}` | same paths |
| `crypto/ripemd160.{h,cpp}`, `crypto/sha1.{h,cpp}`, `crypto/sha256.{h,cpp}`, `crypto/sha512.{h,cpp}` | same paths |
| `hash.h`, `hash.cpp` | `hash.h`, `hash.cpp` |
| `prevector.h` | `prevector.h` |
| `primitives/transaction.cpp` | `primitives/transaction.cpp` |
| `pubkey.h` | `pubkey.h` |
| `script/bitcoinconsensus.{h,cpp}` | same paths |
| `script/interpreter.h` | `script/interpreter.h` |
| `script/script.{h,cpp}`, `script/script_error.{h,cpp}` | same paths |
| `secp256k1/include/secp256k1.h`, `secp256k1_ellswift.h`, `secp256k1_extrakeys.h`, `secp256k1_recovery.h` | `secp256k1/include/` (same names) |
| `support/allocators/secure.h`, `support/cleanse.h`, `support/lockedpool.h` | same paths |
| `tinyformat.h` | `tinyformat.h` |
| `uint256.{h,cpp}` | `uint256.h`, `uint256.cpp` |
| `util/spanparsing.h`, `util/strencodings.{h,cpp}`, `util/string.{h,cpp}` | same paths |
| `version.h` | `version.h` |

Changed:

| c2pool file | upstream file | changes |
|---|---|---|
| `primitives/transaction.h` | `primitives/transaction.h` | taken from `v23.1.9` unchanged: `PackVersionAndType` and its two call sites (the `bad-txns-version` rejection itself is in `src/impl/dash/coin/tx_version_rules.hpp`) |
| `script/interpreter.cpp` | `script/interpreter.cpp` | `v23.1.7` plus the one `v23.1.9` line that hashes `PackVersionAndType(txTo.nVersion, txTo.nType)` into the signature hash; the `v23.1.9` CHECKDATASIG signature-cache change (Dash #7850, no change in results) is not taken |
| `pubkey.cpp` | `pubkey.cpp` | the `secp256k1_ellswift.h` include and the `EllSwiftPubKey` definitions are wrapped in `#ifndef C2POOL_SCRIPTCHECK_NO_ELLSWIFT`, so the object builds against a system libsecp256k1 without the ellswift module |
| `support/cleanse.cpp` | `support/cleanse.cpp` | `#if defined(WIN32)` becomes `#if defined(_MSC_VER)` in two places, because MSVC does not define `WIN32` itself and this library's build never sets it |
| `serialize.h` | `serialize.h` | adds the `BasicByte` overloads for byte arrays, `std::array` and `Span` from Dash #7123 (bitcoin#28455); the `Serializable` / `Unserializable` concepts are written without the `enable_if` head so MSVC accepts them |
| `span.h` | `span.h` | adds `#include <span>` and `concept BasicByte`, written over `std::span` |
| `config/bitcoin-config.h` | none | empty file, so the upstream `#include <config/bitcoin-config.h>` lines resolve without the upstream build system |

c2pool's own files (not from upstream): `c2pool_scriptcheck.h`,
`c2pool_scriptcheck.cpp` (the pure-C entry points, modelled on
`script/bitcoinconsensus.cpp`) and `c2pool_dash_export.h` (the export
marker).

The whole directory is built as the `dash_scriptcheck` shared object
(`src/impl/dash/CMakeLists.txt`). Upstream changes to these files between
`v23.1.7` and `v24.0.7` that matter for script results or transaction
hashing are the two `v23.1.9` items above, both already here. The `v24.0.0`
asset-unlock v2 transaction id rule (Dash #7639) is in
`src/impl/dash/coin/dash_txid.hpp`, not in this directory; nothing in c2pool
takes a txid from `CTransaction::GetHash` here.

KAT: `test/test_dash_checkinputscripts.cpp` (built into `test_dash_mempool`).

To update: diff the upstream files above between the recorded tag and the
new one, carry the changes over, keep the local changes listed above, update
this note, and rerun the KAT.
