# src/btclibs: vendored Bitcoin Core sources

`btclibs` is a snapshot of Bitcoin Core source files (MIT, see each file's
header and Bitcoin Core's `COPYING`). The older files (uint256, hash,
serialize, script/script, crypto, util/strencodings, ...) come from a
pre-v27 tree and were adapted when they were brought in: uint256.h, hash.h and
serialize.h wrap their declarations in `namespace legacy`, because c2pool has
its own global `uint256`, `HashWriter`, `CHash160` and `::Serialize`
(core/uint256.hpp, core/hash.hpp, core/pack.hpp). This file records the
script-interpreter set added for consensus script verification; it is built as
the separate static library `btclibs_script` (see CMakeLists.txt).

## Script interpreter set (btclibs_script)

Upstream: **Bitcoin Core v27.2**, https://github.com/bitcoin/bitcoin, tag
`v27.2` (tag object `cca564adfa35f10a50d314f94b9ee421cac7e593`), commit
`bf03c458e994abab9be85486ed8a6d8813313579` (2024-10-31). Path prefix `src/`.

| file | upstream sha256 | vendored sha256 |
|---|---|---|
| `consensus/amount.h` | `cb7bd951877f3fea5a0c280d4bb907a8403437add81e3d5b898879b78fdc877e` | `edb0247950819aa1f4e2d2183ba9dd18064022a8c55582be11d4a37bf34452f6` |
| `util/types.h` | `068d8e47a25b510292e89075152a69ced4154a9e20c7a387191f33b78d30ad13` | `a1e94f1256da8e7412f25d98a457da670cb3702170717e19e0d8bde2d8cc6091` |
| `util/transaction_identifier.h` | `8c4cfc257fca285a0e66a81c88d963a3c9e3fc78534f1a974a0c2b09af6b4f4c` | `20637f32e6d8486b2666557135aecb2746d75d9aac3b3317236d949b17a42cd0` |
| `script/script_error.h` | `7c464c2566e92f534b8381ea421da8782dad6e207b07ab8bb28882d580e112d0` | `9529a8761fce9d75f30cff60c49a79e6b52c7d90fb008489b72a35516c88a2da` |
| `script/script_error.cpp` | `6de31bd33b8b27c305afb03094744b34b6ec1869c8a65855baee4fa026a6209b` | `fe2001a5e6ad587b2ec040da8299642cae111e539db986a1c7dc55a153bca5ba` |
| `pubkey.h` | `79f5171fc3db4332c511780671d8450a6c556890088dc22888380f49a2f9f29a` | `54ac21d9a3040d719f7f5e1c17d8237c6e36c97f7fb1ba0c40b51f499cc12e99` |
| `pubkey.cpp` | `da7ddf51d135b3144f85e2cc7b7769918dfc63d65285773200d46511e6a6527e` | `47db33960006a0ec40a0b34c0599bcff9867754d8bc3d56512c16c33e628a6f0` |
| `primitives/transaction.h` | `d4edd404ddd3f72d381d5a5778dc64a699160ab0e18a403ecee609a6020cac56` | `59620461e2b8ad9b87ea519863a996a37c045182b9e4c25923d2e61b38563688` |
| `primitives/transaction.cpp` | `2f3c0945a2c810eb5375a0d69d84117795ee05f11a3143f378968201fc31e31a` | `413bbf630f4e30513435e785945516c0db6483fc50c515ea1f5380d7742921b6` |
| `script/interpreter.h` | `87b271b849e165d1b472ff5fafceb84ad8fb334e4023d6ca709013860f14125d` | `9225d1c5fd13d38b758f9325f975cc1a43808219904845d107e7e5e3ea67578d` |
| `script/interpreter.cpp` | `b690ed628fa114ec2c2127d9d3b5657465bff409636fa5a1f08be9d8797f98dc` | `4ed71205c0846f335f93a0e7ecc6ef6aba09adbb558a2c6f71468b5fba2c1c6c` |

Each vendored file is the upstream file with these edits and no others
(`diff` against the upstream file shows exactly them):

- **E1 namespace.** The declarations are wrapped in `namespace legacy { ... }`
  (opened after the `#include` block, closed before the include guard's
  `#endif` or at the end of a `.cpp`), the same convention as uint256.h /
  hash.h / serialize.h here. Every interpreter symbol is therefore
  `legacy::...` and cannot collide with c2pool's global names, or with the
  DASH interpreter (`src/impl/dash/coin/vendor/dashscript`, a separate
  hidden-visibility shared object).
- **E2 qualified serialization calls.** `::Serialize`, `::Unserialize`,
  `::WriteCompactSize`, `::ReadCompactSize` and `::GetSerializeSize` become
  `::legacy::...` (as in hash.h). Affects pubkey.h, primitives/transaction.cpp,
  script/interpreter.cpp.
- **E3 interpreter.h forward declarations.** `class CScript; class CScriptNum;
  struct CScriptWitness;` stay before the namespace (btclibs script/script.h
  defines them globally); `class CPubKey; class XOnlyPubKey;` move inside it.
- **E4 pubkey.cpp module guards.** `#include <secp256k1_ellswift.h>` and the
  `EllSwiftPubKey` definitions are under `#ifndef C2POOL_BTCLIBS_NO_ELLSWIFT`;
  `#include <secp256k1_recovery.h>` and `CPubKey::RecoverCompact` under
  `#ifndef C2POOL_BTCLIBS_NO_RECOVERY`. btclibs_script defines both: EllSwift
  (BIP324) needs libsecp256k1 >= 0.4 and recovery is an optional module; the
  interpreter uses neither. Their declarations stay in pubkey.h, so a caller
  would fail at link time, not silently.

Changes to pre-existing btclibs files that the set needs:

- `serialize.h`: the serialization-parameter block of v27.2's serialize.h
  (`ParamsStream`, `ParamsWrapper`, `SER_PARAMS_OPFUNC`) appended inside
  `namespace legacy`, for `TX_WITH_WITNESS` / `TX_NO_WITNESS`. Additive.
  `SER_PARAMS_OPFUNC` is under `#ifndef` and token-identical to core/pack.hpp's
  definition, so either header may come first.
- `serialize.h`: `READWRITEAS` qualifies `::legacy::ReadWriteAsHelper`. CScript
  (global namespace) is its only user and had never been serialized through
  btclibs before; the unqualified name did not resolve there.

### Build

- `btclibs_script` is its own static archive. Only targets that link
  `core_script_verify` (today: share_test) pull the interpreter in.
- Compiled with assertions on (`-UNDEBUG` / `/UNDEBUG`), as Bitcoin Core
  requires of its own build: under NDEBUG the `assert(false)` on unreachable
  paths (`EvalChecksig`, `HandleMissingData`) would fall off the end of a
  `bool` function instead of stopping. `btclibs_script_assert_guard.cpp`
  (c2pool's, not vendored) is compiled into the same target and is an
  `#error` if NDEBUG is still defined there.
- libsecp256k1 >= 0.2.0 (`secp256k1_context_static`, `secp256k1_selftest`)
  with the `schnorrsig` and `extrakeys` modules; checked at configure time in
  the top-level CMakeLists.txt.

### Equivalence with the daemons

- Litecoin Core master (`ec1b6489a900d09cf5991e220dce089c77a232a2`)
  `src/script/interpreter.cpp` is Bitcoin Core 0.21's (header 2009-2020, no
  MWEB, peg-in or HogEx code). Its diff to v27.2 (192 changed lines) is
  refactoring: `CHashWriter` -> `HashWriter`, `MissingDataBehavior` instead of
  asserts, the Taproot commitment check split into
  `ComputeTapleafHash` / `ComputeTapbranchHash` / `ComputeTaprootMerkleRoot`,
  `CheckMinimalPush` moved to script.cpp, a cached single-output hash. One
  behaviour difference: a witness-v0 ECDSA check with a negative amount is
  "missing data" (fails) in v27; a real coin's amount is never negative.
- Dogecoin Core v1.14.9 (`e0a1c157791544e818c901bd9341896965afbf9d`) has
  Bitcoin Core 0.14's interpreter. Under the flags Dogecoin enforces (P2SH,
  DERSIG, CHECKLOCKTIMEVERIFY, CHECKSEQUENCEVERIFY) every later Core change is
  either refactoring or gated by a flag Dogecoin never sets.
- The proof is the vectors, run in share_test: both daemons' own
  `script_tests.json`, `tx_valid.json`, `tx_invalid.json` and `sighash.json`
  (`src/impl/ltc/test/vectors/`, `script_vectors_test.cpp`), plus BIP341's
  wallet vectors for Taproot (key-path spends; the scriptPubKey section's
  leaf hashes, merkle roots and output keys, and each script path spent
  through `core::coin::verify_tx_scripts`). Tapscript rules the vectors do
  not reach (OP_CHECKSIGADD, OP_SUCCESSx, MINIMALIF, the signature budget, a
  signature committing to every spent coin) are spent in
  `script_verify_api_test.cpp` with keys signed by libsecp256k1.

### Hazards for callers

- `consensus/amount.h` is Bitcoin's: `MAX_MONEY` is 21,000,000 coins.
  Litecoin's is 84,000,000 and Dogecoin's 10,000,000,000 per output. The
  interpreter never uses it; do not call `MoneyRange`, `MAX_MONEY` or
  `CTransaction::GetValueOut` (which throws above 21M) for LTC or DOGE amounts.
- Never include these headers in a translation unit that also includes
  core/pack.hpp: both define `READWRITE` / `SERIALIZE_METHODS` style macros,
  and whichever comes last wins for the classes that follow.
  `core/coin/script_verify.hpp` exposes no Bitcoin Core type for this reason.
- A verdict of ok means the scripts pass, not that the tx is valid: it is not
  `CheckTransaction` (the wrapper refuses only empty vin / vout) nor any
  contextual check.
- MWEB (LTC): a tx touching MWEB can pass and still be invalid. A peg-in
  output (`OP_9 <32 bytes>`) is valid only with a matching peg-in kernel and
  the block's HogEx; a HogAddr output (`OP_8 <32 bytes>`, HogEx output 0) is
  an unknown witness version, so spending it passes with no signature. The
  LTC mempool must filter MWEB-touching txs before or after calling the
  wrapper (`mempool_mweb_admission_test.cpp` and
  `hogaddr_spend_guard_test.cpp` pin its refusals today).
- Never link `core_script_verify` (or `btclibs_script` / `btclibs`) into a
  c2wallet-qt target: the wallet's signer
  (`ui/c2wallet-qt/src/family/bitcoin/signer/CMakeLists.txt`) compiles the
  DASH interpreter statically, whose `CScript`, `CPubKey`, `uint256` and
  friends are global, and btclibs' `CScript` is global too. The DASH
  interpreter is hidden only inside the `dash_scriptcheck` shared object.
