# Script-verification test vectors

Copied unmodified from the daemons' own test suites; read at run time by
`../script_vectors_test.cpp` (share_test, `ScriptVectors.*`). All three
projects are MIT licensed (their `COPYING`: "Copyright (c) 2009-20xx The
Bitcoin Core developers" and contributors); JSON carries no header, so the
provenance is recorded here.

| file | source | sha256 |
|---|---|---|
| `litecoin/script_tests.json` | litecoin-project/litecoin `master` @ `ec1b6489a900d09cf5991e220dce089c77a232a2` (2026-09-09), `src/test/data/` | `399914845dbd50e9af4d798990895bed525f49768517e997f1f347f21c00c670` |
| `litecoin/tx_valid.json` | same | `97f4b2efdcbd18680ff423db65caa8b23f9219c3e3efc293bb9a4ea112e5cc35` |
| `litecoin/tx_invalid.json` | same | `5e6c923c549c4ac8f8335e48576bf4c61074f9f755190d1ccb54954a32d82696` |
| `litecoin/sighash.json` | same | `52cf23c2076e7f129c71d5508631d3e5ae3be1b1cb0585c0e23bbb4bb373e924` |
| `dogecoin/script_tests.json` | dogecoin/dogecoin tag `v1.14.9` @ `e0a1c157791544e818c901bd9341896965afbf9d`, `src/test/data/` | `5b9b7fcfbdf6741bb98e612173ff0a242d4d033d5a099c851ee395a8d1e43a48` |
| `dogecoin/tx_valid.json` | same | `77fadb4ec19115405b733d8f3a406aaf7010993bc080d128a232fd1681c0279f` |
| `dogecoin/tx_invalid.json` | same | `2a4ceae08e4e2b1b86cc4bac86e6c5d6ad9b5d61c38b20a48bdedb78f113e34a` |
| `dogecoin/sighash.json` | same | `87135c6cc4f156adfe2ca6c06ee229d06cbd1082f3d828122583732aa66c43ee` |
| `bitcoin/bip341_wallet_vectors.json` | bitcoin/bitcoin tag `v27.2` @ `bf03c458e994abab9be85486ed8a6d8813313579`, `src/test/data/` (from the bips repository, BIP341) | `403e19fb81dd1f31e745699216308f61fb403774b2aafa87b631b8f7c042d37f` |

How each file is driven (ports of the daemons' own test loops):

- `script_tests.json`: `script_tests.cpp` `script_json_test` + `DoTest`: build
  the crediting and spending transactions, run `VerifyScript` under the named
  flags, expect the named script error; then 16 random flag masks (fixed seed)
  that may only remove flags from a passing test or add them to a failing one.
- `tx_valid.json` / `tx_invalid.json`: `transaction_tests.cpp`. In both trees
  the flags are the flags to APPLY. A valid tx must pass `CheckTransaction`
  (ported in the test with the coin's own `MAX_MONEY`) and every input; an
  invalid one fails `CheckTransaction` or at least one input.
- `sighash.json`: `sighash_tests.cpp` `sighash_from_data` (legacy
  `SignatureHash`, `SigVersion::BASE`).
- `bip341_wallet_vectors.json` (`keyPathSpending`): Bitcoin Core's
  `bip341_keypath_test_vectors` minus signing: the BIP341 precomputed hashes,
  each input's signature hash, sigMsg and TapTweak, then the vector's real
  signature verified by the interpreter (and refused with one bit flipped).

Every script_tests / tx vector is also run through
`core::coin::verify_tx_scripts` (raw tx bytes plus spent outputs) and must
give the same verdict and error as the direct interpreter call.

Vectors naming flags a coin never enforces (Dogecoin: WITNESS; both: the
policy flags such as STRICTENC or CLEANSTACK) are run anyway: each daemon's own
test suite asserts them, so its interpreter and the vendored one must agree.

Dogecoin's set is Bitcoin Core 0.14's, and it is read with Dogecoin's own
ParseScript (decimal literals beyond +-0xFFFFFFFF allowed, as in 0.14). Two
later Core changes meet it; the driver recognises them by rule, counts them and
prints each one:

- Core PR #12167 (0.17): a witness script leaving a stack of size != 1 fails
  with CLEANSTACK, not EVAL_FALSE. Same verdict, new error code (14 vectors).
- Core PR #10699 (0.16): the policy flag DISCOURAGE_UPGRADABLE_NOPS no longer
  fires on NOP2/NOP3 while CHECKLOCKTIMEVERIFY/CHECKSEQUENCEVERIFY is off. The
  2 vectors asserting the old behaviour are skipped after checking that both
  interpreters agree once the policy flag is removed.
