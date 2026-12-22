# LTC: native MWEB validation and block assembly (daemonless)

Issue #2137. Status: slice 1 (vendoring) in this PR; the rest is design.

Decision recorded on the issue: native MWEB validation and assembly in the
daemonless LTC node is the goal; the opt-in hybrid `ltc_mweb_ext: litecoind`
(#2144, 7e56b187c) is the interim path until the exit criteria in section 7
hold.

## 1. Oracle

Every rule below is cited from **litecoind v0.21.5.8**,
github.com/litecoin-project/litecoin commit
`ec1b6489a900d09cf5991e220dce089c77a232a2` (tag object `ee2aea3f` peels to
this commit, and its `src/secp256k1-zkp` is tree `55a3b6c4`, the vendored
tree). Paths are relative to its `src/`; `libmw/` is `src/libmw/`.

v0.21.5.x adds consensus rules that v0.21.4 (beae01d62, the release the
canary referee runs today) does not enforce. A native node must follow the
newer set, or it can build blocks that current nodes reject:

| rule | where |
|---|---|
| kernel lock height checked in blocks above 3,110,000 | `libmw/src/models/block/Block.cpp:21` `mw::Block::Validate`; `libmw/include/mw/consensus/Params.h:16` |
| canonical peg-out feature from height 3,154,440 | `mweb/mweb_node.cpp:105-115` `Node::ContextualCheckBlock`; `chainparams.cpp:111` |
| canonical extra-data feature from height 3,172,640 | `mweb/mweb_node.cpp:117-126`; `chainparams.cpp:112` |
| duplicate peg-in kernel ids refused | `libmw/src/node/BlockValidator.cpp:26` `ValidatePegInCoins` |
| amount range on every supply change and sum | `libmw/include/mw/consensus/KernelSumValidator.h:29-178`, `libmw/include/mw/consensus/Amount.h` |
| frozen MWEB output `2f3a08d9...94f7` unspendable | `chainparams.cpp:60` `GetFrozenMWEBOutputIDs`; `mweb/mweb_node.cpp:281-289`; `consensus/tx_verify.cpp:226` |
| HogEx fee / amount accounting with overflow checks | `mweb/mweb_node.cpp:231-266` `Node::ConnectBlock` |

The hybrid's own wire walker (`src/impl/ltc/coin/mweb_tx_wire.hpp`) cites
v0.21.4 libmw models; the serialization did not change between the two
releases.

**Prerequisite for every verdict comparison** (offline vectors, regtest runs,
the advisory canary of P3a, the exit window of section 7): the canary referee
and the LAN litecoind run v0.21.5.8. Moving them is a node change outside this
work; no comparison against a 0.21.4 verdict counts.

## 2. What c2pool has today

- `mweb_tx_wire.hpp`: byte-exact walk of `mw::Transaction` and the
  `mw::Block` body (kernel ids, fees, peg-ins, peg-outs, MWEB weight). No
  signature, proof or sum is checked.
- `mweb_builder.hpp`: carry-forward MWEB state from the tip block and an
  empty-body `mw::Block` + HogEx for the next block (blake3 header hash).
- `mempool.hpp:540-542, 815-835`: every tx with an MWEB part is refused and
  counted (`mweb_only`, `mweb_pegin`, `mweb_pegout`).
- `mweb_ext_import.hpp`, `mweb_ext_poller.hpp` (#2144): import of
  litecoind's HogEx, `mweb` field and peg-in txs, checked against the node's
  own MWEB state; litecoind's body validity and non-empty roots are trusted.
- This PR: `src/impl/ltc/third_party/secp256k1-zkp/` (litecoind's
  secp256k1-zkp, unmodified, static library `ltc_secp256k1_zkp`, linked by no
  binary) and the KAT `ltc_mweb_zkp_kat`.

## 3. Consensus checks to port

### 3.1 Block (canonical side)

`validation.cpp:3792` calls `Node::ContextualCheckBlock`
(`mweb/mweb_node.cpp:31`); `validation.cpp:2297` calls `Node::ConnectBlock`
(`mweb/mweb_node.cpp:202`); `validation.cpp:3574` calls `Node::CheckBlock`
(`mweb/mweb_node.cpp:16`). Activation: `IsMWEBEnabled`
(`validation.cpp:3590`), deployment bit 4 (`chainparams.cpp:102`).

1. No tx in a block carries MWEB data (`CheckBlock`).
2. Before activation: no extension block and no HogEx flag. After: extension
   block present (`ContextualCheckBlock:34-50`).
3. HogEx is the last tx and the only one (`:54-64`).
4. No peg-in output in the coinbase or the HogEx (`:68-77`).
5. HogEx `vout[0]` is the HogAddr, witness v8 with a 32-byte program
   (`script/script.cpp:254` `IsMWEBHogAddr`, `script/script.h:24,30`), equal
   to the blake3 hash of the MWEB header (`:82-91`).
6. MWEB header height = prev height + 1 (`:93-96`).
7. Kernel MMR root and kernel count match the body
   (`libmw/src/models/block/Block.cpp:7` `HasValidKernelMMR`).
8. Canonical peg-out / extra-data feature bits after their heights (`:105-126`;
   `libmw/include/mw/models/tx/Kernel.h:93,98`).
9. HogEx inputs: `vin[0]` spends the previous HogEx `:0` (except the first
   HogEx), then exactly the block's peg-in outputs in block order
   (`ContextualCheckBlock:128-161`; `ConnectBlock:212-222`). Peg-in script:
   witness v9, 32-byte kernel id (`script/script.cpp:237`, `script/script.h:27,33`).
10. Peg-ins of the block equal the kernels' peg-ins as a map kernel id ->
    amount, no duplicate ids; HogEx `vout[1..]` equal the kernels' peg-outs as
    a multiset (`ValidateMWEBBlock` `mweb/mweb_node.cpp:171`;
    `libmw/src/node/BlockValidator.cpp:6,26,53`).
11. `hogex_input = prev mweb_amount + sum(peg-in outputs)`, each partial sum
    in MoneyRange; `hogex_input - HogEx value out == MWEB total fee`; HogAddr
    value `== prev mweb_amount + supply_change`, in MoneyRange
    (`ConnectBlock:231-266`).
12. Apply: kernel sums against the previous header's offset, every input's
    UTXO exists and matches commitment and receiver pubkey, then output root,
    TXO count and leafset root equal the header
    (`libmw/src/node/CoinsViewCache.cpp:50` `ApplyBlockChanges`;
    `KernelSumValidator::ValidateForBlock`, `KernelSumValidator.h:60`). One
    grandfathered block hash skips the metadata match
    (`chainparams.cpp:109`, `ConnectBlock:268-270`).
13. No input spends a frozen output (`ConnectBlock:281-289`).

### 3.2 Body (`mw::Block::Validate`, `TxBody::Validate`)

`libmw/src/models/block/Block.cpp:21`, `libmw/src/models/tx/TxBody.cpp:99`:

- header kernel count == body kernel count;
- weight <= 200,000 and inputs <= 50,000 (`Weight::ExceedsMaximum`,
  `libmw/include/mw/consensus/Weight.h:42`; `Params.h:26,29`);
- inputs, outputs, kernels sorted (`InputSort`, `OutputSort`, `KernelSort`
  `Kernel.h:285`: positive supply change first);
- no duplicate spent ids, output ids, kernel ids;
- Schnorr batch over kernel, input and output signed messages
  (`Kernel::BuildSignedMsg` `libmw/src/models/tx/Kernel.cpp:60`,
  `Kernel::GetSignatureMessage` `:87`, `Input::BuildSignedMsg`
  `libmw/src/models/tx/Input.cpp:39`, `Output::BuildSignedMsg`
  `libmw/src/models/tx/Output.cpp:91`; `Schnorr::BatchVerify`
  `libmw/src/crypto/Schnorr.cpp:76`, `secp256k1_schnorrsig_verify_batch`);
- bulletproofs: `Bulletproofs::BatchVerify`
  (`libmw/src/crypto/Bulletproofs.cpp:17`): 675-byte proofs, 64 bits, one
  commitment each, value generator H, extra commit = serialized
  `OutputMessage` (`Output::BuildProofData` `Output.cpp:103`), 256 bulletproof
  generators over G (`libmw/src/crypto/Context.h:12`);
- kernel lock height <= block height above 3,110,000;
- stealth sum: `sum(K_s) + sum(K_i) = sum(E') + x'*G + sum(K_o)`
  (`libmw/include/mw/consensus/StealthSumValidator.h:22`).

### 3.3 Kernels and amounts

`Kernel.h:47-54` feature bits (fee 0x01, peg-in 0x02, peg-out 0x04, height
lock 0x08, stealth excess 0x10, extra data 0x20); `Kernel::GetSupplyChange`
(`Kernel.h:141`) = peg-in - fee - peg-outs, `boost::none` on any amount out of
range; `TxBody::GetSupplyChange/GetTotalFee/GetPegInAmount`
(`TxBody.cpp:22-89`); `AmountUtil` (`Amount.h:11,28`). Kernel sum:
`sum(outputs) - sum(inputs) - supply*H == sum(excess) + offset*G`
(`KernelSumValidator::ValidateCommitmentSums`, `KernelSumValidator.h:170`).

### 3.4 Transactions (mempool)

`validation.cpp:585-603`, in this order: no MWEB before activation;
`Policy::CheckWeight` (<= 1,000 inputs, weight <= 4,000,
`mweb/mweb_policy.cpp:18-19,49`) before any proof is verified;
`Node::CheckTransaction` (`mweb/mweb_node.cpp:295`: peg-in outputs == peg-in
kernels, no duplicate, then `mw::Transaction::Validate` =
`TxBody::Validate` + `KernelSumValidator::ValidateForTx` +
`StealthSumValidator::Validate`, `libmw/src/models/tx/Transaction.cpp:52`).
Then `Policy::IsStandardTx` (`mweb_policy.cpp:21`: kernel ids == peg-in
kernels for txs with canonical data, `Transaction::IsStandard`);
`IsFinalTx` checks the kernel lock height (`consensus/tx_verify.cpp:18`);
`Consensus::CheckTxInputs` (`consensus/tx_verify.cpp:170`, MWEB part from
line 217): every MWEB input is an unspent MWEB coin, not frozen, with the same
commitment and receiver pubkey. Peg-out scripts count as sigops
(`GetLegacySigOpCount`, `tx_verify.cpp:112`). Fee rate includes 100 sat per
MWEB weight unit (`CFeeRate::GetTotalFee`, `policy/feerate.cpp:13,69`).

### 3.5 Assembly

`miner.cpp`:
- `TestPackage` (`:222`): block MWEB weight + package < 20,000
  (`mw::MAX_MINE_WEIGHT`, `Params.h:30`, mining limit, not consensus);
  `TestPackageMWEBInputs` (`:234`); no MWEB txs before activation
  (`TestPackageTransactions:244`).
- `AddToBlock` (`:261`): `Miner::AddMWEBTransaction` first; a tx that is not
  MWEB-only goes into `vtx` with its `mweb_tx` stripped; its template fee and
  sigops exclude the MWEB fee and the peg-out sigops, which go to the HogEx
  entry.
- `Miner::AddMWEBTransaction` (`mweb/mweb_miner.cpp:33`): peg-in outputs
  become HogEx inputs (block order), peg-outs become HogEx outputs,
  `mweb_amount_change += pegin - pegout - fee`.
- `mw::BlockBuilder::AddTransaction` (`libmw/src/node/BlockBuilder.cpp:10`):
  input count and weight limits, peg-in amount and kernel set, full
  `Transaction::Validate`, kernel ids unique in the block, incremental kernel
  and stealth sums (`ValidateAndAdd`), every input in the UTXO view or created
  by an earlier staged tx, no output id already on chain or staged.
- `Miner::AddHogExTransaction` (`mweb_miner.cpp:139`): `vin = [prev HogEx:0] +
  peg-ins`, `vout[0] = OP_8 <mweb header hash>` with value
  `prev + mweb_amount_change`, then peg-outs; template fee = MWEB fees.
- `CoinsViewCache::BuildNextBlock` (`libmw/src/node/CoinsViewCache.cpp:154`):
  `Aggregation::Aggregate` (`libmw/include/mw/consensus/Aggregation.h:13`),
  kernel MMR over the aggregate's kernels, outputs appended to the output
  PMMR, inputs spent from the leafset, header = (height, output root, kernel
  root, leafset root, prev kernel offset + aggregate offset, aggregate stealth
  offset, TXO count, kernel count).

## 4. State a native node must hold

Kernel root, kernel offset and stealth offset need only the block's own
kernels and the previous header. Output root, leafset root and every input
check need chain state:

| state | size on mainnet | used by |
|---|---|---|
| UTXO index: output id -> leaf index, commitment, receiver pubkey, height | unspent MWEB outputs (count to be measured; 381,309 TXOs ever at 3200603) | 3.1 item 12, 3.4 inputs, 3.5 BlockBuilder |
| leafset bitmap, one bit per TXO | ~48 KB at 381,309 TXOs; root = blake3 of the bytes (`libmw/src/mmr/ILeafSet.cpp:29`) | leafset root |
| output PMMR peaks | ~19 hashes; root bags the peaks (`libmw/src/mmr/IMMR.cpp:6`), leaf hash = blake3(position, data) (`libmw/include/mw/mmr/Leaf.h:27`) | output root after appends |
| per-block undo (spent UTXOs, added ids, previous header) | per block | reorgs (`CoinsViewCache::UndoBlock`, `:119`) |

Bootstrap options, all checked against the PoW-committed MWEB header
(output root, TXO count, leafset root) at the start height:

- **B1 replay** every MWEB body from activation. Needs every full block since
  activation; slow and heavy.
- **B2 P2P light-client data** from `NODE_MWEB_LIGHT_CLIENT` peers:
  `mwebleafset` (`net_processing.cpp:1810` `ProcessGetMWEBLeafset`) and
  `getmwebutxos`/`mwebutxos` segments of up to 4,096 UTXOs with PMMR proof
  hashes (`:1900` `ProcessGetMWEBUTXOs`, `:109`). Daemonless, verifiable
  against the header. Preferred.
- **B3 pinned snapshot** shipped like the DASH anchors, checked the same way.
  Fallback if B2 peers are scarce.

Two measurements decide the bootstrap before its client is written: the state
size and the bootstrap time on the LAN node, and the number of mainnet
`NODE_MWEB_LIGHT_CLIENT` peers (B2). P1, P2 and the state library of P3 do
not wait for them.

## 5. Phases

Sizes are estimates of new c2pool lines (code + tests), excluding vendored
upstream bytes.

| phase | content | size | exit |
|---|---|---|---|
| **P0 vendoring** (this PR) | secp256k1-zkp from litecoind v0.21.5.8, unmodified (145 files, 31,631 lines; two upstream files that are not built are left out, see PROVENANCE.txt), MANIFEST + verify, static lib not linked by any binary, KAT on mainnet bulletproofs | ~570 + this note and MANIFEST | KAT green; MANIFEST verify green |
| **P1 crypto layer** | prefix the library's exported `secp256k1_*` names (wrapper TU + rename header, `nm` guard that every global symbol carries the prefix) so it can share a binary with the system libsecp256k1; a ctest that links the prefixed library and the system libsecp256k1 (`libsecp256k1.so.1` on Linux) into one binary and shows both resolve: a fixed ECDSA vector verifies through the system library and the mainnet bulletproofs verify through the vendored one; C++ wrappers matching `libmw/src/crypto/` (Pedersen sums, blind sums, Schnorr batch, bulletproof batch, public-key sums) | ~900 + ~500 tests | every signature, proof and both sums of the mainnet fixture blocks verify; one mutant per check red; the two-library ctest green |
| **P2 parse + context-free validation** | owning models for Kernel/Input/Output/TxBody/Transaction/Header/Block (ids, hashes, sorts), section 3.2, 3.3, 3.4 except UTXO lookups, block items 1-8 and 10 of 3.1; verdicts are advisory (logged and counted, nothing rejected) until P3a ends | ~1,600 + ~1,200 tests | litecoind's verdict == ours on every fixture and every regtest vector (section 6); mempool still refuses MWEB txs (counters unchanged) |
| **P3 MWEB chain state** | section 4, by the vendored code of Litecoin itself (`mweb/mweb_node.cpp` and libmw on a `CoinsViewCache`) in the helper process: unspent outputs, leafset, output PMMR, undo data for 288 blocks; 3.1 items 9, 11-13 per connected block; reorg; bootstrap B2 (B3 fallback); still advisory | ~3,000 + ~4,000 tests | a replay of every block from MWEB activation (2,265,984) to the tip, roots equal to the header after each; the bootstrapped state equals the replayed one at the same block and over the next 100; a regtest reorg; MWEB txs still refused |
| **P3a advisory canary** | the full 3.4 verdict on every relayed MWEB tx: the vendored checks of Litecoin (MWEB policy and proofs, standard inputs and scripts, `CheckTxInputs` on the P3 state) in the helper, and admission to a second pool that templates and relay never read; every block and every tx logged and counted against the v0.21.5.8 referee's verdict for the same object; it never rejects, admits or changes a template | ~1,500 + ~1,500 tests | 7 consecutive days at 0 mismatches, then validation enforces: MWEB txs are admitted by the native verdict and the node does not build on a block it rejects. Any mismatch restarts the 7 days |
| **P4 assembly** | section 3.5 in `template_builder.hpp`: MWEB weight budget, input budget, HogEx inputs/outputs, fees and sigops split, aggregate + BuildNextBlock, the frozen-job path, compact-block/relay of MWEB txs; runtime self-check: before a template is served, the native validator (3.1, 3.2) runs over its MWEB extension and HogEx, and on failure the template is rebuilt without MWEB txs (empty body, as today) and the failure is counted | ~1,400 + ~1,000 tests | template MWEB extension byte-equal to litecoind's for the same tx set; regtest blocks with MWEB txs accepted by litecoind v0.21.5.8; a mutant extension trips the self-check and yields the no-MWEB template |
| **P5 retire the hybrid** | canary window (section 7), then `ltc_mweb_ext: litecoind` deprecated, then removed with `mweb_ext_import.hpp`, `mweb_ext_poller.hpp` and their tests | -2,700 +200 | section 7 |

Phase gates follow the issue: design review, implementation, independent
review, canary. P4 starts only after P3a has switched validation to
enforcing.

## 6. Test vectors

From litecoind, never self-generated, so a shared bug cannot pass both sides:

1. **Mainnet blocks** read from litecoind (`getblock <hash> 0`), with a
   verdict each. Present: 3200424, 3200603, 3200604, 3200605
   (`src/impl/ltc/test/ltc_mweb_tx_fixtures.hpp`, `ltc_mweb_ext_fixtures.hpp`).
   To add: a block with peg-outs; a kernel with stealth excess; an input with
   input pubkey; blocks at 3,110,001, 3,154,440 and 3,172,640; the grandfather
   block `d1695b5d...e622`.
2. **Mainnet mempool txs** (`getrawtransaction`, flag 0x08): peg-in V2 (present),
   peg-out, MWEB-only, chained MWEB-only (input from a mempool output).
3. **litecoind regtest runs** of its functional tests, with every block and
   tx they produce dumped as fixtures and the accept/reject outcome recorded:
   `test/functional/mweb_basic.py`, `mweb_mining.py`, `mweb_pegout_all.py`,
   `mweb_weight.py`, `mweb_duplicate_pegin.py`, `mweb_reorg.py`,
   `mweb_p2p_mutated_block_submitblock.py`,
   `mweb_p2p_mutated_compactblock.py`, `mweb_pre_activation_hogex_marker.py`,
   `mweb_wtxid_recentrejects.py`. The mutated-block tests are the negative
   set for 3.1.
4. **libmw unit tests** as rule references and, where their inputs are fixed,
   as vectors: `libmw/test/tests/consensus/Test_KernelSumValidator.cpp`,
   `Test_StealthSumValidator.cpp`, `Test_Weight.cpp`, `Test_Aggregation.cpp`;
   `models/tx/Test_Kernel.cpp`, `Test_Output.cpp`, `Test_Input.cpp`,
   `Test_TxBody.cpp`; `models/block/Test_Block.cpp`, `Test_Header.cpp`;
   `mmr/Test_MMR.cpp`, `Test_LeafSet.cpp`, `Test_PruneList.cpp`;
   `node/Test_BlockValidator.cpp`, `Test_BlockBuilder.cpp`,
   `Test_CoinsView.cpp`, `Test_Reorg.cpp`. Most draw random keys
   (`TxBuilder`); their outputs become vectors by recording one run's
   serialized objects, not by porting the randomness.
5. **secp256k1-zkp's own tests**: run from the pinned litecoind tree
   (`make check` in `src/secp256k1-zkp`) when the pin moves; `src/tests.c` is
   not vendored (PROVENANCE.txt).
6. **Differential canary**: for every fresh litecoind template, the native
   MWEB extension and HogEx for litecoind's tx set, compared byte for byte.

Every KAT ships with at least one mutant that turns it red.

## 7. Exit criteria for the hybrid

The hybrid stays until all of these hold over a fresh canary window of at
least 7 days after P4, measured by the referee against litecoind **v0.21.5.8**
(the prerequisite in section 1):

- fee capture median >= 99 % of litecoind's (issue #2137), p10 reported;
- 100 % proposal validity in litecoind's `getblocktemplate` proposal mode,
  including every template with MWEB txs;
- 0 `bad-txns-inputs-missingorspent` (#2136), 0 `bad-blk-mweb`,
  0 `mweb-connect-failed`, 0 invalid found blocks;
- native MWEB extension byte-equal to litecoind's for the same tx set in
  >= 99 % of comparisons, every difference explained;
- `ltc_mempool.rejected` `mweb_pegin`, `mweb_pegout`, `mweb_only` at 0 for
  valid txs;
- with the hybrid configured, `ltc_mweb_ext.fallback` never fires because
  the native result was wrong;
- the P4 self-check never falls back to the no-MWEB template.

Then: one release with `ltc_mweb_ext: litecoind` accepted and logged as
deprecated (native result used), one release with it removed.

## 8. Open questions

- When the referee and the LAN litecoind move to v0.21.5.8 (section 1; a node
  change).
- Unspent MWEB output count on mainnet (sizes the UTXO index; part of the
  pre-P3 measurement in section 4).
- P1 prefixing approach: a rename header (`c2pool_zkp_prefix.h`, applied by
  the build unit and by the one public header), not `objcopy --redefine-syms`.
  It needs no binutils step, so it builds the same with any C compiler, and it
  renames the public type names too. The build-time `nm` check is the guard
  for both approaches.
