<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# DASH masternode-set checkpoints — the daemonless trust anchor

**Short version: the files in this directory are data your c2pool release
*asserts* is true. A node that cold-starts from one is trusting the release
build. That is a deliberate trade, and this page is where the cost is
written down.**

---

## Why a trust anchor exists at all

To build a DASH block template, c2pool must know which masternode is next in
the DIP-3 payment queue. Getting that wrong produces a coinbase the network
rejects (`bad-cb-payee`) — a mined block thrown away.

Ranking the queue needs, per masternode, `scriptPayout` and
`nLastPaidHeight` (plus `registeredHeight` / PoSe heights as tiebreakers).

Those fields are not obtainable from the P2P network:

* the Simplified MN List (DIP-0004 `mnlistdiff`), which is the only
  masternode data the P2P protocol carries, **omits `scriptPayout` and
  `nLastPaidHeight` entirely**;
* neither field is committed in `merkleRootMNList`, so even if a peer
  volunteered them there would be no header commitment to check them against.

So there are exactly three ways to obtain a payout-bearing masternode set:

| source | trust | cost |
|---|---|---|
| dashd RPC `protx list registered true` | trust your own dashd | requires running dashd — the thing daemonless mode removes |
| replay every block from DIP-3 activation | **none** | ~1.5M block bodies downloaded and replayed |
| **pinned checkpoint + forward replay** | trust the release build for the set at one height | seconds to minutes |

This directory implements the third. The second remains available as a later
opt-in verify-mode; it is **not** built yet.

## What is trusted, and what is not

Verified locally, no trust required:

* **Chain position.** The checkpoint names a `blockhash`. It is rejected
  unless our own X11-PoW + DGW-validated header chain holds exactly that hash
  at exactly that height. An anchor minted on another chain or fork is
  refused.
* **Integrity.** A SHA-256 `digest` line commits every other line. A
  truncated, hand-edited, or half-merged checkpoint is refused.
  *This is an integrity check on the file, not a signature.* Anyone able to
  change the source can recompute the digest. It catches accidents, not
  malice.
* **Forward consistency.** Every block replayed from the anchor to the
  current tip re-derives the projected payee and compares it against that
  block's real coinbase. A wrong entry for a masternode that is PAID inside
  the replayed window desyncs the bridge at that block, and the bridge fails
  closed permanently: it never publishes. This proves the payout state
  (`scriptPayout`, `nLastPaidHeight`) only of masternodes paid in the window.
  A wrong entry for an eligible masternode not yet paid there surfaces only at
  its first payment: our block then names the wrong payee, the network rejects
  it (`bad-cb-payee`), and that block's reward is lost. Nothing is paid to a
  wrong address, because every node checks the payee. A window of one full
  payment cycle (every eligible masternode paid once: about 3,100 blocks on
  mainnet in November 2026, evonodes taking 4 blocks each) covers the whole
  eligible set. A cold start from the anchor below replays more than that
  before its first template, but no code enforces a minimum window yet.

Trusted, and not checkable by any means available to the node:

* **The membership and per-masternode payout state of the set at the
  anchor height.** Nothing on the DASH P2P network can prove it.

## The anchor is the REGISTERED set, not the valid set

An anchor is generated with `protx list registered true <height>`, which
includes PoSe-banned masternodes, each carrying its `poseBanHeight`. The
runtime derives eligibility (`MNState::isValid`) as `poseBanHeight == 0`, so a
banned masternode is **present but ineligible** — never absent.

This is load-bearing, not tidiness. `protx list valid` filters banned
masternodes out, and in a valid-filtered anchor "PoSe-banned at the anchor
height" and "does not exist" are the *same observation*: absence. The forward
replay has exactly one insertion path (`ProRegTx`), and a masternode that
registered years ago will never emit another one. So when the chain **revives**
such a masternode with a `ProUpServTx` inside the replay window, the bridge
finds no entry, drops the revive as an unknown masternode, and that masternode
can never re-enter the DIP-3 payment queue. Our queue head becomes permanently
the *next* entry — every later payee projection is one slot ahead of dashd's,
which is a served `bad-cb-payee`.

Measured on mainnet: proTx `7afbd798…` was PoSe-banned at height 2511957 and
revived by a `ProUpServTx` in block 2513357. It is absent from a `valid`-based
2513000 anchor. At height 2515416 dashd's payee queue head *is* `7afbd798…`,
and a valid-filtered anchor cannot contain it.

`count` therefore counts REGISTERED masternodes. The number comparable to
`protx list valid <height>` is the runtime's `eligible_size()`, which the
generator and `verify` both print alongside the count.

## Fail-closed behaviour

There is no degraded mode. If any of the following holds, the embedded arm
refuses to serve templates and logs at `ERROR`:

* the checkpoint is **unpinned** (a release built without an anchor);
* the payload fails to parse — bad magic, unknown key, wrong network, count
  mismatch, duplicate proTxHash or collateral, missing `scriptPayout`, any
  unparseable field;
* the **digest** does not match the contents;
* the **chain position** disagrees with our header chain;
* the anchor is **more than `--embedded-mn-bridge-max` blocks behind the
  tip** (default 80000, ≈139 days; a resuming node measures from its
  persisted cursor instead) — a stale anchor is refused rather than ground
  through;
* the forward replay hits a **gap** or a **payee desync**.

In every one of those cases templates keep routing to the dashd fallback arm
if one is configured, and to nothing at all if one is not. No masternode
payee is ever guessed.

## Pinning / re-pinning (release step)

**A stale anchor that nobody notices is the failure mode.** Re-pin as part of
cutting a release:

```sh
tools/dash/gen_mn_checkpoint.py pin --network mainnet \
    --rpc-url http://127.0.0.1:9998 --rpc-user USER --rpc-password PASS
```

`pin` prints a **WARNING** if the produced anchor carries zero PoSe-banned
masternodes: on mainnet that is the fingerprint of a `valid`-filtered capture,
and such an anchor can never reinstate a revived masternode.

This overwrites `dash_mn_checkpoint_mainnet.inc` in place and prints a
provenance block. **Paste that block into the release notes** — the anchor's
height, block hash, masternode count and digest belong where a user can read
them without building the source.

The generator:

* brackets `protx list valid true <height>` with `getblockcount` before and
  after and refetches if the tip moved, so the set is labelled with the exact
  height it is current at (a mislabelled height seeds the payment cursor
  wrong, which is a served `bad-cb-payee`);
* refuses to pin if `getblockchaininfo.chain` disagrees with `--network`;
* converts `payoutAddress` to `scriptPayout` once, at release time, where a
  bad address is a visible failure rather than a silent runtime degradation
  (this applies to PoSe-banned entries too — they need a payout script for the
  block after their revive);
* sorts by `proTxHash` so re-pin diffs are readable and two pins of the same
  set produce identical bytes.

To re-validate a checkpoint already in the tree (do this after any rebase
that touched one, and in the release checklist):

```sh
tools/dash/gen_mn_checkpoint.py verify \
    src/impl/dash/coin/checkpoints/dash_mn_checkpoint_mainnet.inc
```

An offline capture works too, for pinning from a machine that cannot reach a
dashd:

```sh
dash-cli protx list registered true 2510000 > protx.json   # on the dashd box
tools/dash/gen_mn_checkpoint.py pin --network mainnet \
    --protx-json protx.json --height 2510000 --blockhash <hash of 2510000>
```

## File format

Authoritative specification: the header comment of
[`../mn_checkpoint.hpp`](../mn_checkpoint.hpp).

Summary — ASCII, LF-separated, `#` comments ignored:

```
c2pool-dash-mn-checkpoint/1
network   mainnet
height    2510000
blockhash <64 hex>
source    <provenance, free text>
generated <ISO-8601 UTC>
count     4123
digest    <64 hex>            # SHA-256 over every other non-comment line
mn <proTxHash> <collateralHash> <collateralIndex> <type> <version> \
   <registeredHeight> <lastPaidHeight> <poseRevivedHeight> <poseBanHeight> \
   <consecutivePayments> <revocationReason> <operatorReward> \
   <scriptPayout> <scriptOperatorPayout|-> <keyIDOwner|-> <keyIDVoting|-> \
   <pubKeyOperator|->
```

The `.inc` files are the same text wrapped as adjacent C++ string literals so
the anchor is compiled into the binary — a daemonless cold start must not
depend on a file the operator could lose, swap, or forget to install.

## Current state of this directory

| file | state |
|---|---|
| `dash_mn_checkpoint_mainnet.inc` | **PINNED** at height 2563800 — 3005 registered masternodes (2249 payee-eligible, 756 PoSe-banned) |
| `dash_mn_checkpoint_testnet.inc` | **UNPINNED** — no anchor; daemonless DASH testnet fails closed |

Pinning requires RPC access to a synced dashd on the corresponding network,
which is a release-time step, not a build-time one. Until then the mechanism
is present and refuses to serve, which is the intended safe default.

The mainnet anchor at a glance (`gen_mn_checkpoint.py verify` prints these):

| | |
|---|---|
| height | 2563800 |
| blockhash | `0000000000000016a129aa626ea761e08a389af18b4a64a2f8556596edd08e22` |
| file digest | `8306ea59766f12f55eaa06e41ad42b92c3c578661c8841e78dbc31241757f902` |
| content digest | `a2fbc0b51258f8cf479a3035887c6927ae6e3c425f1b3eabdd16f212b6c9a6fc` |
| source | self-derived by `c2pool --replay-bulk` (#2176, merged 2026-11-08) |
| reproduced | `compare` against Dash Core 24.0.2 `protx list registered true 2563800`: all 3005 masternodes equal in all 17 columns (by the maintainers, 2026-11-16; not yet an independent attestation) |

## Reproducing an anchor (`compare`) and the content digest

The FILE digest is an integrity check and covers the provenance lines
(`source`, `generated`) too. Two correct checkpoints of the same set can carry
different file digests: a self-derived anchor stores the operator keys of
version-1 masternodes in canonical BASIC BLS encoding, while dashd prints them
in LEGACY (the runtime accepts both and converts at load). The same G1 point
keeps the same compressed x; only the flag bits of byte 0 differ (LEGACY bit 7
is the sign; BASIC sets bit 7 = compressed and moves the sign to bit 5).

The CONTENT digest is the digest of the set itself: network, height,
blockhash, count and every row, sorted by proTxHash, with operator keys in
BASIC and a null key as `-`. One set has one content digest, whoever produced
the file. To reproduce an anchor with your own synced dashd:

```bash
python3 tools/dash/gen_mn_checkpoint.py compare \
    src/impl/dash/coin/checkpoints/dash_mn_checkpoint_mainnet.inc --network mainnet \
    --rpc-url http://127.0.0.1:9998 --rpc-user <user> --rpc-password <password>

# or offline, from captures made with dash-cli:
#   dash-cli getblockhash 2563800
#   dash-cli protx list registered true 2563800 > set-2563800.json
python3 tools/dash/gen_mn_checkpoint.py compare \
    src/impl/dash/coin/checkpoints/dash_mn_checkpoint_mainnet.inc --network mainnet \
    --protx-json set-2563800.json --blockhash <the hash getblockhash printed>
```

`compare` checks the blockhash, then every masternode in all 17 columns, and
prints both content digests. It exits 0 and prints `MATCH` only when they are
equal; anything else is listed column by column, and the exit code is 1.

The 2513000 anchor's 2068 payee-eligible records are byte-identical to the
previous `valid`-based pin at the same height; the re-pin is purely additive
(the 906 present-but-ineligible records) and does not move a single eligible
masternode's payout state.

The format, the parser, the bridge and the fail-closed paths are exercised
against **real captured testnet data** —
`test/dash_mn_checkpoint_testnet_1519543.inc` (produced by this directory's
generator from a real `protx list valid true 1519543`) replayed over the real
accepted blocks 1519544–1519546 — in `test/test_dash_mn_checkpoint.cpp`. That
fixture is a 6-masternode KAT subset and is **not** a shippable anchor.

# UTXO snapshot — a second trust anchor

`dash_utxo_snapshot_mainnet.inc` pins a Dash Core `dumptxoutset` file: the
full UTXO set at one block. A node given that file with
`--embedded-utxo-snapshot FILE` (alias `--utxo-snapshot`) imports it into
`<datadir>/dash/utxo_full_leveldb` at start and then runs on the full set
(strict connect from the snapshot's base; it never jumps and withholds on a
refusal). Without a matching pin the file is never loaded.

What the pin binds (`c2pool-utxo-snapshot/1`, parsed by
`core/coin/utxo_snapshot.hpp`):

| line | checked at import |
|---|---|
| `network`, `coin` | must be the node's (`mainnet`, `dash`) |
| `height`, `blockhash` | the file's base hash; the lane refuses to use the set until the header chain holds that hash at that height (at or above the 2563800 checkpoint) |
| `coins` | the file's coin count and the number of coins decoded |
| `muhash` | MuHash3072 over the decoded set (`gettxoutsetinfo muhash`) |
| `hash_serialized_2` | the legacy set hash (`dumptxoutset` `txoutset_hash`) |
| `parts`, `part i SIZE SHA256` | each part's size and sha256 |
| `url`, `sources`, `generated` | provenance (not checked) |
| `digest` | SHA-256 over every other line (same rule as the MN checkpoint) |

The 2564044 pin: dumped on VM210 (dashd 23.1.7, coinstatsindex) at
2026-10-30T18:06Z; its muhash was answered by two independent dashd at the
same height (VM210 coinstatsindex; the tertiary at its tip). The published
pin of a release needs a third witness (DESIGN §5.1).

To make a pin for a new snapshot:

```
c2pool-utxo --dump-utxo-snapshot-pin FILE --coin dash --network mainnet \
    --height H --url URL --sources "vm210:coinstatsindex ..." --inc
```

then compare its `muhash` with `gettxoutsetinfo muhash H` on at least two
independent dashd before committing it. A node can take a newer pin without a
release through `--embedded-utxo-snapshot-pin PINFILE` (same text, digest-gated).
