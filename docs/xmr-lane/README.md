# v37 XMR / RandomX lane — design notes (Family B, Track X)

Design and provenance notes for the Monero/RandomX settlement lane
(`src/impl/xmr/`). This is a **fenced Phase-2 design track**: GO as a track,
NO-GO for inserting Track-X code into the A2 W0–W6 cascade until W2–W5 run on a
Bitcoin-family lane and Monero pins FCMP++/CARROT timing. See the scoping note
(design of record) `v37-monero-randomx-lane-scoping.md`.

## Licensing & provenance (read first)

- [`LICENSING.md`](LICENSING.md) — the AGPLv3 §13 / GPLv3 §13 combined-work
  rationale (AGPL-3.0 whole; BSD-3 islands; GPL-3.0-only p2pool-plumbing islands).
- [`PROVENANCE.md`](PROVENANCE.md) — the authoritative per-file port plan: what
  is vendored/adapted from which upstream at which pinned commit, and what is
  **not** taken from p2pool (the whole pool model). Machine-readable table:
  `src/impl/xmr/xmr_provenance.hpp`. Aggregated attribution: repo-root `NOTICE`;
  full upstream texts: `third_party/licenses/`.
- [`header-templates/`](header-templates/) — the three headers a porter pastes
  (bsd-ported / gpl-ported / agpl-fresh).

## Per-track design notes

| WBS | Note | Surface |
|---|---|---|
| X1 | [`x1-monero-primitives.md`](x1-monero-primitives.md) | varint/blob, Keccak midstate, ed25519 derivation, tree_hash, check_hash, seed-height, PoW select |
| — | [`x-randomx-vendor.md`](x-randomx-vendor.md) | RandomX light-mode verifier, two-cache epoch handling, KAT vectors, consensus pin |
| X2 | [`x2-monerod-adapter.md`](x2-monerod-adapter.md) | monerod RPC + ZMQ → mainchain index, backlog, reorg/orphan events |
| X3 | [`x3-descriptor-kinds.md`](x3-descriptor-kinds.md) | `XMR_STD`/`XMR_SUB` PayoutDescriptor kinds + torsion rule (canon tap) |
| X4 | [`family-b-receipt-envelope-addendum.md`](family-b-receipt-envelope-addendum.md) | Family-B receipt envelope + inverted `keyed_heavy` admission order |
| — | [`x-template-builder.md`](x-template-builder.md) | whole-block template builder (p2pool plumbing, pool model excised) |
| X5 | [`x5-stratum.md`](x5-stratum.md) | CryptoNote / XMRig stratum dialect |
| X7 | [`x7-w3-wire.md`](x7-w3-wire.md) | W3 carrier/receipt wire type + RandomX DoS budget |
| X0 | `src/impl/xmr/test/X0-PROVENANCE.md` | feasibility KATs (hashing-blob / block-id / tx-hash triple, Keccak-midstate opening) on real mainnet blocks |
| — | [`payout-fairness.md`](payout-fairness.md) | payout rules by track (the V36 share chain, the v37 reference engine, c2pool-v37-xmr Path B): status, accounting unit and what a block pays; what Path B guarantees and does not; Path B's verification status (Lean model, machine proofs, differential fuzzing, the mainnet refusal gate); an archive section on the retired owed-ledger model |
| RV | [`review-criticals.md`](review-criticals.md) | (the old payout path) the external payout review ([gist](https://gist.github.com/SChernykh/636eca0b73181277ea85401b6b1e24ba)) finding by finding against the recomputed coinbase: what is closed natively, what the threshold design closes, what stays open |
| RUN | [`RUN-A-NODE.md`](RUN-A-NODE.md) | run a Path B node: build, the pinned snapshot, join a pool, follow-only, solo, mainnet (follow-only) |
| PF | [`performance.md`](performance.md) | per-block cost: measured primitives, ledger scaling, the output-mapping and derivation-cache fixes, next steps |
| CMP | [`comparison.md`](comparison.md) | the c2pool tracks side by side (where each runs, rule upgrades, trade-off or limit), then each outside pool next to its matching track only: operator-run pools and classical P2Pool next to the V36 share chain, Monero P2Pool next to c2pool-v37-xmr (Path B) |

## Open questions carried (route to operator / integrator)

The consolidated OQ-X1..X10 list is in the scoping note §7. Each design note
carries its own subset (descriptor width OQ-X7; residual-sink identity OQ-X8;
`k_live` OQ-X9; commitment placement OQ-X4; byte budget/seed-ref OQ-X2;
consensus-vs-relay split OQ-X3; licensing/host-sizing OQ-X6; CARROT timing
OQ-X10). None is resolved by this FOUNDATION PR; it reserves the surface.
