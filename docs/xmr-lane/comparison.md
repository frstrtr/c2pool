# Comparing c2pool Tracks and Alternatives

Compare one c2pool track at a time: each row and section below names the
track it is about.

## 1. The c2pool tracks

| | V36 share chain | v37 reference engine (Roundabout / MRR) | c2pool-v37-xmr (Path B) |
|---|---|---|---|
| **Where it runs** | In production use on Litecoin (with DOGE merged mining) and Dash. Bitcoin, DigiByte and Bitcoin Cash run live public nodes, which is not a production claim; BIP-110 is experimental | Behind CI only: its lanes run on simnet / loopback, and it settles nothing on a live network | Can run a pool on Monero regtest, stagenet and testnet. On mainnet it runs only `--follow-only`. Not built by the release workflow |
| **Rule upgrades** | Share-version switches. The V35 → V36 switch goes through the AutoRatchet, an automatic protocol-upgrade latch with an upgraded-hash-power gate. Litecoin's share version 3601 came by a flag day set in the release (2026-11-13 00:00:00 UTC), not through the AutoRatchet | Not covered on this page | Voted by miners' work: a node operator can set `--vote no`, and a miner can set `vote=<n>` as the password in a stock xmrig. Every build today compiles only the first epoch |
| **Primary trade-off or limit** | In production. On Litecoin, the known false-activation modes of the upgrade latch are guarded by regression tests; the redesign that closes the whole class has not landed | Specified in TLA⁺ and model-checked over bounded configurations, but not wired into a production node. Its earlier payout is retired; Path B is the only v37 payout mode. | No debt between blocks: each block pays its full reward to the Work Receipts in its own window. No mainnet pool mode |

## 2. Against other pools, one track at a time

Each comparison below states the c2pool track's status first and sets the
other pool next to that one track only.

### Pools whose accounting belongs to an operator, against the V36 share chain

**Status:** the V36 share chain is in production use on Litecoin and Dash.

- Ocean/DATUM and Stratum V2 job declaration are a different class: miners
  build their own templates, and Ocean pays in the coinbase, but the
  accounting belongs to an operator.
- On the V36 share chain the amounts come from share weight on the share
  chain (decentralized consensus), and each miner's payout address appears
  directly in the coinbase outputs.

### Classical P2Pool (the Python p2pool), against the V36 share chain

**Status:** the Python p2pool is no longer maintained. The V36 share chain is
in production use on Litecoin and Dash.

- Classical P2Pool (2011, later maintained in a fork) started the category:
  a linear share chain, a share-chain window, and payouts straight from the
  coinbase with no custody. Every block pays the whole window, which fills
  blocks with dust outputs.
- c2pool is a C++ reimplementation of P2Pool that targets the V36 share
  format. V36 is the final share format shared between the Python codebase
  and c2pool. Since 2026-11-13 00:00:00 UTC the Litecoin share chain runs
  share version 3601, and Python p2pool nodes are not on it.

### Monero P2Pool, against c2pool-v37-xmr (Path B)

**Status:** Monero P2Pool runs in production. `c2pool-v37-xmr` is
experimental: it can run a pool on Monero regtest, stagenet and testnet, and
on mainnet it runs only `--follow-only`.

- Monero P2Pool pays in the coinbase, non-custodial. Its window is capped by
  Monero's difficulty, and its payouts use fixed-point math. RandomX keeps
  mining on CPUs, and Monero's dynamic block size lets the coinbase pay every
  miner in the window in every block.
- `c2pool-v37-xmr` has one payout model, Work Receipt Settlement: each pool
  block's coinbase pays that block's full reward to the Work Receipts in its
  window, with no carried balance and no payout queue. The split is in
  integer arithmetic, and the outputs sum to the block reward exactly.
  Several nodes can run one pool together.

## Archive

The earlier version of this page (PR #1901) was written for the XMR lane's
retired owed-ledger model; see [`payout-fairness.md`](payout-fairness.md) §3.
