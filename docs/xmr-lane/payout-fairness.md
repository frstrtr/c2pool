# Payout Fairness in c2pool

This page gives the payout rules by active implementation, not by family
name. c2pool has these tracks, and each part of this page names the track it
is about:

- **V36 share chain**: the production line, the multi-coin pool code that
  c2pool runs.
- **v37 reference engine** (Roundabout / MRR): a reference/prototype engine
  behind CI, not a production node.
- **c2pool-v37-xmr** (Path B): the Monero node. It pays by Work Receipt
  Settlement (WRS), also called pay per receipt (PPR).

| | V36 share chain | v37 reference engine (Roundabout / MRR) | c2pool-v37-xmr (Path B) |
|---|---|---|---|
| **Status** | In production use on Litecoin (with DOGE merged mining) and Dash | Reference/prototype behind CI; it settles nothing on a live network | Experimental: can run a pool on Monero regtest, stagenet and testnet; on mainnet it runs only `--follow-only` |
| **Accounting unit** | Shares, by share weight from the share chain | Work Receipts | Work Receipts in the block's window |
| **Carry-over debt** | Not covered on this page | None in any v37 program: the earlier carry-over settlement is retired (§4) | None: no carried balance and no payout queue |
| **What a block pays** | The miners of the share-chain window, by share weight, at their own payout addresses in the coinbase | No live block (§4) | Its full reward, to the Work Receipts in its window |

## 1. c2pool-v37-xmr (Path B): what it guarantees and what it does not

What the code on `master` does:

- **One payout model.** Since the Path B flag day (PR #2010), the node has
  one payout model: Work Receipt Settlement.
- **No cross-block debt.** There is no carried balance and no payout queue.
  Each pool block's coinbase pays that block's full reward to the Work
  Receipts in its window.
- **An exact split.** The block reward is split over the window's payees in
  proportion to their weight, in integer arithmetic, with the rest handed
  out by largest remainder. The outputs sum to the reward exactly.
- **Fees stated at login.** Every stratum login reply states the node's
  give-author and node-owner fee percentages.
- **One pool, several nodes.** Several nodes can run one pool together.
- **Rule upgrades by miners' work.** Rule upgrades are voted by miners' work
  (PR #1962, wired at PR #2010). Every build today compiles only the first
  epoch, and the pool identity does not change with the rules.

What it does not do:

- **No mainnet pool.** Mainnet pool mode is disabled in code. On mainnet the
  node runs only `--follow-only`, and needs `--i-understand-mainnet` even for
  that. Mainnet pool mode stays off until the open items before mainnet
  close and an independent review and a multi-node stagenet soak pass.
- **Not in production.** The node is not in production anywhere.
- **Not released.** The release workflow does not build `c2pool-v37-xmr`.
- **Not yet proven.** The machine-checked proofs of the payout split are in
  progress (§2).

## 2. Verification status (Path B)

| Layer | On `master` today | What it checks | What it does not establish |
|---|---|---|---|
| Lean 4 model of the payout split | No. In progress; `proto/lean/` holds only the Dash coinbase work today (PR #2517) | Planned theorems: every paying block's outputs sum to exactly the block reward; a larger contribution never lowers that payee's output within the window; the order in which work arrives does not change the outputs; the arithmetic's integer widths and division by zero | Anything about the C++: it is a model |
| Machine proofs of those theorems | No. Planned: each proof to be re-checked by several independent proof kernels in an isolated gate | Proves the model | Anything about the C++: the proofs cover the model only |
| Differential fuzzing | No. Planned | Runs the model against the production C++ | A proof about the C++: the C++ is tied to the model by fuzzing, not by proof |
| Mainnet refusal gate and its test | Yes. The node runs the gate at start, before anything is constructed; the test `v37_xmr_mainnet_refusal_kat` runs in CI | On mainnet the node refuses to start without `--follow-only` and `--i-understand-mainnet`, and refuses every flag that would serve miners or run the pool. The test pins each refused input, the order of the refusals, and that no other flag lifts a refusal | Anything about the payout split: the gate keeps pool mode off mainnet |

## 3. Archive: the retired owed-ledger model (historical only)

The XMR lane's earlier payout model was an owed ledger. That model and its
rules (PRs #1697 / #1704, #1872, #1884, #1894, #1895) are retired on this
lane. This page (PR #1879) and [`comparison.md`](comparison.md) (PR #1901)
were first written for it. Owed queues, debt priority and balance recovery
over several blocks are not current XMR behaviour: `c2pool-v37-xmr` has no
owed ledger, no carried balance and no payout queue, and it refuses the old
path's flags at start.

## 4. The v37 reference engine (Roundabout / MRR)

- The v37 reference engine under `src/c2pool/v37/` is the Work Receipts
  engine on the Roundabout data structure (ring buffers, MRR and MMR), a
  reference/prototype engine behind CI, not a production node. It settles
  nothing on a live network, and its lanes run on simnet / loopback only.
- Its earlier settlement code (W4, PR #1486; W5, PR #1487) kept unpaid
  amounts from block to block. That payout is retired: since PR #2662 no v37
  program can be built with it, `c2pool-v37-btc` and `c2pool-v37-btc-dash`
  refuse every start except `--help`, and Path B is the only v37 payout mode.
  The code stays in the tree for its tests until it is deleted.
- Its settlement/lanes core is specified in TLA⁺ and model-checked with TLC:
  green over the bounded configurations checked in. That is a proof over a
  model, not evidence at scale.
