/-
Reference model of the Dash coinbase value (closed part; owned by the operator;
proof writers do not edit it).

What it covers, each definition naming the C++ it mirrors (c2pool, paths under
src/impl/dash/) and, where one exists, the Dash Core v24.0.0 function:

* the block subsidy, the treasury (superblock) part and its per-cycle budget;
* the masternode share, the platform (credit pool) share and the masternode
  payee outputs (operator share, owner payout list, shared-collateral split);
* the value lines of the embedded block template;
* the pool's v36 output split, in both builders that use it (the stratum
  coinbase and the share's generation transaction);
* the credit-pool balance step;
* (v24) the payee a masternode state yields (owner payout list by state
  version, collateral shares), and the strict-multiplicity payee match a
  block's coinbase is checked with.

Amounts are exact integers (`Nat` for the C++ unsigned types, `Int` for the
signed `CAmount`). The model does not wrap; the C++ widths are the subject of
separate statements in Challenge.lean. Scripts are byte lists, compared
lexicographically as `std::vector<unsigned char>` is.

Core-only Lean 4 (no Mathlib).
-/

namespace Dash.Coinbase

/-! ## Scripts -/

/-- A script: its bytes, each in `[0, 256)`. -/
abbrev Script := List Nat

/-- `std::vector<unsigned char>`'s `operator<`: lexicographic, a proper prefix
is smaller. -/
def scriptLt : Script → Script → Bool
  | [], [] => false
  | [], _ :: _ => true
  | _ :: _, [] => false
  | a :: as, b :: bs => a < b || (a == b && scriptLt as bs)

/-- The single-byte script `OP_RETURN`. -/
def opReturnScript : Script := [0x6a]

/-! ## Subsidy, treasury and the masternode / platform shares -/

def COIN : Nat := 100000000
def halvingInterval : Nat := 210240
/-- `MAX_MONEY` (Dash Core `amount.h`). -/
def maxMoney : Nat := 21000000 * COIN

/-- `k` rounds of the yearly decline `s := s - s / 14`. -/
def reduceSubsidy : Nat → Nat → Nat
  | s, 0 => s
  | s, Nat.succ k => reduceSubsidy (s - s / 14) k

/-- The subsidy before the treasury part at block height `height`: 5 COIN
reduced once per completed 210,240-block interval up to `height - 1`.
`coin/subsidy.hpp` `compute_dash_block_reward_post_v20` (the loop); Dash Core
`GetBlockSubsidyHelper` with the fixed base of the V20 era. -/
def nSubsidy (height : Nat) : Nat :=
  reduceSubsidy (5 * COIN) ((height - 1) / halvingInterval)

/-- The treasury part, `nSubsidy / 5`. -/
def superblockPart (height : Nat) : Nat := nSubsidy height / 5

/-- The block reward without fees: `nSubsidy - nSubsidy / 5`.
`compute_dash_block_reward_post_v20`. -/
def blockReward (height : Nat) : Nat := nSubsidy height - superblockPart height

/-- The masternode share of a block value: `blockValue * 3 / 4`.
`compute_dash_mn_payment_post_v20`; Dash Core `GetMasternodePayment`, EvoReward
era. -/
def mnShare (blockValue : Nat) : Nat := blockValue * 3 / 4

/-- The platform share: 37.5% of the masternode share of the subsidy, two
floors in this order; zero below the MN_RR height.
`compute_dash_platform_reward_post_v20_mn_rr`; Dash Core `PlatformShare`. -/
def platformReward (height mnrrHeight : Nat) : Nat :=
  if height < mnrrHeight then 0 else mnShare (blockReward height) * 375 / 1000

/-- The treasury budget of the superblock at `height`: the treasury part times
the cycle length (a zero cycle counts as one). `coin/superblock.hpp`
`superblock_budget`; Dash Core `CSuperblock::GetPaymentsLimit`. -/
def superblockBudget (height cycle : Nat) : Nat :=
  superblockPart height * (if cycle = 0 then 1 else cycle)

/-! ## Masternode payee outputs -/

/-- `x` read as `uint64_t` (two's complement, modulo 2^64). -/
def u64 (x : Int) : Nat := (x % (2 ^ 64 : Int)).toNat

/-- `n` read as `int64_t` (its low 64 bits, two's complement). -/
def i64 (n : Nat) : Int :=
  let m : Nat := n % 2 ^ 64
  if m < 2 ^ 63 then (m : Int) else (m : Int) - 2 ^ 64

/-- `floor(total * weight / weightTotal)` through a 128-bit unsigned
intermediate, low 64 bits returned as `int64_t`.
`coin/vendor/masternode_payments.hpp` `ProRataFloor`; Dash Core `ProRataFloor`
(`arith_uint256`). -/
def proRataFloor (total weight weightTotal : Int) : Int :=
  i64 (u64 total * u64 weight / u64 weightTotal)

/-- Every entry but the last gets its pro-rata floor; the last gets the rest. -/
def splitSharesGo (total weightTotal : Int) : List Int → Int → List Int
  | [], _ => []
  | [_], paid => [total - paid]
  | a :: rest, paid =>
    let p := proRataFloor total a weightTotal
    p :: splitSharesGo total weightTotal rest (paid + p)

/-- `SplitAmountByShares` (masternode_payments.hpp; Dash Core
`providertx_util.cpp`): split `total` by the share amounts. -/
def splitAmountByShares (total : Int) (amounts : List Int) : List Int :=
  splitSharesGo total amounts.sum amounts 0

/-- One entry of an owner payout list: a script and its part in basis points
of 10000 (`MasternodePayoutShare`). -/
structure OwnerPayout where
  script : Script
  reward : Nat
deriving Repr, DecidableEq

/-- One collateral share of a shared masternode (`CCollateralShare`). -/
structure CollShare where
  amount : Int
  refund : Script
  reward : Script
deriving Repr, DecidableEq

/-- `CCollateralShare::RewardScript`: the reward script, or the refund script
when no reward script is set. -/
def CollShare.payScript (c : CollShare) : Script :=
  if c.reward.isEmpty then c.refund else c.reward

/-- The scheduled payee as `GetBlockTxOuts` reads it (`DmnPayee`). A non-empty
share list marks a shared masternode. -/
structure Payee where
  operatorReward : Nat
  operatorScript : Script
  shares : List CollShare
  owners : List OwnerPayout
deriving Repr, DecidableEq

/-- Owner payouts: every entry but the last gets
`trunc(R * reward / 10000)`; the last gets the rest. -/
def ownerSplitGo (R : Int) : List OwnerPayout → Int → List (Script × Int)
  | [], _ => []
  | [o], paid => [(o.script, R - paid)]
  | o :: rest, paid =>
    let a := Int.tdiv (R * (o.reward : Int)) 10000
    (o.script, a) :: ownerSplitGo R rest (paid + a)

/-- The operator's cut: `trunc(R * operatorReward / 10000)` when an operator
reward and an operator script are both set, else 0. -/
def operatorCut (p : Payee) (R : Int) : Int :=
  if p.operatorReward != 0 && !p.operatorScript.isEmpty then
    Int.tdiv (R * (p.operatorReward : Int)) 10000
  else 0

/-- The masternode payment outputs, in order: the platform burn (`OP_RETURN`)
in the EvoReward era, then the owner outputs (shared split or payout list,
each only when positive), then the operator output when positive. With no
payee, the burn alone. `GetBlockTxOutsForPayee` (masternode_payments.hpp);
Dash Core `CMNPaymentsProcessor::GetBlockTxOuts` from the payee on. -/
def mnOutputs (mnReward platform : Int) (evoEra : Bool) (payee : Option Payee) :
    List (Script × Int) :=
  let r0 := if evoEra then mnReward - platform else mnReward
  let burn : List (Script × Int) := if evoEra then [(opReturnScript, platform)] else []
  match payee with
  | none => burn
  | some p =>
    let op := operatorCut p r0
    let r := r0 - op
    let owner : List (Script × Int) :=
      if p.shares.isEmpty then
        (ownerSplitGo r p.owners 0).filter (fun o => decide (0 < o.2))
      else
        ((p.shares.map CollShare.payScript).zip
          (splitAmountByShares r (p.shares.map (·.amount)))).filter (fun o => decide (0 < o.2))
    burn ++ owner ++ (if 0 < op then [(p.operatorScript, op)] else [])

/-- The arithmetic conditions of `v24_rules.hpp` `payout_list_refusal`: 1 to 8
entries, each reward in [100, 10000], rewards summing to exactly 10000. A
superset of the C++ rule (script validity, duplicates and key reuse are not
modelled). -/
def OwnersValid (os : List OwnerPayout) : Prop :=
  os ≠ [] ∧ os.length ≤ 8 ∧ (∀ o ∈ os, 100 ≤ o.reward ∧ o.reward ≤ 10000) ∧
    (os.map (·.reward)).sum = 10000

/-- 2 to 8 shares, each amount in [100 COIN, maxMoney]. A superset of
`share_amounts_refusal` (which also needs each amount at most, and the sum
equal to, the required collateral). -/
def SharesValid (ss : List CollShare) : Prop :=
  2 ≤ ss.length ∧ ss.length ≤ 8 ∧
    ∀ s ∈ ss, (100 * COIN : Int) ≤ s.amount ∧ s.amount ≤ (maxMoney : Int)

/-- A payee record that registration admits: operator reward at most 10000, and
either a valid payout list (unshared) or valid collateral shares (shared). -/
def PayeeValid (p : Payee) : Prop :=
  p.operatorReward ≤ 10000 ∧
    (p.shares = [] → OwnersValid p.owners) ∧ (p.shares ≠ [] → SharesValid p.shares)

/-! ## Treasury schedule acceptance -/

/-- The budget check a winning treasury schedule must pass before it is paid
(`coin/superblock.hpp` `resolve_superblock_payments`, :128-140): non-empty,
every amount positive and every script non-empty, a positive budget, and a
total within the budget. -/
def superblockAccepted (sched : List (Script × Nat)) (budget : Nat) : Bool :=
  !sched.isEmpty && sched.all (fun p => decide (0 < p.2) && !p.1.isEmpty) &&
    decide (0 < budget) && decide ((sched.map (·.2)).sum ≤ budget)

/-! ## The block template's value lines -/

/-- The inputs of one block template's value. -/
structure BlockIn where
  height : Nat
  fees : Nat
  mnrrHeight : Nat
  payee : Option Payee
  /-- The treasury schedule, empty except at a triggered superblock height. -/
  superblock : List (Script × Nat)

/-- `block_value = reward + total_fees` (`coin/embedded_gbt.hpp:1335`). -/
def blockValue (b : BlockIn) : Nat := blockReward b.height + b.fees

def platformOf (b : BlockIn) : Nat := platformReward b.height b.mnrrHeight

/-- `mn_payment = mnShare(block_value) - platform_reward` (embedded_gbt.hpp:1338). -/
def mnPayment (b : BlockIn) : Int := (mnShare (blockValue b) : Int) - platformOf b

/-- The coinbase value: the block value plus the treasury total
(embedded_gbt.hpp:1340, :1598). -/
def coinbaseValue (b : BlockIn) : Nat :=
  blockValue b + (b.superblock.map (·.2)).sum

/-- The packed payments, in order: the masternode outputs with a positive value
(embedded_gbt.hpp:1546-1562, with `masternodeReward = mn_payment + platform` and
the EvoReward era exactly when the platform share is positive), then the
treasury schedule (:1574-1596). -/
def packedPayments (b : BlockIn) : List (Script × Nat) :=
  let outs := mnOutputs (mnPayment b + platformOf b) (platformOf b)
    (decide (0 < platformOf b)) b.payee
  ((outs.filter (fun o => decide (0 < o.2))).map (fun o => (o.1, o.2.toNat))) ++ b.superblock

/-! ## The pool's v36 split -/

/-- A weight map: entries in strictly increasing script order (`std::map`). -/
abbrev WMap := List (Script × Nat)

/-- Add `e` into a weight map, keeping it ordered; an existing key accumulates
(`weights[script] += w`). -/
def insertAdd (e : Script × Nat) : WMap → WMap
  | [] => [e]
  | x :: xs =>
    if scriptLt e.1 x.1 then e :: x :: xs
    else if e.1 == x.1 then (x.1, x.2 + e.2) :: xs
    else x :: insertAdd e xs

/-- The weight map accumulated from a list of (script, weight) contributions. -/
def accum (l : List (Script × Nat)) : WMap := l.foldr insertAdd []

/-- The pool's v36 per-script amount: `floor(weight * workerPayout / total)`.
`payout_muldiv.hpp` `v36_worker_amount`. -/
def v36WorkerAmount (w wp T : Nat) : Nat := w * wp / T

/-- The entry with the largest amount, ties to the larger script (the scan of
`compute_v36_amounts`, in map order). -/
def largestGo : Option (Script × Nat) → List (Script × Nat) → Option (Script × Nat)
  | best, [] => best
  | none, e :: rest => largestGo (some e) rest
  | some b, e :: rest =>
    largestGo (if b.2 < e.2 || (e.2 == b.2 && scriptLt b.1 e.1) then some e else some b) rest

/-- The result of the v36 amounts rule. -/
structure V36Split where
  /-- Non-donation outputs: script order, every amount positive. -/
  miners : List (Script × Nat)
  /-- The single donation output's value. -/
  donation : Nat
deriving Repr, DecidableEq

/-- The v36 amounts rule (`pplns_v36.hpp` `compute_v36_amounts`):
* each script gets `floor(w * wp / T)`, kept when positive (none when `T = 0`);
* the remainder `wp - sum` goes to the donation;
* when that remainder is zero and `wp > 0`, one unit moves from the largest
  non-donation amount (ties: larger script) to the donation;
* an amount keyed on the donation script itself joins the donation output;
* amounts reduced to zero are dropped. -/
def v36Amounts (weights : WMap) (T wp : Nat) (don : Script) : V36Split :=
  let amts : List (Script × Nat) :=
    if T = 0 then []
    else (weights.map (fun e => (e.1, v36WorkerAmount e.2 wp T))).filter (fun e => decide (0 < e.2))
  let rem := wp - (amts.map (·.2)).sum
  let moved : List (Script × Nat) × Nat :=
    if rem < 1 ∧ 0 < wp then
      match largestGo none (amts.filter (fun e => e.1 != don)) with
      | some (s, a) =>
        if 1 ≤ a then (amts.map (fun e => if e.1 == s then (e.1, e.2 - 1) else e), rem + 1)
        else (amts, rem)
      | none => (amts, rem)
    else (amts, rem)
  let amts := moved.1
  let rem := moved.2
  let donKeyed := ((amts.find? (fun e => e.1 == don)).map (·.2)).getD 0
  { miners := amts.filter (fun e => e.1 != don && decide (0 < e.2))
    donation := rem + donKeyed }

/-- Payments the coinbase emits: positive amounts only, template order. Each
payment is taken as its decoded script; the decoding of the template's payee
string is outside the model. -/
def emitted (pays : List (Script × Nat)) : List (Script × Nat) :=
  pays.filter (fun p => p.2 != 0)

/-- The stratum coinbase's outputs, v36 arm (`coinbase_builder.hpp`
`compute_dash_payouts`): miners in script order, then the payments, then the
donation. The payment total is an unchecked 64-bit sum; the worker payout is
`subsidy - total`, or 0 when the payments exceed the subsidy. -/
def stratumOutputs (subsidy : Nat) (pays : List (Script × Nat)) (weights : WMap) (T : Nat)
    (don : Script) : List (Script × Nat) :=
  let pt := emitted pays
  let total := (pt.map (·.2)).sum % 2 ^ 64
  let a := v36Amounts weights T (subsidy - total) don
  a.miners ++ pt ++ [(don, a.donation)]

/-- The share's generation-transaction outputs before the commitment output
(`share_check.hpp` `build_v36_gentx` with `v36_payments_tx`): the same layout;
a payment total that would exceed 64 bits is refused (`none`). -/
def gentxOutputs (subsidy : Nat) (pays : List (Script × Nat)) (weights : WMap) (T : Nat)
    (don : Script) : Option (List (Script × Nat)) :=
  let pt := emitted pays
  let total := (pt.map (·.2)).sum
  if 2 ^ 64 ≤ total then none
  else
    let a := v36Amounts weights T (subsidy - total) don
    some (a.miners ++ pt ++ [(don, a.donation)])

/-! ## Helpers used by the statements -/

/-- The amounts of a list of outputs, summed. -/
def total {α : Type} (l : List (α × Nat)) : Nat := (l.map (·.2)).sum

/-- The amounts of a list of signed outputs, summed. -/
def totalI {α : Type} (l : List (α × Int)) : Int := (l.map (·.2)).sum

/-- A weight map's keys are distinct. -/
def KeysDistinct (w : WMap) : Prop := (w.map (·.1)).Nodup

/-- The amount a split pays to `s` (0 when none). -/
def amountOf (a : V36Split) (s : Script) : Nat :=
  ((a.miners.find? (fun e => e.1 == s)).map (·.2)).getD 0

/-! ## Credit pool -/

/-- The credit-pool balance committed for a block: the previous balance, plus
the platform share, plus the asset locks in the block, minus the asset
unlocks' gross amount (embedded_gbt.hpp:1666-1669; Dash Core
`CCreditPoolDiff::GetTotalLocked`). -/
def creditPoolNext (prev : Int) (platform : Nat) (locks : List Nat) (unlocks : Nat) : Int :=
  prev + platform + (locks.sum : Int) - unlocks

/-! ## v24: the payee of a masternode state, and the payee match -/

/-- One coinbase output as `CTxOut::operator==` compares it: the script and the
value (masternode_payments.hpp `CTxOut`). -/
abbrev TxOut := Script × Int

/-- The first output equal to `x` removed, or none when there is none. -/
def removeFirstOpt (x : TxOut) : List TxOut → Option (List TxOut)
  | [] => none
  | y :: ys => if y = x then some ys else (removeFirstOpt x ys).map (y :: ·)

/-- The loose match: the first expected output (counted from `i`) equal to no
actual output. -/
def findLooseGo (actual : List TxOut) : List TxOut → Nat → Option Nat
  | [], _ => none
  | e :: es, i => if e ∈ actual then findLooseGo actual es (i + 1) else some i

/-- The strict match: each expected output, in order, consumes the first
not-yet-consumed equal actual output; the first expected output (counted from
`i`) left without one. -/
def findStrictGo : List TxOut → List TxOut → Nat → Option Nat
  | [], _, _ => none
  | e :: es, act, i =>
    match removeFirstOpt e act with
    | none => some i
    | some act' => findStrictGo es act' (i + 1)

/-- `FindUnmatchedMasternodePayment(expected, actual, strict_multiplicity)`
(masternode_payments.hpp:220-247; Dash Core payments.cpp:24-52): the index of
the first expected output the coinbase does not pay, or none (C++ `-1`). -/
def findUnmatched (strict : Bool) (expected actual : List TxOut) : Option Nat :=
  if strict then findStrictGo expected actual 0 else findLooseGo actual expected 0

/-- The v24 extension of a masternode state the payee reads (`MnStateV24Ext`,
v24_state.hpp: `payouts`, `shares`; a v1/v2 state decodes with both empty). -/
structure V24Ext where
  payouts : List OwnerPayout
  shares : List CollShare
deriving Repr, DecidableEq

/-- The masternode state fields `dmn_payee_of` reads (`MNState`,
`ReplayMNState`). -/
structure MnState where
  nVersion : Nat
  scriptPayout : Script
  operatorReward : Nat
  operatorScript : Script
  v24 : V24Ext
deriving Repr, DecidableEq

/-- `ProTxVersion::EXT_ADDR` (providertx.hpp:93). -/
def extAddrVersion : Nat := 3

/-- `GetOwnerPayouts` (masternode_payments.hpp:64-68; Dash Core providertx.h
:93-97): the payout list from the EXT_ADDR version on, else the payout script
as a one-entry list with the whole reward (`LegacyPayoutAsList`, MAX_REWARD
10000). -/
def ownerPayoutsOf (st : MnState) : List OwnerPayout :=
  if extAddrVersion ≤ st.nVersion then st.v24.payouts else [⟨st.scriptPayout, 10000⟩]

/-- `dmn_payee_of` (masternode_payments.hpp:147-160): the payee
`GetBlockTxOutsForPayee` reads, from a masternode state. -/
def dmnPayeeOf (st : MnState) : Payee :=
  { operatorReward := st.operatorReward, operatorScript := st.operatorScript,
    shares := st.v24.shares, owners := ownerPayoutsOf st }

/-- A state the v24 rules admit (the arithmetic part): operator reward at most
10000; a v1/v2 state carries no shares; an unshared EXT_ADDR state a valid
payout list (`payout_list_refusal`); a shared one valid collateral shares
(`share_amounts_refusal`, v24_rules.hpp). -/
def StateValid (st : MnState) : Prop :=
  st.operatorReward ≤ 10000 ∧
    (st.nVersion < extAddrVersion → st.v24.shares = []) ∧
    (extAddrVersion ≤ st.nVersion → st.v24.shares = [] → OwnersValid st.v24.payouts) ∧
    (st.v24.shares ≠ [] → SharesValid st.v24.shares)

end Dash.Coinbase
