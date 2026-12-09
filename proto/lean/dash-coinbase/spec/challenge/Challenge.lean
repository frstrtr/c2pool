/-
The statements to be proved about the Dash coinbase value model (closed part;
owned by the operator; proof writers do not edit it). Every proof is `sorry`
here; the proofs live in spec/solution/.

Numbering follows the mapping's list (1-14; 9 is optional). The model is in
DashSpec/Model.lean. That the model equals the C++ is not a statement here: it
rests on the differential fuzzer (DashSpec/Oracle.lean).
-/
import DashSpec.Model
import Mutants

namespace Dash.Coinbase

/-! ### 1. Subsidy -/

/-- The block reward and the treasury part add up to the subsidy. -/
theorem subsidy_split (h : Nat) : blockReward h + superblockPart h = nSubsidy h := by
  sorry

/-- The subsidy never exceeds 5 COIN and the block reward never exceeds 4 COIN. -/
theorem subsidy_le (h : Nat) : nSubsidy h ≤ 5 * COIN ∧ blockReward h ≤ 4 * COIN := by
  sorry

/-- The block reward does not increase with height. -/
theorem blockReward_antitone {h h' : Nat} (hh : h ≤ h') : blockReward h' ≤ blockReward h := by
  sorry

/-! ### 2. Platform share -/

/-- The platform share never exceeds the masternode share, so the masternode
payment after the burn is never negative. -/
theorem platform_le_mnShare (h mnrr fees : Nat) :
    platformReward h mnrr ≤ mnShare (blockReward h + fees) := by
  sorry

/-! ### 3. Masternode outputs conserve -/

/-- For an admitted payee and `0 <= platform <= mnReward <= MAX_MONEY`, no
masternode output is negative and the outputs add up to exactly `mnReward`
(the burn included in the EvoReward era). -/
theorem mnOutputs_conserve (mnReward platform : Int) (evo : Bool) (p : Payee)
    (hp : PayeeValid p) (h0 : 0 ≤ platform) (h1 : platform ≤ mnReward)
    (h2 : mnReward ≤ (maxMoney : Int)) :
    (∀ o ∈ mnOutputs mnReward platform evo (some p), 0 ≤ o.2) ∧
      totalI (mnOutputs mnReward platform evo (some p)) = mnReward := by
  sorry

/-! ### 4. Owner and shared splits -/

/-- A shared masternode's split always adds up to the amount split. -/
theorem splitAmountByShares_sum (t : Int) (amounts : List Int) (hne : amounts ≠ []) :
    (splitAmountByShares t amounts).sum = t := by
  sorry

/-- An owner payout list's split always adds up to the amount split. -/
theorem ownerSplit_sum (R : Int) (os : List OwnerPayout) (hne : os ≠ []) :
    totalI (ownerSplitGo R os 0) = R := by
  sorry

/-- For a valid payout list and `R >= 0`, the last owner receives at least its
own truncated share and less than that plus the number of entries. -/
theorem ownerSplit_last (R : Int) (os : List OwnerPayout) (hR : 0 ≤ R)
    (hv : OwnersValid os) (last : OwnerPayout) (hl : os.getLast? = some last)
    (a : Int) (ha : (ownerSplitGo R os 0).getLast? = some (last.script, a)) :
    Int.tdiv (R * (last.reward : Int)) 10000 ≤ a ∧
      a < Int.tdiv (R * (last.reward : Int)) 10000 + os.length := by
  sorry

/-! ### 5. Treasury -/

/-- An accepted treasury schedule pays only positive amounts and stays within
the superblock budget, so the coinbase value stays within the block reward,
the fees and that budget. -/
theorem superblock_within_budget (b : BlockIn) (cycle : Nat)
    (hacc : superblockAccepted b.superblock (superblockBudget b.height cycle) = true) :
    (∀ e ∈ b.superblock, 0 < e.2) ∧
      coinbaseValue b ≤ blockReward b.height + b.fees + superblockBudget b.height cycle := by
  sorry

/-! ### 6. Block value -/

/-- The coinbase value is the block reward plus the fees plus the treasury
total. -/
theorem coinbaseValue_eq (b : BlockIn) :
    coinbaseValue b = blockReward b.height + b.fees + total b.superblock := by
  sorry

/-- The served coinbase pays exactly its value: the pool outputs, the packed
payments and the donation add up to `coinbaseValue`. Hypotheses: an admitted
payee, fees at most 2^49 - 4 COIN, a coinbase value below 2^64, and a weight
map with distinct keys whose weights total at most `T`. -/
theorem block_conserves (b : BlockIn) (w : WMap) (T : Nat) (don : Script)
    (hp : ∀ p, b.payee = some p → PayeeValid p)
    (hfees : b.fees ≤ 2 ^ 49 - 4 * COIN)
    (hcv : coinbaseValue b < 2 ^ 64)
    (hk : KeysDistinct w) (hw : total w ≤ T) :
    total (stratumOutputs (coinbaseValue b) (packedPayments b) w T don) = coinbaseValue b := by
  sorry

/-! ### 7. Pool split conserves -/

/-- The miners' amounts and the donation add up to the worker payout. -/
theorem v36_conserves (w : WMap) (T wp : Nat) (don : Script)
    (hk : KeysDistinct w) (hw : total w ≤ T) :
    total (v36Amounts w T wp don).miners + (v36Amounts w T wp don).donation = wp := by
  sorry

/-! ### 8. Pool rounding -/

/-- Every miner amount is its floor share, or one less. -/
theorem v36_amount_bounds (w : WMap) (T wp : Nat) (don : Script) (hk : KeysDistinct w)
    (s : Script) (a : Nat) (hm : (s, a) ∈ (v36Amounts w T wp don).miners) :
    ∃ x, (s, x) ∈ w ∧ (a = v36WorkerAmount x wp T ∨ a + 1 = v36WorkerAmount x wp T) := by
  sorry

/-- With a positive worker payout, the donation output carries at least one
unit. -/
theorem v36_donation_pos (w : WMap) (T wp : Nat) (don : Script)
    (hk : KeysDistinct w) (hw : total w ≤ T) (hwp : 0 < wp) :
    1 ≤ (v36Amounts w T wp don).donation := by
  sorry

/-- The floor shares fall short of the exact shares by less than one unit per
entry: `F * T <= wp * W < (F + n) * T`, with `F` the sum of floor shares, `W`
the sum of weights and `n` the number of entries. -/
theorem v36_floor_deficit (w : WMap) (T wp : Nat) (hT : 0 < T) (hne : w ≠ []) :
    (w.map (fun e => v36WorkerAmount e.2 wp T)).sum * T ≤ wp * total w ∧
      wp * total w < ((w.map (fun e => v36WorkerAmount e.2 wp T)).sum + w.length) * T := by
  sorry

/-! ### 9. Pool monotonicity (optional) -/

/-- Raise one miner's weight, every other weight and `T` unchanged: its amount
does not go down. -/
theorem v36_mono (w₁ w₂ : WMap) (T wp : Nat) (don s : Script)
    (hk : KeysDistinct w₁) (hkeys : w₁.map (·.1) = w₂.map (·.1))
    (hsame : ∀ e₁ e₂, (e₁, e₂) ∈ w₁.zip w₂ → e₁.1 ≠ s → e₁.2 = e₂.2)
    (hup : ∀ e₁ e₂, (e₁, e₂) ∈ w₁.zip w₂ → e₁.1 = s → e₁.2 ≤ e₂.2)
    (hw : total w₂ ≤ T) (hs : s ≠ don) :
    amountOf (v36Amounts w₁ T wp don) s ≤ amountOf (v36Amounts w₂ T wp don) s := by
  sorry

/-! ### 10. Credit pool -/

/-- With no asset lock or unlock in the block, the committed credit-pool
balance moves by exactly the platform share. -/
theorem creditPool_platform_only (prev : Int) (h mnrr : Nat) :
    creditPoolNext prev (platformReward h mnrr) [] 0 = prev + platformReward h mnrr := by
  sorry

/-! ### 11. Widths -/

/-- The subsidy and block reward fit `int64_t`. -/
theorem widths_subsidy (h : Nat) : nSubsidy h < 2 ^ 63 ∧ blockReward h < 2 ^ 63 := by
  sorry

/-- With fees at most 2^49 - 4 COIN, `block_value * 3` and the masternode share
times any basis-point rate up to 10000 fit `int64_t`. -/
theorem widths_mn (h fees r : Nat) (hf : fees ≤ 2 ^ 49 - 4 * COIN) (hr : r ≤ 10000) :
    (blockReward h + fees) * 3 < 2 ^ 63 ∧ mnShare (blockReward h + fees) * r < 2 ^ 63 := by
  sorry

/-- `ProRataFloor` on in-range operands: the product fits 128 bits and the
64-bit read of the quotient is the exact floor. -/
theorem widths_proRata (t x wt : Int) (ht0 : 0 ≤ t) (ht : t ≤ (maxMoney : Int))
    (hx0 : 0 ≤ x) (hx : x ≤ wt) (hwt : 0 < wt) (hwt' : wt < 2 ^ 63) :
    u64 t * u64 x < 2 ^ 128 ∧ proRataFloor t x wt = t * x / wt := by
  sorry

/-- `v36_worker_amount` on in-range operands: the product fits 512 bits and the
quotient fits 64 bits (the overflow refusal is never taken). -/
theorem widths_v36 (x T wp : Nat) (hx : x < 2 ^ 288) (hwp : wp < 2 ^ 64) (hxT : x ≤ T)
    (hT : 0 < T) :
    x * wp < 2 ^ 512 ∧ v36WorkerAmount x wp T < 2 ^ 64 := by
  sorry

/-! ### 12. No division by zero -/

/-- Valid collateral shares have a positive total, so the shared split never
divides by zero. -/
theorem shares_total_pos (ss : List CollShare) (hv : SharesValid ss) :
    0 < (ss.map (·.amount)).sum := by
  sorry

/-- With a zero total weight the split divides nothing: no miner output, and the
whole worker payout goes to the donation. -/
theorem v36_zero_total (w : WMap) (wp : Nat) (don : Script) :
    (v36Amounts w 0 wp don).miners = [] ∧ (v36Amounts w 0 wp don).donation = wp := by
  sorry

/-! ### 13. Determinism -/

/-- The weight map does not depend on the order the contributions arrive in. -/
theorem accum_perm {l₁ l₂ : List (Script × Nat)} (h : l₁.Perm l₂) : accum l₁ = accum l₂ := by
  sorry

/-! ### 14. Builder agreement -/

/-- The share's generation transaction and the stratum coinbase emit the same
outputs whenever the emitted payments total less than 2^64. -/
theorem builders_agree (subsidy : Nat) (pays : List (Script × Nat)) (w : WMap) (T : Nat)
    (don : Script) (h : total (emitted pays) < 2 ^ 64) :
    gentxOutputs subsidy pays w T don = some (stratumOutputs subsidy pays w T don) := by
  sorry

/-! ### 15. v24: the payee match (strict multiplicity) -/

/-- The outputs a payee expects always match a coinbase that carries them,
whatever else it carries and in either mode. -/
theorem findUnmatched_self (strict : Bool) (e pre post : List TxOut) :
    findUnmatched strict e (pre ++ e ++ post) = none := by
  sorry

/-- The strict match succeeds exactly when the coinbase carries every expected
output at least as many times as it is expected. -/
theorem findUnmatched_strict_iff (e a : List TxOut) :
    findUnmatched true e a = none ↔ ∀ x, e.count x ≤ a.count x := by
  sorry

/-- A strict match is also a loose match. -/
theorem findUnmatched_strict_loose (e a : List TxOut) (h : findUnmatched true e a = none) :
    findUnmatched false e a = none := by
  sorry

/-- The loose match succeeds exactly when the coinbase carries every expected
output at least once (masternode_payments.hpp:224-233: each expected output is
looked for among all actual outputs). -/
theorem findUnmatched_loose_iff (e a : List TxOut) :
    findUnmatched false e a = none ↔ ∀ x ∈ e, x ∈ a := by
  sorry

/-- The loose match reports the FIRST expected output the coinbase does not
carry. -/
theorem findUnmatched_loose_first (e a : List TxOut) (i : Nat)
    (h : findUnmatched false e a = some i) :
    ∃ hi : i < e.length, e[i] ∉ a ∧ ∀ (j : Nat) (hj : j < i), e[j]'(Nat.lt_trans hj hi) ∈ a := by
  sorry

/-- The strict match reports the FIRST expected output whose multiplicity the
coinbase does not cover: every output of the prefix before it is covered, and
with it that output is expected more times than the coinbase carries it. -/
theorem findUnmatched_strict_first (e a : List TxOut) (i : Nat)
    (h : findUnmatched true e a = some i) :
    ∃ hi : i < e.length, a.count e[i] < (e.take (i + 1)).count e[i] ∧
      ∀ x, (e.take i).count x ≤ a.count x := by
  sorry

/-! ### 16. v24: the payee of a masternode state -/

/-- A state the v24 rules admit yields a payee registration admits, so every
statement about `mnOutputs` for an admitted payee applies to it. -/
theorem dmnPayeeOf_valid (st : MnState) (h : StateValid st) : PayeeValid (dmnPayeeOf st) := by
  sorry

/-- A v1/v2 state pays as before v24: after the burn and the operator's cut,
the whole owner reward to its payout script, when positive. -/
theorem dmnPayeeOf_legacy (st : MnState) (mnReward platform : Int) (evo : Bool)
    (hv : st.nVersion < extAddrVersion) (hs : st.v24.shares = []) :
    mnOutputs mnReward platform evo (some (dmnPayeeOf st)) =
      (if evo then [(opReturnScript, platform)] else []) ++
      (if 0 < (if evo then mnReward - platform else mnReward)
              - operatorCut (dmnPayeeOf st) (if evo then mnReward - platform else mnReward)
       then [(st.scriptPayout,
              (if evo then mnReward - platform else mnReward)
              - operatorCut (dmnPayeeOf st) (if evo then mnReward - platform else mnReward))]
       else []) ++
      (if 0 < operatorCut (dmnPayeeOf st) (if evo then mnReward - platform else mnReward)
       then [(st.operatorScript, operatorCut (dmnPayeeOf st) (if evo then mnReward - platform else mnReward))]
       else []) := by
  sorry

/-- An EXT_ADDR (v3) state's payee is its v24 block: the share table and the
payout list, with its operator terms (GetOwnerPayouts from EXT_ADDR on). -/
theorem dmnPayeeOf_ext (st : MnState) (hv : extAddrVersion ≤ st.nVersion) :
    dmnPayeeOf st = { operatorReward := st.operatorReward, operatorScript := st.operatorScript,
                      shares := st.v24.shares, owners := st.v24.payouts } := by
  sorry

/-- A shared state (any version) pays the owner part as its collateral shares'
split: each share's pay script gets its pro-rata part of the reward left after
the burn and the operator's cut, when positive; the payout list is not read. -/
theorem dmnPayeeOf_shared (st : MnState) (mnReward platform : Int) (evo : Bool)
    (hs : st.v24.shares ≠ []) :
    mnOutputs mnReward platform evo (some (dmnPayeeOf st)) =
      (if evo then [(opReturnScript, platform)] else []) ++
      ((st.v24.shares.map CollShare.payScript).zip
        (splitAmountByShares
          ((if evo then mnReward - platform else mnReward)
            - operatorCut (dmnPayeeOf st) (if evo then mnReward - platform else mnReward))
          (st.v24.shares.map (·.amount)))).filter (fun o => decide (0 < o.2)) ++
      (if 0 < operatorCut (dmnPayeeOf st) (if evo then mnReward - platform else mnReward)
       then [(st.operatorScript, operatorCut (dmnPayeeOf st) (if evo then mnReward - platform else mnReward))]
       else []) := by
  sorry

/-- An unshared EXT_ADDR state pays the owner part by its v24 payout list. -/
theorem dmnPayeeOf_ext_list (st : MnState) (mnReward platform : Int) (evo : Bool)
    (hv : extAddrVersion ≤ st.nVersion) (hs : st.v24.shares = []) :
    mnOutputs mnReward platform evo (some (dmnPayeeOf st)) =
      (if evo then [(opReturnScript, platform)] else []) ++
      (ownerSplitGo
        ((if evo then mnReward - platform else mnReward)
          - operatorCut (dmnPayeeOf st) (if evo then mnReward - platform else mnReward))
        st.v24.payouts 0).filter (fun o => decide (0 < o.2)) ++
      (if 0 < operatorCut (dmnPayeeOf st) (if evo then mnReward - platform else mnReward)
       then [(st.operatorScript, operatorCut (dmnPayeeOf st) (if evo then mnReward - platform else mnReward))]
       else []) := by
  sorry

/-- The bridge to §3: for a state the v24 rules admit and
`0 <= platform <= mnReward <= MAX_MONEY`, the payee's outputs are non-negative
and add up to exactly `mnReward`. -/
theorem dmnPayeeOf_conserve (st : MnState) (mnReward platform : Int) (evo : Bool)
    (hst : StateValid st) (h0 : 0 ≤ platform) (h1 : platform ≤ mnReward)
    (h2 : mnReward ≤ (maxMoney : Int)) :
    (∀ o ∈ mnOutputs mnReward platform evo (some (dmnPayeeOf st)), 0 ≤ o.2) ∧
      totalI (mnOutputs mnReward platform evo (some (dmnPayeeOf st))) = mnReward := by
  sorry

/-! ### 17. Statements added for the model mutants (method (b))

Each one fixes a model behaviour that S1-S37 leave open, found by a mutant of
the model that no earlier statement excluded. -/

/-- From the MN_RR height on, the platform share is 37.5% of the masternode
share of the block reward (the boundary height itself included). -/
theorem platformReward_on (h mnrr : Nat) (hh : mnrr ≤ h) :
    platformReward h mnrr = mnShare (blockReward h) * 375 / 1000 := by
  sorry

/-- The treasury acceptance rule, exactly: non-empty, every amount positive and
every script non-empty, a positive budget, and a total within the budget
(equal to the budget included). -/
theorem superblockAccepted_iff (sched : List (Script × Nat)) (budget : Nat) :
    superblockAccepted sched budget = true ↔
      sched ≠ [] ∧ (∀ p ∈ sched, 0 < p.2 ∧ p.1 ≠ []) ∧ 0 < budget ∧
        (sched.map (·.2)).sum ≤ budget := by
  sorry

/-- The packed payments (the masternode outputs followed by the treasury
schedule; not the whole coinbase, which pays `coinbaseValue`, S6) total exactly
the masternode share of the block value plus the treasury schedule, for a
present payee that registration admits (`PayeeValid`) and fees of at most
2^49 - 4 COIN. -/
theorem packedPayments_total (b : BlockIn) (hp : ∀ p, b.payee = some p → PayeeValid p)
    (hs : b.payee ≠ none) (hfees : b.fees ≤ 2 ^ 49 - 4 * COIN) :
    total (packedPayments b) = mnShare (blockValue b) + total b.superblock := by
  sorry

/-- When the floors leave a remainder of at least one unit, no unit moves: the
donation is exactly the remainder (no amount keyed on the donation script). -/
theorem v36_donation_rem (w : WMap) (T wp : Nat) (don : Script) (hT : 0 < T)
    (hd : ∀ e ∈ w, e.1 ≠ don)
    (hlt : (w.map (fun e => v36WorkerAmount e.2 wp T)).sum < wp) :
    (v36Amounts w T wp don).donation = wp - (w.map (fun e => v36WorkerAmount e.2 wp T)).sum := by
  sorry

/-- Every miner output of the v36 split is positive and is not keyed on the
donation script. -/
theorem v36_miners_pos (w : WMap) (T wp : Nat) (don : Script) :
    ∀ e ∈ (v36Amounts w T wp don).miners, 0 < e.2 ∧ e.1 ≠ don := by
  sorry

/-- When the floors use up the whole worker payout, the unit that moves to the
donation comes from the largest amount: a script whose floor is strictly larger
than every other script's loses exactly one unit. -/
theorem v36_unique_max_loses (w : WMap) (T wp : Nat) (don : Script) (hk : KeysDistinct w)
    (hT : 0 < T) (hd : ∀ e ∈ w, e.1 ≠ don)
    (heq : (w.map (fun e => v36WorkerAmount e.2 wp T)).sum = wp) (hwp : 0 < wp)
    (s : Script) (x : Nat) (hx : (s, x) ∈ w)
    (hmax : ∀ e ∈ w, e.1 ≠ s → v36WorkerAmount e.2 wp T < v36WorkerAmount x wp T) :
    amountOf (v36Amounts w T wp don) s + 1 = v36WorkerAmount x wp T := by
  sorry

/-- The share's generation transaction is refused when the payment total does
not fit 64 bits. -/
theorem gentx_refuses (subsidy : Nat) (pays : List (Script × Nat)) (w : WMap) (T : Nat)
    (don : Script) (h : 2 ^ 64 ≤ total (emitted pays)) :
    gentxOutputs subsidy pays w T don = none := by
  sorry

/-- The credit-pool step: previous balance, plus the platform share, plus the
asset locks, minus the asset unlocks. -/
theorem creditPool_balance (prev : Int) (platform : Nat) (locks : List Nat) (unlocks : Nat) :
    creditPoolNext prev platform locks unlocks = prev + platform + (locks.sum : Int) - unlocks := by
  sorry

/-- The pro-rata floor returns the low 64 bits as a signed `int64_t`: a quotient
of 2^63 wraps to -2^63. -/
theorem proRataFloor_wraps : proRataFloor (2 ^ 63) 1 1 = -(2 ^ 63) := by
  sorry

/-- The subsidy schedule, first interval (heights up to 210,240): 5 COIN. -/
theorem nSubsidy_first (h : Nat) (hh : (h - 1) / halvingInterval = 0) : nSubsidy h = 5 * COIN := by
  sorry

/-- The subsidy is constant within an interval of 210,240 blocks (counted from
height 1). -/
theorem nSubsidy_const (h h' : Nat) (hk : (h - 1) / halvingInterval = (h' - 1) / halvingInterval) :
    nSubsidy h = nSubsidy h' := by
  sorry

/-- From one interval to the next the subsidy declines by 1/14 (floored). -/
theorem nSubsidy_step (k : Nat) :
    nSubsidy ((k + 1) * halvingInterval + 1) =
      nSubsidy (k * halvingInterval + 1) - nSubsidy (k * halvingInterval + 1) / 14 := by
  sorry

/-- The operator is paid: with an operator reward and an operator script set
and a positive cut, the last masternode output is the operator's
`trunc(r0 * operatorReward / 10000)`. -/
theorem mnOutputs_operator_paid (mnReward platform : Int) (evo : Bool) (p : Payee)
    (hr : p.operatorReward ≠ 0) (hs : p.operatorScript ≠ [])
    (hpos : 0 < Int.tdiv ((if evo then mnReward - platform else mnReward) * p.operatorReward) 10000) :
    (mnOutputs mnReward platform evo (some p)).getLast? =
      some (p.operatorScript,
        Int.tdiv ((if evo then mnReward - platform else mnReward) * p.operatorReward) 10000) := by
  sorry

/-- Without an operator reward or without an operator script the operator gets
nothing: the outputs are those of the same payee with a zero operator reward. -/
theorem mnOutputs_operator_guard (mnReward platform : Int) (evo : Bool) (p : Payee)
    (h : p.operatorReward = 0 ∨ p.operatorScript = []) :
    mnOutputs mnReward platform evo (some p) =
      mnOutputs mnReward platform evo (some { p with operatorReward := 0 }) := by
  sorry

/-- The stratum coinbase carries every non-zero payment it is given. -/
theorem stratum_carries (subsidy : Nat) (pays : List (Script × Nat)) (w : WMap) (T : Nat)
    (don : Script) : ∀ p ∈ pays, p.2 ≠ 0 → p ∈ stratumOutputs subsidy pays w T don := by
  sorry

/-- The share's generation transaction, when built, carries every non-zero
payment it is given. -/
theorem gentx_carries (subsidy : Nat) (pays : List (Script × Nat)) (w : WMap) (T : Nat)
    (don : Script) (outs : List (Script × Nat))
    (h : gentxOutputs subsidy pays w T don = some outs) : ∀ p ∈ pays, p.2 ≠ 0 → p ∈ outs := by
  sorry

/-- The block's stratum coinbase passes the strict-multiplicity payee check: its
outputs contain the expected masternode outputs (the positive ones, as Core
expects them) with multiplicity. -/
theorem coinbase_passes_strict (b : BlockIn) (w : WMap) (T : Nat) (don : Script) :
    findUnmatched true
      ((mnOutputs (mnPayment b + platformOf b) (platformOf b) (decide (0 < platformOf b)) b.payee).filter
        (fun o => decide (0 < o.2)))
      ((stratumOutputs (coinbaseValue b) (packedPayments b) w T don).map (fun o => (o.1, (o.2 : Int)))) =
      none := by
  sorry

/-- The same for the share's generation transaction, when built. -/
theorem gentx_passes_strict (b : BlockIn) (w : WMap) (T : Nat) (don : Script)
    (outs : List (Script × Nat)) (h : gentxOutputs (coinbaseValue b) (packedPayments b) w T don = some outs) :
    findUnmatched true
      ((mnOutputs (mnPayment b + platformOf b) (platformOf b) (decide (0 < platformOf b)) b.payee).filter
        (fun o => decide (0 < o.2)))
      (outs.map (fun o => (o.1, (o.2 : Int)))) = none := by
  sorry

/-- A collateral share is paid to its reward script, or to its refund script
when no reward script is set (`CCollateralShare::RewardScript`). -/
theorem payScript_spec (c : CollShare) :
    (c.reward ≠ [] → c.payScript = c.reward) ∧ (c.reward = [] → c.payScript = c.refund) := by
  sorry

/-- The operator fields of a masternode state's payee are the state's own
(every state version). -/
theorem dmnPayeeOf_operator (st : MnState) :
    (dmnPayeeOf st).operatorReward = st.operatorReward ∧
      (dmnPayeeOf st).operatorScript = st.operatorScript := by
  sorry

/-- The subsidy at height 1 is 500,000,000 duffs (5 DASH). -/
theorem nSubsidy_genesis : nSubsidy 1 = 500000000 := by
  sorry

/-- Edges of the model predicate `OwnersValid` (a superset of the C++
registration rule; these examples, with empty and repeated scripts, are refused
by the C++): a single entry of 10000, an entry of exactly 100, eight entries. -/
theorem ownersValid_boundary :
    OwnersValid [⟨[], 10000⟩] ∧ OwnersValid [⟨[], 100⟩, ⟨[], 9900⟩] ∧
      OwnersValid (List.replicate 8 ⟨[], 1250⟩) := by
  sorry

/-- Edges of the model predicate `SharesValid` (a superset of the C++
registration rule, which also bounds each amount by, and equates the sum to, the
required collateral): two shares of exactly 100 COIN and exactly maxMoney, and
eight shares. -/
theorem sharesValid_boundary :
    SharesValid [⟨(100 * COIN : Int), [], []⟩, ⟨(maxMoney : Int), [], []⟩] ∧
      SharesValid (List.replicate 8 ⟨(100 * COIN : Int), [], []⟩) := by
  sorry

/-- Edges of the model predicate `StateValid` (built on the superset predicates
above): a legacy state with the full operator reward of 10000, and a v3 state
with two collateral shares. -/
theorem stateValid_boundary :
    StateValid ⟨1, [1], 10000, [2], ⟨[], []⟩⟩ ∧
      StateValid ⟨3, [], 0, [], ⟨[], [⟨(100 * COIN : Int), [1], []⟩, ⟨(100 * COIN : Int), [2], []⟩]⟩⟩ := by
  sorry

/-! ### Satisfiability companions (FV-HARNESS v0.4.0 method (a))

For every statement with hypotheses, `<name>_sat` shows its hypotheses hold
together on some instance (`∃ <the non-Prop binders>, hyp₁ ∧ … ∧ hypₙ`), so no
statement is true only because nothing meets its hypotheses. Proved here, by
the spec owner, on concrete witnesses. -/

theorem blockReward_antitone_sat : ∃ (h h' : Nat), h ≤ h' := ⟨0, 0, Nat.le_refl 0⟩

theorem mnOutputs_conserve_sat :
    ∃ (mnReward platform : Int) (evo : Bool) (p : Payee),
      PayeeValid p ∧ 0 ≤ platform ∧ platform ≤ mnReward ∧ mnReward ≤ (maxMoney : Int) :=
  ⟨0, 0, false, ⟨0, [], [], [⟨[], 10000⟩]⟩, by unfold PayeeValid OwnersValid SharesValid; decide⟩

theorem splitAmountByShares_sum_sat : ∃ (t : Int) (amounts : List Int), amounts ≠ [] :=
  ⟨0, [1], by decide⟩

theorem ownerSplit_sum_sat : ∃ (R : Int) (os : List OwnerPayout), os ≠ [] :=
  ⟨0, [⟨[], 10000⟩], by decide⟩

theorem ownerSplit_last_sat :
    ∃ (R : Int) (os : List OwnerPayout) (last : OwnerPayout) (a : Int),
      0 ≤ R ∧ OwnersValid os ∧ os.getLast? = some last ∧
        (ownerSplitGo R os 0).getLast? = some (last.script, a) :=
  ⟨0, [⟨[], 10000⟩], ⟨[], 10000⟩, 0, by unfold OwnersValid; decide⟩

theorem superblock_within_budget_sat :
    ∃ (b : BlockIn) (cycle : Nat), superblockAccepted b.superblock (superblockBudget b.height cycle) = true :=
  ⟨⟨1, 0, 0, none, [([1], 1)]⟩, 1, by decide⟩

theorem block_conserves_sat :
    ∃ (b : BlockIn) (w : WMap) (T : Nat) (don : Script),
      (∀ p, b.payee = some p → PayeeValid p) ∧ b.fees ≤ 2 ^ 49 - 4 * COIN ∧
        coinbaseValue b < 2 ^ 64 ∧ KeysDistinct w ∧ total w ≤ T := by
  refine ⟨⟨1, 0, 0, none, []⟩, [], 0, [], ?_, ?_, ?_, ?_, ?_⟩
  · intro p hp
    simp at hp
  · decide
  · decide
  · unfold KeysDistinct; decide
  · decide

theorem v36_conserves_sat : ∃ (w : WMap) (T wp : Nat) (don : Script), KeysDistinct w ∧ total w ≤ T :=
  ⟨[], 0, 0, [], by unfold KeysDistinct; decide⟩

theorem v36_amount_bounds_sat :
    ∃ (w : WMap) (T wp : Nat) (don : Script) (s : Script) (a : Nat),
      KeysDistinct w ∧ (s, a) ∈ (v36Amounts w T wp don).miners :=
  ⟨[([1], 1)], 2, 2, [], [1], 1, by unfold KeysDistinct; decide⟩

theorem v36_donation_pos_sat :
    ∃ (w : WMap) (T wp : Nat) (don : Script), KeysDistinct w ∧ total w ≤ T ∧ 0 < wp :=
  ⟨[], 0, 1, [], by unfold KeysDistinct; decide⟩

theorem v36_floor_deficit_sat : ∃ (w : WMap) (T wp : Nat), 0 < T ∧ w ≠ [] :=
  ⟨[([], 1)], 1, 0, by decide⟩

theorem v36_mono_sat :
    ∃ (w₁ w₂ : WMap) (T wp : Nat) (don s : Script),
      KeysDistinct w₁ ∧ w₁.map (·.1) = w₂.map (·.1) ∧
        (∀ e₁ e₂, (e₁, e₂) ∈ w₁.zip w₂ → e₁.1 ≠ s → e₁.2 = e₂.2) ∧
        (∀ e₁ e₂, (e₁, e₂) ∈ w₁.zip w₂ → e₁.1 = s → e₁.2 ≤ e₂.2) ∧
        total w₂ ≤ T ∧ s ≠ don :=
  ⟨[], [], 0, 0, [], [1], by
    refine ⟨by unfold KeysDistinct; decide, rfl, ?_, ?_, by decide, by decide⟩ <;>
      intro e₁ e₂ h <;> cases h⟩

theorem widths_mn_sat : ∃ (h fees r : Nat), fees ≤ 2 ^ 49 - 4 * COIN ∧ r ≤ 10000 :=
  ⟨0, 0, 0, by decide⟩

theorem widths_proRata_sat :
    ∃ (t x wt : Int), 0 ≤ t ∧ t ≤ (maxMoney : Int) ∧ 0 ≤ x ∧ x ≤ wt ∧ 0 < wt ∧ wt < 2 ^ 63 :=
  ⟨0, 0, 1, by decide⟩

theorem widths_v36_sat : ∃ (x T wp : Nat), x < 2 ^ 288 ∧ wp < 2 ^ 64 ∧ x ≤ T ∧ 0 < T :=
  ⟨0, 1, 0, by decide⟩

theorem shares_total_pos_sat : ∃ (ss : List CollShare), SharesValid ss :=
  ⟨[⟨100 * COIN, [], []⟩, ⟨100 * COIN, [], []⟩], by unfold SharesValid; decide⟩

theorem accum_perm_sat : ∃ (l₁ l₂ : List (Script × Nat)), l₁.Perm l₂ := ⟨[], [], List.Perm.nil⟩

theorem builders_agree_sat :
    ∃ (subsidy : Nat) (pays : List (Script × Nat)) (w : WMap) (T : Nat) (don : Script),
      total (emitted pays) < 2 ^ 64 :=
  ⟨0, [], [], 0, [], by decide⟩

theorem findUnmatched_strict_loose_sat : ∃ (e a : List TxOut), findUnmatched true e a = none :=
  ⟨[], [], by decide⟩

theorem findUnmatched_loose_first_sat :
    ∃ (e a : List TxOut) (i : Nat), findUnmatched false e a = some i :=
  ⟨[([], 1)], [], 0, by decide⟩

theorem findUnmatched_strict_first_sat :
    ∃ (e a : List TxOut) (i : Nat), findUnmatched true e a = some i :=
  ⟨[([], 1)], [], 0, by decide⟩

theorem dmnPayeeOf_valid_sat : ∃ (st : MnState), StateValid st :=
  ⟨⟨1, [], 0, [], ⟨[], []⟩⟩, by unfold StateValid OwnersValid SharesValid extAddrVersion; decide⟩

theorem dmnPayeeOf_legacy_sat :
    ∃ (st : MnState) (mnReward platform : Int) (evo : Bool),
      st.nVersion < extAddrVersion ∧ st.v24.shares = [] :=
  ⟨⟨1, [], 0, [], ⟨[], []⟩⟩, 0, 0, false, by unfold extAddrVersion; decide⟩

theorem dmnPayeeOf_ext_sat : ∃ (st : MnState), extAddrVersion ≤ st.nVersion :=
  ⟨⟨3, [], 0, [], ⟨[], []⟩⟩, by unfold extAddrVersion; decide⟩

theorem dmnPayeeOf_shared_sat :
    ∃ (st : MnState) (mnReward platform : Int) (evo : Bool), st.v24.shares ≠ [] :=
  ⟨⟨3, [], 0, [], ⟨[], [⟨1, [], []⟩]⟩⟩, 0, 0, false, by decide⟩

theorem dmnPayeeOf_ext_list_sat :
    ∃ (st : MnState) (mnReward platform : Int) (evo : Bool),
      extAddrVersion ≤ st.nVersion ∧ st.v24.shares = [] :=
  ⟨⟨3, [], 0, [], ⟨[], []⟩⟩, 0, 0, false, by unfold extAddrVersion; decide⟩

theorem dmnPayeeOf_conserve_sat :
    ∃ (st : MnState) (mnReward platform : Int) (evo : Bool),
      StateValid st ∧ 0 ≤ platform ∧ platform ≤ mnReward ∧ mnReward ≤ (maxMoney : Int) :=
  ⟨⟨1, [], 0, [], ⟨[], []⟩⟩, 0, 0, false, by
    unfold StateValid OwnersValid SharesValid extAddrVersion; decide⟩

theorem platformReward_on_sat : ∃ (h mnrr : Nat), mnrr ≤ h := ⟨0, 0, Nat.le_refl 0⟩

theorem packedPayments_total_sat :
    ∃ (b : BlockIn), (∀ p, b.payee = some p → PayeeValid p) ∧ b.payee ≠ none ∧
      b.fees ≤ 2 ^ 49 - 4 * COIN := by
  refine ⟨⟨1, 0, 0, some ⟨0, [], [], [⟨[], 10000⟩]⟩, []⟩, ?_, by simp, by decide⟩
  intro p hp
  cases hp
  unfold PayeeValid OwnersValid SharesValid; decide

theorem v36_donation_rem_sat :
    ∃ (w : WMap) (T wp : Nat) (don : Script), 0 < T ∧ (∀ e ∈ w, e.1 ≠ don) ∧
      (w.map (fun e => v36WorkerAmount e.2 wp T)).sum < wp :=
  ⟨[], 1, 1, [], by decide⟩

theorem v36_unique_max_loses_sat :
    ∃ (w : WMap) (T wp : Nat) (don : Script) (s : Script) (x : Nat),
      KeysDistinct w ∧ 0 < T ∧ (∀ e ∈ w, e.1 ≠ don) ∧
        (w.map (fun e => v36WorkerAmount e.2 wp T)).sum = wp ∧ 0 < wp ∧ (s, x) ∈ w ∧
        (∀ e ∈ w, e.1 ≠ s → v36WorkerAmount e.2 wp T < v36WorkerAmount x wp T) :=
  ⟨[([1], 1)], 1, 1, [], [1], 1, by unfold KeysDistinct; decide⟩

theorem gentx_refuses_sat :
    ∃ (subsidy : Nat) (pays : List (Script × Nat)) (w : WMap) (T : Nat) (don : Script),
      2 ^ 64 ≤ total (emitted pays) :=
  ⟨0, [([], 2 ^ 64)], [], 0, [], by decide⟩

theorem v36_miners_pos_sat :
    ∃ (w : WMap) (T wp : Nat) (don : Script) (e : Script × Nat), e ∈ (v36Amounts w T wp don).miners :=
  ⟨[([1], 1)], 2, 2, [], ([1], 1), by decide⟩

theorem nSubsidy_first_sat : ∃ (h : Nat), (h - 1) / halvingInterval = 0 := ⟨0, rfl⟩

theorem nSubsidy_const_sat :
    ∃ (h h' : Nat), (h - 1) / halvingInterval = (h' - 1) / halvingInterval := ⟨0, 0, rfl⟩

theorem mnOutputs_operator_paid_sat :
    ∃ (mnReward platform : Int) (evo : Bool) (p : Payee),
      p.operatorReward ≠ 0 ∧ p.operatorScript ≠ [] ∧
        0 < Int.tdiv ((if evo then mnReward - platform else mnReward) * p.operatorReward) 10000 :=
  ⟨10000, 0, false, ⟨5000, [1], [], [⟨[2], 10000⟩]⟩, by decide⟩

theorem mnOutputs_operator_guard_sat :
    ∃ (mnReward platform : Int) (evo : Bool) (p : Payee),
      p.operatorReward = 0 ∨ p.operatorScript = [] :=
  ⟨0, 0, false, ⟨0, [], [], []⟩, Or.inl rfl⟩

theorem stratum_carries_sat :
    ∃ (subsidy : Nat) (pays : List (Script × Nat)) (w : WMap) (T : Nat) (don : Script)
      (p : Script × Nat), p ∈ pays ∧ p.2 ≠ 0 :=
  ⟨0, [([1], 1)], [], 0, [], ([1], 1), by decide⟩

theorem gentx_carries_sat :
    ∃ (subsidy : Nat) (pays : List (Script × Nat)) (w : WMap) (T : Nat) (don : Script)
      (outs : List (Script × Nat)) (p : Script × Nat),
      gentxOutputs subsidy pays w T don = some outs ∧ p ∈ pays ∧ p.2 ≠ 0 :=
  ⟨1, [([1], 1)], [], 0, [], [([1], 1), ([], 0)], ([1], 1), by decide⟩

theorem gentx_passes_strict_sat :
    ∃ (b : BlockIn) (w : WMap) (T : Nat) (don : Script) (outs : List (Script × Nat)),
      gentxOutputs (coinbaseValue b) (packedPayments b) w T don = some outs :=
  ⟨⟨1, 0, 0, some ⟨0, [], [], [⟨[1], 10000⟩]⟩, []⟩, [], 0, [], _, rfl⟩

/-! ### Kills of the model mutants (FV-HARNESS v0.4.0 method (b))

Each `kill_<mutant>` proves that one listed statement, with the model function replaced by
the mutant (Mutants.lean, generated by spec_mutate.py), is false: a concrete counterexample. -/

theorem kill_nSubsidy_mut1 :
    ¬ ∀ (h : Nat) (hh : (h - 1) / halvingInterval = 0),
      nSubsidy_mut1 h = 5 * COIN :=
  fun h => absurd (h 210240 (by decide)) (by decide)

theorem kill_nSubsidy_mut2 :
    ¬ ∀ (h : Nat) (hh : (h - 1) / halvingInterval = 0),
      nSubsidy_mut2 h = 5 * COIN :=
  fun h => absurd (h 210239 (by decide)) (by decide)

theorem kill_reduceSubsidy_mut1 :
    ¬ ∀ (k : Nat),
      nSubsidy_reduceSubsidy_mut1 ((k + 1) * halvingInterval + 1) = nSubsidy_reduceSubsidy_mut1 (k * halvingInterval + 1) - nSubsidy_reduceSubsidy_mut1 (k * halvingInterval + 1) / 14 :=
  fun h => absurd (h 0) (by decide)

theorem kill_blockReward_mut1 :
    ¬ ∀ (h : Nat),
      blockReward_mut1 h + superblockPart h = nSubsidy h :=
  fun h => absurd (h 1) (by decide)

theorem kill_platformReward_mut1 :
    ¬ ∀ (h mnrr : Nat) (hh : mnrr ≤ h),
      platformReward_mut1 h mnrr = mnShare (blockReward h) * 375 / 1000 :=
  fun h => absurd (h 1 1 (Nat.le_refl 1)) (by decide)

theorem kill_ownerSplitGo_mut1 :
    ¬ ∀ (R : Int) (os : List OwnerPayout) (hne : os ≠ []),
      totalI (ownerSplitGo_mut1 R os 0) = R :=
  fun h => absurd (h 10000 [⟨[1], 5000⟩, ⟨[2], 5000⟩] (List.cons_ne_nil _ _)) (by decide)

theorem kill_operatorCut_mut1 :
    ¬ ∀ (mnReward platform : Int) (evo : Bool) (p : Payee) (hr : p.operatorReward ≠ 0) (hs : p.operatorScript ≠ []) (hpos : 0 < Int.tdiv ((if evo then mnReward - platform else mnReward) * p.operatorReward) 10000),
      (mnOutputs_operatorCut_mut1 mnReward platform evo (some p)).getLast? = some (p.operatorScript, Int.tdiv ((if evo then mnReward - platform else mnReward) * p.operatorReward) 10000) :=
  fun h => absurd (h 10000 0 false ⟨5000, [1], [], [⟨[2], 10000⟩]⟩ (by decide) (by decide) (by decide)) (by decide)

theorem kill_operatorCut_mut2 :
    ¬ ∀ (mnReward platform : Int) (evo : Bool) (p : Payee) (h : p.operatorReward = 0 ∨ p.operatorScript = []),
      mnOutputs_operatorCut_mut2 mnReward platform evo (some p) = mnOutputs_operatorCut_mut2 mnReward platform evo (some { p with operatorReward := 0 }) :=
  fun h => absurd (h 10000 0 false ⟨5000, [], [], [⟨[2], 10000⟩]⟩ (Or.inr rfl)) (by decide)

theorem kill_mnOutputs_mut1 :
    ¬ ∀ (mnReward platform : Int) (evo : Bool) (p : Payee) (hp : PayeeValid p) (h0 : 0 ≤ platform) (h1 : platform ≤ mnReward) (h2 : mnReward ≤ (maxMoney : Int)),
      (∀ o ∈ mnOutputs_mut1 mnReward platform evo (some p), 0 ≤ o.2) ∧ totalI (mnOutputs_mut1 mnReward platform evo (some p)) = mnReward :=
  fun h => absurd ((h 1 1 true ⟨0, [], [], [⟨[1], 10000⟩]⟩ (by unfold PayeeValid OwnersValid SharesValid; decide) (by decide) (by decide) (by decide)).2) (by decide)

theorem kill_mnOutputs_mut2 :
    ¬ ∀ (mnReward platform : Int) (evo : Bool) (p : Payee) (hp : PayeeValid p) (h0 : 0 ≤ platform) (h1 : platform ≤ mnReward) (h2 : mnReward ≤ (maxMoney : Int)),
      (∀ o ∈ mnOutputs_mut2 mnReward platform evo (some p), 0 ≤ o.2) ∧ totalI (mnOutputs_mut2 mnReward platform evo (some p)) = mnReward :=
  fun h => absurd ((h 10000 0 false ⟨5000, [1], [], [⟨[2], 10000⟩]⟩ (by unfold PayeeValid OwnersValid SharesValid; decide) (by decide) (by decide) (by decide)).2) (by decide)

theorem kill_mnOutputs_mut3 :
    ¬ ∀ (st : MnState) (mnReward platform : Int) (evo : Bool) (hv : extAddrVersion ≤ st.nVersion) (hs : st.v24.shares = []),
      mnOutputs_mut3 mnReward platform evo (some (dmnPayeeOf st)) = (if evo then [(opReturnScript, platform)] else []) ++ (ownerSplitGo ((if evo then mnReward - platform else mnReward) - operatorCut (dmnPayeeOf st) (if evo then mnReward - platform else mnReward)) st.v24.payouts 0).filter (fun o => decide (0 < o.2)) ++ (if 0 < operatorCut (dmnPayeeOf st) (if evo then mnReward - platform else mnReward) then [(st.operatorScript, operatorCut (dmnPayeeOf st) (if evo then mnReward - platform else mnReward))] else []) :=
  fun h => absurd (h ⟨3, [], 0, [], ⟨[⟨[2], 10000⟩], []⟩⟩ 0 0 false (by decide) rfl) (by decide)

theorem kill_mnOutputs_mut4 :
    ¬ ∀ (st : MnState) (mnReward platform : Int) (evo : Bool) (hs : st.v24.shares ≠ []),
      mnOutputs_mut4 mnReward platform evo (some (dmnPayeeOf st)) = (if evo then [(opReturnScript, platform)] else []) ++ ((st.v24.shares.map CollShare.payScript).zip (splitAmountByShares ((if evo then mnReward - platform else mnReward) - operatorCut (dmnPayeeOf st) (if evo then mnReward - platform else mnReward)) (st.v24.shares.map (·.amount)))).filter (fun o => decide (0 < o.2)) ++ (if 0 < operatorCut (dmnPayeeOf st) (if evo then mnReward - platform else mnReward) then [(st.operatorScript, operatorCut (dmnPayeeOf st) (if evo then mnReward - platform else mnReward))] else []) :=
  fun h => absurd (h ⟨3, [], 0, [], ⟨[], [⟨1, [1], []⟩, ⟨1, [2], []⟩]⟩⟩ 0 0 false (by decide)) (by decide)

theorem kill_mnOutputs_mut5 :
    ¬ ∀ (st : MnState) (mnReward platform : Int) (evo : Bool) (hv : st.nVersion < extAddrVersion) (hs : st.v24.shares = []),
      mnOutputs_mut5 mnReward platform evo (some (dmnPayeeOf st)) = (if evo then [(opReturnScript, platform)] else []) ++ (if 0 < (if evo then mnReward - platform else mnReward) - operatorCut (dmnPayeeOf st) (if evo then mnReward - platform else mnReward) then [(st.scriptPayout, (if evo then mnReward - platform else mnReward) - operatorCut (dmnPayeeOf st) (if evo then mnReward - platform else mnReward))] else []) ++ (if 0 < operatorCut (dmnPayeeOf st) (if evo then mnReward - platform else mnReward) then [(st.operatorScript, operatorCut (dmnPayeeOf st) (if evo then mnReward - platform else mnReward))] else []) :=
  fun h => absurd (h ⟨1, [2], 0, [1], ⟨[], []⟩⟩ 10000 0 false (by decide) rfl) (by decide)

theorem kill_superblockAccepted_mut1 :
    ¬ ∀ (b : BlockIn) (cycle : Nat) (hacc : superblockAccepted_mut1 b.superblock (superblockBudget b.height cycle) = true),
      (∀ e ∈ b.superblock, 0 < e.2) ∧ coinbaseValue b ≤ blockReward b.height + b.fees + superblockBudget b.height cycle :=
  fun h => absurd ((h ⟨1, 0, 0, none, [([1], 0)]⟩ 1 (by decide)).1 _ (List.mem_singleton_self _)) (by decide)

theorem kill_superblockAccepted_mut2 :
    ¬ ∀ (b : BlockIn) (cycle : Nat) (hacc : superblockAccepted_mut2 b.superblock (superblockBudget b.height cycle) = true),
      (∀ e ∈ b.superblock, 0 < e.2) ∧ coinbaseValue b ≤ blockReward b.height + b.fees + superblockBudget b.height cycle :=
  fun h => absurd ((h ⟨1, 0, 0, none, [([1], 0)]⟩ 1 (by decide)).1 _ (List.mem_singleton_self _)) (by decide)

theorem kill_superblockAccepted_mut3 :
    ¬ ∀ (b : BlockIn) (cycle : Nat) (hacc : superblockAccepted_mut3 b.superblock (superblockBudget b.height cycle) = true),
      (∀ e ∈ b.superblock, 0 < e.2) ∧ coinbaseValue b ≤ blockReward b.height + b.fees + superblockBudget b.height cycle :=
  fun h => absurd ((h ⟨1, 0, 0, none, [([1], 0)]⟩ 1 (by decide)).1 _ (List.mem_singleton_self _)) (by decide)

theorem kill_superblockAccepted_mut4 :
    ¬ ∀ (b : BlockIn) (cycle : Nat) (hacc : superblockAccepted_mut4 b.superblock (superblockBudget b.height cycle) = true),
      (∀ e ∈ b.superblock, 0 < e.2) ∧ coinbaseValue b ≤ blockReward b.height + b.fees + superblockBudget b.height cycle :=
  fun h => absurd ((h ⟨1, 0, 0, none, [([1], 0)]⟩ 1 (by decide)).1 _ (List.mem_singleton_self _)) (by decide)

theorem kill_superblockAccepted_mut6 :
    ¬ ∀ (b : BlockIn) (cycle : Nat) (hacc : superblockAccepted_mut6 b.superblock (superblockBudget b.height cycle) = true),
      (∀ e ∈ b.superblock, 0 < e.2) ∧ coinbaseValue b ≤ blockReward b.height + b.fees + superblockBudget b.height cycle :=
  fun h => absurd ((h ⟨1, 0, 0, none, [([1], 0)]⟩ 1 (by decide)).1 _ (List.mem_singleton_self _)) (by decide)

theorem kill_superblockAccepted_mut7 :
    ¬ ∀ (sched : List (Script × Nat)) (budget : Nat),
      superblockAccepted_mut7 sched budget = true ↔ sched ≠ [] ∧ (∀ p ∈ sched, 0 < p.2 ∧ p.1 ≠ []) ∧ 0 < budget ∧ (sched.map (·.2)).sum ≤ budget :=
  fun h => absurd ((h [([1], 1)] 1).2 (by decide)) (by decide)

theorem kill_coinbaseValue_mut1 :
    ¬ ∀ (b : BlockIn),
      coinbaseValue_mut1 b = blockReward b.height + b.fees + total b.superblock :=
  fun h => absurd (h ⟨1, 0, 0, none, [([1], 1)]⟩) (by decide)

theorem kill_blockValue_mut1 :
    ¬ ∀ (b : BlockIn),
      coinbaseValue_blockValue_mut1 b = blockReward b.height + b.fees + total b.superblock :=
  fun h => absurd (h ⟨1, 1, 0, none, []⟩) (by decide)

theorem kill_packedPayments_mut1 :
    ¬ ∀ (b : BlockIn) (hp : ∀ p, b.payee = some p → PayeeValid p) (hs : b.payee ≠ none) (hfees : b.fees ≤ 2 ^ 49 - 4 * COIN),
      total (packedPayments_mut1 b) = mnShare (blockValue b) + total b.superblock :=
  fun h => absurd (h ⟨1, 0, 0, some ⟨0, [], [], [⟨[1], 10000⟩]⟩, []⟩ (fun p hp => by cases hp; unfold PayeeValid OwnersValid SharesValid; decide) (by simp) (by decide)) (by decide)

theorem kill_mnPayment_mut1 :
    ¬ ∀ (b : BlockIn) (hp : ∀ p, b.payee = some p → PayeeValid p) (hs : b.payee ≠ none) (hfees : b.fees ≤ 2 ^ 49 - 4 * COIN),
      total (packedPayments_mnPayment_mut1 b) = mnShare (blockValue b) + total b.superblock :=
  fun h => absurd (h ⟨1, 0, 0, some ⟨0, [], [], [⟨[1], 10000⟩]⟩, []⟩ (fun p hp => by cases hp; unfold PayeeValid OwnersValid SharesValid; decide) (by simp) (by decide)) (by decide)

theorem kill_v36Amounts_mut2 :
    ¬ ∀ (w : WMap) (T wp : Nat) (don : Script) (hk : KeysDistinct w) (hw : total w ≤ T),
      total (v36Amounts_mut2 w T wp don).miners + (v36Amounts_mut2 w T wp don).donation = wp :=
  fun h => absurd (h [([1], 1)] 1 2 [] (by unfold KeysDistinct; decide) (by decide)) (by decide)

theorem kill_v36Amounts_mut3 :
    ¬ ∀ (w : WMap) (T wp : Nat) (don : Script) (hT : 0 < T) (hd : ∀ e ∈ w, e.1 ≠ don) (hlt : (w.map (fun e => v36WorkerAmount e.2 wp T)).sum < wp),
      (v36Amounts_mut3 w T wp don).donation = wp - (w.map (fun e => v36WorkerAmount e.2 wp T)).sum :=
  fun h => absurd (h [([1], 1), ([2], 1)] 2 3 [] (by decide) (by decide) (by decide)) (by decide)

theorem kill_v36Amounts_mut5 :
    ¬ ∀ (w : WMap) (T wp : Nat) (don : Script) (hk : KeysDistinct w) (hw : total w ≤ T) (hwp : 0 < wp),
      1 ≤ (v36Amounts_mut5 w T wp don).donation :=
  fun h => absurd (h [([1], 1)] 1 1 [] (by unfold KeysDistinct; decide) (by decide) (by decide)) (by decide)

theorem kill_v36Amounts_mut6 :
    ¬ ∀ (w : WMap) (T wp : Nat) (don : Script) (hk : KeysDistinct w) (hw : total w ≤ T) (hwp : 0 < wp),
      1 ≤ (v36Amounts_mut6 w T wp don).donation :=
  fun h => absurd (h [([1], 1)] 1 1 [] (by unfold KeysDistinct; decide) (by decide) (by decide)) (by decide)

theorem kill_v36Amounts_mut7 :
    ¬ ∀ (w : WMap) (T wp : Nat) (don : Script) (hk : KeysDistinct w) (hw : total w ≤ T),
      total (v36Amounts_mut7 w T wp don).miners + (v36Amounts_mut7 w T wp don).donation = wp :=
  fun h => absurd (h [([1], 1)] 1 1 [] (by unfold KeysDistinct; decide) (by decide)) (by decide)

theorem kill_v36Amounts_mut8 :
    ¬ ∀ (w : WMap) (T wp : Nat) (don : Script) (hk : KeysDistinct w) (hw : total w ≤ T),
      total (v36Amounts_mut8 w T wp don).miners + (v36Amounts_mut8 w T wp don).donation = wp :=
  fun h => absurd (h [([1], 1)] 1 1 [] (by unfold KeysDistinct; decide) (by decide)) (by decide)

theorem kill_v36Amounts_mut9 :
    ¬ ∀ (w : WMap) (T wp : Nat) (don : Script) (hk : KeysDistinct w) (hw : total w ≤ T),
      total (v36Amounts_mut9 w T wp don).miners + (v36Amounts_mut9 w T wp don).donation = wp :=
  fun h => absurd (h [([1], 1)] 1 1 [] (by unfold KeysDistinct; decide) (by decide)) (by decide)

theorem kill_v36Amounts_mut10 :
    ¬ ∀ (w : WMap) (T wp : Nat) (don : Script) (hk : KeysDistinct w) (hw : total w ≤ T),
      total (v36Amounts_mut10 w T wp don).miners + (v36Amounts_mut10 w T wp don).donation = wp :=
  fun h => absurd (h [([1], 1)] 1 1 [] (by unfold KeysDistinct; decide) (by decide)) (by decide)

theorem kill_v36Amounts_mut11 :
    ¬ ∀ (w : WMap) (T wp : Nat) (don : Script) (hk : KeysDistinct w) (hw : total w ≤ T),
      total (v36Amounts_mut11 w T wp don).miners + (v36Amounts_mut11 w T wp don).donation = wp :=
  fun h => absurd (h [([1], 1)] 1 1 [] (by unfold KeysDistinct; decide) (by decide)) (by decide)

theorem kill_v36Amounts_mut12 :
    ¬ ∀ (w : WMap) (T wp : Nat) (don : Script) (hk : KeysDistinct w) (hw : total w ≤ T),
      total (v36Amounts_mut12 w T wp don).miners + (v36Amounts_mut12 w T wp don).donation = wp :=
  fun h => absurd (h [([1], 1)] 1 2 [] (by unfold KeysDistinct; decide) (by decide)) (by decide)

theorem kill_v36Amounts_mut13 :
    ¬ ∀ (w : WMap) (T wp : Nat) (don : Script) (hk : KeysDistinct w) (hw : total w ≤ T),
      total (v36Amounts_mut13 w T wp don).miners + (v36Amounts_mut13 w T wp don).donation = wp :=
  fun h => absurd (h [([1], 1)] 1 2 [] (by unfold KeysDistinct; decide) (by decide)) (by decide)

theorem kill_v36Amounts_mut14 :
    ¬ ∀ (w : WMap) (T wp : Nat) (don : Script) (hk : KeysDistinct w) (hw : total w ≤ T),
      total (v36Amounts_mut14 w T wp don).miners + (v36Amounts_mut14 w T wp don).donation = wp :=
  fun h => absurd (h [([1], 1)] 1 2 [1] (by unfold KeysDistinct; decide) (by decide)) (by decide)

theorem kill_v36Amounts_mut15 :
    ¬ ∀ (w : WMap) (T wp : Nat) (don : Script),
      ∀ e ∈ (v36Amounts_mut15 w T wp don).miners, 0 < e.2 ∧ e.1 ≠ don :=
  fun h => absurd ((h [([1], 1)] 1 1 [] ([1], 0) (by decide)).1) (by decide)

theorem kill_v36Amounts_mut16 :
    ¬ ∀ (w : WMap) (T wp : Nat) (don : Script) (hk : KeysDistinct w) (hw : total w ≤ T),
      total (v36Amounts_mut16 w T wp don).miners + (v36Amounts_mut16 w T wp don).donation = wp :=
  fun h => absurd (h [([1], 1)] 1 2 [1] (by unfold KeysDistinct; decide) (by decide)) (by decide)

theorem kill_largestGo_mut2 :
    ¬ ∀ (w : WMap) (T wp : Nat) (don : Script) (hk : KeysDistinct w) (hT : 0 < T) (hd : ∀ e ∈ w, e.1 ≠ don) (heq : (w.map (fun e => v36WorkerAmount e.2 wp T)).sum = wp) (hwp : 0 < wp) (s : Script) (x : Nat) (hx : (s, x) ∈ w) (hmax : ∀ e ∈ w, e.1 ≠ s → v36WorkerAmount e.2 wp T < v36WorkerAmount x wp T),
      amountOf (v36Amounts_largestGo_mut2 w T wp don) s + 1 = v36WorkerAmount x wp T :=
  fun h => absurd (h [([1], 2), ([2], 3)] 5 5 [] (by unfold KeysDistinct; decide) (by decide) (by decide) (by decide) (by decide) [2] 3 (by decide) (by decide)) (by decide)

theorem kill_largestGo_mut3 :
    ¬ ∀ (w : WMap) (T wp : Nat) (don : Script) (hk : KeysDistinct w) (hT : 0 < T) (hd : ∀ e ∈ w, e.1 ≠ don) (heq : (w.map (fun e => v36WorkerAmount e.2 wp T)).sum = wp) (hwp : 0 < wp) (s : Script) (x : Nat) (hx : (s, x) ∈ w) (hmax : ∀ e ∈ w, e.1 ≠ s → v36WorkerAmount e.2 wp T < v36WorkerAmount x wp T),
      amountOf (v36Amounts_largestGo_mut3 w T wp don) s + 1 = v36WorkerAmount x wp T :=
  fun h => absurd (h [([1], 3), ([2], 1)] 4 4 [] (by unfold KeysDistinct; decide) (by decide) (by decide) (by decide) (by decide) [1] 3 (by decide) (by decide)) (by decide)

theorem kill_largestGo_mut4 :
    ¬ ∀ (w : WMap) (T wp : Nat) (don : Script) (hk : KeysDistinct w) (hT : 0 < T) (hd : ∀ e ∈ w, e.1 ≠ don) (heq : (w.map (fun e => v36WorkerAmount e.2 wp T)).sum = wp) (hwp : 0 < wp) (s : Script) (x : Nat) (hx : (s, x) ∈ w) (hmax : ∀ e ∈ w, e.1 ≠ s → v36WorkerAmount e.2 wp T < v36WorkerAmount x wp T),
      amountOf (v36Amounts_largestGo_mut4 w T wp don) s + 1 = v36WorkerAmount x wp T :=
  fun h => absurd (h [([1], 3), ([2], 1)] 4 4 [] (by unfold KeysDistinct; decide) (by decide) (by decide) (by decide) (by decide) [1] 3 (by decide) (by decide)) (by decide)

theorem kill_emitted_mut1 :
    ¬ ∀ (subsidy : Nat) (pays : List (Script × Nat)) (w : WMap) (T : Nat) (don : Script),
      ∀ p ∈ pays, p.2 ≠ 0 → p ∈ stratumOutputs_emitted_mut1 subsidy pays w T don :=
  fun h => absurd (h 0 [([1], 1)] [] 0 [] ([1], 1) (by decide) (by decide)) (by decide)

theorem kill_stratumOutputs_mut1 :
    ¬ ∀ (subsidy : Nat) (pays : List (Script × Nat)) (w : WMap) (T : Nat) (don : Script) (h : total (emitted pays) < 2 ^ 64),
      gentxOutputs subsidy pays w T don = some (stratumOutputs_mut1 subsidy pays w T don) :=
  fun h => absurd (h 2 [([1], 1)] [] 0 [] (by decide)) (by decide)

theorem kill_gentxOutputs_mut1 :
    ¬ ∀ (subsidy : Nat) (pays : List (Script × Nat)) (w : WMap) (T : Nat) (don : Script) (h : 2 ^ 64 ≤ total (emitted pays)),
      gentxOutputs_mut1 subsidy pays w T don = none :=
  fun h => absurd (h 0 [([1], 2 ^ 64)] [] 0 [] (by decide)) (by decide)

theorem kill_gentxOutputs_mut2 :
    ¬ ∀ (subsidy : Nat) (pays : List (Script × Nat)) (w : WMap) (T : Nat) (don : Script) (h : total (emitted pays) < 2 ^ 64),
      gentxOutputs_mut2 subsidy pays w T don = some (stratumOutputs subsidy pays w T don) :=
  fun h => absurd (h 2 [([1], 1)] [] 0 [] (by decide)) (by decide)

theorem kill_amountOf_mut1 :
    ¬ ∀ (w₁ w₂ : WMap) (T wp : Nat) (don s : Script) (hk : KeysDistinct w₁) (hkeys : w₁.map (·.1) = w₂.map (·.1)) (hsame : ∀ e₁ e₂, (e₁, e₂) ∈ w₁.zip w₂ → e₁.1 ≠ s → e₁.2 = e₂.2) (hup : ∀ e₁ e₂, (e₁, e₂) ∈ w₁.zip w₂ → e₁.1 = s → e₁.2 ≤ e₂.2) (hw : total w₂ ≤ T) (hs : s ≠ don),
      amountOf_mut1 (v36Amounts w₁ T wp don) s ≤ amountOf_mut1 (v36Amounts w₂ T wp don) s :=
  fun h => absurd (h [([1], 2), ([2], 0)] [([1], 2), ([2], 1)] 3 3 [] [2] (by unfold KeysDistinct; decide) rfl (by intro e₁ e₂ he; simp at he; rcases he with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;> decide) (by intro e₁ e₂ he; simp at he; rcases he with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;> decide) (by decide) (by decide)) (by decide)

theorem kill_creditPoolNext_mut1 :
    ¬ ∀ (prev : Int) (h mnrr : Nat),
      creditPoolNext_mut1 prev (platformReward h mnrr) [] 0 = prev + platformReward h mnrr :=
  fun h => absurd (h 0 1 0) (by decide)

theorem kill_creditPoolNext_mut2 :
    ¬ ∀ (prev : Int) (platform : Nat) (locks : List Nat) (unlocks : Nat),
      creditPoolNext_mut2 prev platform locks unlocks = prev + platform + (locks.sum : Int) - unlocks :=
  fun h => absurd (h 0 0 [1] 0) (by decide)

theorem kill_creditPoolNext_mut3 :
    ¬ ∀ (prev : Int) (platform : Nat) (locks : List Nat) (unlocks : Nat),
      creditPoolNext_mut3 prev platform locks unlocks = prev + platform + (locks.sum : Int) - unlocks :=
  fun h => absurd (h 0 0 [] 1) (by decide)

theorem kill_i64_mut1 :
    ¬ (proRataFloor_i64_mut1 (2 ^ 63) 1 1 = -(2 ^ 63)) :=
  by decide

theorem kill_i64_mut2 :
    ¬ (proRataFloor_i64_mut2 (2 ^ 63) 1 1 = -(2 ^ 63)) :=
  by decide

theorem kill_splitSharesGo_mut1 :
    ¬ ∀ (t : Int) (amounts : List Int) (hne : amounts ≠ []),
      (splitAmountByShares_splitSharesGo_mut1 t amounts).sum = t :=
  fun h => absurd (h 2 [1, 1] (by decide)) (by decide)

theorem kill_insertAdd_mut1 :
    ¬ ∀ {l₁ l₂ : List (Script × Nat)} (h : l₁.Perm l₂),
      accum_insertAdd_mut1 l₁ = accum_insertAdd_mut1 l₂ :=
  fun h => absurd (@h [([1], 1), ([2], 1)] [([2], 1), ([1], 1)] (List.Perm.swap _ _ _)) (by decide)

theorem kill_insertAdd_mut2 :
    ¬ ∀ {l₁ l₂ : List (Script × Nat)} (h : l₁.Perm l₂),
      accum_insertAdd_mut2 l₁ = accum_insertAdd_mut2 l₂ :=
  fun h => absurd (@h [([1], 2), ([1], 1)] [([1], 1), ([1], 2)] (List.Perm.swap _ _ _)) (by decide)

theorem kill_scriptLt_mut1 :
    ¬ ∀ {l₁ l₂ : List (Script × Nat)} (h : l₁.Perm l₂),
      accum_scriptLt_mut1 l₁ = accum_scriptLt_mut1 l₂ :=
  fun h => absurd (@h [([1], 1), ([1], 2)] [([1], 2), ([1], 1)] (List.Perm.swap _ _ _)) (by decide)

theorem kill_scriptLt_mut2 :
    ¬ ∀ {l₁ l₂ : List (Script × Nat)} (h : l₁.Perm l₂),
      accum_scriptLt_mut2 l₁ = accum_scriptLt_mut2 l₂ :=
  fun h => absurd (@h [([1], 1), ([2], 1)] [([2], 1), ([1], 1)] (List.Perm.swap _ _ _)) (by decide)

theorem kill_scriptLt_mut3 :
    ¬ ∀ {l₁ l₂ : List (Script × Nat)} (h : l₁.Perm l₂),
      accum_scriptLt_mut3 l₁ = accum_scriptLt_mut3 l₂ :=
  fun h => absurd (@h [([1, 2], 1), ([1, 3], 1)] [([1, 3], 1), ([1, 2], 1)] (List.Perm.swap _ _ _)) (by decide)

theorem kill_scriptLt_mut4 :
    ¬ ∀ {l₁ l₂ : List (Script × Nat)} (h : l₁.Perm l₂),
      accum_scriptLt_mut4 l₁ = accum_scriptLt_mut4 l₂ :=
  fun h => absurd (@h [([1], 1), ([1], 2)] [([1], 2), ([1], 1)] (List.Perm.swap _ _ _)) (by decide)

theorem kill_findLooseGo_mut1 :
    ¬ ∀ (e a : List TxOut) (i : Nat) (h : findUnmatched_findLooseGo_mut1 false e a = some i),
      ∃ hi : i < e.length, e[i] ∉ a ∧ ∀ (j : Nat) (hj : j < i), e[j]'(Nat.lt_trans hj hi) ∈ a :=
  fun h => by
    obtain ⟨_, h1, _⟩ := h [([1], 1), ([2], 1)] [([1], 1)] 0 (by decide)
    exact h1 (by simp)

theorem kill_findLooseGo_mut2 :
    ¬ ∀ (e a : List TxOut) (i : Nat) (h : findUnmatched_findLooseGo_mut2 false e a = some i),
      ∃ hi : i < e.length, e[i] ∉ a ∧ ∀ (j : Nat) (hj : j < i), e[j]'(Nat.lt_trans hj hi) ∈ a :=
  fun h => by
    obtain ⟨_, h1, _⟩ := h [([1], 1), ([2], 1)] [([1], 1)] 0 (by decide)
    exact h1 (by simp)

theorem kill_findStrictGo_mut1 :
    ¬ ∀ (e a : List TxOut) (i : Nat) (h : findUnmatched_findStrictGo_mut1 true e a = some i),
      ∃ hi : i < e.length, a.count e[i] < (e.take (i + 1)).count e[i] ∧ ∀ x, (e.take i).count x ≤ a.count x :=
  fun h => by
    obtain ⟨_, h1, _⟩ := h [([1], 1), ([2], 1)] [([1], 1)] 0 (by decide)
    simp at h1

theorem kill_findStrictGo_mut2 :
    ¬ ∀ (e a : List TxOut) (i : Nat) (h : findUnmatched_findStrictGo_mut2 true e a = some i),
      ∃ hi : i < e.length, a.count e[i] < (e.take (i + 1)).count e[i] ∧ ∀ x, (e.take i).count x ≤ a.count x :=
  fun h => by
    obtain ⟨_, h1, _⟩ := h [([1], 1), ([2], 1)] [([1], 1)] 0 (by decide)
    simp at h1

theorem kill_ownerPayoutsOf_mut1 :
    ¬ ∀ (st : MnState) (hv : extAddrVersion ≤ st.nVersion),
      dmnPayeeOf_ownerPayoutsOf_mut1 st = { operatorReward := st.operatorReward, operatorScript := st.operatorScript, shares := st.v24.shares, owners := st.v24.payouts } :=
  fun h => absurd (h ⟨3, [1], 0, [], ⟨[⟨[2], 10000⟩], []⟩⟩ (by decide)) (by decide)

theorem kill_COIN_mut1 :
    ¬ (nSubsidy_COIN_mut1 1 = 500000000) :=
  fun h => absurd h (by decide)

theorem kill_OwnersValid_mut1 :
    ¬ (OwnersValid_mut1 [⟨[], 10000⟩] ∧ OwnersValid_mut1 [⟨[], 100⟩, ⟨[], 9900⟩] ∧ OwnersValid_mut1 (List.replicate 8 ⟨[], 1250⟩)) :=
  fun h => absurd h.1 (by unfold OwnersValid_mut1; decide)

theorem kill_OwnersValid_mut2 :
    ¬ (OwnersValid_mut2 [⟨[], 10000⟩] ∧ OwnersValid_mut2 [⟨[], 100⟩, ⟨[], 9900⟩] ∧ OwnersValid_mut2 (List.replicate 8 ⟨[], 1250⟩)) :=
  fun h => absurd h.2.2 (by unfold OwnersValid_mut2; decide)

theorem kill_OwnersValid_mut3 :
    ¬ (OwnersValid_mut3 [⟨[], 10000⟩] ∧ OwnersValid_mut3 [⟨[], 100⟩, ⟨[], 9900⟩] ∧ OwnersValid_mut3 (List.replicate 8 ⟨[], 1250⟩)) :=
  fun h => absurd h.2.1 (by unfold OwnersValid_mut3; decide)

theorem kill_OwnersValid_mut4 :
    ¬ (OwnersValid_mut4 [⟨[], 10000⟩] ∧ OwnersValid_mut4 [⟨[], 100⟩, ⟨[], 9900⟩] ∧ OwnersValid_mut4 (List.replicate 8 ⟨[], 1250⟩)) :=
  fun h => absurd h.1 (by unfold OwnersValid_mut4; decide)

theorem kill_SharesValid_mut1 :
    ¬ (SharesValid_mut1 [⟨(100 * COIN : Int), [], []⟩, ⟨(maxMoney : Int), [], []⟩] ∧ SharesValid_mut1 (List.replicate 8 ⟨(100 * COIN : Int), [], []⟩)) :=
  fun h => absurd h.1 (by unfold SharesValid_mut1; decide)

theorem kill_SharesValid_mut2 :
    ¬ (SharesValid_mut2 [⟨(100 * COIN : Int), [], []⟩, ⟨(maxMoney : Int), [], []⟩] ∧ SharesValid_mut2 (List.replicate 8 ⟨(100 * COIN : Int), [], []⟩)) :=
  fun h => absurd h.2 (by unfold SharesValid_mut2; decide)

theorem kill_SharesValid_mut3 :
    ¬ (SharesValid_mut3 [⟨(100 * COIN : Int), [], []⟩, ⟨(maxMoney : Int), [], []⟩] ∧ SharesValid_mut3 (List.replicate 8 ⟨(100 * COIN : Int), [], []⟩)) :=
  fun h => absurd h.1 (by unfold SharesValid_mut3; decide)

theorem kill_SharesValid_mut4 :
    ¬ (SharesValid_mut4 [⟨(100 * COIN : Int), [], []⟩, ⟨(maxMoney : Int), [], []⟩] ∧ SharesValid_mut4 (List.replicate 8 ⟨(100 * COIN : Int), [], []⟩)) :=
  fun h => absurd h.1 (by unfold SharesValid_mut4; decide)

theorem kill_PayeeValid_mut1 :
    ¬ ∀ (st : MnState) (h : StateValid st),
      PayeeValid_mut1 (dmnPayeeOf st) :=
  fun h => absurd (h ⟨1, [1], 10000, [2], ⟨[], []⟩⟩ (by unfold StateValid OwnersValid SharesValid extAddrVersion; decide)) (by unfold PayeeValid_mut1 OwnersValid SharesValid; decide)

theorem kill_PayeeValid_mut2 :
    ¬ ∀ (st : MnState) (h : StateValid st),
      PayeeValid_mut2 (dmnPayeeOf st) :=
  fun h => absurd (h ⟨1, [1], 0, [], ⟨[], []⟩⟩ (by unfold StateValid OwnersValid SharesValid extAddrVersion; decide)) (by unfold PayeeValid_mut2 OwnersValid SharesValid; decide)

theorem kill_StateValid_mut1 :
    ¬ (StateValid_mut1 ⟨1, [1], 10000, [2], ⟨[], []⟩⟩ ∧ StateValid_mut1 ⟨3, [], 0, [], ⟨[], [⟨(100 * COIN : Int), [1], []⟩, ⟨(100 * COIN : Int), [2], []⟩]⟩⟩) :=
  fun h => absurd h.1 (by unfold StateValid_mut1 OwnersValid SharesValid extAddrVersion; decide)

theorem kill_StateValid_mut2 :
    ¬ (StateValid_mut2 ⟨1, [1], 10000, [2], ⟨[], []⟩⟩ ∧ StateValid_mut2 ⟨3, [], 0, [], ⟨[], [⟨(100 * COIN : Int), [1], []⟩, ⟨(100 * COIN : Int), [2], []⟩]⟩⟩) :=
  fun h => absurd h.2 (by unfold StateValid_mut2 OwnersValid SharesValid extAddrVersion; decide)

theorem kill_StateValid_mut3 :
    ¬ ∀ (st : MnState) (h : StateValid_mut3 st),
      PayeeValid (dmnPayeeOf st) :=
  fun h => absurd (h ⟨3, [], 0, [], ⟨[], []⟩⟩ (by unfold StateValid_mut3 OwnersValid SharesValid extAddrVersion; decide)) (by unfold PayeeValid OwnersValid SharesValid; decide)

theorem kill_StateValid_mut4 :
    ¬ ∀ (st : MnState) (h : StateValid_mut4 st),
      PayeeValid (dmnPayeeOf st) :=
  fun h => absurd (h ⟨3, [], 0, [], ⟨[], [⟨1, [1], []⟩]⟩⟩ (by unfold StateValid_mut4 OwnersValid SharesValid extAddrVersion; decide)) (by unfold PayeeValid OwnersValid SharesValid; decide)

end Dash.Coinbase
