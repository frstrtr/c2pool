import DashSpec.Model
import Solution.Helpers
import Mutants

/-! Proofs of the statements of Challenge.lean (the closed part of dash-coinbase). -/

namespace Dash.Coinbase

/-! ### 1. Subsidy -/

/-- The block reward and the treasury part add up to the subsidy. -/
theorem subsidy_split (h : Nat) : blockReward h + superblockPart h = nSubsidy h := by
  unfold blockReward superblockPart
  have := Nat.div_le_self (nSubsidy h) 5
  omega

/-- The subsidy never exceeds 5 COIN and the block reward never exceeds 4 COIN. -/
theorem subsidy_le (h : Nat) : nSubsidy h ≤ 5 * COIN ∧ blockReward h ≤ 4 * COIN := by
  have h1 : nSubsidy h ≤ 5 * COIN := reduce_le _ _
  refine ⟨h1, ?_⟩
  unfold blockReward superblockPart
  simp only [COIN] at *
  omega

/-- The block reward does not increase with height. -/
theorem blockReward_antitone {h h' : Nat} (hh : h ≤ h') : blockReward h' ≤ blockReward h := by
  have := nSubsidy_antitone hh
  unfold blockReward superblockPart
  omega

/-! ### 2. Platform share -/

/-- The platform share never exceeds the masternode share, so the masternode
payment after the burn is never negative. -/
theorem platform_le_mnShare (h mnrr fees : Nat) :
    platformReward h mnrr ≤ mnShare (blockReward h + fees) := by
  unfold platformReward mnShare
  split <;> omega

/-! ### 3. Masternode outputs conserve -/

/-- For an admitted payee and `0 <= platform <= mnReward <= MAX_MONEY`, no
masternode output is negative and the outputs add up to exactly `mnReward`
(the burn included in the EvoReward era). -/
theorem mnOutputs_conserve (mnReward platform : Int) (evo : Bool) (p : Payee)
    (hp : PayeeValid p) (h0 : 0 ≤ platform) (h1 : platform ≤ mnReward)
    (h2 : mnReward ≤ (maxMoney : Int)) :
    (∀ o ∈ mnOutputs mnReward platform evo (some p), 0 ≤ o.2) ∧
      totalI (mnOutputs mnReward platform evo (some p)) = mnReward := by
  have hk := hp.1
  have hM : (maxMoney : Int) = 2100000000000000 := by simp [maxMoney, COIN]
  cases evo
  · unfold mnOutputs
    simp only [Bool.false_eq_true, ite_false, List.nil_append]
    obtain ⟨hop0, hop1⟩ := operatorCut_bounds p mnReward hk (by omega)
    obtain ⟨hon, hos⟩ := owner_part p hp (mnReward - operatorCut p mnReward) (by omega) (by omega)
    refine ⟨?_, ?_⟩
    · intro o ho
      rcases List.mem_append.mp ho with ho | ho
      · exact hon o ho
      · split at ho
        · simp only [List.mem_singleton] at ho; subst ho; simp only; omega
        · simp at ho
    · rw [totalI_append, hos]
      split <;> simp [totalI] <;> omega
  · unfold mnOutputs
    simp only [ite_true]
    obtain ⟨hop0, hop1⟩ := operatorCut_bounds p (mnReward - platform) hk (by omega)
    obtain ⟨hon, hos⟩ := owner_part p hp (mnReward - platform - operatorCut p (mnReward - platform))
      (by omega) (by omega)
    refine ⟨?_, ?_⟩
    · intro o ho
      rcases List.mem_append.mp ho with ho | ho
      · rcases List.mem_append.mp ho with ho | ho
        · simp only [List.mem_singleton] at ho; subst ho; simp only; omega
        · exact hon o ho
      · split at ho
        · simp only [List.mem_singleton] at ho; subst ho; simp only; omega
        · simp at ho
    · rw [totalI_append, totalI_append, hos]
      split <;> simp [totalI] <;> omega

/-! ### 4. Owner and shared splits -/

/-- A shared masternode's split always adds up to the amount split. -/
theorem splitAmountByShares_sum (t : Int) (amounts : List Int) (hne : amounts ≠ []) :
    (splitAmountByShares t amounts).sum = t := by
  unfold splitAmountByShares
  rw [splitSharesGo_sum t _ amounts 0 hne]
  omega

/-- An owner payout list's split always adds up to the amount split. -/
theorem ownerSplit_sum (R : Int) (os : List OwnerPayout) (hne : os ≠ []) :
    totalI (ownerSplitGo R os 0) = R := by
  rw [ownerSplitGo_sum R os 0 hne]
  omega

/-- For a valid payout list and `R >= 0`, the last owner receives at least its
own truncated share and less than that plus the number of entries. -/
theorem ownerSplit_last (R : Int) (os : List OwnerPayout) (hR : 0 ≤ R)
    (hv : OwnersValid os) (last : OwnerPayout) (hl : os.getLast? = some last)
    (a : Int) (ha : (ownerSplitGo R os 0).getLast? = some (last.script, a)) :
    Int.tdiv (R * (last.reward : Int)) 10000 ≤ a ∧
      a < Int.tdiv (R * (last.reward : Int)) 10000 + os.length := by
  obtain ⟨hne, _, _, hsum⟩ := hv
  have hS : (os.map (fun o => (o.reward : Int))).sum = 10000 := by
    rw [← natCast_sum_map, hsum]; rfl
  obtain ⟨h1, h2⟩ := ownerSplitGo_last_inv R hR os 0 a last hl ha
  rw [hS] at h1 h2
  have hn : 1 ≤ os.length := by
    cases os with
    | nil => exact absurd rfl hne
    | cons _ _ => simp
  constructor <;> omega

/-! ### 5. Treasury -/

/-- An accepted treasury schedule pays only positive amounts and stays within
the superblock budget, so the coinbase value stays within the block reward,
the fees and that budget. -/
theorem superblock_within_budget (b : BlockIn) (cycle : Nat)
    (hacc : superblockAccepted b.superblock (superblockBudget b.height cycle) = true) :
    (∀ e ∈ b.superblock, 0 < e.2) ∧
      coinbaseValue b ≤ blockReward b.height + b.fees + superblockBudget b.height cycle := by
  unfold superblockAccepted at hacc
  simp only [Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at hacc
  obtain ⟨⟨⟨_, hall⟩, _⟩, hsum⟩ := hacc
  refine ⟨fun e he => ?_, ?_⟩
  · exact (hall e he).1
  · simp only [coinbaseValue, blockValue]
    omega

/-! ### Block value -/

theorem total_append {α : Type} (a b : List (α × Nat)) : total (a ++ b) = total a + total b := by
  simp [total, List.map_append, List.sum_append]

theorem total_emitted : ∀ (pays : List (Script × Nat)), total (emitted pays) = total pays
  | [] => rfl
  | e :: rest => by
    have ih := total_emitted rest
    by_cases h : e.2 = 0
    · simp [emitted, List.filter_cons, h, total] at ih ⊢; omega
    · simp [emitted, List.filter_cons, h, total] at ih ⊢; omega

theorem natTotal_of_nonneg {α : Type} : ∀ (L : List (α × Int)), (∀ e ∈ L, 0 ≤ e.2) →
    ((total ((L.filter (fun o => decide (0 < o.2))).map (fun o => (o.1, o.2.toNat))) : Nat) : Int) = totalI L
  | [], _ => rfl
  | e :: rest, h => by
    have ih := natTotal_of_nonneg rest (fun x hx => h x (List.mem_cons_of_mem _ hx))
    have he := h e (List.mem_cons_self ..)
    by_cases hp : 0 < e.2
    · simp [List.filter_cons, hp, total, totalI] at ih ⊢; omega
    · simp [List.filter_cons, hp, total, totalI] at ih ⊢; omega

/-- The masternode outputs of a block: non-negative, and at most the masternode share. -/
theorem mn_block (b : BlockIn) (hp : ∀ p, b.payee = some p → PayeeValid p)
    (hfees : b.fees ≤ 2 ^ 49 - 4 * COIN) :
    let outs := mnOutputs (mnPayment b + platformOf b) (platformOf b) (decide (0 < platformOf b)) b.payee
    (∀ e ∈ outs, 0 ≤ e.2) ∧ totalI outs ≤ (mnShare (blockValue b) : Int) := by
  simp only []
  have hpl : platformOf b ≤ mnShare (blockValue b) := platform_le_mnShare _ _ _
  have hbr := (subsidy_le b.height).2
  have hmn : (mnShare (blockValue b) : Int) ≤ (maxMoney : Int) := by
    simp only [mnShare, blockValue, maxMoney, COIN] at *
    rw [pow49] at hfees
    omega
  have hmr : mnPayment b + (platformOf b : Int) = (mnShare (blockValue b) : Int) := by
    unfold mnPayment; omega
  rw [hmr]
  cases hpay : b.payee with
  | none =>
    unfold mnOutputs
    by_cases h0 : 0 < platformOf b
    · simp [h0, totalI]; omega
    · simp [h0, totalI]
  | some p =>
    obtain ⟨h1, h2⟩ := mnOutputs_conserve (mnShare (blockValue b) : Int) (platformOf b : Int)
      (decide (0 < platformOf b)) p (hp p hpay) (by omega) (by omega) hmn
    exact ⟨h1, by omega⟩


/-! ### 7. Pool split conserves -/

/-- The miners' amounts and the donation add up to the worker payout. -/
theorem v36_conserves (w : WMap) (T wp : Nat) (don : Script)
    (hk : KeysDistinct w) (hw : total w ≤ T) :
    total (v36Amounts w T wp don).miners + (v36Amounts w T wp don).donation = wp := by
  rw [v36Amounts_eq]
  simp only []
  have hA := nodup_amtsOf (T := T) (wp := wp) hk
  have hle := total_amtsOf_le (wp := wp) hw
  generalize amtsOf w T wp = A at hA hle
  rcases movedOf_cases A wp don with ⟨hm, _⟩ | ⟨hm, _, _⟩ | ⟨s, a, hmem, ha, hc, hm⟩ | ⟨_, _, _, _, hm⟩
  · rw [hm]; have := split_don don A hA; simp only at this ⊢; omega
  · rw [hm]; have := split_don don A hA; simp only at this ⊢; omega
  · rw [hm]
    have h1 := split_don don _ (nodup_map_decAt (s := s) hA)
    have h2 := total_decAt ha A hA hmem
    simp only at h1 ⊢
    omega
  · rw [hm]; have := split_don don A hA; simp only at this ⊢; omega

/-! ### 6. Block value -/

/-- The coinbase value is the block reward plus the fees plus the treasury
total. -/
theorem coinbaseValue_eq (b : BlockIn) :
    coinbaseValue b = blockReward b.height + b.fees + total b.superblock := by
  rfl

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
  obtain ⟨hnn, hle⟩ := mn_block b hp hfees
  have hpk : total (packedPayments b) ≤ coinbaseValue b := by
    unfold packedPayments
    rw [total_append]
    have h1 := natTotal_of_nonneg _ hnn
    have h2 : mnShare (blockValue b) ≤ blockValue b := by unfold mnShare; omega
    simp only [coinbaseValue, total] at h1 ⊢
    omega
  have hlt : total (emitted (packedPayments b)) < 2 ^ 64 := by rw [total_emitted]; omega
  simp only [stratumOutputs]
  simp only [total] at hlt
  rw [Nat.mod_eq_of_lt hlt]
  rw [total_append, total_append]
  have hc := v36_conserves w T (coinbaseValue b - (List.map (fun x => x.snd) (emitted (packedPayments b))).sum) don hk hw
  have he := total_emitted (packedPayments b)
  simp only [total] at hc he hpk ⊢
  simp only [List.map_cons, List.map_nil, List.sum_cons, List.sum_nil]
  omega

/-! ### 8. Pool rounding -/

/-- Every miner amount is its floor share, or one less. -/
theorem v36_amount_bounds (w : WMap) (T wp : Nat) (don : Script) (hk : KeysDistinct w)
    (s : Script) (a : Nat) (hm : (s, a) ∈ (v36Amounts w T wp don).miners) :
    ∃ x, (s, x) ∈ w ∧ (a = v36WorkerAmount x wp T ∨ a + 1 = v36WorkerAmount x wp T) := by
  rw [v36Amounts_eq] at hm
  simp only [List.mem_filter] at hm
  have hm1 := hm.1
  rcases movedOf_cases (amtsOf w T wp) wp don with ⟨h, _⟩ | ⟨h, _, _⟩ | ⟨t, b, _, _, _, h⟩ | ⟨_, _, _, _, h⟩
  · rw [h] at hm1; obtain ⟨_, x, hx, hv⟩ := mem_amtsOf hm1; exact ⟨x, hx, Or.inl hv⟩
  · rw [h] at hm1; obtain ⟨_, x, hx, hv⟩ := mem_amtsOf hm1; exact ⟨x, hx, Or.inl hv⟩
  · rw [h] at hm1
    simp only [List.mem_map] at hm1
    obtain ⟨e, he, hde⟩ := hm1
    obtain ⟨hp, x, hx, hv⟩ := mem_amtsOf he
    unfold decAt at hde
    split at hde
    · simp only [Prod.mk.injEq] at hde
      obtain ⟨h1, h2⟩ := hde
      subst h1
      exact ⟨x, hx, Or.inr (by omega)⟩
    · subst hde; exact ⟨x, hx, Or.inl hv⟩
  · rw [h] at hm1; obtain ⟨_, x, hx, hv⟩ := mem_amtsOf hm1; exact ⟨x, hx, Or.inl hv⟩

/-- With a positive worker payout, the donation output carries at least one
unit. -/
theorem v36_donation_pos (w : WMap) (T wp : Nat) (don : Script)
    (hk : KeysDistinct w) (hw : total w ≤ T) (hwp : 0 < wp) :
    1 ≤ (v36Amounts w T wp don).donation := by
  rw [v36Amounts_eq]
  simp only []
  have hA := nodup_amtsOf (T := T) (wp := wp) hk
  have hle := total_amtsOf_le (wp := wp) hw
  have hpos : ∀ e ∈ amtsOf w T wp, 0 < e.2 := fun e he => (mem_amtsOf he).1
  generalize amtsOf w T wp = A at hA hle hpos
  rcases movedOf_cases A wp don with ⟨hm, hc⟩ | ⟨hm, hc, hf⟩ | ⟨s, a, hmem, ha, hc, hm⟩ | ⟨s, a, hmem, ha, hm⟩
  · rw [hm]; simp only; omega
  · rw [hm]
    have h1 := split_don don A hA
    have h0 : A.filter (fun e => e.1 != don && decide (0 < e.2)) = [] := by
      rw [List.filter_eq_nil_iff] at hf ⊢
      intro x hx hp
      exact hf x hx (by simp only [Bool.and_eq_true] at hp; exact hp.1)
    rw [h0] at h1
    simp only [total, List.map_nil, List.sum_nil] at h1 ⊢
    omega
  · rw [hm]; simp only; omega
  · exact absurd (hpos _ hmem) (by simp only; omega)

/-- The floor shares fall short of the exact shares by less than one unit per
entry: `F * T <= wp * W < (F + n) * T`, with `F` the sum of floor shares, `W`
the sum of weights and `n` the number of entries. -/
theorem v36_floor_deficit (w : WMap) (T wp : Nat) (hT : 0 < T) (hne : w ≠ []) :
    (w.map (fun e => v36WorkerAmount e.2 wp T)).sum * T ≤ wp * total w ∧
      wp * total w < ((w.map (fun e => v36WorkerAmount e.2 wp T)).sum + w.length) * T := by
  obtain ⟨h1, h2⟩ := list_floor_bounds wp T hT w
  refine ⟨h1, ?_⟩
  have hl : 0 < w.length := by
    cases w with
    | nil => exact absurd rfl hne
    | cons _ _ => simp
  rw [Nat.add_mul] at h2 ⊢
  omega

/-! ### 9. Pool monotonicity (optional) -/

theorem keys_unique {k : Script} {a b : Nat} : ∀ {L : List (Script × Nat)}, (L.map (·.1)).Nodup →
    (k, a) ∈ L → (k, b) ∈ L → a = b
  | [], _, h, _ => nomatch h
  | e :: rest, hn, ha, hb => by
    rw [List.map_cons, List.nodup_cons] at hn
    rcases List.mem_cons.mp ha with ha1 | ha1 <;> rcases List.mem_cons.mp hb with hb1 | hb1
    · exact (Prod.mk.inj (ha1.trans hb1.symm)).2
    · subst ha1; exact (hn.1 (List.mem_map.mpr ⟨(k, b), hb1, rfl⟩)).elim
    · subst hb1; exact (hn.1 (List.mem_map.mpr ⟨(k, a), ha1, rfl⟩)).elim
    · exact keys_unique hn.2 ha1 hb1

theorem find_of_mem {k : Script} {a : Nat} : ∀ {L : List (Script × Nat)}, (L.map (·.1)).Nodup →
    (k, a) ∈ L → L.find? (fun e => e.1 == k) = some (k, a)
  | [], _, h => nomatch h
  | e :: rest, hn, ha => by
    rw [List.map_cons, List.nodup_cons] at hn
    rcases List.mem_cons.mp ha with ha | ha
    · subst ha; simp
    · have hne : e.1 ≠ k := fun h => hn.1 (by rw [h]; exact List.mem_map.mpr ⟨_, ha, rfl⟩)
      simp [hne, find_of_mem hn.2 ha]

theorem nodup_filter_keys {M : List (Script × Nat)} (p : Script × Nat → Bool)
    (h : (M.map (·.1)).Nodup) : ((M.filter p).map (·.1)).Nodup :=
  List.Nodup.sublist ((List.filter_sublist (p := p) (l := M)).map (·.1)) h

theorem nodup_moved (w : WMap) (T wp : Nat) (don : Script) (hk : KeysDistinct w) :
    (((movedOf (amtsOf w T wp) wp don).1).map (·.1)).Nodup := by
  rcases movedOf_cases (amtsOf w T wp) wp don with ⟨h, _⟩ | ⟨h, _, _⟩ | ⟨t, b, _, _, _, h⟩ |
    ⟨_, _, _, _, h⟩ <;> rw [h]
  · exact nodup_amtsOf hk
  · exact nodup_amtsOf hk
  · exact nodup_map_decAt (nodup_amtsOf hk)
  · exact nodup_amtsOf hk

theorem decAt_fst (t : Script) (e : Script × Nat) : (decAt t e).1 = e.1 := by
  unfold decAt; split <;> rfl

theorem decAt_snd_ge (t : Script) (e : Script × Nat) : e.2 - 1 ≤ (decAt t e).2 := by
  unfold decAt; split <;> simp <;> omega

theorem amountOf_le (w : WMap) (T wp : Nat) (don : Script) (hk : KeysDistinct w) {s : Script} {x : Nat}
    (hx : (s, x) ∈ w) : amountOf (v36Amounts w T wp don) s ≤ v36WorkerAmount x wp T := by
  unfold amountOf
  cases hf : (v36Amounts w T wp don).miners.find? (fun e => e.1 == s) with
  | none => simp
  | some e =>
    have hm := List.mem_of_find?_eq_some hf
    have hks : e.1 = s := by simpa using List.find?_some hf
    obtain ⟨x', hx', hv⟩ := v36_amount_bounds w T wp don hk s e.2 (by rw [← hks]; exact hm)
    have := keys_unique hk hx hx'
    subst this
    simp; omega

theorem amountOf_ge (w : WMap) (T wp : Nat) (don : Script) (hk : KeysDistinct w) {s : Script} {x : Nat}
    (hs : s ≠ don) (hx : (s, x) ∈ w) :
    v36WorkerAmount x wp T - 1 ≤ amountOf (v36Amounts w T wp don) s := by
  by_cases hA : v36WorkerAmount x wp T ≤ 1
  · omega
  have hT : T ≠ 0 := by intro h; subst h; simp [v36WorkerAmount] at hA
  have hmem : (s, v36WorkerAmount x wp T) ∈ amtsOf w T wp := by
    unfold amtsOf; simp only [hT, ↓reduceIte]; rw [List.mem_filter, List.mem_map]
    exact ⟨⟨(s, x), hx, rfl⟩, by simp; omega⟩
  generalize v36WorkerAmount x wp T = A at hA hmem ⊢
  have hmv : ∃ a', (s, a') ∈ (movedOf (amtsOf w T wp) wp don).1 ∧ A - 1 ≤ a' := by
    rcases movedOf_cases (amtsOf w T wp) wp don with ⟨h, _⟩ | ⟨h, _, _⟩ | ⟨t, b, _, _, _, h⟩ |
      ⟨_, _, _, _, h⟩ <;> rw [h]
    · exact ⟨_, hmem, by omega⟩
    · exact ⟨_, hmem, by omega⟩
    · refine ⟨(decAt t (s, A)).2, ?_, decAt_snd_ge t (s, A)⟩
      have hmm : decAt t (s, A) ∈ (amtsOf w T wp).map (decAt t) := List.mem_map.mpr ⟨_, hmem, rfl⟩
      have he : (s, (decAt t (s, A)).2) = decAt t (s, A) := Prod.ext (decAt_fst t (s, A)).symm rfl
      rw [he]; exact hmm
    · exact ⟨_, hmem, by omega⟩
  obtain ⟨a', ha', hle⟩ := hmv
  have hmin : (s, a') ∈ (v36Amounts w T wp don).miners := by
    rw [v36Amounts_eq]; simp only [List.mem_filter]
    refine ⟨ha', ?_⟩; simp [hs]; omega
  have hnd := nodup_filter_keys (fun e => e.1 != don && decide (0 < e.2)) (nodup_moved w T wp don hk)
  have hf := find_of_mem (L := (v36Amounts w T wp don).miners) (by rw [v36Amounts_eq]; exact hnd) hmin
  unfold amountOf; rw [hf]; simp; omega

theorem zip_keys : ∀ {L₁ L₂ : WMap}, L₁.map (·.1) = L₂.map (·.1) →
    ∀ e₁ e₂, (e₁, e₂) ∈ L₁.zip L₂ → e₁.1 = e₂.1
  | [], _, _, _, _, h => by simp at h
  | _ :: _, [], hk, _, _, _ => by simp at hk
  | a :: l, b :: m, hk, e₁, e₂, h => by
    simp only [List.map_cons, List.cons.injEq] at hk
    simp only [List.zip_cons_cons, List.mem_cons, Prod.mk.injEq] at h
    rcases h with ⟨rfl, rfl⟩ | h
    · exact hk.1
    · exact zip_keys hk.2 e₁ e₂ h

theorem map_floor_eq (wp T : Nat) : ∀ {L₁ L₂ : WMap}, L₁.map (·.1) = L₂.map (·.1) →
    (∀ e₁ e₂, (e₁, e₂) ∈ L₁.zip L₂ → v36WorkerAmount e₁.2 wp T = v36WorkerAmount e₂.2 wp T) →
    L₁.map (fun e => (e.1, v36WorkerAmount e.2 wp T)) = L₂.map (fun e => (e.1, v36WorkerAmount e.2 wp T))
  | [], [], _, _ => rfl
  | [], _ :: _, hk, _ => by simp at hk
  | _ :: _, [], hk, _ => by simp at hk
  | a :: l, b :: m, hk, h => by
    simp only [List.map_cons, List.cons.injEq] at hk ⊢
    refine ⟨?_, map_floor_eq wp T hk.2 (fun e₁ e₂ he => h e₁ e₂ (by simp [List.zip_cons_cons, he]))⟩
    rw [hk.1, h a b (by simp [List.zip_cons_cons])]


/-- Raise one miner's weight, every other weight and `T` unchanged: its amount
does not go down. -/
theorem v36_mono (w₁ w₂ : WMap) (T wp : Nat) (don s : Script)
    (hk : KeysDistinct w₁) (hkeys : w₁.map (·.1) = w₂.map (·.1))
    (hsame : ∀ e₁ e₂, (e₁, e₂) ∈ w₁.zip w₂ → e₁.1 ≠ s → e₁.2 = e₂.2)
    (hup : ∀ e₁ e₂, (e₁, e₂) ∈ w₁.zip w₂ → e₁.1 = s → e₁.2 ≤ e₂.2)
    (hw : total w₂ ≤ T) (hs : s ≠ don) :
    amountOf (v36Amounts w₁ T wp don) s ≤ amountOf (v36Amounts w₂ T wp don) s := by
  have hk2 : KeysDistinct w₂ := by unfold KeysDistinct at *; rw [← hkeys]; exact hk
  by_cases heq : ∀ e₁ e₂, (e₁, e₂) ∈ w₁.zip w₂ → v36WorkerAmount e₁.2 wp T = v36WorkerAmount e₂.2 wp T
  · have hm := map_floor_eq wp T hkeys heq
    have hA : amtsOf w₁ T wp = amtsOf w₂ T wp := by unfold amtsOf; rw [hm]
    have hv : v36Amounts w₁ T wp don = v36Amounts w₂ T wp don := by
      rw [v36Amounts_eq, v36Amounts_eq, hA]
    rw [hv]
    all_goals exact Nat.le_refl _
  · have hex : ∃ e₁ e₂, (e₁, e₂) ∈ w₁.zip w₂ ∧
        v36WorkerAmount e₁.2 wp T ≠ v36WorkerAmount e₂.2 wp T :=
      Classical.byContradiction fun hn =>
        heq (fun e₁ e₂ he => Classical.byContradiction fun hne => hn ⟨e₁, e₂, he, hne⟩)
    obtain ⟨e₁, e₂, hz, hne⟩ := hex
    have hk12 := zip_keys hkeys e₁ e₂ hz
    have hs1 : e₁.1 = s := Classical.byContradiction fun hns =>
      hne (by rw [hsame e₁ e₂ hz hns])
    have hle := hup e₁ e₂ hz hs1
    have hfl : v36WorkerAmount e₁.2 wp T ≤ v36WorkerAmount e₂.2 wp T := by
      unfold v36WorkerAmount; exact Nat.div_le_div_right (Nat.mul_le_mul_right _ hle)
    have hm1 : (s, e₁.2) ∈ w₁ := by rw [← hs1]; exact (List.of_mem_zip hz).1
    have hm2 : (s, e₂.2) ∈ w₂ := by rw [← hs1, hk12]; exact (List.of_mem_zip hz).2
    have u := amountOf_le w₁ T wp don hk hm1
    have l := amountOf_ge w₂ T wp don hk2 hs hm2
    omega

/-! ### 10. Credit pool -/

/-- With no asset lock or unlock in the block, the committed credit-pool
balance moves by exactly the platform share. -/
theorem creditPool_platform_only (prev : Int) (h mnrr : Nat) :
    creditPoolNext prev (platformReward h mnrr) [] 0 = prev + platformReward h mnrr := by
  simp [creditPoolNext]

/-! ### 11. Widths -/

/-- The subsidy and block reward fit `int64_t`. -/
theorem widths_subsidy (h : Nat) : nSubsidy h < 2 ^ 63 ∧ blockReward h < 2 ^ 63 := by
  obtain ⟨h1, h2⟩ := subsidy_le h
  simp only [COIN] at h1 h2
  rw [pow63]
  omega

/-- With fees at most 2^49 - 4 COIN, `block_value * 3` and the masternode share
times any basis-point rate up to 10000 fit `int64_t`. -/
theorem widths_mn (h fees r : Nat) (hf : fees ≤ 2 ^ 49 - 4 * COIN) (hr : r ≤ 10000) :
    (blockReward h + fees) * 3 < 2 ^ 63 ∧ mnShare (blockReward h + fees) * r < 2 ^ 63 := by
  have hb := (subsidy_le h).2
  simp only [COIN] at hb hf
  rw [pow49] at hf
  rw [pow63]
  refine ⟨by omega, ?_⟩
  unfold mnShare
  have hm : (blockReward h + fees) * 3 / 4 ≤ 422212465065984 := by omega
  calc (blockReward h + fees) * 3 / 4 * r ≤ 422212465065984 * 10000 := Nat.mul_le_mul hm hr
    _ < 9223372036854775808 := by decide

/-- `ProRataFloor` on in-range operands: the product fits 128 bits and the
64-bit read of the quotient is the exact floor. -/
theorem widths_proRata (t x wt : Int) (ht0 : 0 ≤ t) (ht : t ≤ (maxMoney : Int))
    (hx0 : 0 ≤ x) (hx : x ≤ wt) (hwt : 0 < wt) (hwt' : wt < 2 ^ 63) :
    u64 t * u64 x < 2 ^ 128 ∧ proRataFloor t x wt = t * x / wt := by
  have hM : (maxMoney : Int) = 2100000000000000 := by simp [maxMoney, COIN]
  have ht64 : t < 2 ^ 64 := by rw [hM] at ht; omega
  have hx64 : x < 2 ^ 63 := by omega
  have hu_t : u64 t = t.toNat := by
    unfold u64; rw [Int.emod_eq_of_lt ht0 ht64]
  have hu_x : u64 x = x.toNat := by
    unfold u64; rw [Int.emod_eq_of_lt hx0 (by omega)]
  have hu_w : u64 wt = wt.toNat := by
    unfold u64; rw [Int.emod_eq_of_lt (by omega) (by omega)]
  have htn : t.toNat < 2 ^ 64 := by omega
  have hxn : x.toNat < 2 ^ 64 := by omega
  refine ⟨?_, ?_⟩
  · rw [hu_t, hu_x]
    calc t.toNat * x.toNat < 2 ^ 64 * 2 ^ 64 := Nat.mul_lt_mul'' htn hxn
      _ = 2 ^ 128 := by rw [← Nat.pow_add]
  · unfold proRataFloor
    rw [hu_t, hu_x, hu_w]
    have hle : t.toNat * x.toNat / wt.toNat ≤ t.toNat :=
      Nat.div_le_of_le_mul (by rw [Nat.mul_comm wt.toNat]; exact Nat.mul_le_mul_left _ (by omega))
    have hq : t.toNat * x.toNat / wt.toNat < 2 ^ 63 := by rw [hM] at ht; omega
    unfold i64
    rw [Nat.mod_eq_of_lt (by omega), ite_eq_left_iff.mpr (fun h => absurd hq h)]
    rw [Int.natCast_ediv, Int.natCast_mul, Int.toNat_of_nonneg ht0, Int.toNat_of_nonneg hx0,
      Int.toNat_of_nonneg (by omega)]

/-- `v36_worker_amount` on in-range operands: the product fits 512 bits and the
quotient fits 64 bits (the overflow refusal is never taken). -/
theorem widths_v36 (x T wp : Nat) (hx : x < 2 ^ 288) (hwp : wp < 2 ^ 64) (hxT : x ≤ T)
    (hT : 0 < T) :
    x * wp < 2 ^ 512 ∧ v36WorkerAmount x wp T < 2 ^ 64 := by
  refine ⟨?_, ?_⟩
  · calc x * wp ≤ x * 2 ^ 64 := Nat.mul_le_mul_left _ (Nat.le_of_lt hwp)
      _ < 2 ^ 288 * 2 ^ 64 := Nat.mul_lt_mul_of_pos_right hx (Nat.two_pow_pos 64)
      _ = 2 ^ 352 := by rw [← Nat.pow_add]
      _ ≤ 2 ^ 512 := Nat.pow_le_pow_right (by decide) (by decide)
  · unfold v36WorkerAmount
    have : x * wp / T ≤ wp := Nat.div_le_of_le_mul (by rw [Nat.mul_comm T wp, Nat.mul_comm x wp]; exact Nat.mul_le_mul_left _ hxT)
    omega

/-! ### 12. No division by zero -/

/-- Valid collateral shares have a positive total, so the shared split never
divides by zero. -/
theorem shares_total_pos (ss : List CollShare) (hv : SharesValid ss) :
    0 < (ss.map (·.amount)).sum := by
  obtain ⟨hlen, _, hall⟩ := hv
  match ss, hlen, hall with
  | s :: rest, _, hall =>
    simp only [List.map_cons, List.sum_cons]
    have h1 := (hall s (List.mem_cons_self ..)).1
    have h2 := sum_nonneg_int rest (·.amount)
      (fun a ha => Int.le_trans (by simp [COIN]) (hall a (List.mem_cons_of_mem _ ha)).1)
    simp only [COIN] at h1
    omega

/-- With a zero total weight the split divides nothing: no miner output, and the
whole worker payout goes to the donation. -/
theorem v36_zero_total (w : WMap) (wp : Nat) (don : Script) :
    (v36Amounts w 0 wp don).miners = [] ∧ (v36Amounts w 0 wp don).donation = wp := by
  by_cases hw : wp = 0 <;> simp [v36Amounts, hw]

/-! ### 13. Determinism -/

/-- The weight map does not depend on the order the contributions arrive in. -/
theorem accum_perm {l₁ l₂ : List (Script × Nat)} (h : l₁.Perm l₂) : accum l₁ = accum l₂ := by
  induction h with
  | nil => rfl
  | cons x _ ih => show insertAdd x (accum _) = insertAdd x (accum _); rw [ih]
  | swap x y l => exact insertAdd_comm y x (accum l)
  | trans _ _ ih1 ih2 => exact ih1.trans ih2

/-! ### 14. Builder agreement -/

/-- The share's generation transaction and the stratum coinbase emit the same
outputs whenever the emitted payments total less than 2^64. -/
theorem builders_agree (subsidy : Nat) (pays : List (Script × Nat)) (w : WMap) (T : Nat)
    (don : Script) (h : total (emitted pays) < 2 ^ 64) :
    gentxOutputs subsidy pays w T don = some (stratumOutputs subsidy pays w T don) := by
  simp only [total] at h
  have h1 : ¬ 2 ^ 64 ≤ (List.map (fun x => x.snd) (emitted pays)).sum := Nat.not_le.mpr h
  have h2 : (List.map (fun x => x.snd) (emitted pays)).sum % 2 ^ 64 =
      (List.map (fun x => x.snd) (emitted pays)).sum := Nat.mod_eq_of_lt h
  simp only [gentxOutputs, stratumOutputs, h1, h2, ite_false]

/-! ### 15. v24: the payee match -/

theorem removeFirstOpt_none_iff (x : TxOut) : ∀ (l : List TxOut), removeFirstOpt x l = none ↔ x ∉ l
  | [] => by simp [removeFirstOpt]
  | y :: ys => by
    by_cases h : y = x
    · subst h; simp [removeFirstOpt]
    · have ih := removeFirstOpt_none_iff x ys
      simp only [removeFirstOpt, h, if_false, Option.map_eq_none_iff, ih, List.mem_cons]
      constructor
      · intro hx hc; rcases hc with hc | hc
        · exact h hc.symm
        · exact hx hc
      · intro hx hc; exact hx (Or.inr hc)

theorem removeFirstOpt_count (x : TxOut) : ∀ (l l' : List TxOut), removeFirstOpt x l = some l' →
    ∀ y, l.count y = l'.count y + (if x == y then 1 else 0)
  | [], _, h => by simp [removeFirstOpt] at h
  | z :: zs, l', h => by
    intro y
    by_cases hz : z = x
    · subst hz
      simp only [removeFirstOpt, if_true, Option.some.injEq] at h
      subst h
      simp [List.count_cons]
    · simp only [removeFirstOpt, hz, if_false] at h
      cases hr : removeFirstOpt x zs with
      | none => simp [hr] at h
      | some zs' =>
        simp only [hr, Option.map_some, Option.some.injEq] at h
        subst h
        have ih := removeFirstOpt_count x zs zs' hr y
        simp only [List.count_cons, ih]
        omega

theorem findStrictGo_none_iff : ∀ (e a : List TxOut) (i : Nat),
    findStrictGo e a i = none ↔ ∀ x, e.count x ≤ a.count x
  | [], a, i => by simp [findStrictGo]
  | x :: es, a, i => by
    simp only [findStrictGo]
    cases hr : removeFirstOpt x a with
    | none =>
      have hx : x ∉ a := (removeFirstOpt_none_iff x a).1 hr
      simp only [reduceCtorEq, false_iff, Classical.not_forall, Nat.not_le]
      refine ⟨x, ?_⟩
      have h0 : a.count x = 0 := List.count_eq_zero.2 hx
      simp [List.count_cons, h0]
    | some a' =>
      simp only
      rw [findStrictGo_none_iff es a' (i + 1)]
      have hc := removeFirstOpt_count x a a' hr
      constructor
      · intro h y
        have := h y; have := hc y
        simp only [List.count_cons]
        omega
      · intro h y
        have h1 := h y; have h2 := hc y
        simp only [List.count_cons] at h1
        omega

theorem findLooseGo_none_iff (a : List TxOut) : ∀ (e : List TxOut) (i : Nat),
    findLooseGo a e i = none ↔ ∀ x ∈ e, x ∈ a
  | [], i => by simp [findLooseGo]
  | x :: es, i => by
    simp only [findLooseGo]
    by_cases hx : x ∈ a
    · simp only [hx, if_true, findLooseGo_none_iff a es (i + 1), List.mem_cons, forall_eq_or_imp,
        true_and]
    · simp [hx]

/-- The strict match succeeds exactly when the coinbase carries every expected
output at least as many times as it is expected. -/
theorem findUnmatched_strict_iff (e a : List TxOut) :
    findUnmatched true e a = none ↔ ∀ x, e.count x ≤ a.count x := by
  simp only [findUnmatched, if_true]
  exact findStrictGo_none_iff e a 0

/-- The loose match succeeds exactly when the coinbase carries every expected
output at least once. -/
theorem findUnmatched_loose_iff (e a : List TxOut) :
    findUnmatched false e a = none ↔ ∀ x ∈ e, x ∈ a := by
  simp only [findUnmatched]
  exact findLooseGo_none_iff a e 0

theorem findUnmatched_self (strict : Bool) (e pre post : List TxOut) :
    findUnmatched strict e (pre ++ e ++ post) = none := by
  cases strict
  · rw [findUnmatched_loose_iff]
    intro x hx; simp [hx]
  · rw [findUnmatched_strict_iff]
    intro x; simp only [List.count_append]; omega

theorem findUnmatched_strict_loose (e a : List TxOut) (h : findUnmatched true e a = none) :
    findUnmatched false e a = none := by
  rw [findUnmatched_strict_iff] at h
  rw [findUnmatched_loose_iff]
  intro x hx
  have h1 : 0 < e.count x := List.count_pos_iff.2 hx
  have h2 := h x
  exact List.count_pos_iff.1 (by omega)

theorem findLooseGo_some : ∀ (e a : List TxOut) (i k : Nat), findLooseGo a e i = some (i + k) →
    ∃ hk : k < e.length, e[k] ∉ a ∧ ∀ (j : Nat) (hj : j < k), e[j]'(Nat.lt_trans hj hk) ∈ a
  | [], a, i, k, h => by simp [findLooseGo] at h
  | x :: es, a, i, k, h => by
    simp only [findLooseGo] at h
    by_cases hx : x ∈ a
    · simp only [hx, if_true] at h
      have hge : 1 ≤ k := by
        rcases Nat.eq_zero_or_pos k with h0 | h0
        · subst h0
          exfalso
          have := findLooseGo_ge a es (i + 1) i h
          omega
        · exact h0
      obtain ⟨k', rfl⟩ : ∃ k', k = k' + 1 := ⟨k - 1, by omega⟩
      have h' : findLooseGo a es (i + 1) = some (i + 1 + k') := by
        rw [h]; congr 1; omega
      obtain ⟨hk, hn, hp⟩ := findLooseGo_some es a (i + 1) k' h'
      refine ⟨by simp; omega, by simpa using hn, ?_⟩
      intro j hj
      cases j with
      | zero => simpa using hx
      | succ j => simpa using hp j (by omega)
    · simp only [hx, if_false, Option.some.injEq] at h
      have : k = 0 := by omega
      subst this
      exact ⟨by simp, by simpa using hx, fun j hj => absurd hj (Nat.not_lt_zero _)⟩
where
  findLooseGo_ge (a : List TxOut) : ∀ (e : List TxOut) (i j : Nat), findLooseGo a e i = some j → i ≤ j
    | [], _, _, h => by simp [findLooseGo] at h
    | x :: es, i, j, h => by
      simp only [findLooseGo] at h
      split at h
      · have := findLooseGo_ge a es (i + 1) j h; omega
      · simp only [Option.some.injEq] at h; omega

theorem findUnmatched_loose_first (e a : List TxOut) (i : Nat)
    (h : findUnmatched false e a = some i) :
    ∃ hi : i < e.length, e[i] ∉ a ∧ ∀ (j : Nat) (hj : j < i), e[j]'(Nat.lt_trans hj hi) ∈ a := by
  simp only [findUnmatched] at h
  exact findLooseGo_some e a 0 i (by simpa using h)

theorem findStrictGo_ge : ∀ (e a : List TxOut) (i j : Nat), findStrictGo e a i = some j → i ≤ j
  | [], _, _, _, h => by simp [findStrictGo] at h
  | x :: es, a, i, j, h => by
    simp only [findStrictGo] at h
    split at h
    · simp only [Option.some.injEq] at h; omega
    · have := findStrictGo_ge es _ (i + 1) j h; omega

theorem findStrictGo_some : ∀ (e a : List TxOut) (i k : Nat), findStrictGo e a i = some (i + k) →
    ∃ hk : k < e.length, a.count e[k] < (e.take (k + 1)).count e[k] ∧
      ∀ x, (e.take k).count x ≤ a.count x
  | [], a, i, k, h => by simp [findStrictGo] at h
  | x :: es, a, i, k, h => by
    simp only [findStrictGo] at h
    cases hr : removeFirstOpt x a with
    | none =>
      rw [hr] at h
      simp only [Option.some.injEq] at h
      have : k = 0 := by omega
      subst this
      have hx : x ∉ a := (removeFirstOpt_none_iff x a).1 hr
      have h0 : a.count x = 0 := List.count_eq_zero.2 hx
      refine ⟨by simp, ?_, by simp⟩
      simp [h0]
    | some a' =>
      rw [hr] at h
      simp only at h
      have hge := findStrictGo_ge es a' (i + 1) (i + k) h
      obtain ⟨k', rfl⟩ : ∃ k', k = k' + 1 := ⟨k - 1, by omega⟩
      have h' : findStrictGo es a' (i + 1) = some (i + 1 + k') := by
        rw [h]; congr 1; omega
      obtain ⟨hk, hlt, hpre⟩ := findStrictGo_some es a' (i + 1) k' h'
      have hc := removeFirstOpt_count x a a' hr
      have hb : k' + 1 < (x :: es).length := by simp; omega
      refine ⟨hb, ?_, ?_⟩
      · have h2 := hc es[k']
        simp only [List.getElem_cons_succ, List.take_succ_cons, List.count_cons]
        omega
      · intro y
        have h1 := hpre y; have h2 := hc y
        simp only [List.take_succ_cons, List.count_cons]
        omega

theorem findUnmatched_strict_first (e a : List TxOut) (i : Nat)
    (h : findUnmatched true e a = some i) :
    ∃ hi : i < e.length, a.count e[i] < (e.take (i + 1)).count e[i] ∧
      ∀ x, (e.take i).count x ≤ a.count x := by
  simp only [findUnmatched, if_true] at h
  exact findStrictGo_some e a 0 i (by simpa using h)

/-! ### 16. v24: the payee of a masternode state -/

theorem dmnPayeeOf_valid (st : MnState) (h : StateValid st) : PayeeValid (dmnPayeeOf st) := by
  obtain ⟨hop, hleg, hlist, hsh⟩ := h
  refine ⟨hop, ?_, hsh⟩
  intro hs
  simp only [dmnPayeeOf, ownerPayoutsOf]
  split
  · exact hlist (by assumption) hs
  · refine ⟨by simp, by simp, ?_, by simp⟩
    intro o ho; simp at ho; subst ho; simp

theorem dmnPayeeOf_ext (st : MnState) (hv : extAddrVersion ≤ st.nVersion) :
    dmnPayeeOf st = { operatorReward := st.operatorReward, operatorScript := st.operatorScript,
                      shares := st.v24.shares, owners := st.v24.payouts } := by
  simp [dmnPayeeOf, ownerPayoutsOf, hv]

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
  have hno : ¬ extAddrVersion ≤ st.nVersion := by omega
  have hown : (dmnPayeeOf st).owners = [⟨st.scriptPayout, 10000⟩] := by
    simp [dmnPayeeOf, ownerPayoutsOf, hno]
  have hsh : (dmnPayeeOf st).shares = [] := by simp [dmnPayeeOf, hs]
  simp only [mnOutputs, hsh, List.isEmpty_nil, if_true, hown, ownerSplitGo, Int.sub_zero]
  simp only [List.filter_cons, List.filter_nil, decide_eq_true_eq]
  simp [dmnPayeeOf]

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
  have he : st.v24.shares.isEmpty = false := by
    cases h : st.v24.shares with
    | nil => exact absurd h hs
    | cons _ _ => rfl
  simp only [mnOutputs, dmnPayeeOf, he, Bool.false_eq_true, if_false]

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
  have hown : (dmnPayeeOf st).owners = st.v24.payouts := by simp [dmnPayeeOf, ownerPayoutsOf, hv]
  have hsh : (dmnPayeeOf st).shares = [] := by simp [dmnPayeeOf, hs]
  simp only [mnOutputs, hsh, List.isEmpty_nil, if_true, hown]
  simp [dmnPayeeOf]

theorem dmnPayeeOf_conserve (st : MnState) (mnReward platform : Int) (evo : Bool)
    (hst : StateValid st) (h0 : 0 ≤ platform) (h1 : platform ≤ mnReward)
    (h2 : mnReward ≤ (maxMoney : Int)) :
    (∀ o ∈ mnOutputs mnReward platform evo (some (dmnPayeeOf st)), 0 ≤ o.2) ∧
      totalI (mnOutputs mnReward platform evo (some (dmnPayeeOf st))) = mnReward :=
  mnOutputs_conserve mnReward platform evo (dmnPayeeOf st) (dmnPayeeOf_valid st hst) h0 h1 h2

/-! ### 17. Statements added for the model mutants -/

theorem platformReward_on (h mnrr : Nat) (hh : mnrr ≤ h) :
    platformReward h mnrr = mnShare (blockReward h) * 375 / 1000 := by
  unfold platformReward
  rw [if_neg (Nat.not_lt.2 hh)]

theorem superblockAccepted_iff (sched : List (Script × Nat)) (budget : Nat) :
    superblockAccepted sched budget = true ↔
      sched ≠ [] ∧ (∀ p ∈ sched, 0 < p.2 ∧ p.1 ≠ []) ∧ 0 < budget ∧
        (sched.map (·.2)).sum ≤ budget := by
  simp [superblockAccepted, List.all_eq_true, List.isEmpty_iff, and_assoc]

theorem packedPayments_total (b : BlockIn) (hp : ∀ p, b.payee = some p → PayeeValid p)
    (hs : b.payee ≠ none) (hfees : b.fees ≤ 2 ^ 49 - 4 * COIN) :
    total (packedPayments b) = mnShare (blockValue b) + total b.superblock := by
  have hpl : platformOf b ≤ mnShare (blockValue b) := platform_le_mnShare _ _ _
  have hbr := (subsidy_le b.height).2
  have hmn : (mnShare (blockValue b) : Int) ≤ (maxMoney : Int) := by
    simp only [mnShare, blockValue, maxMoney, COIN] at *
    rw [pow49] at hfees
    omega
  have hmr : mnPayment b + (platformOf b : Int) = (mnShare (blockValue b) : Int) := by
    unfold mnPayment; omega
  simp only [packedPayments]
  rw [hmr, total_append]
  cases hpay : b.payee with
  | none => exact absurd hpay hs
  | some p =>
    obtain ⟨h1, h2⟩ := mnOutputs_conserve (mnShare (blockValue b) : Int) (platformOf b : Int)
      (decide (0 < platformOf b)) p (hp p hpay) (by omega) (by omega) hmn
    have h3 := natTotal_of_nonneg _ h1
    rw [h2] at h3
    omega

theorem total_amtsOf_eq {w : WMap} {T wp : Nat} (hT : T ≠ 0) :
    total (amtsOf w T wp) = (w.map (fun e => v36WorkerAmount e.2 wp T)).sum := by
  unfold amtsOf
  rw [if_neg hT, total_filter_pos]
  simp [total, List.map_map, Function.comp_def]

theorem not_mem_keys_amtsOf {w : WMap} {T wp : Nat} {d : Script} (hd : ∀ e ∈ w, e.1 ≠ d) :
    d ∉ (amtsOf w T wp).map (·.1) := by
  intro hm
  obtain ⟨e, he, hed⟩ := List.mem_map.1 hm
  obtain ⟨_, x, hx, _⟩ := mem_amtsOf he
  exact hd _ hx hed

theorem v36_donation_rem (w : WMap) (T wp : Nat) (don : Script) (hT : 0 < T)
    (hd : ∀ e ∈ w, e.1 ≠ don)
    (hlt : (w.map (fun e => v36WorkerAmount e.2 wp T)).sum < wp) :
    (v36Amounts w T wp don).donation = wp - (w.map (fun e => v36WorkerAmount e.2 wp T)).sum := by
  have hT' : T ≠ 0 := by omega
  have htot := total_amtsOf_eq (w := w) (wp := wp) hT'
  have hdn := not_mem_keys_amtsOf (T := T) (wp := wp) hd
  rw [v36Amounts_eq]
  rcases movedOf_cases (amtsOf w T wp) wp don with ⟨h, _⟩ | ⟨_, hc, _⟩ | ⟨_, _, _, _, hc, _⟩ |
    ⟨_, _, _, _, h⟩
  · simp only [h, find_none_of_not_mem hdn, Option.map_none, Option.getD_none]
    omega
  · obtain ⟨hc1, _⟩ := hc; omega
  · obtain ⟨hc1, _⟩ := hc; omega
  · simp only [h, find_none_of_not_mem hdn, Option.map_none, Option.getD_none]
    omega

theorem v36_miners_pos (w : WMap) (T wp : Nat) (don : Script) :
    ∀ e ∈ (v36Amounts w T wp don).miners, 0 < e.2 ∧ e.1 ≠ don := by
  intro e he
  rw [v36Amounts_eq] at he
  have h2 := (List.mem_filter.1 he).2
  simp only [Bool.and_eq_true, bne_iff_ne, ne_eq, decide_eq_true_eq] at h2
  exact ⟨h2.2, h2.1⟩

theorem largestGo_max_keep (m : Script × Nat) : ∀ (L : List (Script × Nat)),
    (∀ e ∈ L, e = m ∨ e.2 < m.2) → largestGo (some m) L = some m
  | [], _ => rfl
  | e :: rest, h => by
    simp only [largestGo]
    have ih := largestGo_max_keep m rest (fun x hx => h x (List.mem_cons_of_mem _ hx))
    rcases h e (List.mem_cons_self ..) with heq | he
    · rw [heq]; split <;> exact ih
    · have h1 : ¬ m.2 < e.2 := by omega
      have h2 : (e.2 == m.2) = false := by simp; omega
      simp [h1, h2, ih]

theorem largestGo_max_find (m : Script × Nat) : ∀ (acc : Option (Script × Nat)) (L : List (Script × Nat)),
    m ∈ L → (∀ e ∈ L, e = m ∨ e.2 < m.2) → (∀ b, acc = some b → b.2 < m.2) →
    largestGo acc L = some m
  | _, [], hm, _, _ => nomatch hm
  | none, e :: rest, hm, h, _ => by
    simp only [largestGo]
    rcases h e (List.mem_cons_self ..) with heq | he
    · rw [heq]; exact largestGo_max_keep m rest (fun x hx => h x (List.mem_cons_of_mem _ hx))
    · rcases List.mem_cons.1 hm with hme | hm'
      · rw [hme] at he; omega
      · exact largestGo_max_find m (some e) rest hm' (fun x hx => h x (List.mem_cons_of_mem _ hx))
          (fun b hb => by cases hb; exact he)
  | some b, e :: rest, hm, h, hb => by
    have hb' := hb b rfl
    simp only [largestGo]
    rcases h e (List.mem_cons_self ..) with heq | he
    · rw [heq]
      have hc : (decide (b.2 < m.2) || (m.2 == b.2 && scriptLt b.1 m.1)) = true := by simp [hb']
      rw [if_pos hc]
      exact largestGo_max_keep m rest (fun x hx => h x (List.mem_cons_of_mem _ hx))
    · rcases List.mem_cons.1 hm with hme | hm'
      · rw [hme] at he; omega
      · apply largestGo_max_find m _ rest hm' (fun x hx => h x (List.mem_cons_of_mem _ hx))
        intro c hc
        split at hc <;> (cases hc; omega)

theorem exists_pos_of_sum_pos {α : Type} (f : α → Nat) : ∀ (l : List α), 0 < (l.map f).sum →
    ∃ a ∈ l, 0 < f a
  | [], h => by simp at h
  | a :: l, h => by
    by_cases ha : 0 < f a
    · exact ⟨a, List.mem_cons_self .., ha⟩
    · obtain ⟨b, hb, hb'⟩ := exists_pos_of_sum_pos f l (by simp at h; omega)
      exact ⟨b, List.mem_cons_of_mem _ hb, hb'⟩

theorem v36_unique_max_loses (w : WMap) (T wp : Nat) (don : Script) (hk : KeysDistinct w)
    (hT : 0 < T) (hd : ∀ e ∈ w, e.1 ≠ don)
    (heq : (w.map (fun e => v36WorkerAmount e.2 wp T)).sum = wp) (hwp : 0 < wp)
    (s : Script) (x : Nat) (hx : (s, x) ∈ w)
    (hmax : ∀ e ∈ w, e.1 ≠ s → v36WorkerAmount e.2 wp T < v36WorkerAmount x wp T) :
    amountOf (v36Amounts w T wp don) s + 1 = v36WorkerAmount x wp T := by
  have hT' : T ≠ 0 := by omega
  have htot := total_amtsOf_eq (w := w) (wp := wp) hT'
  obtain ⟨e0, he0, hpos⟩ :=
    exists_pos_of_sum_pos (fun e : Script × Nat => v36WorkerAmount e.2 wp T) w (by omega)
  have hF1 : 1 ≤ v36WorkerAmount x wp T := by
    by_cases hes : e0.1 = s
    · have hxe : (s, e0.2) ∈ w := by rw [← hes]; exact he0
      have := keys_unique hk hxe hx
      rw [this] at hpos; omega
    · have := hmax e0 he0 hes; omega
  have hsd : s ≠ don := hd (s, x) hx
  have hmem : (s, v36WorkerAmount x wp T) ∈ amtsOf w T wp := by
    unfold amtsOf; simp only [hT', ↓reduceIte]; rw [List.mem_filter, List.mem_map]
    exact ⟨⟨(s, x), hx, rfl⟩, by simp; omega⟩
  have hnd := nodup_amtsOf (T := T) (wp := wp) hk
  have hall : ∀ e ∈ amtsOf w T wp, e = (s, v36WorkerAmount x wp T) ∨ e.2 < v36WorkerAmount x wp T := by
    intro e he
    obtain ⟨_, y, hy, hey⟩ := mem_amtsOf he
    by_cases hes : e.1 = s
    · left
      have : y = x := keys_unique hk (by rw [← hes]; exact hy) hx
      exact Prod.ext hes (hey.trans (congrArg (fun y => v36WorkerAmount y wp T) this))
    · right; rw [hey]; exact hmax _ hy hes
  have hfilt : (amtsOf w T wp).filter (fun e => e.1 != don) = amtsOf w T wp := by
    rw [List.filter_eq_self]
    intro e he
    obtain ⟨_, y, hy, _⟩ := mem_amtsOf he
    simpa using hd _ hy
  have hlg : largestGo none (amtsOf w T wp) = some (s, v36WorkerAmount x wp T) :=
    largestGo_max_find _ none _ hmem hall (fun b hb => nomatch hb)
  have hmoved : (movedOf (amtsOf w T wp) wp don).1 = (amtsOf w T wp).map (decAt s) := by
    have hc : wp - ((amtsOf w T wp).map (·.2)).sum < 1 ∧ 0 < wp := by
      simp only [total] at htot; omega
    unfold movedOf
    rw [if_pos hc, hfilt, hlg]
    dsimp only
    rw [if_pos hF1]
  have hndm : (((amtsOf w T wp).map (decAt s)).map (·.1)).Nodup := nodup_map_decAt hnd
  rw [v36Amounts_eq]
  unfold amountOf
  dsimp only
  rw [hmoved]
  have hdec : decAt s (s, v36WorkerAmount x wp T) = (s, v36WorkerAmount x wp T - 1) := by
    simp [decAt]
  by_cases h2 : 2 ≤ v36WorkerAmount x wp T
  · have hmin : (s, v36WorkerAmount x wp T - 1) ∈
        ((amtsOf w T wp).map (decAt s)).filter (fun e => e.1 != don && decide (0 < e.2)) := by
      rw [List.mem_filter]
      refine ⟨by rw [← hdec]; exact List.mem_map.mpr ⟨_, hmem, rfl⟩, ?_⟩
      simp [hsd]; omega
    rw [find_of_mem (nodup_filter_keys _ hndm) hmin]
    simp; omega
  · have hnot : s ∉ (((amtsOf w T wp).map (decAt s)).filter
        (fun e => e.1 != don && decide (0 < e.2))).map (·.1) := by
      intro hm
      obtain ⟨e, he, hes⟩ := List.mem_map.1 hm
      obtain ⟨he1, he2⟩ := List.mem_filter.1 he
      obtain ⟨a, ha, hae⟩ := List.mem_map.1 he1
      have ha1 : a.1 = s := by rw [← decAt_fst s a, hae]; exact hes
      have hav : (s, a.2) ∈ amtsOf w T wp := by rw [← ha1]; exact ha
      have := keys_unique hnd hav hmem
      have hav' : a = (s, v36WorkerAmount x wp T) := Prod.ext ha1 this
      rw [hav', hdec] at hae
      rw [← hae] at he2
      simp at he2
      omega
    rw [find_none_of_not_mem hnot]
    simp; omega

theorem gentx_refuses (subsidy : Nat) (pays : List (Script × Nat)) (w : WMap) (T : Nat)
    (don : Script) (h : 2 ^ 64 ≤ total (emitted pays)) :
    gentxOutputs subsidy pays w T don = none := by
  simp only [total] at h
  simp only [gentxOutputs]
  rw [if_pos h]

theorem creditPool_balance (prev : Int) (platform : Nat) (locks : List Nat) (unlocks : Nat) :
    creditPoolNext prev platform locks unlocks = prev + platform + (locks.sum : Int) - unlocks := rfl

theorem proRataFloor_wraps : proRataFloor (2 ^ 63) 1 1 = -(2 ^ 63) := by decide

/-! ### 17b. Statements added after the review (S47-S56) -/

theorem nSubsidy_first (h : Nat) (hh : (h - 1) / halvingInterval = 0) : nSubsidy h = 5 * COIN := by
  unfold nSubsidy
  rw [hh]; rfl

theorem nSubsidy_const (h h' : Nat) (hk : (h - 1) / halvingInterval = (h' - 1) / halvingInterval) :
    nSubsidy h = nSubsidy h' := by
  unfold nSubsidy; rw [hk]

theorem nSubsidy_step (k : Nat) :
    nSubsidy ((k + 1) * halvingInterval + 1) =
      nSubsidy (k * halvingInterval + 1) - nSubsidy (k * halvingInterval + 1) / 14 := by
  unfold nSubsidy
  have h1 : ((k + 1) * halvingInterval + 1 - 1) / halvingInterval = k + 1 := by
    unfold halvingInterval; omega
  have h2 : (k * halvingInterval + 1 - 1) / halvingInterval = k := by
    unfold halvingInterval; omega
  rw [h1, h2, reduce_succ]

theorem mnOutputs_operator_paid (mnReward platform : Int) (evo : Bool) (p : Payee)
    (hr : p.operatorReward ≠ 0) (hs : p.operatorScript ≠ [])
    (hpos : 0 < Int.tdiv ((if evo then mnReward - platform else mnReward) * p.operatorReward) 10000) :
    (mnOutputs mnReward platform evo (some p)).getLast? =
      some (p.operatorScript,
        Int.tdiv ((if evo then mnReward - platform else mnReward) * p.operatorReward) 10000) := by
  have hc : ∀ r : Int, operatorCut p r = Int.tdiv (r * p.operatorReward) 10000 := by
    intro r
    unfold operatorCut
    have : (p.operatorReward != 0 && !p.operatorScript.isEmpty) = true := by
      simp [hr, List.isEmpty_iff, hs]
    rw [if_pos this]
  simp only [mnOutputs, hc]
  rw [if_pos hpos]
  simp

theorem mnOutputs_operator_guard (mnReward platform : Int) (evo : Bool) (p : Payee)
    (h : p.operatorReward = 0 ∨ p.operatorScript = []) :
    mnOutputs mnReward platform evo (some p) =
      mnOutputs mnReward platform evo (some { p with operatorReward := 0 }) := by
  have h1 : ∀ r : Int, operatorCut p r = 0 := by
    intro r; unfold operatorCut
    rcases h with h | h <;> simp [h]
  have h2 : ∀ r : Int, operatorCut { p with operatorReward := 0 } r = 0 := by
    intro r; unfold operatorCut; simp
  simp only [mnOutputs, h1, h2]

theorem stratum_carries (subsidy : Nat) (pays : List (Script × Nat)) (w : WMap) (T : Nat)
    (don : Script) : ∀ p ∈ pays, p.2 ≠ 0 → p ∈ stratumOutputs subsidy pays w T don := by
  intro p hp hne
  simp only [stratumOutputs, List.mem_append]
  left; right
  simp [emitted, List.mem_filter, hp, hne]

theorem gentx_carries (subsidy : Nat) (pays : List (Script × Nat)) (w : WMap) (T : Nat)
    (don : Script) (outs : List (Script × Nat))
    (h : gentxOutputs subsidy pays w T don = some outs) : ∀ p ∈ pays, p.2 ≠ 0 → p ∈ outs := by
  intro p hp hne
  simp only [gentxOutputs] at h
  split at h
  · cases h
  · cases h
    simp only [List.mem_append]
    left; right
    simp [emitted, List.mem_filter, hp, hne]

theorem toNat_cast_filter (L : List (Script × Int)) :
    ((L.filter (fun o => decide (0 < o.2))).map (fun o => (o.1, o.2.toNat))).map
      (fun o => (o.1, (o.2 : Int))) = L.filter (fun o => decide (0 < o.2)) := by
  rw [List.map_map]
  conv => rhs; rw [← List.map_id (L.filter _)]
  apply List.map_congr_left
  intro o ho
  have := (List.mem_filter.1 ho).2
  simp only [decide_eq_true_eq] at this
  exact Prod.ext rfl (Int.toNat_of_nonneg (by omega))

theorem emitted_packed (b : BlockIn) :
    emitted (packedPayments b) =
      ((mnOutputs (mnPayment b + platformOf b) (platformOf b) (decide (0 < platformOf b)) b.payee).filter
        (fun o => decide (0 < o.2))).map (fun o => (o.1, o.2.toNat)) ++ emitted b.superblock := by
  simp only [packedPayments, emitted, List.filter_append]
  congr 1
  rw [List.filter_eq_self]
  intro a ha
  obtain ⟨o, ho, rfl⟩ := List.mem_map.1 ha
  have := (List.mem_filter.1 ho).2
  simp only [decide_eq_true_eq] at this
  simp; omega

theorem passes_core (b : BlockIn) (X Y : List (Script × Nat)) :
    findUnmatched true
      ((mnOutputs (mnPayment b + platformOf b) (platformOf b) (decide (0 < platformOf b)) b.payee).filter
        (fun o => decide (0 < o.2)))
      ((X ++ emitted (packedPayments b) ++ Y).map (fun o => (o.1, (o.2 : Int)))) = none := by
  rw [emitted_packed]
  simp only [List.map_append, toNat_cast_filter]
  have := findUnmatched_self true
    ((mnOutputs (mnPayment b + platformOf b) (platformOf b) (decide (0 < platformOf b)) b.payee).filter
      (fun o => decide (0 < o.2)))
    (X.map (fun o => (o.1, (o.2 : Int))))
    ((emitted b.superblock).map (fun o => (o.1, (o.2 : Int))) ++ Y.map (fun o => (o.1, (o.2 : Int))))
  simpa only [List.append_assoc] using this

theorem coinbase_passes_strict (b : BlockIn) (w : WMap) (T : Nat) (don : Script) :
    findUnmatched true
      ((mnOutputs (mnPayment b + platformOf b) (platformOf b) (decide (0 < platformOf b)) b.payee).filter
        (fun o => decide (0 < o.2)))
      ((stratumOutputs (coinbaseValue b) (packedPayments b) w T don).map (fun o => (o.1, (o.2 : Int)))) =
      none := by
  simp only [stratumOutputs]
  exact passes_core b _ _

theorem gentx_passes_strict (b : BlockIn) (w : WMap) (T : Nat) (don : Script)
    (outs : List (Script × Nat)) (h : gentxOutputs (coinbaseValue b) (packedPayments b) w T don = some outs) :
    findUnmatched true
      ((mnOutputs (mnPayment b + platformOf b) (platformOf b) (decide (0 < platformOf b)) b.payee).filter
        (fun o => decide (0 < o.2)))
      (outs.map (fun o => (o.1, (o.2 : Int)))) = none := by
  simp only [gentxOutputs] at h
  split at h
  · cases h
  · cases h
    exact passes_core b _ _

theorem payScript_spec (c : CollShare) :
    (c.reward ≠ [] → c.payScript = c.reward) ∧ (c.reward = [] → c.payScript = c.refund) := by
  unfold CollShare.payScript
  constructor
  · intro h; simp [List.isEmpty_iff, h]
  · intro h; simp [h]

theorem dmnPayeeOf_operator (st : MnState) :
    (dmnPayeeOf st).operatorReward = st.operatorReward ∧
      (dmnPayeeOf st).operatorScript = st.operatorScript := ⟨rfl, rfl⟩

theorem nSubsidy_genesis : nSubsidy 1 = 500000000 := by decide

theorem ownersValid_boundary :
    OwnersValid [⟨[], 10000⟩] ∧ OwnersValid [⟨[], 100⟩, ⟨[], 9900⟩] ∧
      OwnersValid (List.replicate 8 ⟨[], 1250⟩) := by
  refine ⟨?_, ?_, ?_⟩ <;> (unfold OwnersValid; decide)

theorem sharesValid_boundary :
    SharesValid [⟨(100 * COIN : Int), [], []⟩, ⟨(maxMoney : Int), [], []⟩] ∧
      SharesValid (List.replicate 8 ⟨(100 * COIN : Int), [], []⟩) := by
  constructor <;> (unfold SharesValid; decide)

theorem stateValid_boundary :
    StateValid ⟨1, [1], 10000, [2], ⟨[], []⟩⟩ ∧
      StateValid ⟨3, [], 0, [], ⟨[], [⟨(100 * COIN : Int), [1], []⟩, ⟨(100 * COIN : Int), [2], []⟩]⟩⟩ := by
  constructor <;> (unfold StateValid OwnersValid SharesValid extAddrVersion; decide)

/-! ### 18. Equivalent mutants: proofs

The mutants declared equivalent in comparator.json (`mutation.equivalent`) are
proved equal to the model function here: four on every input, two on the
domain the C++ produces (a `std::map`: keys distinct, in increasing script
order). Also: the one r3 definition whose text changed in this lock is proved
equal to its r3 form. -/

theorem le_sum_of_mem_nat : ∀ {l : List Nat} {a : Nat}, a ∈ l → a ≤ l.sum
  | [], _, h => nomatch h
  | x :: l, a, h => by
    rcases List.mem_cons.1 h with h | h
    · subst h; simp
    · have := le_sum_of_mem_nat h; simp; omega

theorem superblockAccepted_mut5_iff (sched : List (Script × Nat)) (budget : Nat) :
    superblockAccepted_mut5 sched budget = true ↔
      sched ≠ [] ∧ (∀ p ∈ sched, 0 < p.2 ∧ p.1 ≠ []) ∧ (sched.map (·.2)).sum ≤ budget := by
  simp [superblockAccepted_mut5, List.all_eq_true, List.isEmpty_iff, and_assoc]

/-- EQUIV `superblockAccepted_mut5`, on every input. -/
theorem equiv_superblockAccepted_mut5 : superblockAccepted_mut5 = superblockAccepted := by
  funext sched budget
  apply Bool.eq_iff_iff.2
  rw [superblockAccepted_mut5_iff, superblockAccepted_iff]
  constructor
  · rintro ⟨h1, h2, h3⟩
    refine ⟨h1, h2, ?_, h3⟩
    obtain ⟨p, hp⟩ := List.exists_mem_of_ne_nil sched h1
    have hp2 := (h2 p hp).1
    have := le_sum_of_mem_nat (List.mem_map_of_mem (f := fun q : Script × Nat => q.2) hp)
    omega
  · rintro ⟨h1, h2, _, h3⟩
    exact ⟨h1, h2, h3⟩

/-- EQUIV `v36Amounts_mut4`, on every input. -/
theorem equiv_v36Amounts_mut4 : v36Amounts_mut4 = v36Amounts := by
  funext w T wp don
  simp only [v36Amounts_mut4, v36Amounts]
  by_cases hwp : 0 < wp
  · have h1 : (0 ≤ wp) = True := by simp
    have h2 : (0 < wp) = True := by simp [hwp]
    simp only [h1, h2]
    rfl
  · have hw0 : wp = 0 := by omega
    subst hw0
    have hA : (if T = 0 then [] else ((w.map (fun e => (e.1, v36WorkerAmount e.2 0 T))).filter
        (fun e => decide (0 < e.2)))) = ([] : List (Script × Nat)) := by
      split
      · rfl
      · rw [List.filter_eq_nil_iff]
        intro a ha
        obtain ⟨e, _, rfl⟩ := List.mem_map.1 ha
        simp [v36WorkerAmount]
    simp only [hA]
    simp [largestGo]

theorem mnOutputs_zero_true (m : Int) (p : Option Payee) :
    mnOutputs m 0 true p = (opReturnScript, (0 : Int)) :: mnOutputs m 0 false p := by
  cases p <;> simp [mnOutputs]

/-- EQUIV `packedPayments_mut2`, on every input. -/
theorem equiv_packedPayments_mut2 : packedPayments_mut2 = packedPayments := by
  funext b
  simp only [packedPayments_mut2, packedPayments]
  by_cases h : 0 < platformOf b
  · simp [h]
  · have h0 : platformOf b = 0 := by omega
    rw [h0]
    simp [mnOutputs_zero_true, List.filter_cons]

theorem mnOutputs_ne_zero (m pl : Int) (evo : Bool) (p : Option Payee) (hevo : evo = true → 0 < pl) :
    ∀ o ∈ mnOutputs m pl evo p, o.2 ≠ 0 := by
  intro o ho
  cases p with
  | none =>
    simp only [mnOutputs] at ho
    cases evo
    · simp at ho
    · simp at ho; subst ho; have := hevo rfl; simp; omega
  | some q =>
    simp only [mnOutputs, List.mem_append] at ho
    rcases ho with (hb | hw) | hop
    · cases evo
      · simp at hb
      · simp at hb; subst hb; have := hevo rfl; simp; omega
    · split at hw <;> (have := (List.mem_filter.1 hw).2; simp at this; omega)
    · simp at hop
      obtain ⟨h1, rfl⟩ := hop
      simp; omega

/-- EQUIV `packedPayments_mut3`, on every input. -/
theorem equiv_packedPayments_mut3 : packedPayments_mut3 = packedPayments := by
  funext b
  simp only [packedPayments_mut3, packedPayments]
  congr 2
  apply List.filter_congr
  intro o ho
  have := mnOutputs_ne_zero _ _ _ _ (by intro h; simp at h; omega) o ho
  by_cases h0 : 0 < o.2 <;> simp [h0] <;> omega

/-- The r3 text of `reduceSubsidy` (lock b4d8e8a3), kept here only to compare. -/
def reduceSubsidyR3 : Nat → Nat → Nat
  | s, 0 => s
  | s, k + 1 => reduceSubsidyR3 (s - s / 14) k

/-- The `Nat.succ k` pattern of this lock is the r3 definition on every input. -/
theorem reduceSubsidy_eq_r3 : reduceSubsidy = reduceSubsidyR3 := by
  funext s k
  induction k generalizing s with
  | zero => rfl
  | succ k ih => simp only [reduceSubsidy, reduceSubsidyR3, ih]

/-- Weight maps in strictly increasing script order (`std::map` order). -/
def KeysSorted (w : WMap) : Prop := w.Pairwise (fun a c => scriptLt a.1 c.1 = true)

theorem largestGo_mut1_some_eq : ∀ (b : Script × Nat) (L : List (Script × Nat)),
    L.Pairwise (fun a c => scriptLt a.1 c.1 = true) → (∀ e ∈ L, scriptLt b.1 e.1 = true) →
    largestGo_mut1 (some b) L = largestGo (some b) L
  | b, [], _, _ => by simp [largestGo_mut1, largestGo]
  | b, e :: rest, hp, hb => by
    have hbe := hb e (List.mem_cons_self ..)
    rw [List.pairwise_cons] at hp
    simp only [largestGo_mut1, largestGo, hbe, Bool.and_true]
    have hc : (decide (b.2 ≤ e.2) || (e.2 == b.2)) = (decide (b.2 < e.2) || (e.2 == b.2)) := by
      by_cases h1 : b.2 < e.2 <;> by_cases h2 : e.2 = b.2 <;> simp [h1, h2] <;> omega
    rw [hc]
    split
    · exact largestGo_mut1_some_eq e rest hp.2 hp.1
    · exact largestGo_mut1_some_eq b rest hp.2
        (fun x hx => scriptLt_trans b.1 e.1 x.1 hbe (hp.1 x hx))

theorem largestGo_mut1_none_eq (L : List (Script × Nat))
    (hp : L.Pairwise (fun a c => scriptLt a.1 c.1 = true)) :
    largestGo_mut1 none L = largestGo none L := by
  cases L with
  | nil => simp [largestGo_mut1, largestGo]
  | cons e rest =>
    rw [List.pairwise_cons] at hp
    simp only [largestGo_mut1, largestGo]
    exact largestGo_mut1_some_eq e rest hp.2 hp.1

/-- EQUIV `v36Amounts_largestGo_mut1`, on weight maps in increasing script
order (the only input `compute_v36_amounts` receives). -/
theorem equiv_v36Amounts_largestGo_mut1 (w : WMap) (T wp : Nat) (don : Script) (hs : KeysSorted w) :
    v36Amounts_largestGo_mut1 w T wp don = v36Amounts w T wp don := by
  by_cases hT : T = 0
  · simp [v36Amounts_largestGo_mut1, v36Amounts, hT, largestGo_mut1, largestGo]
  · have hpw : (((w.map (fun e => (e.1, v36WorkerAmount e.2 wp T))).filter
        (fun e => decide (0 < e.2))).filter (fun e => e.1 != don)).Pairwise
          (fun a c => scriptLt a.1 c.1 = true) :=
      ((List.pairwise_map.2 (by unfold KeysSorted at hs; exact hs)).filter _).filter _
    simp only [v36Amounts_largestGo_mut1, v36Amounts, hT, if_false]
    rw [largestGo_mut1_none_eq _ hpw]
    rfl

/-! The mutant `v36Amounts_mut1` keeps zero floors in the amount list; with
distinct keys that changes nothing. -/

def amtsM1 (w : WMap) (T wp : Nat) : List (Script × Nat) :=
  if T = 0 then []
  else (w.map (fun e => (e.1, v36WorkerAmount e.2 wp T))).filter (fun e => decide (0 ≤ e.2))

theorem v36Amounts_mut1_eq (w : WMap) (T wp : Nat) (don : Script) :
    v36Amounts_mut1 w T wp don =
      { miners := (movedOf (amtsM1 w T wp) wp don).1.filter (fun e => e.1 != don && decide (0 < e.2))
        donation := (movedOf (amtsM1 w T wp) wp don).2 +
          (((movedOf (amtsM1 w T wp) wp don).1.find? (fun e => e.1 == don)).map
            (fun e : Script × Nat => e.2)).getD 0 } := by
  unfold v36Amounts_mut1 movedOf amtsM1 decAt
  rfl

theorem amtsOf_eq_filter (w : WMap) (T wp : Nat) :
    amtsOf w T wp = (amtsM1 w T wp).filter (fun e => decide (0 < e.2)) := by
  unfold amtsOf amtsM1
  split
  · rfl
  · rw [List.filter_filter]
    apply List.filter_congr
    intro x _
    by_cases h : 0 < x.2 <;> simp [h]

theorem nodup_amtsM1 {w : WMap} {T wp : Nat} (hk : KeysDistinct w) : ((amtsM1 w T wp).map (·.1)).Nodup := by
  unfold amtsM1
  split
  · simp
  · apply nodup_filter_keys
    unfold KeysDistinct at hk
    simpa [List.map_map, Function.comp_def] using hk

/-- A map that keeps zero amounts zero commutes with dropping the zero amounts,
as far as the positive outputs and the total are concerned. -/
theorem zero_rel (don : Script) (g : Script × Nat → Script × Nat) (hg : ∀ e, e.2 = 0 → (g e).2 = 0) :
    ∀ (M : List (Script × Nat)),
      (M.map g).filter (fun e => e.1 != don && decide (0 < e.2)) =
        ((M.filter (fun e => decide (0 < e.2))).map g).filter (fun e => e.1 != don && decide (0 < e.2)) ∧
      total (M.map g) = total ((M.filter (fun e => decide (0 < e.2))).map g)
  | [] => ⟨rfl, rfl⟩
  | e :: rest => by
    obtain ⟨ih1, ih2⟩ := zero_rel don g hg rest
    by_cases h : e.2 = 0
    · have hz := hg e h
      have hn : ¬ 0 < e.2 := by omega
      simp only [List.map_cons, List.filter_cons, hz, hn, Nat.lt_irrefl, decide_false, Bool.and_false,
        if_false, Bool.false_eq_true] at ih1 ih2 ⊢
      refine ⟨ih1, ?_⟩
      simp only [total, List.map_cons, List.sum_cons, hz] at ih2 ⊢
      omega
    · have hp : 0 < e.2 := by omega
      simp only [List.map_cons, List.filter_cons, hp, decide_true, if_true]
      refine ⟨?_, ?_⟩
      · split <;> simp [ih1]
      · simp only [total, List.map_cons, List.sum_cons] at ih2 ⊢
        omega

theorem largestGo_pos_skip : ∀ (b : Script × Nat) (L : List (Script × Nat)), 0 < b.2 →
    largestGo (some b) L = largestGo (some b) (L.filter (fun e => decide (0 < e.2)))
  | b, [], _ => rfl
  | b, e :: rest, hb => by
    by_cases he : 0 < e.2
    · simp only [List.filter_cons, he, decide_true, if_true, largestGo]
      split
      · exact largestGo_pos_skip e rest he
      · exact largestGo_pos_skip b rest hb
    · have he0 : e.2 = 0 := by omega
      simp only [List.filter_cons, he, decide_false, Bool.false_eq_true, if_false, largestGo]
      have hc : (decide (b.2 < e.2) || (e.2 == b.2 && scriptLt b.1 e.1)) = false := by
        simp [he0]; omega
      rw [hc]
      exact largestGo_pos_skip b rest hb

theorem largestGo_zero_acc : ∀ (L : List (Script × Nat)) (acc : Option (Script × Nat)),
    (∀ z, acc = some z → z.2 = 0) →
    (L.filter (fun e => decide (0 < e.2)) ≠ [] →
        largestGo acc L = largestGo none (L.filter (fun e => decide (0 < e.2)))) ∧
      (L.filter (fun e => decide (0 < e.2)) = [] → ∀ x, largestGo acc L = some x → x.2 = 0)
  | [], acc, hacc => by
    refine ⟨fun h => absurd rfl h, ?_⟩
    intro _ x hx
    simp only [largestGo] at hx
    exact hacc x hx
  | e :: rest, acc, hacc => by
    by_cases he : 0 < e.2
    · have hne : (e :: rest).filter (fun e => decide (0 < e.2)) ≠ [] := by
        simp [List.filter_cons, he]
      refine ⟨fun _ => ?_, fun h => absurd h hne⟩
      simp only [List.filter_cons, he, decide_true, if_true]
      have step : largestGo acc (e :: rest) = largestGo (some e) rest := by
        cases acc with
        | none => rfl
        | some z =>
          have hz := hacc z rfl
          simp only [largestGo]
          have hc : (decide (z.2 < e.2) || (e.2 == z.2 && scriptLt z.1 e.1)) = true := by
            simp [hz, he]
          rw [hc]; rfl
      rw [step, largestGo_pos_skip e rest he]
      rfl
    · have he0 : e.2 = 0 := by omega
      have hf : (e :: rest).filter (fun e => decide (0 < e.2)) = rest.filter (fun e => decide (0 < e.2)) := by
        simp [List.filter_cons, he]
      rw [hf]
      have step : ∃ acc', largestGo acc (e :: rest) = largestGo acc' rest ∧ (∀ z, acc' = some z → z.2 = 0) := by
        cases acc with
        | none => exact ⟨some e, rfl, fun z hz => by cases hz; exact he0⟩
        | some z =>
          have hz := hacc z rfl
          refine ⟨if z.2 < e.2 || (e.2 == z.2 && scriptLt z.1 e.1) then some e else some z, rfl, ?_⟩
          intro y hy
          split at hy <;> (cases hy; assumption)
      obtain ⟨acc', h1, h2⟩ := step
      rw [h1]
      exact largestGo_zero_acc rest acc' h2

theorem movedOf_shape (M : List (Script × Nat)) (wp : Nat) (don : Script) :
    ∃ g : Script × Nat → Script × Nat, (∀ e, e.2 = 0 → (g e).2 = 0) ∧ (∀ e, (g e).1 = e.1) ∧
      (movedOf M wp don).1 = M.map g ∧
      (movedOf (M.filter (fun e => decide (0 < e.2))) wp don).1 =
        (M.filter (fun e => decide (0 < e.2))).map g ∧
      (movedOf M wp don).2 = (movedOf (M.filter (fun e => decide (0 < e.2))) wp don).2 := by
  have hsum : ((M.filter (fun e => decide (0 < e.2))).map (·.2)).sum = (M.map (·.2)).sum := by
    have := total_filter_pos M; simpa [total] using this
  have hcomm : (M.filter (fun e => decide (0 < e.2))).filter (fun e => e.1 != don) =
      (M.filter (fun e => e.1 != don)).filter (fun e => decide (0 < e.2)) := by
    rw [List.filter_filter, List.filter_filter]
    apply List.filter_congr
    intro x _
    exact Bool.and_comm _ _
  have hid : ∀ e : Script × Nat, e.2 = 0 → (id e).2 = 0 := fun e h => h
  have hdec : ∀ s, ∀ e : Script × Nat, e.2 = 0 → (decAt s e).2 = 0 := by
    intro s e h; unfold decAt; split <;> simp [h]
  unfold movedOf
  rw [hsum, hcomm]
  by_cases hc : wp - (M.map (·.2)).sum < 1 ∧ 0 < wp
  · rw [if_pos hc, if_pos hc]
    by_cases hne : (M.filter (fun e => e.1 != don)).filter (fun e => decide (0 < e.2)) = []
    · have hz := (largestGo_zero_acc (M.filter (fun e => e.1 != don)) none (fun z hz => nomatch hz)).2 hne
      rw [hne]
      simp only [largestGo]
      cases hl : largestGo none (M.filter (fun e => e.1 != don)) with
      | none => exact ⟨id, hid, fun _ => rfl, by simp, by simp, rfl⟩
      | some x =>
        obtain ⟨s, a⟩ := x
        have ha : a = 0 := hz (s, a) hl
        subst ha
        exact ⟨id, hid, fun _ => rfl, by simp, by simp, rfl⟩
    · rw [(largestGo_zero_acc (M.filter (fun e => e.1 != don)) none (fun z hz => nomatch hz)).1 hne]
      cases hl : largestGo none ((M.filter (fun e => e.1 != don)).filter (fun e => decide (0 < e.2))) with
      | none => exact ⟨id, hid, fun _ => rfl, by simp, by simp, rfl⟩
      | some x =>
        obtain ⟨s, a⟩ := x
        dsimp only
        by_cases h1 : 1 ≤ a
        · rw [if_pos h1, if_pos h1]
          exact ⟨decAt s, hdec s, decAt_fst s, rfl, rfl, rfl⟩
        · rw [if_neg h1, if_neg h1]
          exact ⟨id, hid, fun _ => rfl, by simp, by simp, rfl⟩
  · rw [if_neg hc, if_neg hc]
    exact ⟨id, hid, fun _ => rfl, by simp, by simp, rfl⟩

theorem nodup_map_keys_of {g : Script × Nat → Script × Nat} (hg : ∀ e, (g e).1 = e.1)
    {M : List (Script × Nat)} (h : (M.map (·.1)).Nodup) : ((M.map g).map (·.1)).Nodup := by
  have : (M.map g).map (·.1) = M.map (·.1) := by
    rw [List.map_map]; apply List.map_congr_left; intro e _; exact hg e
  rw [this]; exact h

/-- EQUIV `v36Amounts_mut1`, on weight maps with distinct keys (every statement
that constrains `v36Amounts` beyond `T = 0` assumes it; the C++ input is a
`std::map`). -/
theorem equiv_v36Amounts_mut1 (w : WMap) (T wp : Nat) (don : Script) (hk : KeysDistinct w) :
    v36Amounts_mut1 w T wp don = v36Amounts w T wp don := by
  rw [v36Amounts_mut1_eq, v36Amounts_eq, amtsOf_eq_filter]
  have hM := nodup_amtsM1 (T := T) (wp := wp) hk
  generalize amtsM1 w T wp = M at hM ⊢
  obtain ⟨g, hg, hgk, h1, h2, h3⟩ := movedOf_shape M wp don
  obtain ⟨r1, r2⟩ := zero_rel don g hg M
  have nM := nodup_map_keys_of hgk hM
  have nA := nodup_map_keys_of hgk (nodup_filter_keys (fun e => decide (0 < e.2)) hM)
  have d1 := split_don don _ nM
  have d2 := split_don don _ nA
  rw [r1] at d1
  rw [h1, h2, h3, r1]
  congr 1
  omega

/-! The oracle hands the model `accum entries` (DashSpec/Oracle.lean), and
`accum` always yields a map in strictly increasing script order, so with
distinct keys: the domain of the two domain-limited equivalences holds for
every weight map the differential fuzzer gives the model. -/

theorem insertAdd_keys (e : Script × Nat) : ∀ (m : WMap) (y : Script × Nat), y ∈ insertAdd e m →
    y.1 = e.1 ∨ ∃ z ∈ m, y.1 = z.1
  | [], y, hy => by simp [insertAdd] at hy; left; rw [hy]
  | x :: xs, y, hy => by
    simp only [insertAdd] at hy
    split at hy
    · rcases List.mem_cons.1 hy with h | h
      · left; rw [h]
      · right; exact ⟨y, h, rfl⟩
    · split at hy
      · rcases List.mem_cons.1 hy with h | h
        · right; exact ⟨x, List.mem_cons_self .., by rw [h]⟩
        · right; exact ⟨y, List.mem_cons_of_mem _ h, rfl⟩
      · rcases List.mem_cons.1 hy with h | h
        · right; exact ⟨x, List.mem_cons_self .., by rw [h]⟩
        · rcases insertAdd_keys e xs y h with h' | ⟨z, hz, hz'⟩
          · left; exact h'
          · right; exact ⟨z, List.mem_cons_of_mem _ hz, hz'⟩

theorem insertAdd_sorted (e : Script × Nat) : ∀ (m : WMap), KeysSorted m → KeysSorted (insertAdd e m)
  | [], _ => by simp [KeysSorted, insertAdd]
  | x :: xs, hm => by
    unfold KeysSorted at hm ⊢
    rw [List.pairwise_cons] at hm
    simp only [insertAdd]
    split
    · rename_i hlt
      rw [List.pairwise_cons]
      refine ⟨?_, List.pairwise_cons.2 hm⟩
      intro y hy
      rcases List.mem_cons.1 hy with h | h
      · rw [h]; exact hlt
      · exact scriptLt_trans _ _ _ hlt (hm.1 y h)
    · split
      · rw [List.pairwise_cons]
        exact ⟨fun y hy => hm.1 y hy, hm.2⟩
      · rename_i hlt hne
        have hxe : scriptLt x.1 e.1 = true := by
          rcases scriptLt_tri e.1 x.1 with h | h | h
          · simp [h] at hlt
          · simp [h] at hne
          · exact h
        rw [List.pairwise_cons]
        refine ⟨?_, insertAdd_sorted e xs hm.2⟩
        intro y hy
        rcases insertAdd_keys e xs y hy with h | ⟨z, hz, hz'⟩
        · rw [h]; exact hxe
        · rw [hz']; exact hm.1 z hz

theorem accum_sorted (l : List (Script × Nat)) : KeysSorted (accum l) := by
  unfold accum
  induction l with
  | nil => simp [KeysSorted]
  | cons e rest ih => exact insertAdd_sorted e _ ih

theorem distinct_of_sorted {w : WMap} (h : KeysSorted w) : KeysDistinct w := by
  unfold KeysSorted at h
  unfold KeysDistinct
  rw [List.nodup_iff_pairwise_ne, List.pairwise_map]
  refine h.imp ?_
  intro a c hac heq
  rw [heq, scriptLt_irrefl] at hac
  exact Bool.false_ne_true hac

/-- The two domain-limited equivalences hold on every map the oracle builds. -/
theorem equiv_v36Amounts_mut1_accum (l : List (Script × Nat)) (T wp : Nat) (don : Script) :
    v36Amounts_mut1 (accum l) T wp don = v36Amounts (accum l) T wp don :=
  equiv_v36Amounts_mut1 _ T wp don (distinct_of_sorted (accum_sorted l))

theorem equiv_v36Amounts_largestGo_mut1_accum (l : List (Script × Nat)) (T wp : Nat) (don : Script) :
    v36Amounts_largestGo_mut1 (accum l) T wp don = v36Amounts (accum l) T wp don :=
  equiv_v36Amounts_largestGo_mut1 _ T wp don (accum_sorted l)

/-! Under global substitution an equivalent mutant also replaces every model
function that reaches it; those copies are equal to the originals too. -/

theorem equiv_stratumOutputs_v36Amounts_mut4 : stratumOutputs_v36Amounts_mut4 = stratumOutputs := by
  funext s p w T d; simp only [stratumOutputs_v36Amounts_mut4, stratumOutputs, equiv_v36Amounts_mut4]

theorem equiv_gentxOutputs_v36Amounts_mut4 : gentxOutputs_v36Amounts_mut4 = gentxOutputs := by
  funext s p w T d; simp only [gentxOutputs_v36Amounts_mut4, gentxOutputs, equiv_v36Amounts_mut4]

theorem equiv_stratumOutputs_v36Amounts_mut1 (s : Nat) (p : List (Script × Nat)) (w : WMap) (T : Nat)
    (d : Script) (hk : KeysDistinct w) :
    stratumOutputs_v36Amounts_mut1 s p w T d = stratumOutputs s p w T d := by
  simp only [stratumOutputs_v36Amounts_mut1, stratumOutputs, equiv_v36Amounts_mut1 _ _ _ _ hk]

theorem equiv_gentxOutputs_v36Amounts_mut1 (s : Nat) (p : List (Script × Nat)) (w : WMap) (T : Nat)
    (d : Script) (hk : KeysDistinct w) :
    gentxOutputs_v36Amounts_mut1 s p w T d = gentxOutputs s p w T d := by
  simp only [gentxOutputs_v36Amounts_mut1, gentxOutputs, equiv_v36Amounts_mut1 _ _ _ _ hk]

theorem equiv_stratumOutputs_largestGo_mut1 (s : Nat) (p : List (Script × Nat)) (w : WMap) (T : Nat)
    (d : Script) (hs : KeysSorted w) :
    stratumOutputs_largestGo_mut1 s p w T d = stratumOutputs s p w T d := by
  simp only [stratumOutputs_largestGo_mut1, stratumOutputs, equiv_v36Amounts_largestGo_mut1 _ _ _ _ hs]

theorem equiv_gentxOutputs_largestGo_mut1 (s : Nat) (p : List (Script × Nat)) (w : WMap) (T : Nat)
    (d : Script) (hs : KeysSorted w) :
    gentxOutputs_largestGo_mut1 s p w T d = gentxOutputs s p w T d := by
  simp only [gentxOutputs_largestGo_mut1, gentxOutputs, equiv_v36Amounts_largestGo_mut1 _ _ _ _ hs]

theorem equiv_stratumOutputs_v36Amounts_mut1_accum (s : Nat) (p : List (Script × Nat))
    (l : List (Script × Nat)) (T : Nat) (d : Script) :
    stratumOutputs_v36Amounts_mut1 s p (accum l) T d = stratumOutputs s p (accum l) T d :=
  equiv_stratumOutputs_v36Amounts_mut1 s p _ T d (distinct_of_sorted (accum_sorted l))

theorem equiv_gentxOutputs_v36Amounts_mut1_accum (s : Nat) (p : List (Script × Nat))
    (l : List (Script × Nat)) (T : Nat) (d : Script) :
    gentxOutputs_v36Amounts_mut1 s p (accum l) T d = gentxOutputs s p (accum l) T d :=
  equiv_gentxOutputs_v36Amounts_mut1 s p _ T d (distinct_of_sorted (accum_sorted l))

theorem equiv_stratumOutputs_largestGo_mut1_accum (s : Nat) (p : List (Script × Nat))
    (l : List (Script × Nat)) (T : Nat) (d : Script) :
    stratumOutputs_largestGo_mut1 s p (accum l) T d = stratumOutputs s p (accum l) T d :=
  equiv_stratumOutputs_largestGo_mut1 s p _ T d (accum_sorted l)

theorem equiv_gentxOutputs_largestGo_mut1_accum (s : Nat) (p : List (Script × Nat))
    (l : List (Script × Nat)) (T : Nat) (d : Script) :
    gentxOutputs_largestGo_mut1 s p (accum l) T d = gentxOutputs s p (accum l) T d :=
  equiv_gentxOutputs_largestGo_mut1 s p _ T d (accum_sorted l)

end Dash.Coinbase
