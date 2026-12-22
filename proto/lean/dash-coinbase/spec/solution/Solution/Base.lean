import DashSpec.Model
import Solution.Helpers

/-! Proofs of the statements of Challenge.lean, sections 1-14 (split out of Solution.lean). -/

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

end Dash.Coinbase
