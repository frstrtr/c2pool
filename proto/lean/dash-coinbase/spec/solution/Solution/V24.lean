import Solution.Base

/-! Proofs of the statements of Challenge.lean, sections 15-17b (split out of Solution.lean). -/

namespace Dash.Coinbase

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

end Dash.Coinbase
