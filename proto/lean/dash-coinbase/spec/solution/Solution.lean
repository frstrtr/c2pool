import Solution.V24
import Mutants

/-! Proofs of the statements of Challenge.lean (the closed part of dash-coinbase). Sections 1-14 are in
Solution/Base.lean, sections 15-17b in Solution/V24.lean; this file holds section 18. -/

namespace Dash.Coinbase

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
