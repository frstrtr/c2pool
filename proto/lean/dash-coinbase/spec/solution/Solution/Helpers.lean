import DashSpec.Model

/-! Helper lemmas for the proofs in Solution.lean. -/

namespace Dash.Coinbase

/-! ### Helper lemmas -/

theorem reduce_le (s k : Nat) : reduceSubsidy s k ≤ s := by
  induction k generalizing s with
  | zero => simp [reduceSubsidy]
  | succ k ih => exact Nat.le_trans (ih _) (Nat.sub_le _ _)

theorem reduce_succ (s k : Nat) :
    reduceSubsidy s (k + 1) = reduceSubsidy s k - reduceSubsidy s k / 14 := by
  induction k generalizing s with
  | zero => rfl
  | succ k ih =>
    show reduceSubsidy (s - s / 14) (k + 1) = reduceSubsidy (s - s / 14) k - reduceSubsidy (s - s / 14) k / 14
    exact ih _

theorem reduce_antitone (s : Nat) {k k' : Nat} (hk : k ≤ k') : reduceSubsidy s k' ≤ reduceSubsidy s k := by
  obtain ⟨d, rfl⟩ := Nat.exists_eq_add_of_le hk
  induction d with
  | zero => exact Nat.le_refl _
  | succ d ih => rw [← Nat.add_assoc, reduce_succ]; exact Nat.le_trans (Nat.sub_le _ _) (ih (Nat.le_add_right _ _))

theorem nSubsidy_antitone {h h' : Nat} (hh : h ≤ h') : nSubsidy h' ≤ nSubsidy h :=
  reduce_antitone _ (Nat.div_le_div_right (Nat.sub_le_sub_right hh 1))

theorem pow63 : (2 : Nat) ^ 63 = 9223372036854775808 := by decide
theorem pow64 : (2 : Nat) ^ 64 = 18446744073709551616 := by decide
theorem pow49 : (2 : Nat) ^ 49 = 562949953421312 := by decide

theorem sum_nonneg_int {α : Type} (l : List α) (f : α → Int) (h : ∀ a ∈ l, 0 ≤ f a) :
    0 ≤ (l.map f).sum := by
  induction l with
  | nil => simp
  | cons a l ih =>
    simp only [List.map_cons, List.sum_cons]
    have h1 := h a (List.mem_cons_self ..)
    have h2 := ih (fun b hb => h b (List.mem_cons_of_mem _ hb))
    omega


theorem splitSharesGo_sum (t wt : Int) : ∀ (l : List Int) (paid : Int), l ≠ [] →
    (splitSharesGo t wt l paid).sum = t - paid
  | [], _, h => absurd rfl h
  | [_], paid, _ => by simp [splitSharesGo]
  | a :: b :: r, paid, _ => by
    have ih := splitSharesGo_sum t wt (b :: r) (paid + proRataFloor t a wt) (by simp)
    simp only [splitSharesGo, List.sum_cons] at ih ⊢
    omega

theorem ownerSplitGo_sum (R : Int) : ∀ (os : List OwnerPayout) (paid : Int), os ≠ [] →
    totalI (ownerSplitGo R os paid) = R - paid
  | [], _, h => absurd rfl h
  | [_], paid, _ => by simp [ownerSplitGo, totalI]
  | o :: o2 :: r, paid, _ => by
    have ih := ownerSplitGo_sum R (o2 :: r) (paid + Int.tdiv (R * (o.reward : Int)) 10000) (by simp)
    simp only [ownerSplitGo, totalI, List.map_cons, List.sum_cons] at ih ⊢
    omega


theorem elem_floor_bounds (x wp T : Nat) (hT : 0 < T) :
    x * wp / T * T ≤ wp * x ∧ wp * x + 1 ≤ (x * wp / T + 1) * T := by
  have hd := Nat.div_add_mod (x * wp) T
  have hm := Nat.mod_lt (x * wp) hT
  rw [Nat.mul_comm wp x, Nat.add_mul, Nat.one_mul, Nat.mul_comm (x * wp / T) T]
  generalize x * wp / T = q at *
  generalize x * wp % T = r at *
  generalize x * wp = n at *
  omega

theorem list_floor_bounds (wp T : Nat) (hT : 0 < T) : ∀ (w : WMap),
    (w.map (fun e => v36WorkerAmount e.2 wp T)).sum * T ≤ wp * total w ∧
      wp * total w + w.length ≤ ((w.map (fun e => v36WorkerAmount e.2 wp T)).sum + w.length) * T
  | [] => by simp [total]
  | e :: rest => by
    obtain ⟨a1, a2⟩ := elem_floor_bounds e.2 wp T hT
    obtain ⟨b1, b2⟩ := list_floor_bounds wp T hT rest
    simp only [total, List.map_cons, List.sum_cons, List.length_cons, v36WorkerAmount] at *
    rw [Nat.add_mul, Nat.mul_add]
    have e1 : (e.2 * wp / T + (List.map (fun e => e.2 * wp / T) rest).sum + (rest.length + 1)) * T
        = (e.2 * wp / T + 1) * T + ((List.map (fun e => e.2 * wp / T) rest).sum + rest.length) * T := by
      rw [← Nat.add_mul]; congr 1; omega
    rw [e1]
    omega


/-! ### The v36 amounts rule, restated -/

def amtsOf (w : WMap) (T wp : Nat) : List (Script × Nat) :=
  if T = 0 then []
  else (w.map (fun e => (e.1, v36WorkerAmount e.2 wp T))).filter (fun e => decide (0 < e.2))

def decAt (s : Script) (e : Script × Nat) : Script × Nat := if e.1 == s then (e.1, e.2 - 1) else e

def movedOf (A : List (Script × Nat)) (wp : Nat) (don : Script) : List (Script × Nat) × Nat :=
  if wp - (A.map (·.2)).sum < 1 ∧ 0 < wp then
    match largestGo none (A.filter (fun e => e.1 != don)) with
    | some (s, a) =>
      if 1 ≤ a then (A.map (decAt s), wp - (A.map (·.2)).sum + 1)
      else (A, wp - (A.map (·.2)).sum)
    | none => (A, wp - (A.map (·.2)).sum)
  else (A, wp - (A.map (·.2)).sum)

theorem v36Amounts_eq (w : WMap) (T wp : Nat) (don : Script) :
    v36Amounts w T wp don =
      { miners := (movedOf (amtsOf w T wp) wp don).1.filter (fun e => e.1 != don && decide (0 < e.2))
        donation := (movedOf (amtsOf w T wp) wp don).2 +
          (((movedOf (amtsOf w T wp) wp don).1.find? (fun e => e.1 == don)).map
            (fun e : Script × Nat => e.2)).getD 0 } := by
  unfold v36Amounts movedOf amtsOf decAt
  rfl

theorem largestGo_mem : ∀ (acc : Option (Script × Nat)) (L : List (Script × Nat)) (x : Script × Nat),
    largestGo acc L = some x → acc = some x ∨ x ∈ L
  | acc, [], x, h => Or.inl (by simpa [largestGo] using h)
  | none, e :: rest, x, h => by
    rcases largestGo_mem (some e) rest x (by simpa [largestGo] using h) with h1 | h1
    · cases h1; exact Or.inr (List.mem_cons_self ..)
    · exact Or.inr (List.mem_cons_of_mem _ h1)
  | some b, e :: rest, x, h => by
    simp only [largestGo] at h
    split at h
    · rcases largestGo_mem _ rest x h with h1 | h1
      · cases h1; exact Or.inr (List.mem_cons_self ..)
      · exact Or.inr (List.mem_cons_of_mem _ h1)
    · rcases largestGo_mem _ rest x h with h1 | h1
      · exact Or.inl h1
      · exact Or.inr (List.mem_cons_of_mem _ h1)

theorem largestGo_some_ne_none : ∀ (b : Script × Nat) (L : List (Script × Nat)), largestGo (some b) L ≠ none
  | b, [] => by simp [largestGo]
  | b, e :: rest => by
    simp only [largestGo]
    split
    · exact largestGo_some_ne_none e rest
    · exact largestGo_some_ne_none b rest

theorem largestGo_none_nil (L : List (Script × Nat)) (h : largestGo none L = none) : L = [] := by
  cases L with
  | nil => rfl
  | cons e rest => exact absurd (by simpa [largestGo] using h) (largestGo_some_ne_none e rest)

theorem total_filter_pos (L : List (Script × Nat)) :
    total (L.filter (fun e => decide (0 < e.2))) = total L := by
  induction L with
  | nil => rfl
  | cons e rest ih =>
    simp only [List.filter_cons, total, List.map_cons, List.sum_cons] at ih ⊢
    split <;> simp_all <;> omega

theorem mem_amtsOf {w : WMap} {T wp : Nat} {e : Script × Nat} (h : e ∈ amtsOf w T wp) :
    0 < e.2 ∧ ∃ x, (e.1, x) ∈ w ∧ e.2 = v36WorkerAmount x wp T := by
  unfold amtsOf at h
  split at h
  · simp at h
  · rw [List.mem_filter, List.mem_map] at h
    obtain ⟨⟨y, hy, rfl⟩, hpos⟩ := h
    exact ⟨by simpa using hpos, y.2, by simpa using hy, rfl⟩

theorem nodup_amtsOf {w : WMap} {T wp : Nat} (hk : KeysDistinct w) :
    ((amtsOf w T wp).map (·.1)).Nodup := by
  unfold amtsOf KeysDistinct at *
  split
  · simp
  · have hs := (List.filter_sublist (p := fun e : Script × Nat => decide (0 < e.2))
      (l := w.map (fun e => (e.1, v36WorkerAmount e.2 wp T)))).map (·.1)
    rw [List.map_map] at hs
    exact List.Nodup.sublist hs (by simpa [Function.comp_def] using hk)

theorem total_amtsOf_le {w : WMap} {T wp : Nat} (hw : total w ≤ T) : total (amtsOf w T wp) ≤ wp := by
  unfold amtsOf
  split
  · simp [total]
  · rename_i hT
    rw [total_filter_pos]
    have hT' : 0 < T := Nat.pos_of_ne_zero hT
    obtain ⟨h1, _⟩ := list_floor_bounds wp T hT' w
    have h2 : (w.map (fun e => v36WorkerAmount e.2 wp T)).sum * T ≤ wp * T :=
      Nat.le_trans h1 (Nat.mul_le_mul_left _ hw)
    have h3 := Nat.le_of_mul_le_mul_right h2 hT'
    simpa [total, List.map_map, Function.comp_def] using h3

theorem find_none_of_not_mem {M : List (Script × Nat)} {d : Script} (h : d ∉ M.map (·.1)) :
    M.find? (fun e => e.1 == d) = none := by
  rw [List.find?_eq_none]
  intro x hx
  have : x.1 ≠ d := fun hxd => h (List.mem_map.mpr ⟨x, hx, hxd⟩)
  simpa using this

theorem split_don (d : Script) : ∀ (M : List (Script × Nat)), (M.map (·.1)).Nodup →
    total (M.filter (fun e => e.1 != d && decide (0 < e.2))) +
      ((M.find? (fun e => e.1 == d)).map (fun e : Script × Nat => e.2)).getD 0 = total M
  | [], _ => rfl
  | e :: rest, hn => by
    rw [List.map_cons, List.nodup_cons] at hn
    have ih := split_don d rest hn.2
    by_cases hd : e.1 = d
    · subst hd
      have hf := find_none_of_not_mem (M := rest) hn.1
      rw [hf] at ih
      simp [List.filter_cons, List.find?_cons, total] at ih ⊢
      omega
    · by_cases hp : 0 < e.2
      · simp [List.filter_cons, List.find?_cons, total, hd, hp] at ih ⊢; omega
      · have : e.2 = 0 := by omega
        simp [List.filter_cons, List.find?_cons, total, hd, hp] at ih ⊢; omega

theorem map_decAt_of_not_mem {s : Script} : ∀ {M : List (Script × Nat)}, s ∉ M.map (·.1) →
    M.map (decAt s) = M
  | [], _ => rfl
  | e :: rest, h => by
    rw [List.map_cons, List.mem_cons, not_or] at h
    have hb : (e.1 == s) = false := by
      rw [beq_eq_false_iff_ne]; exact fun h' => h.1 h'.symm
    rw [List.map_cons, map_decAt_of_not_mem h.2]
    simp [decAt, hb]

theorem total_decAt {s : Script} {a : Nat} (ha : 1 ≤ a) : ∀ (M : List (Script × Nat)), (M.map (·.1)).Nodup →
    (s, a) ∈ M → total (M.map (decAt s)) + 1 = total M
  | [], _, h => nomatch h
  | e :: rest, hn, hm => by
    rw [List.map_cons, List.nodup_cons] at hn
    by_cases he : e.1 = s
    · have hnot : s ∉ rest.map (·.1) := he ▸ hn.1
      have hea : e = (s, a) := by
        rcases List.mem_cons.mp hm with h | h
        · exact h.symm
        · exact absurd (List.mem_map.mpr ⟨_, h, rfl⟩) hnot
      subst hea
      simp [decAt, total, map_decAt_of_not_mem hnot]
      omega
    · have hm' : (s, a) ∈ rest := by
        rcases List.mem_cons.mp hm with h | h
        · exact absurd (by rw [← h]) he
        · exact h
      have ih := total_decAt ha rest hn.2 hm'
      have hb : (e.1 == s) = false := by simpa using he
      simp only [List.map_cons, decAt, hb, total, List.sum_cons] at ih ⊢
      simp only [Bool.false_eq_true, ite_false]
      omega

theorem nodup_map_decAt {s : Script} {M : List (Script × Nat)} (h : (M.map (·.1)).Nodup) :
    ((M.map (decAt s)).map (·.1)).Nodup := by
  have : (M.map (decAt s)).map (·.1) = M.map (·.1) := by
    rw [List.map_map]; apply List.map_congr_left; intro e _
    simp only [Function.comp_apply, decAt]; split <;> rfl
  rw [this]; exact h

/-- The four ways the one-unit move can go. -/
theorem movedOf_cases (A : List (Script × Nat)) (wp : Nat) (don : Script) :
    (movedOf A wp don = (A, wp - total A) ∧ ¬(wp - total A < 1 ∧ 0 < wp)) ∨
    (movedOf A wp don = (A, wp - total A) ∧ (wp - total A < 1 ∧ 0 < wp) ∧
      A.filter (fun e => e.1 != don) = []) ∨
    (∃ s a, (s, a) ∈ A ∧ 1 ≤ a ∧ (wp - total A < 1 ∧ 0 < wp) ∧
      movedOf A wp don = (A.map (decAt s), wp - total A + 1)) ∨
    (∃ s a, (s, a) ∈ A ∧ a < 1 ∧ movedOf A wp don = (A, wp - total A)) := by
  unfold movedOf
  simp only [total] at *
  split
  · rename_i hc
    split
    · rename_i s a hl
      have hmem : (s, a) ∈ A := by
        rcases largestGo_mem none _ _ hl with h | h
        · cases h
        · exact (List.mem_filter.mp h).1
      split
      · exact Or.inr (Or.inr (Or.inl ⟨s, a, hmem, by assumption, hc, rfl⟩))
      · exact Or.inr (Or.inr (Or.inr ⟨s, a, hmem, by omega, rfl⟩))
    · rename_i hl
      exact Or.inr (Or.inl ⟨rfl, hc, largestGo_none_nil _ hl⟩)
  · rename_i hc
    exact Or.inl ⟨rfl, hc⟩


theorem sum_nonneg_list : ∀ (l : List Int), (∀ x ∈ l, 0 ≤ x) → 0 ≤ l.sum
  | [], _ => by simp
  | a :: l, h => by
    have := sum_nonneg_list l (fun x hx => h x (List.mem_cons_of_mem _ hx))
    have := h a (List.mem_cons_self ..)
    simp only [List.sum_cons]; omega

theorem shares_total_pos_aux (ss : List CollShare) (hlen : 2 ≤ ss.length)
    (hall : ∀ s ∈ ss, (100 * COIN : Int) ≤ s.amount ∧ s.amount ≤ (maxMoney : Int)) :
    0 < (ss.map (·.amount)).sum := by
  match ss, hlen, hall with
  | s :: rest, _, hall =>
    simp only [List.map_cons, List.sum_cons]
    have h1 := (hall s (List.mem_cons_self ..)).1
    have h2 := sum_nonneg_int rest (·.amount)
      (fun a ha => Int.le_trans (by simp [COIN]) (hall a (List.mem_cons_of_mem _ ha)).1)
    simp only [COIN] at h1
    omega

/-! ### Masternode outputs -/

theorem natCast_sum_map {α : Type} (l : List α) (f : α → Nat) :
    (((l.map f).sum : Nat) : Int) = (l.map (fun x => (f x : Int))).sum := by
  induction l with
  | nil => simp
  | cons a l ih => simp [ih]

theorem totalI_append {α : Type} (a b : List (α × Int)) : totalI (a ++ b) = totalI a + totalI b := by
  simp [totalI, List.map_append, List.sum_append]

theorem totalI_filter_pos {α : Type} : ∀ (L : List (α × Int)), (∀ e ∈ L, 0 ≤ e.2) →
    totalI (L.filter (fun o => decide (0 < o.2))) = totalI L
  | [], _ => rfl
  | e :: rest, h => by
    have ih := totalI_filter_pos rest (fun x hx => h x (List.mem_cons_of_mem _ hx))
    have he := h e (List.mem_cons_self ..)
    by_cases hp : 0 < e.2
    · simp [List.filter_cons, hp, totalI] at ih ⊢; omega
    · simp [List.filter_cons, hp, totalI] at ih ⊢; omega

theorem ownerSplitGo_nonneg (R : Int) (hR : 0 ≤ R) : ∀ (os : List OwnerPayout) (paid : Int),
    0 ≤ paid → 10000 * paid + R * (os.map (fun o => (o.reward : Int))).sum ≤ 10000 * R →
    ∀ e ∈ ownerSplitGo R os paid, 0 ≤ e.2
  | [], _, _, _, e, he => by simp [ownerSplitGo] at he
  | [o], paid, hp, hi, e, he => by
    simp only [ownerSplitGo, List.mem_singleton] at he
    subst he
    have : 0 ≤ R * (o.reward : Int) := Int.mul_nonneg hR (by omega)
    simp only [List.map_cons, List.map_nil, List.sum_cons, List.sum_nil, Int.add_zero] at hi
    simp only; omega
  | o :: o2 :: r, paid, hp, hi, e, he => by
    have hk : (0 : Int) ≤ o.reward := by omega
    have hrk : 0 ≤ R * (o.reward : Int) := Int.mul_nonneg hR hk
    have hdiv := Int.tdiv_eq_ediv_of_nonneg (b := 10000) hrk
    have ha0 : 0 ≤ R * (o.reward : Int) / 10000 := Int.ediv_nonneg hrk (by decide)
    have ha1 : 10000 * (R * (o.reward : Int) / 10000) ≤ R * (o.reward : Int) :=
      Int.mul_ediv_self_le (by decide)
    simp only [ownerSplitGo, List.mem_cons] at he
    rcases he with he | he
    · subst he; simp only; rw [hdiv]; exact ha0
    · have hrest : 0 ≤ R * ((o2 :: r).map (fun o => (o.reward : Int))).sum :=
        Int.mul_nonneg hR (sum_nonneg_int _ _ (fun x _ => by omega))
      apply ownerSplitGo_nonneg R hR (o2 :: r) _ (by rw [hdiv]; omega) _ e he
      rw [hdiv]
      simp only [List.map_cons, List.sum_cons] at hi hrest ⊢
      rw [Int.mul_add] at hi
      omega


theorem proRata_exact (t x wt : Int) (ht0 : 0 ≤ t) (ht : t ≤ (maxMoney : Int))
    (hx0 : 0 ≤ x) (hx : x ≤ wt) (hwt : 0 < wt) (hwt' : wt < 2 ^ 63) :
    proRataFloor t x wt = t * x / wt := by
  have hM : (maxMoney : Int) = 2100000000000000 := by simp [maxMoney, COIN]
  have ht64 : t < 2 ^ 64 := by rw [hM] at ht; omega
  have hu_t : u64 t = t.toNat := by unfold u64; rw [Int.emod_eq_of_lt ht0 ht64]
  have hu_x : u64 x = x.toNat := by unfold u64; rw [Int.emod_eq_of_lt hx0 (by omega)]
  have hu_w : u64 wt = wt.toNat := by unfold u64; rw [Int.emod_eq_of_lt (by omega) (by omega)]
  unfold proRataFloor
  rw [hu_t, hu_x, hu_w]
  have hle : t.toNat * x.toNat / wt.toNat ≤ t.toNat :=
    Nat.div_le_of_le_mul (by rw [Nat.mul_comm wt.toNat]; exact Nat.mul_le_mul_left _ (by omega))
  have hq : t.toNat * x.toNat / wt.toNat < 2 ^ 63 := by rw [hM] at ht; omega
  unfold i64
  rw [Nat.mod_eq_of_lt (by omega), ite_eq_left_iff.mpr (fun h => absurd hq h)]
  rw [Int.natCast_ediv, Int.natCast_mul, Int.toNat_of_nonneg ht0, Int.toNat_of_nonneg hx0,
    Int.toNat_of_nonneg (by omega)]

theorem splitSharesGo_length (t wt : Int) : ∀ (l : List Int) (paid : Int),
    (splitSharesGo t wt l paid).length = l.length
  | [], _ => rfl
  | [_], _ => rfl
  | a :: b :: r, paid => by
    simp [splitSharesGo, splitSharesGo_length t wt (b :: r)]

theorem splitSharesGo_nonneg (r wt : Int) (hr : 0 ≤ r) (hrM : r ≤ (maxMoney : Int)) (hwt : 0 < wt)
    (hwt' : wt < 2 ^ 63) : ∀ (l : List Int) (paid : Int), (∀ a ∈ l, 0 ≤ a ∧ a ≤ wt) → 0 ≤ paid →
    wt * paid + r * l.sum ≤ wt * r → ∀ e ∈ splitSharesGo r wt l paid, 0 ≤ e
  | [], _, _, _, _, e, he => by simp [splitSharesGo] at he
  | [a], paid, hl, hp, hi, e, he => by
    simp only [splitSharesGo, List.mem_singleton] at he
    subst he
    have := Int.mul_nonneg hr (hl a (List.mem_singleton_self _)).1
    simp only [List.sum_cons, List.sum_nil, Int.add_zero] at hi
    have : paid ≤ r := by
      have h1 : wt * paid ≤ wt * r := by omega
      exact Int.le_of_mul_le_mul_left h1 hwt
    omega
  | a :: b :: rest, paid, hl, hp, hi, e, he => by
    have ha := hl a (List.mem_cons_self ..)
    have hpr := proRata_exact r a wt hr hrM ha.1 ha.2 hwt hwt'
    have hra : 0 ≤ r * a := Int.mul_nonneg hr ha.1
    have hq0 : 0 ≤ r * a / wt := Int.ediv_nonneg hra (by omega)
    have hq1 : wt * (r * a / wt) ≤ r * a := Int.mul_ediv_self_le (by omega)
    simp only [splitSharesGo, List.mem_cons] at he
    rcases he with he | he
    · subst he; rw [hpr]; exact hq0
    · apply splitSharesGo_nonneg r wt hr hrM hwt hwt' (b :: rest) _
        (fun x hx => hl x (List.mem_cons_of_mem _ hx)) (by rw [hpr]; omega) _ e he
      rw [hpr]
      simp only [List.sum_cons] at hi ⊢
      rw [Int.mul_add] at hi
      rw [Int.mul_add]
      omega

theorem operatorCut_bounds (p : Payee) (R : Int) (hk : p.operatorReward ≤ 10000) (hR : 0 ≤ R) :
    0 ≤ operatorCut p R ∧ operatorCut p R ≤ R := by
  unfold operatorCut
  split
  · have hrk : 0 ≤ R * (p.operatorReward : Int) := Int.mul_nonneg hR (by omega)
    rw [Int.tdiv_eq_ediv_of_nonneg hrk]
    have h1 : 10000 * (R * (p.operatorReward : Int) / 10000) ≤ R * (p.operatorReward : Int) :=
      Int.mul_ediv_self_le (by decide)
    have h2 : R * (p.operatorReward : Int) ≤ R * 10000 := Int.mul_le_mul_of_nonneg_left (by omega) hR
    exact ⟨Int.ediv_nonneg hrk (by decide), by omega⟩
  · exact ⟨Int.le_refl 0, hR⟩

/-- The owner outputs of an admitted payee: non-negative, summing to `r`. -/
theorem owner_part (p : Payee) (hp : PayeeValid p) (r : Int) (hr : 0 ≤ r) (hrM : r ≤ (maxMoney : Int)) :
    let owner : List (Script × Int) :=
      if p.shares.isEmpty then (ownerSplitGo r p.owners 0).filter (fun o => decide (0 < o.2))
      else ((p.shares.map CollShare.payScript).zip
        (splitAmountByShares r (p.shares.map (·.amount)))).filter (fun o => decide (0 < o.2))
    (∀ o ∈ owner, 0 ≤ o.2) ∧ totalI owner = r := by
  obtain ⟨_, hown, hsh⟩ := hp
  simp only []
  split
  · rename_i he
    have hnil : p.shares = [] := List.isEmpty_iff.mp he
    obtain ⟨hne, _, hrw, hsum⟩ := hown hnil
    have hS : (p.owners.map (fun o => (o.reward : Int))).sum = 10000 := by
      rw [← natCast_sum_map, hsum]; rfl
    have hnn := ownerSplitGo_nonneg r hr p.owners 0 (Int.le_refl 0) (by rw [hS]; omega)
    refine ⟨fun o ho => by have := (List.mem_filter.mp ho).2; simp at this; omega, ?_⟩
    rw [totalI_filter_pos _ hnn, ownerSplitGo_sum r p.owners 0 hne]
    omega
  · rename_i he
    have hne : p.shares ≠ [] := fun h => he (List.isEmpty_iff.mpr h)
    obtain ⟨hl2, hl8, hall⟩ := hsh hne
    have hM : (maxMoney : Int) = 2100000000000000 := by simp [maxMoney, COIN]
    have hbnd : ∀ a ∈ p.shares.map (·.amount), 100 * (COIN : Int) ≤ a ∧ a ≤ (maxMoney : Int) := by
      intro a ha; obtain ⟨c, hc, rfl⟩ := List.mem_map.mp ha; exact hall c hc
    have hwt_le : (p.shares.map (·.amount)).sum ≤ 8 * (maxMoney : Int) := by
      have : ∀ (l : List Int), (∀ a ∈ l, 100 * (COIN : Int) ≤ a ∧ a ≤ (maxMoney : Int)) →
          l.sum ≤ l.length * (maxMoney : Int) := by
        intro l; induction l with
        | nil => simp
        | cons a l ih =>
          intro h; simp only [List.sum_cons, List.length_cons]
          have := ih (fun x hx => h x (List.mem_cons_of_mem _ hx))
          have := (h a (List.mem_cons_self ..)).2
          rw [Int.natCast_add, Int.add_mul]; omega
      have h1 := this _ hbnd
      have : ((p.shares.map (·.amount)).length : Int) ≤ 8 := by simp; omega
      have hmm : (0 : Int) ≤ (maxMoney : Int) := by omega
      have := Int.mul_le_mul_of_nonneg_right this hmm
      omega
    have hwt_pos : 0 < (p.shares.map (·.amount)).sum := shares_total_pos_aux p.shares hl2 hall
    have hlen : (splitAmountByShares r (p.shares.map (·.amount))).length ≤ (p.shares.map CollShare.payScript).length := by
      simp [splitAmountByShares, splitSharesGo_length]
    have hsnd := List.map_snd_zip hlen
    have hnn : ∀ e ∈ splitAmountByShares r (p.shares.map (·.amount)), 0 ≤ e := by
      unfold splitAmountByShares
      refine splitSharesGo_nonneg r _ hr hrM hwt_pos (by rw [hM] at hwt_le; omega) _ 0 ?_ (Int.le_refl 0) (by rw [Int.mul_zero, Int.zero_add, Int.mul_comm]; exact Int.le_refl _)
      intro a ha
      have := hbnd a ha
      have hsum_ge : a ≤ (p.shares.map (·.amount)).sum := by
        have : ∀ (l : List Int), (∀ x ∈ l, 0 ≤ x) → ∀ x ∈ l, x ≤ l.sum := by
          intro l; induction l with
          | nil => simp
          | cons y l ih =>
            intro h x hx; simp only [List.sum_cons]
            have := sum_nonneg_list l (fun z hz => h z (List.mem_cons_of_mem _ hz))
            rcases List.mem_cons.mp hx with rfl | hx
            · omega
            · have := ih (fun z hz => h z (List.mem_cons_of_mem _ hz)) x hx
              have := h y (List.mem_cons_self ..); omega
        exact this _ (fun x hx => by have := hbnd x hx; simp [COIN] at this; omega) a ha
      simp [COIN] at this
      exact ⟨by omega, hsum_ge⟩
    have hzip : ∀ e ∈ (p.shares.map CollShare.payScript).zip (splitAmountByShares r (p.shares.map (·.amount))),
        0 ≤ e.2 := fun e he => hnn e.2 (List.of_mem_zip he).2
    refine ⟨fun o ho => hzip o (List.mem_filter.mp ho).1, ?_⟩
    rw [totalI_filter_pos _ hzip]
    simp only [totalI]
    rw [hsnd]
    unfold splitAmountByShares
    rw [splitSharesGo_sum r _ _ 0 (by simpa using hne)]
    omega



/-! ### Owner split, last entry -/

theorem tdiv_bounds (x : Int) (hx : 0 ≤ x) :
    10000 * Int.tdiv x 10000 ≤ x ∧ x < 10000 * Int.tdiv x 10000 + 10000 := by
  rw [Int.tdiv_eq_ediv_of_nonneg hx]; omega

theorem ownerSplitGo_ne_nil (R : Int) : ∀ (os : List OwnerPayout) (paid : Int), os ≠ [] →
    ownerSplitGo R os paid ≠ []
  | [], _, h => absurd rfl h
  | [_], _, _ => by simp [ownerSplitGo]
  | _ :: _ :: _, _, _ => by simp [ownerSplitGo]

theorem getLast?_cons_ne {α : Type} (x : α) (l : List α) (h : l ≠ []) :
    (x :: l).getLast? = l.getLast? := by
  cases l with
  | nil => exact absurd rfl h
  | cons y t => first | rfl | simp

theorem ownerSplitGo_last_inv (R : Int) (hR : 0 ≤ R) : ∀ (os : List OwnerPayout) (paid a : Int)
    (last : OwnerPayout), os.getLast? = some last →
    (ownerSplitGo R os paid).getLast? = some (last.script, a) →
    0 ≤ 10000 * (a - Int.tdiv (R * (last.reward : Int)) 10000) + 10000 * paid - 10000 * R
        + R * (os.map (fun o => (o.reward : Int))).sum ∧
    10000 * (a - Int.tdiv (R * (last.reward : Int)) 10000) + 10000 * paid - 10000 * R
        + R * (os.map (fun o => (o.reward : Int))).sum ≤ 9999 * os.length
  | [], _, _, _, hl, _ => by simp at hl
  | [o], paid, a, last, hl, ha => by
    have hol : o = last := by simpa using hl
    subst hol
    have hA : R - paid = a := by simp [ownerSplitGo] at ha; exact ha
    obtain ⟨b1, b2⟩ := tdiv_bounds (R * (o.reward : Int)) (Int.mul_nonneg hR (by omega))
    simp only [List.map_cons, List.map_nil, List.sum_cons, List.sum_nil, Int.add_zero,
      List.length_cons, List.length_nil]
    omega
  | o :: o2 :: r, paid, a, last, hl, ha => by
    have hl' : (o2 :: r).getLast? = some last := by
      rwa [getLast?_cons_ne _ _ (List.cons_ne_nil _ _)] at hl
    have heq : ownerSplitGo R (o :: o2 :: r) paid =
        (o.script, Int.tdiv (R * (o.reward : Int)) 10000) ::
          ownerSplitGo R (o2 :: r) (paid + Int.tdiv (R * (o.reward : Int)) 10000) := rfl
    rw [heq, getLast?_cons_ne _ _ (ownerSplitGo_ne_nil R _ _ (List.cons_ne_nil _ _))] at ha
    obtain ⟨h1, h2⟩ := ownerSplitGo_last_inv R hR (o2 :: r) _ a last hl' ha
    obtain ⟨b1, b2⟩ := tdiv_bounds (R * (o.reward : Int)) (Int.mul_nonneg hR (by omega))
    simp only [List.map_cons, List.sum_cons, List.length_cons] at h1 h2 ⊢
    simp only [Int.mul_add] at h1 h2 ⊢
    constructor <;> push_cast at h2 ⊢ <;> omega

/-! ### Weight-map accumulation -/

theorem scriptLt_irrefl : ∀ (s : Script), scriptLt s s = false
  | [] => rfl
  | a :: as => by simp [scriptLt, scriptLt_irrefl as]

theorem scriptLt_trans : ∀ (p q r : Script), scriptLt p q = true → scriptLt q r = true →
    scriptLt p r = true
  | [], [], _, h, _ => by simp [scriptLt] at h
  | [], _ :: _, [], _, h => by simp [scriptLt] at h
  | [], _ :: _, _ :: _, _, _ => rfl
  | _ :: _, [], _, h, _ => by simp [scriptLt] at h
  | _ :: _, _ :: _, [], _, h => by simp [scriptLt] at h
  | a :: as, b :: bs, c :: cs, h1, h2 => by
    simp only [scriptLt, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h1 h2 ⊢
    rcases h1 with h1 | ⟨rfl, h1⟩ <;> rcases h2 with h2 | ⟨rfl, h2⟩
    · left; omega
    · left; omega
    · left; omega
    · right; exact ⟨rfl, scriptLt_trans as bs cs h1 h2⟩

theorem scriptLt_tri : ∀ (p q : Script), scriptLt p q = true ∨ p = q ∨ scriptLt q p = true
  | [], [] => Or.inr (Or.inl rfl)
  | [], _ :: _ => Or.inl rfl
  | _ :: _, [] => Or.inr (Or.inr rfl)
  | a :: as, b :: bs => by
    simp only [scriptLt, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq,
      List.cons.injEq]
    rcases Nat.lt_trichotomy a b with h | rfl | h
    · exact Or.inl (Or.inl h)
    · rcases scriptLt_tri as bs with h | h | h
      · exact Or.inl (Or.inr ⟨rfl, h⟩)
      · exact Or.inr (Or.inl ⟨rfl, h⟩)
      · exact Or.inr (Or.inr (Or.inr ⟨rfl, h⟩))
    · exact Or.inr (Or.inr (Or.inl h))

theorem lt_false_of_lt {p q : Script} (h : scriptLt q p = true) : scriptLt p q = false := by
  cases h' : scriptLt p q
  · rfl
  · have := scriptLt_trans _ _ _ h h'; rw [scriptLt_irrefl] at this; exact absurd this (by simp)

theorem beq_false_of_lt {p q : Script} (h : scriptLt p q = true) : (p == q) = false := by
  cases h' : (p == q)
  · rfl
  · have : p = q := by simpa using h'
    subst this; rw [scriptLt_irrefl] at h; exact absurd h (by simp)

theorem beq_false_of_gt {p q : Script} (h : scriptLt q p = true) : (p == q) = false := by
  cases h' : (p == q)
  · rfl
  · have : p = q := by simpa using h'
    subst this; rw [scriptLt_irrefl] at h; exact absurd h (by simp)

theorem eq_false_of_lt {p q : Script} (h : scriptLt p q = true) : (p = q) = False := by
  apply propext; constructor
  · intro he; subst he; rw [scriptLt_irrefl] at h; exact absurd h (by simp)
  · intro f; exact f.elim

theorem eq_false_of_gt {p q : Script} (h : scriptLt q p = true) : (p = q) = False := by
  apply propext; constructor
  · intro he; subst he; rw [scriptLt_irrefl] at h; exact absurd h (by simp)
  · intro f; exact f.elim

theorem no_lt_refl {p : Script} (h : scriptLt p p = true) : False := by
  rw [scriptLt_irrefl] at h; exact absurd h (by simp)

theorem no_lt_cycle2 {p q : Script} (h1 : scriptLt p q = true) (h2 : scriptLt q p = true) : False :=
  no_lt_refl (scriptLt_trans _ _ _ h1 h2)

theorem no_lt_cycle3 {p q r : Script} (h1 : scriptLt p q = true) (h2 : scriptLt q r = true)
    (h3 : scriptLt r p = true) : False :=
  no_lt_refl (scriptLt_trans _ _ _ (scriptLt_trans _ _ _ h1 h2) h3)

theorem insertAdd_comm (a b : Script × Nat) : ∀ (m : WMap),
    insertAdd a (insertAdd b m) = insertAdd b (insertAdd a m)
  | [] => by
    obtain ⟨ka, va⟩ := a; obtain ⟨kb, vb⟩ := b
    rcases scriptLt_tri ka kb with h3 | h3 | h3
    · simp [insertAdd, h3, lt_false_of_lt, beq_false_of_lt, beq_false_of_gt, eq_false_of_lt, eq_false_of_gt]
    · subst h3; simp [insertAdd, scriptLt_irrefl]; omega
    · simp [insertAdd, h3, lt_false_of_lt, beq_false_of_lt, beq_false_of_gt, eq_false_of_lt, eq_false_of_gt]
  | x :: xs => by
    have ih := insertAdd_comm a b xs
    obtain ⟨ka, va⟩ := a; obtain ⟨kb, vb⟩ := b; obtain ⟨kx, vx⟩ := x
    rcases scriptLt_tri ka kx with h1 | h1 | h1 <;> rcases scriptLt_tri kb kx with h2 | h2 | h2 <;>
      rcases scriptLt_tri ka kb with h3 | h3 | h3 <;> subst_vars <;>
      first
        | exact (no_lt_refl ‹_›).elim
        | exact (no_lt_cycle2 h1 h2).elim | exact (no_lt_cycle2 h2 h1).elim
        | exact (no_lt_cycle2 h1 h3).elim | exact (no_lt_cycle2 h3 h1).elim
        | exact (no_lt_cycle2 h2 h3).elim | exact (no_lt_cycle2 h3 h2).elim
        | exact (no_lt_cycle3 h1 h2 h3).elim | exact (no_lt_cycle3 h1 h3 h2).elim
        | exact (no_lt_cycle3 h2 h1 h3).elim | exact (no_lt_cycle3 h2 h3 h1).elim
        | exact (no_lt_cycle3 h3 h1 h2).elim | exact (no_lt_cycle3 h3 h2 h1).elim
        | (simp [insertAdd, scriptLt_irrefl, lt_false_of_lt, beq_false_of_lt, beq_false_of_gt,
            eq_false_of_lt, eq_false_of_gt, *]; done)
        | (simp [insertAdd, scriptLt_irrefl, lt_false_of_lt, beq_false_of_lt, beq_false_of_gt,
            eq_false_of_lt, eq_false_of_gt, *] <;> omega)

end Dash.Coinbase
