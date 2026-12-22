/-
C ABI of the model, for the differential fuzzer (closed part; the codec stays
beside the @[export], inside spec/challenge/).

One entry point takes a request as bytes and returns the reply as bytes, so no
Lean object other than a byte array crosses the boundary.

Integers are little-endian and fixed width; `i64` is two's complement. A
script is `u16 len | len bytes`.

  op 1, subsidy and shares at a height
    request  u8 op | u32 height | u32 mnrr | u32 cycle | u64 fees
    reply    u64 blockReward | u64 platformReward | u64 superblockBudget
             | i64 mnPayment          (mnShare(blockReward + fees) - platform)

  op 2, masternode payee outputs
    request  u8 op | i64 mnReward | i64 platform | u8 evo | u8 hasPayee [payee]
    reply    u32 m | m x ( script | i64 amount )

  op 3, v36 amounts rule
    request  u8 op | u64 wp | u320 T | script donation | u16 n
             | n x ( script | u320 w )      (accumulated into a weight map)
    reply    u32 k | k x ( script | u64 amount ) | u64 donation

  op 4, one block: template value, packed payments, both v36 builders
    request  u8 op | u32 height | u32 mnrr | u64 fees | u8 hasPayee [payee]
             | u16 s | s x ( script | u64 amount )      (treasury schedule)
             | script donation | u64 T | u16 n | n x ( script | u64 w )
    reply    u64 coinbaseValue | outputs packed | outputs stratum
             | u8 gentxOk | outputs gentx

  op 5, credit-pool step
    request  u8 op | i64 prev | u32 height | u32 mnrr | u16 n | n x u64 lock
             | u64 unlocks
    reply    i64 next

  op 6, as op 1 (the fuzzer answers it from a transcription of the upstream
       formulas instead of the c2pool functions)

  op 7, the payee match (FindUnmatchedMasternodePayment)
    request  u8 op | u8 strict | u16 ne | ne x txout | u16 na | na x txout
    reply    u8 found | u32 index          (found 0: no unmatched output)

  op 8, the payee of a masternode state (dmn_payee_of)
    request  u8 op | u16 nVersion | script scriptPayout | u16 operatorReward
             | script operatorScript | u8 np | np x ( script | u16 reward )
             | u8 ns | ns x ( i64 amount | script refund | script reward )
    reply    payee

  payee    u16 operatorReward | script operatorScript
           | u8 ns | ns x ( i64 amount | script refund | script reward )
           | u8 no | no x ( script | u16 reward )
  outputs  u32 m | m x ( script | u64 amount )
  txout    script | i64 value

  any other op: empty reply.

The model computes in exact integers; a reply field is the value reduced to its
width. The fuzzer keeps its inputs inside the documented ranges.
-/
import DashSpec.Model

namespace Dash.Coinbase.FFI

open Dash.Coinbase

/-- The byte at `i`; zero past the end. -/
@[inline] def byteAt (b : ByteArray) (i : Nat) : Nat :=
  if h : i < b.size then (b[i]'h).toNat else 0

/-- `k` bytes at `off`, little-endian. -/
def readLE (b : ByteArray) (off k : Nat) : Nat :=
  (List.range k).foldr (fun i acc => acc * 256 + byteAt b (off + i)) 0

/-- A reader: from an offset to a value and the next offset. -/
abbrev Rd (α : Type) := Nat → α × Nat

def rdU (b : ByteArray) (k : Nat) : Rd Nat := fun off => (readLE b off k, off + k)

def rdI64 (b : ByteArray) : Rd Int := fun off => (i64 (readLE b off 8), off + 8)

def rdScript (b : ByteArray) : Rd Script := fun off =>
  let n := readLE b off 2
  ((List.range n).map (fun i => byteAt b (off + 2 + i)), off + 2 + n)

def rdList {α : Type} (f : Rd α) : Nat → Rd (List α)
  | 0, off => ([], off)
  | n + 1, off =>
    let (x, o1) := f off
    let (xs, o2) := rdList f n o1
    (x :: xs, o2)

def rdPair {α β : Type} (f : Rd α) (g : Rd β) : Rd (α × β) := fun off =>
  let (x, o1) := f off
  let (y, o2) := g o1
  ((x, y), o2)

def rdShare (b : ByteArray) : Rd CollShare := fun off =>
  let (amount, o1) := rdI64 b off
  let (refund, o2) := rdScript b o1
  let (reward, o3) := rdScript b o2
  ({ amount := amount, refund := refund, reward := reward }, o3)

def rdOwner (b : ByteArray) : Rd OwnerPayout := fun off =>
  let (script, o1) := rdScript b off
  let (reward, o2) := rdU b 2 o1
  ({ script := script, reward := reward }, o2)

def rdPayee (b : ByteArray) : Rd Payee := fun off =>
  let (opReward, o1) := rdU b 2 off
  let (opScript, o2) := rdScript b o1
  let (ns, o3) := rdU b 1 o2
  let (shares, o4) := rdList (rdShare b) ns o3
  let (no, o5) := rdU b 1 o4
  let (owners, o6) := rdList (rdOwner b) no o5
  ({ operatorReward := opReward, operatorScript := opScript, shares := shares,
     owners := owners }, o6)

def rdOptPayee (b : ByteArray) : Rd (Option Payee) := fun off =>
  if byteAt b off = 0 then (none, off + 1)
  else
    let (p, o) := rdPayee b (off + 1)
    (some p, o)

def rdTxOut (b : ByteArray) : Rd TxOut := fun off =>
  let (script, o1) := rdScript b off
  let (value, o2) := rdI64 b o1
  ((script, value), o2)

def rdMnState (b : ByteArray) : Rd MnState := fun off =>
  let (ver, o1) := rdU b 2 off
  let (payout, o2) := rdScript b o1
  let (opReward, o3) := rdU b 2 o2
  let (opScript, o4) := rdScript b o3
  let (np, o5) := rdU b 1 o4
  let (payouts, o6) := rdList (rdOwner b) np o5
  let (ns, o7) := rdU b 1 o6
  let (shares, o8) := rdList (rdShare b) ns o7
  ({ nVersion := ver, scriptPayout := payout, operatorReward := opReward,
     operatorScript := opScript, v24 := { payouts := payouts, shares := shares } }, o8)

/-- Append `n` reduced to `k` bytes, little-endian. -/
def writeLE (out : ByteArray) (n k : Nat) : ByteArray :=
  (List.range k).foldl (fun o i => o.push (UInt8.ofNat ((n / 256 ^ i) % 256))) out

def writeI64 (out : ByteArray) (x : Int) : ByteArray := writeLE out (u64 x) 8

def writeScript (out : ByteArray) (s : Script) : ByteArray :=
  s.foldl (fun o x => o.push (UInt8.ofNat x)) (writeLE out s.length 2)

def writeOutputs (out : ByteArray) (outs : List (Script × Nat)) : ByteArray :=
  outs.foldl (fun o e => writeLE (writeScript o e.1) e.2 8) (writeLE out outs.length 4)

def writeIOutputs (out : ByteArray) (outs : List (Script × Int)) : ByteArray :=
  outs.foldl (fun o e => writeI64 (writeScript o e.1) e.2) (writeLE out outs.length 4)

def subsidyReply (inp : ByteArray) : ByteArray :=
  let h := readLE inp 1 4
  let mnrr := readLE inp 5 4
  let cycle := readLE inp 9 4
  let fees := readLE inp 13 8
  let platform := platformReward h mnrr
  let o := writeLE ByteArray.empty (blockReward h) 8
  let o := writeLE o platform 8
  let o := writeLE o (superblockBudget h cycle) 8
  writeI64 o ((mnShare (blockReward h + fees) : Int) - platform)

def payeeReply (inp : ByteArray) : ByteArray :=
  let mnReward := i64 (readLE inp 1 8)
  let platform := i64 (readLE inp 9 8)
  let evo := byteAt inp 17 != 0
  let (payee, _) := rdOptPayee inp 18
  writeIOutputs ByteArray.empty (mnOutputs mnReward platform evo payee)

def amountsReply (inp : ByteArray) : ByteArray :=
  let wp := readLE inp 1 8
  let T := readLE inp 9 40
  let (don, o1) := rdScript inp 49
  let (n, o2) := rdU inp 2 o1
  let (entries, _) := rdList (rdPair (rdScript inp) (rdU inp 40)) n o2
  let a := v36Amounts (accum entries) T wp don
  writeLE (writeOutputs ByteArray.empty a.miners) a.donation 8

def blockReply (inp : ByteArray) : ByteArray :=
  let h := readLE inp 1 4
  let mnrr := readLE inp 5 4
  let fees := readLE inp 9 8
  let (payee, o1) := rdOptPayee inp 17
  let (ns, o2) := rdU inp 2 o1
  let (sb, o3) := rdList (rdPair (rdScript inp) (rdU inp 8)) ns o2
  let (don, o4) := rdScript inp o3
  let (T, o5) := rdU inp 8 o4
  let (n, o6) := rdU inp 2 o5
  let (entries, _) := rdList (rdPair (rdScript inp) (rdU inp 8)) n o6
  let b : BlockIn := { height := h, fees := fees, mnrrHeight := mnrr, payee := payee,
                       superblock := sb }
  let cv := coinbaseValue b
  let pays := packedPayments b
  let w := accum entries
  let o := writeLE ByteArray.empty cv 8
  let o := writeOutputs o pays
  let o := writeOutputs o (stratumOutputs cv pays w T don)
  match gentxOutputs cv pays w T don with
  | some g => writeOutputs (o.push 1) g
  | none => writeOutputs (o.push 0) []

def creditReply (inp : ByteArray) : ByteArray :=
  let prev := i64 (readLE inp 1 8)
  let h := readLE inp 9 4
  let mnrr := readLE inp 13 4
  let (n, o1) := rdU inp 2 17
  let (locks, o2) := rdList (rdU inp 8) n o1
  let unlocks := readLE inp o2 8
  writeI64 ByteArray.empty (creditPoolNext prev (platformReward h mnrr) locks unlocks)

/-- A payee in the request layout (`payee` above). -/
def writePayee (out : ByteArray) (p : Payee) : ByteArray :=
  let o := writeScript (writeLE out p.operatorReward 2) p.operatorScript
  let o := p.shares.foldl (fun o c => writeScript (writeScript (writeI64 o c.amount) c.refund) c.reward)
    (writeLE o p.shares.length 1)
  p.owners.foldl (fun o w => writeLE (writeScript o w.script) w.reward 2) (writeLE o p.owners.length 1)

def matchReply (inp : ByteArray) : ByteArray :=
  let strict := byteAt inp 1 != 0
  let (ne, o1) := rdU inp 2 2
  let (e, o2) := rdList (rdTxOut inp) ne o1
  let (na, o3) := rdU inp 2 o2
  let (a, _) := rdList (rdTxOut inp) na o3
  match findUnmatched strict e a with
  | none => writeLE (ByteArray.empty.push 0) 0 4
  | some i => writeLE (ByteArray.empty.push 1) i 4

def stateReply (inp : ByteArray) : ByteArray :=
  let (st, _) := rdMnState inp 1
  writePayee ByteArray.empty (dmnPayeeOf st)

/-- The oracle: one request in, one reply out. -/
@[export dash_coinbase_oracle]
def oracle (inp : ByteArray) : ByteArray :=
  match byteAt inp 0 with
  | 1 => subsidyReply inp
  | 2 => payeeReply inp
  | 3 => amountsReply inp
  | 4 => blockReply inp
  | 5 => creditReply inp
  | 6 => subsidyReply inp
  | 7 => matchReply inp
  | 8 => stateReply inp
  | _ => ByteArray.empty

end Dash.Coinbase.FFI
