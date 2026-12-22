// Domain edge-case classes for the Dash coinbase value (labels only; fuzz/fv_classify.hpp).
// Each predicate sees `before`, `op` and `after` = the ORACLE's reply to the step. The case is one
// request of the C ABI documented in spec/challenge/DashSpec/Oracle.lean (op byte first); the
// helpers below decode the fields a class tests and give false on any input they cannot decode.
// Included only by the classify build: the verdict binary holds none of this.
#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>

namespace fvclasses {
namespace dash {

using Bytes = std::vector<std::uint8_t>;

// A bounds-checked little-endian reader over a request or a reply.
struct Rd {
  const Bytes& b;
  std::size_t at = 0;
  bool ok = true;
  std::uint64_t le(int n) {
    std::uint64_t x = 0;
    if (at + static_cast<std::size_t>(n) > b.size()) { ok = false; at = b.size(); return 0; }
    for (int i = 0; i < n; ++i) x |= static_cast<std::uint64_t>(b[at + i]) << (8 * i);
    at += static_cast<std::size_t>(n);
    return x;
  }
  Bytes script() {
    const std::size_t n = static_cast<std::size_t>(le(2));
    if (!ok || at + n > b.size()) { ok = false; at = b.size(); return {}; }
    Bytes s(b.begin() + static_cast<std::ptrdiff_t>(at), b.begin() + static_cast<std::ptrdiff_t>(at + n));
    at += n;
    return s;
  }
};

inline int opcode(const Bytes& req) { return req.empty() ? -1 : req[0]; }

// ops 1 and 6: u8 op | u32 height | u32 mnrr | u32 cycle | u64 fees
struct Subsidy { std::uint64_t h = 0, mnrr = 0; bool ok = false; };
inline Subsidy subsidy(const Bytes& req) {
  Subsidy s; if (opcode(req) != 1 && opcode(req) != 6) return s;
  Rd r{req, 1}; s.h = r.le(4); s.mnrr = r.le(4); r.le(4); r.le(8); s.ok = r.ok; return s;
}
// The subsidy interval of the model: halvingInterval (Model.lean, 210240); the step falls between
// heights h and h + 1 where (h - 1) / halvingInterval changes, i.e. (h - 1) mod 210240 in {0, 210239}.
inline bool at_subsidy_step(const Bytes& req) {
  const Subsidy s = subsidy(req);
  if (!s.ok) return false;
  const std::uint64_t m = (s.h == 0 ? 0 : s.h - 1) % 210240;
  return m == 0 || m == 210239;
}

// The payee block of ops 2 and 4: u8 has | u16 opReward | script opScript | u8 ns | ns x (i64 | script | script)
// | u8 no | no x (script | u16 reward)
struct Payee { bool present = false; std::uint64_t op_reward = 0; std::size_t op_script = 0, ns = 0, no = 0; };
inline Payee read_payee(Rd& r) {
  Payee p; p.present = r.le(1) != 0;
  if (!p.present) return p;
  p.op_reward = r.le(2); p.op_script = r.script().size();
  p.ns = static_cast<std::size_t>(r.le(1));
  for (std::size_t i = 0; i < p.ns && r.ok; ++i) { r.le(8); r.script(); r.script(); }
  p.no = static_cast<std::size_t>(r.le(1));
  for (std::size_t i = 0; i < p.no && r.ok; ++i) { r.script(); r.le(2); }
  return p;
}
// op 2: u8 op | i64 mnReward | i64 platform | u8 evo | payee; reply u32 m | outputs
struct PayeeCase { Payee p; bool ok = false; };
inline PayeeCase payee_case(const Bytes& req) {
  PayeeCase c; if (opcode(req) != 2) return c;
  Rd r{req, 1}; r.le(8); r.le(8); r.le(1); c.p = read_payee(r); c.ok = r.ok; return c;
}

// op 3: u8 op | u64 wp | u320 T | script donation | u16 n | n x (script | u320 w); reply ... | u64 donation (last 8 bytes)
inline bool amounts_total_zero(const Bytes& req) {
  if (opcode(req) != 3) return false;
  Rd r{req, 1}; r.le(8);
  bool zero = true;
  for (int i = 0; i < 5; ++i) zero = zero && r.le(8) == 0;
  return r.ok && zero;
}
inline bool amounts_entry_on_donation(const Bytes& req) {
  if (opcode(req) != 3) return false;
  Rd r{req, 1}; r.le(8); for (int i = 0; i < 5; ++i) r.le(8);
  const Bytes don = r.script();
  const std::size_t n = static_cast<std::size_t>(r.le(2));
  for (std::size_t i = 0; i < n && r.ok; ++i) {
    const Bytes s = r.script(); for (int k = 0; k < 5; ++k) r.le(8);
    if (r.ok && s == don) return true;
  }
  return false;
}
inline bool amounts_donation_is(const Bytes& req, const Bytes& reply, std::uint64_t v) {
  if (opcode(req) != 3 || reply.size() < 12) return false;
  Rd r{reply, reply.size() - 8};
  return r.le(8) == v;
}

// op 4: u8 op | u32 h | u32 mnrr | u64 fees | payee | u16 s | s x (script | u64) | ...
inline bool block_has_treasury(const Bytes& req) {
  if (opcode(req) != 4) return false;
  Rd r{req, 1}; r.le(4); r.le(4); r.le(8); read_payee(r);
  const std::uint64_t s = r.le(2);
  return r.ok && s > 0;
}
// reply: u64 coinbaseValue | outputs packed | outputs stratum | u8 gentxOk | outputs gentx
inline bool block_gentx_refused(const Bytes& req, const Bytes& reply) {
  if (opcode(req) != 4) return false;
  Rd r{reply, 0}; r.le(8);
  for (int k = 0; k < 2; ++k) {
    const std::uint64_t m = r.le(4);
    for (std::uint64_t i = 0; i < m && r.ok; ++i) { r.script(); r.le(8); }
  }
  const std::uint64_t ok = r.le(1);
  return r.ok && ok == 0;
}

// op 5: u8 op | i64 prev | u32 h | u32 mnrr | u16 n | n x u64 | u64 unlocks
inline bool credit_locks_and_unlocks(const Bytes& req) {
  if (opcode(req) != 5) return false;
  Rd r{req, 1}; r.le(8); r.le(4); r.le(4);
  const std::uint64_t n = r.le(2);
  for (std::uint64_t i = 0; i < n && r.ok; ++i) r.le(8);
  const std::uint64_t unlocks = r.le(8);
  return r.ok && n > 0 && unlocks > 0;
}

// op 7: u8 op | u8 strict | u16 ne | ne x (script | i64) | u16 na | na x (script | i64); reply u8 found | u32 index
struct TxOut { Bytes s; std::uint64_t v; bool operator==(const TxOut& o) const { return s == o.s && v == o.v; } };
struct Match { bool strict = false; std::vector<TxOut> e, a; bool ok = false; };
inline Match match_case(const Bytes& req) {
  Match m; if (opcode(req) != 7) return m;
  Rd r{req, 1}; m.strict = r.le(1) != 0;
  const std::uint64_t ne = r.le(2);
  for (std::uint64_t i = 0; i < ne && r.ok; ++i) { Bytes s = r.script(); m.e.push_back({s, r.le(8)}); }
  const std::uint64_t na = r.le(2);
  for (std::uint64_t i = 0; i < na && r.ok; ++i) { Bytes s = r.script(); m.a.push_back({s, r.le(8)}); }
  m.ok = r.ok; return m;
}
inline bool match_found(const Bytes& reply) { return !reply.empty() && reply[0] == 1; }
inline bool has_duplicate(const std::vector<TxOut>& e) {
  for (std::size_t i = 0; i < e.size(); ++i)
    for (std::size_t j = i + 1; j < e.size(); ++j)
      if (e[i] == e[j]) return true;
  return false;
}
inline bool every_expected_present(const Match& m) {
  for (const auto& x : m.e) {
    bool in = false;
    for (const auto& y : m.a) in = in || x == y;
    if (!in) return false;
  }
  return true;
}

// op 8: u8 op | u16 nVersion | script payout | u16 opReward | script opScript | u8 np | np x (script | u16)
// | u8 ns | ns x (i64 | script | script)
struct State { std::uint64_t version = 0, op_reward = 0; std::size_t op_script = 0, np = 0, ns = 0; bool ok = false; };
inline State state_case(const Bytes& req) {
  State s; if (opcode(req) != 8) return s;
  Rd r{req, 1}; s.version = r.le(2); r.script(); s.op_reward = r.le(2); s.op_script = r.script().size();
  s.np = static_cast<std::size_t>(r.le(1));
  for (std::size_t i = 0; i < s.np && r.ok; ++i) { r.script(); r.le(2); }
  s.ns = static_cast<std::size_t>(r.le(1));
  for (std::size_t i = 0; i < s.ns && r.ok; ++i) { r.le(8); r.script(); r.script(); }
  s.ok = r.ok; return s;
}

}  // namespace dash

inline const std::vector<fvfuzz::Class<binding::State, binding::Op>>& table() {
  using namespace dash;
  static const std::vector<fvfuzz::Class<binding::State, binding::Op>> t = {
      // op 1/6: the height sits at a subsidy step (halvingInterval = 210240, Model.lean)
      FV_CLASS("op 1/6: height at a subsidy step ((h - 1) mod 210240 is 0 or 210239)",
               at_subsidy_step(op.get().request)),
      // op 1/6: below the MN_RR height, where the platform share is 0
      FV_CLASS("op 1/6: height below MN_RR", subsidy(op.get().request).ok &&
               subsidy(op.get().request).h < subsidy(op.get().request).mnrr),
      // op 2: no payee scheduled
      FV_CLASS("op 2: no payee", payee_case(op.get().request).ok && !payee_case(op.get().request).p.present),
      // op 2: a shared masternode (collateral shares)
      FV_CLASS("op 2: shared payee", payee_case(op.get().request).ok && payee_case(op.get().request).p.ns > 0),
      // op 2: an owner payout list of the maximum 8 entries
      FV_CLASS("op 2: payout list of 8 entries", payee_case(op.get().request).ok &&
               payee_case(op.get().request).p.present && payee_case(op.get().request).p.ns == 0 &&
               payee_case(op.get().request).p.no == 8),
      // op 2: an operator rate above 10000 (outside the registration rule; fuzzed for the defined behaviour)
      FV_CLASS("op 2: operator rate above 10000", payee_case(op.get().request).ok &&
               payee_case(op.get().request).p.op_reward > 10000),
      // op 2: an operator rate set with an empty operator script (no operator cut)
      FV_CLASS("op 2: operator rate set, operator script empty", payee_case(op.get().request).ok &&
               payee_case(op.get().request).p.op_reward > 0 && payee_case(op.get().request).p.op_script == 0),
      // op 3: total weight T = 0 (every amount goes to the donation)
      FV_CLASS("op 3: total weight 0", amounts_total_zero(op.get().request)),
      // op 3: a weight keyed on the donation script itself
      FV_CLASS("op 3: entry keyed on the donation script", amounts_entry_on_donation(op.get().request)),
      // op 3: a donation of exactly one unit (among them the moved-unit case)
      FV_CLASS("op 3: donation of exactly 1", amounts_donation_is(op.get().request, after, 1)),
      // op 4: a treasury (superblock) schedule in the block
      FV_CLASS("op 4: treasury schedule present", block_has_treasury(op.get().request)),
      // op 4: the share's generation tx is refused (payments of 2^64 or more)
      FV_CLASS("op 4: gentx refused", block_gentx_refused(op.get().request, after)),
      // op 5: asset locks and unlocks in the same block
      FV_CLASS("op 5: locks and unlocks both present", credit_locks_and_unlocks(op.get().request)),
      // op 7: an empty expected list
      FV_CLASS("op 7: no expected outputs", match_case(op.get().request).ok && match_case(op.get().request).e.empty()),
      // op 7: strict match with a repeated expected output (multiplicity matters)
      FV_CLASS("op 7: strict, expected output repeated", match_case(op.get().request).ok &&
               match_case(op.get().request).strict && has_duplicate(match_case(op.get().request).e)),
      // op 7: strict match unmatched where the loose match finds every expected output
      FV_CLASS("op 7: strict unmatched, loose would match", match_case(op.get().request).ok &&
               match_case(op.get().request).strict && match_found(after) &&
               every_expected_present(match_case(op.get().request))),
      // op 7: an unmatched expected output is reported
      FV_CLASS("op 7: unmatched output found", match_case(op.get().request).ok && match_found(after)),
      // op 8: a legacy state (version below EXT_ADDR = 3)
      FV_CLASS("op 8: legacy state (version below 3)", state_case(op.get().request).ok &&
               state_case(op.get().request).version < 3),
      // op 8: a version-3 state with a payout list and no shares
      FV_CLASS("op 8: version-3 payout list", state_case(op.get().request).ok &&
               state_case(op.get().request).version >= 3 && state_case(op.get().request).ns == 0 &&
               state_case(op.get().request).np > 0),
      // op 8: a version-3 shared state
      FV_CLASS("op 8: version-3 shared", state_case(op.get().request).ok &&
               state_case(op.get().request).version >= 3 && state_case(op.get().request).ns > 0),
      // op 8: operator fields set (rate and script)
      FV_CLASS("op 8: operator fields set", state_case(op.get().request).ok &&
               state_case(op.get().request).op_reward > 0 && state_case(op.get().request).op_script > 0),
  };
  return t;
}

}  // namespace fvclasses
