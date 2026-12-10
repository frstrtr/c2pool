#pragma once
// One startup tip event for a node restarted at the tip it stopped on.
//
// The header tip-changed callback is the only place that fires new_tip into
// the coin-state maintainer. A node restarted at the tip it stopped on gets
// no tip change until the next header arrives, so it has no serve tip until
// then even when every restored state names that tip. main_dash calls the
// same callback once at startup, with the restored tip as both the old and
// the new tip and the branch-switch flag false, but only when all five
// restored states name the header tip:
//   * the header-chain tip (hash, height);
//   * the UTXO set's best block (hash, height);
//   * the SML current block (hash, height);
//   * the credit pool's block (hash, height);
//   * the payee cursor (height): the payee machine's last applied height
//     when it holds a set, else the MN checkpoint cursor restored from disk;
// and no coin peer has advertised a height above the header tip. The
// header-chain sync check passes any tip less than 24 h old, so a node down
// for an hour restores a tip that passes it while the network is blocks
// ahead; the peer height is the only reference from outside the process
// that says so. 0 (no peer height advertised yet) does not fire.
// Every missing or different state leaves the node as it is without this
// event: it waits for the next header. A real tip change before the check
// also skips it, because that change already fired new_tip. The check runs
// once.
//
// These are the conditions CoinStateMaintainer::maybe_promote_pending_tip()
// checks at the tip (credit pool, payee cursor, SML currency), plus the
// UTXO set, so on a match the startup new_tip promotes the serve tip at once.

#include <core/uint256.hpp>

#include <cstdint>
#include <optional>
#include <string>

namespace dash::coin {

struct StartupBlockRef {
    uint256  hash;
    uint32_t height{0};
};

struct StartupTipLegs {
    std::optional<StartupBlockRef> header_tip;
    std::optional<StartupBlockRef> utxo_best;
    std::optional<StartupBlockRef> sml;
    std::optional<StartupBlockRef> credit_pool;
    std::optional<uint32_t>        payee_cursor;
    // The best height any coin peer advertised (HeaderChain::peer_tip_height);
    // 0 = none advertised yet.
    uint32_t                       peer_tip_height{0};
};

struct StartupTipDecision {
    bool        fire{false};
    // "fire", or the first state that does not name the header tip. A static
    // literal; it goes into one log line.
    const char* reason{""};
};

inline bool startup_leg_names(const std::optional<StartupBlockRef>& leg,
                              const StartupBlockRef& tip)
{
    return leg && leg->height == tip.height && leg->hash == tip.hash;
}

/// The rule, as a pure function of the five states, the peer height and
/// whether a real tip change was seen before the check.
inline StartupTipDecision decide_startup_tip_event(const StartupTipLegs& l,
                                                   bool tip_changed_before)
{
    if (tip_changed_before)
        return {false, "tip-changed-before-the-check"};
    if (!l.header_tip || l.header_tip->hash.IsNull() || l.header_tip->height == 0)
        return {false, "no-header-tip"};
    const StartupBlockRef& tip = *l.header_tip;
    if (l.peer_tip_height == 0)                return {false, "peer-tip-unknown"};
    if (l.peer_tip_height > tip.height)        return {false, "peer-tip-above"};
    if (!l.utxo_best)                          return {false, "no-utxo-best"};
    if (!startup_leg_names(l.utxo_best, tip))  return {false, "utxo-best-differs"};
    if (!l.sml)                                return {false, "no-sml"};
    if (!startup_leg_names(l.sml, tip))        return {false, "sml-differs"};
    if (!l.credit_pool)                        return {false, "no-credit-pool"};
    if (!startup_leg_names(l.credit_pool, tip)) return {false, "credit-pool-differs"};
    if (!l.payee_cursor)                       return {false, "no-payee-cursor"};
    if (*l.payee_cursor != tip.height)         return {false, "payee-cursor-differs"};
    return {true, "fire"};
}

/// "header=H peer=P utxo=H sml=H cp=H payee=H", "-" for a missing state or
/// no peer height, and a trailing "!" on a state whose hash differs from the
/// header tip's.
inline std::string describe_startup_legs(const StartupTipLegs& l)
{
    auto ref = [&](const char* name, const std::optional<StartupBlockRef>& leg) {
        std::string s = std::string(" ") + name + "=";
        if (!leg) return s + "-";
        s += std::to_string(leg->height);
        if (l.header_tip && leg->hash != l.header_tip->hash) s += "!";
        return s;
    };
    std::string out = "header=" + (l.header_tip ? std::to_string(l.header_tip->height)
                                                : std::string("-"));
    out += " peer=" + (l.peer_tip_height ? std::to_string(l.peer_tip_height)
                                         : std::string("-"));
    out += ref("utxo", l.utxo_best);
    out += ref("sml", l.sml);
    out += ref("cp", l.credit_pool);
    out += " payee=" + (l.payee_cursor ? std::to_string(*l.payee_cursor) : std::string("-"));
    return out;
}

/// The once-only latch main_dash holds. note_tip_change() is called by the
/// header tip-changed callback; take() runs the check the first time and
/// answers "already-checked" after that, so the startup event fires at most
/// once per process.
class StartupTipEvent {
public:
    void note_tip_change() { m_tip_changed = true; }

    StartupTipDecision take(const StartupTipLegs& legs)
    {
        if (m_checked) return {false, "already-checked"};
        m_checked = true;
        return decide_startup_tip_event(legs, m_tip_changed);
    }

    bool checked() const { return m_checked; }

private:
    bool m_tip_changed{false};
    bool m_checked{false};
};

} // namespace dash::coin
