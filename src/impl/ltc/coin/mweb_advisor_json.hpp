// SPDX-License-Identifier: AGPL-3.0-or-later
// /local_stats "ltc_mweb"."libmw_copies": the MWEB advisor's counters.
#pragma once

#include "mweb_advisor.hpp"

#include <nlohmann/json.hpp>

namespace ltc {
namespace coin {

inline nlohmann::json mweb_advisor_stats_json(const MwebAdvisorStats& s)
{
    nlohmann::json j;
    j["available"] = s.available;
    j["disabled_reason"] = s.disabled_reason;
    j["copies_ok"] = s.copies_ok;
    j["copies_bad_rule"] = s.copies_bad_rule;
    j["copies_bad_parse"] = s.copies_bad_parse;
    j["copies_bad_crypto"] = s.copies_bad_crypto;
    j["copies_fault"] = s.copies_fault;
    j["copies_sums_ok"] = s.copies_sums_ok;
    j["copies_sums_bad"] = s.copies_sums_bad;
    j["copies_sums_fault"] = s.copies_sums_fault;
    j["copies_sums_skipped"] = s.copies_sums_skipped;
    j["binding_mismatch"] = s.binding_mismatch;
    j["oversize"] = s.oversize;
    j["timeout"] = s.timeout;
    j["helper_died"] = s.helper_died;
    j["reply_bad"] = s.reply_bad;
    j["exit_late"] = s.exit_late;
    j["start_failed"] = s.start_failed;
    j["spawn_resource"] = s.spawn_resource;
    j["post_failed"] = s.post_failed;
    j["io_error"] = s.io_error;
    j["last_exit"] = s.last_exit;
    j["cap_off"] = {{"sanitizer", s.cap_off_sanitizer}, {"vm_size", s.cap_off_vm_size}};
    j["recheck_early"] = s.recheck_early;
    j["stderr_dropped_bytes"] = s.stderr_dropped_bytes;
    j["start_failures_in_a_row"] = s.start_failures_in_a_row;
    nlohmann::json ready = nullptr;
    if (s.have_ready) {
        ready = {{"oom_score_adj", s.ready_oom_score_adj},
                 {"as_cap", s.ready_as_cap},
                 {"cap_off", s.ready_cap_off}};
    }
    j["last_ready"] = ready;
    nlohmann::json per_source = nlohmann::json::object();
    for (size_t i = 0; i < kMwebSourceCount; ++i) {
        const auto& p = s.per_source[i];
        per_source[mweb_source_name(static_cast<MwebSource>(i))] = {
            {"posted", p.posted},
            {"dup_skipped", p.dup_skipped},
            {"dropped", p.dropped},
            {"not_checked", p.not_checked}};
    }
    j["per_source"] = per_source;
    j["rechecks"] = s.rechecks;
    j["spawn_ms_max"] = s.spawn_ms_max;
    j["last_ms"] = s.last_ms;
    j["max_ms"] = s.max_ms;
    j["vm_peak_kb_max"] = s.vm_peak_kb_max;
    j["rss_hwm_kb_max"] = s.rss_hwm_kb_max;
    nlohmann::json last = nullptr;
    if (s.last_not_ok_copy.set) {
        const auto& c = s.last_not_ok_copy;
        last = {{"height", c.height},   {"hash", c.hash},       {"peer", c.peer},
                {"source", c.source},   {"verdict", c.verdict}, {"code", c.code},
                {"message", c.message}, {"recheck", c.recheck}};
    }
    j["last_not_ok_copy"] = last;
    // P2 verdicts per copy (#2137 P2 note §10): litecoind's block-level MWEB
    // rules, advisory.
    const auto& p = s.p2;
    j["p2"] = {{"no_p2_rule_failed", p.no_p2_rule_failed},
               {"rule_bad", p.rule_bad},
               {"rule_bad_partial", p.rule_bad_partial},
               {"rule_not_run", p.rule_not_run},
               {"pre_p2", p.pre_p2},
               {"parse_bad", p.parse_bad},
               {"proto_bad", p.proto_bad}};
    return j;
}

} // namespace coin
} // namespace ltc
