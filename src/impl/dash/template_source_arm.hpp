// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// ---------------------------------------------------------------------------
// The served-arm classifier behind the c2pool-dash dashboard's live
// template_source (D-DASH.1, follow-up to the #942 node_role basis).
//
// c2pool-dash attaches no core::coin::ICoinNode (attaching one would end
// refresh_work()'s early return and start a failing get_work_view on every
// share tip), so DASHWorkSource::resource_template_now publishes the served
// arm through MiningInterface::set_served_arm once per template re-source,
// from the final facts of that re-source, on every exit:
//   embedded arm, mineable work        -> Embedded       ("embedded", "embedded+rpc")
//   dashd arm, mineable work           -> DashdFallback  ("rpc")
//   no mineable work (zero bits, null
//   prev-block, a sourcing exception,
//   no arm armed)                      -> None           ("none", basis "no_work")
// Before the first re-source the arm stays Unset, so the node reads
// template_source null (unknown) rather than claiming an arm. A configured
// dashd RPC (--coin-rpc) never decides the served arm.
// ---------------------------------------------------------------------------

#include <core/web_server.hpp>

namespace dash {

using ServedArm = core::MiningInterface::ServedArm;

// No mineable work decides first: a set-gap template is the None state even
// when the embedded arm was the one selected.
constexpr ServedArm classify_served_arm(bool embedded_arm_selected, bool no_work) noexcept
{
    if (no_work) return ServedArm::None;
    return embedded_arm_selected ? ServedArm::Embedded : ServedArm::DashdFallback;
}

// The one wiring main_dash.cpp and the KATs share. Atomic store only.
inline void publish_served_arm(core::MiningInterface& mi, bool embedded_arm_selected, bool no_work)
{
    mi.set_served_arm(classify_served_arm(embedded_arm_selected, no_work));
}

} // namespace dash
