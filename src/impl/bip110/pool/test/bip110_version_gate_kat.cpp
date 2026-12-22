// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The share-version transition on the BIP110 share chain.
//   [1] share_check calls core::version_gate::verify_version_transition (the
//       cross-coin rule, default floor) with the parent's and the share's
//       versions, the history flag and, for a +1 upgrade with history only,
//       the PPLNS-weighted desired-version window;
//   [2] that rule as bip110 calls it (uint288 weights): 36 after 36 is valid;
//       36 after 35 needs 60% support and history; 35 after 36 (downgrade by
//       one) is valid; 34 after 36 is an invalid jump;
//   [3] the BIP110 share chain loads version 36 only: a version-35 share does
//       not load, so a downgrade-by-one share never reaches the rule here.
// Rides bip110_peer_info_snapshot_kat (BIP110_POOL_NODE_SRC); its main()
// calls run_bip110_version_gate_checks().
// ---------------------------------------------------------------------------

#include "../share.hpp"

#include <core/pack.hpp>
#include <core/uint256.hpp>
#include <core/version_gate.hpp>

#include <cstdio>
#include <fstream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>

#ifndef BIP110_POOL_NODE_SRC
#error "BIP110_POOL_NODE_SRC must be defined to the path of src/impl/bip110/pool/node.cpp"
#endif

namespace {

int g_vfail = 0;
void vexpect(const char* name, bool ok)
{
    std::printf("  [%s] %s\n", ok ? "ok" : "FAIL", name);
    if (!ok) ++g_vfail;
}

bool admitted(int64_t parent, int64_t share, const std::map<uint64_t, uint288>& w, bool history)
{
    try {
        core::version_gate::verify_version_transition<uint288>(parent, share, w, history);
        return true;
    } catch (const std::invalid_argument&) {
        return false;
    }
}

std::string share_check_src()
{
    std::string p = BIP110_POOL_NODE_SRC;
    p = p.substr(0, p.rfind('/')) + "/share_check.hpp";
    std::ifstream in(p);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

} // namespace

int run_bip110_version_gate_checks()
{
    std::printf("bip110 share-version transition (core version gate)\n");
    {
        const std::string src = share_check_src();
        vexpect("[1] share_check.hpp readable", !src.empty());
        vexpect("[1] share_check applies core::version_gate::verify_version_transition with the default floor",
                src.find("core::version_gate::verify_version_transition<uint288>(\n"
                         "                parent_version, share_ver, window_weights, have_history);")
                    != std::string::npos);
        vexpect("[1] the weighted window is read for a +1 upgrade with history only",
                src.find("if (have_history && share_ver == parent_version + 1)") != std::string::npos);
    }
    {
        std::map<uint64_t, uint288> w;
        w[36] = uint288(100);
        vexpect("[2] 36 after 36: valid", admitted(36, 36, w, true));
        vexpect("[2] 35 after 36 (downgrade by one) with history: valid", admitted(36, 35, w, true));
        vexpect("[2] 35 after 36 without history: valid", admitted(36, 35, w, false));
        vexpect("[2] 34 after 36 with history: invalid jump", !admitted(36, 34, w, true));
        vexpect("[2] 36 after 35 with history and 100% support: valid", admitted(35, 36, w, true));
        vexpect("[2] 36 after 35 without history: refused", !admitted(35, 36, w, false));
        std::map<uint64_t, uint288> low;
        low[36] = uint288(59);
        low[35] = uint288(41);
        vexpect("[2] 36 after 35 with 59% support: refused", !admitted(35, 36, low, true));
    }
    {
        PackStream empty;
        bool v35_loads = true;
        try {
            (void)bip110::pool::ShareType::load(35, empty);
        } catch (const std::exception&) {
            v35_loads = false;
        }
        vexpect("[3] a version-35 share does not load on the BIP110 share chain", !v35_loads);
    }
    return g_vfail;
}
