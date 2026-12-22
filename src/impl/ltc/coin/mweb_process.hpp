// SPDX-License-Identifier: AGPL-3.0-or-later
// Starting c2pool-ltc-mweb-check: what the advisor (one process per job)
// and the state client (one process for the node's lifetime) have in
// common. Linux only, where LTC_MWEB_HAVE_ADDCLOSEFROM is defined.
#pragma once

#include <string>
#include <vector>

namespace ltc {
namespace coin {

struct MwebProcess {
    int pid = -1;
    int sock = -1;   // the node's end of the helper's fd 3, non-blocking
    int err = -1;    // the helper's stderr, non-blocking
};

// Starts args[0] with `args` as its argv, an empty environment, fd 0 and 1
// on /dev/null and no other descriptor of the node. Its parent-death signal
// follows the calling thread. Returns 0 or an errno; `out` is set on 0 only.
int spawn_mweb_process(const std::vector<std::string>& args, MwebProcess& out);

// An errno that says the host or the node is out of something. Peers can
// push the node toward its fd limit, so it is no fault of the helper.
bool mweb_resource_errno(int e) noexcept;

// "exit 3", "signal 6".
std::string mweb_status_text(int wait_status);

} // namespace coin
} // namespace ltc
