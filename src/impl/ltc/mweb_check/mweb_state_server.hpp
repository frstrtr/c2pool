// SPDX-License-Identifier: AGPL-3.0-or-later
// The state mode of c2pool-ltc-mweb-check: one process that owns the MWEB
// state's directory, stays up and answers the requests of
// mweb_state_protocol.hpp.
//
// Files: <dir>.lock, locked as long as the process lives; <dir>/db, the
// LevelDB; <dir>/mmr, libmw's files; <dir>.bad, the last state that was
// wrong; <dir>.new, a state that is being built, removed at a start.
#pragma once

#include "mweb_check_prologue.hpp"

#include <string>

namespace ltc {
namespace mweb_check {

// Answers requests on `fd` until the node closes its end, then flushes and
// returns the exit status. `fresh`: what is in `dir` is moved to <dir>.bad
// and not opened.
int serve_state(int fd, const std::string& dir, bool fresh, const Ready& process) noexcept;

} // namespace mweb_check
} // namespace ltc
