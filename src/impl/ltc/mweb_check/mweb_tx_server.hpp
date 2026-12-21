// SPDX-License-Identifier: AGPL-3.0-or-later
// The transaction mode of c2pool-ltc-mweb-check: one process that stays up
// and answers the requests of mweb_tx_protocol.hpp. It holds no state, so
// bytes that end it cost a restart and nothing else.
#pragma once

#include "mweb_check_prologue.hpp"

namespace ltc {
namespace mweb_check {

// Answers requests on `fd` until the node closes its end. Returns the exit
// status.
int serve_transactions(int fd, const Ready& process) noexcept;

} // namespace mweb_check
} // namespace ltc
