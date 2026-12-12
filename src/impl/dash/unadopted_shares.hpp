// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// Ownership of received shares that the sharechain never adopts.
//
// A received share is a heap object held by a chain::ShareVariants value. The
// variant has no destructor: the object is freed by the sharechain once it is
// adopted, or by an explicit destroy(). HandleSharesData and ShareReplyData
// hold such variants and free nothing when they go away, so every path that
// drops shares before adoption frees them itself:
//
//   - a share batch dropped because the deferred-add queue is full;
//   - a sharereply whose request already ended (timed out or cancelled), so no
//     handler takes the shares.
//
// A reply whose request is still pending goes to the request's handler, which
// owns the shares from then on; it is never freed here.

#include <cstddef>
#include <stdexcept>
#include <utility>
#include <vector>

namespace dash {

/// Frees every share in `items` once and empties the vector, so no copy of a
/// freed pointer stays reachable through it. Returns how many were freed.
template <typename ShareVariant>
std::size_t free_unadopted_shares(std::vector<ShareVariant>& items)
{
    const std::size_t n = items.size();
    for (auto& share : items)
        share.destroy();
    items.clear();
    return n;
}

/// Hands a sharereply to the pending request with that id, or frees its
/// shares when no request with that id is pending. Returns how many shares
/// were freed: 0 when the reply went to a handler.
///
/// An std::invalid_argument raised by the handler is not propagated, as
/// before; the handler had already taken the shares, so nothing is freed.
template <typename Matcher, typename Reply>
std::size_t deliver_share_reply(Matcher& matcher, const typename Matcher::id_type& id, Reply reply)
{
    if (!matcher.m_watchers.contains(id))
        return free_unadopted_shares(reply.m_items);
    try { matcher.got_response(id, std::move(reply)); }
    catch (const std::invalid_argument&) { }
    return 0;
}

} // namespace dash
