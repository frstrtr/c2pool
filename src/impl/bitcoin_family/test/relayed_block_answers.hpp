// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// relayed_block_answers.hpp -- a test's checks of one rule, the same for every
// coin: a block relayed to a coin peer is sent once more to that peer for each
// of getblocktxn and getdata, and a new relay of the block opens both again.
//
// The coin's test connects its driver to a peer on 127.0.0.1 and hands in what
// that peer does; relayed_block_answers() plays the requests and says which
// checks hold. Blocks are named 0 and 1. Nothing here waits for a fixed time:
// sent() reads up to the driver's answer to a ping of the peer.
// ---------------------------------------------------------------------------

#include <cstdint>
#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace bitcoin_family::test {

using Commands = std::vector<std::string>;

struct RelayedBlockPeer
{
    /// The driver relays the block: as a compact block, or as a full one.
    std::function<void(int block)> relay;
    std::function<void(int block)> relay_full;
    /// The peer's requests. getdata: one message that names the block `times` times.
    std::function<void(int block, std::vector<uint32_t> indexes)> getblocktxn;
    std::function<void(int block, int times)>                     getdata;
    /// The peer answers the last ping of the driver.
    std::function<void()> pong;
    /// The commands the driver sent since the last call.
    std::function<Commands()> sent;
    /// The driver still waits for the peer's answer to the ping after a won block.
    std::function<bool()> waiting;
    /// The driver keeps more than the block relayed last.
    bool keeps_several{false};
};

struct RelayedBlockCheck
{
    std::string what;
    bool        ok;
};

inline std::vector<RelayedBlockCheck> relayed_block_answers(const RelayedBlockPeer& p)
{
    const Commands nothing, relayed{"cmpctblock", "ping"}, relayed_full{"block", "ping"};
    const Commands txs{"blocktxn", "ping"}, body{"block", "ping"};
    const std::vector<uint32_t> first{0}, none_such{0, 1000};
    std::vector<RelayedBlockCheck> out;
    const auto check = [&out](std::string what, bool ok) { out.push_back({std::move(what), ok}); };
    const auto answers = [&p](int block) {
        p.getblocktxn(block, {0});
        p.getdata(block, 1);
        Commands c = p.sent();
        p.pong();
        return c;
    };
    const Commands both{"blocktxn", "ping", "block", "ping"};

    (void)p.sent();   // the handshake
    p.relay(0);
    check("the block goes out as a compact block, then a ping", p.sent() == relayed);

    p.getblocktxn(0, none_such);
    check("getblocktxn with an index the block does not have: nothing", p.sent() == nothing);
    p.getblocktxn(0, first);
    check("the next getblocktxn: the transactions, then a ping", p.sent() == txs);
    p.getblocktxn(0, first);
    check("an equal getblocktxn: nothing, no ping", p.sent() == nothing);

    p.getdata(0, 3);
    check("getdata after getblocktxn, the block three times in it: the block once, then a ping", p.sent() == body);
    p.getdata(0, 1);
    check("another getdata: nothing, no ping", p.sent() == nothing);

    const bool waited = p.waiting();
    p.pong();
    (void)p.sent();
    check("the answer to the ping after the last answer ends the wait", waited && !p.waiting());
    p.getblocktxn(0, first);
    p.getdata(0, 1);
    check("a repeat after it: nothing, and no new wait", p.sent() == nothing && !p.waiting());

    p.relay(0);
    check("the block relayed again", p.sent() == relayed);
    check("both requests are answered again", answers(0) == both);
    check("each of them once", answers(0) == nothing);

    p.relay_full(1);
    check("another block relayed, in full", p.sent() == relayed_full);
    p.getdata(1, 1);
    check("getdata for it is answered", p.sent() == body);
    p.pong();
    check("the requests for the first block stay answered", answers(0) == nothing);

    p.relay(1);
    check("the other block relayed as a compact block", p.sent() == relayed);
    check("both requests for it are answered", answers(1) == both);
    check("each of them once", answers(1) == nothing);
    p.relay_full(1);
    (void)p.sent();
    check("relayed in full: both are answered again", answers(1) == both);

    if (p.keeps_several) {
        p.relay(0);
        p.relay(1);
        (void)p.sent();
        check("two blocks relayed, the later one asked for first", answers(1) == both);
        check("then the earlier one", answers(0) == both);
        check("each of them once", answers(1) == nothing && answers(0) == nothing);
    }
    return out;
}

} // namespace bitcoin_family::test
