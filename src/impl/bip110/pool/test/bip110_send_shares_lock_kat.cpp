// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// NodeImpl::send_shares runs under its caller's shared tracker lock.
//
// broadcast_share and readvertise_best_share take m_tracker_mutex shared
// (try_to_lock) and call send_shares per peer. A thread must not lock a
// std::shared_mutex twice, so send_shares takes the caller's lock and locks
// nothing itself.
//
//   [1] a lock not owned: nothing sent;
//   [2] a lock on another mutex: nothing sent;
//   [3] source: send_shares' code names m_tracker_mutex only in the guard
//       and calls no locking tracker accessor (read_tracker,
//       tracker_shared_lock);
//   [4] source: broadcast_share and readvertise_best_share each take the
//       shared lock with try_to_lock and pass it to send_shares.
//
// Rides bip110_peer_info_snapshot_kat (BIP110_POOL_NODE_SRC); its main() calls
// run_bip110_send_shares_lock_checks().
// ---------------------------------------------------------------------------

#include "../node.hpp"
#include "../share.hpp"

#include <core/uint256.hpp>

#include <boost/log/core.hpp>

#include <cstdio>
#include <fstream>
#include <memory>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <vector>

#ifndef BIP110_POOL_NODE_SRC
#error "BIP110_POOL_NODE_SRC must be defined to the path of src/impl/bip110/pool/node.cpp"
#endif

namespace {

int g_sfail = 0;
void sexpect(const char* name, bool ok)
{
    std::printf("  [%s] %s\n", ok ? "ok" : "FAIL", name);
    if (!ok) ++g_sfail;
}

struct SendNode : public bip110::pool::NodeImpl
{
    SendNode() : bip110::pool::NodeImpl() { m_chain = &m_tracker.chain; }

    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    void add(const uint256& hash, const uint256& prev)
    {
        m_tracker.chain.add(new bip110::pool::MergedMiningShare(hash, prev));
    }
};

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

// The text from `head` up to the next top-level function definition.
std::string body_of(const std::string& src, const std::string& head)
{
    const auto a = src.find(head);
    if (a == std::string::npos)
        return "";
    auto b = src.find("\n}\n", a);
    if (b == std::string::npos)
        b = src.size();
    return src.substr(a, b - a);
}

} // namespace

int run_bip110_send_shares_lock_checks()
{
    std::printf("bip110 send_shares: runs under its caller's tracker lock\n");
    QuietLog quiet;
    {
        SendNode node;
        const uint256 tip(7);
        node.add(tip, uint256());
        const std::vector<uint256> batch{tip};

        std::shared_lock<std::shared_mutex> not_owned(node.tracker_mutex(), std::defer_lock);
        sexpect("[1] a lock not owned: nothing sent", node.send_shares(nullptr, batch, not_owned).empty());

        std::shared_mutex other;
        std::shared_lock<std::shared_mutex> other_lock(other);
        sexpect("[2] a lock on another mutex: nothing sent", node.send_shares(nullptr, batch, other_lock).empty());
    }
    {
        std::ifstream in(BIP110_POOL_NODE_SRC);
        std::stringstream ss;
        ss << in.rdbuf();
        const std::string src = ss.str();

        const std::string send = body_of(src, "std::vector<uint256> NodeImpl::send_shares(");
        sexpect("[3] send_shares checks the caller's lock",
                send.find("if (!held.owns_lock() || held.mutex() != &m_tracker_mutex)") != std::string::npos);
        // Code only (// comments stripped): m_tracker_mutex appears once, in
        // the guard; no tracker accessor that locks.
        std::string code;
        {
            std::istringstream lines(send);
            std::string line;
            while (std::getline(lines, line))
                code += line.substr(0, line.find("//")) + "\n";
        }
        std::size_t mentions = 0;
        for (auto at = code.find("m_tracker_mutex"); at != std::string::npos;
             at = code.find("m_tracker_mutex", at + 1))
            ++mentions;
        sexpect("[3] send_shares takes no lock on m_tracker_mutex (named only in the guard)",
                !code.empty() && mentions == 1);
        sexpect("[3] send_shares calls no locking tracker accessor",
                code.find("read_tracker(") == std::string::npos
                    && code.find("tracker_shared_lock(") == std::string::npos);

        const std::string take = "std::shared_lock<std::shared_mutex> lock(m_tracker_mutex, std::try_to_lock);";
        const std::string pass = "send_shares(peer, to_send, lock)";
        const std::string bcast = body_of(src, "void NodeImpl::broadcast_share(");
        const std::string readv = body_of(src, "void NodeImpl::readvertise_best_share(");
        sexpect("[4] broadcast_share takes the shared lock and passes it down",
                bcast.find(take) != std::string::npos && bcast.find(pass) != std::string::npos);
        sexpect("[4] readvertise_best_share takes the shared lock and passes it down",
                readv.find(take) != std::string::npos && readv.find(pass) != std::string::npos);
    }
    return g_sfail;
}
