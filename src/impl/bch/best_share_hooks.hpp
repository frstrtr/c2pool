// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// What c2pool-bch runs when the sharechain best share changes.
//
// p2pool: work.py fires new_work_event when best_share_var changes, and
// stratum.py (_send_work) answers every fire with a fresh mining.notify,
// clean_jobs = True, to every connection.
//
// bch::NodeImpl has one best-share slot (set_on_best_share_changed). The node
// fires it on its IO thread with no tracker lock held, from the run_think and
// clean_tracker IO phases, and clears it in stop_for_teardown(). Two parties
// use it: the stratum server (fresh clean work to every connection) and, with
// --http, the dashboard's tip-driven caches. standup_pool_run installs one
// BestShareHooks in the slot, outside the stratum and web blocks, and each
// fills its own field: neither replaces the other, and the order they are
// wired in does not matter. The fields are set before ioc.run(); the node
// reads them on the IO thread.

#include <core/log.hpp>

#include <exception>
#include <functional>
#include <memory>

namespace bch {

struct BestShareHooks
{
    // Fresh work to every stratum connection, clean_jobs = true. Set with or
    // without the web server; a no-op while no stratum server is bound.
    std::function<void()> stratum_work;
    // The dashboard's tip-driven caches. Set only when the web server runs.
    std::function<void()> web_refresh;

    // One best-share change: the stratum push first, then the web refresh,
    // each once. A hook that throws does not stop the other.
    void run() const
    {
        run_one(stratum_work, "stratum work");
        run_one(web_refresh, "dashboard refresh");
    }

private:
    static void run_one(const std::function<void()>& fn, const char* what)
    {
        if (!fn)
            return;
        try {
            fn();
        } catch (const std::exception& e) {
            LOG_WARNING << "[BCH-POOL] best-share hook (" << what << ") threw: " << e.what();
        } catch (...) {
            LOG_WARNING << "[BCH-POOL] best-share hook (" << what << ") threw";
        }
    }
};

// Install one BestShareHooks as `node`'s best-share slot and return it. The
// slot holds the hooks until stop_for_teardown() clears it; after that the
// node runs neither field.
template <typename NodeT>
std::shared_ptr<BestShareHooks> install_best_share_hooks(NodeT& node)
{
    auto hooks = std::make_shared<BestShareHooks>();
    node.set_on_best_share_changed([hooks]() { hooks->run(); });
    return hooks;
}

} // namespace bch
