// SPDX-License-Identifier: AGPL-3.0-or-later
// merged_payout_hash_memo.hpp — the last few merged payout hashes of a share
// tracker, keyed by (prev share hash, chain_len, network flag).
//
// ShareTracker::compute_merged_payout_hash(prev, block_target) (LTC, BTC, DGB,
// BIP110) reads:
//   - prev, its presence in the raw chain, and
//     chain_len = min(get_height(prev), PoolConfig::real_chain_length());
//   - the first chain_len shares of the walk from prev along the prev links,
//     and of each: desired_version, bits, donation and the payout script
//     (pubkey_hash + pubkey_type, or the V34/V35 address string);
//   - PoolConfig::is_testnet: the real chain length, and the DGB V34/V35
//     address decode (get_share_script).
// block_target is not read. The skip list it builds is a fresh one per call;
// with an unlimited desired weight its sum covers exactly chain_len shares
// whatever the skip levels are. The tracker derives chain_len once and
// computes the hash for that chain_len (compute_merged_payout_hash_at), so a
// stored value is always the one for its key.
//
// Invariant 1, the inputs: the hash path calls merged_weights_delta with
// chain_id = nullopt. It must not read the Tier-1.5 table
// (m_miner_merged_addr, filled as shares with merged_addresses arrive), the
// verified set, or any other tracker state that changes while the key does
// not. The forest KATs mark shares verified at random and give V36 shares
// merged_addresses, so such a read turns them red.
//
// A share's hash commits to its prev link and to all of those fields (the
// share hash is the header hash; the header commits the generation
// transaction, which commits the ref hash of the share info). So the walked
// shares, and with them the result, are a function of the key. Nothing is
// ever invalidated: an ancestor share does not change while it is in the
// chain, a removed hash is only ever re-added with the same content, and a
// prev whose chain_len changes (a missing parent arrives, a tail is dropped)
// has a new key.
//
// A few entries are enough: the callers ask for the same prev many times in a
// row (every stratum session of a notify cycle and every tx-only refresh ask
// for the frozen best share; a received share and a mint ask for their prev,
// which is usually the best).
//
// Invariant 2, the lock: every caller holds the tracker lock, shared or
// exclusive, for the whole call (the key's chain_len, the walk and the
// insert see one chain), and the chain is changed only under the exclusive
// lock. The callers today: ref_hash_fn and the DGB job producer (shared),
// share check and mint (exclusive).
//
// Threads: the trackers call it under a SHARED tracker lock from several
// threads at once, so find() and insert() hold m_mutex. It is a leaf lock: the
// hash is computed with it released, and nothing is called while it is held.

#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <vector>

#include <core/uint256.hpp>

namespace chain {

class MergedPayoutHashMemo
{
public:
    struct Key
    {
        uint256 prev;
        int32_t chain_len{0};
        bool testnet{false};

        friend bool operator==(const Key& a, const Key& b)
        {
            return a.chain_len == b.chain_len && a.testnet == b.testnet && a.prev == b.prev;
        }
    };

    struct Stats
    {
        uint64_t hits{0};
        uint64_t misses{0};
        size_t size{0};
    };

    static constexpr size_t kCapacity = 8;

    // The stored hash for `key`, if any (it becomes the most recently used).
    std::optional<uint256> find(const Key& key)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (auto& e : m_entries) {
            if (e.key == key) {
                e.last_use = ++m_clock;
                ++m_hits;
                return e.value;
            }
        }
        ++m_misses;
        return std::nullopt;
    }

    // Stores `value` for `key`, replacing the least recently used entry when
    // full. Two threads that missed on the same key store the same value.
    void insert(const Key& key, const uint256& value)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_capacity == 0)
            return;
        Entry* slot = nullptr;
        for (auto& e : m_entries) {
            if (e.key == key) {
                slot = &e;
                break;
            }
        }
        if (!slot) {
            if (m_entries.size() < m_capacity) {
                slot = &m_entries.emplace_back();
            } else {
                slot = &*std::min_element(m_entries.begin(), m_entries.end(),
                                          [](const Entry& a, const Entry& b) { return a.last_use < b.last_use; });
            }
        }
        slot->key = key;
        slot->value = value;
        slot->last_use = ++m_clock;
    }

    void clear()
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_entries.clear();
    }

    Stats stats() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return {m_hits, m_misses, m_entries.size()};
    }

    // Test-only: a larger memo keeps every entry of a test's query set, so a
    // stale entry would be served instead of evicted. Clears the memo.
    void set_capacity_for_test(size_t capacity)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_capacity = capacity;
        m_entries.clear();
        m_entries.reserve(std::min<size_t>(capacity, 1u << 16));
    }

private:
    struct Entry
    {
        Key key;
        uint256 value;
        uint64_t last_use{0};
    };

    mutable std::mutex m_mutex;
    size_t m_capacity{kCapacity};
    std::vector<Entry> m_entries;
    uint64_t m_clock{0};
    uint64_t m_hits{0};
    uint64_t m_misses{0};
};

}  // namespace chain
