// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
//
// ---------------------------------------------------------------------------
// src/impl/xmr/native/chain/xmr_part_key_table.hpp
//
// Which row of the output set's parts may hold a key image. A part's key images
// stay in its file (chain/xmr_output_set.hpp); this table keeps the first eight
// bytes of each in memory. They say by themselves whether a relayed transaction
// spends an old output again, whatever became of the file since, and which row to
// compare in all its thirty-two bytes where the very key image is asked for (a
// connected block's).
//
// THE COST OF A KEY DOES NOT DEPEND ON HOW MANY THERE ARE. The table gets one
// chain more with every key and never moves the others: a new chain takes over
// the keys of one older chain that belong to it (linear hashing). So a part is
// taken in at the same price in a set that is a day old and in one that is ten
// years old, and there is no moment at which everything is sorted, merged or
// moved again. A look-up walks one chain, one key long on average. Sixteen bytes
// a key: eight of the key, the next key of its chain, the head of one chain.
//
// append() takes all of its keys or, when an allocation throws, none.
//
// Header-only; the STL.
// ---------------------------------------------------------------------------
#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <limits>
#include <stdexcept>
#include <vector>

namespace c2pool::xmr::native {

class PartKeyTable {
public:
    // The keys are numbered from 0 in the order they were appended.
    std::size_t size() const noexcept { return keys_.size(); }
    std::size_t chains() const noexcept { return heads_.size(); }

    void clear() noexcept {
        keys_.clear();
        heads_.clear();
        top_ = 1;
    }

    // true: `is_it(number)` was true for a key with these first eight bytes.
    template <class IsIt>
    bool any(std::uint64_t first8, IsIt is_it) const {
        if (keys_.empty()) return false;
        for (std::uint32_t at = heads_[chain_of_(first8)]; at != 0; at = keys_[at - 1].next)
            if (first8_(keys_[at - 1]) == first8 && is_it(static_cast<std::uint64_t>(at - 1))) return true;
        return false;
    }

    void append(const std::vector<std::uint64_t>& first8) {
        const std::size_t was = keys_.size();
        // a number and one more fit in 32 bits: 0 ends a chain
        if (first8.size() > std::numeric_limits<std::uint32_t>::max() - 1 - was)
            throw std::length_error("more key images than the table of the parts numbers");
        try {
            for (const std::uint64_t k : first8) push_(k);
        } catch (...) {
            while (keys_.size() > was) pop_();
            throw;
        }
    }

private:
    struct Key {
        std::uint32_t lo = 0, hi = 0;   // the eight bytes
        std::uint32_t next = 0;         // the next key of this chain, its number plus one; 0: none
    };
    static std::uint64_t first8_(const Key& k) noexcept { return (static_cast<std::uint64_t>(k.hi) << 32) | k.lo; }

    // With n chains, top_ the highest power of two in n: a key's chain is its low bits, one more of them than top_
    // has zeros, or without the highest of these where that chain is not there yet.
    std::size_t chain_of_(std::uint64_t first8) const noexcept {
        const std::size_t at = static_cast<std::size_t>(first8 & (2 * static_cast<std::uint64_t>(top_) - 1));
        return at < heads_.size() ? at : at - top_;
    }

    void push_(std::uint64_t first8) {
        if (heads_.size() <= keys_.size()) add_chain_();
        Key k;
        k.lo = static_cast<std::uint32_t>(first8);
        k.hi = static_cast<std::uint32_t>(first8 >> 32);
        std::uint32_t& head = heads_[chain_of_(first8)];
        k.next = head;
        keys_.push_back(k);
        head = static_cast<std::uint32_t>(keys_.size());
    }

    // The chain numbered `added` takes from the one `top_` below it the keys whose bits name it.
    void add_chain_() {
        heads_.push_back(0);
        const std::size_t added = heads_.size() - 1;
        if (added == 0) return;
        const std::size_t   from = added - top_;
        const std::uint64_t bits = 2 * static_cast<std::uint64_t>(top_) - 1;
        std::uint32_t at = heads_[from];
        heads_[from] = 0;
        while (at != 0) {
            Key& k = keys_[at - 1];
            const std::uint32_t after = k.next;
            std::uint32_t& head = heads_[(first8_(k) & bits) == added ? added : from];
            k.next = head;
            head   = at;
            at     = after;
        }
        if (heads_.size() == 2 * top_) top_ *= 2;
    }

    void pop_() noexcept {
        const std::uint32_t last = static_cast<std::uint32_t>(keys_.size());
        std::uint32_t* at = &heads_[chain_of_(first8_(keys_.back()))];
        while (*at != last) at = &keys_[*at - 1].next;
        *at = keys_.back().next;
        keys_.pop_back();
    }

    std::deque<Key>           keys_;
    std::deque<std::uint32_t> heads_;    // of each chain, a key's number plus one; 0: an empty chain
    std::size_t               top_ = 1;
};

} // namespace c2pool::xmr::native
