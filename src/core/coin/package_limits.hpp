// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// ---------------------------------------------------------------------------
// core::coin::package_limits -- Bitcoin Core's mempool package limits as an
// admission check over any pool (policy/policy.h DEFAULT_ANCESTOR_LIMIT 25,
// DEFAULT_ANCESTOR_SIZE_LIMIT_KVB 101, DEFAULT_DESCENDANT_LIMIT 25,
// DEFAULT_DESCENDANT_SIZE_LIMIT_KVB 101; EXTRA_DESCENDANT_TX_SIZE_LIMIT
// 10,000). Every count includes the entry itself; sizes are vbytes
// (ceil(weight / 4)).
//
// Exact in any arrival order. A transaction x is refused when
//   self_ancestors    x's in-pool ancestry, with x, is over the ancestor
//                     limits;
//   self_descendants  x's in-pool descendants (children that arrived before
//                     it), with x, are over the descendant limits;
//   ancestor          an ancestor a's descendants with x and x's
//                     descendants, a included, are over the descendant
//                     limits -- but under Core's CPFP carve-out a tx of at
//                     most carve_out_vsize with exactly one in-pool ancestor
//                     and no in-pool descendants may take it one entry and
//                     carve_out_vsize past them;
//   descendant        a descendant d's ancestry with x and x's ancestors, d
//                     included, is over the ancestor limits.
// self_ancestors and descendant are Core's too-long-mempool-chain;
// self_descendants and ancestor are its too-long-mempool-descendants.
//
// The pool supplies its walks and its entries' vsizes. A walk given a limit
// stops as soon as it holds limit + 1 entries (Walk::over; its keys are then
// a lower bound), so the counts bound the work of an admission as well as the
// packages. A chain whose node sets no package limit still sets a resource
// bound here (e.g. 1000 ancestors and 1000 descendants, vsizes unbounded, no
// carve-out) to keep its walks bounded. Header-only and pure.
// ---------------------------------------------------------------------------

#include <cstddef>
#include <cstdint>
#include <limits>
#include <set>

namespace core::coin::package_limits {

struct Limits {
    size_t   ancestor_count{25};
    uint64_t ancestor_vsize{101'000};
    size_t   descendant_count{25};
    uint64_t descendant_vsize{101'000};
    uint64_t carve_out_vsize{10'000};   // 0: no carve-out

    bool operator==(const Limits&) const = default;
};

/// Bitcoin Core v27/v28 policy/policy.h.
inline constexpr Limits CORE_LIMITS{};

/// No limit at all: every check passes and the walks are unbounded (tests;
/// a pool in production sets a resource bound instead, see above).
inline constexpr Limits NO_LIMITS{std::numeric_limits<size_t>::max(), std::numeric_limits<uint64_t>::max(),
                                  std::numeric_limits<size_t>::max(), std::numeric_limits<uint64_t>::max(), 0};

namespace detail {
template <typename T>
constexpr T sat_add(T a, T b)
{
    return a > std::numeric_limits<T>::max() - b ? std::numeric_limits<T>::max() : a + b;
}
}  // namespace detail

/// A walk over the pool from an entry: the entries found (the start not
/// included), and whether it stopped once past the limit it was given (it
/// stops at limit + 1 entries).
template <typename Key>
struct Walk {
    std::set<Key> keys;
    bool over{false};
};

enum class Side { self_ancestors, self_descendants, ancestor, descendant };

template <typename Key>
struct Verdict {
    bool     reject{false};
    Side     side{Side::self_ancestors};
    Key      at{};       // the entry whose package is over (x for the self sides)
    size_t   count{0};   // that package's entries, itself included
    uint64_t vsize{0};   // its vbytes (0 when the walk stopped early)

    /// Core's reason: too-long-mempool-chain (an ancestry over the limits),
    /// else too-long-mempool-descendants.
    bool chain() const { return side == Side::self_ancestors || side == Side::descendant; }
};

/// Admission of `x` (`x_vsize` vbytes) into a pool that does not hold it.
///   ancestors    x's in-pool ancestors, walked with limit ancestor_count - 1;
///   descendants  x's in-pool descendants, walked with limit descendant_count;
///   descendants_of(a, limit) -> Walk<Key>  an entry's in-pool descendants,
///                                         walked with that limit (check passes
///                                         descendant_count, + 1 under the
///                                         carve-out);
///   ancestors_of(d, limit)   -> Walk<Key>  an entry's in-pool ancestors (check
///                                         passes ancestor_count);
///   vsize_of(k)              -> uint64_t   an entry's vbytes.
/// Counts are at least 1.
template <typename Key, typename DescendantsOf, typename AncestorsOf, typename VsizeOf>
Verdict<Key> check(const Key& x, uint64_t x_vsize, const Walk<Key>& ancestors, const Walk<Key>& descendants,
                   DescendantsOf&& descendants_of, AncestorsOf&& ancestors_of, VsizeOf&& vsize_of,
                   const Limits& lim = CORE_LIMITS)
{
    auto vsize_sum = [&](const std::set<Key>& s) {
        uint64_t v = 0;
        for (const auto& k : s)
            v += vsize_of(k);
        return v;
    };
    auto reject = [](Side side, const Key& at, size_t count, uint64_t vsize) {
        Verdict<Key> v;
        v.reject = true;
        v.side   = side;
        v.at     = at;
        v.count  = count;
        v.vsize  = vsize;
        return v;
    };

    if (ancestors.over)
        return reject(Side::self_ancestors, x, ancestors.keys.size() + 1, 0);
    const uint64_t ancestors_vsize = vsize_sum(ancestors.keys);
    if (ancestors.keys.size() + 1 > lim.ancestor_count
        || detail::sat_add(ancestors_vsize, x_vsize) > lim.ancestor_vsize)
        return reject(Side::self_ancestors, x, ancestors.keys.size() + 1, ancestors_vsize + x_vsize);

    const uint64_t descendants_vsize = vsize_sum(descendants.keys);
    if (descendants.over || descendants.keys.size() + 1 > lim.descendant_count
        || detail::sat_add(descendants_vsize, x_vsize) > lim.descendant_vsize)
        return reject(Side::self_descendants, x, descendants.keys.size() + 1, descendants_vsize + x_vsize);

    // The CPFP carve-out: one in-pool ancestor, no in-pool descendants and a
    // small x may take that ancestor one descendant past the limits.
    const bool carve_out = lim.carve_out_vsize > 0 && ancestors.keys.size() == 1 && descendants.keys.empty()
                        && x_vsize <= lim.carve_out_vsize;
    const size_t   desc_count = detail::sat_add<size_t>(lim.descendant_count, carve_out ? 1 : 0);
    const uint64_t desc_vsize = detail::sat_add<uint64_t>(lim.descendant_vsize, carve_out ? lim.carve_out_vsize : 0);
    for (const auto& a : ancestors.keys) {
        Walk<Key> after = descendants_of(a, desc_count);
        after.keys.insert(descendants.keys.begin(), descendants.keys.end());
        const uint64_t v = vsize_sum(after.keys) + x_vsize + vsize_of(a);
        if (after.over || after.keys.size() + 2 > desc_count || v > desc_vsize)   // + x + a itself
            return reject(Side::ancestor, a, after.keys.size() + 2, v);
    }
    for (const auto& d : descendants.keys) {
        Walk<Key> after = ancestors_of(d, lim.ancestor_count);
        after.keys.insert(ancestors.keys.begin(), ancestors.keys.end());
        const uint64_t v = vsize_sum(after.keys) + x_vsize + vsize_of(d);
        if (after.over || after.keys.size() + 2 > lim.ancestor_count || v > lim.ancestor_vsize)   // + x + d itself
            return reject(Side::descendant, d, after.keys.size() + 2, v);
    }
    return {};
}

}  // namespace core::coin::package_limits
