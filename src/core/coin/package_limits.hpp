// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// ---------------------------------------------------------------------------
// core::coin::package_limits -- Bitcoin Core's mempool package limits as an
// admission check over any pool (policy/policy.h DEFAULT_ANCESTOR_LIMIT 25,
// DEFAULT_ANCESTOR_SIZE_LIMIT_KVB 101, DEFAULT_DESCENDANT_LIMIT 25,
// DEFAULT_DESCENDANT_SIZE_LIMIT_KVB 101; EXTRA_DESCENDANT_TX_SIZE_LIMIT
// 10,000). Every count includes the entry itself; sizes are the pool's
// vsizes (BTC: sigop-adjusted).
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
// Core's reject reason is too-long-mempool-chain on all four sides; c2pool's
// pools count an ancestry over the limits (self_ancestors, descendant) apart
// from a descendant package over them (self_descendants, ancestor).
//
// The pool supplies its walks, its entries' vsizes and, when it keeps them,
// its entries' package counters (Package). A walk given a limit stops once
// it holds more than limit entries (Walk::over; its keys are then a lower
// bound), so the counts bound the work of an admission as well as the
// packages. With the counters, an ancestor's package is read, not walked,
// when x has no in-pool descendants (and a descendant's when x has no in-pool
// ancestors): an admission then walks x's own ancestry and descendants only,
// linear in the package, not quadratic. A chain whose node sets no package
// limit still sets a resource bound here (e.g. 1000 ancestors and 1000
// descendants, vsizes unbounded, no carve-out) to keep its walks bounded.
// Header-only and pure.
// ---------------------------------------------------------------------------

#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <set>
#include <type_traits>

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

/// The limits a pool passes to x's own walks: its ancestors are walked to
/// ancestor_count - 1 (x is the last of its ancestry; 0 when ancestor_count
/// is 0, which refuses every tx), its descendants to descendant_count.
inline constexpr size_t ancestor_walk_limit(const Limits& lim)
{
    return lim.ancestor_count > 0 ? lim.ancestor_count - 1 : 0;
}
inline constexpr size_t descendant_walk_limit(const Limits& lim)
{
    return lim.descendant_count;
}

/// A walk over the pool from an entry: the entries found (the start not
/// included), and whether it stopped once past the limit it was given (it
/// holds more than limit entries; a walk may insert a whole fan of children
/// before it stops).
template <typename Key>
struct Walk {
    std::set<Key> keys;
    bool over{false};
};

/// An in-pool entry's package, itself included (Core CTxMemPoolEntry's
/// counters): exact for the pool being judged, or not supplied.
struct Package {
    size_t   ancestor_count{1};
    uint64_t ancestor_vsize{0};
    size_t   descendant_count{1};
    uint64_t descendant_vsize{0};
};

/// A pool that keeps no package counters.
struct NoPackages {
    template <typename Key>
    std::optional<Package> operator()(const Key&) const
    {
        return std::nullopt;
    }
};

enum class Side { self_ancestors, self_descendants, ancestor, descendant };

template <typename Key>
struct Verdict {
    bool     reject{false};
    Side     side{Side::self_ancestors};
    Key      at{};       // the entry whose package is over (x for the self sides)
    size_t   count{0};   // that package's entries, itself included (a lower bound when its walk stopped early)
    uint64_t vsize{0};   // its vbytes (0 when its walk stopped early, on any side)

    /// An ancestry over the limits (self_ancestors, descendant), which c2pool
    /// counts apart from a descendant package over them. Core's reject reason
    /// is too-long-mempool-chain for both.
    bool chain() const { return side == Side::self_ancestors || side == Side::descendant; }
};

/// Admission of `x` (`x_vsize` vbytes) into a pool that does not hold it.
///   ancestors    x's in-pool ancestors, walked to ancestor_walk_limit(lim);
///   descendants  x's in-pool descendants, walked to descendant_walk_limit(lim);
///   descendants_of(a, limit) -> Walk<Key>  an entry's in-pool descendants,
///                                         walked to that limit (check passes
///                                         descendant_count, + 1 under the
///                                         carve-out);
///   ancestors_of(d, limit)   -> Walk<Key>  an entry's in-pool ancestors (check
///                                         passes ancestor_count);
///   vsize_of(k)              -> unsigned   an entry's vbytes;
///   package_of(k)  -> std::optional<Package>  an entry's package counters,
///                                         exact for this pool (nullopt: walk
///                                         instead; NoPackages{} for none).
/// Counts are at least 1.
template <typename Key, typename DescendantsOf, typename AncestorsOf, typename VsizeOf, typename PackageOf>
Verdict<Key> check(const Key& x, uint64_t x_vsize, const Walk<Key>& ancestors, const Walk<Key>& descendants,
                   DescendantsOf&& descendants_of, AncestorsOf&& ancestors_of, VsizeOf&& vsize_of,
                   PackageOf&& package_of, const Limits& lim)
{
    static_assert(std::is_unsigned_v<std::decay_t<std::invoke_result_t<VsizeOf&, const Key&>>>,
                  "vsize_of returns an unsigned vsize");
    using detail::sat_add;
    auto vsize_sum = [&](const std::set<Key>& s) {
        uint64_t v = 0;
        for (const auto& k : s)
            v = sat_add<uint64_t>(v, vsize_of(k));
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

    // A walk that stopped early is over its count: refused before its vsizes
    // are summed.
    if (ancestors.over)
        return reject(Side::self_ancestors, x, ancestors.keys.size() + 1, 0);
    const uint64_t ancestors_vsize = sat_add(vsize_sum(ancestors.keys), x_vsize);
    if (ancestors.keys.size() + 1 > lim.ancestor_count || ancestors_vsize > lim.ancestor_vsize)
        return reject(Side::self_ancestors, x, ancestors.keys.size() + 1, ancestors_vsize);

    if (descendants.over)
        return reject(Side::self_descendants, x, descendants.keys.size() + 1, 0);
    const uint64_t descendants_vsize = sat_add(vsize_sum(descendants.keys), x_vsize);
    if (descendants.keys.size() + 1 > lim.descendant_count || descendants_vsize > lim.descendant_vsize)
        return reject(Side::self_descendants, x, descendants.keys.size() + 1, descendants_vsize);

    // The CPFP carve-out: one in-pool ancestor, no in-pool descendants and a
    // small x may take that ancestor one descendant past the limits.
    const bool carve_out = lim.carve_out_vsize > 0 && ancestors.keys.size() == 1 && descendants.keys.empty()
                        && x_vsize <= lim.carve_out_vsize;
    const size_t   desc_count = sat_add<size_t>(lim.descendant_count, carve_out ? 1 : 0);
    const uint64_t desc_vsize = sat_add<uint64_t>(lim.descendant_vsize, carve_out ? lim.carve_out_vsize : 0);
    for (const auto& a : ancestors.keys) {
        // x and no descendants of its own join a's package: a's counters
        // plus x.
        if (descendants.keys.empty()) {
            if (const std::optional<Package> p = package_of(a)) {
                const size_t   count = sat_add<size_t>(p->descendant_count, 1);
                const uint64_t v     = sat_add(p->descendant_vsize, x_vsize);
                if (count > desc_count || v > desc_vsize)
                    return reject(Side::ancestor, a, count, v);
                continue;
            }
        }
        Walk<Key> after = descendants_of(a, desc_count);
        after.keys.insert(descendants.keys.begin(), descendants.keys.end());
        if (after.over)
            return reject(Side::ancestor, a, after.keys.size() + 2, 0);
        const uint64_t v = sat_add(sat_add(vsize_sum(after.keys), x_vsize), static_cast<uint64_t>(vsize_of(a)));
        if (after.keys.size() + 2 > desc_count || v > desc_vsize)   // + x + a itself
            return reject(Side::ancestor, a, after.keys.size() + 2, v);
    }
    for (const auto& d : descendants.keys) {
        // x and no ancestors of its own join d's ancestry: d's counters plus x.
        if (ancestors.keys.empty()) {
            if (const std::optional<Package> p = package_of(d)) {
                const size_t   count = sat_add<size_t>(p->ancestor_count, 1);
                const uint64_t v     = sat_add(p->ancestor_vsize, x_vsize);
                if (count > lim.ancestor_count || v > lim.ancestor_vsize)
                    return reject(Side::descendant, d, count, v);
                continue;
            }
        }
        Walk<Key> after = ancestors_of(d, lim.ancestor_count);
        after.keys.insert(ancestors.keys.begin(), ancestors.keys.end());
        if (after.over)
            return reject(Side::descendant, d, after.keys.size() + 2, 0);
        const uint64_t v = sat_add(sat_add(vsize_sum(after.keys), x_vsize), static_cast<uint64_t>(vsize_of(d)));
        if (after.keys.size() + 2 > lim.ancestor_count || v > lim.ancestor_vsize)   // + x + d itself
            return reject(Side::descendant, d, after.keys.size() + 2, v);
    }
    return {};
}

/// The same check for a pool that keeps no package counters.
template <typename Key, typename DescendantsOf, typename AncestorsOf, typename VsizeOf>
Verdict<Key> check(const Key& x, uint64_t x_vsize, const Walk<Key>& ancestors, const Walk<Key>& descendants,
                   DescendantsOf&& descendants_of, AncestorsOf&& ancestors_of, VsizeOf&& vsize_of,
                   const Limits& lim = CORE_LIMITS)
{
    return check(x, x_vsize, ancestors, descendants, descendants_of, ancestors_of, vsize_of, NoPackages{}, lim);
}

}  // namespace core::coin::package_limits
