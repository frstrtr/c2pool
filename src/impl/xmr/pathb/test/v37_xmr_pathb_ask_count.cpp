// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// Test-only translation unit of v37_xmr_pathb_node_kat (askcost): what a call
// of the asked record touches, counted.
//   pathb_ask_meter.hpp is compiled here a second time, in a namespace of its
//   own that has a nested `std`: there `set` and `map` are the library's
//   containers, and every comparison of two keys and every step of a walk
//   counts one. The text of the class is the program's and the containers keep
//   what they kept. A count is the same on every machine, however busy it is.
//   The sets and maps made are counted too: a record that moves to a container
//   of another kind (a vector, a list, a hash table) makes fewer of them, and
//   the leg says so.
//   Not counted: a step over the table of the peers (its size is the number of
//   peers, not of ids) and over a vector, a list or a hash table that is kept
//   beside the counted ones; a walk that begins at a found entry instead of
//   begin(), and one backwards; a copy or a clear() of a whole set or map; a
//   call of the library that takes the container itself (erase_if); and what is
//   neither a comparison nor a step, such as an allocation.
// ---------------------------------------------------------------------------
// every header of the library that pathb_ask_meter.hpp needs, before the names change
#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "impl/xmr/pathb/pathb_params.hpp"
#include "pathb_kat_check.hpp"

namespace c2pool::xmr::pathb_counted {
using namespace ::c2pool::xmr::pathb;  // Hash32 and the constants the header reads

inline std::uint64_t touched = 0;  // keys compared and entries stepped over
inline std::uint64_t made = 0;     // sets and maps made (a copy is none)

struct CountedBirth {
    CountedBirth() { ++made; }
};

namespace std {
using namespace ::std;  // every name but the two below is the library's

struct CountedLess {
    template <class K>
    bool operator()(const K& a, const K& b) const {
        ++touched;
        return a < b;
    }
};

template <class It>
struct CountedStep : It {
    CountedStep() = default;
    CountedStep(const It& i) : It(i) {}
    CountedStep& operator++() {
        ++touched;
        It::operator++();
        return *this;
    }
    CountedStep operator++(int) {
        const CountedStep was = *this;
        ++*this;
        return was;
    }
};

template <class C>
struct CountedWalk : C {
    CountedBirth birth;
    CountedStep<typename C::iterator> begin() { return C::begin(); }
    CountedStep<typename C::iterator> end() { return C::end(); }
    CountedStep<typename C::const_iterator> begin() const { return C::begin(); }
    CountedStep<typename C::const_iterator> end() const { return C::end(); }
};

template <class K>
struct set : CountedWalk<::std::set<K, CountedLess>> {};
template <class K, class V>
struct map : CountedWalk<::std::map<K, V, CountedLess>> {};
}  // namespace std
}  // namespace c2pool::xmr::pathb_counted

#define pathb pathb_counted
#include "c2pool/v37/xmr/pathb/pathb_ask_meter.hpp"
#undef pathb

using pathb_kat::check;
namespace pb = ::c2pool::xmr::pathb;
namespace counted = ::c2pool::xmr::pathb_counted;

pb::Hash32 fv_id(std::uint64_t i);  // v37_xmr_pathb_node_kat.cpp

namespace {

// The most that one look-up (a find, an insert, an erase by value) touches in a tree of `n` entries. The library's tree is
// a red-black one: at most 2 x log2(n + 1) levels, so at most 2 x the bits of n. A look-up compares at most twice on a
// level, and an insert at most 4 times more at the place it found.
std::uint64_t look_up_most(std::size_t n) { return 2 * (2 * static_cast<std::uint64_t>(std::bit_width(n))) + 4; }

template <class Call>
std::uint64_t count_of(Call&& call) {
    const std::uint64_t was = counted::touched;
    call();
    return counted::touched - was;
}

}  // namespace

// `peers` peers, the record of each full with `a` ids of its own (the most entries): those of peer p begin at p x 100,000,
// a step above every `a`. The asks are made at 100 and live 11 s, so all of them are live at 101, 102 and 105 and none is at
// 200. The i-th id is asked for once for every i below `a`, the peers in turn (the last place of a sorted record is among
// them); of each operation the call that touches the most counts, of the sweep all its ids together.
// The bounds are the operation's own look-ups: some in the trees of all ids, some in the peer's.
//   room             none: it reads a size
//   record one id    3 of all ids (its entry; its end taken out and put in), 1 of the peer's
//   erase and record 4 of all ids (its entry and its end gone, then both made again), 2 of the peer's
//   sweep, an id     1 of all ids (its holders), 1 of its holder's; the next one that ended stands first
// Two things make these bounds say something, and one check holds both: the containers are the counted ones (the record
// makes a set for each peer and two trees of all ids, the entries by id and the ends by time), and a walk to the last place
// of a peer's record, `a` - 1 steps, is past the largest bound.
void ask_count_kat(std::size_t a, std::uint64_t peers) {
    const std::uint64_t made_before = counted::made;
    counted::AskedRecord r(a);
    for (std::uint64_t p = 1; p <= peers; ++p) {
        std::vector<pb::Hash32> ids;
        for (std::size_t i = 0; i < a; ++i) ids.push_back(fv_id(p * 100000 + i));
        (void)r.record(p, ids, 100, 100, 11);
    }
    const std::uint64_t made = counted::made - made_before;
    const std::size_t held = r.ids();
    bool ok = held == a * peers;
    std::uint64_t room = 0, record = 0, erase = 0;
    for (std::size_t i = 0; i < a; ++i) {
        const std::uint64_t p = 1 + i % peers;
        const pb::Hash32 id = fv_id(p * 100000 + i);
        room = std::max(room, count_of([&] { ok = r.room(p, 105, 11) == 0 && ok; }));
        record = std::max(record, count_of([&] { ok = r.record(p, {id}, 101, 101, 11).empty() && ok; }));
        erase = std::max(erase, count_of([&] {
            ok = r.erase(p, id) && ok;
            ok = r.record(p, {id}, 102, 102, 11).size() == 1 && ok;
        }));
    }
    const std::uint64_t sweep = count_of([&] { r.sweep(200, 11); });
    ok = ok && r.ids() == 0 && r.size(1) == 0 && r.room(1, 200, 11) == a;

    // the count itself: a walk of `a` entries is `a` steps
    counted::std::set<std::size_t> walked;
    for (std::size_t i = 0; i < a; ++i) walked.insert(i);
    std::size_t sum = 0;
    const std::uint64_t steps = count_of([&] {
        for (const std::size_t x : walked) sum += x;
    });

    const std::uint64_t of_all = look_up_most(held), of_peer = look_up_most(a);
    const std::uint64_t record_most = 3 * of_all + of_peer, erase_most = 4 * of_all + 2 * of_peer,
                        sweep_most = of_all + of_peer;
    std::printf("  askcost: %llu peers x %zu, the most keys compared and entries stepped over by a call: room %llu, record "
                "one id %llu (at most %llu), erase and record %llu (%llu); by the sweep %.1f per ended id (%llu)\n",
                (unsigned long long)peers, a, (unsigned long long)room, (unsigned long long)record,
                (unsigned long long)record_most, (unsigned long long)erase, (unsigned long long)erase_most,
                static_cast<double>(sweep) / static_cast<double>(held), (unsigned long long)sweep_most);
    const std::string at = " at " + std::to_string(peers) + " peers x " + std::to_string(a) + ": ";
    check(ok && steps == a && sum == a * (a - 1) / 2 && record > 0 && erase > 0 && sweep >= held,
          "askcost answers" + at + "a full record has no room, takes a held id and an erased one again, and the sweep "
          "empties it; a walk counts a step an entry");
    check(made == peers + 2 && a > erase_most + 1,
          "askcost counted" + at + "every peer's record and the two trees of all ids are counted containers, and a walk of a "
          "record is past every bound");
    check(room == 0, "askcost room" + at + "it reads the record's size and touches no entry");
    check(record <= record_most, "askcost record one id" + at + "its four look-ups, no walk of the record");
    check(erase <= erase_most, "askcost erase and record" + at + "their six look-ups, no walk of the record");
    check(sweep <= held * sweep_most, "askcost sweep" + at + "two look-ups an ended id, no walk of the record");
}
