// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/impl/xmr/pathb/pathb_miner_tx.hpp
// Path B, slice S3b-2: the hf-16 Monero miner tx of a receipt (D2.2, D2.7;
// S2.3 #12; C37, C25).
//
//   r      = sc_reduce32(keccak256("c2pool-v37-xmr-txkey-v3" || pool_id || tip
//            || prev_id || varint(h))); h = height(P_r) + 1, prev_id = P_r,
//            pool_id = side_data_v3.pool_id; the domain is its ASCII bytes
//            without a terminator
//   R_tx   = r G
//   key i  = D_i = 8 r A_i; P_i = H_s(D_i || varint(i)) G + B_i;
//            vt_i = keccak256("view_tag" || D_i || varint(i))[0]
//            (B_i, A_i) = spend, view key of payee i
//   extra  = PBX1 hf 16: 01 R_tx | 02 04 extra_nonce | 03 21 00 mm_root (74 B)
//   prefix = varint(2) | varint(h + CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW)
//            | varint(1) | 0xff | varint(h) | varint(n)
//            | n x (varint(q_i) | 0x03 | P_i | vt_i) | varint(len extra) | extra
//   tx     = keccak256(keccak256(prefix) || keccak256(0x00) || 32 zero bytes)
//
// The key derivation, the prefix head and the tx hash are the coin layer's
// (impl/xmr/coin/xmr_derivation, xmr_blob); the extra is encode_pbx1.
//
// KeyCache (policy P-36): output keys per (tip, P_r) for a window with payees,
// per (tip, P_r, payee) for the finder-only coinbase. WindowKeys: the output
// keys of one template's window, derived once for all its jobs with no lock but
// their own; KeySetCounts: how often, by whom, and the longest time, for the
// status block.
//
// hf >= 17 (format only): miner outputs by Ko strictly ascending (memcmp); two
// equal Ko have no order.
//
// Header-only.
// ---------------------------------------------------------------------------
#pragma once

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <numeric>
#include <optional>
#include <span>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#include "impl/xmr/coin/xmr_blob.hpp"           // write_coinbase_prefix_head, tx_prefix_hash, coinbase_tx_hash
#include "impl/xmr/coin/xmr_derivation.hpp"     // generate_key_derivation, derive_public_key, derive_view_tag
#include "impl/xmr/coin/xmr_keccak_midstate.hpp"  // ::xmr::coin::keccak256

#include "pathb_emission.hpp"  // kHf16
#include "pathb_params.hpp"
#include "pathb_pbx1.hpp"
#include "pathb_wire_v3.hpp"   // XmrKeyRef, kExtraNonceBytes, detail::put_*

namespace c2pool::xmr::pathb {

static_assert(::xmr::coin::MINER_REWARD_UNLOCK_TIME == CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW,
              "coinbase unlock = h + CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW");

inline constexpr std::string_view kTxKeyDomain = "c2pool-v37-xmr-txkey-v3";

namespace detail_mtx {

template <class T>
inline T to_coin(const Hash32& h) {
    T out;
    std::memcpy(out.data(), h.data(), kHashBytes);
    return out;
}

inline Hash32 from_coin(const ::xmr::coin::Bytes32& b) {
    Hash32 out{};
    std::memcpy(out.data(), b.data(), kHashBytes);
    return out;
}

inline Hash32 keccak(const std::uint8_t* p, std::size_t n) { return from_coin(::xmr::coin::keccak256(p, n)); }

}  // namespace detail_mtx

// ---------------------------------------------------------------------------
// r and R_tx (D2.2)
// ---------------------------------------------------------------------------
inline Hash32 derive_r_v3(const Hash32& pool_id, const Hash32& tip, const Hash32& prev_id, std::uint64_t h) {
    std::vector<std::uint8_t> pre;
    pre.reserve(kTxKeyDomain.size() + 3 * kHashBytes + varint_len(h));
    pre.insert(pre.end(), kTxKeyDomain.begin(), kTxKeyDomain.end());
    detail::put_hash(pre, pool_id);
    detail::put_hash(pre, tip);
    detail::put_hash(pre, prev_id);
    detail::put_varint(pre, h);
    ::xmr::coin::EcScalar s;
    ::xmr::coin::hash_to_scalar(pre.data(), pre.size(), s);  // keccak256, sc_reduce32
    return detail_mtx::from_coin(s);
}

// R_tx = r G; nullopt when r is not a reduced scalar.
inline std::optional<Hash32> tx_public_key(const Hash32& r) {
    ::xmr::coin::PublicKey pub;
    if (!::xmr::coin::secret_key_to_public_key(detail_mtx::to_coin<::xmr::coin::SecretKey>(r), pub))
        return std::nullopt;
    return detail_mtx::from_coin(pub);
}

// ---------------------------------------------------------------------------
// One output's one-time key and view tag
// ---------------------------------------------------------------------------
struct OutKey {
    Hash32 key{};
    std::uint8_t view_tag = 0;

    friend bool operator==(const OutKey&, const OutKey&) = default;
};

// r must be reduced (tx_public_key(r) has a value). nullopt when the payee's
// spend or view key is not a point.
inline std::optional<OutKey> derive_out_key(const Hash32& r, const XmrKeyRef& ref, std::size_t index) {
    ::xmr::coin::KeyDerivation d;
    if (!::xmr::coin::generate_key_derivation(detail_mtx::to_coin<::xmr::coin::PublicKey>(ref.view),
                                              detail_mtx::to_coin<::xmr::coin::SecretKey>(r), d))
        return std::nullopt;
    ::xmr::coin::PublicKey p;
    if (!::xmr::coin::derive_public_key(d, index, detail_mtx::to_coin<::xmr::coin::PublicKey>(ref.spend), p))
        return std::nullopt;
    ::xmr::coin::ViewTag vt;
    ::xmr::coin::derive_view_tag(d, index, vt);
    return OutKey{detail_mtx::from_coin(p), vt.tag};
}

// The output keys of one canonical miner tx: r, R_tx and (P_i, vt_i) in vout order.
struct OutputKeys {
    Hash32 r{};
    Hash32 r_tx{};
    std::vector<OutKey> keys;
};

// nullopt when r is not reduced or a payee key is not a point.
inline std::optional<OutputKeys> derive_output_keys_with_r(const Hash32& r, std::span<const XmrKeyRef> refs) {
    const std::optional<Hash32> r_tx = tx_public_key(r);
    if (!r_tx) return std::nullopt;
    OutputKeys k;
    k.r = r;
    k.r_tx = *r_tx;
    k.keys.reserve(refs.size());
    for (std::size_t i = 0; i < refs.size(); ++i) {
        const std::optional<OutKey> o = derive_out_key(r, refs[i], i);
        if (!o) return std::nullopt;
        k.keys.push_back(*o);
    }
    return k;
}

inline std::optional<OutputKeys> derive_output_keys(const Hash32& pool_id, const Hash32& tip, const Hash32& p_r,
                                                    std::uint64_t h, std::span<const XmrKeyRef> refs) {
    return derive_output_keys_with_r(derive_r_v3(pool_id, tip, p_r, h), refs);
}

// ---------------------------------------------------------------------------
// The miner tx bytes
// ---------------------------------------------------------------------------
struct MinerOut {
    std::uint64_t amount = 0;
    Hash32 key{};
    std::uint8_t view_tag = 0;

    friend bool operator==(const MinerOut&, const MinerOut&) = default;
};

// The miner tx prefix for height h, outputs in vout order and the tx_extra bytes.
inline std::vector<std::uint8_t> serialize_miner_tx_prefix(std::uint64_t h, std::span<const MinerOut> outs,
                                                           std::span<const std::uint8_t> extra) {
    std::vector<std::uint64_t> amounts(outs.size());
    std::vector<::xmr::coin::PublicKey> keys(outs.size());
    std::vector<::xmr::coin::ViewTag> tags(outs.size());
    for (std::size_t i = 0; i < outs.size(); ++i) {
        amounts[i] = outs[i].amount;
        keys[i] = detail_mtx::to_coin<::xmr::coin::PublicKey>(outs[i].key);
        tags[i].tag = outs[i].view_tag;
    }
    const std::vector<unsigned char> head =
            ::xmr::coin::write_coinbase_prefix_head(h, amounts.data(), keys.data(), tags.data(), outs.size());
    std::vector<std::uint8_t> prefix(head.begin(), head.end());
    detail::put_varint(prefix, extra.size());
    prefix.insert(prefix.end(), extra.begin(), extra.end());
    return prefix;
}

inline Hash32 miner_tx_prefix_hash(std::span<const std::uint8_t> prefix) {
    return detail_mtx::from_coin(::xmr::coin::tx_prefix_hash(std::vector<unsigned char>(prefix.begin(), prefix.end())));
}

// The tx hash of a v2 RCTTypeNull miner tx (tree leaf 0).
inline Hash32 miner_tx_hash(const Hash32& prefix_hash) {
    return detail_mtx::from_coin(
            ::xmr::coin::coinbase_tx_hash(detail_mtx::to_coin<::xmr::coin::Hash256>(prefix_hash)));
}

// hf-16 PBX1 tx_extra: 01 R_tx[32] 02 04 nonce[4] 03 21 00 mm_root[32] (74 B).
inline std::vector<std::uint8_t> canonical_tx_extra_hf16(const Hash32& r_tx,
                                                         const std::array<std::uint8_t, kExtraNonceBytes>& nonce,
                                                         const Hash32& mm_root) {
    Pbx1 x;
    x.keys.push_back(r_tx);
    x.extra_nonce = nonce;
    x.mm_root = mm_root;
    std::vector<std::uint8_t> out;
    encode_pbx1(kHf16, x, out);
    return out;
}

struct MinerTx {
    Hash32 r{};
    Hash32 r_tx{};
    std::vector<std::uint8_t> extra;
    std::vector<MinerOut> outs;
    std::vector<std::uint8_t> prefix;
    Hash32 prefix_hash{};
    Hash32 tx_hash{};
};

// The hf-16 miner tx from its keys and the amounts in vout order. nullopt when
// the counts differ or there is no output.
inline std::optional<MinerTx> assemble_miner_tx_hf16(std::uint64_t h, const OutputKeys& k,
                                                     std::span<const std::uint64_t> amounts,
                                                     const std::array<std::uint8_t, kExtraNonceBytes>& extra_nonce,
                                                     const Hash32& mm_root) {
    if (amounts.empty() || amounts.size() != k.keys.size()) return std::nullopt;
    MinerTx tx;
    tx.r = k.r;
    tx.r_tx = k.r_tx;
    tx.extra = canonical_tx_extra_hf16(k.r_tx, extra_nonce, mm_root);
    tx.outs.reserve(amounts.size());
    for (std::size_t i = 0; i < amounts.size(); ++i)
        tx.outs.push_back(MinerOut{amounts[i], k.keys[i].key, k.keys[i].view_tag});
    tx.prefix = serialize_miner_tx_prefix(h, tx.outs, tx.extra);
    tx.prefix_hash = miner_tx_prefix_hash(tx.prefix);
    tx.tx_hash = miner_tx_hash(tx.prefix_hash);
    return tx;
}

// One payee of the miner tx, in vout order.
struct MinerPayee {
    XmrKeyRef ref;
    std::uint64_t amount = 0;
};

// build_miner_tx_hf16: r from (pool_id, tip, P_r, h), the keys of the payees in
// vout order, PBX1 extra with mm_root. nullopt when a key does not derive.
inline std::optional<MinerTx> build_miner_tx_hf16(const Hash32& pool_id, const Hash32& tip, const Hash32& p_r,
                                                  std::uint64_t h, std::span<const MinerPayee> payees,
                                                  const std::array<std::uint8_t, kExtraNonceBytes>& extra_nonce,
                                                  const Hash32& mm_root) {
    std::vector<XmrKeyRef> refs;
    std::vector<std::uint64_t> amounts;
    refs.reserve(payees.size());
    amounts.reserve(payees.size());
    for (const MinerPayee& p : payees) {
        refs.push_back(p.ref);
        amounts.push_back(p.amount);
    }
    const std::optional<OutputKeys> k = derive_output_keys(pool_id, tip, p_r, h, refs);
    if (!k) return std::nullopt;
    return assemble_miner_tx_hf16(h, *k, amounts, extra_nonce, mm_root);
}

// ---------------------------------------------------------------------------
// KeyCache (R-9): output keys per (tip, P_r) for a window
// with payees; per (tip, P_r, payee) for the finder-only coinbase. On a hit the
// stored pool_id, h and ordered payee digest are compared with the request; a
// difference recomputes. LRU by bytes.
//
// Policy P-36 (ruling 23): budget default 64 MB, flag --pathb-key-cache-mb; a
// miss recomputes, the outcome does not depend on the budget.
// ---------------------------------------------------------------------------
inline constexpr std::size_t kKeyCacheBytesDefault = std::size_t{64} << 20;
inline constexpr std::string_view kKeyCacheFlag = "--pathb-key-cache-mb";

enum class KeysStatus : std::uint8_t {
    Ok,
    MissingRef,   // a payee's key reference is not held
    Underivable,  // r not reduced or a payee key not a point
};

struct KeysResult {
    KeysStatus status = KeysStatus::Underivable;
    std::shared_ptr<const OutputKeys> keys;
};

// Payee i's key reference (vout order); nullopt when not held.
using RefAt = std::function<std::optional<XmrKeyRef>(std::size_t)>;

class KeyCache {
public:
    explicit KeyCache(std::size_t budget_bytes = kKeyCacheBytesDefault) : budget_(budget_bytes) {}

    // payees: identities in vout order. finder_only: the one-output coinbase of
    // the receipt's own payee (payees.size() == 1).
    KeysResult get(const Hash32& pool_id, const Hash32& tip, const Hash32& p_r, std::uint64_t h,
                   std::span<const Hash32> payees, bool finder_only, const RefAt& ref_at) {
        const Key key{tip, p_r, finder_only && !payees.empty() ? payees.front() : Hash32{}};
        const Hash32 digest = payee_digest(payees);
        if (auto it = map_.find(key); it != map_.end()) {
            Entry& e = it->second;
            if (e.pool_id == pool_id && e.h == h && e.digest == digest) {
                lru_.splice(lru_.begin(), lru_, e.lru);
                ++hits_;
                return KeysResult{KeysStatus::Ok, e.keys};
            }
            erase(it);
        }
        std::vector<XmrKeyRef> refs;
        refs.reserve(payees.size());
        for (std::size_t i = 0; i < payees.size(); ++i) {
            std::optional<XmrKeyRef> ref = ref_at(i);
            if (!ref) return KeysResult{KeysStatus::MissingRef, nullptr};
            refs.push_back(*ref);
        }
        ++computations_;
        std::optional<OutputKeys> k = derive_output_keys(pool_id, tip, p_r, h, refs);
        if (!k) return KeysResult{KeysStatus::Underivable, nullptr};
        auto keys = std::make_shared<const OutputKeys>(std::move(*k));
        insert(key, Entry{pool_id, h, digest, keys, entry_bytes(keys->keys.size()), {}});
        return KeysResult{KeysStatus::Ok, keys};
    }
    // The keys of a window with payees that were derived elsewhere (WindowKeys), kept as the ones derived here are.
    // `digest`: payee_digest of its payees. An entry held for the same request stays.
    void put(const Hash32& pool_id, const Hash32& tip, const Hash32& p_r, std::uint64_t h, const Hash32& digest,
             std::shared_ptr<const OutputKeys> keys) {
        const Key key{tip, p_r, Hash32{}};
        if (auto it = map_.find(key); it != map_.end()) {
            Entry& e = it->second;
            if (e.pool_id == pool_id && e.h == h && e.digest == digest) {
                lru_.splice(lru_.begin(), lru_, e.lru);
                return;
            }
            erase(it);
        }
        const std::size_t bytes = entry_bytes(keys->keys.size());
        insert(key, Entry{pool_id, h, digest, std::move(keys), bytes, {}});
    }
    // The keys held for such a request, or none: nothing is derived, counted or moved.
    std::shared_ptr<const OutputKeys> held(const Hash32& pool_id, const Hash32& tip, const Hash32& p_r, std::uint64_t h,
                                           const Hash32& digest) const {
        const auto it = map_.find(Key{tip, p_r, Hash32{}});
        if (it == map_.end()) return nullptr;
        const Entry& e = it->second;
        return e.pool_id == pool_id && e.h == h && e.digest == digest ? e.keys : nullptr;
    }

    std::uint64_t computations() const noexcept { return computations_; }
    std::uint64_t hits() const noexcept { return hits_; }
    std::size_t bytes() const noexcept { return bytes_; }
    std::size_t entries() const noexcept { return map_.size(); }
    std::size_t budget() const noexcept { return budget_; }

    static std::size_t entry_bytes(std::size_t n_keys) noexcept {
        return sizeof(Entry) + sizeof(Key) + sizeof(OutputKeys) + n_keys * sizeof(OutKey);
    }

    static Hash32 payee_digest(std::span<const Hash32> payees) {
        std::vector<std::uint8_t> pre;
        pre.reserve(10 + payees.size() * kHashBytes);
        detail::put_varint(pre, payees.size());
        for (const Hash32& p : payees) detail::put_hash(pre, p);
        return detail_mtx::keccak(pre.data(), pre.size());
    }

private:
    struct Key {
        Hash32 tip{};
        Hash32 p_r{};
        Hash32 payee{};  // zero for a window with payees

        friend bool operator<(const Key& a, const Key& b) {
            return std::tie(a.tip, a.p_r, a.payee) < std::tie(b.tip, b.p_r, b.payee);
        }
    };
    struct Entry {
        Hash32 pool_id{};
        std::uint64_t h = 0;
        Hash32 digest{};
        std::shared_ptr<const OutputKeys> keys;
        std::size_t bytes = 0;
        std::list<Key>::iterator lru;
    };

    void erase(std::map<Key, Entry>::iterator it) {
        bytes_ -= it->second.bytes;
        lru_.erase(it->second.lru);
        map_.erase(it);
    }

    void insert(const Key& key, Entry e) {
        if (e.bytes > budget_) return;  // larger than the whole budget: not kept
        while (bytes_ + e.bytes > budget_ && !lru_.empty()) erase(map_.find(lru_.back()));
        lru_.push_front(key);
        e.lru = lru_.begin();
        bytes_ += e.bytes;
        map_.emplace(key, std::move(e));
    }

    std::size_t budget_;
    std::size_t bytes_ = 0;
    std::uint64_t computations_ = 0;
    std::uint64_t hits_ = 0;
    std::map<Key, Entry> map_;
    std::list<Key> lru_;  // most recent first
};

// How often the output keys of a template's window were derived, and the longest time that one derivation took. For the
// status block alone: nothing decides by them.
struct KeySets {
    std::uint64_t by_pass = 0;     // by the pass that made the template, before the template was set
    std::uint64_t by_job = 0;      // by the first job that asked for them
    std::uint64_t longest_ms = 0;  // of the two
};
// The same, counted by the derivation itself (WindowKeys), on any thread.
class KeySetCounts {
public:
    void add(bool by_job, std::uint64_t ms) noexcept {
        (by_job ? by_job_ : by_pass_).fetch_add(1);
        std::uint64_t most = longest_ms_.load();
        while (most < ms && !longest_ms_.compare_exchange_weak(most, ms)) {}
    }
    KeySets now() const noexcept { return KeySets{by_pass_.load(), by_job_.load(), longest_ms_.load()}; }
    // The caller's clock (ms), by which a derivation is timed: given before any set of keys counts here; none: no time.
    void set_clock(std::function<std::uint64_t()> ms) { clock_ = std::move(ms); }
    std::uint64_t clock_ms() const { return clock_ ? clock_() : 0; }

private:
    std::function<std::uint64_t()> clock_;
    std::atomic<std::uint64_t> by_pass_{0};
    std::atomic<std::uint64_t> by_job_{0};
    std::atomic<std::uint64_t> longest_ms_{0};
};

// ---------------------------------------------------------------------------
// WindowKeys: the output keys of the window that one template pays, one object for all its jobs. The references of the
// payees are copied where they are held (the node lock); the keys are derived from them once, outside it. A payee whose
// reference is not held is a hole: its own miner's login gives the reference, or the node holds it by the next tick (into);
// the key made from it stays here, and from then on every session has the whole set. While a hole stands no other session
// has a job. Any thread; the object's own lock, under which nothing else is taken.
// ---------------------------------------------------------------------------
class WindowKeys {
public:
    // A window payee and its key reference; none: not held.
    struct Payee {
        Hash32 id{};
        std::optional<XmrKeyRef> ref;
    };
    // payees: in vout order; digest: KeyCache::payee_digest of their identities; counts (none: not counted): of the
    // derivation.
    WindowKeys(const Hash32& pool_id, const Hash32& tip, const Hash32& p_r, std::uint64_t h, const Hash32& digest,
               std::vector<Payee> payees, std::shared_ptr<KeySetCounts> counts = nullptr)
        : pool_id_(pool_id), tip_(tip), p_r_(p_r), h_(h), digest_(digest), payees_(std::move(payees)),
          counts_(std::move(counts)) {}
    // Of keys derived before (KeyCache::held): a further template on the same tip and Monero parent derives nothing.
    WindowKeys(const Hash32& pool_id, const Hash32& tip, const Hash32& p_r, std::uint64_t h, const Hash32& digest,
               std::shared_ptr<const OutputKeys> whole)
        : pool_id_(pool_id), tip_(tip), p_r_(p_r), h_(h), digest_(digest), derived_(true), whole_(std::move(whole)),
          in_node_(true) {}

    // The keys of every payee whose reference is held. The first call does the work, a later one nothing.
    void derive() {
        std::lock_guard<std::mutex> lk(mu_);
        derive_locked(/*by_job=*/false);
    }
    // The keys for a job of the session of payee `id` with the reference `ref`, put into that job's cache. False: a
    // payee's reference is still not held, or a key does not derive: no job.
    bool give(const Hash32& id, const XmrKeyRef& ref, KeyCache& to) {
        std::lock_guard<std::mutex> lk(mu_);
        derive_locked();
        fill_locked(id, ref);
        return put_locked(to);
    }
    // The keys put into the node's cache, once they are derived and no hole is left (the caller holds the node lock).
    bool into(KeyCache& to) {
        std::lock_guard<std::mutex> lk(mu_);
        in_node_ = derived_ && put_locked(to);
        return in_node_;
    }
    // The same, with each payee whose key is still missing asked for once more first: `held`(identity) gives the reference
    // that the caller holds by now, or none. So one learned after the template was made fills its hole for every session.
    // A set without a hole asks for nobody. True: this call filled the last hole. It is so once for a set at the most,
    // and no session has a job made of the set by then.
    template <class Held>
    bool into(KeyCache& to, const Held& held) {
        std::lock_guard<std::mutex> lk(mu_);
        if (!derived_) return false;
        const bool missing = !holes_.empty();
        for (auto it = holes_.begin(); it != holes_.end();) {
            const Hash32 id = (it++)->first;  // fill_locked takes the entry out
            if (const std::optional<XmrKeyRef> ref = held(id)) fill_locked(id, *ref);
        }
        in_node_ = put_locked(to);
        return in_node_ && missing;
    }
    // The set was put into the node's cache. Not yet, with a job made of it: a payee's own session filled the last hole
    // since the last tick.
    bool in_node() {
        std::lock_guard<std::mutex> lk(mu_);
        return in_node_;
    }
    bool derived() {
        std::lock_guard<std::mutex> lk(mu_);
        return derived_;
    }
    // The payees whose key is still missing.
    std::size_t holes() {
        std::lock_guard<std::mutex> lk(mu_);
        derive_locked();
        return holes_.size();
    }

private:
    // by_job: the first use, where the pass did not call derive().
    void derive_locked(bool by_job = true) {
        if (derived_) return;
        derived_ = true;
        const std::uint64_t from = counts_ ? counts_->clock_ms() : 0;
        keys_.r = derive_r_v3(pool_id_, tip_, p_r_, h_);
        const std::optional<Hash32> r_tx = tx_public_key(keys_.r);
        underivable_ = !r_tx;
        keys_.r_tx = r_tx.value_or(Hash32{});
        keys_.keys.resize(payees_.size());
        for (std::size_t i = 0; i < payees_.size(); ++i) {
            const Payee& p = payees_[i];
            if (underivable_) continue;
            if (!p.ref || key_ref_identity(*p.ref) != p.id) {  // not held under its own identity
                holes_.emplace(p.id, i);
                continue;
            }
            const std::optional<OutKey> k = derive_out_key(keys_.r, *p.ref, i);
            underivable_ = !k;
            if (k) keys_.keys[i] = *k;
        }
        payees_ = std::vector<Payee>();
        if (counts_) counts_->add(by_job, counts_->clock_ms() - from);
    }
    void fill_locked(const Hash32& id, const XmrKeyRef& ref) {
        const auto it = holes_.find(id);
        if (it == holes_.end() || underivable_ || key_ref_identity(ref) != id) return;
        const std::optional<OutKey> k = derive_out_key(keys_.r, ref, it->second);
        if (!k) return;
        keys_.keys[it->second] = *k;
        holes_.erase(it);
    }
    bool put_locked(KeyCache& to) {
        if (underivable_ || !holes_.empty()) return false;
        if (!whole_) {
            whole_ = std::make_shared<const OutputKeys>(std::move(keys_));
            keys_ = OutputKeys{};
        }
        to.put(pool_id_, tip_, p_r_, h_, digest_, whole_);
        return true;
    }

    const Hash32 pool_id_;
    const Hash32 tip_;
    const Hash32 p_r_;
    const std::uint64_t h_;
    const Hash32 digest_;                  // of the payees, as KeyCache takes it
    std::mutex mu_;
    std::vector<Payee> payees_;            // until the keys are derived
    const std::shared_ptr<KeySetCounts> counts_;
    bool derived_ = false;
    bool underivable_ = false;             // r not reduced or a payee key not a point
    OutputKeys keys_;                      // until they are whole
    std::map<Hash32, std::size_t> holes_;  // identity -> its place in vout order
    std::shared_ptr<const OutputKeys> whole_;
    bool in_node_ = false;                 // into put it into the node's cache, or it is from there
};

// ---------------------------------------------------------------------------
// hf >= 17 output order (format only): all miner
// outputs by Ko strictly ascending, Ko compared as Monero's crypto::public_key
// operator< (memcmp); the 0x04 D_e list in the same order. Two equal Ko: no order.
// ---------------------------------------------------------------------------
inline bool ko_less(const Hash32& a, const Hash32& b) noexcept {
    return std::memcmp(a.data(), b.data(), kHashBytes) < 0;
}

// Monero's miner-output check: Ko strictly ascending in vout order.
inline bool miner_outputs_strictly_sorted(std::span<const Hash32> ko) {
    for (std::size_t i = 1; i < ko.size(); ++i)
        if (!ko_less(ko[i - 1], ko[i])) return false;
    return true;
}

// The vout order of outputs given in any order: perm[j] = the input index at
// vout j. nullopt when two Ko are equal.
inline std::optional<std::vector<std::size_t>> carrot_output_order(std::span<const Hash32> ko) {
    std::vector<std::size_t> perm(ko.size());
    std::iota(perm.begin(), perm.end(), std::size_t{0});
    std::sort(perm.begin(), perm.end(), [&](std::size_t a, std::size_t b) { return ko_less(ko[a], ko[b]); });
    for (std::size_t j = 1; j < perm.size(); ++j)
        if (!ko_less(ko[perm[j - 1]], ko[perm[j]])) return std::nullopt;
    return perm;
}

// A per-output list (e.g. the D_e keys of 0x04) in the vout order of perm.
inline std::vector<Hash32> in_vout_order(std::span<const Hash32> v, const std::vector<std::size_t>& perm) {
    std::vector<Hash32> out;
    out.reserve(perm.size());
    for (std::size_t j : perm) out.push_back(v[j]);
    return out;
}

}  // namespace c2pool::xmr::pathb
