// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include "coin/block.hpp"
#include "share_types.hpp"

#include <sharechain/sharechain.hpp>
#include <sharechain/share.hpp>
#include <core/pack_types.hpp>
#include <core/netaddress.hpp>
#include <core/uint256.hpp>
#include <core/version_gate.hpp>   // SSOT: core::version_gate::is_v36_active
#include <core/target_utils.hpp>

#include <atomic>
#include <cstdint>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>
#include <chrono>

namespace dgb
{

// min_header [small_block_header_type]
//
// share_info_type:
//   share_data:
//      prev_hash
//      coinbase
//      nonce
//      address[>=34] or pubkey_hash[<34]
//      subsidy
//      donation
//      stale_info
//      desired_version
//      
//      segwit_data [if segwit_activated]
//      
//      if version < 34:
//           new_transaction_hashes
//           transaction_hash_refs
//       
//      far_share_hash
//      max_bits
//      bits
//      timestamp
//      absheight
//      abswork
//
// ref_merkle_link
// last_txout_nonce
// hash_link
// merkle_link

/// The number of DGB share objects alive in the process, a counter that
/// tests read. The sanitizer CI leg runs with leak detection off, so this
/// count, equal before an ingest and after its owners are gone, is what shows
/// a share nobody freed. One relaxed atomic add when a share is made, copied
/// or moved, one subtract when it is destroyed; nothing else.
inline std::atomic<std::int64_t>& live_share_count()
{
    static std::atomic<std::int64_t> n{0};
    return n;
}

/// Held by every share (BaseShare::m_live_mark): counts it in
/// live_share_count() over every constructor and the destructor.
struct LiveShareMark
{
    LiveShareMark() noexcept { live_share_count().fetch_add(1, std::memory_order_relaxed); }
    LiveShareMark(const LiveShareMark&) noexcept { live_share_count().fetch_add(1, std::memory_order_relaxed); }
    LiveShareMark(LiveShareMark&&) noexcept { live_share_count().fetch_add(1, std::memory_order_relaxed); }
    LiveShareMark& operator=(const LiveShareMark&) noexcept { return *this; }
    LiveShareMark& operator=(LiveShareMark&&) noexcept { return *this; }
    ~LiveShareMark() { live_share_count().fetch_sub(1, std::memory_order_relaxed); }
};

template <int64_t Version>
struct BaseShare : chain::BaseShare<uint256, Version>
{
    coin::SmallBlockHeaderType m_min_header;
    // prev_hash
    BaseScript m_coinbase;              // coinbase
    uint32_t m_nonce;                   // nonce
    // [x]address[>=34] or [x]pubkey_hash[<34]
    uint64_t m_subsidy;                 // subsidy
    uint16_t m_donation;                // donation
    dgb::StaleInfo m_stale_info{dgb::StaleInfo::none}; // stale_info
    uint64_t m_desired_version;         // desired_version
    //
    // [x] segwit_data [if segwit_activated]
    //
    uint256 m_far_share_hash;           // far_share_hash
    uint32_t m_max_bits;                // max_bits;   bitcoin_data.FloatingIntegerType()
    uint32_t m_bits;                    // bits;       bitcoin_data.FloatingIntegerType()
    uint32_t m_timestamp;               // timestamp
    uint32_t m_absheight;               // absheight
    uint128 m_abswork;                  // abswork

    // ref_merkle_link
    MerkleLink m_ref_merkle_link;
    // last_txout_nonce
    uint64_t m_last_txout_nonce;
    // hash_link
    HashLinkType m_hash_link;
    // merkle_link
    MerkleLink m_merkle_link;

    NetService peer_addr; // WHERE?

    LiveShareMark m_live_mark; // not serialized: counts this share in live_share_count()

    BaseShare() {}
    BaseShare(const uint256& hash, const uint256& prev_hash) : chain::BaseShare<uint256, Version>(hash, prev_hash) {}

};

struct Share : BaseShare<17>
{
    uint160 m_pubkey_hash;
    std::optional<SegwitData> m_segwit_data;
    dgb::ShareTxInfo m_tx_info; // new_transaction_hashes; transaction_hash_refs

    Share() {}
    Share(const uint256& hash, const uint256& prev_hash) : BaseShare<17>(hash, prev_hash) {}

};

struct NewShare : BaseShare<33>
{
    uint160 m_pubkey_hash;
    std::optional<SegwitData> m_segwit_data;
    dgb::ShareTxInfo m_tx_info; // new_transaction_hashes; transaction_hash_refs

    NewShare() {}
    NewShare(const uint256& hash, const uint256& prev_hash) : BaseShare<33>(hash, prev_hash) {}
};

namespace types
{

struct DataSegwitShare
{
    BaseScript m_address; // Todo (check): VarStrType
    std::optional<SegwitData> m_segwit_data;
};

} // namespace types

struct SegwitMiningShare : BaseShare<34>, types::DataSegwitShare
{
    SegwitMiningShare() {}
    SegwitMiningShare(const uint256& hash, const uint256& prev_hash) : BaseShare<34>(hash, prev_hash) {}
};

struct PaddingBugfixShare : BaseShare<35>, types::DataSegwitShare
{
    PaddingBugfixShare() {}
    PaddingBugfixShare(const uint256& hash, const uint256& prev_hash) : BaseShare<35>(hash, prev_hash) {}
};

struct MergedMiningShare : BaseShare<36>
{
    uint160 m_pubkey_hash;
    uint8_t m_pubkey_type{0};                                    // 0=P2PKH, 1=P2WPKH, 2=P2SH
    std::optional<SegwitData> m_segwit_data;
    std::vector<MergedAddressEntry> m_merged_addresses;          // empty = none
    std::vector<MergedCoinbaseEntry> m_merged_coinbase_info;     // empty = none
    uint256 m_merged_payout_hash;                                // zero = none
    V36HashLinkType m_hash_link;                                 // shadows BaseShare::m_hash_link
    BaseScript m_message_data;                                   // empty = none

    MergedMiningShare() {}
    MergedMiningShare(const uint256& hash, const uint256& prev_hash) : BaseShare<36>(hash, prev_hash) {}
};

struct Formatter
{
    SHARE_FORMATTER()
    {
    // small_block_header_type:
        READWRITE(obj->m_min_header);
    // share_info_type:
        READWRITE(
            obj->m_prev_hash,
            obj->m_coinbase,
            obj->m_nonce
        );
        
        // Address handling — version-dependent
        if constexpr (core::version_gate::is_v36_active(version))
        {
            READWRITE(obj->m_pubkey_hash);   // IntType(160)
            READWRITE(obj->m_pubkey_type);   // IntType(8)
        }
        else if constexpr (version >= 34)
        {
            READWRITE(obj->m_address);
        }
        else
        {
            READWRITE(obj->m_pubkey_hash);   // pubkey_hash
        }

        // Subsidy — V36 uses VarInt, others use fixed uint64
        if constexpr (core::version_gate::is_v36_active(version))
        {
            READWRITE(VarInt(obj->m_subsidy));
        }
        else
        {
            READWRITE(obj->m_subsidy);
        }

        READWRITE(
            obj->m_donation,
            Using<EnumType<IntType<8>>>(obj->m_stale_info),
            VarInt(obj->m_desired_version)
        );

        if constexpr (is_segwit_activated(version))
        {
            // V35: python's none-value (root 2**256-1); V36: the zero sentinel.
            if constexpr (core::version_gate::is_v36_active(version))
                READWRITE(Optional(obj->m_segwit_data, SegwitDataDefault));
            else
                READWRITE(Optional(obj->m_segwit_data, SegwitDataDefaultV35));
        }

        // V36: merged_addresses (after segwit_data, before far_share_hash)
        if constexpr (core::version_gate::is_v36_active(version))
        {
            READWRITE(obj->m_merged_addresses);
        }

        if constexpr (version < 34)
        {
            READWRITE(obj->m_tx_info);
        }

        READWRITE(
            obj->m_far_share_hash,
            obj->m_max_bits,
            obj->m_bits,
            obj->m_timestamp,
            obj->m_absheight
        );

        // Abswork — V36 uses VarInt-encoded uint64, others use fixed uint128
        if constexpr (core::version_gate::is_v36_active(version))
        {
            READWRITE(Using<AbsworkV36Format>(obj->m_abswork));
        }
        else
        {
            READWRITE(obj->m_abswork);
        }

        // V36: merged_coinbase_info + merged_payout_hash (after abswork)
        if constexpr (core::version_gate::is_v36_active(version))
        {
            READWRITE(obj->m_merged_coinbase_info);
            READWRITE(obj->m_merged_payout_hash);
        }

    // ref_merkle_link
        READWRITE(
            MERKLE_LINK_SMALL(obj->m_ref_merkle_link)
        );
    // last_txout_nonce
        READWRITE(obj->m_last_txout_nonce);
    // hash_link (V36: V36HashLinkType with extra_data; others: HashLinkType)
        READWRITE(obj->m_hash_link);
    // merkle_link
        READWRITE(
            MERKLE_LINK_SMALL(obj->m_merkle_link)
        );

        // V36: message_data (at the end)
        if constexpr (core::version_gate::is_v36_active(version))
        {
            READWRITE(obj->m_message_data);
        }
    }
};

using ShareType = chain::ShareVariants<Formatter, Share, NewShare, SegwitMiningShare, PaddingBugfixShare, MergedMiningShare>;

// A share type below 35 is an obsolete share (p2pool-dgb-scrypt@22761e7
// data.py:57-59 load_share): refused before it is parsed.
inline void refuse_obsolete_share_type(int64_t type)
{
    if (type < PaddingBugfixShare::version)
        throw std::invalid_argument("obsolete share version " + std::to_string(type));
}

inline ShareType load_share(chain::RawShare& rshare, NetService peer_addr)
{
    refuse_obsolete_share_type(static_cast<int64_t>(rshare.type));
    auto stream = rshare.contents.as_stream();
    auto share = ShareType::load(rshare.type, stream);
    // A share's contents end where the share ends. p2pool's unpack() refuses
    // bytes left over (util/pack.py: LateEnd), and so does this: the raw copy
    // the node keeps for relay is then exactly the share it belongs to.
    if (stream.cursor_size() != 0)
    {
        share.destroy();
        throw std::invalid_argument("share contents run past the share's end");
    }
    share.ACTION({ obj->peer_addr = peer_addr; });
    return share;
}

template <typename StreamType>
inline ShareType load_share(int64_t version, StreamType& is, NetService peer_addr)
{
    refuse_obsolete_share_type(version);
    auto share = ShareType::load(version, is);
    share.ACTION({ obj->peer_addr = peer_addr; });
    return share;
}

struct ShareHasher
{
    // this used to call `GetCheapHash()` in uint256, which was later moved; the
    // cheap hash function simply calls ReadLE64() however, so the end result is
    // identical
    size_t operator()(const uint256& hash) const 
    {
        return hash.GetLow64();
    }
};

class ShareIndex : public chain::ShareIndex<uint256, ShareType, ShareHasher, ShareIndex>
{
    using base_index = chain::ShareIndex<uint256, ShareType, ShareHasher, ShareIndex>;

public:
    // Per-share fields (NOT accumulated — each share stores only its own values).
    // Accumulated values are computed on-the-fly by walking m_shares[tail].
    uint288 work;       // target_to_average_attempts(bits)
    uint288 min_work;   // target_to_average_attempts(max_bits)

    // Per-share metadata
    int64_t time_seen{0};
    int32_t naughty{0};
    bool is_block_solution{false};  // pow_hash <= block_target (set during init_verify)
    uint256 pow_hash;               // scrypt hash, cached at reception (for block scan)

    ShareIndex() : base_index(), work(0), min_work(0) {}

    template <typename ShareT> ShareIndex(ShareT* share) : base_index(share)
    {
        work = chain::target_to_average_attempts(chain::bits_to_target(share->m_bits));
        min_work = chain::target_to_average_attempts(chain::bits_to_target(share->m_max_bits));
        time_seen = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
    }
};

struct ShareChain : chain::ShareChain<ShareIndex>
{

};

} // namespace dgb