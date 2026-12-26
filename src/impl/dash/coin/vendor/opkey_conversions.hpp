// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// Known results of the operator key conversions (bls_verify.hpp).
///
/// A masternode list keeps operator keys in the basic encoding; its merkle
/// leaves carry each key in the encoding of its masternode's version. Converting
/// a key decodes the point and checks its subgroup, about a millisecond, and a
/// list has about 3,000 keys that hardly ever change. The result depends on
/// nothing but the bytes and the conversion, so it is computed once.
///
/// A result is found by all 48 bytes of the key and the conversion, never by the
/// masternode: a masternode with a new key has a new entry. Bytes that are no
/// valid key give what they give without the table.
///
/// Callers: the thread of the node's event loop (block folds, lists, templates,
/// provider transactions in the mempool) and, on a node with a Dash Core, the
/// worker thread that fetches and checks templates. The table has its own lock,
/// held for the lookup only, not for a conversion.
///
/// A full table starts over. That, or a stream of new keys, costs time only: the
/// keys are converted again, as before there was a table. A result is never wrong.

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <utility>

namespace dash {
namespace coin {
namespace vendor {

class OpkeyConversions
{
public:
    using Key = std::array<uint8_t, 48>;
    enum class Kind : uint8_t { BasicFromLegacy, BasicFromBasic, LeafLegacy, LeafBasic };

    static constexpr size_t kKinds = 4;
    /// Different operator keys a run may meet. The mainnet lists of blocks
    /// 2563800 to 2592232 (49 days, up to 3,010 masternodes) hold 2,841 different
    /// ones, 2,652 of them from the first block on. The next power of two leaves
    /// 1,255 for new keys, at that rate about 11 months.
    static constexpr size_t kKeysPerKind = 4096;
    static constexpr size_t kMax = kKinds * kKeysPerKind;

    /// The conversion of `in`; `convert` runs only when it is not known yet,
    /// and never under the lock.
    template <typename Convert>
    Key get(Kind kind, const Key& in, Convert&& convert)
    {
        const std::pair<Kind, Key> id{kind, in};
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (const auto it = m_known.find(id); it != m_known.end()) return it->second;
        }
        const Key out = convert(in);
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_known.size() >= kMax) m_known.clear();
        m_known.emplace(id, out);
        return out;
    }

    size_t size() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_known.size();
    }

    /// The one table of the process. Never destroyed: a thread may still
    /// convert a key while the process ends.
    static OpkeyConversions& instance()
    {
        static OpkeyConversions& table = *new OpkeyConversions;
        return table;
    }

private:
    mutable std::mutex                 m_mutex;
    std::map<std::pair<Kind, Key>, Key> m_known;
};

} // namespace vendor
} // namespace coin
} // namespace dash
