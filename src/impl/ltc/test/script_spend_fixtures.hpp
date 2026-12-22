// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// Signed spends for the pool's script-check KATs (rides share_test). Built in
// script_spend_fixtures.cpp with btclibs and libsecp256k1 only: that TU sees
// no c2pool header (btclibs keeps its own uint256 and serializers), so only
// plain bytes cross this header.
// ---------------------------------------------------------------------------
#pragma once

#include <array>
#include <cstdint>
#include <vector>

namespace script_fixtures {

enum class Kind { p2pkh, p2wpkh, p2tr };

/// An outpoint: the txid's 32 bytes in internal order, and the index.
struct Prevout {
    std::array<uint8_t, 32> txid{};
    uint32_t index{0};
};

/// One output of a spend.
struct Out {
    Kind kind{Kind::p2pkh};
    uint8_t seed{2};
    int64_t value{0};
};

/// The scriptPubKey `kind` locks to the key of `seed`.
std::vector<uint8_t> script_for(Kind kind, uint8_t seed);

struct SpendSpec {
    std::vector<Prevout> prevouts;   ///< each a coin of `kind` locked to `seed`, worth `amount`
    Kind kind{Kind::p2pkh};
    uint8_t seed{1};
    int64_t amount{0};
    std::vector<Out> outputs;        ///< in order
    int32_t version{2};
    bool bad_signature{false};       ///< input 0 signs another message (a valid encoding)
    int64_t signed_amount{-1};       ///< the amount input 0's signature commits to (-1: `amount`)
};

/// The tx spending `spec.prevouts`, every input signed: its witness
/// serialization (Core TX_WITH_WITNESS).
std::vector<uint8_t> signed_spend(const SpendSpec& spec);

} // namespace script_fixtures
