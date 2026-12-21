// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/impl/xmr/pathb/test/v37_xmr_wallet_side_kat.cpp
// The miner's wallet against the pool's miner tx (C07, C37, K24).
//
// gen_wallet_side.py plays the miner's wallet, written independently from
// Monero's rules: from fixed labels it makes wallets and the whole hf-16 miner
// tx, then each wallet finds its own outputs from the tx bytes and its two
// secret keys alone (view tag, then key), adds up the amounts and checks that
// the secret key x of each output gives x G = the output's key. Its result is
// v37_xmr_wallet_side_cases.hpp.
//
// This KAT reads the same address texts the way the pool's login does
// (decode_xmr_address and payee_refusal, pathb_policy.hpp; and the stratum's
// login_payee), calls build_miner_tx_hf16 and compares with the wallet side:
// the tx public key, every output key, view tag and amount, the whole prefix
// byte for byte, the prefix hash and the tx hash. The login texts that must be
// refused are refused, and the C++ answer of each is printed.
//
// To print the header of cases again:
//   python3 src/impl/xmr/pathb/test/gen_wallet_side.py > src/impl/xmr/pathb/test/v37_xmr_wallet_side_cases.hpp
// ---------------------------------------------------------------------------

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "c2pool/v37/xmr/pathb/pathb_policy.hpp"
#include "c2pool/v37/xmr/pathb/pathb_stratum.hpp"
#include "impl/xmr/pathb/pathb_miner_tx.hpp"

#include "pathb_kat_check.hpp"
#include "v37_xmr_wallet_side_cases.hpp"

namespace pb = c2pool::xmr::pathb;
namespace pol = c2pool::xmr::pathb::policy;
namespace ws = v37_xmr_wallet_side;
using pathb_kat::check;
using pathb_kat::hex;

namespace {

int nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

std::vector<std::uint8_t> unhex(const char* s, std::size_t max_bytes = SIZE_MAX) {
    std::vector<std::uint8_t> out;
    const std::size_t n = std::strlen(s);
    for (std::size_t i = 0; i + 1 < n && out.size() < max_bytes; i += 2)
        out.push_back(static_cast<std::uint8_t>(nibble(s[i]) * 16 + nibble(s[i + 1])));
    return out;
}

pb::Hash32 h32(const char* s) {
    pb::Hash32 h{};
    const std::vector<std::uint8_t> v = unhex(s);
    if (v.size() == h.size()) std::memcpy(h.data(), v.data(), h.size());
    return h;
}

pb::LaneNet net_of(const std::string& n) {
    return n == "testnet" ? pb::LaneNet::Testnet : n == "stagenet" ? pb::LaneNet::Stagenet : pb::LaneNet::Mainnet;
}

bool read_varint(const std::vector<std::uint8_t>& b, std::size_t& pos, std::uint64_t& v) {
    v = 0;
    for (unsigned shift = 0; pos < b.size() && shift < 64; shift += 7) {
        const std::uint8_t c = b[pos++];
        v |= static_cast<std::uint64_t>(c & 0x7f) << shift;
        if (!(c & 0x80)) return true;
    }
    return false;
}

// The expected outputs, read from the wallet side's prefix bytes.
struct Expected {
    std::uint64_t amount = 0;
    pb::Hash32 key{};
    std::uint8_t view_tag = 0;
};

bool read_outputs(const std::vector<std::uint8_t>& body, std::size_t n, std::vector<Expected>& out) {
    std::size_t pos = 0;
    for (std::size_t i = 0; i < n; ++i) {
        Expected e;
        if (!read_varint(body, pos, e.amount)) return false;
        if (pos + 34 > body.size() || body[pos] != 0x03) return false;
        std::memcpy(e.key.data(), body.data() + pos + 1, 32);
        e.view_tag = body[pos + 33];
        pos += 34;
        out.push_back(e);
    }
    return pos == body.size();
}

// ---------------------------------------------------------------------------
// Login texts
// ---------------------------------------------------------------------------
void logins() {
    std::printf("[logins] decode_xmr_address + payee_refusal, then the stratum's login_payee\n");
    for (const ws::Login& l : ws::kLogins) {
        const pol::DecodedAddress d = pol::decode_xmr_address(l.text);
        const std::string refusal = pol::payee_refusal(d);
        const pb::stratum::LoginPayee lp = pb::stratum::login_payee(l.text, net_of(l.net));
        std::printf("  %-24s %-8s python: %-28s | payee_refusal: %s | login_payee(%s): %s\n", l.name, l.net, l.python,
                    refusal.empty() ? "accepted" : refusal.c_str(), l.net,
                    lp.refusal.empty() ? "accepted" : lp.refusal.c_str());
        const std::string name = l.name;
        if (l.accept) {
            check(refusal.empty(), name + ": payee_refusal accepts a standard address");
            check(lp.refusal.empty(), name + ": login_payee accepts a standard address");
            continue;
        }
        if (name == "subaddress_mainnet" || name == "integrated_mainnet" || name == "one_letter_changed" ||
            name == "one_letter_missing") {
            check(!refusal.empty(), name + ": payee_refusal refuses it");
            check(!lp.refusal.empty(), name + ": login_payee refuses it");
            continue;
        }
        // A key that is not a point, and an address of another network: the
        // wallet side refuses; say where the pool does. login_payee must refuse.
        check(!lp.refusal.empty(), name + ": login_payee refuses it");
        if (d.ok && !d.subaddress) {
            // what happens if such a key reached the builder anyway
            const pb::MinerPayee p{pb::XmrKeyRef{d.spend, d.view}, 1000};
            const auto tx = pb::build_miner_tx_hf16(pb::Hash32{}, pb::Hash32{}, pb::Hash32{}, 3769987,
                                                    std::span<const pb::MinerPayee>(&p, 1),
                                                    std::array<std::uint8_t, pb::kExtraNonceBytes>{}, pb::Hash32{});
            std::printf("    %-22s build_miner_tx_hf16 with this key: %s\n", "",
                        tx ? "builds a tx" : "nullopt (a key does not derive)");
            if (name == "spend_key_not_on_curve" || name == "view_key_not_on_curve")
                check(!tx, name + ": build_miner_tx_hf16 refuses a key that is not a point");
        }
    }
}

// ---------------------------------------------------------------------------
// Miner txs
// ---------------------------------------------------------------------------
void miner_txs() {
    std::printf("[miner txs] build_miner_tx_hf16 against the wallet side\n");
    for (const ws::Case& c : ws::kCases) {
        const std::string name = c.name;
        const int f0 = pathb_kat::g_fail;
        std::vector<pb::MinerPayee> payees;
        bool login_ok = true;
        for (std::uint32_t i = 0; i < c.n_outputs; ++i) {
            const ws::Out& o = ws::kOuts[c.out_offset + i];
            const ws::Wallet& w = ws::kWallets[o.wallet];
            const pol::DecodedAddress d = pol::decode_xmr_address(w.address);
            if (!pol::payee_refusal(d).empty() || !pb::stratum::login_payee(w.address, net_of(w.net)).refusal.empty()) {
                login_ok = false;
                check(false, name + ": login refuses payee " + w.label);
                break;
            }
            payees.push_back(pb::MinerPayee{pb::XmrKeyRef{d.spend, d.view}, o.amount});
        }
        if (!login_ok) continue;
        std::array<std::uint8_t, pb::kExtraNonceBytes> nonce{};
        const std::vector<std::uint8_t> nv = unhex(c.extra_nonce);
        check(nv.size() == nonce.size(), name + ": extra nonce is 4 bytes");
        std::memcpy(nonce.data(), nv.data(), std::min(nv.size(), nonce.size()));
        const std::optional<pb::MinerTx> tx =
                pb::build_miner_tx_hf16(h32(c.pool_id), h32(c.tip), h32(c.prev_id), c.height, payees, nonce,
                                        h32(c.mm_root));
        check(tx.has_value(), name + ": build_miner_tx_hf16 builds");
        if (!tx) continue;

        // expected prefix = head | outputs | tail, every byte from the wallet side
        std::vector<std::uint8_t> body = unhex(ws::kBodies[c.body], c.body_bytes);
        std::vector<std::uint8_t> want = unhex(c.prefix_head);
        want.insert(want.end(), body.begin(), body.end());
        const std::vector<std::uint8_t> tail = unhex(c.prefix_tail);
        want.insert(want.end(), tail.begin(), tail.end());

        std::vector<Expected> exp;
        check(read_outputs(body, c.n_outputs, exp), name + ": the expected outputs parse");
        check(tx->outs.size() == c.n_outputs, name + ": output count");
        check(tx->r_tx == h32(c.tx_pub), name + ": tx public key R");
        std::uint64_t sum = 0;
        int key_bad = 0, vt_bad = 0, amt_bad = 0;
        for (std::size_t i = 0; i < tx->outs.size() && i < exp.size(); ++i) {
            const pb::MinerOut& m = tx->outs[i];
            sum += m.amount;
            if (m.key != exp[i].key) {
                if (key_bad++ < 3)
                    std::printf("  %s output %zu key: pool %s wallet side %s\n", c.name, i,
                                hex(m.key.data(), 32).c_str(), hex(exp[i].key.data(), 32).c_str());
            }
            if (m.view_tag != exp[i].view_tag) {
                if (vt_bad++ < 3)
                    std::printf("  %s output %zu view tag: pool %02x wallet side %02x\n", c.name, i, m.view_tag,
                                exp[i].view_tag);
            }
            if (m.amount != exp[i].amount) {
                if (amt_bad++ < 3)
                    std::printf("  %s output %zu amount: pool %llu wallet side %llu\n", c.name, i,
                                static_cast<unsigned long long>(m.amount),
                                static_cast<unsigned long long>(exp[i].amount));
            }
        }
        check(key_bad == 0, name + ": every output key (" + std::to_string(key_bad) + " differ)");
        check(vt_bad == 0, name + ": every view tag (" + std::to_string(vt_bad) + " differ)");
        check(amt_bad == 0, name + ": every amount (" + std::to_string(amt_bad) + " differ)");
        check(sum == c.sum_found, name + ": sum of outputs == what all wallets found together");

        bool same = tx->prefix == want;
        if (!same) {
            std::size_t k = 0;
            while (k < tx->prefix.size() && k < want.size() && tx->prefix[k] == want[k]) ++k;
            std::printf("  %s prefix: first difference at byte %zu of %zu (wallet side %zu bytes)\n", c.name, k,
                        tx->prefix.size(), want.size());
        }
        check(same, name + ": the whole prefix byte for byte");
        check(tx->prefix_hash == h32(c.prefix_hash), name + ": prefix hash");
        check(tx->tx_hash == h32(c.tx_hash), name + ": tx hash");
        std::printf("  %-22s h=%-8llu outputs=%-5u prefix=%-6zu B  %s\n", c.name,
                    static_cast<unsigned long long>(c.height), c.n_outputs, tx->prefix.size(),
                    pathb_kat::g_fail == f0 ? "agree byte for byte" : "DIFFER");
    }
}

}  // namespace

int main() {
    logins();
    miner_txs();
    return pathb_kat::finish("v37_xmr_wallet_side_kat");
}
