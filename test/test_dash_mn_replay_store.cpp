// The masternode replay (MnCheckpointLane) and its store (PoseOracleFeeder)
// folding the same blocks, over one simulated network and one clock.
//
// The store holds a list that matched the root in every block. The replay stays
// within the store's body buffer, waits for it at a block that needs a ban state
// instead of asking the network, and lets its list settle the payment queue
// before the set is published.

#include <gtest/gtest.h>

#include <impl/dash/coin/block.hpp>
#include <impl/dash/coin/mn_bridge_cursor.hpp>
#include <impl/dash/coin/mn_checkpoint_lane.hpp>
#include <impl/dash/coin/mn_state_machine.hpp>
#include <impl/dash/coin/pose_oracle_feeder.hpp>
#include <impl/dash/coin/replay_fold_engine.hpp>
#include <impl/dash/coin/replay_payee_publish.hpp>
#include <impl/dash/coin/replay_quorum_bridge.hpp>
#include <impl/dash/coin/replay_quorum_engine.hpp>
#include <impl/dash/coin/vendor/cbtx.hpp>
#include <impl/dash/coin/vendor/llmq_commitment.hpp>
#include <impl/dash/coin/vendor/providertx.hpp>
#include <impl/dash/coin/vendor/simplifiedmns.hpp>

#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <boost/log/core.hpp>
#include <boost/log/expressions.hpp>
#include <boost/log/sinks/sync_frontend.hpp>
#include <boost/log/sinks/text_ostream_backend.hpp>
#include <boost/make_shared.hpp>

#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace {

namespace rp = dash::coin::replay;
namespace v  = dash::coin::vendor;
using dash::coin::BlockType;
using dash::coin::MnCheckpoint;
using dash::coin::MnCheckpointLane;
using dash::coin::MnGapRepairResult;
using dash::coin::MnStateMachine;
using dash::coin::MNState;
using dash::coin::MutableTransaction;
using List = std::vector<std::pair<uint256, MNState>>;

constexpr uint32_t kStart = 1000;   // the replay's checkpoint
constexpr size_t   kMns   = 12;

template <class T> T filled(uint8_t base, size_t n)
{
    T x{};
    for (size_t i = 0; i < n; ++i) x.data()[i] = static_cast<uint8_t>(base + i);
    return x;
}
uint256 mn_id(size_t i) { return filled<uint256>(static_cast<uint8_t>(1 + 17 * i), 32); }

/// Operator keys of the public checkpoint: a saved set must hold real ones.
const char* const kOperatorKeys[kMns] = {
    "b00de33eaf6f703c35342a5d788ce0869c08f33e4a9c2abb"
    "c7cd5e396cd31a6ed6d56ee5bd90ef85fb2f064d84e5a589",
    "b0b1c6ab5b4091463f05839d5b0cea0b9f9b80cd1de90d98"
    "3d8c25b5a18920f1d57aa12d6bde210b15709e607af793f1",
    "b15708270f62b2348540c3e37ba7551bde8a15e391f25ecd"
    "698fd285aa980348620d74d5b0f40091ad82f4686e16aed5",
    "b223b9db1eb8282414ae231d944a651eba3932cf87d43de3"
    "944bf5b3ce423a68b26686a9d7b89b6b61d2799b7e664b16",
    "b2ded6c54955f8703d83898d4acc3f65edc3defe09f346cc"
    "70d8d6e558211089a505e05b18d92ee05c15ebfcdaca7f06",
    "b3a0acf92d5ab24d989f5228edd92c9cf16250e89600e290"
    "fcd02323ac498a847cd24bad6cbea522277438c24051f365",
    "b44ef056f6c3a6bf344e385cd9ac47ccf1de5a5484698ba2"
    "1a9e63a26187ee63d328fd1b634f537dbbc51773fe640507",
    "b51721d8ce215df6a0db472e5759f31afff49ea8379873b1"
    "08399c1a349f0e11ec2165b94fecdb9c2df22ce8ac0ff400",
    "b5b2a0916e9b59bc2ab649b0648bc3d4defafed9b5309dcf"
    "91fc72e06b3fb79e6cf955d55896d02b09696cfae628def6",
    "b66b287fc9e1872ee6275789adcc58142eaaa6e81cac7603"
    "f03377c192b7a550088e2540f24595dbff547503ab025095",
    "b715427244d2ffaa8046c0f72c2d31b526774c8bb2853cc8"
    "89680c899f7c4f0f79abaa97aa7ddbca914b34d90df2a817",
    "b7cb3854ef66509e3926721229977dd692374426191bebd8"
    "4990ce96f433c8d377c5dccc9d61a5f7e0e9005235282601",
};
std::array<uint8_t, 48> operator_key(size_t i)
{
    const auto nib = [](char c) { return static_cast<uint8_t>(c <= '9' ? c - '0' : c - 'a' + 10); };
    std::array<uint8_t, 48> k{};
    for (size_t b = 0; b < 48; ++b)
        k[b] = static_cast<uint8_t>(nib(kOperatorKeys[i][2 * b]) << 4 | nib(kOperatorKeys[i][2 * b + 1]));
    return k;
}

rp::FoldConfig fold_cfg()
{
    rp::FoldConfig c;
    c.enabled = true;
    c.gates.dip0003_height = c.gates.dip0003_enforcement_height = 1;
    c.gates.v19_height = c.gates.mn_rr_height = 1;
    return c;
}

/// `real_keys`: only a set that is saved and read back needs them; every use of
/// one costs a point check.
rp::ReplayMNState mn_state(size_t i, bool real_keys)
{
    const uint8_t t = static_cast<uint8_t>(i + 1);
    rp::ReplayMNState s;
    s.nVersion   = v::ProTxVersion::BASIC_BLS;
    s.nType      = v::MnType::REGULAR;
    s.internalId = t;
    s.collateralOutpoint.hash  = filled<uint256>(static_cast<uint8_t>(0x80 + 5 * t), 32);
    s.collateralOutpoint.index = 1;
    s.netInfo.ip      = filled<std::array<uint8_t, 16>>(static_cast<uint8_t>(0x10 + t), 16);
    s.netInfo.port_be = 9999;
    s.keyIDOwner      = filled<uint160>(static_cast<uint8_t>(0x20 + t), 20);
    s.keyIDVoting     = filled<uint160>(static_cast<uint8_t>(0x50 + t), 20);
    s.pubKeyOperator  = real_keys ? operator_key(i)
                                  : filled<std::array<uint8_t, 48>>(static_cast<uint8_t>(0x30 + t), 48);
    s.confirmedHash   = filled<uint256>(static_cast<uint8_t>(0x70 + t), 32);
    s.scriptPayout.m_data.resize(25);
    for (size_t k = 0; k < 25; ++k) s.scriptPayout.m_data[k] = static_cast<uint8_t>(0x60 + 9 * t + k);
    s.nRegisteredHeight = 1;
    s.nLastPaidHeight   = static_cast<int32_t>(kStart - 2 * kMns + i);
    return s;
}

template <class Payload> MutableTransaction special(uint16_t type, const Payload& p, uint32_t nonce)
{
    MutableTransaction tx;
    tx.version = 3;
    tx.type    = type;
    bitcoin_family::coin::TxIn in;
    std::memcpy(in.prevout.hash.data(), &nonce, 4);
    in.prevout.hash.data()[31] = 0xA0;
    in.prevout.index = 7;
    in.sequence = 0xffffffff;
    tx.vin.push_back(in);
    auto ps = ::pack(p); auto sp = ps.get_span();
    const auto* d = reinterpret_cast<const unsigned char*>(sp.data());
    tx.extra_payload.assign(d, d + sp.size());
    return tx;
}

MutableTransaction coinbase(const v::CCbTx& cb)
{
    MutableTransaction c;
    c.version = 3; c.type = 5;
    bitcoin_family::coin::TxIn in;
    in.prevout.hash.SetNull(); in.prevout.index = 0xffffffff; in.sequence = 0xffffffff;
    c.vin.push_back(in);
    auto ps = ::pack(cb); auto sp = ps.get_span();
    const auto* d = reinterpret_cast<const unsigned char*>(sp.data());
    c.extra_payload.assign(d, d + sp.size());
    return c;
}

/// The network's own chain: every block is folded by an engine that knows all.
struct Chain
{
    rp::DmlFoldEngine              truth{fold_cfg()};
    std::map<uint32_t, uint256>    hash;
    std::map<uint32_t, BlockType>  body;
    std::map<uint32_t, List>       lists;     // as of each block
    std::map<uint256, uint32_t>    height_of;
    std::mt19937                   rnd;
    size_t                         bans{0}, revives{0}, updates{0};
    std::optional<size_t>          to_mark;   // a second mark bans it
    bool                           quiet{false};   // nothing but payments

    const bool                     real_keys;

    explicit Chain(uint32_t seed, bool keys = false) : rnd(seed), real_keys(keys)
    {
        std::vector<std::pair<uint256, rp::ReplayMNState>> e;
        for (size_t i = 0; i < kMns; ++i) e.emplace_back(mn_id(i), mn_state(i, real_keys));
        hash[kStart] = filled<uint256>(9, 32);
        height_of[hash[kStart]] = kStart;
        truth.seed(std::move(e), kMns, kStart, hash[kStart]);
        truth.set_members_fn([](uint8_t, const uint256&) { return std::optional(members()); });
        note(kStart);
    }
    static std::vector<uint256> members()
    {
        std::vector<uint256> m;
        for (size_t i = 0; i < kMns; ++i) m.push_back(mn_id(i));
        return m;
    }
    void note(uint32_t h)
    {
        List l;
        for (const auto& [id, s] : truth.entries()) l.emplace_back(id, rp::to_payee_state(s));
        lists[h] = std::move(l);
    }
    uint32_t tip() const { return hash.rbegin()->first; }
    uint32_t pick(uint32_t n) { return std::uniform_int_distribution<uint32_t>(0, n - 1)(rnd); }

    MutableTransaction service_update(size_t i, uint32_t h)
    {
        const auto* s = truth.find(mn_id(i));
        v::CProUpServTx p;
        p.nVersion = v::ProTxVersion::BASIC_BLS;
        p.nType    = v::MnType::REGULAR;
        p.proTxHash = mn_id(i);
        p.netInfo   = s->netInfo;
        p.inputsHash = filled<uint256>(0x41, 32);
        p.sig = filled<std::array<uint8_t, v::BLS_SIG_SIZE>>(0x42, v::BLS_SIG_SIZE);
        return special(v::CProUpServTx::SPECIALTX_TYPE, p, 2 * h);
    }
    MutableTransaction commitment_marking(size_t i, uint32_t h)
    {
        v::CFinalCommitmentTxPayload p;
        p.nVersion = 1;
        p.commitment.nVersion   = v::CFinalCommitment::BASIC_BLS_NON_INDEXED_QUORUM_VERSION;
        p.commitment.llmqType   = v::CFinalCommitment::LLMQ_100_67;
        p.commitment.quorumHash = filled<uint256>(0xC0, 32);
        p.commitment.signers.assign(kMns, true);
        p.commitment.validMembers.assign(kMns, true);
        p.commitment.signers[i] = p.commitment.validMembers[i] = false;
        p.commitment.quorumPublicKey = filled<std::array<uint8_t, 48>>(0xD0, 48);
        p.commitment.quorumVvecHash  = filled<uint256>(0xD1, 32);
        p.commitment.quorumSig  = filled<std::array<uint8_t, 96>>(0xD2, 96);
        p.commitment.membersSig = filled<std::array<uint8_t, 96>>(0xD3, 96);
        return special(6, p, 2 * h + 1);
    }

    void grow(uint32_t n)
    {
        while (n--) {
            const uint32_t h = tip() + 1;
            BlockType b;
            b.m_version = 536870912;
            b.m_previous_block = hash[h - 1];
            b.m_timestamp = 1700000000 + h;
            b.m_bits  = 0x1e0fffff;
            b.m_nonce = h;
            std::vector<MutableTransaction> txs;
            if (quiet) {}
            else if (to_mark) { txs.push_back(commitment_marking(*to_mark, h)); to_mark.reset(); }
            else if (pick(18) == 0) { to_mark = pick(kMns); txs.push_back(commitment_marking(*to_mark, h)); }
            if (!quiet && pick(9) == 0) {      // half of them for a banned one, if there is any
                std::vector<size_t> banned;
                for (size_t i = 0; i < kMns; ++i) if (truth.find(mn_id(i))->IsBanned()) banned.push_back(i);
                const size_t i = !banned.empty() && pick(2) ? banned[pick(banned.size())] : pick(kMns);
                txs.push_back(service_update(i, h));
                ++updates;
            }
            v::CCbTx cb;
            cb.nVersion = v::CCbTx::VERSION_MERKLE_ROOT_QUORUMS;
            cb.nHeight  = static_cast<int32_t>(h);
            const auto payee = truth.project_payee(static_cast<int32_t>(h));
            ASSERT_TRUE(payee.has_value());
            const auto build = [&] {
                b.m_txs.clear();
                MutableTransaction c = coinbase(cb);
                bitcoin_family::coin::TxOut o;
                o.value = 1; o.scriptPubKey.m_data = truth.find(*payee)->scriptPayout.m_data;
                c.vout.push_back(o);
                b.m_txs.push_back(c);
                for (const auto& t : txs) b.m_txs.push_back(t);
            };
            build();
            // The root is that of the list after this very block: fold it once to learn it.
            const auto before = truth.save_snapshot();
            rp::FoldResult probe = truth.fold_block(b, h);
            std::string err;
            ASSERT_TRUE(truth.load_snapshot(before, err)) << err;
            cb.merkleRootMNList = probe.computed_root;
            build();
            const auto r = truth.fold_block(b, h);
            ASSERT_TRUE(r.ok) << h << " " << r.error;
            bans += r.banned; revives += r.revived;
            hash[h] = rp::DmlFoldEngine::block_header_hash(b);
            height_of[hash[h]] = h;
            body[h] = b;
            note(h);
        }
    }
};

/// One node: the replay, its store, and the wire between them and the network.
struct Node
{
    Chain&                     net;
    int64_t                    now{0};
    std::multimap<int64_t, std::function<void()>> queue;
    std::mt19937               rnd;
    uint32_t                   tip;           // our header chain
    uint32_t                   lose_1_in{0};  // bodies lost on the way
    std::optional<uint32_t>    store_stops_at;
    std::map<uint32_t, int>    asked;         // per height, by either of them
    std::map<uint256, std::pair<v::CSimplifiedMNListDiff, uint256>> answers;   // with the header's root
    uint32_t                   max_lead{0};
    bool                       wake_the_replay{true};

    rp::DmlFoldEngine          eng{fold_cfg()};
    rp::QuorumReplayEngine     qeng{[] { rp::QuorumReplayConfig c; c.enabled = true; return c; }()};
    rp::ReplayQuorumBridge     br{eng, qeng};
    std::unique_ptr<rp::PoseOracleFeeder> store;
    std::map<uint32_t, List>   store_lists;
    MnCheckpointLane           lane;
    std::optional<std::pair<uint32_t, List>> published;
    int64_t                    published_at{-1};

    Node(Chain& n, uint32_t seed, uint32_t store_refetch_ms = 30'000) : net(n), rnd(seed), tip(n.tip())
    {
        br.set_members_fallback([](uint8_t, const uint256&) { return std::optional(Chain::members()); },
                                [](uint8_t, const uint256&) {});
        rp::PoseOracleConfig cfg;
        cfg.anchor_height = kStart;
        cfg.anchor_hash   = net.hash[kStart];
        cfg.straddle_bootstrap = false;
        cfg.refetch_ms    = store_refetch_ms;
        rp::PoseOracleIo io;
        io.hash_at = [this](uint32_t h) { return hash_at(h); };
        io.tip_height = [this] { return tip; };
        io.merkle_root_of = [](const uint256&) { return std::optional<uint256>(); };
        io.request_block = [this](const uint256& h) { send(net.height_of.at(h)); return true; };
        io.send_getmnlistd = [](const uint256&, const uint256&) {};
        io.send_getqrinfo = [](const uint256&) {};
        io.post = [this](std::function<void()> f) { at(0, std::move(f)); };
        io.now_ms = [this] { return static_cast<uint64_t>(now); };
        io.other_lane_fetching = [this](uint32_t h) { return lane.expects_body(h); };
        io.anchor_entries = [this](const v::CSimplifiedMNList&, size_t& w, size_t& wo) {
            std::vector<std::pair<uint256, rp::ReplayMNState>> e;
            for (size_t i = 0; i < kMns; ++i) e.emplace_back(mn_id(i), mn_state(i, net.real_keys));
            w = kMns; wo = 0;
            return e;
        };
        io.on_folded = [this](uint32_t h, const uint256&, const BlockType&, const rp::FoldResult&) {
            List l;
            for (const auto& [id, s] : eng.entries()) l.emplace_back(id, rp::to_payee_state(s));
            store_lists[h] = std::move(l);
            if (wake_the_replay) at(0, [this] { lane.on_store_advanced(); });
        };
        store = std::make_unique<rp::PoseOracleFeeder>(eng, qeng, br, cfg, std::move(io));

        lane.set_clock_fn([this] { return now; });
        lane.set_fold_interval(1'000'000);    // scheduled lists: the first block and the tip
        lane.set_tip_height_fn([this] { return tip; });
        lane.set_header_hash_at_fn([this](uint32_t h) { return hash_at(h); });
        lane.set_merkle_root_at_fn([this](const uint256& bh) -> std::optional<uint256> {
            const auto it = answers.find(bh);
            return it == answers.end() ? std::nullopt : std::optional(it->second.second); });
        lane.set_request_block_fn([this](uint32_t h) { send(h); return true; });
        lane.set_publish_fn([this](List l, uint32_t as_of) {
            published = {as_of, std::move(l)}; published_at = now; });
    }

    void with_store()
    {
        lane.set_gap_repair([this](uint32_t want) {
            MnGapRepairResult r;
            r.as_of = want;
            if (const auto it = store_lists.find(want); it != store_lists.end()) { r.ok = true; r.entries = it->second; }
            else r.error = "no list as of this block";
            return r;
        });
        lane.set_store_progress_fn([this]() -> std::optional<MnCheckpointLane::StoreProgress> {
            auto p = store->progress();
            if (!p) return std::nullopt;
            return MnCheckpointLane::StoreProgress{.height = p->height, .buffer = p->buffer,
                .stand_still_ms = p->stand_still_ms, .refetch_ms = p->refetch_ms, .waiting_for = p->waiting_for};
        });
        tick(5000, [this] { store->on_tick(); });
    }
    void store_gets_its_start(int64_t in_ms)
    {
        at(in_ms, [this] {
            std::vector<v::CSimplifiedMNListEntry> e;
            for (size_t i = 0; i < kMns; ++i) {
                const auto s = mn_state(i, net.real_keys);
                v::CSimplifiedMNListEntry x;
                x.nVersion = s.nVersion; x.proRegTxHash = mn_id(i); x.confirmedHash = s.confirmedHash;
                x.netAddress = s.netInfo.ip; x.netPort = s.netInfo.port_be;
                x.pubKeyOperator = s.pubKeyOperator; x.keyIDVoting = s.keyIDVoting;
                x.isValid = true; x.nType = s.nType;
                e.push_back(x);
            }
            store_lists[kStart] = net.lists[kStart];
            store->on_anchor_sml(v::CSimplifiedMNList(std::move(e)));
        });
    }
    void start(dash::coin::MnBridgeCursorStore* saved = nullptr)
    {
        MnCheckpoint cp;
        cp.ok = true; cp.network = "mainnet"; cp.height = kStart; cp.blockhash = net.hash[kStart];
        cp.source = "test"; cp.digest = "test"; cp.entries = net.lists[kStart];
        if (saved) lane.set_cursor_store(saved);
        lane.arm(cp);
        tick(3000, [this] { lane.service_tick(); });
        lane.pump();
    }

    std::optional<uint256> hash_at(uint32_t h) const
    {
        const auto it = net.hash.find(h);
        return it == net.hash.end() || h > tip ? std::nullopt : std::optional(it->second);
    }
    void at(int64_t in_ms, std::function<void()> f) { queue.emplace(now + in_ms, std::move(f)); }
    void tick(int64_t every, std::function<void()> f)
    {
        at(every, [this, every, f] { f(); tick(every, f); });
    }
    void send(uint32_t h)
    {
        ++asked[h];
        if (lose_1_in != 0 && rnd() % lose_1_in == 0) return;
        at(20 + rnd() % 60, [this, h] { deliver(h); });
    }
    void deliver(uint32_t h)
    {
        lane.on_block_connected(net.body[h], h);
        if (!store_stops_at || h <= *store_stops_at) store->on_block(net.body[h], h);
    }
    void new_block()
    {
        net.grow(1);
        tip = net.tip();
        lane.pump();
        send(tip);
    }
    uint32_t replayed() const { return std::max(kStart, lane.cursor_height()); }
    uint32_t stored() const { return store->seeded() ? eng.height() : kStart; }
    /// Run until the set is published, or until `limit` on the clock.
    void run(int64_t limit)
    {
        while (!published && !queue.empty() && queue.begin()->first <= limit) {
            now = queue.begin()->first;
            auto f = std::move(queue.begin()->second);
            queue.erase(queue.begin());
            f();
            if (replayed() > stored()) max_lead = std::max(max_lead, replayed() - stored());
        }
        if (!published) now = std::max(now, limit);
    }
    /// Peers that answer a list request after a second, as of any block.
    void with_peers()
    {
        lane.set_request_snapshot_fn([this](const uint256& bh) {
            if (!answers.count(bh)) answers[bh] = answer(net.height_of.at(bh));
            at(1000, [this, bh] { lane.on_historical_snapshot(answers.at(bh).first); });
        });
    }
    std::pair<v::CSimplifiedMNListDiff, uint256> answer(uint32_t h) const
    {
        v::CSimplifiedMNListDiff d;
        d.blockHash = net.hash.at(h);
        for (const auto& [id, s] : net.lists.at(h)) {
            v::CSimplifiedMNListEntry e;
            e.proRegTxHash = id; e.isValid = s.isValid;
            d.mnList.push_back(e);
        }
        v::CSimplifiedMNList list;
        v::apply_diff(list, d);
        v::CCbTx cb;
        cb.nVersion = v::CCbTx::VERSION_MERKLE_ROOT_QUORUMS;
        cb.nHeight  = static_cast<int32_t>(h);
        cb.merkleRootMNList = list.CalcMerkleRoot();
        d.cbTx = coinbase(cb);
        const uint256 root = dash::coin::dash_txid(d.cbTx);   // a block of one transaction
        d.cbTxMerkleTree.nTransactions = 1;
        d.cbTxMerkleTree.vHash         = {root};
        d.cbTxMerkleTree.vBitsBytes    = {0x01};
        return {d, root};
    }
    size_t questions_about_bans() const { return lane.revive_probes() + lane.ondemand_folds(); }
    /// Masternodes that stand elsewhere than in the network's own list.
    size_t wrong(const std::vector<std::pair<uint256, MNState>>& got, uint32_t as_of) const
    {
        MnStateMachine m;
        m.load(got, as_of);
        return m.payment_queue_differences(net.lists.at(as_of));
    }
    size_t open_places() const
    {
        size_t n = 0;
        for (const auto& [id, s] : published->second) n += !s.place_certain();
        return n;
    }
};

struct SavedCursor
{
    std::string path = (std::filesystem::temp_directory_path()
                        / ("dash_replay_store_" + std::to_string(::getpid()) + "_" + std::to_string(++count()))).string();
    static int& count() { static int n = 0; return n; }
    std::unique_ptr<dash::coin::MnBridgeCursorStore> file;
    SavedCursor() { std::filesystem::remove(path); file = std::make_unique<dash::coin::MnBridgeCursorStore>(path); }
    ~SavedCursor() { std::error_code ec; std::filesystem::remove(path, ec); }
};

} // namespace

TEST(DashMnReplayStore, AStoreReadyAMinuteLateIsNotOvertaken)
{
    Chain net(1);
    net.grow(1500);
    ASSERT_GT(net.bans, 40u); ASSERT_GT(net.revives, 40u); ASSERT_GT(net.updates, 130u);

    Node n(net, 1);
    n.with_store();
    n.store_gets_its_start(60'000);
    n.start();
    n.with_peers();
    n.run(3'600'000);

    ASSERT_TRUE(n.published.has_value()) << n.lane.status() << " " << n.lane.waiting_for();
    EXPECT_EQ(n.published->first, net.tip());
    EXPECT_EQ(n.wrong(n.published->second, net.tip()), 0u);
    EXPECT_EQ(n.open_places(), 0u);
    EXPECT_LE(n.max_lead, 256u);
    EXPECT_GT(n.max_lead, 0u);
    EXPECT_EQ(n.questions_about_bans(), 0u);
    EXPECT_GT(n.lane.store_waits(), 0u);
    // (The scheduled list at the first block asks for its window again, as before.)
    size_t twice = 0;
    for (const auto& [h, times] : n.asked) twice += times > 1 && h > kStart + 1 + MnCheckpointLane::kWindow;
    EXPECT_EQ(twice, 0u);
    EXPECT_EQ(n.asked.size(), 1500u);
    // Every wait ends with the store's own block, not with the next timer.
    EXPECT_LT(n.published_at, 60'000 + 1500 * 25);
}

TEST(DashMnReplayStore, RandomNetworksEndWithTheNetworksOwnQueue)
{
    size_t bans = 0, waits = 0;
    for (uint32_t seed = 100; seed < 130; ++seed) {
        SCOPED_TRACE(seed);
        Chain net(seed);
        net.grow(100 + seed);
        bans += net.bans;
        Node n(net, seed);
        n.lose_1_in = seed % 3 ? 0 : 12;
        n.with_store();
        n.store_gets_its_start((seed % 7) * 9'000);
        // On the way: whoever is paid is known at every block, whatever else is not.
        const uint32_t half = kStart + net.pick(net.tip() - kStart - 1) + 1;
        size_t wrongly_paid = kMns;
        n.lane.set_dump_hook(half, [&](const MnStateMachine& m, uint32_t h, const uint256&) {
            wrongly_paid = 0;
            for (const auto& [id, s] : net.lists.at(h))
                wrongly_paid += m.entries().at(id).nLastPaidHeight != s.nLastPaidHeight;
        });
        n.start();
        n.with_peers();
        for (int64_t k = 1; seed % 2 && k <= 6; ++k)      // the chain grows meanwhile
            n.at(k * 7'000, [&] { n.new_block(); });
        n.run(7'200'000);
        EXPECT_EQ(wrongly_paid, 0u) << half;
        ASSERT_TRUE(n.published.has_value()) << n.lane.status() << " " << n.lane.waiting_for();
        EXPECT_EQ(n.published->first, net.tip());
        EXPECT_EQ(n.wrong(n.published->second, net.tip()), 0u);
        EXPECT_EQ(n.open_places(), 0u);
        EXPECT_EQ(n.questions_about_bans(), 0u);
        EXPECT_LE(n.max_lead, 256u);
        waits += n.lane.store_waits();
    }
    EXPECT_GT(bans, 100u);
    EXPECT_GT(waits, 100u);
}

TEST(DashMnReplayStore, AStoreThatStopsHoldsTheReplayNoLongerThanItsOwnTimers)
{
    Chain net(2);
    net.grow(400);
    net.quiet = true;         // the replay needs no list: only the buffer holds it
    net.grow(400);
    Node n(net, 2);
    n.with_store();
    n.store_gets_its_start(100'000);
    n.store_stops_at = kStart + 400;
    n.start();
    n.with_peers();
    int64_t stopped = -1, went_on = -1;
    while (went_on < 0 && n.now < 7'200'000) {
        n.run(n.now + 1000);
        if (stopped < 0 && n.stored() == kStart + 400) stopped = n.now;
        if (n.replayed() > kStart + 400 + 256 || n.published) went_on = n.now;
        // It has had every body up to its cursor, and brings those behind it.
        if (went_on < 0) {
            EXPECT_FALSE(n.lane.expects_body(n.replayed()));
            EXPECT_TRUE(n.lane.expects_body(n.replayed() + 1));
        }
    }
    ASSERT_GT(stopped, 0);
    ASSERT_GT(went_on, 0);
    // bootstrap_give_up_ms (900 s) + refetch_ms (30 s), then the next timer.
    EXPECT_GE(went_on - stopped, 928'000);
    EXPECT_LE(went_on - stopped, 940'000);
    n.run(7'200'000);
    ASSERT_TRUE(n.published.has_value()) << n.lane.status();
    EXPECT_EQ(n.published->first, net.tip());
    EXPECT_GT(n.lane.store_waits(), 0u);
    EXPECT_FALSE(n.lane.expects_body(net.tip() + 1)) << "it is done";
}

// The network is asked only after that time, and at the block that needs it.
TEST(DashMnReplayStore, TheNetworkIsAskedOnlyAfterTheStoreStoppedForGood)
{
    Chain net(3);
    net.grow(600);
    Node n(net, 3);
    n.with_store();
    n.store_gets_its_start(0);
    n.store_stops_at = kStart + 300;
    n.start();
    n.with_peers();
    n.run(900'000);
    EXPECT_EQ(n.questions_about_bans(), 0u);
    EXPECT_GE(n.lane.waits_for_store_at(), kStart + 300);
    EXPECT_NE(n.lane.waiting_for().find("store"), std::string::npos) << n.lane.waiting_for();
    // While it waits, a new tip or the same body once more changes nothing.
    const auto waits = n.lane.store_waits();
    const auto asked = n.asked;
    n.lane.pump();
    n.lane.pump();
    n.lane.on_block_connected(net.body[n.lane.waits_for_store_at() + 1], n.lane.waits_for_store_at() + 1);
    EXPECT_EQ(n.lane.store_waits(), waits);
    EXPECT_EQ(n.asked, asked);
    n.run(960'000);
    EXPECT_GE(n.questions_about_bans(), 1u);
}

namespace {
/// What a node saved that had no store and did not measure the bans before the
/// service updates.
void saved_without_a_store(Chain& net, dash::coin::MnBridgeCursorStore& file, uint32_t blocks)
{
    net.grow(blocks);
    Node first(net, 7);
    first.lane.set_revive_probe_cap(0);
    first.start(&file);
    first.with_peers();
    first.run(3'600'000);
    ASSERT_TRUE(first.published.has_value()) << first.lane.status();
}
} // namespace

TEST(DashMnReplayStore, ASavedSetWithOpenPlacesIsSettledByTheStoreBeforeItIsPublished)
{
    size_t with_open = 0;
    for (uint32_t seed = 300; seed < 320; ++seed) {
        SCOPED_TRACE(seed);
        Chain net(seed, true);
        SavedCursor saved;
        saved_without_a_store(net, *saved.file, 60);
        if (testing::Test::HasFatalFailure()) return;

        // Without a store: published at once, whatever is open stays open.
        size_t open = 0;
        net.grow(3);
        {
            SavedCursor copy;
            std::filesystem::copy_file(saved.path, copy.path);
            Node bare(net, seed);
            bare.lane.set_revive_probe_cap(0);
            bare.start(copy.file.get());
            bare.with_peers();
            bare.run(60'000);
            ASSERT_TRUE(bare.published.has_value()) << bare.lane.status();
            open = bare.open_places();
        }
        // With one that is on its way: its list.
        Node n(net, seed);
        n.with_store();
        n.store_gets_its_start(20'000);
        n.start(saved.file.get());
        n.with_peers();
        n.run(600'000);
        ASSERT_TRUE(n.published.has_value()) << n.lane.status() << " " << n.lane.waiting_for();
        EXPECT_EQ(n.wrong(n.published->second, n.published->first), 0u);
        EXPECT_EQ(n.open_places(), 0u);
        with_open += open != 0;
        if (open != 0) EXPECT_GE(n.published_at, 20'000);
    }
    EXPECT_GT(with_open, 2u);
}

/// What a stopped node saved after `blocks` quiet blocks, changed by `edit`.
/// One more block follows: the first evidence for the resumed set.
template <class Edit> void saved_and_edited(Chain& net, dash::coin::MnBridgeCursorStore& file, uint32_t blocks, Edit edit)
{
    net.quiet = true;
    saved_without_a_store(net, file, blocks);
    std::string why;
    auto rec = file.load(why);
    ASSERT_TRUE(rec.has_value()) << why;
    ASSERT_EQ(rec->cursor_height, net.tip());
    edit(*rec);
    ASSERT_TRUE(file.store(*rec));
    net.grow(1);
}

namespace {
/// The warnings about a set that is published without the store's list.
class NotChecked {
public:
    NotChecked()
    {
        auto backend = boost::make_shared<boost::log::sinks::text_ostream_backend>();
        backend->add_stream(m_os);
        m_sink = boost::make_shared<Sink>(backend);
        m_sink->set_formatter(boost::log::expressions::stream << boost::log::expressions::smessage);
        boost::log::core::get()->add_sink(m_sink);
    }
    ~NotChecked() { boost::log::core::get()->remove_sink(m_sink); }
    std::vector<std::string> lines()
    {
        m_sink->flush();
        std::vector<std::string> out;
        std::istringstream in(m_os->str());
        for (std::string l; std::getline(in, l);)
            if (l.find("not checked against the masternode store") != std::string::npos) out.push_back(l);
        return out;
    }

private:
    using Sink = boost::log::sinks::synchronous_sink<boost::log::sinks::text_ostream_backend>;
    boost::shared_ptr<std::ostringstream> m_os = boost::make_shared<std::ostringstream>();
    boost::shared_ptr<Sink>               m_sink;
};
} // namespace

// The set has no open place, so the store's list would only confirm it. A store
// that stands still is given one repeated request for its next body, and one line
// says that the set was published without its list.
TEST(DashMnReplayStore, ACertainSetIsNotHeldUpByAStoreThatStandsStill)
{
    for (const bool open : {false, true}) for (const uint32_t refetch_ms : {30'000u, 90'000u}) {
        SCOPED_TRACE(open);
        SCOPED_TRACE(refetch_ms);
        Chain net(4, true);
        SavedCursor saved;
        saved_and_edited(net, *saved.file, 40, [&](auto& rec) {
            if (!open) return;
            // The one paid in the block before the last may stand one further back.
            for (const auto& [id, s] : rec.entries)
                if (s.nLastPaidHeight == net.tip() - 1) rec.unmeasured_revive_at.emplace_back(id, net.tip());
            rec.revive_unmeasured = 1;
        });
        if (HasFatalFailure()) return;
        NotChecked log;
        Node n(net, 4, refetch_ms);
        n.with_store();                       // it never gets its start
        n.start(saved.file.get());
        n.run(2'000'000);
        ASSERT_TRUE(n.published.has_value()) << n.lane.status() << " " << n.lane.waiting_for();
        const int64_t limit = (open ? 900'000 : 0) + int64_t(refetch_ms);
        EXPECT_GE(n.published_at, limit);
        EXPECT_LE(n.published_at, limit + 6'000);
        EXPECT_EQ(n.open_places(), open ? 1u : 0u);
        const auto said = log.lines();
        ASSERT_EQ(said.size(), 1u);
        EXPECT_NE(said[0].find(open ? "1 masternode(s) have more than one possible place"
                                    : "every place in it is certain"), std::string::npos) << said[0];
    }
}

// With the store's list there is nothing to say.
TEST(DashMnReplayStore, ACertainSetTheStoreConfirmsIsPublishedWithoutAWarning)
{
    Chain net(4, true);
    SavedCursor saved;
    saved_and_edited(net, *saved.file, 40, [](auto&) {});
    ASSERT_FALSE(HasFatalFailure());
    NotChecked log;
    Node n(net, 4);
    n.with_store();
    n.store_gets_its_start(0);
    n.start(saved.file.get());
    n.run(600'000);
    ASSERT_TRUE(n.published.has_value()) << n.lane.status() << " " << n.lane.waiting_for();
    EXPECT_LT(n.published_at, 30'000);
    EXPECT_EQ(n.wrong(n.published->second, n.published->first), 0u);
    EXPECT_TRUE(log.lines().empty());
}

// A store that lost its files starts at the checkpoint, thousands of blocks
// behind a resumed replay: nobody waits for it.
TEST(DashMnReplayStore, AStoreFarBehindIsNotWaitedFor)
{
    Chain net(5, true);
    net.quiet = true;
    SavedCursor saved;
    saved_without_a_store(net, *saved.file, 300);
    ASSERT_FALSE(HasFatalFailure());
    net.grow(2);
    Node n(net, 5);
    n.with_store();
    n.start(saved.file.get());
    n.run(60'000);
    ASSERT_TRUE(n.published.has_value()) << n.lane.status() << " " << n.lane.waiting_for();
    EXPECT_LT(n.published_at, 3'000);
    EXPECT_EQ(n.lane.store_waits(), 0u);
}

// A masternode stands at a wrong place, and nothing says so.
TEST(DashMnReplayStore, AWrongPlaceNobodyMarkedIsCorrectedBeforeThePublish)
{
    for (const bool with_store : {false, true}) {
        SCOPED_TRACE(with_store);
        Chain net(6, true);
        SavedCursor saved;
        saved_and_edited(net, *saved.file, 40, [&](auto& rec) {
            // The two that are paid last change places.
            std::vector<MNState*> q;
            for (auto& [id, s] : rec.entries) q.push_back(&s);
            std::sort(q.begin(), q.end(), [](auto* a, auto* b) { return a->nLastPaidHeight < b->nLastPaidHeight; });
            std::swap(q[kMns - 1]->nLastPaidHeight, q[kMns - 2]->nLastPaidHeight);
        });
        if (HasFatalFailure()) return;
        Node n(net, 6);
        if (with_store) { n.with_store(); n.store_gets_its_start(0); }
        n.start(saved.file.get());
        n.run(600'000);
        ASSERT_TRUE(n.published.has_value()) << n.lane.status() << " " << n.lane.waiting_for();
        EXPECT_EQ(n.wrong(n.published->second, n.published->first), with_store ? 0u : 2u);
        EXPECT_EQ(n.open_places(), 0u);
        if (!with_store) continue;
        std::string why;                      // the store's list is a measured one
        const auto rec = saved.file->load(why);
        ASSERT_TRUE(rec.has_value()) << why;
        EXPECT_EQ(rec->cursor_height, net.tip());
        EXPECT_EQ(rec->ban_state_measured_at, net.tip());
    }
}
