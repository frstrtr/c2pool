// SPDX-License-Identifier: AGPL-3.0-or-later
#include "mweb_state.hpp"
#include "state_db.hpp"

#include <chain.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <mweb/mweb_node.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <streams.h>
#include <undo.h>
#include <version.h>

#include <mw/db/MMRInfoDB.h>
#include <mw/mmr/LeafSet.h>
#include <mw/mmr/MMR.h>
#include <mw/mmr/MMRUtil.h>
#include <mw/mmr/PruneList.h>
#include <mw/node/CoinsView.h>

#include <algorithm>
#include <cstdio>
#include <exception>
#include <map>
#include <utility>

namespace ltc {
namespace mweb {
namespace native {
namespace {

// Keys of this file. libmw's tables start with 'U' (outputs), 'O' (leaves)
// and 'M' (file numbers).
const char* const kTipKey = "ctip";
// libmw's row of the files in use (MMRInfoDB.cpp: the table and LATEST_INDEX).
const char* const kLastFilesKey = "M4294967295";
const uint8_t kRowVersion = 1;

std::string undo_key(int32_t height)
{
    char buf[32];
    std::snprintf(buf, sizeof buf, "cundo/%08x", static_cast<unsigned>(height));
    return buf;
}

uint256 to_uint256(const Id& id) { return uint256(std::vector<unsigned char>(id.begin(), id.end())); }

template <typename Bytes>
Id to_id(const Bytes& in)
{
    Id out{};
    std::copy(in.begin(), in.end(), out.begin());
    return out;
}

// What Core keeps of a block in its index (chain.h: hogex_hash,
// mweb_amount) and needs for the next one.
struct BlockRecord {
    uint256 hash;
    int32_t height = -1;
    uint256 hogex_txid;
    CAmount amount = 0;

    SERIALIZE_METHODS(BlockRecord, obj)
    {
        READWRITE(obj.hash, obj.height, obj.hogex_txid, obj.amount);
    }
};

struct TipRow {
    uint8_t version = kRowVersion;
    BlockRecord tip;
    mw::Header::CPtr header;   // null before the first MWEB block

    SERIALIZE_METHODS(TipRow, obj)
    {
        READWRITE(obj.version, obj.tip, WrapOptionalPtr(obj.header));
    }
};

// libmw's undo data has the parent's MWEB header and no more of it.
struct UndoRow {
    uint8_t version = kRowVersion;
    uint256 block;
    BlockRecord parent;
    mw::BlockUndo::CPtr undo;

    SERIALIZE_METHODS(UndoRow, obj)
    {
        READWRITE(obj.version, obj.block, obj.parent, obj.undo);
    }
};

template <typename Row>
std::vector<uint8_t> row_bytes(const Row& row)
{
    std::vector<uint8_t> out;
    CVectorWriter(SER_DISK, PROTOCOL_VERSION, out, 0, row);
    return out;
}

template <typename Row>
bool read_row(const std::vector<uint8_t>& bytes, Row& row)
{
    try {
        VectorReader reader(SER_DISK, PROTOCOL_VERSION, bytes, 0);
        reader >> row;
        return reader.empty() && row.version == kRowVersion;
    } catch (const std::exception&) {
        return false;
    }
}

StateResult make(StateStatus status, std::string reason, std::string detail = {})
{
    StateResult r;
    r.status = status;
    r.reason = std::move(reason);
    r.detail = std::move(detail);
    return r;
}
StateResult ok() { return make(StateStatus::Ok, {}); }

// The header describes the tree and the leafset.
bool matches(const mw::Header& header, const IMMR& outputs, const ILeafSet& leafset)
{
    return header.GetNumTXOs() == outputs.GetNumLeaves()
        && header.GetOutputRoot() == outputs.Root()
        && header.GetLeafsetRoot() == leafset.Root();
}

// Every peak of the tree with the first `num_leaves` leaves is known. New
// leaves and roots read no other old node.
bool peaks_known(const IMMR& outputs, uint64_t num_leaves)
{
    const uint64_t nodes = mmr::LeafIndex::At(num_leaves).GetPosition();
    for (const mmr::Index& peak : MMRUtil::CalcPeakIndices(nodes)) {
        const mw::Hash hash = outputs.GetHash(peak);
        const auto& bytes = hash.vec();
        if (std::all_of(bytes.begin(), bytes.end(), [](uint8_t b) { return b == kUnknownNodeByte; }))
            return false;
    }
    return true;
}

uint64_t count_unspent(const ILeafSet& leafset)
{
    uint64_t n = 0;
    const uint64_t bytes = (leafset.GetNextLeafIdx().Get() + 7) / 8;
    for (uint64_t i = 0; i < bytes; ++i)
        for (uint8_t b = leafset.GetByte(i); b != 0; b = static_cast<uint8_t>(b & (b - 1))) ++n;
    return n;
}

class State final : public MwebState
{
public:
    State(const std::string& dir, StateStore& store, const StateParams& params)
        : m_dir(dir), m_store(store), m_db(std::make_shared<StateDb>(store)), m_undo_depth(params.undo_depth),
          m_pin(params.pin)
    {
        m_consensus.vDeployments[Consensus::DEPLOYMENT_MWEB].nStartHeight = params.pin;
        m_consensus.mweb_pegout_feature_activation_height = static_cast<int>(params.pegout_feature_height);
        m_consensus.mweb_extradata_feature_activation_height = static_cast<int>(params.extradata_feature_height);
        if (params.has_grandfathered)
            m_consensus.mweb_input_metadata_grandfather_blockhash = to_uint256(params.grandfathered_block);
        for (const Id& id : params.frozen_ids) m_consensus.frozen_mweb_output_ids.push_back(to_uint256(id));
    }

    StateResult open() noexcept
    {
        return guarded([&] { return open_inner(); }, StateStatus::BadState, "open");
    }

    StateResult start(const Id& hash, int32_t height) noexcept final
    {
        return request([&] { return start_inner(hash, height); }, StateStatus::Fatal, "start");
    }

    StateResult connect(const Id& hash, const Id& prev_hash, int32_t height, const uint8_t* data,
                        size_t size) noexcept final
    {
        const StateResult r = request([&] { return connect_inner(hash, prev_hash, height, data, size); },
                                      StateStatus::Fatal, "connect");
        ++(r.status == StateStatus::Ok ? m_counts.connects : m_counts.failures);
        return r;
    }

    StateResult disconnect(const Id& hash) noexcept final
    {
        const StateResult r = request([&] { return disconnect_inner(hash); }, StateStatus::Fatal, "disconnect");
        ++(r.status == StateStatus::Ok ? m_counts.disconnects : m_counts.failures);
        return r;
    }

    StateResult flush() noexcept final
    {
        return request([&] { return flush_inner(); }, StateStatus::Fatal, "flush");
    }

    StateResult self_check(const uint8_t* tip_block, size_t size) noexcept final
    {
        return request([&] { return self_check_inner(tip_block, size); }, StateStatus::BadState, "self-check");
    }

    StateTip tip() const noexcept final
    {
        StateTip t;
        t.present = m_present;
        if (!m_present) return t;
        t.hash = to_id(m_tip.tip.hash);
        t.height = m_tip.tip.height;
        t.hogex_txid = to_id(m_tip.tip.hogex_txid);
        t.amount = m_tip.tip.amount;
        t.has_header = m_tip.header != nullptr;
        if (t.has_header) {
            t.mweb_header_hash = to_id(m_tip.header->GetHash().vec());
            t.num_outputs = m_tip.header->GetNumTXOs();
        }
        t.flushed_height = m_flushed_height;
        return t;
    }

    StateCounts counts() const noexcept final
    {
        StateCounts c = m_counts;
        c.undo_records = m_undo_count;
        if (m_cache && !m_dead) c.unspent = count_unspent(*m_cache->GetLeafSet());
        return c;
    }

    int has_output(const Id& output_id) const noexcept final
    {
        if (!m_cache || m_dead) return -1;
        const bool found = m_cache->GetUTXO(mw::Hash(output_id)) != nullptr;
        return m_db->failed() ? -1 : found ? 1 : 0;
    }

private:
    template <typename F>
    StateResult guarded(F&& f, StateStatus on_exception, const char* where) noexcept
    {
        StateResult r;
        try {
            r = f();
        } catch (const std::exception& e) {
            r = make(on_exception, std::string(where) + "-exception", e.what());
        } catch (...) {
            r = make(on_exception, std::string(where) + "-exception", "unknown exception");
        }
        // Whatever libmw made of a failed read is worth nothing.
        if (m_db->not_a_row()) {
            r = make(StateStatus::BadState, "stored-row", r.reason);
        } else if (m_db->failed()) {
            r = make(StateStatus::Fatal, "store-read", r.reason);
        }
        if (r.status == StateStatus::Fatal || m_db->failed()) m_dead = true;
        return r;
    }

    template <typename F>
    StateResult request(F&& f, StateStatus on_exception, const char* where) noexcept
    {
        if (m_dead) return make(StateStatus::Fatal, "closed");
        return guarded(std::forward<F>(f), on_exception, where);
    }

    void open_views(const mw::Header::CPtr& header)
    {
        m_cache.reset();
        m_view.reset();
        m_view = mw::CoinsViewDB::Open(m_dir, header, m_db);
        m_cache = std::make_shared<mw::CoinsViewCache>(m_view);
    }

    // libmw's files in the directory, whatever their number.
    void remove_files()
    {
        std::vector<FilePath> found;
        for (const auto& entry : ghc::filesystem::directory_iterator(ghc::filesystem::path(m_dir.ToString()))) {
            const std::string name = entry.path().filename().u8string();
            const bool mmr_name = name.compare(0, 4, "leaf") == 0 || name.compare(0, 4, "prun") == 0
                || name.compare(0, 1, "O") == 0;
            if (mmr_name && name.size() > 4 && name.compare(name.size() - 4, 4, ".dat") == 0)
                found.push_back(m_dir.GetChild(name));
        }
        for (const FilePath& path : found) path.Remove();
    }

    StateResult open_inner()
    {
        m_dir.CreateDir();
        std::vector<uint8_t> bytes;
        if (!m_db->Read(kTipKey, bytes)) return ok();   // an empty store; start() is next
        if (!read_row(bytes, m_tip)) return make(StateStatus::BadState, "tip-row");

        const std::unique_ptr<MMRInfo> info = MMRInfoDB(m_db.get(), nullptr).GetLatest();
        if ((info != nullptr) != (m_tip.header != nullptr)) return make(StateStatus::BadState, "file-number");
        if (info == nullptr) {
            remove_files();
            open_views(nullptr);
        } else {
            if (!files_fit(*m_tip.header, info->index)) return make(StateStatus::BadState, "files");
            open_views(m_tip.header);
            if (!matches(*m_tip.header, *m_cache->GetOutputPMMR(), *m_cache->GetLeafSet()))
                return make(StateStatus::BadState, "roots");
            m_counts.file_index = info->index;
        }
        m_present = true;
        m_flushed_height = m_tip.tip.height;
        m_undo_on_disk = m_tip.tip.height;
        while (m_undo_count < m_undo_depth && m_db->Read(undo_key(m_tip.tip.height - static_cast<int32_t>(m_undo_count)), bytes))
            ++m_undo_count;
        return ok();
    }

    // libmw's files with this number are there, with the lengths and the leaf
    // count of the header's tree. libmw creates a missing file, asserts on a
    // length no tree has and believes the count.
    bool files_fit(const mw::Header& header, uint32_t index) const
    {
        const uint64_t leaves = header.GetNumTXOs();
        const File hashes(PMMR::GetPath(m_dir, 'O', index));
        const File leafset(LeafSet::GetPath(m_dir, index));
        return hashes.Exists() && hashes.GetSize() == mmr::LeafIndex::At(leaves).GetPosition() * mw::Hash::size()
            && leafset.Exists() && leafset.GetSize() >= 8 + (leaves + 7) / 8
            && leafset.ReadBytes(0, 8) == mmr::LeafIndex::At(leaves).Serialized();
    }

    // An empty state whose tip is `record`, on the disk.
    StateResult make_empty(const BlockRecord& record)
    {
        m_cache.reset();
        m_view.reset();
        TipRow row;
        row.tip = record;
        StateStore::Op op;
        op.key = kTipKey;
        op.value = row_bytes(row);
        if (!m_store.replace_all({op})) return make(StateStatus::Fatal, "store-write");
        remove_files();
        open_views(nullptr);
        m_tip = row;
        m_present = true;
        m_dirty = false;
        m_undo.clear();
        m_undo_count = 0;
        m_undo_on_disk = -1;
        m_flushed_height = record.height;
        m_counts.file_index = 0;
        return ok();
    }

    StateResult start_inner(const Id& hash, int32_t height)
    {
        if (m_present) return make(StateStatus::NotNext, "has-a-tip");
        if (int64_t{height} + 1 != int64_t{m_pin}) return make(StateStatus::NotNext, "wrong-height");
        BlockRecord record;
        record.hash = to_uint256(hash);
        record.height = height;
        return make_empty(record);
    }

    static bool read_block(const uint8_t* data, size_t size, CBlock& block, std::string& why)
    {
        try {
            const std::vector<unsigned char> bytes(data, data + size);
            VectorReader reader(SER_NETWORK, PROTOCOL_VERSION, bytes, 0);
            reader >> block;
            if (!reader.empty()) {
                why = "bytes after the block";
                return false;
            }
        } catch (const std::exception& e) {
            why = e.what();
            return false;
        }
        if (block.vtx.empty()) {
            why = "no transactions";
            return false;
        }
        return true;
    }

    StateResult connect_inner(const Id& hash, const Id& prev_hash, int32_t height, const uint8_t* data, size_t size)
    {
        if (!m_present) return make(StateStatus::NotNext, "no-state");
        if (to_uint256(prev_hash) != m_tip.tip.hash || height != m_tip.tip.height + 1)
            return make(StateStatus::NotNext, "not-next");
        if (!known_peaks_at(m_tip.header)) return make(StateStatus::BadState, "unknown-peak");

        CBlock block;
        std::string why;
        if (!read_block(data, size, block, why)) return make(StateStatus::BadCopy, "bad-bytes", why);
        if (block.GetHash() != to_uint256(hash)) return make(StateStatus::BadCopy, "wrong-block-hash");
        if (block.hashPrevBlock != m_tip.tip.hash) return make(StateStatus::NotNext, "wrong-prev-hash");

        // What Core's ConnectBlock reads of its block index.
        CBlockIndex before, parent;
        before.nHeight = height - 2;
        parent.nHeight = height - 1;
        if (before.nHeight >= 0) parent.pprev = &before;
        parent.hogex_hash = m_tip.tip.hogex_txid;
        parent.mweb_amount = m_tip.tip.amount;

        // On a view of its own: the frozen-output rule runs after the block
        // is applied, and a refused block must leave nothing behind.
        mw::CoinsViewCache view(m_cache);
        BlockValidationState result;
        CBlockUndo undo;
        bool connected = false;
        try {
            connected = MWEB::Node::CheckBlock(block, result)
                && MWEB::Node::ConnectBlock(block, m_consensus, &parent, undo, view, result);
        } catch (const std::exception& e) {
            return make(StateStatus::BadCopy, "connect-exception", e.what());
        }
        if (m_db->failed()) return make(StateStatus::Fatal, "store-read");
        if (!connected) {
            return make(result.GetResult() == BlockValidationResult::BLOCK_MUTATED ? StateStatus::BadCopy
                                                                                   : StateStatus::Consensus,
                        result.GetRejectReason(), result.GetDebugMessage());
        }
        if (undo.mwundo == nullptr) return make(StateStatus::BadState, "no-undo-data");

        UndoRow row;
        row.block = block.GetHash();
        row.parent = m_tip.tip;
        row.undo = undo.mwundo;
        std::vector<uint8_t> undo_bytes = row_bytes(row);

        view.Flush();   // into m_cache; an exception here is Fatal
        const CTransactionRef& hogex = block.vtx.back();
        m_tip.tip.hash = row.block;
        m_tip.tip.height = height;
        m_tip.tip.hogex_txid = hogex->GetHash();
        m_tip.tip.amount = hogex->vout.front().nValue;
        m_tip.header = block.mweb_block.GetMWEBHeader();
        m_dirty = true;

        m_undo[height] = std::make_pair(false, std::move(undo_bytes));
        m_undo_count = std::min(m_undo_count + 1, m_undo_depth);
        drop_undo(height - static_cast<int32_t>(m_undo_depth));
        return ok();
    }

    StateResult disconnect_inner(const Id& hash)
    {
        if (!m_present || to_uint256(hash) != m_tip.tip.hash) return make(StateStatus::NotNext, "not-the-tip");
        const int32_t height = m_tip.tip.height;

        std::vector<uint8_t> bytes;
        if (m_undo_count == 0) return make(StateStatus::NoUndoData, "no-undo-data");
        const auto pending = m_undo.find(height);
        if (pending != m_undo.end()) {
            bytes = pending->second.second;
        } else if (!m_db->Read(undo_key(height), bytes)) {
            return make(StateStatus::NoUndoData, "no-undo-data");
        }
        UndoRow row;
        if (!read_row(bytes, row) || row.undo == nullptr || row.block != m_tip.tip.hash
            || row.parent.height != height - 1)
            return make(StateStatus::BadState, "undo-row");

        const mw::Header::CPtr& below = row.undo->GetPreviousHeader();
        // Below the first MWEB block there is no state; libmw does not write
        // that one (CoinsViewCache.cpp, Flush).
        if (below == nullptr) return make_empty(row.parent);
        if (below->GetNumTXOs() > m_tip.header->GetNumTXOs()) return make(StateStatus::BadState, "undo-row");
        if (!known_peaks_at(below)) return make(StateStatus::BadState, "unknown-peak");

        mw::CoinsViewCache view(m_cache);
        try {
            view.UndoBlock(row.undo);
        } catch (const std::exception& e) {
            return make(StateStatus::UndoFailed, "undo-failed", e.what());
        }
        if (m_db->failed()) return make(StateStatus::Fatal, "store-read");
        view.Flush();   // into m_cache; an exception here is Fatal
        m_tip.tip = row.parent;
        m_tip.header = below;
        m_dirty = true;
        drop_undo(height);
        --m_undo_count;
        return ok();
    }

    // libmw writes new files beside the last ones, then the batch names
    // them, then the old ones go: txdb.cpp's order (CCoinsViewDB::BatchWrite).
    StateResult flush_inner()
    {
        if (!m_dirty) return ok();
        std::unique_ptr<mw::DBBatch> batch = m_db->CreateBatch();
        uint32_t next = 1;
        {
            // Without the last file number libmw would take 1 and write over
            // the files of that number, so it is not asked for twice.
            const StateDb::Held last(*m_db, kLastFilesKey);
            const std::unique_ptr<MMRInfo> info = MMRInfoDB(m_db.get(), nullptr).GetLatest();
            if (info != nullptr) next = info->index + 1;
            m_cache->Flush(batch);
        }
        if (m_db->failed()) return make(StateStatus::Fatal, "store-read");
        // libmw's file class does not see a failed write and fills a short
        // file with zeros (file/File.cpp), so the new files are read back.
        if (!read_back(next)) return make(StateStatus::Fatal, "read-back");

        for (const auto& undo : m_undo) {
            if (undo.second.first) {
                batch->Erase(undo_key(undo.first));
            } else {
                batch->Write(undo_key(undo.first), undo.second.second);
            }
        }
        batch->Write(kTipKey, row_bytes(m_tip));
        batch->Commit();   // one synced write; an exception here is Fatal

        m_undo.clear();
        m_undo_on_disk = std::max(m_undo_on_disk, m_tip.tip.height);
        m_flushed_height = m_tip.tip.height;
        m_dirty = false;
        ++m_counts.flushes;
        m_counts.file_index = next;
        m_view->Compact();
        return ok();
    }

    bool read_back(uint32_t index) const
    {
        if (!files_fit(*m_tip.header, index)) return false;
        const LeafSet::Ptr leafset = LeafSet::Open(m_dir, index);
        const PMMR::Ptr outputs = PMMR::Open('O', m_dir, index, m_db, PruneList::Open(m_dir, 0));
        return matches(*m_tip.header, *outputs, *leafset);
    }

    StateResult self_check_inner(const uint8_t* tip_block, size_t size)
    {
        if (!m_present) return make(StateStatus::NotNext, "no-state");
        CBlock block;
        std::string why;
        if (!read_block(tip_block, size, block, why)) return make(StateStatus::BadCopy, "bad-bytes", why);
        if (block.GetHash() != m_tip.tip.hash) return make(StateStatus::BadCopy, "wrong-block-hash");

        if (m_tip.header != nullptr) {
            if (!matches(*m_tip.header, *m_cache->GetOutputPMMR(), *m_cache->GetLeafSet()))
                return make(StateStatus::BadState, "roots");
            const CTransaction& hogex = *block.vtx.back();
            mw::Hash commitment;
            if (hogex.GetHash() != m_tip.tip.hogex_txid) return make(StateStatus::BadState, "tip-hogex");
            if (hogex.vout.empty() || hogex.vout.front().nValue != m_tip.tip.amount)
                return make(StateStatus::BadState, "tip-amount");
            if (!hogex.vout.front().scriptPubKey.IsMWEBHogAddr(&commitment)
                || commitment != m_tip.header->GetHash())
                return make(StateStatus::BadState, "tip-header");
        }

        const StateResult flushed = flush_inner();
        if (flushed.status != StateStatus::Ok) return flushed;
        uint64_t stored = 0;
        if (!m_store.count(kOutputTable, stored)) return make(StateStatus::Fatal, "store-read");
        const uint64_t unspent = count_unspent(*m_cache->GetLeafSet());
        if (stored != unspent)
            return make(StateStatus::BadState, "output-count",
                        std::to_string(stored) + " stored, " + std::to_string(unspent) + " unspent");
        return ok();
    }

    bool known_peaks_at(const mw::Header::CPtr& header) const
    {
        return header == nullptr || peaks_known(*m_cache->GetOutputPMMR(), header->GetNumTXOs());
    }

    // Forgets the undo record of `height`, on the disk with the next flush.
    void drop_undo(int32_t height)
    {
        m_undo.erase(height);
        if (height >= 0 && height <= m_undo_on_disk) m_undo[height] = std::make_pair(true, std::vector<uint8_t>());
    }

    FilePath m_dir;
    StateStore& m_store;
    std::shared_ptr<StateDb> m_db;
    Consensus::Params m_consensus;
    const uint32_t m_undo_depth;
    const uint32_t m_pin;

    mw::CoinsViewDB::Ptr m_view;         // the last flush
    mw::CoinsViewCache::Ptr m_cache;     // the tip

    bool m_present = false;
    bool m_dirty = false;
    bool m_dead = false;
    TipRow m_tip;
    int32_t m_flushed_height = -1;

    // Undo rows since the last flush, by height: {erase, bytes}.
    std::map<int32_t, std::pair<bool, std::vector<uint8_t>>> m_undo;
    uint32_t m_undo_count = 0;           // rows from the tip down, no gap
    int32_t m_undo_on_disk = -1;         // no row above this height is on the disk
    StateCounts m_counts;
};

} // namespace

std::unique_ptr<MwebState> open_state(const std::string& dir, StateStore& store, const StateParams& params,
                                      StateResult* result) noexcept
{
    StateResult r;
    std::unique_ptr<State> state;
    try {
        state.reset(new State(dir, store, params));
        r = state->open();
    } catch (const std::exception& e) {
        r = make(StateStatus::Fatal, "open-exception", e.what());
    }
    if (result != nullptr) *result = r;
    if (r.status != StateStatus::Ok) state.reset();
    return std::unique_ptr<MwebState>(state.release());
}

} // namespace native
} // namespace mweb
} // namespace ltc
