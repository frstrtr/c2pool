// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// The InstantSend locks the embedded mempool holds, saved to the node's data
/// dir. Dash Core keeps its locks in a database on disk (instantsend/db.h:
/// 32-41, db.cpp:29-32@v24.0.5, llmq/isdb), so they outlive a restart; the
/// lock stores here live in memory (islock_store.hpp). main_dash writes them
/// periodically and at shutdown (IslockFileSaver) and the maintainer reads
/// them back at start (CoinStateMaintainer::restore_islocks).
///
/// Saved per lock: the isdlock as it was received (txid, its inputs in the
/// signed order, cycleHash, signature), its positions (the block holding its
/// tx, the block spending one of its inputs with another tx) and, for an
/// exclusion-only lock, when it was marked and every outpoint it claims (the
/// union of the copies that named its txid). Saved once: when the file was
/// written, and the last verified ChainLock.
///
/// File layout (integers little-endian):
///   magic "c2dislk" 0x00 (8) | version u32 (1) | payload length u64
///   payload:
///     saved_at i64 | has_chainlock u8 | [height u32 | block hash 32]
///     lock count u32, then per lock:
///       txid 32 | flags u8 (1 = mined, 2 = conflict, 4 = exclusion-only)
///       [mined: height u32 | hash 32] [conflict: height u32 | hash 32]
///       [exclusion-only: marked_at i64 | claim count u32 | claims (txid 32 | index u32)]
///       cycleHash 32 | signature 96 | input count u32 | inputs (txid 32 | index u32)
///   SHA256d(payload) 32
/// A file larger than kMaxFileBytes, or whose magic, version, length, bounds
/// or checksum do not match, or that has bytes after the checksum, is
/// refused as a whole (read_islock_file); so is a file saved more than
/// kMaxAgeSecs ago. Nothing of a refused file is used.
///
/// Load rules (plan_islock_restore, then the maintainer):
///   * the saved ChainLock counts only when the header chain holds its block
///     at its height; it is used for these drops and saved again, never
///     taken as a verified ChainLock (its signature is not saved);
///   * a lock whose tx is in a block of the active chain at or below that
///     height leaves (Dash Core instantsend/instantsend.cpp:537-563@v24.0.5),
///     and so does a lock one of whose inputs another tx spends there, with
///     every lock built on it (instantsend.cpp:361-371, instantsend/db.cpp:
///     348-389@v24.0.5): the rules the live stores follow on a ChainLock;
///     the locks built on a removed one are found in one pass, whatever the
///     file order;
///   * a saved position stays only when the header chain holds that block at
///     that height;
///   * the locks read back hold at most an outpoint budget below the
///     exclusion-only sub-cap (select_islock_budget, counting every outpoint
///     the file holds for a lock): the verified ones first, newest first,
///     then the exclusion-only ones, newest first; the writer saves the same
///     selection, so the file stays within it (at most kMaxLocks locks);
///   * each is held exclusion-only at once, with the existing caps; then each
///     is verified again through the live path, in time-boxed slices once the
///     lock checker is ready (or once a bounded wait has passed), before it
///     counts as verified; one whose signing quorum is not held stays
///     exclusion-only; a refused one releases the outpoints it names.

#include <impl/dash/coin/islock_store.hpp>   // ChainPos

#include <core/durable_file.hpp>
#include <core/hash.hpp>
#include <core/uint256.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#if !defined(_WIN32)
#include <fcntl.h>
#include <unistd.h>
#endif

namespace dash::coin {

/// One saved InstantSend lock.
struct IslockRecord {
    uint256                                   txid;
    std::vector<std::pair<uint256, uint32_t>> inputs;       // as signed, in order
    uint256                                   cycle_hash;
    std::array<uint8_t, 96>                   sig{};
    std::optional<ChainPos>                   mined;        // a block holding the tx
    std::optional<ChainPos>                   conflict;     // a block spending an input with another tx
    bool                                      exclusion_only{false};
    int64_t                                   marked_at{0}; // exclusion-only: when it was marked
    std::vector<std::pair<uint256, uint32_t>> claims;       // exclusion-only: every outpoint it claims
};
inline bool operator==(const IslockRecord& a, const IslockRecord& b)
{
    return a.txid == b.txid && a.inputs == b.inputs && a.cycle_hash == b.cycle_hash
        && a.sig == b.sig && a.mined == b.mined && a.conflict == b.conflict
        && a.exclusion_only == b.exclusion_only && a.marked_at == b.marked_at
        && a.claims == b.claims;
}

/// The saved lock set.
struct IslockFile {
    int64_t                   saved_at{0};   // when it was written (seconds)
    std::optional<ChainPos>   chainlock;     // the last verified ChainLock
    std::vector<IslockRecord> locks;
};

namespace islock_file {

inline constexpr std::array<unsigned char, 8> kMagic{'c', '2', 'd', 'i', 's', 'l', 'k', 0};
inline constexpr uint32_t kVersion = 1;
/// Bounds a decoder enforces: the most locks a writer saves (each saved lock
/// counts at least one outpoint against the read-back budget of 12,500,
/// CoinStateMaintainer::kRestoreOutpointBudget), and Dash Core's input bound
/// per lock (instantsend/lock.h:31@v24.0.5: 2,000,000 / 41).
inline constexpr uint32_t kMaxLocks  = 12'500;
inline constexpr uint32_t kMaxInputs = 2'000'000 / 41;
/// A file is read only up to this size, and only when saved at most this
/// long ago (Dash Core's mempool expiry, 336 h: kernel/mempool_options.h:
/// 29@v24.0.5; the exclusion-only keep bound too).
inline constexpr uint64_t kMaxFileBytes = 256ULL * 1024 * 1024;
inline constexpr int64_t  kMaxAgeSecs   = 336 * 3600;
inline constexpr size_t   kHeaderBytes = 8 + 4 + 8;
inline constexpr size_t   kSumBytes    = 32;

class Writer {
public:
    void u8(uint8_t v) { m_out.push_back(static_cast<char>(v)); }
    void u32(uint32_t v) { for (int i = 0; i < 4; ++i) u8(static_cast<uint8_t>(v >> (8 * i))); }
    void u64(uint64_t v) { for (int i = 0; i < 8; ++i) u8(static_cast<uint8_t>(v >> (8 * i))); }
    void h256(const uint256& h) { m_out.append(reinterpret_cast<const char*>(h.data()), 32); }
    void bytes(const unsigned char* p, size_t n) { m_out.append(reinterpret_cast<const char*>(p), n); }
    std::string& str() { return m_out; }
private:
    std::string m_out;
};

class Reader {
public:
    Reader(const unsigned char* p, size_t n) : m_p(p), m_n(n) {}
    bool u8(uint8_t& v) { if (!need(1)) return false; v = m_p[m_off++]; return true; }
    bool u32(uint32_t& v)
    {
        if (!need(4)) return false;
        v = 0;
        for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(m_p[m_off++]) << (8 * i);
        return true;
    }
    bool u64(uint64_t& v)
    {
        if (!need(8)) return false;
        v = 0;
        for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(m_p[m_off++]) << (8 * i);
        return true;
    }
    bool h256(uint256& h)
    {
        if (!need(32)) return false;
        std::memcpy(h.data(), m_p + m_off, 32);
        m_off += 32;
        return true;
    }
    bool bytes(unsigned char* out, size_t n)
    {
        if (!need(n)) return false;
        std::memcpy(out, m_p + m_off, n);
        m_off += n;
        return true;
    }
    size_t left() const { return m_n - m_off; }
private:
    bool need(size_t k) const { return m_n - m_off >= k; }
    const unsigned char* m_p;
    size_t m_n;
    size_t m_off{0};
};

inline uint256 checksum(const unsigned char* p, size_t n)
{
    return ::Hash(std::span<const unsigned char>(p, n));
}

inline void put_pos(Writer& w, const ChainPos& p)
{
    w.u32(p.height);
    w.h256(p.hash);
}
inline bool get_pos(Reader& r, std::optional<ChainPos>& out)
{
    ChainPos p;
    if (!r.u32(p.height) || !r.h256(p.hash)) return false;
    out = p;
    return true;
}
inline void put_outpoints(Writer& w, const std::vector<std::pair<uint256, uint32_t>>& ops)
{
    w.u32(static_cast<uint32_t>(ops.size()));
    for (const auto& [h, i] : ops) {
        w.h256(h);
        w.u32(i);
    }
}
/// At least one and at most `max` outpoints, all present.
inline bool get_outpoints(Reader& r, std::vector<std::pair<uint256, uint32_t>>& ops, uint32_t max)
{
    uint32_t n = 0;
    if (!r.u32(n) || n == 0 || n > max) return false;
    if (r.left() < static_cast<uint64_t>(n) * 36) return false;
    ops.resize(n);
    for (auto& [h, i] : ops)
        if (!r.h256(h) || !r.u32(i)) return false;
    return true;
}

/// fsync the directory holding `path`, so the rename that published the file
/// is on disk too. POSIX only; true elsewhere.
inline bool sync_parent_dir(const std::string& path)
{
#if defined(_WIN32)
    (void)path;
    return true;
#else
    std::string dir = std::filesystem::path(path).parent_path().string();
    if (dir.empty()) dir = ".";
    const int fd = ::open(dir.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    const bool ok = ::fsync(fd) == 0;
    ::close(fd);
    return ok;
#endif
}

} // namespace islock_file

/// The file bytes for `f` (layout above).
inline std::string encode_islock_file(const IslockFile& f)
{
    using namespace islock_file;
    Writer pw;
    pw.u64(static_cast<uint64_t>(f.saved_at));
    pw.u8(f.chainlock ? 1 : 0);
    if (f.chainlock) put_pos(pw, *f.chainlock);
    pw.u32(static_cast<uint32_t>(f.locks.size()));
    for (const auto& l : f.locks) {
        pw.h256(l.txid);
        const uint8_t flags = (l.mined ? 1 : 0) | (l.conflict ? 2 : 0) | (l.exclusion_only ? 4 : 0);
        pw.u8(flags);
        if (l.mined) put_pos(pw, *l.mined);
        if (l.conflict) put_pos(pw, *l.conflict);
        if (l.exclusion_only) {
            pw.u64(static_cast<uint64_t>(l.marked_at));
            put_outpoints(pw, l.claims);
        }
        pw.h256(l.cycle_hash);
        pw.bytes(l.sig.data(), l.sig.size());
        put_outpoints(pw, l.inputs);
    }
    const std::string& payload = pw.str();
    Writer w;
    w.bytes(kMagic.data(), kMagic.size());
    w.u32(kVersion);
    w.u64(payload.size());
    w.str() += payload;
    w.h256(checksum(reinterpret_cast<const unsigned char*>(payload.data()), payload.size()));
    return std::move(w.str());
}

/// Decode a lock file. nullopt, with `why` set, when any part of it does not
/// match the layout: the whole file is refused.
inline std::optional<IslockFile> decode_islock_file(std::span<const unsigned char> bytes,
                                                    std::string* why = nullptr)
{
    using namespace islock_file;
    auto refuse = [why](const char* w) -> std::optional<IslockFile> {
        if (why) *why = w;
        return std::nullopt;
    };
    if (bytes.size() > kMaxFileBytes) return refuse("larger than the bound");
    Reader hr(bytes.data(), bytes.size());
    std::array<unsigned char, 8> magic{};
    uint32_t version = 0;
    uint64_t len = 0;
    if (!hr.bytes(magic.data(), magic.size()) || !hr.u32(version) || !hr.u64(len))
        return refuse("truncated header");
    if (magic != kMagic) return refuse("not a lock file");
    if (version != kVersion) return refuse("unknown version");
    if (len > bytes.size() - kHeaderBytes || bytes.size() - kHeaderBytes - len != kSumBytes)
        return refuse("length does not match the file size");
    const unsigned char* payload = bytes.data() + kHeaderBytes;
    uint256 sum;
    std::memcpy(sum.data(), payload + len, 32);
    if (checksum(payload, len) != sum) return refuse("checksum mismatch");

    Reader r(payload, len);
    IslockFile f;
    uint64_t saved_at = 0;
    uint8_t has_cl = 0;
    if (!r.u64(saved_at)) return refuse("truncated save time");
    f.saved_at = static_cast<int64_t>(saved_at);
    if (f.saved_at < 0) return refuse("negative save time");
    if (!r.u8(has_cl) || has_cl > 1) return refuse("bad ChainLock flag");
    if (has_cl && !get_pos(r, f.chainlock)) return refuse("truncated ChainLock");
    uint32_t count = 0;
    if (!r.u32(count) || count > kMaxLocks) return refuse("bad lock count");
    std::set<uint256> seen;
    for (uint32_t k = 0; k < count; ++k) {
        IslockRecord l;
        uint8_t flags = 0;
        if (!r.h256(l.txid) || !r.u8(flags) || (flags & ~uint8_t{7}) != 0)
            return refuse("bad lock header");
        if ((flags & 1) && !get_pos(r, l.mined)) return refuse("truncated position");
        if ((flags & 2) && !get_pos(r, l.conflict)) return refuse("truncated position");
        if (flags & 4) {
            uint64_t at = 0;
            if (!r.u64(at)) return refuse("truncated mark time");
            l.exclusion_only = true;
            l.marked_at = static_cast<int64_t>(at);
            if (l.marked_at < 0) return refuse("negative mark time");
            if (!get_outpoints(r, l.claims, kMaxInputs)) return refuse("bad claims");
        }
        if (!r.h256(l.cycle_hash) || !r.bytes(l.sig.data(), l.sig.size()))
            return refuse("truncated lock");
        if (!get_outpoints(r, l.inputs, kMaxInputs)) return refuse("bad inputs");
        if (!seen.insert(l.txid).second) return refuse("a txid twice");
        f.locks.push_back(std::move(l));
    }
    if (r.left() != 0) return refuse("bytes after the last lock");
    return f;
}

/// Write `f` to `path`: a temp file beside it, fsync, rename over the file,
/// fsync the directory (core::durable_file::replace, then the directory).
inline bool save_islock_file(const std::string& path, const IslockFile& f)
{
    if (!core::durable_file::replace(path, encode_islock_file(f))) return false;
    return islock_file::sync_parent_dir(path);
}

/// What reading the lock file found.
struct IslockFileRead {
    bool                      missing{false};   // no file
    bool                      damaged{false};   // refused as a whole (`why`)
    bool                      stale{false};     // saved more than kMaxAgeSecs before `now`
    std::string               why;
    std::optional<IslockFile> file;
};

/// Read the lock file at `path` as of `now`: its size is checked before it
/// is read, then it is decoded, then its age is checked. A file saved "in
/// the future" (the clock went back) counts as just saved.
inline IslockFileRead read_islock_file(const std::string& path, int64_t now)
{
    IslockFileRead out;
    std::error_code ec;
    const auto status = std::filesystem::status(path, ec);
    if (ec || !std::filesystem::exists(status)) {
        out.missing = true;
        return out;
    }
    const auto size = std::filesystem::file_size(path, ec);
    if (ec) {
        out.damaged = true;
        out.why = "size unknown";
        return out;
    }
    if (size > islock_file::kMaxFileBytes) {
        out.damaged = true;
        out.why = "file larger than the bound, not read";
        return out;
    }
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        out.damaged = true;
        out.why = "cannot be opened";
        return out;
    }
    const std::vector<unsigned char> bytes((std::istreambuf_iterator<char>(in)),
                                           std::istreambuf_iterator<char>());
    if (in.bad()) {
        out.damaged = true;
        out.why = "read error";
        return out;
    }
    out.file = decode_islock_file(std::span<const unsigned char>(bytes.data(), bytes.size()),
                                  &out.why);
    if (!out.file) {
        out.damaged = true;
        return out;
    }
    if (now - out.file->saved_at > islock_file::kMaxAgeSecs) {
        out.stale = true;
        out.why = "saved " + std::to_string((now - out.file->saved_at) / 3600) + " h ago";
        out.file.reset();
    }
    return out;
}

/// Which saved locks a start reads back (the load rules above, except the
/// verification, which the maintainer runs on what this keeps).
struct IslockRestorePlan {
    std::vector<IslockRecord> keep;
    std::optional<uint32_t>   chainlock_height;   // the saved ChainLock, when on the active chain
    size_t confirmed{0};          // left: tx in a block at or below the ChainLock
    size_t conflicting{0};        // left: an input spent by another tx at or below it
    size_t chained{0};            // left: built on a conflicting lock
    size_t positions_cleared{0};  // positions naming a block the header chain does not hold there
    size_t over_budget{0};        // left: past the outpoint budget
};

/// The outpoints a saved lock claims when it is held, read back and verified
/// again with "signing quorum not held": an exclusion-only one its claims, a
/// verified one its inputs.
inline const std::vector<std::pair<uint256, uint32_t>>& islock_record_claims(const IslockRecord& l)
{
    return l.exclusion_only ? l.claims : l.inputs;
}
/// The outpoints a saved lock counts against the read-back budget: the ones
/// the file holds for it (an exclusion-only one its claims and its isdlock's
/// inputs, a verified one its inputs). The claims are among them, so the
/// holds stay within the budget, and so does the file.
inline size_t islock_record_outpoints(const IslockRecord& l)
{
    return l.exclusion_only ? l.claims.size() + l.inputs.size() : l.inputs.size();
}

/// Of `locks` (in file order: verified ones by adoption, then exclusion-only
/// ones by mark, oldest first), the ones a read-back takes within
/// `outpoint_budget` outpoints: the verified ones first, newest first, then
/// the exclusion-only ones the same way; a lock wider than what is left is
/// passed over. File order is kept among those taken. `over`: how many were
/// left out.
inline std::vector<IslockRecord> select_islock_budget(std::vector<IslockRecord> locks,
                                                      size_t outpoint_budget, size_t* over = nullptr)
{
    std::vector<bool> take(locks.size(), false);
    size_t left = outpoint_budget;
    for (const bool kept_kind : {false, true})
        for (size_t i = locks.size(); i-- > 0;) {
            if (locks[i].exclusion_only != kept_kind) continue;
            const size_t n = islock_record_outpoints(locks[i]);
            if (n > left) continue;
            take[i] = true;
            left -= n;
        }
    std::vector<IslockRecord> out;
    size_t dropped = 0;
    for (size_t i = 0; i < locks.size(); ++i) {
        if (take[i]) out.push_back(std::move(locks[i]));
        else ++dropped;
    }
    if (over) *over = dropped;
    return out;
}

inline IslockRestorePlan plan_islock_restore(
    std::vector<IslockRecord> locks, const std::optional<ChainPos>& chainlock,
    const std::function<std::optional<uint256>(uint32_t)>& active_hash_at, int64_t now,
    size_t outpoint_budget)
{
    IslockRestorePlan plan;
    auto on_chain = [&](const ChainPos& p) {
        if (!active_hash_at) return false;
        const auto h = active_hash_at(p.height);
        return h && *h == p.hash;
    };
    if (chainlock && on_chain(*chainlock)) plan.chainlock_height = chainlock->height;
    auto locked_below = [&](const std::optional<ChainPos>& p) {
        return p && plan.chainlock_height && p->height <= *plan.chainlock_height && on_chain(*p);
    };
    std::set<uint256> removed;   // conflicting ones and the locks built on them
    std::vector<IslockRecord> rest;
    for (auto& l : locks) {
        if (locked_below(l.mined)) {
            ++plan.confirmed;
            continue;
        }
        if (locked_below(l.conflict)) {
            ++plan.conflicting;
            removed.insert(l.txid);
            continue;
        }
        if (l.mined && !on_chain(*l.mined)) { l.mined.reset(); ++plan.positions_cleared; }
        if (l.conflict && !on_chain(*l.conflict)) { l.conflict.reset(); ++plan.positions_cleared; }
        if (l.exclusion_only) l.marked_at = std::min(l.marked_at, now);
        rest.push_back(std::move(l));
    }
    // The locks built on a removed one (an input spends its outputs), and the
    // ones built on those, in one pass over an index of the locks by the
    // file's txids their inputs spend (whatever the file order).
    std::set<uint256> txids(removed);
    for (const auto& l : rest) txids.insert(l.txid);
    std::map<uint256, std::vector<size_t>> built_on;   // a txid -> the locks spending it
    for (size_t i = 0; i < rest.size(); ++i)
        for (const auto& in : rest[i].inputs)
            if (txids.count(in.first)) built_on[in.first].push_back(i);
    std::vector<bool> chained(rest.size(), false);
    std::vector<uint256> todo(removed.begin(), removed.end());
    while (!todo.empty()) {
        const uint256 t = todo.back();
        todo.pop_back();
        const auto d = built_on.find(t);
        if (d == built_on.end()) continue;
        for (const size_t i : d->second) {
            if (chained[i]) continue;
            chained[i] = true;
            ++plan.chained;
            todo.push_back(rest[i].txid);
        }
    }
    std::vector<IslockRecord> kept;
    kept.reserve(rest.size() - plan.chained);
    for (size_t i = 0; i < rest.size(); ++i)
        if (!chained[i]) kept.push_back(std::move(rest[i]));
    plan.keep = select_islock_budget(std::move(kept), outpoint_budget, &plan.over_budget);
    return plan;
}

/// Writes the lock file: on every on_tick call (main_dash calls it every
/// ISLOCK_SAVE_SEC, from a steady timer, so a wall-clock step changes
/// nothing) and at shutdown, and only while `writable()` holds (a start that
/// read locks back does not overwrite the file before they are verified
/// again, or before a verified ChainLock came:
/// CoinStateMaintainer::islock_file_writable). `snapshot()` gives the
/// content; the save time (wall clock, for the age bound) is set here.
class IslockFileSaver {
public:
    using SnapshotFn = std::function<IslockFile()>;
    using WritableFn = std::function<bool()>;
    IslockFileSaver(std::string path, SnapshotFn snapshot, WritableFn writable)
        : m_path(std::move(path)), m_snapshot(std::move(snapshot)),
          m_writable(std::move(writable)) {}

    /// The periodic write. True when written.
    bool on_tick(int64_t now) { return write(now); }
    /// The write at shutdown. True when written.
    bool on_shutdown(int64_t now) { return write(now); }

    uint64_t writes()       const { return m_writes; }
    uint64_t failures()     const { return m_failures; }
    uint64_t held_back()    const { return m_held_back; }   // not writable yet
    size_t   last_count()   const { return m_last_count; }  // locks in the last write
    const std::string& path() const { return m_path; }

private:
    bool write(int64_t now)
    {
        if (m_writable && !m_writable()) {
            ++m_held_back;
            return false;
        }
        IslockFile f = m_snapshot ? m_snapshot() : IslockFile{};
        f.saved_at = now;
        if (!save_islock_file(m_path, f)) {
            ++m_failures;
            return false;
        }
        m_last_count = f.locks.size();
        ++m_writes;
        return true;
    }

    std::string m_path;
    SnapshotFn  m_snapshot;
    WritableFn  m_writable;
    size_t      m_last_count{0};
    uint64_t    m_writes{0};
    uint64_t    m_failures{0};
    uint64_t    m_held_back{0};
};

} // namespace dash::coin
