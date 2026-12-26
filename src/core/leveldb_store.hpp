#pragma once

#include <chrono>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>
#include <cstdint>
#include <leveldb/db.h>
#include <leveldb/options.h>
#include <leveldb/write_batch.h>
#include <core/uint256.hpp>

namespace core {

/**
 * Configuration options for LevelDB
 */
struct LevelDBOptions {
    size_t write_buffer_size = 4 * 1024 * 1024;  // 4MB
    int max_open_files = 1000;
    size_t block_size = 4 * 1024;  // 4KB
    size_t block_cache_size = 8 * 1024 * 1024;  // 8MB
    int bloom_filter_bits = 10;
    bool use_compression = true;
    bool sync_writes = false;
    bool verify_checksums = true;
    bool paranoid_checks = false;
    /// LevelDB's table file size (its default, 2 MB). Bitcoin Core's chainstate
    /// uses 32 MB: fewer files for the same data, so a table cache of a few
    /// hundred covers a set of several GB.
    size_t max_file_size = 2 * 1024 * 1024;
    /// Read table files through mmap (LevelDB's default on 64-bit, up to 1000
    /// files). Every page read stays in the process's RSS (RssFile) while its
    /// table is open: the DOGE full UTXO set's DB was 809 MB of a 2.5 GB RSS.
    /// false: pread into LevelDB's buffers (the block cache bounds what stays
    /// resident; the OS page cache keeps the rest, outside the process).
    bool mmap_reads = true;
};

/**
 * LevelDB-based key-value store
 */
class LevelDBStore
{
private:
    std::string m_db_path;
    LevelDBOptions m_options;
    std::unique_ptr<leveldb::DB> m_db;
    // The bloom filter policy and the block cache the open DB uses. leveldb::Options
    // only points at them and LevelDB never frees them, so the store owns them and
    // frees them in close(), after the DB that uses them.
    std::unique_ptr<const leveldb::FilterPolicy> m_filter_policy;
    std::unique_ptr<leveldb::Cache> m_block_cache;
    std::string m_registered;   // the path this store holds in the process's registry
    bool m_lock_held{false};
    /// The open DB's live snapshots, shared with each Snapshot's release:
    /// close() releases them and detaches the DB, so a Snapshot dropped
    /// after close() (or after the store is destroyed) touches no DB.
    struct SnapshotRegistry;
    std::shared_ptr<SnapshotRegistry> m_snapshots;

public:
    class BatchWriter {
    private:
        LevelDBStore* m_store;
        std::unique_ptr<leveldb::WriteBatch> m_batch;

    public:
        BatchWriter(LevelDBStore* store);
        ~BatchWriter();
        
        void put(const std::string& key, const std::vector<uint8_t>& value);
        void remove(const std::string& key);
        bool commit();
        bool commit_sync();  // force fsync regardless of store options
    };

    LevelDBStore(const std::string& db_path, const LevelDBOptions& options);
    ~LevelDBStore();
    
    LevelDBStore(const LevelDBStore&) = delete;
    LevelDBStore& operator=(const LevelDBStore&) = delete;

    /// Opens the DB. Fails, touching nothing, when another open holds it:
    /// another process (its LOCK), or another LevelDBStore in this process
    /// (a process-wide registry, checked before LevelDB: LevelDB's own refusal
    /// closes a descriptor of LOCK, which drops this process's fcntl lock on
    /// it). lock_held() then says so.
    bool open();
    /// open(), and while another open holds the DB, again until `attempts`
    /// in all, `wait` apart (a restart that overlaps the process it replaces).
    bool open_waiting(int attempts, std::chrono::milliseconds wait);
    void close();
    bool is_open() const { return m_db != nullptr; }
    /// The last open() failed because another open holds the DB.
    bool lock_held() const { return m_lock_held; }
    /// The block cache / filter policy the store holds for its DB (null when
    /// closed, or when the options ask for none).
    const leveldb::Cache* block_cache() const { return m_block_cache.get(); }
    const leveldb::FilterPolicy* filter_policy() const { return m_filter_policy.get(); }
    /// What an operator does about a held DB.
    static const char* held_advice()
    {
        return "stop the other c2pool using this --data-dir, or give this one its own --data-dir";
    }

    bool put(const std::string& key, const std::vector<uint8_t>& value);
    bool get(const std::string& key, std::vector<uint8_t>& value);
    /// get(), telling an absent key from a read error: false only on an error;
    /// `found` says whether the key exists (`value` is empty when it does not).
    bool lookup(const std::string& key, std::vector<uint8_t>& value, bool& found);
    bool remove(const std::string& key);
    bool exists(const std::string& key);

    size_t count();
    std::vector<std::string> list_keys(const std::string& prefix = "", size_t limit = 1000);

    /// Ordered scan over every (key, value) pair whose key starts with
    /// `prefix`, in LevelDB's byte-lexicographic key order. The callback
    /// returns false to stop early (that is NOT an error). Returns false only
    /// when the store is closed or the iterator reports a corruption/IO error
    /// — callers doing consensus-bearing folds over the scan (e.g. the DASH
    /// replay UTXO hash_serialized_2 gate) must treat a false return as
    /// fail-closed, never as "empty".
    ///
    /// Unlike list_keys() this streams values and has no result cap, so it is
    /// the seam for multi-million-row scans that must not materialize the key
    /// set in memory.
    bool for_each_prefix(const std::string& prefix,
                         const std::function<bool(const std::string& key,
                                                  const std::vector<uint8_t>& value)>& fn);

    /// A read view of the whole store at one instant (a LevelDB snapshot): a
    /// scan through it sees no write committed after it was taken. Released
    /// when the last copy is dropped, or by close(), whichever comes first: a
    /// copy may outlive the store, and a scan through a snapshot of an
    /// earlier open fails. Null when the store is closed.
    using Snapshot = std::shared_ptr<const leveldb::Snapshot>;
    Snapshot snapshot();

    /// for_each_prefix over `at`, without copying: the callback gets the key
    /// and value bytes in place, valid only during the call. The pass does
    /// not fill the block cache (a full-prefix scan must not evict the
    /// working set). Same return contract as for_each_prefix.
    /// `from`: the key to begin at, that key included, for a scan that goes on
    /// where it stopped. False if it is not under `prefix`: such a scan would
    /// end at once and look complete.
    bool for_each_prefix_at(const Snapshot& at, const std::string& prefix,
                            const std::function<bool(std::string_view key,
                                                     std::string_view value)>& fn,
                            const std::string& from = {});

    void compact();

    BatchWriter create_batch();
};

/**
 * Share metadata for indexing and chain traversal
 * Used for both mining_shares (from miners) and p2p_shares (from nodes)
 */
struct ShareMetadata {
    uint256 prev_hash = uint256::ZERO;
    uint64_t height = 0;
    uint64_t timestamp = 0;
    uint256 work = uint256::ZERO;
    uint256 target = uint256::ZERO;
    bool is_orphan = false;
    bool is_verified = false;
    uint256 pow_hash;  // scrypt hash, cached for restart block scan (backward-compatible)
};

/**
 * Chain metadata for database state tracking
 */
struct ChainMetadata {
    uint32_t version = 1;
    uint64_t total_shares = 0;  // Total share count (mining_shares + p2p_shares)
    uint64_t max_height = 0;
    uint256 best_hash = uint256::ZERO;
    uint64_t created_timestamp = 0;
    uint64_t last_updated_timestamp = 0;
};

/// The status of a leveldb::DB::Open of `db_path` says another open holds
/// the DB's LOCK (every platform's wording; see leveldb_store.cpp).
bool leveldb_status_lock_held(const leveldb::Status& status, const std::string& db_path);

/**
 * Specialized LevelDB store for sharechain data with optimized indexing
 *
 * Keys: `share:<hash>` (the share's bytes), `index:<hash>` (its metadata:
 * parent, absheight, ...), and the height index over absheights:
 *   `height:<16-digit h>` = ONE 32-byte hash (the primary): exactly the
 *                           format every earlier binary writes and reads;
 *   `hsib:<16-digit h><hash>` = every OTHER stored share of absheight h.
 * Storing a share adds it to its height (as the primary when it is the
 * first); removing one removes only it, a removed primary being replaced by
 * a sibling. Before, a height held one hash, the last written, and removing
 * any share of the height deleted the key: every pruned fork share took the
 * main-chain share of its height out of the index.
 *
 * Writers: store_share / store_shares_batch / remove_share /
 * remove_shares_batch read-modify-write the height index, so no two of them
 * may run at once on one store (the nodes serialize them under their
 * exclusive tracker lock, or run them before / after the node runs).
 */
class SharechainLevelDBStore
{
private:
    std::string m_base_path;
    std::string m_network_name;
    std::string m_db_path;
    LevelDBOptions m_options;
    std::unique_ptr<LevelDBStore> m_store;
    ChainMetadata m_metadata;

    // Key generation helpers
    std::string make_share_key(const uint256& hash) const;
    std::string make_index_key(const uint256& hash) const;
    std::string make_height_key(uint64_t height) const;

    // Metadata management
    void load_metadata();
    void save_metadata();

    /// Rebuild every `height:` and `hsib:` key from the `index:` records (and
    /// drop index records whose share data is gone). Run at open() unless the
    /// store was last closed cleanly by a binary that keeps the full index
    /// (kCleanClose).
    void rebuild_height_index(const char* why);


public:
    /// The "dirty" value close() writes. Earlier binaries write 0 and treat
    /// only 1 (set while open) as dirty; any value but this one at open()
    /// means an earlier binary (or a crash) wrote the height index last, and
    /// it is rebuilt.
    static constexpr uint8_t kCleanClose = 2;

    SharechainLevelDBStore(const std::string& base_path, const std::string& network_name);
    ~SharechainLevelDBStore();

    SharechainLevelDBStore(const SharechainLevelDBStore&) = delete;
    SharechainLevelDBStore& operator=(const SharechainLevelDBStore&) = delete;

    bool open();
    /// See LevelDBStore::open_waiting / lock_held.
    bool open_waiting(int attempts, std::chrono::milliseconds wait);
    bool lock_held() const { return m_store && m_store->lock_held(); }
    const std::string& db_path() const { return m_db_path; }
    void close();

    // Share operations
    bool store_share(const uint256& hash, const std::vector<uint8_t>& serialized_share, const ShareMetadata& metadata);

    /// Store multiple shares in one atomic WriteBatch. Crash-safe.
    struct BatchShareEntry {
        uint256 hash;
        std::vector<uint8_t> serialized_share;
        ShareMetadata metadata;
    };
    bool store_shares_batch(const std::vector<BatchShareEntry>& entries);

    // Forward-compatible overload for SharechainStorage::ShareBatchEntry
    template <typename T>
    bool store_shares_batch(const std::vector<T>& entries) {
        std::vector<BatchShareEntry> converted;
        converted.reserve(entries.size());
        for (auto& e : entries) {
            BatchShareEntry b;
            b.hash = e.hash;
            b.serialized_share = e.serialized_data;
            b.metadata.prev_hash = e.prev_hash;
            b.metadata.height = e.height;
            b.metadata.timestamp = e.timestamp;
            b.metadata.work = e.work;
            b.metadata.target = e.target;
            converted.push_back(std::move(b));
        }
        return store_shares_batch(converted);
    }

    bool load_share(const uint256& hash, std::vector<uint8_t>& serialized_share, ShareMetadata& metadata);
    bool has_share(const uint256& hash);
    bool remove_share(const uint256& hash);

    /// Batch-remove multiple shares in a single WriteBatch (much faster than per-share remove).
    bool remove_shares_batch(const std::vector<uint256>& hashes);

    /// Batch-update the is_verified flag for multiple shares without rewriting share data.
    bool mark_shares_verified(const std::vector<uint256>& hashes);
    /// Clears the verified flag of these shares in one synced batch (each
    /// share and its cached pow_hash are kept): they are verified again after
    /// a load. Reads the index records themselves, so a record whose share
    /// data is gone is cleared too. False when the store is closed or the
    /// commit fails.
    bool mark_shares_unverified(const std::vector<uint256>& hashes);

    /// Batch-update is_verified + pow_hash for multiple shares.
    bool mark_shares_verified_with_pow(const std::vector<std::pair<uint256, uint256>>& hash_pow_pairs);

    // Chain traversal
    std::vector<uint256> get_chain_hashes(const uint256& start_hash, uint64_t max_count, bool forward = true);
    /// Every stored share of each absheight in [start, end], in absheight
    /// order (a height's `height:` share first, then its `hsib:` shares).
    std::vector<uint256> get_shares_by_height_range(uint64_t start_height, uint64_t end_height);

    /// One stored share as its own `index:` record describes it.
    struct IndexEntry {
        uint256 hash;
        uint64_t height = 0;      // the share's absheight
        bool is_verified = false;
    };
    /// Every stored share, read from the `index:` records themselves (never
    /// from the `height:` index), sorted by (height, hash): parents before
    /// children. False when the store is closed or the scan fails.
    bool scan_share_index(std::vector<IndexEntry>& out);

    // Statistics
    uint64_t get_share_count();
    uint256 get_best_hash();
    uint64_t get_best_height();
    std::string get_base_path() const { return m_base_path; }

    // Maintenance
    void compact();
};

} // namespace core
