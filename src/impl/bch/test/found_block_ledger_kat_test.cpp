// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// c2pool-bch found-block ledger (impl/bch/found_block_ledger.hpp): kept across
// restarts in found_blocks_db, and restorable from another node with
// --import-found-blocks. Display only.
//
// c2pool-bch held its ledger in memory only (every restart emptied
// /recent_blocks) and had no import. These KATs pin c2pool-btc's two wirings,
// ported:
//
//   * a row survives a restart: a fresh MiningInterface on the same LevelDB
//     gets back every persisted field of a row recorded the way the BCH
//     won-block reporter records one, of a fully enriched row and of an
//     imported row;
//   * --import-found-blocks: the value never swallows the next option, a
//     comma list and a repeated flag work, and a missing value or file, an
//     option as the value, a directory and a second file without its own
//     flag are refused before the node starts;
//   * the import runs against the REAL embedded BCH header chain type
//     (bch::coin::HeaderChain, in memory, rooted at the cold-start anchor
//     with headers mined here): a hash on its best chain is imported under
//     the BCH label with the header's height and time; a hash it does not
//     hold is not_on_chain, below_header_chain under the root;
//   * main_bch.cpp and pool_entrypoint.hpp use these (source-structural guard).
//
// Rides the allowlisted bch_embedded_block_broadcast_test executable (its
// main() calls run_found_block_ledger_checks()).
// ---------------------------------------------------------------------------

#include <cstdint>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#include <unistd.h>

#include <nlohmann/json.hpp>

#include <core/found_block_import.hpp>
#include <core/uint256.hpp>
#include <core/web_server.hpp>
#include <impl/bch/coin/bchn_anchor_record.hpp>
#include <impl/bch/coin/header_chain.hpp>
#include <impl/bch/found_block_ledger.hpp>

#include "synthetic_chain.hpp"

#ifndef BCH_POOL_ENTRYPOINT_SRC
#error "BCH_POOL_ENTRYPOINT_SRC must be defined (path of impl/bch/pool_entrypoint.hpp)"
#endif
#ifndef BCH_MAIN_BCH_SRC
#error "BCH_MAIN_BCH_SRC must be defined (path of src/c2pool/main_bch.cpp)"
#endif
#ifndef BCH_FOUND_BLOCK_LEDGER_SRC
#error "BCH_FOUND_BLOCK_LEDGER_SRC must be defined (path of impl/bch/found_block_ledger.hpp)"
#endif

namespace {

int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::cerr << "FAIL: " #cond " @ found_block_ledger_kat_test.cpp:" << __LINE__ << "\n"; \
    ++failures; } } while (0)

namespace fs = std::filesystem;
namespace fbl = bch::found_block_ledger;
namespace fbi = core::found_block_import;
using core::MiningInterface;
using FoundBlock = core::MiningInterface::FoundBlock;
using Rec = bch::coin::BchnAnchorRecord;

const uint256 kAnchor = uint256S(std::string(Rec::hash));

fs::path fresh_dir(const std::string& name)
{
    const auto dir = fs::temp_directory_path()
        / (name + "_" + std::to_string(static_cast<long long>(::getpid())));
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir);
    return dir;
}

std::string write_file(const fs::path& path, const std::string& text)
{
    std::ofstream(path) << text;
    return path.string();
}

/// A BCH node's MiningInterface, as pool_entrypoint stands it up.
std::unique_ptr<MiningInterface> bch_mi()
{
    auto mi = std::make_unique<MiningInterface>(false, nullptr,
                                                c2pool::address::Blockchain::BITCOIN);
    mi->set_coin_label("BCH");
    return mi;
}

/// A header chain rooted at the cold-start anchor with `n` headers mined on
/// it, the last one ten minutes ago so the chain counts as synced. Returns
/// their hashes, index i = height Rec::height + 1 + i.
std::vector<uint256> mine(bch::coin::HeaderChain& chain, uint32_t n)
{
    const uint32_t now = static_cast<uint32_t>(std::time(nullptr));
    const auto blocks = bch::test::synth_chain(chain.params(), Rec::height, kAnchor, Rec::time,
                                               n, 600, /*salt=*/71, now - n * 600);
    CHECK(chain.add_headers(bch::test::headers_of(blocks)) == static_cast<int>(n));
    std::vector<uint256> out;
    for (const auto& b : blocks)
        out.push_back(b.hash);
    return out;
}

/// Every field a stored row carries (c2pool/storage/found_block_record_map.hpp).
void check_same_stored_fields(const FoundBlock& want, const FoundBlock& got)
{
    CHECK(got.height == want.height);
    CHECK(got.hash == want.hash);
    CHECK(got.ts == want.ts);
    CHECK(got.status == want.status);
    CHECK(got.check_count == want.check_count);
    CHECK(got.chain == want.chain);
    CHECK(got.confirmations == want.confirmations);
    CHECK(got.miner == want.miner);
    CHECK(got.share_hash == want.share_hash);
    CHECK(got.network_difficulty == want.network_difficulty);
    CHECK(got.share_difficulty == want.share_difficulty);
    CHECK(got.pool_hashrate == want.pool_hashrate);
    CHECK(got.subsidy == want.subsidy);
    CHECK(got.authorship == want.authorship);
    CHECK(got.parent_hash == want.parent_hash);
    CHECK(got.parent_height == want.parent_height);
    CHECK(got.coinbase_txid == want.coinbase_txid);
    CHECK(got.tx_count == want.tx_count);
    CHECK(got.aux_difficulty_known == want.aux_difficulty_known);
    CHECK(got.imported == want.imported);
    CHECK(got.imported_effort == want.imported_effort);
    CHECK(got.imported_coverage == want.imported_coverage);
    CHECK(got.imported_prev_hash == want.imported_prev_hash);
}

std::optional<FoundBlock> row(const MiningInterface& mi, const std::string& hash)
{
    for (const auto& b : mi.get_found_blocks())
        if (b.hash == hash) return b;
    return std::nullopt;
}

// Comments -> spaces (offsets kept); string and char literals left intact.
std::string strip_comments(const std::string& s)
{
    std::string out = s;
    enum { kCode, kLine, kBlock, kStr, kChr } st = kCode;
    for (size_t i = 0; i < out.size(); ++i) {
        const char c = out[i];
        const char n = (i + 1 < out.size()) ? out[i + 1] : '\0';
        switch (st) {
        case kCode:
            if (c == '/' && n == '/') { st = kLine; out[i] = ' '; }
            else if (c == '/' && n == '*') { st = kBlock; out[i] = ' '; }
            else if (c == '"') st = kStr;
            else if (c == '\'') st = kChr;
            break;
        case kLine:
            if (c == '\n') st = kCode; else out[i] = ' ';
            break;
        case kBlock:
            if (c == '*' && n == '/') { out[i] = ' '; out[i + 1] = ' '; ++i; st = kCode; }
            else if (c != '\n') out[i] = ' ';
            break;
        case kStr:
            if (c == '\\') ++i;
            else if (c == '"') st = kCode;
            break;
        case kChr:
            if (c == '\\') ++i;
            else if (c == '\'') st = kCode;
            break;
        }
    }
    return out;
}

std::string code_of(const char* path)
{
    std::ifstream in(path);
    CHECK(in.good());
    std::stringstream ss;
    ss << in.rdbuf();
    return strip_comments(ss.str());
}

// ── found_blocks_db: a row survives a restart ──────────────────────────────
// The ledger is written to the LevelDB as rows are recorded, verified and
// imported; a fresh MiningInterface on the same path (the node restarted)
// gets every stored field of every row back, the rows marked as history.
void RowsSurviveARestart()
{
    const auto dir = fresh_dir("bch_fbl_restart");
    const std::string db = fbl::db_path(dir / "bitcoincash").string();
    CHECK(db == (dir / "bitcoincash" / "found_blocks_db").string());

    bch::coin::HeaderChain chain(bch::test::minable_params(Rec::height, kAnchor, Rec::time,
                                                           Rec::mediantime));
    CHECK(chain.init());
    const auto headers = mine(chain, 12);
    if (headers.size() != 12)
        return;

    // A: the way the won-block reporter records a block, then the confirm
    // lane's verdict.
    const std::string a = "000000000000000001a3d4c2b1e0f9e8d7c6b5a4938271605f4e3d2c1b0a9988";
    // B: every input a row can carry.
    const std::string b = "00000000000000000158c1d2e3f405162738495a6b7c8d9eafb0c1d2e3f40516";
    // C: imported from another node, against the header chain.
    const std::string c = headers[3].GetHex();
    std::vector<FoundBlock> before;
    {
        auto mi = bch_mi();
        CHECK(fbl::enable_persistence(*mi, db));
        CHECK(mi->get_found_blocks().empty());
        mi->set_block_verify_fn([](const std::string&) { return 7; });

        mi->record_found_block(980400, uint256S(a), 1796000000, fbl::kChainLabel, "", a,
                               1.1e12, 0.0, 0.0, 0);
        CHECK(mi->run_block_verification_now(a) == 7);

        mi->record_found_block(980450, uint256S(b), 1796030000, fbl::kChainLabel,
                               "bitcoincash:qr95sy3j9xwd2ap32xkykttr4cvcu7as4y0qverfuy", b,
                               1.2e12, 2.5e9, 7.5e15, 312500000,
                               MiningInterface::BlockAuthorship::this_node);

        const auto rep = mi->import_found_blocks(fbi::parse(c + "\n").rows,
                                                 fbl::import_source(&chain));
        CHECK(rep.imported == 1u);

        before = mi->get_found_blocks();
        CHECK(before.size() == 3u);
    }   // the node stops: its callbacks, and the LevelDB, go

    auto restarted = bch_mi();
    CHECK(fbl::enable_persistence(*restarted, db));
    CHECK(restarted->get_found_blocks().size() == 3u);
    for (const auto& want : before) {
        const auto got = row(*restarted, want.hash);
        CHECK(got.has_value());   // no row is lost across the restart
        if (!got)
            continue;
        check_same_stored_fields(want, *got);
        CHECK(got->from_history);
    }
    const auto ra = row(*restarted, a);
    CHECK(ra && ra->chain == "BCH");
    CHECK(ra && ra->status == MiningInterface::BlockStatus::confirmed);
    CHECK(ra && ra->confirmations == 7u);
    const auto rc = row(*restarted, c);
    CHECK(rc && rc->imported);
    CHECK(rc && rc->height == Rec::height + 4);

    // Served as BCH rows of /recent_blocks.
    const auto rows = restarted->rest_recent_blocks();
    CHECK(rows.size() == 3u);
    for (const auto& r : rows)
        CHECK(r["chain"].get<std::string>() == "BCH");

    restarted.reset();
    std::error_code ec;
    fs::remove_all(dir, ec);
}

// ── --import-found-blocks: the argv pass before the parse loop ─────────────
void ImportFlagIsParsedWithoutSwallowingTheNextOption()
{
    const auto dir = fresh_dir("bch_fbl_flag");
    const std::string a = write_file(dir / "a.json", "[]");
    const std::string b = write_file(dir / "b.txt", "# hashes\n");
    const std::string canon_a = fs::weakly_canonical(a).string();
    const std::string canon_b = fs::weakly_canonical(b).string();
    auto take = [](std::vector<std::string> args) {
        std::vector<const char*> argv;
        for (const auto& s : args) argv.push_back(s.c_str());
        return fbl::take_import_flags(static_cast<int>(argv.size()), argv.data());
    };
    // The arguments the parse loop still sees (main_bch skips is_value).
    auto rest = [](const std::vector<std::string>& args, const fbl::ImportFlags& f) {
        std::vector<std::string> out;
        for (int i = 1; i < static_cast<int>(args.size()); ++i)
            if (!f.is_value(i)) out.push_back(args[static_cast<size_t>(i)]);
        return out;
    };
    auto has = [](const std::string& s, const char* what) {
        return s.find(what) != std::string::npos;
    };

    {   // One file, then an option: the option is still an option.
        const std::vector<std::string> args = {"c2pool-bch", "--import-found-blocks", a, "--testnet"};
        const auto f = take(args);
        CHECK(f.error.empty());
        CHECK(f.paths == std::vector<std::string>({canon_a}));
        CHECK(rest(args, f) == std::vector<std::string>({"--import-found-blocks", "--testnet"}));
    }
    {   // A comma list.
        const std::vector<std::string> args = {"c2pool-bch", "--import-found-blocks", a + " ," + b + ",",
                                               "--http", "8085"};
        const auto f = take(args);
        CHECK(f.error.empty());
        CHECK(f.paths == std::vector<std::string>({canon_a, canon_b}));
        CHECK(rest(args, f) == std::vector<std::string>({"--import-found-blocks", "--http", "8085"}));
    }
    {   // The flag twice, in order.
        const std::vector<std::string> args = {"c2pool-bch", "--import-found-blocks", b,
                                               "--import-found-blocks", a};
        const auto f = take(args);
        CHECK(f.error.empty());
        CHECK(f.paths == std::vector<std::string>({canon_b, canon_a}));
    }
    {   // No flag: nothing taken.
        const auto f = take({"c2pool-bch", "--testnet", a});
        CHECK(f.error.empty());
        CHECK(f.paths.empty());
        CHECK(!f.is_value(2));
    }

    // Refused before the node starts.
    CHECK(has(take({"c2pool-bch", "--import-found-blocks"}).error, "needs a FILE"));
    CHECK(has(take({"c2pool-bch", "--import-found-blocks", "--testnet"}).error, "needs a FILE"));
    CHECK(has(take({"c2pool-bch", "--import-found-blocks", (dir / "none.json").string()}).error,
              "no such file"));
    CHECK(has(take({"c2pool-bch", "--import-found-blocks", a + "," + (dir / "none.json").string()}).error,
              "no such file"));   // every file of a comma list is checked
    CHECK(has(take({"c2pool-bch", "--import-found-blocks", dir.string()}).error, "not a regular file"));
    CHECK(has(take({"c2pool-bch", "--import-found-blocks", " , "}).error, "no file named"));
    CHECK(has(take({"c2pool-bch", "--import-found-blocks", a, b}).error,
              "its own --import-found-blocks"));   // a second file without its own flag

    std::error_code ec;
    fs::remove_all(dir, ec);
}

// ── The import, against the embedded BCH header chain ──────────────────────
// Only a hash the node's own BCH header chain holds on its best chain gets
// in, under the BCH label, with the header's height and time; anything else
// is refused and counted by reason.
void ImportTakesOnlyBlocksOfTheBchHeaderChain()
{
    bch::coin::HeaderChain chain(bch::test::minable_params(Rec::height, kAnchor, Rec::time,
                                                           Rec::mediantime));
    CHECK(chain.init());
    const auto headers = mine(chain, 12);
    if (headers.size() != 12)
        return;
    CHECK(chain.height() == Rec::height + 12);
    CHECK(chain.is_synced());
    CHECK(chain.lowest_height() == Rec::height);   // rooted at the anchor

    const auto dir = fresh_dir("bch_fbl_import");
    const std::string on_chain = headers[4].GetHex();   // root + 5
    const std::string phantom =
        "00000000000000000158c1d2e3f405162738495a6b7c8d9eafb0c1d2e3f40516";
    const std::string old_block =
        "000000000000000001f0e1d2c3b4a5968778695a4b3c2d1e0f1e2d3c4b5a6978";
    const std::string list = write_file(dir / "blocks.txt",
        "# BCH blocks of the pool\n" + on_chain + "\n" + phantom + "\n");
    const std::string json = write_file(dir / "blocks.json",
        nlohmann::json::array({
            {{"hash", headers[6].GetHex()}, {"height", 999}, {"chain", "BCH"}, {"ts", 1}},
            {{"hash", headers[7].GetHex()}, {"height", Rec::height + 8}, {"chain", "LTC"}},
            {{"hash", old_block}, {"height", Rec::height - 100}, {"chain", "BCH"}},
        }).dump());

    auto mi = bch_mi();
    std::optional<fbi::Report> done;
    fbl::start_import(*mi, {list, json}, &chain,
                      [&done](const fbi::Report& r) { done = r; });
    CHECK(done.has_value());   // a synced chain judges every row in the first pass
    if (!done)
        return;
    CHECK(done->imported == 2u);
    CHECK(done->imported_by_chain.count("BCH") && done->imported_by_chain.at("BCH") == 2u);
    CHECK(done->rejected_by_chain["BCH"][fbi::kNotOnChain] == 1u);
    CHECK(done->rejected_by_chain["BCH"][fbi::kBelowHeaderChain] == 1u);
    CHECK(done->rejected_by_chain["LTC"][fbi::kOtherChain] == 1u);
    CHECK(done->height_corrected == 1u);
    CHECK(done->deferred.empty());

    const auto got = row(*mi, on_chain);
    CHECK(got && got->chain == "BCH");
    CHECK(got && got->height == Rec::height + 5);
    CHECK(got && got->ts == chain.get_header(headers[4])->header.m_timestamp);
    CHECK(got && got->imported);
    CHECK(got && got->status == MiningInterface::BlockStatus::confirmed);   // 8 deep
    const auto repaired = row(*mi, headers[6].GetHex());
    CHECK(repaired && repaired->height == Rec::height + 7);   // the header's height, not the file's
    CHECK(!row(*mi, phantom).has_value());                     // not held by the BCH header chain
    CHECK(!row(*mi, old_block).has_value());                   // below the chain's root
    CHECK(!row(*mi, headers[7].GetHex()).has_value());         // another chain's row

    std::error_code ec;
    fs::remove_all(dir, ec);
}

// ── main_bch.cpp and pool_entrypoint.hpp use the above ─────────────────────
void MainBchWiresPersistenceAndImport()
{
    const auto main_src = code_of(BCH_MAIN_BCH_SRC);
    const auto ep = code_of(BCH_POOL_ENTRYPOINT_SRC);
    const auto npos = std::string::npos;

    // The argv pass runs before the parse loop, whose values it skips; the
    // paths reach the pool run.
    const auto take = main_src.find("bch::found_block_ledger::take_import_flags(argc, argv)");
    const auto loop = main_src.find("import_found_blocks.is_value(i)");
    CHECK(take != npos && loop != npos && take < loop);
    CHECK(main_src.find("std::strcmp(argv[i], \"--import-found-blocks\") == 0") != npos);
    auto call_has = [](const std::string& src, const char* call, const char* arg) {
        const auto at = src.find(call);
        if (at == std::string::npos)
            return false;
        const auto arg_at = src.find(arg, at);
        return arg_at != std::string::npos && arg_at < src.find(';', at);
    };
    CHECK(call_has(main_src, "return run_pool(", "import_found_blocks.paths"));
    CHECK(call_has(main_src, "bch::standup_pool_run(", "import_found_blocks"));

    // The won-block reporter records under the label the import validates.
    const auto reporter = ep.find("work_source->set_on_found_block_fn(");
    const auto recorded = ep.find("mi->record_found_block(", reporter);
    CHECK(reporter != npos && recorded != npos);
    if (recorded != npos)
        CHECK(ep.find("bch::found_block_ledger::kChainLabel", recorded) < ep.find(';', recorded));

    // Persistence beside this network's embedded_headers, after the stat log
    // and the verify fn; then the pending rows re-verified, then the import.
    const auto verify = ep.find("mi->set_block_verify_fn(");
    const auto stat_log = ep.find("mi->load_stat_log();");
    const auto path = ep.find("bch::found_block_ledger::db_path(chain_state_dir)");
    const auto persist = ep.find("bch::found_block_ledger::enable_persistence(*mi, fblk_db_path)");
    const auto reverify = ep.find("mi->reverify_pending_found_blocks();");
    const auto import = ep.find(
        "bch::found_block_ledger::start_import(*mi, import_found_blocks, &daemon.chain())");
    CHECK(verify != npos && stat_log != npos && path != npos);
    CHECK(persist != npos);   // found-block persistence is wired
    CHECK(reverify != npos);
    CHECK(import != npos);    // --import-found-blocks is run
    CHECK(verify < persist);
    CHECK(stat_log < persist);
    CHECK(path < persist);
    CHECK(persist < reverify);
    CHECK(reverify < import);
    // chain_state_dir is the directory that holds embedded_headers.
    const auto state_dir = ep.find("const std::string chain_state_dir = (core::filesystem::config_path()");
    CHECK(state_dir != npos);
    CHECK(call_has(ep, "coin::EmbeddedDaemon<Config> daemon(", "chain_state_dir"));

    // enable_persistence restores the rows, then seeds the network-difficulty
    // history from them.
    const auto ledger = code_of(BCH_FOUND_BLOCK_LEDGER_SRC);
    const auto enable = ledger.find("inline bool enable_persistence(");
    const auto load = ledger.find("mi.load_persisted_found_blocks();", enable);
    const auto seed = ledger.find("mi.seed_netdiff_history_from_found_blocks();", enable);
    const auto end = ledger.find("return true;", enable);
    CHECK(enable != npos && load != npos && seed != npos && end != npos);
    CHECK(load < seed && seed < end);
}

} // namespace

int run_found_block_ledger_checks()
{
    failures = 0;
    RowsSurviveARestart();
    ImportFlagIsParsedWithoutSwallowingTheNextOption();
    ImportTakesOnlyBlocksOfTheBchHeaderChain();
    MainBchWiresPersistenceAndImport();
    if (failures == 0)
        std::cout << "found_block_ledger_kat_test: ALL PASS\n";
    else
        std::cerr << "found_block_ledger_kat_test: " << failures << " FAILURE(S)\n";
    return failures;
}
