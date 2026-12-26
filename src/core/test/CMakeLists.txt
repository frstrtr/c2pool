if (BUILD_TESTING AND (GTest_FOUND OR GTEST_FOUND))
    # netgroup_test.cpp: core::netgroup (core/netgroup.hpp), the outbound
    # peer-diversity group (Bitcoin Core GetGroup: IPv4 /16, IPv6 /32, a
    # non-routable address its own group) the BTC and BIP110 pools read. Header-only
    # over core, FOLDED into the EXISTING core_test target.
    #
    # known_txs_eviction_test.cpp: recency-preserving bounded eviction of the
    # node-level known-tx relay cache (core/known_txs_eviction.hpp), the shared
    # helper that replaces the wholesale m_known_txs.clear() in all four of the
    # LTC/DGB/BCH/BTC node lanes. Header-only over core (uint256), so it is FOLDED
    # into the EXISTING allowlisted core_test target rather than a new
    # add_executable — a standalone target is not in build.yml's --target list, so
    # CI never builds it and CTest reports the cases "Not Run" (the #769 trap). One
    # KAT covers all four coins since they consume one shared core helper.
    #
    # tx_advertiser_test.cpp: SEND side of the p2pool have_tx / losing_tx tx-pool
    # advertisement (core/tx_advertiser.hpp) — the per-peer advertised-set delta
    # model, the have-before-losing ordering, and the wire chunk bound. Same
    # reasoning as above: header-only over core, so it is FOLDED into the
    # EXISTING allowlisted core_test target (never a new add_executable — that is
    # the #769 "Not Run" trap), and one KAT covers every coin because all five
    # node lanes consume this one shared helper.
    #
    # socket_read_empty_prefix_test.cpp: core::Socket's read path for a node
    # with an empty prefix (read_prefix handed asio &prefix[0] on an empty
    # vector, UB). IPv4 loopback only, so it runs where the DualFamilyDial
    # cases that reached it skip. FOLDED into the EXISTING core_test target.
    #
    # socket_payload_growth_test.cpp: core::Socket's inbound payload buffer
    # grows with the bytes received (PAYLOAD_READ_CHUNK pieces), messages are
    # delivered byte-identical across chunk boundaries, checksum and cap errors
    # are unchanged, and a core::Factory gives its sockets its per-socket cap.
    # IPv4 loopback only. FOLDED into the EXISTING core_test target.
    #
    # socket_write_queue_test.cpp: the core::Socket OUTBOUND WRITE QUEUE (#863).
    # Drives a real loopback TCP pair with a small send buffer and submits
    # overlapping composed writes from off-io threads; without the queue those
    # writes splice bytes mid-message and the assertions fail. One KAT covers
    # every coin because all five node lanes share this one socket layer. Same
    # reasoning as above: FOLDED into the EXISTING allowlisted core_test target,
    # never a new add_executable (the #769 "Not Run" trap).
    #
    # known_txs_backing_test.cpp: the coin-generic share-broadcast tx-completeness
    # gate and the mark-only-what-was-sent de-dup rule (core/known_txs_backing.hpp),
    # hoisted out of impl/dash/known_txs_retention.hpp so every node lane consumes
    # ONE definition instead of each growing a copy. Same reasoning again:
    # header-only over core, so it is FOLDED into the EXISTING allowlisted
    # core_test target, never a new add_executable (the #769 "Not Run" trap).
    # random_choice_guard_test.cpp: the #869 addrme peer-relay guard. Covers the
    # core/random.hpp empty-container backstop plus a source KAT pinning the
    # !m_peers.empty() / !m_connections.empty() relay predicates across all five
    # per-coin protocol_legacy.cpp / protocol_actual.cpp addrme+addrs handlers.
    # Same reasoning as above: FOLDED into the EXISTING allowlisted core_test
    # target, never a new add_executable.
    # random_uniform_test.cpp: random_float / random_double are continuous
    # [min, max) draws (they were integer draws: random_float(0, 100) gave only
    # 0..100, so the node-fee draw took ceil(fee)/101 and every peer-selection
    # random_float(0, 1) < 0.8 held 50%). Fixed-seed, wide-tolerance hit rates
    # for the fee draw. FOLDED into core_test, never a new add_executable.
    # p2p_message_stats_test.cpp: the p2p wire observability layer
    # (core/p2p_message_stats.hpp) -- command -> message-type mapping including
    # the NUL-padded wire form, the per-direction counters, and the embedded-
    # timestamp saturation detector that backs the DASH deploy criterion.
    # Header-only over core, and BOTH instrumentation points
    # (pool::NodeBridge::handle inbound, pool::Peer::write outbound) are shared
    # code every coin lane routes through, so one KAT covers all coins. Same
    # reasoning as above: FOLDED into the EXISTING allowlisted core_test target,
    # never a new add_executable (the #769 "Not Run" trap).
    #
    # netaddress_resolution_test.cpp: the #910 DNS-named-addnode defect. Pins the
    # Write_IPV4 wire bytes for dotted quads and for genuine loopback (a p2p
    # surface shared with canonical python p2pool — a byte change would be a
    # compat break), proves a hostname never serializes to 127.0.0.1 and does
    # serialize to the A record the outbound-connect resolver memoised, and
    # carries a source KAT pinning the is_wire_advertisable() guard into all ten
    # per-coin getaddrs handlers. Same reasoning as above: FOLDED into the
    # EXISTING allowlisted core_test target, never a new add_executable.
    # coin_addrman_test.cpp: core::CoinAddrMan, the dashd CAddrMan port that
    # backs every per-coin CoinPeerManager (bucketed new/tried tables, keyed
    # SipHash bucketing, quality-biased Select, tried-collision protocol,
    # fail-safe peers.dat-equivalent persistence). Header-only over core, so
    # it is FOLDED into the EXISTING allowlisted core_test target -- never a
    # new add_executable (the #769 "Not Run" trap) -- and one KAT covers all
    # coin lanes because they all consume this single shared DB.
    # web_server_dashboard_data_test.cpp: the 2026-08-05 production-dashboard DATA
    # honesty KATs (luck/netdiff-at-find, junk-row enrichment, block-value
    # split vs the accepted coinbase, fee units, last_block, best-share
    # persistence). Same fold-into-core_test reasoning as every TU here.
    # graph_history_test.cpp: the G4 year-scale binned graph history (#159), a
    # port of p2pool util/graph.py. Pins keep_largest (p2pool test_graph.py),
    # the gauge-mean semantics (week/month/year == MEAN of samples, never
    # total/bin_width — the deliberate deviation that would otherwise silently
    # rescale every long-view hashrate), flat-log seed migration, watermark
    # idempotency, per-view geometry-mismatch reseed, and corrupt/missing
    # tolerance. Same fold-into-core_test reasoning as every TU here (a new
    # add_executable is the #769 "Not Run" trap).
    # web_server_frozen_pool_rate_guard_test.cpp: the frozen-estimator
    # graph-store guard (a 48.96 TH/s rectangle in a stored graph). Pins the
    # ingest cap (a bit-identical nonzero pool rate is recorded for at most
    # kMaxIdenticalPoolRateRun samples, then honest-absent 0), verbatim
    # recording of a live/varying estimator, and the load-time purge of
    # pre-guard plateau runs plus their derived desired_versions. Same
    # fold-into-core_test reasoning as every TU here.
    # web_server_daemonless_graph_feed_test.cpp: the daemonless graph-store feed
    # fix (~6 days of an all-zero /web/graph_data). Pins that
    # network_difficulty is fed (not fabricated) — honest-absent 0 before the
    # embedded header follower feeds it, verbatim once fed — and that
    # unique_miner_count falls back to the pool-wide sharechain payout-address
    # count only when the local stratum registry is empty (never fabricated).
    # address_coin_validation_test.cpp: the issue #961 cross-coin address
    # pay-misdirection KAT. Pins core::classify_address_for_coin() accept-own /
    # reject-foreign across BTC/LTC/DOGE/DASH/BCH/DGB -- the money-path gate that
    # stops a foreign-coin payout address from being repurposed into a wrong-coin
    # script. Header-only over core (address_utils + btclibs base58/bech32) and
    # one KAT covers every coin lane, so it is FOLDED into the EXISTING
    # allowlisted core_test target -- never a new add_executable (the #769
    # "Not Run" trap).
    # known_key_payout_test.cpp: payouts whose private key is public
    # (core/known_key_payout.hpp): the list is derived from key 1, and every
    # entry is refused in every coin's address forms (registry acceptance sets,
    # BCH CashAddr through the real codec) while a normal address passes. Same
    # fold-into-core_test reasoning as address_coin_validation_test.cpp.
    # bech32_all_upper_login_test.cpp: an all-upper-case bech32 address reads
    # as its lower-case form (BIP173) in bech32::decode_segwit and the core
    # address readers, and a mining.authorize with one pays its script. Mixed
    # case unchanged. FOLDED into the EXISTING core_test target.
    # author_fee_test.cpp: the W-MONEY SSOT KAT for the built-in author/dev
    # donation default (core/author_fee.hpp) — pins the 0.1% default and its
    # perfect_round -> u16 66 conversion that every coin lane commits. Same
    # fold-into-core_test reasoning as every TU here (one KAT covers all lanes;
    # a new add_executable is the #769 "Not Run" trap).
    # addr_store_save_test.cpp: the issue #1719 addrs.json persistence KAT.
    # Drives the real core::AddrStore on a real file: a shorter rewrite and a
    # legacy [[[k,v]]] file must stay parseable (save() did not truncate), a
    # deleted file must be recreated, and remove() must erase a present entry
    # (the guard was inverted). One KAT covers every coin lane because they all
    # share this one store. Same fold-into-core_test reasoning as every TU here.
    # found_block_store_test.cpp: the #946 found-block store KAT. Pins that
    # pre-change fblk v1/v2 (LTC + DASH) and mblk v1 records still load, the
    # new tails are pure appends with null-not-zero unknowns, update_coinbase
    # reaches past 1000 records, and find_by_hash needs the full hash. Folded
    # into core_test for the same #769 reason.
    # found_block_import_test.cpp: --import-found-blocks
    # (core/found_block_import.hpp): another node's /recent_blocks (or a hash
    # list) imported into the found-block ledger, each block validated against
    # a map-backed header chain -- valid file, idempotent re-import, phantom /
    # foreign / malformed rows refused by reason, height repaired from the
    # header, fill-only merge, period luck over the imported rows, the wait
    # for the header chain, merged rows, the coinbase pool check, and the
    # provenance across a restart. Folded into core_test for the same reason.
    # web_server_http_cap_test.cpp: the HTTP session cap (the HTTP share of
    # the node's fd plan): a connection beyond it closed at once, a slot freed
    # when its connection ends. Same fold-into-core_test reasoning.
    # web_server_ip_mask_test.cpp: issue #1985 miner/peer IP masking for web
    # viewers that are not direct local (/stratum_stats, peer views, the coin
    # peer rows of /broadcaster_status and /merged_broadcaster_status). Same
    # fold-into-core_test reasoning as every TU here.
    # web_server_mweb_hogex_test.cpp: the LTC MWEB release-gate KAT. A found
    # block reaches submitblock and the P2P relay as ... | HogEx | 01 mweb;
    # mweb without a trailing HogEx, or a HogEx without mweb, never reaches
    # the daemon but still reaches the merged-mining check; a template failing
    # the shape check is refused at ingress with HOLD semantics. Same
    # fold-into-core_test reasoning as every TU here (ltc_coin already linked).
    # check_transaction_test.cpp: core::coin::check_transaction, Core's
    # CheckTransaction rules in Core's order and names, and each chain's
    # MAX_MONEY at its boundary. Same fold-into-core_test reasoning.
    # tx_announce_quorum_test.cpp: core::coin::TxAnnounceQuorum, which relayed
    # txids a template may carry by who announced them (the protected peer
    # alone, or peers in 2 distinct netgroups: IPv4 /16, IPv6 /32), bounded
    # and expiring. Same fold-into-core_test reasoning as every TU here.
    # template_txs_check_test.cpp: the structural check of a Litecoin
    # template's transactions (core/coin/template_txs_check.hpp) on REAL
    # mainnet bytes: litecoind's 3200605 template and block 3200572's peg-in
    # pass; each rule (undecodable, unknown flags, MWEB data in a tx, empty
    # vin/vout, HogEx not last / missing, txid, pegin outputs vs HogEx inputs,
    # fees vs coinbasevalue) refuses the template that breaks it. Same
    # fold-into-core_test reasoning as every TU here.
    # web_server_aux_template_test.cpp: getblocktemplate [{"chain":"DOGE"}]
    # answers with the merged DOGE template (prev, height, bits, curtime,
    # coinbase value, txs, degraded mark), over JSON-RPC to a direct local
    # client only; the call without "chain" is unchanged. Same
    # fold-into-core_test reasoning as every TU here.
    # web_server_best_share_at_time_test.cpp: /best_share pct_of_block is
    # against the network difficulty in effect when the record's hash was
    # found (job block bits / record-time difficulty; the current aux work
    # for the merged legs), served as network_difficulty_at_share with
    # pct_basis, per leg in /best_share and /local_stats; sidecar v3 round
    # trip, v2 fallback to the live difficulty; a pre-v3 DASH / bip110
    # primary leg is dropped; every main_*.cpp share tracker hook calls
    # record_share_difficulty with update_best=false and the BTC / BCH / DASH
    # stratum sinks pass the job's block bits (source scans under
    # C2POOL_SRC_ROOT). Real
    # MiningInterface + MergedMiningManager; same fold-into-core_test
    # reasoning as every TU here.
    # web_server_block_budget_test.cpp: the LTC block weight (bad-blk-weight):
    # a REAL TemplateBuilder template over a mempool above 4 MWU, built within
    # the embedded node's budget over the web server's coinbase reserve,
    # yields a found block of at most 4,000,000 weight with a 4,000-output
    # PPLNS coinbase; a job above the limit is refused at assembly and
    # counted. Same fold-into-core_test reasoning as every TU here.
    # web_server_merged_drop_test.cpp: the share side follows the merged
    # commitment. With no buildable DOGE block the job carries neither mm_data
    # nor the share's merged_coinbase_info (a V36 peer rejects info without
    # mm_data). Real MiningInterface + MergedMiningManager; same
    # fold-into-core_test reasoning as every TU here (c2pool_merged_mining linked).
    # web_server_currency_info_payees_test.cpp: /web/currency_info names the
    # node-owner fee payee and the donation outputs (parent and merged chains)
    # as the /current_payouts and /current_merged_payouts row keys, for the
    # PPLNS treemap; "" / {} where the node pays none. Same fold-into-core_test
    # reasoning as every TU here (c2pool_merged_mining linked).
    # web_server_merged_payout_source_test.cpp: /current_merged_payouts labels
    # each merged output explicit / auto-convert / donation from the payout
    # provider's origins and shows it under the parent address it is paid for
    # (one DOGE address of two LTC addresses: its part under each). Same
    # fold-into-core_test reasoning as every TU here.
    # leveldb_store_lock_test.cpp: LevelDBStore::open on a DB whose LOCK is
    # held (another process, another handle) fails and leaves LOCK alone; an
    # unheld LOCK file opens. Same fold-into-core_test reasoning as every TU here.
    # sharechain_height_index_test.cpp: the sharechain store keeps every share of
    # an absheight (`height:` one hash as before, the others under `hsib:`),
    # removing one share never drops another's, and the index is rebuilt when an
    # earlier binary may have written it since (dirty != 2). Same reasoning.
    # template_refresh_on_tx_test.cpp: the transaction-triggered template
    # refresh (#2137 S1): core::TxRefreshPacer (coalesce within 1 s of the
    # last rebuild, rebuild at once after a quiet interval, skip what another
    # rebuild covered, an interval of at least 4 rebuild costs) and a REAL
    # WebServer whose tx-triggered rebuild fires after a sharechain-unchanged
    # debounce window, notifies nobody when the template did not change, and
    # is counted in /local_stats template_refresh; every session's job of a
    # generation shares one tx-hex vector (measured). Same fold-into-core_test
    # reasoning as every TU here.
    # tip_caches_after_refresh_test.cpp: the tip caches of a work refresh
    # (PPLNS snapshot, window drop, SSE delta + push) run after it as their own
    # handler on the main loop, one pass for the latest event; readers see the
    # previous complete state until then, and a window body built before the
    # tip's PPLNS snapshot is dropped after it. A pass on a busy sharechain
    # (the feeds' try-lock miss) asks no feed, keeps the caches and runs again
    # (core/latest_event_pass.hpp). Same fold-into-core_test reasoning as
    # every TU here.
    # web_server_job_held_test.cpp: a stratum job is not built on a busy
    # sharechain (no PPLNS at the job's prev share, no ref_hash):
    # build_connection_coinbase returns CoinbaseResult::held and the session
    # keeps its last job (one pending retry, bounded); a work source with the
    # PPLNS at hand is unchanged. Same fold-into-core_test reasoning as every
    # TU here.
    # web_server_job_pair_test.cpp: one share-version pair per job
    # (set_pair_hooks): the job's split, V35 finder fee and ref_hash use the
    # pair taken once at the start of the build; no pair holds the job; a
    # cached split is reused only for its own pair (job decision, write
    # guard, refresh_work's busy reuse); refresh_work writes the donation
    # script and cached version; a partial hook set holds every job. Same
    # fold-into-core_test reasoning as every TU here.
    # web_server_job_build_unchanged_test.cpp: without the pair hooks a job's
    # coinbase and ref_hash inputs are byte-for-byte those recorded from the
    # same calls before the pair hooks existed. Same folding rule.
    # web_server_rpc_refresh_test.cpp: the coin daemon's template refresh
    # over RPC (one-shot fetch + the --no-embedded getblocktemplate poll) is
    # armed for a coin node attached after start() (c2pool-ltc starts its web
    # server first), once, and not for an embedded node. Same fold-into-
    # core_test reasoning as every TU here.
    # web_server_pplns_no_burn_test.cpp: no work is ever built on a burn
    # output: a busy tracker at a new best share leaves no zero-key output in
    # any coinbase and does not poison the cached (best, outputs) pair (jobs
    # are held, CoinbaseResult::held); busy at the same share reuses the last
    # valid split; an empty sharechain pays the donation (genesis rule);
    # solo / custodial pay their split; a cached split is only reused at the
    # coinbase value, bits and donation it was computed for (also with a
    # refresher racing four job builders). Same fold-into-core_test reasoning
    # as every TU here.
    # web_server_pplns_miner_status_test.cpp: GET /pplns/miner/<addr> is 200
    # for a miner in the window, 404 for an unknown well-formed address, 400
    # for a malformed one ({"error":"invalid_address"}); /miner_thresholds carries
    # min_payout / block_subsidy on every coin with the *_ltc keys as equal
    # aliases (#2065). Same fold-into-core_test reasoning as every TU here.
    # dash_pplns_hashrate_crosscheck_test.cpp: a synthetic DASH window, one
    # miner: the /pplns/miner hashrate (ring fed by verified-share targets and
    # the DASH stratum sink) is within 15 % of the stratum rate (d x 2^32 per
    # accepted submission) over the same 120 s (#2065 item 2). Same
    # fold-into-core_test reasoning as every TU here.
    # web_server_redistribute_type_test.cpp: a share's payout replaced by
    # --redistribute (Case 3) or the node fee draw keeps its recipient's own
    # script type (P2SH as P2SH, P2WPKH as P2WPKH; never a script hash as
    # P2PKH). Same fold-into-core_test reasoning as every TU here.
    # web_server_utxo_scan_test.cpp: GET /api/utxo/scan's web-server half (the
    # dedicated scan thread, one at a time, the interval, the wait cap, the
    # direct-local gate). Same fold-into-core_test reasoning as every TU here.
    # inject_ledger_obs_test.cpp: the S4 read-only per-inject ledger and
    # best-ChainLock mirrors behind GET /api/tx-inject/ledger (bound + overflow
    # count, retain self-heal, set_last_build no-op on an absent txid, ChainLock
    # round-trip). Header-only over core/uint256. Same fold-into-core_test
    # reasoning as every TU here.
    # web_server_block_rows_test.cpp: one find, one story on every node -- a
    # merged (DOGE) find never lists as a /recent_blocks row, counts toward no
    # parent luck/round/miner total, and is on the finder's own
    # /recent_merged_blocks; pre-fix persisted rows render honestly. Uses only
    # the pre-fix public API, so it also runs red against the old code.
    # found_block_submit_test.cpp: the pieces those rows are built from
    # (core/found_block_submit.hpp BIP34 height + stratum submit context, the
    # parent-vs-merged predicate, the pre-fix miner display, the header-chain
    # height correction, fill-only second records). Same fold-into-core_test
    # reasoning as every TU here.
    # job_rate_key_test.cpp: a stratum job's share target is sized by its
    # connection's login key (MiningInterface::build_connection_coinbase_for
    # hands ref_hash_fn that key), also on a node-fee job whose payout is the
    # operator's; a submission is judged by its job's own share bits
    # (core::stratum::pool_share_bits). Same fold-into-core_test reasoning as every TU here.
    # hashrate_vardiff_test.cpp: per-connection vardiff (c2pool/hashrate/tracker)
    # on simulated clocks: a floor burst on the old job does not ramp the
    # session, the job's pool-share difficulty bounds every difficulty, a rig
    # ramped high comes back after one share at the bound, a steady rig with
    # apply latency converges and stays. One KAT covers every coin served by
    # core::StratumServer. Same fold-into-core_test reasoning as every TU here.
    # found_block_import_effort_test.cpp: --import-found-blocks and the source
    # node's measured effort -- /recent_merged_blocks serves (and the import
    # takes) pool_hashrate_at_find; an imported row takes the source's
    # integrated effort where this node's own covers less of the same round,
    # keeps its own where it covers as much, refuses and counts an implausible
    # one; the outside operator's re-import fills once, a third changes
    # nothing. Only API that predates the change, so it builds (and fails)
    # against the earlier code. Same fold-into-core_test reasoning.
    # local_stats_pool_site_fields_test.cpp: the /local_stats fields pool
    # listing monitors read from p2pool forks (network_height, payment_scheme,
    # last_block_found, miner_count, min_payout_threshold), additive only.
    # FOLDED into the EXISTING core_test target.
    # local_stats_coin_objects_test.cpp: the coin-published node_shares and
    # pplns_window objects, served verbatim and only when published. Same
    # fold-into-core_test reasoning.
    #
    # pool_luck_test.cpp, web_server_luck_test.cpp, web_server_luck_inputs_test.cpp:
    # pool luck as effort (core/pool_luck.hpp). The first pins the model on
    # hand-computed fixtures (integrated effort over a piecewise-constant
    # rate / difficulty, the predecessor by time, period luck and the exact
    # Poisson interval against scipy). The second drives the endpoints
    # (/recent_blocks, /luck_stats, /recent_merged_blocks, /global_stats,
    # /web/graph_data) through API that predates the change, so it also
    # builds against the old web_server.cpp and fails there. The third covers
    # the inputs that arrive through hooks added with it (the aux chain's own
    # difficulty, the rate history fed sample by sample). One KAT covers every
    # coin: the ledger, the history and the endpoints are core. Same
    # fold-into-core_test reasoning as every TU here.
    # sigop_cost_test.cpp: core/coin/sigop_cost.hpp on the scriptSig shapes
    # Core's GetSigOpCount(scriptSig) / CountWitnessSigOps read (the last
    # push of a push-only scriptSig; 0 when it does not parse). Same folding.
    # header_work_floor_test.cpp: core/coin/header_work_floor.hpp, the total work
    # a chain of headers from a coin peer needs before it is stored. Same folding.
    # package_limits_test.cpp: core/coin/package_limits.hpp, Core's mempool
    # package limits over a toy pool in any arrival order (BIP110's admission
    # KAT set), the walk bound under a pool's resource limits, NO_LIMITS.
    # Same folding.
    # stratum_refusal_log_test.cpp: the rate limit on the stratum server's
    # "connection refused" WARN lines (core/stratum_refusal_log.hpp, header
    # only): first refusal at once, then one summary per window. Same folding.
    # stratum_port_http_test.cpp + stratum_port_http_wire_test.cpp: the web
    # API on the stratum port, as python p2pool served it on its worker port
    # (core/stratum_http.hpp): --stratum-http and its auto rule, the sniff,
    # the hand-off to HttpSession on the web server's HTTP thread, read-only
    # GET/HEAD, local-only routes, the caps and the session accounting, the
    # handshake deadline, the 503 without a web server. Same folding.
    # analytics_tag_test.cpp: the Google Analytics tag in served HTML
    # (core/analytics_tag.hpp): once before </head> with consent default
    # denied, the consent bar once before </body>, nothing for an empty or bad
    # ID; a real WebServer tags its static .html pages only; every coin
    # binary's --analytics-id reaches its web server (source wiring); the
    # explorer.py generated pages carry the same bytes (python3, if present).
    # Same fold-into-core_test reasoning as every TU here.
    # static_file_path_test.cpp: core::resolve_static_file (core/static_file_path.hpp),
    # the one resolver for --dashboard-dir files: a regular file below the
    # directory by path components; no "..", "//", '\', NUL; a real WebServer
    # answers 200/404 by it; HttpSession uses only it. Same folding.
    # One source per line, sorted: concurrent PRs then edit different lines and stop conflicting (#908).
    # stratum_tls_test.cpp: the TLS stratum listener (core/stratum_tls.hpp):
    # the --stratum-tls flags and their refusal without TLS, a real loopback
    # handshake with a self-signed certificate made in the test, stratum
    # replies over TLS equal to plain, a plaintext client on the TLS port, the
    # shared per-IP cap, and certificate reload (file change, reload_tls(),
    # SIGHUP). The OpenSSL cases compile only with C2POOL_STRATUM_TLS. Same
    # fold-into-core_test reasoning as every TU here.
    # sha256_dispatch_test.cpp: the SHA-256 implementation every node binary
    # selects at startup (core/sha256_init.hpp over btclibs SHA256AutoDetect):
    # each implementation the CPU offers against the standard vectors and
    # byte-equal to the scalar one (SHA-256, sha256d, SHA256D64), the
    # C2POOL_SHA256=standard kill-switch, and the self-test fallback to the
    # scalar implementation. Same fold-into-core_test reasoning as every TU here.
    # submit_scrypt_once_test.cpp: one scrypt of a stratum submission's header
    # on the LTC submit path: the vardiff gate's digest reaches mining_submit
    # (JobSnapshot::gate_pow) and is used for the same header bytes only, the
    # merged and block checks share one hash, and the blocks submitted are
    # the same with and without it (MiningInterface::header_scrypt_count).
    # Same fold-into-core_test reasoning as every TU here.
    # stratum_merged_pseudoshare_test.cpp: an accepted submission at or above
    # the easiest aux target that is not a pool share (share bits not known
    # yet, or a pool target harder than the aux one) reaches the work
    # source's merged check (IWorkSource::check_merged_submission), through a
    # real StratumServer on loopback; pool shares and blocks still go to
    # mining_submit only. Same fold-into-core_test reasoning as every TU here.
    # address_encoder_test.cpp: a registered display encoder that returns ""
    # leaves every built-in address form byte-identical (BTC / LTC). Same
    # fold-into-core_test reasoning as every TU here.
    # stratum_job_branches_test.cpp: a job's merkle branches are its
    # snapshot's when the work source gave it its header or its transactions,
    # an empty list included; otherwise the snapshot's non-empty list, else
    # get_stratum_merkle_branches(), read only then. Same
    # fold-into-core_test reasoning as every TU here.
    # stratum_suppressed_job_test.cpp: the "job suppressed" WARN line is
    # written at most once a minute per session, the suppressions between
    # counted into the next line or into a summary when a job is sent or the
    # session ends (at most one a minute); a session whose authorize is
    # refused is closed at the authorize deadline (disarmed by a successful
    # authorize only, armed again by a refused re-authorize, the same
    # deadline at a connection cap), and its suppressed-job retries end with
    # it. Same fold-into-core_test reasoning as every TU here.
    # log_text_test.cpp: core::log_text, and through a real StratumServer a
    # login with a control byte refused with 24, a submit field with one
    # refused with 20, each refusal logged on one line. Same
    # fold-into-core_test reasoning as every TU here.
    # stratum_handshake_deadline_test.cpp: core::stratum::HandshakeDeadline,
    # the session's authorize deadline: a timer wait armed before a disarm or
    # a re-arm does nothing; passed() for a pending deadline that is due. Same
    # fold-into-core_test reasoning as every TU here.
    # dash_stratum_best_share_feed_test.cpp: the DASH stratum submit feed
    # (impl/dash/dashboard_best_share.hpp, header-only over core) raises the
    # Best Share legs only; the per-miner hashrate ring keeps the share-target
    # rate. Same fold-into-core_test reasoning as every TU here.
    # thread_stack_floor_test.cpp: core::ensure_thread_stack_floor
    # (core/thread_stack_floor.hpp): a 2 MiB process default for thread
    # stacks is raised to 8 MiB and a std::thread started afterwards gets
    # it; a larger or equal default is kept and nothing is logged. Same
    # fold-into-core_test reasoning as every TU here.
    # share_gate_test.cpp: core/share_gate.hpp, no miners while the node is
    # still downloading shares: the rule on plain values, the record of what
    # is still asked for, the refusal through a real core::StratumServer.
    # Same fold-into-core_test reasoning as every TU here.
    # mining_interface_header_test.cpp: core::MiningInterface and
    # core::SharechainTip are defined in core/mining_interface.hpp (included by
    # core/web_server.hpp); core/stratum_server.{hpp,cpp}, the sharechain
    # dashboard views and mining_interface.hpp reach no core/web_server.hpp
    # through their project includes (source scans under C2POOL_SRC_ROOT).
    # Same fold-into-core_test reasoning as every TU here.
    add_executable(core_test
        http_get_bounded_test.cpp
        accepted_payout_script_test.cpp
        segwit_checksum_test.cpp
        peer_link_rule_test.cpp
        address_encoder_test.cpp
        stratum_submit_frozen_ref_test.cpp
        stratum_merged_pseudoshare_test.cpp
        stratum_job_branches_test.cpp
        stratum_suppressed_job_test.cpp
        stratum_handshake_deadline_test.cpp
        thread_stack_floor_test.cpp
        stratum_empty_login_refusal_test.cpp
        log_text_test.cpp
        stratum_duplicate_submit_test.cpp
        stratum_start_difficulty_test.cpp
        job_push_test.cpp   # new work for every miner on a new best share or block
        share_mints_test.cpp   # shares made after a taken lock: order, limits, counters
        share_gate_test.cpp
        # mining_interface_work_hold_test.cpp: core::MiningInterface keeps a
        # work hold: no template and a refused login while one is set.
        mining_interface_work_hold_test.cpp
        addr_store_save_test.cpp
        address_coin_validation_test.cpp
        known_key_payout_test.cpp
        bech32_all_upper_login_test.cpp
        analytics_tag_test.cpp
        author_fee_test.cpp
        block_body_summary_test.cpp
        block_broadcast_test.cpp
        broadcast_convergence_matrix_test.cpp
        chain_test.cpp
        coin_addrman_test.cpp
        coin_compressor_test.cpp
        coin_registry_symbol_test.cpp
        core_merkle_branches_test.cpp
        dash_stratum_best_share_feed_test.cpp
        dashboard_hook_wiring_test.cpp
        dual_family_dial_test.cpp
        events_test.cpp
        factory_connect_failed_uaf_test.cpp
        filesystem_test.cpp
        found_block_import_effort_test.cpp
        found_block_import_test.cpp
        found_block_store_test.cpp
        found_block_submit_test.cpp
        graph_history_test.cpp
        hashrate_vardiff_test.cpp
        header_work_floor_test.cpp
        host_port_split_test.cpp
        host_port_test.cpp
        inject_ledger_obs_test.cpp
        inject_status_test.cpp
        job_rate_key_test.cpp
        known_txs_backing_test.cpp
        known_txs_eviction_test.cpp
        leveldb_store_lock_test.cpp
        sharechain_unverify_test.cpp
        listener_family_test.cpp
        merged_aux_target_le_test.cpp
        mining_interface_header_test.cpp
        netgroup_test.cpp
        muhash_chacha20_test.cpp
        netaddress_resolution_test.cpp
        p2p_message_stats_test.cpp
        pack_test.cpp
        package_limits_test.cpp
        packet_test.cpp
        payout_manager_rules_test.cpp
        pool_luck_test.cpp
        random_choice_guard_test.cpp
        random_uniform_test.cpp
        reloaded_block_flag_test.cpp
        round_split_test.cpp
        sha256_dispatch_test.cpp
        sharechain_height_index_test.cpp
        sharechain_window_cache_test.cpp
        sigop_cost_test.cpp
        socket_write_queue_test.cpp
        accept_backoff_test.cpp
        accept_emfile_test.cpp
        block_relays_test.cpp
        tx_finality_test.cpp
        socket_read_empty_prefix_test.cpp
        socket_payload_growth_test.cpp
        static_file_path_test.cpp
        stratum_port_http_test.cpp
        stratum_port_http_wire_test.cpp
        stratum_refusal_log_test.cpp
        stratum_tls_test.cpp
        submit_scrypt_once_test.cpp
        template_refresh_on_tx_test.cpp
        tip_caches_after_refresh_test.cpp
        template_txs_check_test.cpp
        tx_advertiser_test.cpp
        tx_announce_quorum_test.cpp
        check_transaction_test.cpp
        utxo_set_hash_test.cpp
        utxo_stats_test.cpp
        utxo_snapshot_test.cpp
        utxo_raw_block_prune_test.cpp
        utxo_tools_test.cpp
        utxo_view_generation_test.cpp
        view_block_hashes_test.cpp
        version_gate_test.cpp
        web_server_aux_template_test.cpp
        web_server_best_share_at_time_test.cpp
        web_server_block_budget_test.cpp
        web_server_block_rows_test.cpp
        web_server_config_endpoint_test.cpp
        web_server_currency_info_payees_test.cpp
        web_server_current_payouts_test.cpp
        web_server_daemonless_graph_feed_test.cpp
        web_server_dashboard_data_test.cpp
        web_server_frozen_pool_rate_guard_test.cpp
        web_server_http_cap_test.cpp
        web_server_ip_mask_test.cpp
        web_server_job_build_unchanged_test.cpp
        web_server_job_held_test.cpp
        web_server_job_pair_test.cpp
        web_server_local_hashps_test.cpp
        web_server_local_only_test.cpp
        web_server_local_share_hash_rates_test.cpp
        web_server_luck_inputs_test.cpp
        local_stats_pool_site_fields_test.cpp
        local_stats_coin_objects_test.cpp
        web_server_luck_test.cpp
        web_server_merged_drop_test.cpp
        web_server_merged_payout_source_test.cpp
        web_server_mweb_hogex_test.cpp
        web_server_pplns_no_burn_test.cpp
        web_server_pplns_miner_status_test.cpp
        dash_pplns_hashrate_crosscheck_test.cpp
        web_server_redistribute_type_test.cpp
        web_server_relay_block_test.cpp
        web_server_rpc_refresh_test.cpp
        web_server_share_lookup_test.cpp
        web_server_submitblock_test.cpp
        web_server_utxo_scan_test.cpp
        web_server_worker_liveness_test.cpp
        worker_pools_test.cpp
        shutdown_watch_test.cpp
    )
    target_compile_definitions(core_test PRIVATE C2POOL_SRC_ROOT="${CMAKE_SOURCE_DIR}/src")
    target_link_libraries(core_test PRIVATE GTest::gtest_main core c2pool_merged_mining GTest::gtest)
    target_link_libraries(core_test PRIVATE core_utxo)  # UTXO snapshot KATs (coin_compressor, muhash_chacha20, utxo_*)
    target_link_libraries(core_test PRIVATE c2pool_payout c2pool_hashrate ltc_coin)  # OBJECT-lib SCC direct-naming (#22/#39)
    target_link_libraries(core_test PRIVATE c2pool_storage)  # leveldb_store_lock_test: SharechainStorage

    include(GoogleTest)
    include_directories(${gtest_SOURCE_DIR}/include ${gtest_SOURCE_DIR})
    # add_test(NAME pack_test COMMAND pack_test)
    gtest_add_tests(core_test "" AUTO)

    # release_pinned_libs_kat: the KATs release.yml's Linux job runs against
    # the OpenSSL and libsecp256k1 a package links (built there from pinned
    # sources; build.yml's tests link the build host's own copies): the TLS
    # listener cases (stratum_tls_test.cpp, also in core_test) and the
    # script-verify cases whose spends libsecp256k1 signs and checks
    # (script_verify_api_test.cpp, also in share_test). build.yml builds it so
    # its link stays checked; it is not registered with ctest, because
    # core_test and share_test already run the same cases there.
    add_executable(release_pinned_libs_kat
        stratum_tls_test.cpp
        ${CMAKE_SOURCE_DIR}/src/impl/ltc/test/script_spend_fixtures.cpp
        ${CMAKE_SOURCE_DIR}/src/impl/ltc/test/script_verify_api_test.cpp
    )
    target_link_libraries(release_pinned_libs_kat PRIVATE GTest::gtest_main GTest::gtest core c2pool_merged_mining core_utxo)
    target_link_libraries(release_pinned_libs_kat PRIVATE c2pool_payout c2pool_hashrate ltc_coin c2pool_storage)  # as core_test (#22/#39)
    target_link_libraries(release_pinned_libs_kat PRIVATE core_script_verify)  # as share_test (script_*_test.cpp)

    # A peer-supplied string (version subversion, reject message/reason, alert
    # signature, wire command name, the text of an exception caught around a
    # message parse) is logged through core::log_text() everywhere in
    # src/core, src/impl and src/pool: tools/ci/check_log_one_line.py scans
    # the sources (its own selftest first). Script-based add_test => no build
    # target, so it stays off the build.yml --target allowlist (#143).
    find_package(Python3 COMPONENTS Interpreter QUIET)
    if(Python3_Interpreter_FOUND)
        add_test(NAME log_one_line_source_scan
                 COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_SOURCE_DIR}/tools/ci/check_log_one_line.py)
        set_tests_properties(log_one_line_source_scan PROPERTIES TIMEOUT 120 LABELS "core;logging;python")
    endif()
else()
    message(STATUS "Skipping core tests - GTest not found")
endif()