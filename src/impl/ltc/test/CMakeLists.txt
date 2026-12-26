if (BUILD_TESTING AND GTest_FOUND)
    # broadcast_tx_completeness_test.cpp: the LTC/DOGE share-broadcast
    # tx-completeness gate and mark-only-what-was-sent de-dup rule, exercised
    # against the REAL ltc::ShareType variants. FOLDED into the EXISTING
    # allowlisted `share_test` target rather than a new add_executable — a
    # standalone target is absent from build.yml's --target list, so CI would
    # never build it and CTest would report it "Not Run" (the #769 trap).
    #
    # broadcast_lock_discipline_test.cpp: drives a REAL ltc::NodeImpl over a real
    # populated sharechain to pin that broadcast_share invoked under the caller's
    # OWN exclusive tracker lock broadcasts nothing at all — a std::shared_mutex
    # cannot grant a shared lock to a thread already holding it exclusively — and
    # that without that lock the walk runs and the per-peer send loop is entered.
    # Same folding rule: into the existing allowlisted target.
    #
    # auto_ratchet_blocked_by_test.cpp: the VOTING explain-line — asserts the
    # ratchet names the FIRST unmet of its four activation conditions, with the
    # measurement that justifies it, and that an all-pass window logs no blocked
    # line and actually activates. Same folding rule: into the existing
    # allowlisted target.
    #
    # head_gc_test.cpp: head GC rule v3 (DESIGN-LTC-HEAD-GC.md), a dead head
    # loses only the top-5 protection; think() marks, clean_tracker() removes,
    # drop-tails resumes; the GC/control consensus pin. Same folding rule.
    #
    # head_retention_test.cpp + share_fetch_failover_test.cpp: the two
    # p2pool-merged-v36 kr1z1s convergence hotfixes ported into c2pool LTC — the
    # clean_tracker head-retention predicate (F2 (#23) + #25(B)) and the
    # parent-fetch failover memory (#25(C)). Both drive the REAL pure headers
    # (head_retention.hpp / share_fetch_failover.hpp) that node.cpp wires in.
    # RED on master semantics, GREEN after the fix. Same folding rule: into the
    # existing allowlisted target (a standalone add_executable would be absent
    # from build.yml's --target list and silently Not-Run — the #769 trap).
    #
    # ltc_explorer_setting_test.cpp: c2pool-ltc's explorer setting (default
    # on; off by config or --no-explorer; the command line wins), the served
    # window, explorer_host on this host, and main_ltc.cpp's wiring of each.
    # Same folding rule: into the existing allowlisted target.
    #
    # serve_marked_shares_test.cpp + own_share_reject_marks_test.cpp: getshares
    # replies are complete and contiguous even for shares pushed to a peer that
    # dropped right after (dba0be63d skipped them forever); the narrowed
    # own-share re-broadcast hold-off (peer abort only, 10 min TTL). REAL
    # NodeImpl + real loopback peer. Same folding rule: into the existing
    # allowlisted target.
    #
    # send_shares_lock_test.cpp: send_shares runs under its caller's shared
    # tracker lock and takes none of its own (a std::shared_mutex must not be
    # locked twice by one thread). REAL NodeImpl + real loopback peer. Same
    # folding rule: into the existing allowlisted target.
    #
    # restart_reload_window_test.cpp: the 2026-11-13 restart stall — a restart
    # reloads the whole persisted window (the store's height index keeps every
    # share of a height; the loader reads the share records). REAL store and
    # NodeImpl. Also the startup seed: the REAL ltc::Node constructor publishes
    # the reloaded verified best for a job built during the first think. Same
    # folding rule: into the existing allowlisted target.
    #
    # parent_fetch_rotation_test.cpp: same incident — a parent is asked of every
    # connected peer, at once, before the pacer backs it off. REAL NodeImpl +
    # loopback peers, and the pure FetchPeerRotation. Same folding rule.
    #
    # sharereq_busy_wait_test.cpp: same incident — a SHAREREQ waits briefly for
    # a busy tracker instead of being answered empty. REAL NodeImpl + loopback
    # peer. Same folding rule.
    #
    # pool_rate_head_select_test.cpp: the coin-generic dashboard pool-rate
    # HEAD-SELECTION + get_average_stale_prop SSOT (sharechain/
    # pool_rate_head_select.hpp, issue #1482) — verified best when live, else the
    # fastest LIVE raw head; stale-prop = stales/(lookbehind+stales). Pure
    # header-only KAT. Same folding rule: into the existing allowlisted target.
    #
    # ingest_convergence_test.cpp: the admission budget must not defeat the
    # drop-OLDEST liveness policy it sits on top of. A few large deferred
    # batches exhaust MAX_INFLIGHT_SHARES while m_pending_adds is far below
    # MAX_PENDING_ADDS, so the drop-OLDEST branch never runs and the newest,
    # tip-extending batches are the ones refused. RED on budget-only admission,
    # GREEN once admission evicts the oldest deferred batch and retries; the
    # bound of that retry is tested too. Same folding rule: into the existing
    # allowlisted target.
    #
    # ingest_bounds_test.cpp + ingest_ownership_test.cpp: the LTC inbound-share
    # memory bounds that replace the rss_limit_mb self-abort. The first is KAT + source-structural (IngestBudget,
    # ancestor-walk depth bound, per-peer remembered-tx cap, and the guards that
    # keep the cache eviction WIRED — its predecessor prune_shares had no call
    # site at all). The second drives a REAL ltc::NodeImpl through
    # processing_shares_phase2 to pin share OWNERSHIP: a dropped/duplicate/
    # verify-failed/late-reply share is freed, an adopted one is not. Same
    # folding rule: into the existing allowlisted target.
    #
    # remembered_txs_cap_test.cpp: the per-peer remembered-tx cap
    # (25,000,000 bytes, p2pool-merged-v36 p2p.py:40) through the real
    # ltc::Legacy and ltc::Actual remember_tx handlers, at its boundary; and
    # the send side: remember_cap_prefix under 2,500,000 bytes, the sender's
    # charge against the receiver's, and send_shares sending only that prefix.
    #
    # per_peer_ingest_test.cpp: #1600 per-peer ingest-budget fairness — one peer
    # cannot exceed its per-peer slice while others still admit, releases
    # decrement the per-peer counters, and the global ceiling is never exceeded.
    # invalid_pow_score_test.cpp: #1601 conservative invalid-PoW misbehavior
    # scoring — only a sustained genuine PoW-target-miss flood crosses the high,
    # time-decayed threshold; honest/stale/duplicate peers are never penalized.
    # Same folding rule: into the existing allowlisted target (the #769 trap).
    #
    # legacy_addrme_self_probe_test.cpp (#1716, sibling half of #882): drives the
    # REAL ltc::Legacy / ltc::Actual addrme handlers over a REAL loopback socket.
    # Needs NodeImpl + protocol_legacy.cpp from the `ltc` lib already on this
    # target. Same folding rule (the #769 trap).
    #
    # version_switch_floor_test.cpp: the version-switch 60% gate must use the
    # oracle FLOOR threshold (sum*60//100), not the cross-multiplied real 60%,
    # which rejected new == floor(0.6*total) when 60*total is not a multiple of
    # 100. Pure-helper boundary KAT. Same folding rule.
    #
    # ltc_gentx_golden_kat_test.cpp (T5): cross-impl gentx golden-vector KAT.
    # Reproduces the six frozen fixtures from frstrtr/p2pool-merged-v36 f38d6bb7
    # p2pool/test/golden/ (embedded verbatim in ltc_gentx_golden_fixtures.hpp)
    # byte-equal -- witness gentx, stripped gentx, packed share_info, and
    # other_tx_hashes in GBT order -- by driving the REAL LTC production path
    # (generate_share_transaction, compute_ref_hash_for_work, the share
    # Formatter); no coinbase re-implementation in the test. Same folding rule.
    #
    # template_hogex_survives_truncation_test.cpp: the LTC MWEB template shape.
    # Drives the REAL TemplateBuilder: a max_weight-truncated selection still
    # ends with the HogEx and carries mweb, an MWEB-active builder without MWEB
    # state returns nullopt (never a "segwit"-only template), and pins the
    # mainnet/testnet activation heights. Same folding rule.
    #
    # compact_block_mweb_relay_test.cpp: relay_mode_for (a HogEx block always
    # goes out as a full block: a v2 cmpctblock cannot carry mweb) and the
    # sendcmpct highest-version fold. Same folding rule.
    #
    # cmpct_v3_mweb_state_test.cpp: v3 (MWEB) compact blocks over the REAL
    # mainnet block 3200424 (ltc_mweb_cmpct_fixtures.hpp): wire format, HogEx
    # extraction, reconstruction and blocktxn completion carrying the mw::Block
    # into the same MWEB state as the full block, the full-block fallbacks,
    # forged/flipped/replayed commitments never becoming state, BIP 152 SipHash
    # keys, the 65535 limit and the sendcmpct announce order. Same folding rule.
    #
    # cmpct_litecoind_vector_test.cpp: BIP 152 short ids, parse and re-encoding
    # pinned to compact blocks litecoind 0.21.5.6 produced for a regtest block
    # (ltc_regtest_cmpct_fixtures.hpp documents how). Same folding rule.
    #
    # mweb_fetch_retry_test.cpp: the tip full-block fetch retry state machine
    # (schedule, one peer then all, cancel, re-arm, give-up cadence), the MWEB
    # window metrics and the seen-blocks LRU. Same folding rule.
    #
    # mweb_state_hash_binding_test.cpp: MWEB state is bound to the hash of its
    # block; the template builder HOLDs on a sibling's state and builds the
    # HogEx template on the tip's (real block 3200424). Same folding rule.
    #
    # utxo_order_test.cpp: embedded LTC blocks reach the UTXO set strictly in
    # height order (a REAL UTXOViewCache/UTXOViewDB through the utxo_order.hpp
    # helpers the full-block handler uses): out-of-order arrival, a wide gap,
    # a sibling reorg, a reorg while a fill is running, the connect-point check
    # (stale buffered blocks, a pipeline above the UTXO set, a UTXO set on
    # another branch), and the undo records a disconnect uses (#2059): spent
    # coins put back (intra-block spends included), the format-2 record bytes,
    # REAL mainnet blocks 3199539/3199540 disconnected byte-exact against
    # litecoind's coins (ltc_utxo_undo_fixtures.hpp). Same folding rule.
    #
    # mweb_next_header_test.cpp: the MWEB header of the next empty-body block
    # is built as libmw builds it (cumulative roots, txo count and kernel offset
    # carried; kernel root, kernel count and stealth offset zero), byte-equal to
    # REAL mainnet blocks 3200604 and litecoind's 3200605 template
    # (ltc_mweb_tx_fixtures.hpp). Same folding rule.
    #
    # mweb_p2_node_test.cpp: MWEB P2's node rules, walk, parent rules and
    # trailer (no libmw), on REAL mainnet block 3200572 changed one field at a
    # time; every V1 refusal is named by a P2 failure. Same folding rule.
    #
    # mweb_tx_wire_test.cpp: txs carrying an mw::Transaction (REAL mainnet
    # peg-in and peg-out) parse to the end of the message with litecoind's
    # txid / wtxid / locktime / re-encoding; truncation, trailing bytes and
    # malformed MWEB parts are refused; mw::Block bodies walk exactly with
    # CompactSize lengths; a block with MWEB data in a transaction is refused
    # (unexpected-mweb-data). Same folding rule.
    #
    # mempool_mweb_admission_test.cpp: the embedded LTC mempool refuses what
    # its empty-body MWEB blocks can never carry -- txs with an MWEB part
    # (REAL peg-in / peg-out), pegin outputs without a kernel, empty vin/vout,
    # a loose HogEx -- counted by code with the kernel fees given up. Same
    # folding rule.
    #
    # doge_template_gate_test.cpp: the embedded DOGE template never carries
    # txs its tip confirmed: a pool not cleaned for the tip yields a
    # coinbase-only template marked degraded (a sibling's body does not
    # count), and the merged-mining poll fetches again until it is clean.
    # Same folding rule.
    #
    # doge_utxo_lane_test.cpp: the embedded DOGE UTXO set follows the best
    # chain in height order and through reorgs (#2070): doge::coin::UtxoLane,
    # the object main_ltc.cpp's DOGE full-block and tip handlers call, over a
    # REAL UTXOViewCache/UTXOViewDB -- a taller heavier branch is a reorg,
    # out-of-order bodies connect in order, every block of a new branch is
    # connected, a legacy undo record rebuilds, and a child of a tx confirmed
    # only on the old branch never reaches the template without its parent.
    # Same folding rule.
    #
    # doge_utxo_full_test.cpp: the full DOGE UTXO set (doge::coin::UtxoLane,
    # Mode::Full, over doge_utxo_lane_harness.hpp): armed from height 1 in
    # order within the window, every block from best + 1 after a restart, the
    # mining gate closed until the set is built from genesis, a body spending
    # a coin the set does not hold refused. Same folding rule.
    #
    # tip_age_synced_test.cpp: the LTC and DOGE header chains' tip-age rule
    # (is_synced), the tip-age part of Core's IsInitialBlockDownload: synced
    # unless the tip is more than 86400 s behind the clock or more than
    # 7200 s ahead of it; the DOGE merged-mining backend serves work on a tip
    # up to 7200 s ahead. Same folding rule.
    #
    # doge_utxo_full_wiring_test.cpp: the rules main_ltc's DOGE handlers apply
    # through doge::coin::UtxoFullState (every copy of a deep body placed, the
    # pool's tip never 0, start live only near the tip, the swap on every
    # completion). Same folding rule.
    #
    # doge_mempool_validity_test.cpp: a tx reaches a DOGE template only when
    # priced against the set: a premature coinbase spend is refused at
    # admission, nothing is selected without a view, an orphan waits outside
    # the pool and is admitted priced when its parent is. Same folding rule.
    #
    # doge_hash_schedule_test.cpp: the DOGE block hash at every height below
    # the header checkpoint (doge::coin::HashSchedule), served only once the
    # hash chain links from genesis into the checkpoint. Same folding rule.
    #
    # doge_range_sync_test.cpp: the anchored, parallel hash schedule
    # (doge::coin::RangeSync): exact 2,000-header ranges between anchors, the
    # sequential sync as the fallback, the headers routing. Same folding rule.
    #
    # merged_refresh_request_test.cpp: MergedMiningManager::request_refresh
    # runs one merged-work poll at once (the DOGE tip handler's poke), without
    # the poll timer. Same folding rule.
    #
    # doge_template_budget_test.cpp: embedded DOGE templates dogecoind can
    # accept: a REAL DOGE TemplateBuilder template over a mempool above 1 MB,
    # within the merged-mining size budget, assembles (REAL AuxPoW and PPLNS
    # coinbase producers, 4,000 payees on both chains) to at most 1,000,000
    # bytes (bad-blk-length); curtime and mintime above the median time past
    # (time-too-old). Same folding rule.
    #
    # ltc_template_time_test.cpp: the embedded LTC template's curtime and
    # mintime are above the parent's median time past (time-too-old). Same
    # folding rule.
    #
    # ltc_template_underfill_test.cpp: the [EMB-LTC] UNDERFILL guard counts
    # the priced backlog only (an unpriced tx enters no template) and the
    # selection counts the priced txs no block on this view can carry yet
    # (template_left_out). Same folding rule: into the existing allowlisted
    # target.
    #
    # found_block_verify_test.cpp: the dashboard verdict on a found LTC block
    # and a found DOGE block (ltc::coin::found_block, the verifiers main_ltc
    # wires): a side-branch block is never confirmed, a block the chain never
    # saw is orphaned once the chain is 6 deep from its height, a live DOGE
    # tip is not a confirmation, a best-chain block confirms once 6 deep.
    # Same folding rule.
    #
    # found_block_rpc_view_test.cpp: the same verdict on an LTC parent block
    # in RPC mode (--no-embedded-ltc), over litecoind's best chain
    # (rpc_parent_verdict: getblockcount/getblockhash/getblockheader): a
    # side-branch or unseen block is orphaned 6 deep, a best-chain block
    # confirms 6 deep, RPC errors and a daemon that is down leave it pending.
    # Same folding rule.
    #
    # dashboard_found_block_test.cpp: one LTC find -> the same /recent_blocks
    # row on the finder (ltc::dashboard::row_from_submit, fed by the stratum
    # submit that minted the share) and on every peer (row_from_share, off the
    # gossiped share): BIP34 block height (never the share absheight), the
    # payout address (never raw pubkey-hash hex), the share's own hash (never
    # the winner's parent). Field share of LTC 3211872. Same folding rule.
    #
    # supersede_hint_equivalence_test.cpp (X1 A2): compute_supersede_hint with
    # its cheap filters first returns the identical hint as the previous order,
    # on random forests and full-length chains; descends_from equals
    # is_child_of. Same folding rule: into the existing allowlisted target.
    #
    # found_block_wiring_test.cpp: source-structural guard that main_ltc.cpp's
    # two LTC record sites use those builders and label the finder this_node.
    # Same folding rule.
    #
    # merged_found_record_test.cpp: a merged find on a stale job is recorded
    # as the block the share committed to (its hash and height from the
    # frozen snapshot), not the current work. Same folding rule.
    #
    # auxpow_tree_slot_test.cpp: merged-mining chain merkle tree slots are the
    # aux daemons' CAuxPow::getExpectedIndex (#2060): two chains {98, 1} at
    # {0, 1}, colliding ids grow the tree, every proof carries the index and
    # size the daemon checks. Same folding rule.
    #
    # merged_multi_aux_test.cpp: two or more aux chains: a find recovers its
    # chain's committed block and chain merkle branch from the leaves the
    # committed root was built from (stale jobs included), the proofs pass
    # CAuxPow::check, a root or chain that is not known fails closed, and the
    # one-chain (DOGE) bytes are pinned to the pre-fix path. Same folding rule.
    #
    # node_share_stats_test.cpp: the /local_stats node_shares counts (p2pool
    # get_stale_counts) and the V36 pplns_window, its half-life checked
    # against the payout decay table. Same folding rule.
    #
    # stale_report_test.cpp (#2250): the node's own orphan/DOA report in the
    # stale_info byte of its minted shares (p2pool work.py get_stale_counts /
    # get_work), the ledger over a real LTC chain, the job's ref_hash
    # committing to the byte, and the main_ltc wiring. Same folding rule: into
    # the existing allowlisted target.
    #
    # merged_aux_hardening_test.cpp: several aux chains under one parent: each
    # chain's createauxblock address is of its own chain and network; a hung,
    # failing or slow aux daemon drops out of that round's commitment (the
    # smallest tree over the chains left, as a V36 peer checks it) while the
    # others keep committing, with no lock held over the network; AuxChainRPC
    # deadlines, reconnect and backoff against a socket; the daemon's
    # submitblock answer is kept and a non-DOGE find follows its chain; each
    # chain's own block size limit; one slow or throwing submit neither delays
    # nor aborts the others; the chain merkle tree height is capped. Same
    # folding rule.
    #
    # merged_coinbase_verification_test.cpp: a share's merged coinbase is
    # rebuilt from the merged PPLNS weights at its previous share: the split
    # equals the p2pool oracle's on ported vectors, on-chain COMBINED-donation
    # coinbases re-serialize to their txids, the minted coinbase is the SINGLE
    # form the check rebuilds, other coinbases do not pass, the unmarked
    # commitment shape, the header chain id, the merged_payout_hash claim and
    # the log-only mode. Reads share_check.hpp and main_ltc.cpp through
    # C2POOL_IMPL_DIR. Same folding rule.
    #
    # merged_donation_kat_test.cpp: the aux coinbase's donation output pays the
    # single P2PKH key (c2pool/merged/merged_donation.hpp), the LTC providers
    # give the split that script, an old combined P2SH entry is folded into the
    # donation, the addresses follow from the bytes, and the LTC share donation
    # is unchanged. Reads main_ltc.cpp through C2POOL_IMPL_DIR. Same folding
    # rule.
    #
    # merged_rebuild_payouts_test.cpp: the merged work is always buildable: a
    # rebuild without payouts never commits to the parent's hash (keeps the
    # last block on the same parent, else no commitment), a stale rebuild is
    # not frozen under a newer template, and MergedPayoutSource produces the
    # payouts while the tracker lock is busy. Same folding rule.
    #
    # doge_auxpow_witness_test.cpp: the AuxPoW parent (LTC) coinbase read as
    # Dogecoin Core reads it, witness allowed: REAL mainnet 'headers' entries
    # whose parent coinbase carries the BIP144 witness (h4715979, h5080796,
    # h5641398, h6101857; doge_headers_witness_fixtures.hpp) parse to their
    # count and link, re-emit byte-identical, the stripped form still parses,
    # the txid stays witness-stripped, flag 8 and empty witnesses are refused.
    # Same folding rule.
    #
    # coin_dial_in_flight_test.cpp: the coin-daemon P2P driver (NodeP2P, the
    # merged CoinBroadcaster's slots too) has one dial in flight, a stopped
    # driver closes a late connection, a dropped slot is stopped, and a dial
    # that ends lets the next tick dial (real sockets on 127.0.0.1). Same
    # folding rule.
    #
    # won_block_delivery_test.cpp: a won LTC or DOGE block at the stop: the
    # ping after it, the answers to requests for it (getblocktxn; getdata of
    # the type of the bytes sent, once), the drain ending at the last pong,
    # the merged broadcaster's view of its slots, and main_ltc.cpp's relays
    # and drain (read through C2POOL_IMPL_DIR). Same folding rule.
    #
    # doge_p2p_raw_parser_test.cpp: NodeP2P with a raw (AuxPoW) parser: what
    # it cannot read is delivered by no standard-parse fallback. Same
    # folding rule.
    #
    # doge_headers_parse_test.cpp: a 'headers' message that does not parse to
    # its end yields the clean prefix (entries that link) and truncated_at,
    # never garbage that reads like another chain; the parent coinbase params
    # (wire: witness, no MWEB; txid: stripped). Same folding rule.
    #
    # doge_schedule_witness_test.cpp: the hash schedule fed the parse of the
    # captured witness-coinbase batches (h4715979, h5080796, h5641398,
    # h6101857) extends by the whole batch; an asked peer's answer cuts
    # nothing. Same folding rule.
    #
    # template_gap_gate_test.cpp: the embedded LTC template takes the pool's
    # txs only on a UTXO view at the tip, else it is coinbase + HogEx on the
    # tip, served (#2136): back-to-back blocks, a reorg across a same-height
    # sibling, a tx its parent confirmed relayed again, a stuck heal or a
    # body nobody serves all yield work on the tip; without the tip's MWEB
    # state the MWEB HOLD stays (REAL HeaderChain, Mempool,
    # UTXOViewCache/UTXOViewDB, MWEBTracker), core::coin::template_pool_gate,
    # and the 32-block cleaned_for window. Same folding rule.
    #
    # doge_header_pow_conformance_test.cpp: the DOGE header chain's conformance
    # to Dogecoin Core 1.14.9 through the real P2P paths (a compact block is
    # fetched whole on an AuxPoW chain; the checked parser; real mainnet
    # headers; the late-legacy rule). Same folding rule.
    #
    # header_pow_always_test.cpp / doge_header_pow_test.cpp: every header's
    # proof of work above the checkpoint is verified whatever height a peer
    # reports (LTC scrypt; DOGE scrypt before AuxPoW and for unflagged
    # headers, the AuxPoW proof where the P2P parsers read it), a pinned
    # checkpoint height takes only its block, the reported height is bounded
    # (core::coin::PeerHeightGate), headers a store holds unverified are
    # verified at load (LTC), and the check's cost per header. Mined test
    # headers: ltc_mined_headers.hpp. Same folding rule.
    #
    # mempool_relay_quorum_test.cpp: relay eligibility at template selection
    # (Mempool::enable_relay_quorum over core::coin::TxAnnounceQuorum): a tx
    # one peer relayed never reaches the LTC selection or the DOGE template;
    # the protected peer alone, or 2 network groups, qualify it; a child waits
    # with its parent; the quorum's records follow every removal path; the
    # stored copy (by wtxid) is what must qualify. Same folding rule.
    #
    # relay_peer_wiring_test.cpp: the peer side of relay eligibility: the tx
    # handler takes only what it asked for (the local daemon's slot takes
    # unrequested txs); over loopback sockets, a broadcaster's daemon counts
    # as protected only once handshaked (version, then verack). Same folding
    # rule.
    #
    # mempool_check_transaction_test.cpp: Core CheckTransaction at LTC and
    # DOGE admission (core::coin::check_transaction): a tx spending one
    # outpoint twice is refused and, placed in the pool anyway, never
    # selected; each chain's MAX_MONEY at its boundary. Same folding rule.
    #
    # mempool_memory_bounds_test.cpp: the pool's memory bounds: the entry
    # cap, the size cap in base + witness bytes, the unanchored class (100
    # entries, random eviction, 20-minute expiry, descendants with it), a
    # block's conflict with its descendants, the extra-txn ring, and the
    # gauges against a recount. Same folding rule.
    #
    # mempool_feerate_index_test.cpp: one feerate-index node per priced
    # entry through a block's conflict, the unpricing it causes and the
    # reprice. Same folding rule.
    #
    # mempool_unlocked_lookups_test.cpp: the pool's block-path passes look
    # their coins up with no pool lock held (copy, look up, decide), equal
    # the locked rule with nothing moving, act only on the entry they
    # copied, and re-run or skip when the view moved. Same folding rule.
    #
    # mempool_final_tx_test.cpp: the embedded LTC mempool and template take
    # only txs final in the next block (litecoind IsFinalTx, #2137 S1):
    # admission refuses non_final at the tip's height + 1 / MTP, the
    # template selects at its own height / its parent's MTP (a child stays
    # out with its parent), coinbase maturity at the template's height in the
    # selection and at the next block's at admission, and priced_changes()
    # moves exactly when a tx is priced (the tx-triggered refresh). Same
    # folding rule.
    #
    # ltc_fd_plan_test.cpp: the fd limit split between the stores and the
    # sockets (doge::coin::FdPlan, #2137): the caps fit at every limit and keep
    # their floors, nothing changes at 65536, the tables are mapped and the
    # caps lowered at 256, and at a 256 soft limit the stores under reads and
    # compaction beside every socket the plan allows stay under it. Same
    # folding rule.
    #
    # ltc_full_view_prices_old_inputs_test.cpp: the full LTC UTXO view (#2137
    # S2): a coin from block 1 priced and selected with it, left unpriced by
    # the accrual view; utxo_stats_ltc is litecoind 0.21.4's gettxoutsetinfo
    # (and, with C2POOL_LTC_REGTEST_UTXO, matches litecoind's on its chain).
    # ltc_utxo_lane_rerun_test.cpp / ltc_utxo_full_rerun_test.cpp: the DOGE
    # lane suites run again on LTC's keep, limits and tags (the lane is
    # core::coin's). Same folding rule.
    #
    # mempool_bip68_test.cpp: BIP68 relative lock-times (Litecoin Core
    # CalculateSequenceLocks / EvaluateSequenceLocks / CheckSequenceLocks,
    # #2138): the lock pair at its height and 512 s boundaries, the disable
    # flag, version 1; admission refuses non_bip68_final at the next block
    # (an in-pool parent at its height); the REAL TemplateBuilder selects at
    # its own height and its parent's MTP and re-evaluates on the next tip;
    # none on DOGE (its CSV deployment never activated); the median time
    # past by height after a fast-start checkpoint. Same folding rule.
    #
    # utxo_view_stats_test.cpp: /local_stats ltc_utxo (#2137): the anchor,
    # depth and completeness of the UTXO view the template prices against
    # (sync state, else the anchor this process observed, else unknown) and
    # the admission counters of what it cannot price. Same folding rule.
    #
    # mweb_ext_import_test.cpp: the hybrid MWEB extension's import (#2137 S3):
    # litecoind's getblocktemplate parsed and checked against c2pool's own
    # MWEB state on REAL mainnet data (the 3200605 template on 3200604, block
    # 3200601's peg-in and peg-out, block 3200603 on the state derived from
    # 3200601), one refusal per check, the source's /local_stats block. Same
    # folding rule.
    #
    # mweb_ext_poller_test.cpp: its getblocktemplate poller (#2137 S3): the
    # schedule (tip change, 5 s period, 0.5 s retry, error back-off), the
    # worker thread, the fetch bounded by its timeout (a local JSON-RPC
    # server, a silent one, a closed port). Same folding rule.
    #
    # template_mweb_ext_merge_test.cpp: the extension merged into the REAL
    # TemplateBuilder (#2137 S3): none mode byte-identical to the S0+S1 head,
    # litecoind's peg-ins first and its HogEx last with the pool's selection
    # in between (no double spend, no repeat, a child after its parent), the
    # fees, every fallback the empty-body template, only full templates
    # import, the selection budget. Same folding rule.
    #
    # hogaddr_spend_guard_test.cpp: only the next block's HogEx spends the
    # tip's HogAddr (HogEx output 0): the template's selection starts with the
    # HogEx's inputs spent and never spends a HogAddr coin, and admission
    # refuses a HogAddr input (hogaddr_spend). REAL tip 3200604 and its MWEB
    # state, REAL Mempool and UTXOViewCache/UTXOViewDB. Same folding rule.
    #
    # template_sigop_budget_test.cpp: the block sigop budget of the embedded
    # LTC and DOGE templates: Core's counting (GetSigOpCount, the P2SH redeem
    # script, CountWitnessSigOps, GetTransactionSigOpCost) reproducing
    # litecoind's per-entry "sigops" on its REAL 3200605 template, the
    # selection's boundary (exactly the limit, 1 over), the coinbase
    # reservation, DOGE's own rules and 20,000 limit. Same folding rule.
    #
    # merged_weights_threads_test.cpp: the PPLNS weight caches under
    # concurrent readers (the merged-mining RPC thread and the IO thread both
    # in get_merged_payout_weights under the shared tracker lock: SIGSEGV in
    # WeightsSkipList::query, 2026-11-06). The skip lists serialize their
    # queries; the DOGE-sync reproducer (refresh_aux_work -> rebuild ->
    # payout weights against the tip-payout cache, ref_hash and the
    # think/share-add path) equals a single-threaded replay and is
    # ThreadSanitizer-clean; the weights and the merged coinbase are pinned
    # to the pre-fix bytes; every tracker copy takes the cache lock. Same
    # folding rule.
    #
    # gentx_mismatch_dump_test.cpp: a share whose coinbase does not match
    # the PPLNS payouts is refused with a few log lines; the window-sized
    # dump runs only with C2POOL_LTC_GENTX_DUMP=1, at most 5 times a
    # process. Same folding rule.
    #
    # share_v3601_flag_day_test.cpp: share version 3601, the flag day: the
    # version follows from the share's timestamp (not the ratchet), the
    # boundary skips the 60% switch gate (V35 -> V36 keeps it), straddling
    # and reorgs across the day, a 3601 share reloads as one and an old node
    # cannot load it, peers below protocol 3601, and the AuxPoW commitment
    # rule enforced for 3601 shares only. Same folding rule.
    #
    # share_v3601_rewrap_test.cpp: a share re-wrapped under the other type
    # number (36 <-> 3601; the hash does not commit to it) is dropped by the
    # share handlers before the tracker, in both directions; a duplicate copy
    # never replaces the relay bytes of the held share; LevelDB loads use the
    # same check. Real NodeImpl phase 2. Same folding rule.
    #
    # best_share_hash_lock_test.cpp: NodeImpl::best_share_hash() reads the
    # tracker under the reader discipline (direct on the compute thread, a
    # shared try-lock elsewhere, the published verified best while busy, the
    # caller's guard when it holds one), driven on a REAL ltc::NodeImpl against
    # a compute thread moving the best share. Same folding rule.
    #
    # redistribute_split_test.cpp: --redistribute split (the default): a share
    # of work the node cannot attribute pays the node owner with donation
    # 32768/65535, and PPLNS gives the owner and the donation half of its
    # weight each, on the parent (V36 decayed weights) and on DOGE (flat
    # merged weights, the share's merged address), for V36 and 3601 shares.
    # REAL ShareTracker. Same folding rule.
    #
    # redistribute_script_type_test.cpp: a redistribution recipient taken from
    # an address share keeps the (hash, type) the share carries; a P2WSH / P2TR
    # / bare script is not a recipient (never its first bytes as P2PKH). Same
    # folding rule.
    #
    # solo_payouts_test.cpp: --solo pays each miner to its login's own script
    # (P2SH, P2WPKH, P2WSH, P2TR; never P2PKH of a script hash, never the zero
    # key) and the outputs add up to the subsidy. Same folding rule.
    #
    # fill_budget_kat_test.cpp: G2 fill-budget token bucket (underfill ramp, port
    # of p2pool-merged-v36 fillbudget.py) -- grant() is a pure read, settle() the
    # one debit, floor = legacy 50 kB in every state. Same folding rule.
    #
    # fill_budget_runtime_kat_test.cpp: G2 runtime owner (EmbeddedCoinNode) --
    # grant per work event, settle on share FOUND, reset on parent change, ramp
    # back above the floor; settle key == core ShareCreationParams branch.
    #
    # head_score_block_solution_test.cpp: think() head selection as in
    # p2pool-merged-v36 (data.py:1690-1696, 2933-2967): a head whose share
    # solved an LTC block is punish -1, one share of work ahead of an
    # equal-work sibling and level with a branch one share longer; a full tie
    # goes to the larger hash; Phase 5 walks back only while punish > 0; a
    # merged-only (DOGE) solution earns nothing. REAL ShareTracker::think().
    # Same folding rule.
    #
    # node_fee_job_target_test.cpp: --fee pays the operator the fee. A node-fee
    # job (decide_job_payout gave its payout to the operator) has its miner's
    # share bits (the login's rate key -> job_desired_share_target ->
    # the REAL ShareTracker::compute_share_target band clip), and over many
    # seeded jobs the operator's expected PPLNS weight equals the jobs the fee
    # drew (was ~0.64 of them; field 0.08% of the block for --fee 1). Same
    # folding rule.
    #
    # best_share_refresh_test.cpp: c2pool-ltc's best-share fan-out
    # (impl/ltc/best_share_refresh.hpp) runs the miners' work in the call and
    # the tip-driven dashboard feeds, then a window drop, as their own handler
    # on the main loop: one pass for the latest change, none on a busy
    # sharechain (it runs again). REAL io_context + core::LatestEventPass,
    # recording web server. Same folding rule.
    #
    # local_share_block_hook_test.cpp: a locally minted share that solves a
    # block reaches the found-block and merged-block hooks with the share
    # readable. notify_local_share verifies under its own EXCLUSIVE lock and
    # the hooks read through read_tracker(): a shared try-lock by the owning
    # thread (undefined; glibc refuses it) made them bail. The startup block
    # scan fires the same hooks under its own shared guard and now reads
    # through it too. REAL NodeImpl, REAL minted and verified share. Same
    # folding rule.
    #
    # think_best_change_notify_test.cpp + think_gate_test.cpp: every
    # best-share change reaches m_on_best_share_changed once — one made by
    # clean_tracker Step 1 (compared away by Step 4) included, re-advertised
    # to the peers as after a think — and a
    # run_think() skipped while a cycle holds the slot is served by one think
    # from the cycle's epilogue (the #854 pending re-think, ported from DASH).
    # The think watchdog is log-only (a wedged cycle keeps its slot), and a
    # clean that loses the slot to a think runs once from that think's epilogue.
    # A dispatch that throws gives the slot back.
    # REAL NodeImpl with its compute thread and a test io_context, plus the
    # slot protocol under thread contention. Same folding rule.
    #
    # ltc_stratum_merkle_fold_test.cpp: core compute_merkle_branches over the
    # embedded template's m_hashes folds back to the txid merkle root
    # [coinbase, tx1..txN], N = 0..9 and 33. Same folding rule.
    #
    # ltc_stratum_job_header_test.cpp: an LTC stratum job is one template
    # unit: MiningInterface sets WorkSnapshot::has_header with the header of
    # the template its coinbase was built from (none from a template without
    # a non-zero parent, non-zero bits and a height), and under the LTC
    # default config (require_job_snapshot) a job without one is not served
    # and a served job carries the snapshot's header, through a real
    # core::StratumServer on 127.0.0.1. Same folding rule.
    #
    # clean_drop_tails_test.cpp: clean_tracker's drop-tails step with a
    # per-pass head-height cache (clean_drop_tails.hpp, X1 A3): master's loop
    # verbatim against it over random forests, the safety net, the REAL
    # NodeImpl::clean_tracker pass, and (C2POOL_REPLAY_STORE_LTC set) a
    # recorded store. Same folding rule.
    #
    # drop_tails_hint_test.cpp (#2263): the supersede hint Step 3 hands to
    # drop_tails keeps the challenger's bottom only for a non-null key that
    # is not the incumbent's own segment (the incumbent taken after Step 1's
    # think), with real compute_supersede_hint hints at CHAIN_LENGTH 400; and
    # source pins on the Step 3 call and the hint's key. Same folding rule.
    #
    # script_flags_test.cpp: the LTC/DOGE consensus script-flag tables
    # (impl/{ltc,doge}/coin/script_flags.hpp) pinned on both sides of every
    # activation height against litecoind's GetBlockScriptFlags and dogecoind's
    # ConnectBlock. Same folding rule.
    #
    # script_vectors_test.cpp: Litecoin Core's and Dogecoin Core v1.14.9's own
    # script_tests / tx_valid / tx_invalid / sighash vectors (vectors/, see
    # vectors/README.md) plus BIP341's wallet vectors, run through the Bitcoin
    # Core v27.2 interpreter vendored in btclibs_script, directly and through
    # core::coin::verify_tx_scripts. Same folding rule.
    #
    # mempool_script_verify_test.cpp (+ script_spend_fixtures.cpp, spends
    # signed by libsecp256k1 in a btclibs-only TU): the LTC/DOGE pool's
    # script checks on its own worker (prevouts from the view or an in-pool
    # parent, the next block's flags, a template takes a tx only once its
    # scripts passed), the punish split (P2SH-only re-check), refusals kept
    # by wtxid until the tip changes, Core's weight and sigop bounds per
    # chain, results for entries no longer there, a pool destroyed with
    # checks pending, the bounded queue, the required-and-unset pool, and
    # main_ltc's wiring of both pools. Same folding rule.
    #
    # script_verify_api_test.cpp: core::coin::verify_tx_scripts and
    # verify_input_script driven with spends signed here by libsecp256k1
    # (P2PKH, P2WPKH, P2TR key path, P2SH multisig, malformed requests).
    # Same folding rule.
    # utxo_write_watch_test.cpp: the c2pool-ltc watchdog rule for a silent io
    # thread (abort past 30 s outside marked UTXO writes or past 300 s in all;
    # a stall line per check while it waits), writes held open by a test
    # thread, and main_ltc.cpp's wiring of the mark at each write to the LTC
    # UTXO store and to the small DOGE set on the io thread, in the io pulse
    # and in the external watchdog. Reads
    # main_ltc.cpp through C2POOL_IMPL_DIR. Same folding rule.
    #
    # One source per line, sorted: concurrent PRs then edit different lines and stop conflicting (#908).
    # round_segment_wiring_test.cpp: the round segment of each LTC found block
    # (#1830, impl/ltc/round_segment_wiring.hpp) through the ordered
    # round-record queue. A record site only queues a report; the queue's drain
    # walks under the tracker's read guard, oldest start share first, and
    # writes after releasing it; a busy tracker and a minted share not held
    # yet are tried again by a timer; a block without a share has no finder;
    # every reported block gets a segment; drain_now() records what is
    # pending. REAL NodeImpl, share chain and LevelDB; the record sites, the
    # queue and the shutdown drain of main_ltc.cpp through C2POOL_IMPL_DIR.
    # Same folding rule.
    #
    add_executable(share_test
        auto_ratchet_blocked_by_test.cpp
        # auto_ratchet_shared_lock_test.cpp: get_share_version from several
        # threads under a shared tracker lock, as the IO and PPLNS pre-compute
        # threads call it: one transition and one state-file write, a new
        # height counted once by several readers, 0 reports under
        # ThreadSanitizer.
        auto_ratchet_shared_lock_test.cpp
        auto_ratchet_sim_test.cpp
        # auto_ratchet_state_file_test.cpp (#920): every save writes
        # "min_distinct_origins": 2; a file without it loads its ACTIVATED as
        # VOTING (count cleared) and keeps its CONFIRMED; a file is read whole
        # or not at all.
        auto_ratchet_state_file_test.cpp
        auto_ratchet_tail_guard_test.cpp
        auxpow_tree_slot_test.cpp
        best_share_hash_lock_test.cpp
        broadcast_lock_discipline_test.cpp
        broadcast_tx_completeness_test.cpp
        build_stops_test.cpp
        # chain_generation_paths_test.cpp: the LTC paths that change the share
        # chains (add, verified add, drop tails, head GC, bad-share removal,
        # clear_unowned) change their generation(), on that chain only.
        chain_generation_paths_test.cpp
        chain_topology_endpoints_kat_test.cpp
        chain_walk_window_test.cpp
        clean_drop_tails_test.cpp
        cmpct_litecoind_vector_test.cpp
        cmpct_v3_mweb_state_test.cpp
        compact_block_merkle_test.cpp
        compact_block_mweb_relay_test.cpp
        dashboard_found_block_test.cpp
        # deferred_mint_ltc_test.cpp: a solve that finds the tracker's lock taken
        # waits and becomes the same share; every solve is counted in one place.
        deferred_mint_ltc_test.cpp
        desired_request_pacer_test.cpp
        desired_version_tally_test.cpp
        doge_auxpow_witness_test.cpp
        doge_hash_schedule_test.cpp
        doge_header_pow_test.cpp
        doge_header_pow_conformance_test.cpp
        doge_headers_parse_test.cpp
        doge_mempool_validity_test.cpp
        doge_p2p_raw_parser_test.cpp
        coin_dial_in_flight_test.cpp
        won_block_delivery_test.cpp
        doge_range_sync_test.cpp
        doge_schedule_witness_test.cpp
        doge_template_budget_test.cpp
        doge_template_gate_test.cpp
        doge_template_underfill_test.cpp
        doge_utxo_full_test.cpp
        doge_utxo_full_wiring_test.cpp
        doge_utxo_lane_test.cpp
        drop_tails_hint_test.cpp
        emergency_decay_overflow_test.cpp
        explorer_self_addresses_test.cpp
        f11_donation_invariance_test.cpp
        fill_budget_kat_test.cpp
        fill_budget_runtime_kat_test.cpp
        found_block_peer_txid_test.cpp
        found_block_rpc_view_test.cpp
        found_block_verify_test.cpp
        found_block_wiring_test.cpp
        gentx_mismatch_dump_test.cpp
        head_retention_test.cpp
        head_gc_test.cpp
        head_score_block_solution_test.cpp
        header_pow_always_test.cpp
        # header_low_work_test.cpp: which headers the LTC and DOGE chains store (work, time)
        header_low_work_test.cpp
        hogaddr_spend_guard_test.cpp
        host_port_args_test.cpp
        ingest_bounds_test.cpp
        ingest_convergence_test.cpp
        ingest_ownership_test.cpp
        invalid_pow_score_test.cpp
        # io_chain_reads_lock_test.cpp: the version handler's best share and a
        # share reply's oldest parent read the chain under the tracker lock taken
        # with try_to_lock (busy: download runs, no parent this cycle); a churn
        # case for ThreadSanitizer. Reads node.cpp through C2POOL_IMPL_DIR.
        io_chain_reads_lock_test.cpp
        # io_phase_verified_counts_test.cpp: run_think()'s IO phase reads the
        # verified chain only through counts taken under the tracker lock; a
        # mint while the epilogue runs (a case for ThreadSanitizer). Reads
        # node.cpp through C2POOL_IMPL_DIR.
        io_phase_verified_counts_test.cpp
        legacy_addrme_self_probe_test.cpp
        listen_port_guard_test.cpp
        best_share_refresh_test.cpp
        local_share_block_hook_test.cpp
        ltc_explorer_setting_test.cpp
        ltc_fd_plan_test.cpp
        ltc_full_view_prices_old_inputs_test.cpp
        ltc_gentx_golden_kat_test.cpp
        ltc_stratum_job_header_test.cpp
        ltc_stratum_merkle_fold_test.cpp
        ltc_template_time_test.cpp
        ltc_template_underfill_test.cpp
        ltc_utxo_full_rerun_test.cpp
        ltc_utxo_lane_rerun_test.cpp
        mempool_bip68_test.cpp
        mempool_check_transaction_test.cpp
        mempool_feerate_index_test.cpp
        mempool_unlocked_lookups_test.cpp
        mempool_memory_bounds_test.cpp
        mempool_final_tx_test.cpp
        mempool_mweb_admission_test.cpp
        mempool_mweb_entries_test.cpp
        mempool_relay_quorum_test.cpp
        mempool_script_verify_test.cpp
        relay_peer_wiring_test.cpp
        merged_aux_hardening_test.cpp
        merged_coinbase_verification_test.cpp
        merged_donation_kat_test.cpp
        merged_found_record_test.cpp
        merged_multi_aux_test.cpp
        merged_payout_hash_memo_test.cpp
        merged_rebuild_payouts_test.cpp
        merged_refresh_request_test.cpp
        merged_weights_threads_test.cpp
        mweb_ext_import_test.cpp
        mweb_ext_poller_test.cpp
        mweb_fetch_retry_test.cpp
        mweb_next_header_test.cpp
        mweb_p2_node_test.cpp
        mweb_state_hash_binding_test.cpp
        mweb_tx_wire_test.cpp
        node_fee_job_target_test.cpp
        node_share_stats_test.cpp
        own_share_reject_marks_test.cpp
        parent_fetch_rotation_test.cpp
        peer_block_pow_carry_test.cpp
        per_peer_ingest_test.cpp
        pool_rate_head_select_test.cpp
        # ratchet_recount_test.cpp: the AutoRatchet steps only at the node's
        # best read under the tracker guard (ratchet_entry.hpp): a job's
        # previous share is read for its timestamp only, a historical share
        # is read and never stepped, a skipped sample is owed; the count in
        # ACTIVATED equals the counting rule fed the samples taken (rising
        # depth, prune plateau, sibling, revert, restart); one 3601 flag-day
        # decision per job; source pins of the wiring; 0 reports under
        # ThreadSanitizer with jobs, ticks, readers and the timer together.
        ratchet_recount_test.cpp
        redistribute_script_type_test.cpp
        redistribute_split_test.cpp
        remembered_txs_cap_test.cpp
        restart_reload_window_test.cpp
        restart_reorg_supersede_test.cpp
        round_segment_wiring_test.cpp
        script_flags_test.cpp
        script_spend_fixtures.cpp
        script_vectors_test.cpp
        script_verify_api_test.cpp
        segwit_none_value_test.cpp
        self_connection_ban_test.cpp
        # share_gate_wiring_test.cpp: the share gate (core/share_gate.hpp) on
        # the real node: its record is fed by the version handler, the share
        # requests, the store, think() and the end of a link; main_ltc.cpp
        # sets the gate before its io_context runs and the mint asks it.
        share_gate_wiring_test.cpp
        one_link_per_peer_test.cpp
        # loopback_self_dial_test.cpp: a real node dials its own 127.0.0.1
        # listen address, once, 20 times, two at once; nothing is left and the
        # node links to another node after (a case for AddressSanitizer).
        loopback_self_dial_test.cpp
        network_plan_test.cpp
        serve_marked_shares_test.cpp
        send_shares_lock_test.cpp
        bootstrap_hosts_test.cpp
        share_address_all_upper_test.cpp
        share_contents_end_test.cpp
        share_fetch_failover_test.cpp
        share_message_unpack_bounds_test.cpp
        share_remove_owns_data_test.cpp
        share_test.cpp
        share_v3601_flag_day_test.cpp
        share_v3601_rewrap_test.cpp
        sharereq_busy_wait_test.cpp
        solo_payouts_test.cpp
        stale_report_test.cpp
        supersede_hint_equivalence_test.cpp
        template_gap_gate_test.cpp
        template_hogex_survives_truncation_test.cpp
        template_mweb_ext_merge_test.cpp
        template_sigop_budget_test.cpp
        template_topology_spend_test.cpp
        think_best_change_notify_test.cpp
        think_gate_test.cpp
        think_kick_thread_test.cpp
        tip_age_synced_test.cpp
        utxo_order_test.cpp
        utxo_view_stats_test.cpp
        utxo_write_watch_test.cpp
        version_switch_floor_test.cpp
        wirecompat_runtime_test.cpp
    )
    target_link_libraries(share_test PRIVATE
        GTest::gtest_main GTest::gtest
        core ltc
    )
    target_link_libraries(share_test PRIVATE c2pool_payout c2pool_merged_mining c2pool_hashrate c2pool_storage ltc_coin pool)  # OBJECT-lib SCC direct-naming (#22/#39)
    # core_utxo: gettxoutsetinfo (utxo_stats_ltc) for the full LTC view's KAT (#2137 S2).
    target_link_libraries(share_test PRIVATE core_utxo)
    target_link_libraries(share_test PRIVATE core_script_verify)  # script_*_test.cpp
    # #1131 source-structural KAT: verified.remove(bad) must borrow (owns_data=false),
    # not own — folded into this EXISTING allowlisted target (no new executable).
    target_compile_definitions(share_test PRIVATE
        LTC_SHARE_TRACKER_SRC="${CMAKE_CURRENT_SOURCE_DIR}/../share_tracker.hpp"
        C2POOL_IMPL_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../.."   # #1129 5-lane structural guard
        C2POOL_SCRIPT_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/vectors")  # script_vectors_test.cpp

    include(GoogleTest)
    include_directories(${gtest_SOURCE_DIR}/include ${gtest_SOURCE_DIR})
    gtest_add_tests(share_test "" AUTO)

    # ltc_walk_replay_test: differential replay of X1 stage A1 (get_chain's
    # bounds check by has_depth) over a RECORDED LTC mainnet share chain, old
    # and new code side by side, every output byte-compared: heights, lasts,
    # chains, think(), PPLNS / merged payouts, and the drop-tails step.
    # L1 runs the committed topology fixture (fixtures/); L2 the full store
    # named by C2POOL_REPLAY_STORE_LTC (skipped when unset). Listed in
    # build.yml's --target allowlists.
    # merged_payout_hash_memo_replay_test.cpp: the compute_merged_payout_hash
    # memo against the direct computation over the same fixture (L1) and the
    # same recorded store (L2, $C2POOL_REPLAY_STORE_LTC).
    add_executable(ltc_walk_replay_test
        merged_payout_hash_memo_replay_test.cpp
        walk_replay_test.cpp
    )
    target_link_libraries(ltc_walk_replay_test PRIVATE
        GTest::gtest_main GTest::gtest
        core ltc
        c2pool_payout c2pool_merged_mining c2pool_hashrate c2pool_storage ltc_coin pool)
    target_compile_definitions(ltc_walk_replay_test PRIVATE
        LTC_REPLAY_FIXTURE="${CMAKE_CURRENT_SOURCE_DIR}/fixtures/ltc_sharechain_topology_mainnet_20261127.txt")
    gtest_add_tests(ltc_walk_replay_test "" AUTO)
endif()

if (BUILD_TESTING)
    # G3a populated-block production harness (PR #679, LTC parent + DOGE merged-aux).
    # Standalone check()-based main() -- depends only on the header-only
    # core::version_gate SSOT; ctest-registered here so the G3a gate is non-hollow.
    add_executable(ltc_g3a_populated_test g3a_populated_block_regtest_test.cpp)
    target_include_directories(ltc_g3a_populated_test PRIVATE ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/src/btclibs)
    add_test(NAME LtcG3aPopulated COMMAND ltc_g3a_populated_test)
endif()

if (BUILD_TESTING AND GTest_FOUND AND NOT MSVC)
    # ltc_mweb_zkp_kat: the vendored secp256k1-zkp
    # (src/impl/ltc/third_party/secp256k1-zkp) and the system libsecp256k1 in
    # one binary. Its own executable, listed in build.yml.
    #   mweb_zkp_kat_test.cpp: the vendored library verifies the bulletproofs
    #     of the MWEB outputs of mainnet block 3200603 with litecoind's call.
    #   mweb_zkp_two_library_test.cpp (+ _zkp.cpp): both libraries verify and
    #     sign a fixed ECDSA vector, and each name resolves to its own library.
    # The vendored library's globals carry the c2pool_zkp_ prefix (checked by
    # nm when it is built), which is what lets the two share a binary. Not
    # built with MSVC: the library has no MSVC build in CI and its nm check
    # cannot run there.
    add_executable(ltc_mweb_zkp_kat
        mweb_zkp_kat_test.cpp
        mweb_zkp_two_library_test.cpp
        mweb_zkp_two_library_zkp.cpp)
    target_include_directories(ltc_mweb_zkp_kat PRIVATE ${SECP256K1_INCLUDE_DIRS})
    target_link_libraries(ltc_mweb_zkp_kat PRIVATE
        ltc_secp256k1_zkp ${SECP256K1_LIBRARIES} ${CMAKE_DL_LIBS}
        GTest::gtest_main GTest::gtest)
    # The symbol-resolution case reads the system library's file name with
    # dladdr, which needs it to be a shared library. PIC so that the address
    # of a shared-library function is its address in that library.
    set(_zkp_sys_shared 0)
    if (SECP256K1_LIBRARIES MATCHES "\\.(so|dylib)(\\.[0-9]+)*$")
        set(_zkp_sys_shared 1)
    endif()
    target_compile_definitions(ltc_mweb_zkp_kat PRIVATE
        C2POOL_ZKP_SYSTEM_SECP256K1_SHARED=${_zkp_sys_shared})
    set_target_properties(ltc_mweb_zkp_kat PROPERTIES POSITION_INDEPENDENT_CODE ON)
    # mweb_native_kat_test.cpp: the vendored libmw (../mweb_native) on
    # mainnet MWEB blocks (ltc_mweb_native_fixtures.hpp), in the same binary
    # as c2pool's btclibs, whose HexStr and EncodeBase64 have the names of
    # Litecoin code inside the libmw object. Linux only, as that object.
    # mweb_p2_native_kat_test.cpp: MWEB P2's libmw steps on the same blocks,
    # and the peg-check port against libmw's own BlockValidator (C-2).
    if (TARGET ltc_mweb_native)
        target_sources(ltc_mweb_zkp_kat PRIVATE mweb_native_kat_test.cpp mweb_p2_native_kat_test.cpp)
        target_link_libraries(ltc_mweb_zkp_kat PRIVATE ltc_mweb_native btclibs)
        # The libmw object's symbol checks (G1, G2, G4), run on the built
        # object as well as when it is made.
        add_test(NAME LtcMwebNativeSymbols
                 COMMAND ${CMAKE_COMMAND} ${LTC_MWEB_NATIVE_CHECK_ARGS})
    endif()
    gtest_add_tests(ltc_mweb_zkp_kat "" AUTO)
endif()

# The advisory libmw check of MWEB block copies (#2137): the advisor
# (../coin/mweb_advisor.hpp) and its helper process (../mweb_check), end to
# end. Built where the helper is (Linux, glibc 2.34+); listed in build.yml
# with c2pool-ltc-mweb-check.
#   ltc_mweb_check_test_helper: a stand-in helper for each way a helper can
#     fail; it links the production first statements and no libmw.
#   ltc_mweb_advisor_kat: mweb_advisor_kat_test.cpp, the real helper on
#     mainnet MWEB blocks and the test helper's kinds;
#     mweb_state_client_kat_test.cpp, the node's side of the state process.
#   LtcMwebNoLibmwInNode: c2pool-ltc defines no libmw facade symbol and no
#     zkp symbol, and needs no such library.
if (BUILD_TESTING AND GTest_FOUND AND LTC_MWEB_CHECK_BUILT)
    add_executable(ltc_mweb_check_test_helper mweb_check_test_helper.cpp)
    target_link_libraries(ltc_mweb_check_test_helper PRIVATE ltc_mweb_check_prologue)
    ltc_mweb_check_drop_forced_include(ltc_mweb_check_test_helper)

    add_executable(ltc_mweb_advisor_kat mweb_advisor_kat_test.cpp mweb_state_client_kat_test.cpp)
    target_link_libraries(ltc_mweb_advisor_kat PRIVATE
        GTest::gtest_main GTest::gtest
        core ltc
        c2pool_payout c2pool_merged_mining c2pool_hashrate c2pool_storage ltc_coin pool)
    add_dependencies(ltc_mweb_advisor_kat c2pool-ltc-mweb-check ltc_mweb_check_test_helper)
    target_compile_definitions(ltc_mweb_advisor_kat PRIVATE
        LTC_MWEB_CHECK_BIN="$<TARGET_FILE:c2pool-ltc-mweb-check>"
        LTC_MWEB_CHECK_TEST_HELPER="$<TARGET_FILE:ltc_mweb_check_test_helper>"
        LTC_MAIN_LTC_CPP="${CMAKE_SOURCE_DIR}/src/c2pool/main_ltc.cpp"
        LTC_IMPL_LTC_DIR="${CMAKE_SOURCE_DIR}/src/impl/ltc")
    gtest_add_tests(ltc_mweb_advisor_kat "" AUTO)

    add_test(NAME LtcMwebNoLibmwInNode
             COMMAND ${CMAKE_COMMAND}
                 -DNM=${CMAKE_NM} -DREADELF=${CMAKE_READELF}
                 -DBIN=$<TARGET_FILE:c2pool-ltc>
                 -DFACADE=${CMAKE_SOURCE_DIR}/src/impl/ltc/mweb_native/facade.symbols
                 -P ${CMAKE_SOURCE_DIR}/src/impl/ltc/mweb_check/check_no_libmw.cmake)
endif()

# ltc_mweb_state_kat: the MWEB state (../mweb_native/mweb_state.hpp) on
# chains of generated blocks (#2137, P3). It links the objects the libmw
# object is made of, not that object, so that the tests can use libmw; it
# holds no c2pool library. Listed in build.yml.
#   mweb_state_kat_test.cpp: connect, undo, reorgs, flushes that end at
#     every step, wrong stored data, refusals. --wrap: it counts the calls
#     that reach the disk and ends a child process at each of them.
#   mweb_state_server_test.cpp: the helper's state mode, on the helper.
#   mweb_tx_kat_test.cpp: Core's relay checks of one transaction
#     (../mweb_native/mweb_tx.hpp); mweb_tx_server_test.cpp: the helper's
#     transaction mode, on the helper.
#   mweb_core_tests_test.cpp: libmw's own tests of its tree, leafset, coins
#     view and blocks, unmodified, on the state's store (mweb_core_shim/).
if (BUILD_TESTING AND GTest_FOUND AND LTC_MWEB_CHECK_BUILT)
    set(_libmw_test ${CMAKE_CURRENT_SOURCE_DIR}/../third_party/litecoin/src/libmw/test)
    file(GLOB _libmw_test_files CONFIGURE_DEPENDS
        ${_libmw_test}/tests/node/*.cpp ${_libmw_test}/tests/mmr/*.cpp ${_libmw_test}/tests/db/*.cpp)
    # The first needs Core's merkle and block code as well, the second a
    # database iterator, which nothing the state calls does.
    list(FILTER _libmw_test_files EXCLUDE REGEX "/Test_(BlockValidator|LeafDB)\\.cpp$")
    set(_libmw_test_cases 0)
    foreach(_f IN LISTS _libmw_test_files)
        file(STRINGS ${_f} _cases REGEX "^BOOST_AUTO_TEST_CASE")
        list(LENGTH _cases _n)
        math(EXPR _libmw_test_cases "${_libmw_test_cases} + ${_n}")
    endforeach()
    add_executable(ltc_mweb_state_kat
        mweb_state_kat_test.cpp
        mweb_state_server_test.cpp
        mweb_tx_kat_test.cpp
        mweb_tx_server_test.cpp
        mweb_power_cut_env.cpp
        mweb_core_tests_test.cpp
        ${_libmw_test_files}
        ${_libmw_test}/framework/src/TxBuilder.cpp
        ${_libmw_test}/framework/src/models/Tx.cpp
        $<TARGET_OBJECTS:ltc_mweb_native_units>)
    set_source_files_properties(${_libmw_test_files}
        ${_libmw_test}/framework/src/TxBuilder.cpp ${_libmw_test}/framework/src/models/Tx.cpp
        PROPERTIES COMPILE_OPTIONS "-w")
    set_source_files_properties(mweb_power_cut_env.cpp PROPERTIES COMPILE_OPTIONS "-fno-rtti")
    set_target_properties(ltc_mweb_state_kat PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON)
    # Litecoin's headers, never c2pool's: many have the same names.
    set_property(TARGET ltc_mweb_state_kat PROPERTY INCLUDE_DIRECTORIES
        ${CMAKE_CURRENT_SOURCE_DIR}/mweb_core_shim)
    target_include_directories(ltc_mweb_state_kat SYSTEM PRIVATE
        ${_libmw_test}/framework/include
        $<TARGET_PROPERTY:ltc_mweb_native_units,INCLUDE_DIRECTORIES>)
    ltc_mweb_check_drop_forced_include(ltc_mweb_state_kat)
    target_compile_definitions(ltc_mweb_state_kat PRIVATE
        HAVE_CONFIG_H FMT_HEADER_ONLY MWEB_CORE_TEST_CASES=${_libmw_test_cases}
        MWEB_CHECK_HELPER="$<TARGET_FILE:c2pool-ltc-mweb-check>")
    add_dependencies(ltc_mweb_state_kat c2pool-ltc-mweb-check)
    # -fno-sanitize=bool: as for the objects (../mweb_native/CMakeLists.txt).
    target_compile_options(ltc_mweb_state_kat PRIVATE
        -UNDEBUG -fno-sanitize=bool -include ${CMAKE_CURRENT_SOURCE_DIR}/../third_party/secp256k1-zkp/c2pool_zkp_prefix.h)
    target_link_options(ltc_mweb_state_kat PRIVATE
        -Wl,--wrap=fdatasync,--wrap=fsync,--wrap=truncate,--wrap=remove,--wrap=unlink,--wrap=rename)
    target_link_libraries(ltc_mweb_state_kat PRIVATE
        ltc_mweb_state_store ltc_secp256k1_zkp GTest::gtest_main GTest::gtest)
    if(TARGET Boost::headers)
        target_link_libraries(ltc_mweb_state_kat PRIVATE Boost::headers)
    endif()
    gtest_add_tests(TARGET ltc_mweb_state_kat
                    SOURCES mweb_state_kat_test.cpp mweb_state_server_test.cpp mweb_tx_kat_test.cpp
                            mweb_tx_server_test.cpp mweb_core_tests_test.cpp)
endif()

# mempool_mweb_reference_test.cpp (share_test): the LTC pool against
# Litecoin Core's own, CTxMemPool of v0.21.5.8 (txmempool.cpp, unmodified),
# with the same txs, made by libmw's test framework, and the same blocks.
# The Litecoin side (mweb_pool_ref/) is one object made as the libmw object
# is (../mweb_native/CMakeLists.txt): hidden visibility, one relocatable
# object, and only the functions in pool_ref.symbols global, so that
# Litecoin's names (uint256, CTransaction...) never meet c2pool's.
if (BUILD_TESTING AND GTest_FOUND AND LTC_MWEB_CHECK_BUILT AND TARGET share_test)
    set(_ltc_src ${CMAKE_CURRENT_SOURCE_DIR}/../third_party/litecoin/src)
    set(_mwn_dir ${CMAKE_CURRENT_SOURCE_DIR}/../mweb_native)
    add_library(ltc_mweb_pool_ref_units OBJECT EXCLUDE_FROM_ALL
        mweb_pool_ref/pool_ref.cpp
        ${_ltc_src}/txmempool.cpp
        ${_ltc_src}/libmw/test/framework/src/TxBuilder.cpp
        ${_ltc_src}/libmw/test/framework/src/models/Tx.cpp)
    set_target_properties(ltc_mweb_pool_ref_units PROPERTIES
        CXX_STANDARD 17
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
        POSITION_INDEPENDENT_CODE ON
        CXX_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN ON)
    # Litecoin's headers, never c2pool's: many have the same names.
    set_property(TARGET ltc_mweb_pool_ref_units PROPERTY INCLUDE_DIRECTORIES
        ${_ltc_src}/libmw/test/framework/include
        $<TARGET_PROPERTY:ltc_mweb_native_units,INCLUDE_DIRECTORIES>)
    if(TARGET Boost::headers)
        target_link_libraries(ltc_mweb_pool_ref_units PRIVATE Boost::headers)
    endif()
    ltc_mweb_check_drop_forced_include(ltc_mweb_pool_ref_units)
    target_compile_definitions(ltc_mweb_pool_ref_units PRIVATE HAVE_CONFIG_H FMT_HEADER_ONLY)
    # As for the libmw object (../mweb_native/CMakeLists.txt).
    target_compile_options(ltc_mweb_pool_ref_units PRIVATE
        -w
        -UNDEBUG
        -fno-sanitize=bool
        -fno-gnu-unique
        -include ${CMAKE_CURRENT_SOURCE_DIR}/../third_party/secp256k1-zkp/c2pool_zkp_prefix.h)

    # G4: the libmw object's list and mweb_pool_ref/undefined.allow, joined.
    file(READ ${_mwn_dir}/undefined.allow _pr_allow)
    file(READ ${CMAKE_CURRENT_SOURCE_DIR}/mweb_pool_ref/undefined.allow _pr_allow_more)
    set(_pr_allow_file ${CMAKE_CURRENT_BINARY_DIR}/ltc_mweb_pool_ref_undefined.allow)
    file(CONFIGURE OUTPUT ${_pr_allow_file} CONTENT "${_pr_allow}${_pr_allow_more}" @ONLY)
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
        ${_mwn_dir}/undefined.allow ${CMAKE_CURRENT_SOURCE_DIR}/mweb_pool_ref/undefined.allow)

    set(_pr_merged ${CMAKE_CURRENT_BINARY_DIR}/ltc_mweb_pool_ref_merged.o)
    set(_pr_local ${CMAKE_CURRENT_BINARY_DIR}/ltc_mweb_pool_ref_local.o)
    set(_pr_object ${CMAKE_CURRENT_BINARY_DIR}/ltc_mweb_pool_ref.o)
    add_custom_command(
        OUTPUT ${_pr_object}
        COMMAND ${CMAKE_LINKER} -r --force-group-allocation -o ${_pr_merged}
                $<TARGET_OBJECTS:ltc_mweb_pool_ref_units>
                $<TARGET_OBJECTS:ltc_mweb_native_units>
        COMMAND ${CMAKE_OBJCOPY} --localize-hidden
                --keep-global-symbols=${CMAKE_CURRENT_SOURCE_DIR}/mweb_pool_ref/pool_ref.symbols
                ${_pr_merged} ${_pr_local}
        COMMAND ${CMAKE_COMMAND}
                -DNM=${CMAKE_NM}
                -DMERGED=${_pr_merged}
                -DOBJ=${_pr_local}
                -DFACADE=${CMAKE_CURRENT_SOURCE_DIR}/mweb_pool_ref/pool_ref.symbols
                -DUNDEFINED_ALLOW=${_pr_allow_file}
                -P ${_mwn_dir}/check_symbols.cmake
        COMMAND ${CMAKE_COMMAND} -E copy ${_pr_local} ${_pr_object}
        DEPENDS ltc_mweb_pool_ref_units ltc_mweb_native_units
                $<TARGET_OBJECTS:ltc_mweb_pool_ref_units>
                $<TARGET_OBJECTS:ltc_mweb_native_units>
                ${CMAKE_CURRENT_SOURCE_DIR}/mweb_pool_ref/pool_ref.symbols
                ${_pr_allow_file}
                ${_mwn_dir}/check_symbols.cmake
        COMMENT "mweb_pool_ref: one object, pool_ref.symbols only (G1, G2, G4)"
        COMMAND_EXPAND_LISTS
        VERBATIM)
    set_source_files_properties(${_pr_object} PROPERTIES
        EXTERNAL_OBJECT TRUE
        GENERATED TRUE)
    target_sources(share_test PRIVATE mempool_mweb_reference_test.cpp ${_pr_object})
    target_link_libraries(share_test PRIVATE ltc_secp256k1_zkp)
    gtest_add_tests(TARGET share_test SOURCES mempool_mweb_reference_test.cpp)
endif()

# ─────────────────────────────────────────────────────────────────────────────
# ci-allowlist-exempt: ltc_embedded_bootstrap_gate  -- LIVE network gate; built +
# run ONLY by .github/workflows/ltc-embedded-bootstrap-live-gate.yml (real DNS +
# P2P egress). It MUST NOT run inside the hermetic offline `share_test` suite or
# the default build.yml --target list, so it is exempt from the allowlist
# drift-guard by design (a standalone live harness, per the checker's escape
# hatch) and is only defined when its own workflow sets LTC_LIVE_BOOTSTRAP_GATE.
#
# embedded_bootstrap_live_test.cpp: proves the DEFAULT-ON embedded LTC bootstrap
# (main_ltc.cpp `embedded_ltc = true`): DNS-seed resolve -> TCP connect ->
# version/verack -> getheaders -> HeaderChain tip ADVANCES past genesis, against
# the REAL LTC P2P network with no LAN daemon and no hardcoded IP. Fixture name
# is deliberately NOT *LiveTest, so `ctest --exclude-regex 'LiveTest\.'` does not
# silently skip it. The five test/test_phase*_live.cpp harnesses fail all three
# of the acceptance conditions (LAN IP default, *LiveTest name, ctest-excluded);
# this target is the first coverage of the reuse-source bootstrap path.
option(LTC_LIVE_BOOTSTRAP_GATE
       "Build the LTC embedded-bootstrap live network gate (real egress)" OFF)
if (LTC_LIVE_BOOTSTRAP_GATE AND BUILD_TESTING AND GTest_FOUND)
    add_executable(ltc_embedded_bootstrap_gate embedded_bootstrap_live_test.cpp)
    target_link_libraries(ltc_embedded_bootstrap_gate PRIVATE
        GTest::gtest_main GTest::gtest
        core ltc
        c2pool_payout c2pool_merged_mining c2pool_hashrate c2pool_storage ltc_coin pool)
    target_include_directories(ltc_embedded_bootstrap_gate PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/src/btclibs)
    add_test(NAME LtcEmbeddedBootstrapGate COMMAND ltc_embedded_bootstrap_gate)
    set_tests_properties(LtcEmbeddedBootstrapGate PROPERTIES
        LABELS "live;bootstrap" TIMEOUT 240)
endif()
