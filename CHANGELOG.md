# Changelog

## Release summaries

One line per release, newest first. The full notes of each release are on
its page under [Releases](https://github.com/frstrtr/c2pool/releases).

- **[v0.2.12.21](https://github.com/frstrtr/c2pool/releases/tag/v0.2.12.21)** — v0.2.12.20 plus three changes. DASH: the script check result of a pool transaction is kept between template builds. Recommended for every Dash node. LTC + DOGE: the pool's passes after a block look coins up without the pool lock, and the pool's limits count witness bytes and entries.
- **[v0.2.12.20](https://github.com/frstrtr/c2pool/releases/tag/v0.2.12.20)** — Received shares are bounded: on LTC, DGB, BIP110 and Dash a share's contents end where the share ends, and on BTC, BCH, DGB, BIP110 and Dash a received share the share chain does not adopt is freed. BTC, LTC and BIP110 refuse a share whose segwit_data is the none-value. DASH: a tip masternode list diff is applied only once its coinbase transaction is proven against the best-chain header (`--coin-sml-auth`, default `strict`). BCH and DGB keep up to 20 coin peers. The LTC explorer is on by default. The web routes `/control/mining/*` and `/ban_stats` are removed. Recommended for every mainnet node.
- **[v0.2.12.19](https://github.com/frstrtr/c2pool/releases/tag/v0.2.12.19)** — All coins: a stratum login whose payout address (or a merged-chain address) pays a key whose private key is public, or the all-zero hash, is refused; the JSON-RPC methods getwork, submitwork, getblocktemplate, getblockcandidate, submitblock, mining.submit and setmessageblob answer direct local clients only (remote miners use stratum). Embedded header chains (BTC, BIP110, NMC, BCH, LTC, DOGE, DASH) store a header only if its chain has at least the tip's total work less the work of 144 of the tip's blocks; BCH, LTC, DOGE and DASH also store a header only if its time is later than the median time past and at most 7200 s ahead of the clock (BTC: both rules; BIP110: the 7200 s rule). LTC + DOGE: a relayed transaction joins a template only after Core's CheckTransaction and its script checks pass; LTC with no daemon RPC: `submitblock` checks the block's proof of work before it records or relays it. DASH: verified InstantSend locks are kept until the confirming block is ChainLocked. BIP110: a v2 header whose flags set bit 4 has the block time nTime + time_offset. DGB: share versions 35 (36 with `--v36-ratchet`). LTC, BTC, BCH, DGB, BIP110: one share-chain link per peer node; BTC + BIP110: up to 20 coin peers, one outbound per network group (BTC: without `--bitcoind`).
- **[v0.2.12.18](https://github.com/frstrtr/c2pool/releases/tag/v0.2.12.18)** — All coins: stratum logins parse as in p2pool; an optional TLS stratum port (`--stratum-tls`, Linux packages); faster SHA-256 on x86-64 Linux and macOS where the CPU supports it. LTC + DASH: work with no usable payout address pays 50% node owner / 50% donation by default (`--redistribute split`; `--redistribute pplns` keeps the PPLNS spread). DASH: a node that runs with `--coin-rpc` must be on this release or later before Dash Core v24 activates. DGB: shares match the python DigiByte (Scrypt) P2Pool network; BCH: shares follow the BCH P2Pool network, and a won block with transactions carries the right merkle root; upgrade every DGB node together, and every BCH node together. BTC + BIP110: up to 8 coin peers (BTC: without `--bitcoind`).
- **[v0.2.12.16](https://github.com/frstrtr/c2pool/releases/tag/v0.2.12.16)** — BTC + BIP110: header requests carry a full block locator, and header sync recovers when the peer stops relaying blocks (BTC: without `--bitcoind`). Dashboard: the BTC coin-peer card shows the connected peer and the other public candidates; a found block with no known miner (LTC, DOGE, BTC, Dash) shows under the donation address; a multi-pool deployment can list its stratum endpoints by region.
- **[v0.2.12.15](https://github.com/frstrtr/c2pool/releases/tag/v0.2.12.15)** — LTC/DOGE miner page: the merged-mining panel lists the miner's merged blocks, and LTC blocks recorded before v0.2.12.7 count for their miner. BTC: found blocks are kept across restarts, and `--import-found-blocks` as on LTC. DASH: previous-cycle InstantSend locks keep verifying through a reorg.
- **[v0.2.12.14](https://github.com/frstrtr/c2pool/releases/tag/v0.2.12.14)** — All coins: the read-only web API can also answer on the stratum port (`--stratum-http`, off by default), and the web port answers `HEAD`. Dashboard: local hashrate counts only sessions that are currently submitting. DASH: the superblock payment total is checked against the budget at every step.
- **[v0.2.12.13](https://github.com/frstrtr/c2pool/releases/tag/v0.2.12.13)** — DASH: the masternode list resumes after a header-store reset (the first start on this version is a cold start); the mainnet header chain follows the built-in anchor; share-chain block solutions below the network's minimum time are not relayed. LTC/DOGE: imported found blocks take the source node's measured effort.
- **[v0.2.12.12.2](https://github.com/frstrtr/c2pool/releases/tag/v0.2.12.12.2)** — LTC + DOGE: the embedded header chains accept the genesis header only into a header store that has no tip yet; check the LTC and DOGE header stores once after upgrading (steps in the release notes). Dashboard: Discovered Merged Blocks links the parent hash to the parent-chain explorer only when its parent height is known. Recommended for every LTC/DOGE node.
- **[v0.2.12.12.1](https://github.com/frstrtr/c2pool/releases/tag/v0.2.12.12.1)** — DASH: a header-chain robustness fix. Recommended for every Dash node.
- **[v0.2.12.12](https://github.com/frstrtr/c2pool/releases/tag/v0.2.12.12)** — DASH: InstantSend locks are checked against recently rotated quorums, and templates follow InstantSend locks; lower CPU with provider transactions in the template; share-chain block solutions are relayed at the network's difficulty only; a won block is not held back when the local Dash Core does not answer.
- **[v0.2.12.11](https://github.com/frstrtr/c2pool/releases/tag/v0.2.12.11)** — DASH: lower CPU and no io-loop stalls when serving masternode special transactions; a found block recorded without a height no longer stays "pending"; chainz links on the dashboard.
- **[v0.2.12.10](https://github.com/frstrtr/c2pool/releases/tag/v0.2.12.10)** — Stratum (all coins): no difficulty runaway after a restart, and the `d=N` / `+N` miner password options. LTC: dead stratum connections no longer fill the miner cap; `--import-found-blocks` restores the found-block history from another node. DASH: `--listen HOST:PORT` binds HOST; shorter tracker lock holds.
- **[v0.2.12.9](https://github.com/frstrtr/c2pool/releases/tag/v0.2.12.9)** — All coins: dashboard luck is based on effort, and pool luck over a period is blocks found ÷ blocks expected with a 95% interval. LTC: Best Share shows your own miners' best hash. DASH: a new node keeps working through the Dash Core v24 activation; `--connect` is connect-only; `c2pool-dash` now requires dashbls.
- **[v0.2.12.8](https://github.com/frstrtr/c2pool/releases/tag/v0.2.12.8)** — All coins: a fresh node no longer aborts while it looks up DNS seeds; source-archive builds show their real version; `--version` on LTC and BTC. Dashboard: an interactive PPLNS view.
- **[v0.2.12.7](https://github.com/frstrtr/c2pool/releases/tag/v0.2.12.7)** — LTC: `--fee` pays the node owner the configured fee (v0.2.12–v0.2.12.6 paid about 1/12 of it), and a smaller miner's shares count at their full weight next to a bigger miner. DASH: on a node with several miners, each submission is judged by its own job's share target (a smaller miner could keep as little as 1/30 of its shares). LTC dashboard: one found block shows as the same row on every node, and merged blocks appear only under Merged Mining Blocks. Linux packages run without `start.sh`.
- **[v0.2.12.6](https://github.com/frstrtr/c2pool/releases/tag/v0.2.12.6)** — LTC + DASH: a share that solves a block wins its head race against an equal-work sibling, as in p2pool. Dashboard fixes.
- **[v0.2.12.5](https://github.com/frstrtr/c2pool/releases/tag/v0.2.12.5)** — DASH: superblock trigger votes are re-synced right before the superblock, for the Dash Core 24.0.1 voting change. Upgrade before superblock 2,575,480.
- **[v0.2.12.4](https://github.com/frstrtr/c2pool/releases/tag/v0.2.12.4)** — LTC: a restarted node reconnects to the live share chain; share-store fixes for all coins; the dashboard shows whether each merged (DOGE) payout address was given by the miner or derived from the LTC address; universal macOS packages again (Apple Silicon + Intel).
- **[v0.2.12.3](https://github.com/frstrtr/c2pool/releases/tag/v0.2.12.3)** — LTC: a node serves every share it holds (no gaps for peers after a dropped connection); the node fee is taken at exactly the configured rate. DASH: compact-block (BIP 152) receive, superblock governance sync, block bodies checked against the header including the v24 asset-unlock root. macOS packages in this release are Apple Silicon only; universal again from the next release.
- **[v0.2.12.2](https://github.com/frstrtr/c2pool/releases/tag/v0.2.12.2)** — LTC: the built-in bootstrap list holds V36 share-chain nodes only.
- **[v0.2.12.1](https://github.com/frstrtr/c2pool/releases/tag/v0.2.12.1)** — LTC + merged mining: [share version 3601](README.md#share-version-3601-flag-day), active since 2026-11-13 00:00:00 UTC. Nodes older than v0.2.12.1 and Python p2pool are no longer on the LTC share chain. Several aux chains at once, job-time payouts. (v0.2.12 had an earlier date, 2026-11-11 12:00 UTC: do not run it.)
- **[v0.2.11.1](https://github.com/frstrtr/c2pool/releases/tag/v0.2.11.1)** — DASH: Dash Core 24 hard fork support in the daemon-less node (every v24 transaction type in templates); LTC fix for a coinbase that could burn the block reward under load.
- The Python p2pool implementations ([p2pool-dash](https://github.com/frstrtr/p2pool-dash), [p2pool-merged-v36](https://github.com/frstrtr/p2pool-merged-v36)) are no longer maintained. All updates, including security fixes and Dash Core 24 support, ship only in c2pool.

## [Unreleased]

### --offline on every coin: no discovery, no seeds, only named peers (#1674)
- `--offline` (alias `--no-discovery`; also the settings key
  `coin_p2p.offline` on every binary except c2pool-bip110, which reads no
  settings file; the command line wins) now exists on c2pool (LTC),
  c2pool-btc, c2pool-bch and c2pool-dash as on c2pool-dgb and c2pool-bip110:
  - no coin or merged-chain peer discovery (DNS, fixed or HTTP seeds, the
    peer table, getpeerinfo);
  - no default sharechain seed;
  - the sharechain dials only the peers you name, never an address learned
    from a peer or kept in addrs.json:
    - c2pool: `-n` (or `seed_nodes` in the `--config` file);
    - c2pool-btc: `--sharechain-addnode`, `--p2pool`;
    - c2pool-dgb, c2pool-bch, c2pool-bip110: `--sharechain-addnode`;
    - c2pool-dash: `--addnode`, `--connect`;
  - no public-IP probe.
- Named coin peers and daemons are still dialed. c2pool-btc without
  `--bitcoind`, c2pool-bch `--pool` without `--peer`, and c2pool-dash with
  the embedded arm but no `--coin-p2p-connect` exit with an error under
  `--offline`.
- Each node logs one `offline:` line. `/node_info` reports `p2p_port` 0 when
  no sharechain listener is bound.
- **Behaviour change:** with `--offline` no sharechain listener is bound
  unless its port is given explicitly: `--p2pool-port` (LTC),
  `--sharechain-port` (BTC, DGB), `--listen` (DASH). Dash Core's `-connect`
  likewise sets `-listen=0` unless `-listen` is given.
  - On DGB and BIP110 `--offline` used to keep the listener.
  - BCH and BIP110 have no sharechain port flag, so under `--offline` they
    never listen.
  - For a LAN pair, give the listening node its port, or drop `--offline` on
    the listening side.

### Unattributable work now pays 50% node owner / 50% donation (was spread over PPLNS)
- `--redistribute split`, the new default (LTC with its merged chains, and
  DASH): a share of work the node cannot attribute to a payout address (an
  empty, invalid, other-coin or P2WSH/P2TR login naming no merged address;
  the job sent right after `mining.subscribe`, built before the
  login, whose shares can arrive after the authorize) pays the node owner
  (`--node-owner-address`; on LTC else `--address`) with donation 32768/65535
  instead of `--give-author`'s.
  PPLNS splits each share's weight by its own donation field, so the owner and
  the donation get half of it each, on LTC and on every merged chain (the
  owner's merged address: `--node-owner-merged-address` for DOGE, else the
  owner's key converted; a P2SH owner key is not converted, that chain's half
  goes to the donation; an address the login names for a chain stays). Every
  such share, deterministically; no consensus change.
- Attributable work is never halved (p2pool's case 4, extended): a login
  whose LTC address is invalid, empty, another coin's, or P2WSH/P2TR, and that
  names a merged address (comma or slash form, a re-authorize of the same LTC
  address, `mining.set_merged_addresses` after the authorize or before the
  first authorize of a new connection) of a configured chain on this network
  in P2PKH or P2SH form is paid on LTC to that address's key (DOGE's, else the
  lowest configured chain's), with the node's donation, its merged addresses
  as given. An address set while another login was accepted never counts.
  Split applies only to a login naming no usable address.
- Qt launcher: a saved pplns is no longer applied; re-select it if you want
  it. A saved fee, boost or donate is kept; split is not passed on.
- Without a usable node-owner address the owner half cannot be paid: the node
  keeps the old `pplns` behaviour (a hybrid spec: its other terms), said once
  at startup. `pplns`, `fee`, `boost` and `donate` are unchanged and still
  selectable.
- DGB is unchanged (`--redistribute` stays opt-in); a DGB spec naming `split`
  is warned about and binds no policy.

### --stratum-tls: a stratum listener that speaks TLS (stratum+ssl://)
- On plain Stratum V1 a miner cannot verify who sends it work: anything on the
  path can pose as the pool and take the hashrate. `--stratum-tls [HOST:]PORT`
  (every coin; settings key `stratum.tls_bind`, LTC YAML `stratum_tls`) opens
  a second stratum listener that speaks TLS, for firmware that connects with
  `stratum+ssl://` and verifies the pool's certificate. `PORT` alone binds the
  plain stratum listener's address. It needs `--stratum-tls-cert FILE` (PEM,
  the full chain; `stratum.tls_cert`, `stratum_tls_cert`) and
  `--stratum-tls-key FILE` (PEM, no passphrase; `stratum.tls_key`,
  `stratum_tls_key`). Default: off; without the flags nothing changes.
- A TLS connection is an ordinary session of the same stratum server after the
  handshake: the same JSON-RPC, vardiff and limits, the caps counted together
  with the plain port and keyed on the real remote address, the same refusal
  log, drain mode, miner list and dashboard rows.
- TLS 1.2 and 1.3 only (TLS 1.2 suites: ECDHE with AES-GCM or
  ChaCha20-Poly1305), no compression, no renegotiation, no session
  resumption, no client certificates. A handshake not done 10 s after the
  accept, or one that fails, closes the connection; failures are counted and
  logged at most once a minute.
- The certificate and key are read again when either file's modification time
  or size changes (checked at each new connection) and on SIGHUP. New
  connections use the new pair, open ones keep theirs; a pair that does not
  load is logged and the last good one stays in use.
- New TLS connections are limited before the handshake: 200/s from all
  addresses (burst 400), 5/s from one address or IPv6 /64 (burst 20), at most
  32 handshakes in progress (8 per address); the per-address rate and burst
  and both handshake limits are settings (`--stratum-tls-rate-per-ip`,
  `--stratum-tls-burst-per-ip`, `--stratum-tls-handshakes`,
  `--stratum-tls-handshakes-per-ip`; keys `stratum.tls_*`). Over a limit:
  closed at the accept, counted, logged rate-limited per address (IPv6 /64).
  At the handshake limit the oldest handshake in progress 1.5 s or more is
  evicted for the new connection. No byte 3 s after the accept: closed. The
  plain port is not limited. An ECDSA P-256 certificate is recommended.
- HTTP on the stratum port (`--stratum-http`) stays on the plain port.
- `--version` names `tls=on` or `tls=off` on every binary.
- An incomplete set of flags, a host that is not an IP address, or a
  certificate or key that does not load is refused at start.
- Build: CMake option `C2POOL_STRATUM_TLS` (OpenSSL >= 1.1.1 via
  `find_package(OpenSSL)`). Not set: ON on Linux when OpenSSL is found, OFF on
  macOS and Windows. `C2POOL_STRATUM_TLS_STATIC_OPENSSL` (default ON) links
  the static libraries, so no binary gains a shared-library dependency. A
  build without TLS refuses the three flags.

### With --stratum-http on, the REST API answers on the stratum port too
- python p2pool served its web API on the worker port, and tools written
  for p2pool may read `http://host:<worker port>/global_stats` there.
  c2pool's stratum port answered such a request with a stratum "Invalid JSON"
  error and logged `Error processing Stratum message: ... parse_error`.
- When `--stratum-http` is on, the stratum port hands a connection whose
  first line is an HTTP request line (empty lines before it are skipped) to
  the web server's own
  request handler, on the web server's HTTP thread: same routes, JSON and
  headers as the web port. It is strictly read-only there: GET and HEAD
  (other methods 405), every local-only, token-gated or state-changing route
  answers 403 whatever the address or `?token=`, the event stream
  (`/sharechain/stream`) answers 405, and the connection closes after one
  response. A stratum line, or
  anything else, takes the stratum path exactly as before, also when it
  arrives in pieces.
- An HTTP connection is not a miner session (not in the session count, the
  miner list or the notify fan-out), but while it is open it counts toward
  `max_stratum_connections` and the per-IP cap, and the stratum handshake
  deadline, counted from the accept, ends it: nothing is read or written at or
  after it, and at it the stratum side shuts the connection down; the slot is
  released when the HTTP side closes the connection. The response write is
  also closed at write start + the web idle timeout (30 s by default; 30 s when
  that timeout is 0), whichever comes first. A 503 written by the stratum
  side is closed at the handshake deadline or 30 s after it starts.
- A bounded number of stratum-port HTTP requests is in progress at once, in
  total and per address; others are answered 503
  (`{"error":"busy, try again later"}`) and close at once:
  `--stratum-http-budget N` (settings key `stratum.http_budget`, LTC YAML
  `stratum_http_budget`; default 16) in total, at most
  `max_stratum_connections` - 1 (0 = every HTTP request on the stratum port is
  answered 503), and `--stratum-http-per-ip N` (`stratum.http_per_ip`,
  `stratum_http_per_ip`; default 6) from one address, one /64 for IPv6
  (0 = no limit below the budget). The startup line names the values in
  force.
  At most one info line per minute,
  `HTTP request on stratum port from <ip>: GET /global_stats -> 200`; the
  requests in between are counted and summarised with the first request
  after the minute. Failed requests (malformed, cut off) get the same
  treatment as one warning line per minute instead of one each.
- `--stratum-http=true|false|auto` on every coin (settings key
  `stratum.http`, the same values, also on/off/yes/no/1/0; anything else is
  refused with a warning and leaves the setting as it was), default `false`;
  `auto`: on when the web server binds `::`, binds `0.0.0.0` and the stratum
  listener an IPv4 address, or binds the stratum listener's own non-loopback
  address; off when it binds loopback only (a reverse proxy in front decides
  what is public), binds one LAN or VPN address while the stratum port binds
  wider, binds `0.0.0.0` while the stratum port binds IPv6, or is disabled. `auto`
  cannot see a firewall, a cloud security group or a container that
  publishes only the stratum port: on a node whose web port is closed that
  way, do not use `auto`; keep `--stratum-http=false` (the default). Forced on without a web server, an HTTP
  request gets a 503. The startup log names the result, e.g.
  `stratum HTTP: ON (web bound to 0.0.0.0)` or
  `stratum HTTP: OFF (web bound to 10.8.0.1, stratum to 0.0.0.0)`.
- HEAD now works on the web port as well (it answered 405), except on the
  routes that change state on GET (`/control/*`, `/api/admin/*`) and
  `/sharechain/stream`, which answer HEAD with 405.

### Linux packages: the binary starts without start.sh
- `c2pool-<coin>` in the Linux tarball now loads its bundled libraries from
  the package's `lib/` by itself (RUNPATH `$ORIGIN/lib`, and `$ORIGIN` on
  `lib/libdash_scriptcheck.so`). Through v0.2.12.6 only `start.sh`, which sets
  `LD_LIBRARY_PATH`, found them: run directly (a systemd unit, your own
  script) the binary failed with `error while loading shared libraries:
  libsecp256k1.so.6` unless the host had a library of that name, and then
  used the host's copy, not the bundled one; `c2pool-dash` always failed
  (`libdash_scriptcheck.so`). On those versions, set
  `LD_LIBRARY_PATH=<package dir>/lib` (systemd: `Environment=`). `start.sh`
  is unchanged.

### Node fee draw honours fractional fees; addr gossip at 80%
- `core::random::random_float` was an integer draw: `random_float(0, 100)`
  returned only 0..100 and `random_float(0, 1)` only 0 or 1. It is now a
  continuous draw on [min, max) (p2pool `random.uniform`).
- The node-fee draw (`-f` / `money.node_owner_fee_pct`, LTC stratum and the
  HTTP JSON-RPC submit path) took the fee with probability ceil(fee)/101:
  0.5% took about 0.99%, 1% about 0.99%, 1.5% about 1.98%, 100% about 99%.
  It now takes exactly the configured rate. Operators with a node fee see
  it taken at that rate from this release on. DASH and BTC stratum use
  their own fee rolls and are unchanged.
- Share-chain addr / addrme relay (`random_float(0, 1) < 0.8`, every coin)
  fired 50% of the time; it now fires 80%, as in p2pool. No share or block
  construction or validation uses these draws.

### LTC: share version 3601 (flag day) — upgrade every node to c2pool v0.2.12
- From a flag day set in the release (`ltc::PoolConfig::V3601_ACTIVATION_TIME`;
  not scheduled in this build) every share is a share version 3601 share: the
  V36 share format under share type 3601. Not voted through the AutoRatchet:
  a share's version follows from its own timestamp (3601 at or after the flag
  day, an earlier version before it, nothing but 3601 after a 3601 share), and
  the switch does not go through the 60% upgraded-hash-power gate (the
  V35 → V36 switch keeps it). `--v3601-activation-time` moves it on testnet or
  a private `--network-id` chain only.
- Merged payouts of 3601 shares come from the share alone: its own merged
  address, else its own parent key (P2PKH / P2WPKH as P2PKH, P2SH as P2SH).
  No 3601 share feeds or uses the first-seen address of another share ("Tier 1.5"),
  which depended on the order a node received shares and let a share naming
  another miner's parent script take that miner's address-less shares.
  **V36 shares keep the old rule exactly** (Tier 1.5, P2SH as P2SH): the
  shares in the window at the flag day keep their payouts, nothing moves at
  the switch.
- 3601 shares carrying several merged chains must commit to the AuxPoW tree
  over exactly the blocks they carry (enforced; still only counted for V36
  shares). c2pool's own commitments always comply.
- c2pool advertises protocol 3601. From the flag day a peer below it (p2pool,
  c2pool before v0.2.12) is disconnected and refused, without a ban, and is
  never sent a 3601 share; it is left on a sharechain of its own. p2pool is no
  longer supported from then on.
- Stratum: a P2SH login without an explicit merged address keeps the merged
  P2SH derived from its key (as before) and is warned: if it is a
  segwit-wrapped wallet address (P2SH-P2WPKH/P2WSH, e.g. `M...`), give the
  DOGE address explicitly (`LTC_ADDRESS,DOGE_ADDRESS`); on DOGE (no segwit)
  such an output becomes spendable by anyone once the redeem script is
  public. A P2SH `--node-owner-address` is warned the same way. P2WSH / P2TR
  logins are flagged "P2WSH/P2TR address → redistributed"; a swapped pair
  whose first address is not valid (`DOGE-with-bad-checksum,LTCADDR`) pays the
  LTC address.
- A share re-wrapped under the other type number (36 <-> 3601; the share hash
  does not commit to it) is dropped by the share handlers before the tracker
  and its sender disconnected (never banned); the relay cache only holds the
  bytes of the share the tracker adopted; LevelDB loads apply the same check.
- `--no-embedded-doge` disables embedded DOGE networking entirely (no P2P, no
  DNS seeds), also when a `--merged DOGE:...` spec carries a P2P port.
- `--no-embedded-ltc`: the initial getblocktemplate fetch and the 2 s poll are
  armed when the coin daemon is attached. They never were (the web server
  starts before the coin node): such a pool got a template only on a
  sharechain event (a peer's share or bestblock, a merged-chain work change),
  and an isolated one never did ("Waiting for block template"). A block the
  daemon's own P2P link announces now refreshes the template at once.
- Redistribution reads the sharechain only under its read lock (a crash race
  with the compute thread, seen under TSAN).
- No work is built on a burn output any more. When the sharechain was busy
  (the PPLNS split at the best share could not be read) the template refresh
  paid the whole subsidy to the zero key and cached that as the split of the
  best share; every stratum job at that share then paid it. Now a split is
  only reused for the best share, coinbase value, bits and donation it was
  computed for (a new block or a fee change at the same best share paid the
  old amounts: blocks rejected bad-cb-amount, or underpaid), nothing is
  cached otherwise, and the zero-key fallback is gone. An empty sharechain
  pays the donation (p2pool's genesis rule).
- A redistributed share (no usable login address) and a node fee draw pay
  the recipient's own script type: a P2SH recipient was paid
  P2PKH(<script hash>), which nobody can spend. With no recipient the share
  goes to the combined donation, never the zero key.
- `--solo` and `--custodial` refuse to start: their coinbase has no
  extranonce slot, so every block they found was invalid (bad-txnmrklroot)
  while the miners' shares were accepted.
- A stratum job is no longer built while the sharechain is busy: the PPLNS at
  the job's prev share or the ref_hash could not be read, and the job used
  the cached PPLNS of another best share or a null ref_hash, so its shares
  could not match their own generation transaction ("Cross-check FAILED").
  The job is held: the miner keeps its last job, one retry is pending per
  session (every 500 ms), and after 20 s the session stops retrying (logged)
  until the next notify. Never the global coinbase.
- Shares this node makes are written to LevelDB like received ones (they
  never were: after a restart the chain had holes until peers sent them back).

### DASH: compiled masternode anchor re-pinned to h=2563800
- The compiled masternode anchor and the header fast-start move from h=2549400
  to h=2563800 (blockhash 0000000000000016a129aa626ea761e0…, 3005 registered, 2249
  valid). The old anchor reaches the 20000-block bridge limit at tip 2569400, past
  which a cold start on default flags fails closed. The set is self-derived by
  the replay fold (every block root-checked against its committed cbTx root) and
  matches Dash Core 24.0.0 `protx list registered true 2563800` on every column.
- The height stays at or below the pinned UTXO snapshot (2564044), the v24
  versionbits walk-back (2564341) and the EHF scan anchor (2568000).
- A running node keeps its header chain, its PoSe oracle snapshot and its full
  UTXO set. Its persisted masternode bridge cursor descends from the old anchor
  and is refused once at the first restart (rule R2): the bridge replays from
  the new anchor to the tip and persists a cursor of the new lineage.

### DOGE: the embedded UTXO set is built from genesis (templates no longer underfill)
- The embedded DOGE UTXO set was a partial view born from the last 1,440 blocks:
  a tx spending any older coin (e.g. the 499-input consolidations the network
  mines every other block, ~36.7 DOGE of fees each) stayed fee-unknown and never
  entered a template, and a restart more than a day behind left a hole. A second
  set is now built from genesis (bodies below the header checkpoint are fetched
  by a hash schedule proven to link into the checkpoint) and connected strictly:
  a body spending a coin the set does not hold is refused. The current set keeps
  pricing the templates until the full set reaches the tip; then the pool
  switches to it. `doge_utxo_full: false` (`--no-doge-utxo-full`) keeps the old
  set only; `doge_utxo_full_dir` moves its LevelDB.
- Mempool (LTC and DOGE): a premature coinbase spend or a money-range failure is
  refused at admission (`inputs_invalid`); with the full set, a tx whose input
  is in neither the set nor the pool waits in a bounded orphan set (100 txs,
  20 min). Templates select priced txs only and nothing without a UTXO view; the
  DOGE template is coinbase-only (`degraded: utxo-incomplete`) while the set
  that prices it is not at the tip.
- `c2pool --utxo-digest DIR` prints a SHA256 digest of a UTXO LevelDB (coins,
  sync state, best block) to compare a set copied between hosts.

### BIP-110 — new experimental parent-chain lane (BLAKE2b minority Bitcoin fork)
- **Foundation (#1430):** clean-room BLAKE2b-256 (RFC 7693), KAT-proven, plus the
  `c2pool-bip110` coin-lane skeleton and per-binary define. BIP-110 is the Bitcoin
  Knots BLAKE2b minority hard fork: proof-of-work switches SHA256d→BLAKE2b at block
  height 961640 with a one-off difficulty reset, reduced block weight 800000 WU
  (RDTS); it shares Bitcoin mainnet network magic/port until the fork, and fork
  peers advertise `NODE_BLAKE2B` (service bit 28).
- **M1 embedded daemonless fork-following:** the lane follows the BLAKE2b fork chain
  over coin P2P with no bitcoind on the serve path (embedded SPV header follow gated
  at height 961640 — SHA256d below the fork, byte-exact BLAKE2b PoW of the 164-byte
  v2 header at/after it; a SHA256d block past the fork is rejected so the node tracks
  the BLAKE2b chain rather than the higher-work canonical chain; bit-28 peer
  selection). A known-answer test reproduces the canonical hash of live fork block
  961640. Running live: `bip110.voidbind.com` is synced to the fork tip.
- **In review (PR #1439, not yet merged):** the mineable + daemonless
  reward-safe mempool-serving stack (Stratum-v1 work source, block assembler,
  reward-safety cross-checks, 0.1% author-donation split, identity single-sourced
  from `params.hpp`). This lane imports no Dash consensus machinery. Status is
  experimental — the fork coin is effectively unlisted (block reward ≈ 0), so the
  value is strategic, not revenue.

### DASH: stale compiled masternode anchor fixed by #1963 (#1906)
- The compiled masternode anchor moves from h=2522504 to h=2549400. The old
  anchor had fallen more than 20000 blocks behind the tip, so a fresh node on
  default flags failed closed (`[MN-CKPT] FAIL-CLOSED: checkpoint is STALE`) and
  served no embedded template. A fresh daemonless node no longer needs
  `--embedded-mn-bridge-max`; on default flags the bridge replays from the
  new anchor to the tip and completes. Fixed by #1963.

### DASH — good-citizen serving is the daemonless binary default (opt-out)
- **A bare `c2pool-dash --run` (no `--coin-rpc`/`--coin-rpc-auth`/`--submit-block`)
  now serves the FULL mempool + special txs (DIP types 1-4) + funded superblocks
  by default — it used to serve NOTHING.** With no dashd arm the embedded-arm gate
  (`--embedded-mainnet`) and the fee/serve levers all defaulted OFF, so a daemonless
  node either idled (no arm) or produced coinbase-only blocks. All twelve serving
  levers (`--embedded-mainnet`, `--embedded-utxo`, `--embedded-null-arm`,
  `--embedded-superblock`, `--embedded-include-mn-special-txs`,
  `--embedded-accrue-asset-locks`/`-unlocks`, `--embedded-serve-mempool-txs`,
  `--embedded-tx-serve-own-set`, `--embedded-mempool-ingest`,
  `--embedded-ingest-isdlock`/`-dstx`) now default ON in the daemonless posture and
  are resolved by one pure, KAT-tested function (`good_citizen_defaults.hpp`).
  Each keeps an explicit `--<flag>=false` opt-out; a **dashd-armed** node is
  byte-identical to before (defaults stay OFF, dashd's template provides fullness).
- **Reward-safety is unchanged and runs by default whenever serving:** the
  serve-time internal-consistency referee (`--embedded-tx-serve-own-set`, armed
  together with serving), the tx-merkle/creditPool cross-checks (#1218/#1230), the
  special-tx SML re-fold + root-drift rejection at emit, and fee_fold_proven-only
  selection all fail closed to last-good-work, never to an unvalidated serve.
- **Not flipped (deliberate):** `--embedded-utxo-immature-serve-empty` (p2pool
  semantics; the window clears in minutes), `--embedded-creditpool-publish-at-serve-tip`
  (creditpool is ahead), and the path-bearing full-history fold flags. Type-9
  asset-unlock admission remains gated behind its seeded CreditPool index follower
  (the default flip is inert until then). Cross-coin: bip110/LTC/DOGE/BTC already
  serve by default; DGB is coinbase-only structurally (mempool ingest port pending)
  and is tracked as a follow-up.

### DASH — daemonless masternode set: seed completeness (the reinstatement gap)
- **The pinned anchor and the RPC seed now carry the REGISTERED masternode set,
  not the valid one.** `protx list valid` filters every PoSe-banned masternode
  out, which made "PoSe-banned at seed height" and "does not exist" the same
  observation: absence. The forward replay's only insertion path is `ProRegTx`,
  which a long-registered masternode never emits again — so a `ProUpServTx` that
  REVIVED such a masternode inside the replay window found no entry, was dropped
  as an unknown masternode, and that masternode could never re-enter the DIP-3
  payment queue. Our queue head then stayed permanently one slot ahead of
  dashd's, which is a served `bad-cb-payee`.
  Traced on mainnet: proTx `7afbd798…` PoSe-banned at 2511957, revived by a
  `ProUpServTx` in block 2513357, absent from the `valid`-based 2513000 anchor;
  at h=2515416 dashd's payee queue head *is* `7afbd798…`.
- **Mainnet anchor re-pinned at the same height 2513000** from
  `protx list registered true`: 2974 registered masternodes, of which 2068
  payee-eligible and 906 present-but-INELIGIBLE. The 2068 eligible records are
  **byte-identical** to the previous pin — the re-pin is purely additive.
  `count` now counts REGISTERED masternodes; the number comparable to
  `protx list valid <h>` is the runtime's `eligible_size()`.
- **A revive is now measured.** `MnStateMachine::ApplyResult` gained `revived`
  (ProUpServTx revives applied) and `revive_dropped_unknown` (revives dropped
  for a masternode the set does not contain — non-zero is a defect, not a
  statistic), and a dropped revive is logged at `WARNING` naming the proTxHash.
- **"REINSTATED: 0" now says which zero it is.** The bridge reports
  `anchor_ineligible()` and a `reinstatement_report()` that distinguishes "none
  needed" from "impossible on this anchor" — a `valid`-filtered anchor carries
  no revivable entry at all, so its zero was never a measurement.
- **Standing exclusions are documented and tested as REVOCABLE.** The demotion
  walk and the on-demand re-adjudication retire a queue head by setting a
  nonzero ban height and KEEPING the entry, precisely so a later chain revive
  lifts it; the log lines no longer claim the exclusion is "permanent".
- **Payee tiebreak pinned by a known-answer test** on the real score-tied pair
  at mainnet h=2515416 (`7afbd798…` vs `7a16c86c…`), whose display-hex order is
  the OPPOSITE of the wire byte order — so the KAT can actually detect a
  byte-order regression that the mainnet replay dataset cannot separate from the
  absent-masternode defect.

### DASH — daemonless masternode-set seed (E2d)
- **Release-pinned masternode-set checkpoint + forward replay** — `--embedded-mainnet`
  can now cold-start the payout-bearing masternode set without a dashd RPC. This was
  the last structurally daemon-dependent input on the DASH daemonless path.
- ⚠ **This introduces a documented TRUST ANCHOR.** The pinned masternode set is data
  the release build asserts; it cannot be header-authenticated, because the P2P
  Simplified MN List omits `scriptPayout`/`nLastPaidHeight` and neither is committed
  in `merkleRootMNList`. The node independently verifies the anchor's **chain
  position** against its own PoW-validated header chain, its **SHA-256 integrity
  digest**, and **every replayed block's coinbase** against the projected payee — but
  the set contents at the anchor height are trusted. Fully trustless DIP-3-height
  replay remains planned as a later opt-in verify-mode. See the README section
  "DASH daemonless masternode-set checkpoint — trust anchor" and
  `src/impl/dash/coin/checkpoints/README.md`.
- **Fails closed, loudly.** A missing, unpinned, corrupt, wrong-network,
  wrong-chain-position, stale or contradicted anchor refuses to serve embedded
  templates rather than guessing a payee. New `--embedded-mn-bridge-max N` bounds how
  far back an anchor may be (default 20000 blocks, ≈34 days).
- **Anchors are pinned at release time**, not by hand:
  `tools/dash/gen_mn_checkpoint.py pin --network mainnet --rpc-url ... ` rewrites the
  checkpoint and prints the provenance block for the release notes;
  `... verify PATH` re-validates one already in the tree.
- **Anti-mint latch** — on the embedded arm, masternode-readiness now requires an
  authoritative height-stamped snapshot. Previously a cold daemonless start could arm
  itself off a single ProRegTx observed in a live block and serve a template whose
  entire payment queue was that one accidental registration.


## [0.14.0-v36] - 2026-07-10

### Licensing
- **Relicensed MIT → AGPL-3.0-or-later** — the c2pool daemon (RPC/Stratum, merged-mining coordination, node management) is now AGPL-3.0-or-later. The extracted primitive layer ships separately as **c2pool-core-engine** under Apache-2.0. Bundled `src/btclibs/` and third-party crypto retain their original MIT notices. (#658)

### Release
- **c2pool v36 — LTC + DOGE** — first v36 release: LTC parent with DOGE merged-mining (AuxPoW) in one unified binary; AutoRatchet v35→v36 crossing (95% / 60-block / 2× work), work-weighted PPLNS accept gate, and trustless merged-payout coinbase commitment. Multiplatform packages (Linux / macOS / Windows).

## [0.1.1-alpha] - 2026-04-13

### Stability (Critical)
- **Fix tracker data race** — IO-thread callbacks (PPLNS, ref_hash, sharechain window) accessed the share tracker without holding the shared lock while `clean_tracker` modified it on the compute thread. This use-after-free caused corrupted chain walks, allocating 10+ GB in seconds and triggering the kernel OOM killer. All hot-path callbacks now use `shared_lock(try_to_lock)`.
- **Fix UTXO prune startup freeze** — `prune_undo()` looped from height 0 on every restart (6.1M iterations for DOGE). Now skips already-pruned range and batches to 500 records per call.
- **Fix memory leaks** — `m_pplns_per_tip` (unbounded map, now evicts at 200), `m_rate_buckets` (per-IP, now cleans after 1 hour), `m_pplns_precompute_thread` (detach broke re-spawn guard, now uses atomic flag).
- **External watchdog thread** — separate `std::thread` detects event loop freezes (>30s unresponsive) and RSS limit breaches. Dumps heartbeat diagnostics, writes crash log, and aborts for core dump. Catches failures that the in-process watchdog timer cannot (since it freezes with the event loop).
- **RSS memory watchdog** — checks process RSS every 10 seconds. Aborts cleanly before the kernel OOM killer sends uncatchable SIGKILL. Configurable via `rss_limit_mb` (default 4000 MB).

### Cross-Platform
- **Windows build support** — full MSVC 2022 compatibility: portable `mul128_shift` (no `__uint128_t`), reserved keyword renames (`near`/`far`), `/bigobj` for large TUs, Windows-specific `config_path()`, platform guards for `/proc` and `sysconf`.
- **Windows crash diagnostics** — SEH exception handler writes MiniDump (`.dmp`) with thread stacks and data segments for WinDbg analysis. 8 MB stack for deep PPLNS recursion.
- **Windows installer** — Inno Setup script with VC++ Runtime bundling, firewall rules (ports 9326/9327/8080/9333/22556), Start Menu shortcuts. Portable ZIP also available.
- **macOS build support** — Apple Clang / libc++ compatibility: mutex-based `atomic<shared_ptr>` fallback, Boost 1.88-1.90 API fixes (`expires_after`, `resolver::begin`, `boost::process` v1/v2).
- **macOS DMG packages** — `create-dmg.sh` builds distributable `.dmg` with bundled `libsecp256k1` (`install_name_tool` fixup for `@executable_path`). Both x86_64 and arm64 architectures.
- **CI pipeline** — GitHub Actions: Linux (Ubuntu 24.04, GCC 13), macOS arm64 (Homebrew), Windows (MSVC 2022, Conan). CodeQL security analysis.

### Documentation
- **Build guides** — `doc/build-unix.md`, `doc/build-macos.md`, `doc/build-windows.md` with tested configurations, embedded SPV running instructions, SHA256 verification.
- **macOS arm64 cross-compile guide** — secp256k1 from source, cmake toolchain, DMG packaging.
- **KNOWN_ISSUES.md** — open issues and platform limitations.

### Changed
- Dashboard directory validated at startup (log error if path broken).
- CI CodeQL uses Release build (avoids LevelDB C++20 scoped enum bug).
- Releases are manual (removed CI auto-publish job).

## [0.12.0] - 2026-04-07

### Milestone
- **Sharechain Transparency Explorer** — Windows Defragmenter-style canvas visualization of the full sharechain window (8640 mainnet / 400 testnet shares) with interactive PPLNS treemaps, animated hover effects, and V36 upgrade pressure for miners.

### Added
- **Defrag sharechain viewer** — canvas grid where each share is a colored cell. Colors: blue (this node), green (verified), gray (unverified), yellow (orphan), red (dead), purple (pool fee), teal (V36 signaling). Gold/cyan/orange borders for LTC/DOGE/twin block solutions.
- **PPLNS Distribution treemap** — interactive squarified treemap on dashboard and share detail pages. Shows per-miner LTC % and DOGE % with clickable addresses (Blockchair). V35-only miners shown desaturated with "NO DOGE" labels and red borders.
- **Animated hover effects** — share cells enlarge 2.5x with white glow and spring animation. PPLNS treemap cells scale with brightness boost. Chain structure cells (Best Share, Verified Heads, Tails) as colored squares with tooltips.
- **Rich share tooltips** — hash, absolute + relative height, miner address, hashrate, difficulty, age, version + desired version, coinbase tag, stale status, V36 signaling tags, LTC/DOGE block solution badges.
- **Block solution banners** — share detail page shows prominent banners for block solutions: gold (LTC), cyan (DOGE), orange pulsing (LEGENDARY twin). Blockchair links, confirmations, block reward.
- **Modern share.html** — complete redesign matching dashboard dark theme. Card layout with navigation, share data, local data, block header, generation TX, V36 metadata, full PPLNS treemap with DOGE payouts and version tags.
- **`/sharechain/window` enhanced** — compact JSON keys, human-readable miner addresses, `is_block_solution` flag, `desired_version`, coinbase ASCII tag (longest 10+ char run with letters), DOGE discovered blocks.
- **`/web/share/<hash>` endpoint** — full share lookup via `set_share_lookup_fn` callback. Returns p2pool-compatible JSON with block solution detection, DOGE block info, LTC confirmations.
- **V36? column in Current Payouts** — green checkmark (V36), teal arrow (signaling), red X (V35 only, no DOGE).
- **Time axis** — left-side hour labels on defrag grid showing share age per row.
- **WoW quality colors** — Best Share: Epic purple glow. Twin blocks: Legendary orange pulse.

### Changed
- "My Shares" / "Mine" renamed to "This Node" throughout.
- Share explorer section renamed to "Sharechain Transparency Explorer".
- Donation field removed from tooltips (always 0 in V36+).

## [0.9.5] - 2026-03-27

### Milestone
- **Embedded DOGE merged mining** — first DOGE block accepted on testnet4alpha via pure embedded SPV P2P. Zero daemon dependencies for LTC+DOGE mining.

### Added
- **Embedded LTC SPV node** (`--embedded-ltc`) — HeaderChain with LevelDB persistence, P2P header sync, MWEB HogEx carry-forward, mempool with conflict detection. Blocks accepted on LTC testnet.
- **Embedded DOGE SPV node** (`--embedded-doge`) — AuxPoW header parser, DigiShield v3 difficulty, random subsidy via Mersenne Twister (boost-compatible), auto-generated `--merged DOGE:98` spec.
- **DOGE-compatible P2P protocol** — protocol version 70015, no NODE_WITNESS/NODE_MWEB, no sendcmpct v2, no feefilter, MSG_BLOCK instead of MSG_MWEB_BLOCK for DOGE peers.
- **AuxPoW header parser** — `parse_doge_headers_message()` extracts 80-byte base headers from DOGE extended P2P format (2000 headers/batch).
- **Isolated network mode** — `disable_discovery` for testnet4alpha: single-peer operation, no addr crawl, no emergency refresh.
- **DNS seed discovery** — async DNS resolution with fixed seed fallback for both LTC and DOGE networks.
- **Addrman hardening** — network group dedup, tried/new table separation, anchor peer persistence.
- **Block version from chain tip** — derives BIP9/AuxPoW version bits from tip header instead of hardcoded constants.
- **Block hex logging** — saves merged block hex to `/tmp/c2pool_doge_block_*.hex` for manual verification.

### Fixed
- **Heap corruption in refresh_work()** — two threads (embedded header callback + stratum submit) racing through `build_coinbase_parts()`. Fixed with try_lock serialization.
- **SIGSEGV #1: StratumSession timer use-after-free** — timer callbacks held raw `this` pointer. Fixed with `weak_from_this()`.
- **SIGSEGV #2: JobSnapshot map reference invalidated** — copy by value instead of holding map reference.
- **DOGE coinbase overpay** — testnet4alpha uses random rewards (Mersenne Twister seeded from prevHash), not fixed 500k DOGE. Implemented exact Dogecoin Core subsidy calculation.
- **DOGE AuxPoW version mismatch** — committed block hash used version without AuxPoW bit (0x100), causing AuxPoW proof check failure. Both commit and submit now use identical version.
- **DOGE header sync stall** — empty locator sent genesis hash causing peer to skip genesis block. Fixed: empty locator triggers genesis-inclusive response.
- **DOGE AuxPoW PoW validation** — scrypt validation on AuxPoW blocks fails because PoW is on parent chain. Skip scrypt for AuxPoW heights.
- **O(n^2) header sync** — `rebuild_height_index()` on every header. Incremental update for linear chain.
- **bits=0 after checkpoint** — chain too short for retarget. Fallback to pow_limit.
- **BIP9 version bits** — hardcoded BLOCK_VERSION=4. Derive from chain tip.
- **NODE_MWEB not advertised** — peers ignored MSG_MWEB_BLOCK requests. Added to version services.
- **Equal-work chain reorg** — testnet min-difficulty blocks have equal work. Switch tip on equal work at same height.
- **Deadlock on reorg** — tip-changed callback inside HeaderChain mutex. Deferred PendingTipChange.
- **Stale mempool transactions** — never removed confirmed txs. Added remove_for_block + conflict detection.

## [0.9.2] - 2026-03-20

### Security
- **fix: Share target validation** — Reject shares where `target > max_target` (matching p2pool-merged-v36 v0.14-alpha fix). Closes latent vulnerability present since p2pool inception.
- **fix: Bootstrap share target** — Use hardest chain bits during bootstrap instead of MAX_TARGET. Prevents easy-share flooding when joining existing networks.

### Bug Fixes
- **fix: PPLNS desired_weight cap** — V36 exponential decay now uses unlimited desired_weight (`2^288 - 1`). The cap truncated the PPLNS window to ~2 shares on testnet, causing single-miner payouts.
- **fix: merged_payout_hash consensus** — Walk VERIFIED chain only (not raw chain) to exclude c2pool's own unverified shares. Defer check until verified depth >= CHAIN_LENGTH. Fixes consensus divergence with p2pool peers.
- **fix: Share difficulty (desired_target)** — Pass MAX_TARGET (clipped to pool share difficulty) instead of block difficulty. Block difficulty made shares 2634x too hard, causing c2pool's miner to contribute negligible PPLNS weight.
- **fix: PPLNS race condition** — Recompute PPLNS from frozen prev_share in `build_connection_coinbase`. Prevents stale coinbase when chain advances between template creation and share submission.
- **fix: Log rotation** — Add target directory for log rotation, increase default to 100MB.

### Added
- **`/miner_thresholds` API endpoint** — Returns minimum viable hashrate (normal and with 30x DUST range), minimum payout per share, pool hashrate, PPLNS window duration. Enables dashboard display of miner feasibility.
- **`MinerThresholds` struct** — Pool-level computation of minimum viable hashrate from chain state.
- **SHAREREQ diagnostic** — Log first 5 SHAREREQ misses with chain size for debugging share sync issues.

### Documentation
- Analysis documents in frstrtr/the: DESIRED_WEIGHT_CAP_BUG.md, SHARE_TARGET_VALIDATION.md, SHARE_PERIOD_AND_TINY_MINERS.md, TINY_MINER_ECONOMICS.md

## [0.9.1] - 2026-03-19

### Added (untested — implemented, needs live validation)
- **BIP 152 compact blocks** — full send/receive path, SipHash-based short
  IDs, block reconstruction from mempool, wtxidrelay negotiation (BIP 339).
  LevelDB pruning of evicted shares. 20 new tests.
- **AutoRatchet V36→V37** — autonomous share version transition state machine
  with voting, activation thresholds, and rollback safety. 23 new tests.
- **Redistribute V2** — graduated boost, hybrid mode, threshold-based
  activation, opt-in per miner. 19 new tests.
- **Naughty share punishment** — ancestor propagation + head scoring penalty
  for misbehaving share chains.
- **Merged coinbase consensus verification** — 7-step chain verification
  prevents merged mining reward theft. `merged_payout_hash` verified in
  `share_check()`.
- **Canonical merged coinbase** — PPLNS coinbase with THE state root anchoring
  in merged chain blocks (DOGE, etc.).
- **Merged PPLNS compatibility** — 3-tier address normalization matching
  Python p2pool for cross-pool interop.
- **Found block persistence** — Layer +2 persistent storage with proper
  blockchain acceptance verification via RPC.
- **THE checkpoint consumer** — store, verify against blockchain, prune
  orphaned checkpoints on startup. REST API endpoints for checkpoint queries.
- **THE coinbase state commitment** — unified share retention policy with
  THE state root embedded in coinbase scriptSig.
- **Coinbase builder** — dynamic scriptSig layout with `--coinbase-text`
  operator customization and THE metadata embedding.
- **Private sharechain identity** — `--network-id` / `--chain-id` /
  `--chain-prefix` for isolated pool networks. Secure tagged-hash chain
  fingerprint (8-byte SHA256d, collision-free).
- **Startup modes** — `--genesis`, `--wait-for-peers`, `--startup-mode
  auto|genesis|wait` for flexible bootstrapping.
- **DOGE P2P header sync** — always active when P2P port configured,
  independent SPV chain for merged mining verification.
- **Merged mining coins** — added support for PEP, BELLS, LKY, JKC, SHIC,
  DINGO (chain IDs and address formats).
- **Phase 6: DigiByte** — Scrypt parent chain config for DGB as alternative
  parent chain (embedded SPV for LTC/DOGE).
- **Stratum extensions** — ASICBoost (version-rolling), NiceHash/MRR
  compatibility, address separator parsing.
- **Mining OS integration** — HiveOS, MinerStat, RaveOS deploy templates
  and flight sheet configs.
- **Dashboard API extensions** — warnings endpoint, merged chain payouts,
  daemon health tracking with contact-lost detection.
- **API reference documentation** — comprehensive REST endpoint docs.

### Fixed
- **Share PoW invalid (CRITICAL)** — p2pool rejected all c2pool shares as
  "share PoW invalid". Two root causes found and fixed:
  1. Coinbase scriptSig mismatch: `compute_ref_hash_for_work` omitted the
     32-byte THE state_root that `build_coinbase_parts` appends to the
     coinbase scriptSig, causing ref_hash divergence.
  2. Segwit merkle branches not frozen: `txid_merkle_link` branches and
     `wtxid_merkle_root` changed between GBT updates. Shares from older
     jobs used stale branch data. Now frozen at template time through
     RefHashResult → JobEntry → JobSnapshot → ShareCreationParams pipeline.
- **Variable shadowing (CRITICAL)** — `std::string gbt_block_nbits` at line
  920 of stratum_server.cpp shadowed the outer variable, causing ALL frozen
  share fields (absheight, bits, max_bits, etc.) to be zero.
- **verify_share block target** — used `share.m_bits` (share target) instead
  of `share.m_min_header.m_bits` (block target) for `merged_payout_hash`,
  causing ~100-200x weight difference in PPLNS distribution.
- **ref_stream segwit_data** — `PossiblyNoneType` serialization: c2pool
  skipped `segwit_data` when None (0 bytes) while p2pool always serializes
  default (33 bytes). Fixed to always serialize.
- **Share field drift** — ref_hash computed at template time, but share
  fields recomputed at submit time from different tracker state. Fixed by
  freezing absheight, abswork, far_share_hash, timestamp, bits, max_bits,
  merged_payout_hash at template time and passing through job snapshot chain.
- **LevelDB lock conflict** — EnhancedNode and NodeImpl both opened the same
  LevelDB database. EnhancedNode now defers to NodeImpl.
- **Persist path mismatch** — EnhancedNode used "testnet", NodeImpl used
  "litecoin_testnet". Unified to coin-prefixed path.
- **Crash during share logging** — `share.ACTION({...})` after
  `m_tracker.add(share)` accessed moved variant. Log BEFORE add.
- **Boost.Log rotation** — `keywords::target` moved debug.log to logs/.
  Removed target keyword to keep debug.log at `~/.c2pool/debug.log`.
- **"from localhost:0"** log for LevelDB-loaded and downloaded shares.
  Database shares now show "from database", downloaded shares show peer addr.

### Added
- **p2pool-style share logging** — "Received share: hash=X height=Y from
  SOURCE", "Processing N shares from SOURCE...", "GOT SHARE!", and
  "P2Pool: N shares in chain (M verified/N total) Peers: P" status line.
- **Share creation counters** — periodic logging of calls/guard_blocked/
  pow_failed/created every 60 seconds.
- **Crash handler** — catches SIGSEGV/SIGABRT, writes backtrace to
  `/tmp/c2pool_crash.log`. Also `std::set_terminate()` handler.
- **Startup banner** — framed MIT license warning in LOG_WARNING.
- **hash_link unit tests** — 11 tests including production-path coinbase
  round-trip verification. Added to CI build targets.
- **Share cross-check** — runs `share_init_verify` on self-created shares
  before broadcasting; prevents sending shares peers would reject.
- **Faster initial sync** — batch size scaled with O(chain_length) walk cost.

### Changed
- Stratum `nbits` field now sends GBT block difficulty (not share target).
  Miners put this in the 80-byte header nBits field.
- Share chain guard: only blocks on null prev_share_hash (removed wrong
  verified >= 100 guard that prevented share creation).

## [0.7.0] - 2026-03-12

### Added
- GitHub Actions CI workflow (Ubuntu 24.04, GCC 13, Conan 2) — builds all
  targets and runs full 94-test suite on every push/PR to `master`
- Regression test suite `test_hardening` (20 tests): `CollectSoftforkNames`,
  `SoftforkGate`, `ReplyMatcherConfig`, `ReplyMatcherResponse`,
  `ReplyMatcherTimeout`
- `src/impl/ltc/coin/softfork_check.hpp` — extracted header-only
  `ltc::coin::collect_softfork_names()` for direct unit testability
- `util/create_transition_message.py` — public Python3 CLI for authority key
  holders to sign stake-transition messages
- `util/README.md` — usage instructions for the authority tool

### Fixed
- Removed stale `libs/googletest` gitlink (mode 160000, no `.gitmodules`
  entry) that caused spurious CI warnings; GTest is provided by Conan
- All GitHub Actions now use Node.js 24-native versions (checkout@v6,
  cache@v5, setup-python@v6, upload-artifact@v7) — no deprecation warnings
- 15 stale TODO comments removed across 5 files

### Changed
- `master` is now the default branch (was `p2pool-v36-compat`); old master
  preserved as `master-legacy` at `89d0620e`
- CI uses `build_ci/` output folder to avoid stale committed `build/`
  paths (`CMakePresets.json` has hardcoded developer-local paths)
- Conan profile auto-patched to `cppstd=20` on first CI run

### Documentation
- `README.md` fully rewritten: CI badge, feature/status table, correct
  quick-start for Ubuntu 24.04, CLI examples, port/API tables, authority
  blob section, build targets table
- `doc/build-unix.md` fully rewritten for Ubuntu 24.04 + Conan 2:
  verified apt package list, PEP 668 note for pip, exact build sequence,
  test suite section, runtime examples, troubleshooting

## [Unreleased] - 2025-07-14

### Added
- **Web dashboard gate** — built-in static file serving from configurable
  `--dashboard-dir` (default `web-static/`); modern dark-theme dashboard
  with pool stats, graphs, share explorer, and auto-refresh
- **p2pool legacy API compatibility** — 7 new REST endpoints (`/local_stats`,
  `/p2pool_global_stats`, `/web/version`, `/web/currency_info`,
  `/payout_addr`, `/payout_addrs`, `/web/best_share_hash`) returning the
  exact JSON shapes the original p2pool/p2pool and jtoomim/p2pool dashboards
  expect; existing community dashboards work without modification
- **c2pool.js SDK** — universal JavaScript API client library bundled in
  `web-static/c2pool.js` with helpers for hashrate formatting, duration,
  coin display, and parallel data fetching
- **Dashboard integration guide** — comprehensive developer documentation
  in `docs/DASHBOARD_INTEGRATION.md` covering full API reference, migration
  from p2pool dashboards, custom dashboard creation, theming, and security
- `--dashboard-dir` CLI flag and `dashboard_dir` YAML key

## [Unreleased] - 2025-07-06

### Added
- **Comprehensive operational config** — 13 new CLI flags and matching YAML
  keys for logging, P2P, memory, cache, CORS, storage, and payout tuning
  (`--log-file`, `--log-level`, `--log-rotation-mb`, `--log-max-mb`,
  `--p2p-max-peers`, `--ban-duration`, `--rss-limit-mb`, `--cors-origin`,
  `--payout-window`, `--storage-save-interval`, `--max-coinbase-outputs`)
- `Logger::init()` now accepts file name, rotation MB, max total MB, and
  log level string (trace/debug/info/warning/error); old init() delegates
- Node P2P params (`MAX_PEERS`, `BAN_DURATION`, cache sizes, RSS limit) are
  now runtime-configurable via setter methods
- CORS `Access-Control-Allow-Origin` reads from `MiningInterface` config
  instead of hardcoded `"*"`
- `config/c2pool_testnet.yaml` rewritten — dead keys removed, all wired keys
  documented with inline comments
- Full configuration reference table in `README.md`
- Vardiff (variable difficulty) for stratum sessions: automatic share
  difficulty targeting via `--stratum-min-diff`, `--stratum-max-diff`,
  `--stratum-target-time`, `--no-vardiff`
- `StratumConfig` struct with CLI and YAML pipeline
- Bech32 (native SegWit) address support in payout validation

### Fixed
- `MAX_COINBASE_OUTPUTS` raised from 10 to 4000 (matching Python p2pool);
  eliminates silent payout truncation on busy pools
- `MINIMUM_PAYOUT_SATOSHIS` fixed from 100 000 to 1 — coinbase outputs are
  exempt from the dust limit
- P2P default port: mainnet 9326 (matches p2pool-merged-v36 sharechain)
- YAML testnet ports corrected: p2p 9333 → 19326, stratum 8084 → 19327
- Ghost share tracker silenced via `vardiff_enabled_` flag
- Stale sharechain view crash on missing shares

### Added
- FreeBSD build support and compatibility
- CMake 3.30+ compatibility (automatic FindBoost fallback)
- Enhanced mining pool web server with HTTP/JSON-RPC and Stratum protocols
- Comprehensive Litecoin address validation (legacy, P2SH, Bech32)
- Automatic blockchain synchronization detection
- Mining monitoring and hashrate tracking tools

### Fixed
- CMake build system compatibility with newer CMake versions (3.30+)
- Boost library linking issues on FreeBSD and modern systems
- GTest made optional for main builds (tests only build if GTest available)
- Cross-platform build dependencies and documentation

### Changed
- Updated build system to support both old and new Boost/CMake combinations
- Improved documentation with platform-specific instructions
- Enhanced mining interface with real-time sync status

### Documentation
- Added comprehensive FreeBSD build guide
- Updated Unix build instructions with multi-platform support
- Added troubleshooting section for common build issues
- Documented mining pool features and supported protocols

## Previous Versions
See git history for earlier changes.
