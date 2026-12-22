// src/core/param_catalog.inc  -- DECLARATIVE, Qt-free, generated data.
// One canonical param per C2P_PARAM; per-binary spellings via C2P_ALIAS.
// DO NOT hand-edit spellings without also updating the mains: the
// ci/check_param_catalog.py tripwire enforces main<->catalog consistency.
//
// C2P_PARAM(canon, section, type, mutability, applic_mask, default_kind, default_literal, validator, help)
// C2P_ALIAS(canon, binary, spelling, style)
#ifndef C2P_PARAM
#define C2P_PARAM(canon, section, type, mut, applic, dkind, dlit, val, help)
#endif
#ifndef C2P_ALIAS
#define C2P_ALIAS(canon, binary, spelling, style)
#endif

C2P_PARAM("meta.version", Meta, BOOL, COMPILE_TIME_READONLY, C_ALL, LIT, "false", NONE, "print version and exit")
  C2P_ALIAS("meta.version", BIN_DASH, "--version", FLAG)
  C2P_ALIAS("meta.version", BIN_LTC, "--version", FLAG)
  C2P_ALIAS("meta.version", BIN_BTC, "--version", FLAG)
  C2P_ALIAS("meta.version", BIN_DGB, "--version", FLAG)
  C2P_ALIAS("meta.version", BIN_BCH, "--version", FLAG)
  C2P_ALIAS("meta.version", BIN_BIP110, "--version", FLAG)

C2P_PARAM("meta.help", Meta, BOOL, COMPILE_TIME_READONLY, C_ALL, LIT, "false", NONE, "print help and exit")
  C2P_ALIAS("meta.help", BIN_DASH, "--help", FLAG)
  C2P_ALIAS("meta.help", BIN_LTC, "--help", FLAG)
  C2P_ALIAS("meta.help", BIN_LTC, "-h", SHORT)
  C2P_ALIAS("meta.help", BIN_BTC, "--help", FLAG)
  C2P_ALIAS("meta.help", BIN_BTC, "-h", SHORT)
  C2P_ALIAS("meta.help", BIN_DGB, "--help", FLAG)
  C2P_ALIAS("meta.help", BIN_BCH, "--help", FLAG)
  C2P_ALIAS("meta.help", BIN_BIP110, "--help", FLAG)
  C2P_ALIAS("meta.help", BIN_BIP110, "-h", SHORT)

C2P_PARAM("meta.data_dir", Meta, PATH, RESTART, C_ALL, LIT, "", NONE, "data directory (pre-scanned; roots DB/logs)")
  C2P_ALIAS("meta.data_dir", BIN_DASH, "--data-dir", VALUE)
  C2P_ALIAS("meta.data_dir", BIN_LTC, "--data-dir", VALUE)
  C2P_ALIAS("meta.data_dir", BIN_BTC, "--data-dir", VALUE)
  C2P_ALIAS("meta.data_dir", BIN_DGB, "--data-dir", VALUE)
  C2P_ALIAS("meta.data_dir", BIN_BCH, "--data-dir", VALUE)

// Control-plane (M0b): the monolithic settings-file path override and the
// resolved-config diagnostic. Both are COMPILE_TIME_READONLY so the loader
// refuses them from inside a settings file (you cannot set the settings path
// from the settings file) and so the scanner never mirrors them into the
// resolved-config dump (they are not resolved config).
C2P_PARAM("meta.settings_path", Meta, PATH, COMPILE_TIME_READONLY, C_ALL, LIT, "", NONE, "explicit settings-file path (default <data-dir>/c2pool.toml)")
  C2P_ALIAS("meta.settings_path", BIN_DASH, "--settings", VALUE)
  C2P_ALIAS("meta.settings_path", BIN_LTC, "--settings", VALUE)
  C2P_ALIAS("meta.settings_path", BIN_BTC, "--settings", VALUE)
  C2P_ALIAS("meta.settings_path", BIN_DGB, "--settings", VALUE)
  C2P_ALIAS("meta.settings_path", BIN_BCH, "--settings", VALUE)

C2P_PARAM("meta.dump_resolved_config", Meta, BOOL, COMPILE_TIME_READONLY, C_ALL, LIT, "false", NONE, "print the fully resolved config with per-key source, then exit")
  C2P_ALIAS("meta.dump_resolved_config", BIN_DASH, "--dump-resolved-config", FLAG)
  C2P_ALIAS("meta.dump_resolved_config", BIN_LTC, "--dump-resolved-config", FLAG)
  C2P_ALIAS("meta.dump_resolved_config", BIN_BTC, "--dump-resolved-config", FLAG)
  C2P_ALIAS("meta.dump_resolved_config", BIN_DGB, "--dump-resolved-config", FLAG)
  C2P_ALIAS("meta.dump_resolved_config", BIN_BCH, "--dump-resolved-config", FLAG)

C2P_PARAM("meta.ack_money_settings", Meta, BOOL, COMPILE_TIME_READONLY, C_ALL, LIT, "false", NONE, "compute+print the money-ack hash for the resolved settings file, then exit")
  C2P_ALIAS("meta.ack_money_settings", BIN_DASH, "--ack-money-settings", FLAG)
  C2P_ALIAS("meta.ack_money_settings", BIN_LTC, "--ack-money-settings", FLAG)
  C2P_ALIAS("meta.ack_money_settings", BIN_BTC, "--ack-money-settings", FLAG)
  C2P_ALIAS("meta.ack_money_settings", BIN_DGB, "--ack-money-settings", FLAG)
  C2P_ALIAS("meta.ack_money_settings", BIN_BCH, "--ack-money-settings", FLAG)

// Control-plane apply token file (#157 Slice 3). DORMANT launch seam: pointing
// this at a 0600 owner-only file whose contents are a 32-128 char token loads
// that token via config_endpoint::set_control_token() at startup, which is the
// ONLY production caller that arms POST /api/config[/apply]. Absent (the
// default) => no token => the apply endpoint stays fail-closed (503 armed:false)
// exactly as on master. MONEY_RESTART: it is money-adjacent (it is what makes
// runtime money-key arming reachable at all), so setting it from a settings
// file requires the money-ack ceremony; changing it needs a restart. It is
// never a runtime-appliable key (no ParamApplier setter), so the apply path's
// runtime-setter precondition refuses any attempt to set it over HTTP.
C2P_PARAM("control.token_file", Gate, PATH, MONEY_RESTART, C_DASH, LIT, "", NONE, "control-plane apply token file (0600, owner-only, 32-128 char token; DORMANT, arms POST /api/config/apply when present)")
  C2P_ALIAS("control.token_file", BIN_DASH, "--control-plane-token-file", VALUE)

C2P_PARAM("meta.run", Meta, BOOL, RESTART, C_DASH|C_DGB, LIT, "false", NONE, "run the node")
  C2P_ALIAS("meta.run", BIN_DASH, "--run", FLAG)
  C2P_ALIAS("meta.run", BIN_DGB, "--run", FLAG)

C2P_PARAM("meta.selftest", Meta, BOOL, RESTART, C_DASH|C_DGB|C_BCH, LIT, "false", NONE, "run self-test")
  C2P_ALIAS("meta.selftest", BIN_DASH, "--selftest", FLAG)
  C2P_ALIAS("meta.selftest", BIN_DGB, "--selftest", FLAG)
  C2P_ALIAS("meta.selftest", BIN_BCH, "--selftest", FLAG)

C2P_PARAM("meta.mine_block", Meta, BOOL, RESTART, C_DASH, LIT, "false", NONE, "one-shot CPU miner harness")
  C2P_ALIAS("meta.mine_block", BIN_DASH, "--mine-block", FLAG)

C2P_PARAM("meta.blockchain", Meta, ENUM_STR, RESTART, C_LTC, LIT, "ltc", ENUM_MEMBER, "select chain (ltc/doge/...)")
  C2P_ALIAS("meta.blockchain", BIN_LTC, "--net", VALUE)
  C2P_ALIAS("meta.blockchain", BIN_LTC, "--blockchain", VALUE)

C2P_PARAM("meta.mode_integrated", Meta, BOOL, RESTART, C_LTC, LIT, "true", NONE, "integrated mode (default on)")
  C2P_ALIAS("meta.mode_integrated", BIN_LTC, "--integrated", FLAG)

C2P_PARAM("meta.mode_solo", Meta, BOOL, RESTART, C_LTC, LIT, "false", NONE, "solo mode")
  C2P_ALIAS("meta.mode_solo", BIN_LTC, "--solo", FLAG)

C2P_PARAM("meta.mode_custodial", Meta, BOOL, RESTART, C_LTC, LIT, "false", NONE, "custodial mode")
  C2P_ALIAS("meta.mode_custodial", BIN_LTC, "--custodial", FLAG)

C2P_PARAM("meta.mode_sharechain", Meta, BOOL, RESTART, C_LTC, LIT, "false", NONE, "sharechain mode")
  C2P_ALIAS("meta.mode_sharechain", BIN_LTC, "--sharechain", FLAG)

C2P_PARAM("meta.mode_standalone", Meta, BOOL, RESTART, C_LTC, LIT, "false", NONE, "standalone mode")
  C2P_ALIAS("meta.mode_standalone", BIN_LTC, "--standalone", FLAG)

C2P_PARAM("meta.mode_genesis", Meta, BOOL, RESTART, C_LTC, LIT, "false", NONE, "genesis mode")
  C2P_ALIAS("meta.mode_genesis", BIN_LTC, "--genesis", FLAG)

C2P_PARAM("meta.wait_for_peers", Meta, BOOL, RESTART, C_LTC, LIT, "false", NONE, "wait for peers on startup")
  C2P_ALIAS("meta.wait_for_peers", BIN_LTC, "--wait-for-peers", FLAG)

C2P_PARAM("meta.startup_mode", Meta, ENUM_STR, RESTART, C_LTC, LIT, "wait", ENUM_MEMBER, "startup mode auto/genesis/wait")
  C2P_ALIAS("meta.startup_mode", BIN_LTC, "--startup-mode", VALUE)

C2P_PARAM("meta.startup_timeout", Meta, INT64, RESTART, C_LTC, LIT, "60", NONE, "startup timeout seconds")
  C2P_ALIAS("meta.startup_timeout", BIN_LTC, "--startup-timeout", VALUE)

C2P_PARAM("meta.config_yaml", Meta, PATH, RESTART, C_LTC, LIT, "", NONE, "DEPRECATED legacy YAML config overlay")
  C2P_ALIAS("meta.config_yaml", BIN_LTC, "--config", VALUE)

C2P_PARAM("meta.ibd", Meta, BOOL, RESTART, C_BCH, LIT, "false", NONE, "initial block download harness")
  C2P_ALIAS("meta.ibd", BIN_BCH, "--ibd", FLAG)

C2P_PARAM("meta.with_peer_verify", Meta, BOOL, RESTART, C_BCH, LIT, "false", NONE, "peer-verify harness")
  C2P_ALIAS("meta.with_peer_verify", BIN_BCH, "--with-peer-verify", FLAG)

C2P_PARAM("meta.pool", Meta, BOOL, RESTART, C_BCH, LIT, "false", NONE, "pool mode harness")
  C2P_ALIAS("meta.pool", BIN_BCH, "--pool", FLAG)

C2P_PARAM("meta.near_tip", Meta, BOOL, RESTART, C_BCH, LIT, "false", NONE, "near-tip harness")
  C2P_ALIAS("meta.near_tip", BIN_BCH, "--near-tip", FLAG)

C2P_PARAM("meta.auto_kick", Meta, BOOL, RESTART, C_BCH, LIT, "false", NONE, "auto-kick harness")
  C2P_ALIAS("meta.auto_kick", BIN_BCH, "--auto-kick", FLAG)

C2P_PARAM("meta.max_seconds", Meta, INT64, RESTART, C_BCH, LIT, "0", NONE, "harness max seconds")
  C2P_ALIAS("meta.max_seconds", BIN_BCH, "--max-seconds", VALUE)

C2P_PARAM("network.testnet", Network, BOOL, MONEY_RESTART, C_DASH|C_LTC|C_BTC|C_BCH, LIT, "false", NONE, "testnet network identity")
  C2P_ALIAS("network.testnet", BIN_DASH, "--testnet", FLAG)
  C2P_ALIAS("network.testnet", BIN_LTC, "--testnet", FLAG)
  C2P_ALIAS("network.testnet", BIN_BTC, "--testnet", FLAG)
  C2P_ALIAS("network.testnet", BIN_BCH, "--testnet", FLAG)

C2P_PARAM("network.regtest", Network, BOOL, MONEY_RESTART, C_DASH|C_LTC|C_BTC|C_DGB|C_BCH, LIT, "false", NONE, "regtest network identity")
  C2P_ALIAS("network.regtest", BIN_DASH, "--regtest", FLAG)
  C2P_ALIAS("network.regtest", BIN_LTC, "--regtest", FLAG)
  C2P_ALIAS("network.regtest", BIN_BTC, "--regtest", FLAG)
  C2P_ALIAS("network.regtest", BIN_DGB, "--regtest", FLAG)
  C2P_ALIAS("network.regtest", BIN_BCH, "--regtest", FLAG)

C2P_PARAM("network.testnet4", Network, BOOL, MONEY_RESTART, C_BTC|C_BCH, LIT, "false", NONE, "testnet4 network identity")
  C2P_ALIAS("network.testnet4", BIN_BTC, "--testnet4", FLAG)
  C2P_ALIAS("network.testnet4", BIN_BCH, "--testnet4", FLAG)

C2P_PARAM("network.doge_testnet4alpha", Network, BOOL, MONEY_RESTART, C_LTC|C_DOGE, LIT, "false", NONE, "doge testnet4alpha identity")
  C2P_ALIAS("network.doge_testnet4alpha", BIN_LTC, "--doge-testnet4alpha", FLAG)

C2P_PARAM("network.coin_genesis", Network, STRING, MONEY_RESTART, C_DGB, LIT, "", HASH256, "coin genesis hash override")
  C2P_ALIAS("network.coin_genesis", BIN_DGB, "--coin-genesis", VALUE)

C2P_PARAM("sharechain.listen", Sharechain, HOSTPORT, RESTART, C_ALL, FROM_POOL_CONFIG, "", HOSTPORT_V, "sharechain P2P bind [HOST:]PORT")
  C2P_ALIAS("sharechain.listen", BIN_DASH, "--listen", VALUE)
  C2P_ALIAS("sharechain.listen", BIN_LTC, "--p2pool-port", VALUE)
  C2P_ALIAS("sharechain.listen", BIN_LTC, "--p2p-port", VALUE)
  C2P_ALIAS("sharechain.listen", BIN_LTC, "--port", VALUE)
  C2P_ALIAS("sharechain.listen", BIN_BTC, "--sharechain-port", VALUE)
  C2P_ALIAS("sharechain.listen", BIN_DGB, "--sharechain-port", VALUE)

C2P_PARAM("sharechain.addnodes", Sharechain, LIST_HOSTPORT, RESTART, C_DASH|C_BTC|C_BIP110|C_BCH|C_DGB, LIT, "", HOSTPORT_V, "persistent outbound sharechain peers")
  C2P_ALIAS("sharechain.addnodes", BIN_DASH, "--addnode", VALUE)
  C2P_ALIAS("sharechain.addnodes", BIN_BTC, "--sharechain-addnode", VALUE)
  C2P_ALIAS("sharechain.addnodes", BIN_BIP110, "--sharechain-addnode", VALUE)
  C2P_ALIAS("sharechain.addnodes", BIN_BCH, "--sharechain-addnode", VALUE)
  C2P_ALIAS("sharechain.addnodes", BIN_DGB, "--sharechain-addnode", VALUE)

C2P_PARAM("sharechain.connects", Sharechain, LIST_HOSTPORT, RESTART, C_DASH, LIT, "", HOSTPORT_V, "connect-only sharechain peers")
  C2P_ALIAS("sharechain.connects", BIN_DASH, "--connect", VALUE)

C2P_PARAM("sharechain.legacy_peer", Sharechain, HOSTPORT, RESTART, C_BTC, LIT, "", HOSTPORT_V, "legacy single sharechain peer")
  C2P_ALIAS("sharechain.legacy_peer", BIN_BTC, "--p2pool", VALUE)

C2P_PARAM("sharechain.seeds", Sharechain, LIST_HOSTPORT, RESTART, C_LTC, LIT, "", HOSTPORT_V, "seed nodes (repeatable)")
  C2P_ALIAS("sharechain.seeds", BIN_LTC, "-n", SHORT)

C2P_PARAM("sharechain.no_p2p_relay", Sharechain, BOOL, RESTART, C_DASH|C_DGB, LIT, "false", NONE, "suppress embedded won-block relay")
  C2P_ALIAS("sharechain.no_p2p_relay", BIN_DASH, "--no-p2p-relay", FLAG)
  C2P_ALIAS("sharechain.no_p2p_relay", BIN_DGB, "--no-p2p-relay", FLAG)

// DGB is held at V35 until a flag day (operator, 2026-11-27): the V36 share
// ratchet runs only when the operator enables it.
C2P_PARAM("sharechain.v36_ratchet", Sharechain, BOOL, MONEY_RESTART, C_DGB, LIT, "false", NONE, "enable the V36 share ratchet (default: shares held at V35)")
  C2P_ALIAS("sharechain.v36_ratchet", BIN_DGB, "--v36-ratchet", FLAG)

C2P_PARAM("sharechain.deferred_mint", Sharechain, TRISTATE_BOOL, RESTART, C_DASH, NONE, "", NONE, "queue a solve a busy tracker declines and mint it when the lock frees (default off; --deferred-mint enables)")
  C2P_ALIAS("sharechain.deferred_mint", BIN_DASH, "--deferred-mint", FLAG)
  C2P_ALIAS("sharechain.deferred_mint", BIN_DASH, "--no-deferred-mint", FLAG_NO_PREFIX)

C2P_PARAM("sharechain.frozen_job_cap_mb", Sharechain, INT64, RESTART, C_DASH, NONE, "", NONE, "frozen-job registry byte cap in MiB (default auto: min(256 MiB, memory.max/8), floor 64 MiB; range 1 MiB - 1 TiB, i.e. 1..1048576)")
  C2P_ALIAS("sharechain.frozen_job_cap_mb", BIN_DASH, "--frozen-job-cap-mb", VALUE)

C2P_PARAM("sharechain.max_conns", Sharechain, INT64, RESTART, C_LTC, LIT, "0", NONE, "max connections")
  C2P_ALIAS("sharechain.max_conns", BIN_LTC, "--max-conns", VALUE)

C2P_PARAM("sharechain.outgoing_conns", Sharechain, INT64, RESTART, C_LTC, LIT, "0", NONE, "outgoing connections")
  C2P_ALIAS("sharechain.outgoing_conns", BIN_LTC, "--outgoing-conns", VALUE)

C2P_PARAM("sharechain.disable_upnp", Sharechain, BOOL, RESTART, C_LTC, LIT, "false", NONE, "disable UPnP")
  C2P_ALIAS("sharechain.disable_upnp", BIN_LTC, "--disable-upnp", FLAG)

C2P_PARAM("sharechain.p2p_max_peers", Sharechain, INT64, RESTART, C_LTC, LIT, "30", NONE, "p2p max peers")
  C2P_ALIAS("sharechain.p2p_max_peers", BIN_LTC, "--p2p-max-peers", VALUE)

C2P_PARAM("sharechain.ban_duration", Sharechain, INT64, LIVE, C_LTC, LIT, "300", NONE, "ban duration seconds")
  C2P_ALIAS("sharechain.ban_duration", BIN_LTC, "--ban-duration", VALUE)

C2P_PARAM("sharechain.network_id", Sharechain, HEX, MONEY_RESTART, C_LTC|C_BTC|C_DASH, LIT, "", HEX_EVEN, "private sharechain identifier (forks chain)")
  C2P_ALIAS("sharechain.network_id", BIN_LTC, "--network-id", VALUE)
  C2P_ALIAS("sharechain.network_id", BIN_LTC, "--chain-id", VALUE)
  C2P_ALIAS("sharechain.network_id", BIN_BTC, "--network-id", VALUE)
  C2P_ALIAS("sharechain.network_id", BIN_DASH, "--network-id", VALUE)
C2P_PARAM("sharechain.v3601_activation_time", Sharechain, INT64, MONEY_RESTART, C_LTC, LIT, "", NONE, "share version 3601 flag day, unix time (testnet / private --network-id chain only)")
  C2P_ALIAS("sharechain.v3601_activation_time", BIN_LTC, "--v3601-activation-time", VALUE)

C2P_PARAM("sharechain.prefix", Sharechain, HEX, MONEY_RESTART, C_LTC|C_BTC|C_DASH, LIT, "", HEX_EVEN, "private sharechain prefix")
  C2P_ALIAS("sharechain.prefix", BIN_LTC, "--prefix", VALUE)
  C2P_ALIAS("sharechain.prefix", BIN_BTC, "--prefix", VALUE)
  C2P_ALIAS("sharechain.prefix", BIN_DASH, "--prefix", VALUE)

// Named sharechain network (DASH): "v36" / "dash-v36" = the DASH v36 network
// (identifier ac2785363c0180b8, prefix 8d8516bac9edd280). Money-class: it
// changes the chain identity like network_id. Exclusive with network_id/prefix.
C2P_PARAM("sharechain.network", Sharechain, ENUM_STR, MONEY_RESTART, C_DASH, LIT, "", ENUM_MEMBER, "named sharechain network: v36 = the DASH v36 network (forks chain)")
  C2P_ALIAS("sharechain.network", BIN_DASH, "--net", VALUE)

C2P_PARAM("coin_p2p.connect", CoinP2P, LIST_HOSTPORT, RESTART, C_DASH|C_BCH, LIT, "", HOSTPORT_V, "explicit coin-network dial")
  C2P_ALIAS("coin_p2p.connect", BIN_DASH, "--coin-p2p-connect", VALUE)
  C2P_ALIAS("coin_p2p.connect", BIN_BCH, "--peer", VALUE)

C2P_PARAM("coin_p2p.externalip", CoinP2P, STRING, RESTART, C_BIP110, LIT, "", NONE, "operator-pinned reachable IP for self-address advertisement")
  C2P_ALIAS("coin_p2p.externalip", BIN_BIP110, "--coin-externalip", VALUE)

C2P_PARAM("coin_p2p.offline", CoinP2P, BOOL, RESTART, C_DASH|C_LTC|C_BTC|C_DGB|C_BCH|C_BIP110, LIT, "false", NONE, "no coin-P2P discovery, no inbound coin listener, no default sharechain seed; only explicit peers are dialed; no sharechain listener unless its port is given (bch, bip110: no port flag, so none)")
  C2P_ALIAS("coin_p2p.offline", BIN_DASH, "--offline", FLAG)
  C2P_ALIAS("coin_p2p.offline", BIN_DASH, "--no-discovery", FLAG)
  C2P_ALIAS("coin_p2p.offline", BIN_LTC, "--offline", FLAG)
  C2P_ALIAS("coin_p2p.offline", BIN_LTC, "--no-discovery", FLAG)
  C2P_ALIAS("coin_p2p.offline", BIN_BTC, "--offline", FLAG)
  C2P_ALIAS("coin_p2p.offline", BIN_BTC, "--no-discovery", FLAG)
  C2P_ALIAS("coin_p2p.offline", BIN_DGB, "--offline", FLAG)
  C2P_ALIAS("coin_p2p.offline", BIN_DGB, "--no-discovery", FLAG)
  C2P_ALIAS("coin_p2p.offline", BIN_BCH, "--offline", FLAG)
  C2P_ALIAS("coin_p2p.offline", BIN_BCH, "--no-discovery", FLAG)
  C2P_ALIAS("coin_p2p.offline", BIN_BIP110, "--offline", FLAG)
  C2P_ALIAS("coin_p2p.offline", BIN_BIP110, "--no-discovery", FLAG)

C2P_PARAM("coin_p2p.discover", CoinP2P, BOOL, RESTART, C_DASH|C_BTC|C_DGB|C_BCH, LIT, "false", NONE, "scored/diverse coin-P2P discovery")
  C2P_ALIAS("coin_p2p.discover", BIN_DASH, "--coin-p2p-discover", FLAG)
  C2P_ALIAS("coin_p2p.discover", BIN_BTC, "--coin-p2p-discover", FLAG)
  C2P_ALIAS("coin_p2p.discover", BIN_DGB, "--coin-p2p-discover", FLAG)
  C2P_ALIAS("coin_p2p.discover", BIN_BCH, "--coin-p2p-discover", FLAG)

C2P_PARAM("coin_p2p.exclusive", CoinP2P, BOOL, RESTART, C_DGB, LIT, "false", NONE, "coin peer pool: dial only the pinned coin peer")
  C2P_ALIAS("coin_p2p.exclusive", BIN_DGB, "--coin-p2p-exclusive", FLAG)

C2P_PARAM("coin_p2p.magic", CoinP2P, HEX, MONEY_RESTART, C_DASH|C_DGB, LIT, "", HEX8_MAGIC, "wire magic override (regtest)")
  C2P_ALIAS("coin_p2p.magic", BIN_DASH, "--coin-p2p-magic", VALUE)
  C2P_ALIAS("coin_p2p.magic", BIN_DGB, "--coin-magic", VALUE)

C2P_PARAM("coin_p2p.peers", CoinP2P, INT64, RESTART, C_DASH, LIT, "8", NONE, "coin-P2P pool peer count (cap 16)")
  C2P_ALIAS("coin_p2p.peers", BIN_DASH, "--coin-p2p-peers", VALUE)

C2P_PARAM("coin_p2p.tip_body_fanout", CoinP2P, INT64, RESTART, C_DASH, LIT, "3", NONE, "new tip body also requested from up to N peers besides the announcer; first complete body is used (0 = off, max 8)")
  C2P_ALIAS("coin_p2p.tip_body_fanout", BIN_DASH, "--coin-p2p-tip-body-fanout", VALUE)

C2P_PARAM("coin_p2p.zmq_hashblock", CoinP2P, STRING, RESTART, C_DASH, LIT, "", NONE, "opt-in dashd ZMQ hashblock endpoint")
  C2P_ALIAS("coin_p2p.zmq_hashblock", BIN_DASH, "--coin-zmq-hashblock", VALUE)

C2P_PARAM("coin_p2p.producer_target", CoinP2P, HOSTPORT, RESTART, C_DGB, LIT, "", HOSTPORT_V, "embedded P2P producer target")
  C2P_ALIAS("coin_p2p.producer_target", BIN_DGB, "--coin-daemon", VALUE)

C2P_PARAM("coin_p2p.doge_address", CoinP2P, STRING, RESTART, C_LTC|C_DOGE|C_DGB, LIT, "", NONE, "doge coin-P2P address")
  C2P_ALIAS("coin_p2p.doge_address", BIN_LTC, "--doge-p2p-address", VALUE)
  C2P_ALIAS("coin_p2p.doge_address", BIN_DGB, "--doge-p2p-address", VALUE)

C2P_PARAM("coin_p2p.doge_port", CoinP2P, INT64, RESTART, C_LTC|C_DOGE|C_DGB, LIT, "0", NONE, "doge coin-P2P port")
  C2P_ALIAS("coin_p2p.doge_port", BIN_LTC, "--doge-p2p-port", VALUE)
  C2P_ALIAS("coin_p2p.doge_port", BIN_DGB, "--doge-p2p-port", VALUE)

C2P_PARAM("coin_p2p.address", CoinP2P, STRING, RESTART, C_LTC, LIT, "", NONE, "coind P2P address")
  C2P_ALIAS("coin_p2p.address", BIN_LTC, "--coind-p2p-address", VALUE)

// Core's -connect for the embedded coin P2P: these peers and no other (no
// peer DB, DNS / fixed / HTTP seeds, getpeerinfo or addr gossip). Repeatable.
C2P_PARAM("coin_p2p.ltc_connect", CoinP2P, STRING, RESTART, C_LTC, LIT, "", NONE, "dial only this LTC peer IP[:PORT] (repeatable; Core -connect; no names)")
  C2P_ALIAS("coin_p2p.ltc_connect", BIN_LTC, "--ltc-connect", VALUE)

C2P_PARAM("coin_p2p.doge_connect", CoinP2P, STRING, RESTART, C_LTC|C_DOGE, LIT, "", NONE, "dial only this DOGE peer IP[:PORT] (repeatable; Core -connect; no names)")
  C2P_ALIAS("coin_p2p.doge_connect", BIN_LTC, "--doge-connect", VALUE)

C2P_PARAM("coin_p2p.port", CoinP2P, INT64, RESTART, C_LTC|C_DGB|C_BCH, LIT, "-1", NONE, "coind P2P port (-1 auto,0 off; bch: the --leg-c-capture-p2p daemon port)")
  C2P_ALIAS("coin_p2p.port", BIN_LTC, "--coind-p2p-port", VALUE)
  C2P_ALIAS("coin_p2p.port", BIN_LTC, "--bitcoind-p2p-port", VALUE)
  C2P_ALIAS("coin_p2p.port", BIN_DGB, "--coind-p2p-port", VALUE)
  C2P_ALIAS("coin_p2p.port", BIN_BCH, "--p2p-port", VALUE)

C2P_PARAM("daemon_rpc.endpoint", DaemonRpc, HOSTPORT, RESTART, C_DASH|C_BTC|C_DGB, LIT, "", HOSTPORT_V, "coin daemon RPC endpoint (empty=daemonless)")
  C2P_ALIAS("daemon_rpc.endpoint", BIN_DASH, "--coin-rpc", VALUE)
  C2P_ALIAS("daemon_rpc.endpoint", BIN_DASH, "--coin-daemon", VALUE)
  C2P_ALIAS("daemon_rpc.endpoint", BIN_BTC, "--bitcoind", VALUE)

C2P_PARAM("daemon_rpc.submit_endpoint", DaemonRpc, HOSTPORT, RESTART, C_BTC|C_DGB, LIT, "", HOSTPORT_V, "submitblock backup RPC endpoint")
  C2P_ALIAS("daemon_rpc.submit_endpoint", BIN_BTC, "--coin-rpc", VALUE)
  C2P_ALIAS("daemon_rpc.submit_endpoint", BIN_DGB, "--coin-rpc", VALUE)

C2P_PARAM("daemon_rpc.auth_file", DaemonRpc, PATH, RESTART, C_DASH|C_BTC|C_DGB|C_BCH, LIT, "", NONE, "daemon RPC credentials file")
  C2P_ALIAS("daemon_rpc.auth_file", BIN_DASH, "--coin-rpc-auth", VALUE)
  C2P_ALIAS("daemon_rpc.auth_file", BIN_BTC, "--coin-rpc-auth", VALUE)
  C2P_ALIAS("daemon_rpc.auth_file", BIN_DGB, "--coin-rpc-auth", VALUE)
  C2P_ALIAS("daemon_rpc.auth_file", BIN_BCH, "--rpc-conf", VALUE)

C2P_PARAM("daemon_rpc.host", DaemonRpc, STRING, RESTART, C_LTC, LIT, "127.0.0.1", NONE, "coind RPC host")
  C2P_ALIAS("daemon_rpc.host", BIN_LTC, "--coind-address", VALUE)
  C2P_ALIAS("daemon_rpc.host", BIN_LTC, "--rpchost", VALUE)
  C2P_ALIAS("daemon_rpc.host", BIN_LTC, "--bitcoind-address", VALUE)

C2P_PARAM("daemon_rpc.port", DaemonRpc, INT64, RESTART, C_LTC, LIT, "0", NONE, "coind RPC port (0=auto)")
  C2P_ALIAS("daemon_rpc.port", BIN_LTC, "--coind-rpc-port", VALUE)
  C2P_ALIAS("daemon_rpc.port", BIN_LTC, "--rpcport", VALUE)
  C2P_ALIAS("daemon_rpc.port", BIN_LTC, "--bitcoind-rpc-port", VALUE)

C2P_PARAM("daemon_rpc.user", DaemonRpc, STRING, RESTART, C_LTC, LIT, "", NONE, "coind RPC user")
  C2P_ALIAS("daemon_rpc.user", BIN_LTC, "--rpcuser", VALUE)

C2P_PARAM("daemon_rpc.password", DaemonRpc, STRING, RESTART, C_LTC, LIT, "", NONE, "coind RPC password (never persisted to file)")
  C2P_ALIAS("daemon_rpc.password", BIN_LTC, "--rpcpassword", VALUE)

C2P_PARAM("stratum.bind", Stratum, HOSTPORT, RESTART, C_ALL, LIT, "0.0.0.0:0", HOSTPORT_V, "stratum bind [HOST:]PORT (0=off)")
  C2P_ALIAS("stratum.bind", BIN_DASH, "--stratum", VALUE)
  C2P_ALIAS("stratum.bind", BIN_LTC, "--worker-port", VALUE)
  C2P_ALIAS("stratum.bind", BIN_LTC, "--stratum-port", VALUE)
  C2P_ALIAS("stratum.bind", BIN_LTC, "-w", SHORT)
  C2P_ALIAS("stratum.bind", BIN_BTC, "--stratum", VALUE)
  C2P_ALIAS("stratum.bind", BIN_DGB, "--stratum", VALUE)
  C2P_ALIAS("stratum.bind", BIN_BCH, "--stratum", VALUE)

C2P_PARAM("stratum.advertise_host", Stratum, STRING, LIVE, C_DASH, LIT, "", NONE, "stratum advertise host")
  C2P_ALIAS("stratum.advertise_host", BIN_DASH, "--stratum-advertise", VALUE)

C2P_PARAM("stratum.min_diff", Stratum, DBL, LIVE, C_LTC, LIT, "0.0005", NONE, "stratum min difficulty")
  C2P_ALIAS("stratum.min_diff", BIN_LTC, "--stratum-min-diff", VALUE)

C2P_PARAM("stratum.max_diff", Stratum, DBL, LIVE, C_LTC, LIT, "65536", NONE, "stratum max difficulty")
  C2P_ALIAS("stratum.max_diff", BIN_LTC, "--stratum-max-diff", VALUE)

C2P_PARAM("stratum.start_difficulty", Stratum, DBL, RESTART, C_DASH, LIT, "1", NONE, "first set_difficulty of a session whose miner names no difficulty (no password d=N, no login +N, no mining.suggest_difficulty); 1 or more is rounded down to a power of two; 0 = the vardiff floor (0.0005); vardiff moves it after shares, below it too. A very slow miner without a hint waits for its first share at this difficulty: the password d=N (or +N) sets a lower start")
  C2P_ALIAS("stratum.start_difficulty", BIN_DASH, "--stratum-start-difficulty", VALUE)

C2P_PARAM("stratum.target_time", Stratum, DBL, LIVE, C_LTC, LIT, "3.0", NONE, "stratum vardiff target seconds")
  C2P_ALIAS("stratum.target_time", BIN_LTC, "--stratum-target-time", VALUE)

C2P_PARAM("stratum.vardiff", Stratum, TRISTATE_BOOL, LIVE, C_LTC, NONE, "", NONE, "vardiff (default on; --no-vardiff disables)")
  C2P_ALIAS("stratum.vardiff", BIN_LTC, "--no-vardiff", FLAG_NO_PREFIX)

C2P_PARAM("stratum.max_coinbase_outputs", Stratum, INT64, LIVE, C_LTC, LIT, "0", NONE, "max coinbase outputs")
  C2P_ALIAS("stratum.max_coinbase_outputs", BIN_LTC, "--max-coinbase-outputs", VALUE)

C2P_PARAM("stratum.max_connections", Stratum, INT64, LIVE, C_LTC, LIT, "0", NONE, "max stratum connections")
  C2P_ALIAS("stratum.max_connections", BIN_LTC, "--max-stratum-connections", VALUE)

C2P_PARAM("stratum.max_connections_per_ip", Stratum, INT64, LIVE, C_LTC, LIT, "0", NONE, "max stratum connections per source IP, one /64 for IPv6 (0=unlimited; rigs behind one NAT share an address)")
  C2P_ALIAS("stratum.max_connections_per_ip", BIN_LTC, "--max-stratum-connections-per-ip", VALUE)

C2P_PARAM("stratum.http", Stratum, ENUM_STR, RESTART, C_ALL, LIT, "false", ENUM_MEMBER, "also answer the web API (GET/HEAD, read-only) on the stratum port, as python p2pool did on its worker port: true, false or auto (also on/off/yes/no/1/0; default false; auto: on when the web server binds ::, binds 0.0.0.0 and the stratum listener an IPv4 address, or binds the stratum listener's own non-loopback address)")
  C2P_ALIAS("stratum.http", BIN_DASH, "--stratum-http", FLAG_OPT_EQFALSE)
  C2P_ALIAS("stratum.http", BIN_LTC, "--stratum-http", FLAG_OPT_EQFALSE)
  C2P_ALIAS("stratum.http", BIN_BTC, "--stratum-http", FLAG_OPT_EQFALSE)
  C2P_ALIAS("stratum.http", BIN_DGB, "--stratum-http", FLAG_OPT_EQFALSE)
  C2P_ALIAS("stratum.http", BIN_BCH, "--stratum-http", FLAG_OPT_EQFALSE)
  C2P_ALIAS("stratum.http", BIN_BIP110, "--stratum-http", FLAG_OPT_EQFALSE)

C2P_PARAM("stratum.http_budget", Stratum, INT64, RESTART, C_ALL, LIT, "16", NONE, "HTTP requests in progress on the stratum port at once: at most N and at most max_stratum_connections - 1; others are answered 503 (0 = every HTTP request on the stratum port is answered 503)")
  C2P_ALIAS("stratum.http_budget", BIN_DASH, "--stratum-http-budget", VALUE)
  C2P_ALIAS("stratum.http_budget", BIN_LTC, "--stratum-http-budget", VALUE)
  C2P_ALIAS("stratum.http_budget", BIN_BTC, "--stratum-http-budget", VALUE)
  C2P_ALIAS("stratum.http_budget", BIN_DGB, "--stratum-http-budget", VALUE)
  C2P_ALIAS("stratum.http_budget", BIN_BCH, "--stratum-http-budget", VALUE)
  C2P_ALIAS("stratum.http_budget", BIN_BIP110, "--stratum-http-budget", VALUE)

C2P_PARAM("stratum.http_per_ip", Stratum, INT64, RESTART, C_ALL, LIT, "6", NONE, "HTTP requests in progress on the stratum port at once from one address, one /64 for IPv6: at most N; others are answered 503 (0 = no limit below stratum.http_budget)")
  C2P_ALIAS("stratum.http_per_ip", BIN_DASH, "--stratum-http-per-ip", VALUE)
  C2P_ALIAS("stratum.http_per_ip", BIN_LTC, "--stratum-http-per-ip", VALUE)
  C2P_ALIAS("stratum.http_per_ip", BIN_BTC, "--stratum-http-per-ip", VALUE)
  C2P_ALIAS("stratum.http_per_ip", BIN_DGB, "--stratum-http-per-ip", VALUE)
  C2P_ALIAS("stratum.http_per_ip", BIN_BCH, "--stratum-http-per-ip", VALUE)
  C2P_ALIAS("stratum.http_per_ip", BIN_BIP110, "--stratum-http-per-ip", VALUE)

C2P_PARAM("stratum.tls_bind", Stratum, HOSTPORT, RESTART, C_ALL, LIT, "", HOSTPORT_V, "TLS stratum listener [HOST:]PORT (stratum+ssl://): a second stratum listener on the same server, same sessions and limits; PORT alone binds the stratum listener's host; needs stratum.tls_cert and stratum.tls_key (default: off)")
  C2P_ALIAS("stratum.tls_bind", BIN_DASH, "--stratum-tls", VALUE)
  C2P_ALIAS("stratum.tls_bind", BIN_LTC, "--stratum-tls", VALUE)
  C2P_ALIAS("stratum.tls_bind", BIN_BTC, "--stratum-tls", VALUE)
  C2P_ALIAS("stratum.tls_bind", BIN_DGB, "--stratum-tls", VALUE)
  C2P_ALIAS("stratum.tls_bind", BIN_BCH, "--stratum-tls", VALUE)
  C2P_ALIAS("stratum.tls_bind", BIN_BIP110, "--stratum-tls", VALUE)

C2P_PARAM("stratum.tls_cert", Stratum, PATH, RESTART, C_ALL, LIT, "", NONE, "PEM certificate chain (leaf first) of the TLS stratum listener; re-read with the key when either file changes and on SIGHUP")
  C2P_ALIAS("stratum.tls_cert", BIN_DASH, "--stratum-tls-cert", VALUE)
  C2P_ALIAS("stratum.tls_cert", BIN_LTC, "--stratum-tls-cert", VALUE)
  C2P_ALIAS("stratum.tls_cert", BIN_BTC, "--stratum-tls-cert", VALUE)
  C2P_ALIAS("stratum.tls_cert", BIN_DGB, "--stratum-tls-cert", VALUE)
  C2P_ALIAS("stratum.tls_cert", BIN_BCH, "--stratum-tls-cert", VALUE)
  C2P_ALIAS("stratum.tls_cert", BIN_BIP110, "--stratum-tls-cert", VALUE)

C2P_PARAM("stratum.tls_key", Stratum, PATH, RESTART, C_ALL, LIT, "", NONE, "PEM private key of the TLS stratum listener (not passphrase-protected); re-read with the certificate when either file changes and on SIGHUP")
  C2P_ALIAS("stratum.tls_key", BIN_DASH, "--stratum-tls-key", VALUE)
  C2P_ALIAS("stratum.tls_key", BIN_LTC, "--stratum-tls-key", VALUE)
  C2P_ALIAS("stratum.tls_key", BIN_BTC, "--stratum-tls-key", VALUE)
  C2P_ALIAS("stratum.tls_key", BIN_DGB, "--stratum-tls-key", VALUE)
  C2P_ALIAS("stratum.tls_key", BIN_BCH, "--stratum-tls-key", VALUE)
  C2P_ALIAS("stratum.tls_key", BIN_BIP110, "--stratum-tls-key", VALUE)

C2P_PARAM("stratum.tls_rate_per_ip", Stratum, DBL, RESTART, C_ALL, LIT, "5", NONE, "TLS stratum accepts a second from one address, one /64 for IPv6, before the handshake (token bucket rate; 0 = no limit)")
  C2P_ALIAS("stratum.tls_rate_per_ip", BIN_DASH, "--stratum-tls-rate-per-ip", VALUE)
  C2P_ALIAS("stratum.tls_rate_per_ip", BIN_LTC, "--stratum-tls-rate-per-ip", VALUE)
  C2P_ALIAS("stratum.tls_rate_per_ip", BIN_BTC, "--stratum-tls-rate-per-ip", VALUE)
  C2P_ALIAS("stratum.tls_rate_per_ip", BIN_DGB, "--stratum-tls-rate-per-ip", VALUE)
  C2P_ALIAS("stratum.tls_rate_per_ip", BIN_BCH, "--stratum-tls-rate-per-ip", VALUE)
  C2P_ALIAS("stratum.tls_rate_per_ip", BIN_BIP110, "--stratum-tls-rate-per-ip", VALUE)

C2P_PARAM("stratum.tls_burst_per_ip", Stratum, INT64, RESTART, C_ALL, LIT, "20", NONE, "TLS stratum accepts from one address, one /64 for IPv6, allowed back to back after a quiet spell (token bucket size)")
  C2P_ALIAS("stratum.tls_burst_per_ip", BIN_DASH, "--stratum-tls-burst-per-ip", VALUE)
  C2P_ALIAS("stratum.tls_burst_per_ip", BIN_LTC, "--stratum-tls-burst-per-ip", VALUE)
  C2P_ALIAS("stratum.tls_burst_per_ip", BIN_BTC, "--stratum-tls-burst-per-ip", VALUE)
  C2P_ALIAS("stratum.tls_burst_per_ip", BIN_DGB, "--stratum-tls-burst-per-ip", VALUE)
  C2P_ALIAS("stratum.tls_burst_per_ip", BIN_BCH, "--stratum-tls-burst-per-ip", VALUE)
  C2P_ALIAS("stratum.tls_burst_per_ip", BIN_BIP110, "--stratum-tls-burst-per-ip", VALUE)

C2P_PARAM("stratum.tls_handshakes", Stratum, INT64, RESTART, C_ALL, LIT, "32", NONE, "TLS handshakes in progress at once on the TLS stratum listener; at the limit the oldest one older than 1.5 s is evicted, else a new connection is closed (0 = no limit)")
  C2P_ALIAS("stratum.tls_handshakes", BIN_DASH, "--stratum-tls-handshakes", VALUE)
  C2P_ALIAS("stratum.tls_handshakes", BIN_LTC, "--stratum-tls-handshakes", VALUE)
  C2P_ALIAS("stratum.tls_handshakes", BIN_BTC, "--stratum-tls-handshakes", VALUE)
  C2P_ALIAS("stratum.tls_handshakes", BIN_DGB, "--stratum-tls-handshakes", VALUE)
  C2P_ALIAS("stratum.tls_handshakes", BIN_BCH, "--stratum-tls-handshakes", VALUE)
  C2P_ALIAS("stratum.tls_handshakes", BIN_BIP110, "--stratum-tls-handshakes", VALUE)

C2P_PARAM("stratum.tls_handshakes_per_ip", Stratum, INT64, RESTART, C_ALL, LIT, "8", NONE, "TLS handshakes in progress at once from one address, one /64 for IPv6 (0 = no limit)")
  C2P_ALIAS("stratum.tls_handshakes_per_ip", BIN_DASH, "--stratum-tls-handshakes-per-ip", VALUE)
  C2P_ALIAS("stratum.tls_handshakes_per_ip", BIN_LTC, "--stratum-tls-handshakes-per-ip", VALUE)
  C2P_ALIAS("stratum.tls_handshakes_per_ip", BIN_BTC, "--stratum-tls-handshakes-per-ip", VALUE)
  C2P_ALIAS("stratum.tls_handshakes_per_ip", BIN_DGB, "--stratum-tls-handshakes-per-ip", VALUE)
  C2P_ALIAS("stratum.tls_handshakes_per_ip", BIN_BCH, "--stratum-tls-handshakes-per-ip", VALUE)
  C2P_ALIAS("stratum.tls_handshakes_per_ip", BIN_BIP110, "--stratum-tls-handshakes-per-ip", VALUE)

C2P_PARAM("web.port", WebOps, UINT16, RESTART, C_ALL, FROM_POOL_CONFIG, "", PORT_RANGE, "dashboard/web bind port (0=off)")
  C2P_ALIAS("web.port", BIN_DASH, "--web-port", VALUE)
  C2P_ALIAS("web.port", BIN_DASH, "--http-port", VALUE)
  C2P_ALIAS("web.port", BIN_LTC, "--web-port", VALUE)
  C2P_ALIAS("web.port", BIN_LTC, "--http-port", VALUE)
  C2P_ALIAS("web.port", BIN_BTC, "--http", VALUE_HOSTPORT_COMBINED)
  C2P_ALIAS("web.port", BIN_DGB, "--http", VALUE_HOSTPORT_COMBINED)
  C2P_ALIAS("web.port", BIN_BCH, "--http", VALUE_HOSTPORT_COMBINED)

C2P_PARAM("web.host", WebOps, STRING, RESTART, C_DASH|C_LTC, LIT, "0.0.0.0", NONE, "web bind host")
  C2P_ALIAS("web.host", BIN_DASH, "--web-host", VALUE)
  C2P_ALIAS("web.host", BIN_LTC, "--http-host", VALUE)

C2P_PARAM("web.external_ip", WebOps, STRING, LIVE, C_DASH|C_LTC|C_BTC|C_DGB|C_BCH, LIT, "", NONE, "miner-facing host for stratum URL")
  C2P_ALIAS("web.external_ip", BIN_DASH, "--external-ip", VALUE)
  C2P_ALIAS("web.external_ip", BIN_DASH, "--public-host", VALUE)
  C2P_ALIAS("web.external_ip", BIN_LTC, "--external-ip", VALUE)
  C2P_ALIAS("web.external_ip", BIN_BTC, "--external-ip", VALUE)
  C2P_ALIAS("web.external_ip", BIN_DGB, "--external-ip", VALUE)
  C2P_ALIAS("web.external_ip", BIN_BCH, "--external-ip", VALUE)

C2P_PARAM("web.dashboard_dir", WebOps, PATH, RESTART, C_DASH|C_LTC|C_BIP110, LIT, "web-static", NONE, "dashboard static asset dir")
  C2P_ALIAS("web.dashboard_dir", BIN_DASH, "--dashboard-dir", VALUE)
  C2P_ALIAS("web.dashboard_dir", BIN_LTC, "--dashboard-dir", VALUE)
  C2P_ALIAS("web.dashboard_dir", BIN_BIP110, "--dashboard-dir", VALUE)

C2P_PARAM("web.mempool_entry_probe", WebOps, BOOL, RESTART, C_DASH, LIT, "false", NONE, "local-only GET /mempool_entry probe (fee-parity shadow tooling)")
  C2P_ALIAS("web.mempool_entry_probe", BIN_DASH, "--mempool-entry-probe", FLAG)

C2P_PARAM("web.explorer", WebOps, TRISTATE_BOOL, RESTART, C_DASH|C_LTC|C_BTC|C_DGB|C_BIP110|C_BCH, NONE, "", NONE, "/api/explorer surface, local-only (default on)")
  C2P_ALIAS("web.explorer", BIN_DASH, "--explorer", FLAG)
  C2P_ALIAS("web.explorer", BIN_DASH, "--no-explorer", FLAG_NO_PREFIX)
  C2P_ALIAS("web.explorer", BIN_LTC, "--explorer", FLAG)
  C2P_ALIAS("web.explorer", BIN_LTC, "--no-explorer", FLAG_NO_PREFIX)
  C2P_ALIAS("web.explorer", BIN_BIP110, "--explorer", FLAG)
  C2P_ALIAS("web.explorer", BIN_BIP110, "--no-explorer", FLAG_NO_PREFIX)
  C2P_ALIAS("web.explorer", BIN_BTC, "--explorer", FLAG)
  C2P_ALIAS("web.explorer", BIN_BTC, "--no-explorer", FLAG_NO_PREFIX)
  C2P_ALIAS("web.explorer", BIN_DGB, "--explorer", FLAG)
  C2P_ALIAS("web.explorer", BIN_DGB, "--no-explorer", FLAG_NO_PREFIX)
  C2P_ALIAS("web.explorer", BIN_BCH, "--explorer", FLAG)
  C2P_ALIAS("web.explorer", BIN_BCH, "--no-explorer", FLAG_NO_PREFIX)

C2P_PARAM("web.cors_origin", WebOps, STRING, LIVE, C_LTC, LIT, "", NONE, "CORS origin")
  C2P_ALIAS("web.cors_origin", BIN_LTC, "--cors-origin", VALUE)

C2P_PARAM("web.analytics_id", WebOps, STRING, LIVE, C_ALL, LIT, "", NONE, "Google Analytics (GA4) measurement ID, G-XXXXXXXXXX; empty = off (default). Every HTML page the node serves then shows a consent bar; only after a visitor accepts are GA4 page views sent, with addresses and query strings stripped. The operator is responsible for the privacy notice. A value that is not a measurement ID is refused on the command line and ignored with a warning in a settings file")
  C2P_ALIAS("web.analytics_id", BIN_DASH, "--analytics-id", VALUE)
  C2P_ALIAS("web.analytics_id", BIN_LTC, "--analytics-id", VALUE)
  C2P_ALIAS("web.analytics_id", BIN_BTC, "--analytics-id", VALUE)
  C2P_ALIAS("web.analytics_id", BIN_DGB, "--analytics-id", VALUE)
  C2P_ALIAS("web.analytics_id", BIN_BCH, "--analytics-id", VALUE)
  C2P_ALIAS("web.analytics_id", BIN_BIP110, "--analytics-id", VALUE)

C2P_PARAM("web.local_auth", WebOps, ENUM_STR, RESTART, C_ALL, LIT, "token", ENUM_MEMBER, "how local-only routes are authorised. token (default): a loopback request with the token from <data-dir>/web-admin.token (HTTP Basic, any user name). loopback: a loopback request without the token; removed in the next release")
  C2P_ALIAS("web.local_auth", BIN_DASH, "--web-local-auth", VALUE)
  C2P_ALIAS("web.local_auth", BIN_LTC, "--web-local-auth", VALUE)
  C2P_ALIAS("web.local_auth", BIN_BTC, "--web-local-auth", VALUE)
  C2P_ALIAS("web.local_auth", BIN_DGB, "--web-local-auth", VALUE)
  C2P_ALIAS("web.local_auth", BIN_BCH, "--web-local-auth", VALUE)
  C2P_ALIAS("web.local_auth", BIN_BIP110, "--web-local-auth", VALUE)

// Command line only (repeatable), so not a settings-file key.
C2P_PARAM("web.local_host", WebOps, STRING, COMPILE_TIME_READONLY, C_ALL, LIT, "", NONE, "also accept NAME as a local Host on local-only routes (repeatable; default localhost, 127.0.0.0/8, [::1]); command line only")
  C2P_ALIAS("web.local_host", BIN_DASH, "--web-local-host", VALUE)
  C2P_ALIAS("web.local_host", BIN_LTC, "--web-local-host", VALUE)
  C2P_ALIAS("web.local_host", BIN_BTC, "--web-local-host", VALUE)
  C2P_ALIAS("web.local_host", BIN_DGB, "--web-local-host", VALUE)
  C2P_ALIAS("web.local_host", BIN_BCH, "--web-local-host", VALUE)
  C2P_ALIAS("web.local_host", BIN_BIP110, "--web-local-host", VALUE)

C2P_PARAM("global.rss_limit_mb", Global, INT64, LIVE, C_LTC, LIT, "4000", NONE, "RSS limit MB (abort over)")
  C2P_ALIAS("global.rss_limit_mb", BIN_LTC, "--rss-limit-mb", VALUE)

C2P_PARAM("global.storage_save_interval", Global, INT64, LIVE, C_LTC, LIT, "300", NONE, "storage save interval seconds")
  C2P_ALIAS("global.storage_save_interval", BIN_LTC, "--storage-save-interval", VALUE)

C2P_PARAM("global.payout_window", Global, INT64, MONEY_LIVE, C_LTC, LIT, "86400", NONE, "PPLNS payout window seconds")
  C2P_ALIAS("global.payout_window", BIN_LTC, "--payout-window", VALUE)

C2P_PARAM("global.log_level", Global, ENUM_STR, LIVE, C_LTC, LIT, "info", ENUM_MEMBER, "log verbosity")
  C2P_ALIAS("global.log_level", BIN_LTC, "--log-level", VALUE)
  C2P_ALIAS("global.log_level", BIN_LTC, "--debug", FLAG)
  C2P_ALIAS("global.log_level", BIN_LTC, "--loglevel-trace", FLAG)
  C2P_ALIAS("global.log_level", BIN_LTC, "--loglevel-debug", FLAG)
  C2P_ALIAS("global.log_level", BIN_LTC, "--loglevel-info", FLAG)
  C2P_ALIAS("global.log_level", BIN_LTC, "--loglevel-warning", FLAG)
  C2P_ALIAS("global.log_level", BIN_LTC, "--loglevel-error", FLAG)
  C2P_ALIAS("global.log_level", BIN_LTC, "--loglevel-critical", FLAG)

C2P_PARAM("global.log_file", Global, PATH, RESTART, C_LTC, LIT, "debug.log", NONE, "log file path")
  C2P_ALIAS("global.log_file", BIN_LTC, "--log-file", VALUE)

C2P_PARAM("global.log_rotation_mb", Global, INT64, LIVE, C_LTC, LIT, "100", NONE, "log rotation MB")
  C2P_ALIAS("global.log_rotation_mb", BIN_LTC, "--log-rotation-mb", VALUE)

C2P_PARAM("global.log_max_mb", Global, INT64, LIVE, C_LTC, LIT, "1000", NONE, "log max MB")
  C2P_ALIAS("global.log_max_mb", BIN_LTC, "--log-max-mb", VALUE)

C2P_PARAM("global.message_blob_hex", Global, HEX, LIVE, C_DASH|C_LTC, LIT, "", HEX_EVEN, "authority message blob hex")
  C2P_ALIAS("global.message_blob_hex", BIN_DASH, "--message-blob-hex", VALUE)
  C2P_ALIAS("global.message_blob_hex", BIN_DASH, "--transition-message", VALUE)
  C2P_ALIAS("global.message_blob_hex", BIN_LTC, "--message-blob-hex", VALUE)

C2P_PARAM("money.give_author_pct", Money, DBL, MONEY_RESTART, C_DASH|C_LTC|C_BTC|C_DGB|C_BCH|C_BIP110, FROM_POOL_CONFIG, "", PCT_0_100, "author/dev donation percent")
  C2P_ALIAS("money.give_author_pct", BIN_DASH, "--give-author", VALUE)
  C2P_ALIAS("money.give_author_pct", BIN_DASH, "--dev-donation", VALUE)
  C2P_ALIAS("money.give_author_pct", BIN_LTC, "--give-author", VALUE)
  C2P_ALIAS("money.give_author_pct", BIN_LTC, "--dev-donation", VALUE)
  C2P_ALIAS("money.give_author_pct", BIN_BTC, "--give-author", VALUE)
  C2P_ALIAS("money.give_author_pct", BIN_BTC, "--dev-donation", VALUE)
  C2P_ALIAS("money.give_author_pct", BIN_DGB, "--give-author", VALUE)
  C2P_ALIAS("money.give_author_pct", BIN_DGB, "--dev-donation", VALUE)
  C2P_ALIAS("money.give_author_pct", BIN_BCH, "--give-author", VALUE)
  C2P_ALIAS("money.give_author_pct", BIN_BCH, "--dev-donation", VALUE)
  C2P_ALIAS("money.give_author_pct", BIN_BIP110, "--give-author", VALUE)
  C2P_ALIAS("money.give_author_pct", BIN_BIP110, "--dev-donation", VALUE)

C2P_PARAM("money.node_owner_fee_pct", Money, DBL, MONEY_RESTART, C_DASH|C_LTC|C_BTC|C_DGB|C_BCH|C_BIP110, LIT, "0", PCT_0_100, "node-owner fee percent")
  C2P_ALIAS("money.node_owner_fee_pct", BIN_DASH, "--fee", VALUE)
  C2P_ALIAS("money.node_owner_fee_pct", BIN_DASH, "-f", SHORT)
  C2P_ALIAS("money.node_owner_fee_pct", BIN_LTC, "--fee", VALUE)
  C2P_ALIAS("money.node_owner_fee_pct", BIN_LTC, "-f", SHORT)
  C2P_ALIAS("money.node_owner_fee_pct", BIN_LTC, "--node-owner-fee", VALUE)
  C2P_ALIAS("money.node_owner_fee_pct", BIN_BTC, "--fee", VALUE)
  C2P_ALIAS("money.node_owner_fee_pct", BIN_BTC, "-f", SHORT)
  C2P_ALIAS("money.node_owner_fee_pct", BIN_DGB, "--fee", VALUE)
  C2P_ALIAS("money.node_owner_fee_pct", BIN_DGB, "-f", SHORT)
  C2P_ALIAS("money.node_owner_fee_pct", BIN_BCH, "--fee", VALUE)
  C2P_ALIAS("money.node_owner_fee_pct", BIN_BCH, "-f", SHORT)
  C2P_ALIAS("money.node_owner_fee_pct", BIN_BIP110, "--fee", VALUE)
  C2P_ALIAS("money.node_owner_fee_pct", BIN_BIP110, "-f", SHORT)

C2P_PARAM("money.node_owner_address", Money, STRING, MONEY_RESTART, C_DASH|C_LTC|C_BTC|C_DGB|C_BCH|C_BIP110, LIT, "", ADDR_COIN, "node-owner fee destination address")
  C2P_ALIAS("money.node_owner_address", BIN_DASH, "--node-owner-address", VALUE)
  C2P_ALIAS("money.node_owner_address", BIN_LTC, "--node-owner-address", VALUE)
  C2P_ALIAS("money.node_owner_address", BIN_BTC, "--node-owner-address", VALUE)
  C2P_ALIAS("money.node_owner_address", BIN_DGB, "--node-owner-address", VALUE)
  C2P_ALIAS("money.node_owner_address", BIN_BCH, "--node-owner-address", VALUE)
  C2P_ALIAS("money.node_owner_address", BIN_BIP110, "--node-owner-address", VALUE)
  C2P_ALIAS("money.node_owner_address", BIN_BIP110, "--donation", VALUE)

C2P_PARAM("money.payout_address", Money, STRING, MONEY_RESTART, C_LTC, LIT, "", ADDR_COIN, "solo payout address")
  C2P_ALIAS("money.payout_address", BIN_LTC, "--address", VALUE)
  C2P_ALIAS("money.payout_address", BIN_LTC, "--solo-address", VALUE)

C2P_PARAM("money.node_owner_script", Money, HEX, MONEY_RESTART, C_LTC, LIT, "", HEX_EVEN, "node-owner output script")
  C2P_ALIAS("money.node_owner_script", BIN_LTC, "--node-owner-script", VALUE)

C2P_PARAM("money.merged_operator_address", Money, STRING, MONEY_RESTART, C_LTC|C_DOGE|C_DGB, LIT, "", ADDR_COIN, "merged (doge) fee address")
  C2P_ALIAS("money.merged_operator_address", BIN_LTC, "--node-owner-merged-address", VALUE)
  C2P_ALIAS("money.merged_operator_address", BIN_LTC, "--merged-operator-address", VALUE)
  C2P_ALIAS("money.merged_operator_address", BIN_DGB, "--node-owner-merged-address", VALUE)
  C2P_ALIAS("money.merged_operator_address", BIN_DGB, "--merged-operator-address", VALUE)

C2P_PARAM("money.payout_pubkey_hash", Money, HEX, MONEY_RESTART, C_DASH, LIT, "", HEX_EVEN, "P2PKH for mine-block")
  C2P_ALIAS("money.payout_pubkey_hash", BIN_DASH, "--payout-pubkey-hash", VALUE)

C2P_PARAM("money.auto_detect_wallet", Money, TRISTATE_BOOL, MONEY_RESTART, C_LTC, NONE, "", NONE, "auto-detect wallet (default on)")
  C2P_ALIAS("money.auto_detect_wallet", BIN_LTC, "--auto-detect-wallet", FLAG)
  C2P_ALIAS("money.auto_detect_wallet", BIN_LTC, "--no-auto-detect-wallet", FLAG_NO_PREFIX)

C2P_PARAM("money.redistribute", Money, ENUM_STR, MONEY_RESTART, C_DASH|C_LTC|C_DGB, LIT, "split", ENUM_MEMBER, "unattributable-share redistribution (split: 50% node owner / 50% donation)")
  C2P_ALIAS("money.redistribute", BIN_DASH, "--redistribute", VALUE)
  C2P_ALIAS("money.redistribute", BIN_LTC, "--redistribute", VALUE)
  C2P_ALIAS("money.redistribute", BIN_DGB, "--redistribute", VALUE)

C2P_PARAM("money.coinbase_text", Money, STRING, MONEY_RESTART, C_DASH|C_LTC, LIT, "", NONE, "coinbase attribution text")
  C2P_ALIAS("money.coinbase_text", BIN_DASH, "--coinbase-text", VALUE)
  C2P_ALIAS("money.coinbase_text", BIN_LTC, "--coinbase-text", VALUE)

C2P_PARAM("merged.spec", Merged, MERGED_SPEC, RESTART, C_BTC|C_LTC|C_NMC|C_DGB|C_DOGE, LIT, "", NONE, "merged-mining spec SYMBOL:CHAIN:HOST:PORT:USER:PASS")
  C2P_ALIAS("merged.spec", BIN_LTC, "--merged", VALUE)
  C2P_ALIAS("merged.spec", BIN_BTC, "--merged", VALUE)
  C2P_ALIAS("merged.spec", BIN_DGB, "--merged", VALUE)

C2P_PARAM("merged.payout_addresses", Merged, STRING, MONEY_RESTART, C_LTC, LIT, "", NONE, "per-chain SYMBOL:ADDRESS for createauxblock (repeatable)")
  C2P_ALIAS("merged.payout_addresses", BIN_LTC, "--merged-payout-address", VALUE)

C2P_PARAM("merged.coind_address", Merged, STRING, RESTART, C_LTC|C_DOGE, LIT, "", NONE, "merged coind address")
  C2P_ALIAS("merged.coind_address", BIN_LTC, "--merged-coind-address", VALUE)

C2P_PARAM("merged.coind_rpc_port", Merged, INT64, RESTART, C_LTC|C_DOGE, LIT, "0", NONE, "merged coind RPC port")
  C2P_ALIAS("merged.coind_rpc_port", BIN_LTC, "--merged-coind-rpc-port", VALUE)

C2P_PARAM("merged.coind_rpc_user", Merged, STRING, RESTART, C_LTC|C_DOGE, LIT, "", NONE, "merged coind RPC user")
  C2P_ALIAS("merged.coind_rpc_user", BIN_LTC, "--merged-coind-rpc-user", VALUE)

C2P_PARAM("merged.coind_rpc_password", Merged, STRING, RESTART, C_LTC|C_DOGE, LIT, "", NONE, "merged coind RPC password")
  C2P_ALIAS("merged.coind_rpc_password", BIN_LTC, "--merged-coind-rpc-password", VALUE)

C2P_PARAM("merged.coind_p2p_port", Merged, INT64, RESTART, C_LTC|C_DOGE, LIT, "0", NONE, "merged coind P2P port")
  C2P_ALIAS("merged.coind_p2p_port", BIN_LTC, "--merged-coind-p2p-port", VALUE)

C2P_PARAM("merged.coind_p2p_address", Merged, STRING, RESTART, C_LTC|C_DOGE, LIT, "", NONE, "merged coind P2P address")
  C2P_ALIAS("merged.coind_p2p_address", BIN_LTC, "--merged-coind-p2p-address", VALUE)

C2P_PARAM("embedded.ltc_enabled", Embedded, TRISTATE_BOOL, RESTART, C_LTC, NONE, "", NONE, "embedded LTC SPV (default on)")
  C2P_ALIAS("embedded.ltc_enabled", BIN_LTC, "--embedded-ltc", FLAG)
  C2P_ALIAS("embedded.ltc_enabled", BIN_LTC, "--no-embedded-ltc", FLAG_NO_PREFIX)

C2P_PARAM("embedded.doge_enabled", Embedded, TRISTATE_BOOL, RESTART, C_LTC|C_DOGE|C_DGB, NONE, "", NONE, "embedded DOGE SPV (default on)")
  C2P_ALIAS("embedded.doge_enabled", BIN_LTC, "--embedded-doge", FLAG)
  C2P_ALIAS("embedded.doge_enabled", BIN_LTC, "--no-embedded-doge", FLAG_NO_PREFIX)
  C2P_ALIAS("embedded.doge_enabled", BIN_DGB, "--embedded-doge", FLAG)

C2P_PARAM("embedded.header_checkpoint", Embedded, STRING, RESTART, C_LTC, LIT, "", NONE, "LTC header checkpoint H:HASH")
  C2P_ALIAS("embedded.header_checkpoint", BIN_LTC, "--header-checkpoint", VALUE)

C2P_PARAM("embedded.doge_header_checkpoint", Embedded, STRING, RESTART, C_LTC|C_DOGE, LIT, "", NONE, "DOGE header checkpoint H:HASH")
  C2P_ALIAS("embedded.doge_header_checkpoint", BIN_LTC, "--doge-header-checkpoint", VALUE)

// The full DOGE UTXO set (built from genesis; prices the DOGE template once
// complete). Off keeps the accrual view only (the rollback).
C2P_PARAM("embedded.doge_utxo_full", Embedded, TRISTATE_BOOL, RESTART, C_LTC|C_DOGE, NONE, "", NONE, "embedded DOGE full UTXO set built from genesis (default on)")
  C2P_ALIAS("embedded.doge_utxo_full", BIN_LTC, "--doge-utxo-full", FLAG)
  C2P_ALIAS("embedded.doge_utxo_full", BIN_LTC, "--no-doge-utxo-full", FLAG_NO_PREFIX)

C2P_PARAM("embedded.doge_utxo_full_dir", Embedded, PATH, RESTART, C_LTC|C_DOGE, LIT, "", NONE, "the full DOGE UTXO set's LevelDB (default <data-dir>/dogecoin/utxo_full_leveldb)")
  C2P_ALIAS("embedded.doge_utxo_full_dir", BIN_LTC, "--doge-utxo-full-dir", VALUE)

// The full LTC UTXO set (#2137 S2): built from genesis on its own header
// chain from genesis; prices the LTC template once complete. Off (the
// default) keeps the accrual view only.
C2P_PARAM("embedded.ltc_utxo_full", Embedded, TRISTATE_BOOL, RESTART, C_LTC, NONE, "", NONE, "embedded LTC full UTXO set built from genesis (default off)")
  C2P_ALIAS("embedded.ltc_utxo_full", BIN_LTC, "--ltc-utxo-full", FLAG)
  C2P_ALIAS("embedded.ltc_utxo_full", BIN_LTC, "--no-ltc-utxo-full", FLAG_NO_PREFIX)

C2P_PARAM("embedded.ltc_utxo_full_dir", Embedded, PATH, RESTART, C_LTC, LIT, "", NONE, "the full LTC UTXO set's LevelDB (default <data-dir>/litecoin/utxo_full_leveldb)")
  C2P_ALIAS("embedded.ltc_utxo_full_dir", BIN_LTC, "--ltc-utxo-full-dir", VALUE)

// One-shot LevelDB tools: run, print, exit; no node starts. Compile-time
// readonly like the other print-and-exit rows (refused in a settings file,
// never mirrored into the resolved config).
C2P_PARAM("utility.dump_doge_schedule_anchors", Meta, PATH, COMPILE_TIME_READONLY, C_LTC|C_DOGE, LIT, "", NONE, "write the DOGE hash schedule's anchors from the header LevelDB DIR (to OUT, else stdout), then exit")
  C2P_ALIAS("utility.dump_doge_schedule_anchors", BIN_LTC, "--dump-doge-schedule-anchors", VALUE)

C2P_PARAM("utility.utxo_digest", Meta, PATH, COMPILE_TIME_READONLY, C_LTC|C_DOGE, LIT, "", NONE, "print the digest of the UTXO LevelDB at DIR, then exit")
  C2P_ALIAS("utility.utxo_digest", BIN_LTC, "--utxo-digest", VALUE)

C2P_PARAM("utility.utxo_stats", Meta, PATH, COMPILE_TIME_READONLY, C_LTC|C_DOGE, LIT, "", NONE, "print gettxoutsetinfo (Dogecoin Core 1.14.9 GetUTXOStats) for the UTXO LevelDB at DIR, then exit")
  C2P_ALIAS("utility.utxo_stats", BIN_LTC, "--utxo-stats", VALUE)

C2P_PARAM("utility.ltc_utxo_stats", Meta, PATH, COMPILE_TIME_READONLY, C_LTC, LIT, "", NONE, "print gettxoutsetinfo (Litecoin Core 0.21.4 GetUTXOStats, hash_serialized_2) for the UTXO LevelDB at DIR, then exit")
  C2P_ALIAS("utility.ltc_utxo_stats", BIN_LTC, "--ltc-utxo-stats", VALUE)

// One-shot on a RUNNING node (not print-and-exit): import found-block history
// (core/found_block_import.hpp) from another node's /recent_blocks JSON or a
// list of block hashes, each block validated against the node's own header
// chain (LTC and DOGE on c2pool-ltc, BTC on c2pool-btc, BCH on c2pool-bch). CLI and, on
// c2pool-ltc, the legacy YAML key import_found_blocks only; compile-time
// readonly so a settings file is refused rather than silently ignored, and
// nothing is mirrored into the resolved config.
C2P_PARAM("utility.import_found_blocks", Meta, PATH, COMPILE_TIME_READONLY, C_LTC|C_BTC|C_BCH, LIT, "", NONE, "import found-block history from FILE (repeatable or FILE,FILE: another node's /recent_blocks and /recent_merged_blocks JSON, or block hashes one per line), each block validated against its own chain's header chain")
  C2P_ALIAS("utility.import_found_blocks", BIN_LTC, "--import-found-blocks", VALUE)
  C2P_ALIAS("utility.import_found_blocks", BIN_BTC, "--import-found-blocks", VALUE)
  C2P_ALIAS("utility.import_found_blocks", BIN_BCH, "--import-found-blocks", VALUE)

C2P_PARAM("embedded.ltc_cmpct_v3", Embedded, TRISTATE_BOOL, RESTART, C_LTC, NONE, "", NONE, "ask LTC MWEB peers for v3 compact blocks (default on)")
  C2P_ALIAS("embedded.ltc_cmpct_v3", BIN_LTC, "--ltc-cmpct-v3", FLAG)
  C2P_ALIAS("embedded.ltc_cmpct_v3", BIN_LTC, "--no-ltc-cmpct-v3", FLAG_NO_PREFIX)

C2P_PARAM("embedded.ltc_cmpct_hb_peers", Embedded, INT64, RESTART, C_LTC, LIT, "0", NONE, "LTC peers asked for high-bandwidth compact block pushes (0 = all)")
  C2P_ALIAS("embedded.ltc_cmpct_hb_peers", BIN_LTC, "--ltc-cmpct-hb-peers", VALUE)

C2P_PARAM("embedded.ltc_mweb_fetch_retry", Embedded, TRISTATE_BOOL, RESTART, C_LTC, NONE, "", NONE, "fetch the LTC tip's full block once until its MWEB state is in (default on)")
  C2P_ALIAS("embedded.ltc_mweb_fetch_retry", BIN_LTC, "--ltc-mweb-fetch-retry", FLAG)
  C2P_ALIAS("embedded.ltc_mweb_fetch_retry", BIN_LTC, "--no-ltc-mweb-fetch-retry", FLAG_NO_PREFIX)

C2P_PARAM("embedded.ltc_mweb_cmpct_provisional", Embedded, BOOL, RESTART, C_LTC, LIT, "false", NONE, "reserved: MWEB state from an unverified compact block (not implemented)")
  C2P_ALIAS("embedded.ltc_mweb_cmpct_provisional", BIN_LTC, "--ltc-mweb-cmpct-provisional", FLAG)

C2P_PARAM("embedded.template_tx_check", Embedded, ENUM_STR, RESTART, C_LTC, LIT, "strict", ENUM_MEMBER, "LTC template transaction check: strict (refuse / HOLD) or warn (log and count only)")
  C2P_ALIAS("embedded.template_tx_check", BIN_LTC, "--template-tx-check", VALUE)

C2P_PARAM("embedded.ltc_mweb_ext", Embedded, ENUM_STR, RESTART, C_LTC, LIT, "none", ENUM_MEMBER, "LTC MWEB extension source: none (empty body, daemonless) or litecoind (the local litecoind's, checked against c2pool's MWEB state; needs the LTC RPC settings)")
  C2P_ALIAS("embedded.ltc_mweb_ext", BIN_LTC, "--ltc-mweb-ext", VALUE)

C2P_PARAM("embedded.ltc_mweb_check_bin", Embedded, PATH, RESTART, C_LTC, LIT, "", NONE, "the MWEB check helper: advisory libmw verdict on copies of MWEB blocks (default c2pool-ltc-mweb-check beside this binary; missing = the check is off)")
  C2P_ALIAS("embedded.ltc_mweb_check_bin", BIN_LTC, "--ltc-mweb-check-bin", VALUE)

C2P_PARAM("embedded.anchor", Embedded, STRING, RESTART, C_BCH, LIT, "", NONE, "BCH anchor H:HASH")
  C2P_ALIAS("embedded.anchor", BIN_BCH, "--anchor", VALUE)

C2P_PARAM("embedded.abla_backfill_kbps", Embedded, INT64, RESTART, C_BCH, LIT, "1024", NONE, "BCH ABLA body catch-up between the anchor and the tip, KiB/s cap (0 = off)")
  C2P_ALIAS("embedded.abla_backfill_kbps", BIN_BCH, "--abla-backfill-kbps", VALUE)
C2P_PARAM("coin_p2p.exclusive", CoinP2P, BOOL, RESTART, C_BCH, LIT, "false", NONE, "BCH coin peer pool: dial only the --peer pin")
  C2P_ALIAS("coin_p2p.exclusive", BIN_BCH, "--coin-p2p-exclusive", FLAG)

C2P_PARAM("embedded.mainnet", Embedded, TRISTATE_BOOL, MONEY_RESTART, C_DASH, NONE, "", NONE, "gate-lift: embedded template on MAINNET")
  C2P_ALIAS("embedded.mainnet", BIN_DASH, "--embedded-mainnet", FLAG)

C2P_PARAM("embedded.utxo", Embedded, BOOL, RESTART, C_DASH, LIT, "false", NONE, "E2b UTXO/fee lane")
  C2P_ALIAS("embedded.utxo", BIN_DASH, "--embedded-utxo", FLAG)

C2P_PARAM("embedded.utxo_immature_serve_empty", Embedded, BOOL, RESTART, C_DASH, LIT, "false", NONE, "serve coinbase-only until mature")
  C2P_ALIAS("embedded.utxo_immature_serve_empty", BIN_DASH, "--embedded-utxo-immature-serve-empty", FLAG)

// S2: the DASH full UTXO set from a pinned dumptxoutset snapshot. RESTART: the
// import runs at start into <net>/utxo_full_leveldb (a present set is never
// re-imported); the pin is the built-in .inc unless a pin file is given.
C2P_PARAM("embedded.utxo_snapshot", Embedded, PATH, RESTART, C_DASH, LIT, "", NONE, "S2: import this pinned dumptxoutset snapshot into the full UTXO set at start (comma-separated parts)")
  C2P_ALIAS("embedded.utxo_snapshot", BIN_DASH, "--embedded-utxo-snapshot", VALUE)
  C2P_ALIAS("embedded.utxo_snapshot", BIN_DASH, "--utxo-snapshot", VALUE)
C2P_PARAM("embedded.utxo_snapshot_pin", Embedded, PATH, RESTART, C_DASH, LIT, "", NONE, "S2: digest-gated pin file for a snapshot newer than the built-in pin")
  C2P_ALIAS("embedded.utxo_snapshot_pin", BIN_DASH, "--embedded-utxo-snapshot-pin", VALUE)
C2P_PARAM("replay.utxo_import", Replay, PATH, RESTART, C_DASH, LIT, "", NONE, "S2: import a pinned dumptxoutset snapshot into <datadir>/<net>/utxo_full_leveldb and exit (beside a running node)")
  C2P_ALIAS("replay.utxo_import", BIN_DASH, "--utxo-import", VALUE)

C2P_PARAM("embedded.superblock", Embedded, BOOL, RESTART, C_DASH, LIT, "false", NONE, "daemonless superblock payee sourcing")
  C2P_ALIAS("embedded.superblock", BIN_DASH, "--embedded-superblock", FLAG)

C2P_PARAM("embedded.govsync", Embedded, BOOL, RESTART, C_DASH, LIT, "false", NONE, "observe-only governance store")
  C2P_ALIAS("embedded.govsync", BIN_DASH, "--embedded-govsync", FLAG)

C2P_PARAM("embedded.superblock_unfunded_mainnet", Embedded, BOOL, RESTART, C_DASH, LIT, "false", NONE, "TEST/SOAK ONLY - never set on a production mainnet node: serve a superblock height the node believes unfunded with a normal coinbase (default off = refuse; testnet always on)")
  C2P_ALIAS("embedded.superblock_unfunded_mainnet", BIN_DASH, "--embedded-superblock-unfunded-mainnet", FLAG)

C2P_PARAM("embedded.serve_mempool_txs", Embedded, TRISTATE_BOOL, RESTART, C_DASH|C_BIP110|C_DGB, NONE, "", NONE, "fee-carrying templates (daemonless default ON; DGB: the S1 fee-proof lane only, the stratum job body is --embedded-serve-mempool-body)")
  C2P_ALIAS("embedded.serve_mempool_txs", BIN_DASH, "--embedded-serve-mempool-txs", FLAG_OPT_EQFALSE)
  C2P_ALIAS("embedded.serve_mempool_txs", BIN_DGB, "--embedded-serve-mempool-txs", FLAG_OPT_EQFALSE)
  C2P_ALIAS("embedded.serve_mempool_txs", BIN_BIP110, "--serve-mempool-txs", FLAG)
  C2P_ALIAS("embedded.serve_mempool_txs", BIN_BIP110, "--no-serve-mempool-txs", FLAG_NO_PREFIX)

C2P_PARAM("embedded.serve_mempool_body", Embedded, TRISTATE_BOOL, RESTART, C_DGB, NONE, "", NONE, "S2: stratum jobs carry the fee-proven mempool body (default OFF; needs the fee-proof lane; no tx is served until the announce quorum is wired)")
  C2P_ALIAS("embedded.serve_mempool_body", BIN_DGB, "--embedded-serve-mempool-body", FLAG_OPT_EQFALSE)

C2P_PARAM("embedded.tx_serve_own_set", Embedded, TRISTATE_BOOL, MONEY_RESTART, C_DASH, NONE, "", NONE, "serve-time self-validation referee (default ON)")
  C2P_ALIAS("embedded.tx_serve_own_set", BIN_DASH, "--embedded-tx-serve-own-set", FLAG_OPT_EQFALSE)

C2P_PARAM("embedded.mempool_ingest", Embedded, TRISTATE_BOOL, RESTART, C_DASH, NONE, "", NONE, "coin-P2P MSG_TX pull (default ON)")
  C2P_ALIAS("embedded.mempool_ingest", BIN_DASH, "--embedded-mempool-ingest", FLAG_OPT_EQFALSE)

C2P_PARAM("embedded.ingest_isdlock", Embedded, TRISTATE_BOOL, RESTART, C_DASH, NONE, "", NONE, "MSG_ISDLOCK feed (default ON)")
  C2P_ALIAS("embedded.ingest_isdlock", BIN_DASH, "--embedded-ingest-isdlock", FLAG_OPT_EQFALSE)

C2P_PARAM("embedded.ingest_dstx", Embedded, TRISTATE_BOOL, RESTART, C_DASH, NONE, "", NONE, "CoinJoin DSTX lane (default ON)")
  C2P_ALIAS("embedded.ingest_dstx", BIN_DASH, "--embedded-ingest-dstx", FLAG_OPT_EQFALSE)

C2P_PARAM("embedded.accrue_asset_locks", Embedded, BOOL, RESTART, C_DASH, LIT, "false", NONE, "type-8 asset-lock fold")
  C2P_ALIAS("embedded.accrue_asset_locks", BIN_DASH, "--embedded-accrue-asset-locks", FLAG)

C2P_PARAM("embedded.accrue_asset_unlocks", Embedded, BOOL, RESTART, C_DASH, LIT, "false", NONE, "type-9 asset-unlock fold")
  C2P_ALIAS("embedded.accrue_asset_unlocks", BIN_DASH, "--embedded-accrue-asset-unlocks", FLAG)

C2P_PARAM("embedded.credit_pool_seed", Embedded, BOOL, RESTART, C_DASH, LIT, "false", NONE, "seed the credit-pool follower from the v20 floor (needed to admit asset unlocks)")
  C2P_ALIAS("embedded.credit_pool_seed", BIN_DASH, "--embedded-credit-pool-seed", FLAG)

C2P_PARAM("embedded.header_dgw_log_only", Embedded, BOOL, MONEY_RESTART, C_DASH, LIT, "false", NONE, "coin header chain logs and accepts a header off its DGW bits instead of refusing it (CLI only)")
  C2P_ALIAS("embedded.header_dgw_log_only", BIN_DASH, "--header-dgw-log-only", FLAG)

C2P_PARAM("embedded.null_arm", Embedded, TRISTATE_BOOL, MONEY_RESTART, C_DASH, NONE, "", NONE, "optimistic null commitment (money/consensus)")
  C2P_ALIAS("embedded.null_arm", BIN_DASH, "--embedded-null-arm", FLAG_OPT_EQFALSE)

C2P_PARAM("embedded.include_mn_special_txs", Embedded, TRISTATE_BOOL, RESTART, C_DASH, NONE, "", NONE, "DIP special-tx superset types 1-4 (daemonless default ON)")
  C2P_ALIAS("embedded.include_mn_special_txs", BIN_DASH, "--embedded-include-mn-special-txs", FLAG_OPT_EQFALSE)

C2P_PARAM("embedded.include_v24_provider_txs", Embedded, TRISTATE_BOOL, RESTART, C_DASH, NONE, "", NONE, "Dash v24 provider types 10-12 and v3 (ExtAddr) ProTx payloads, including shared registrations, with the special-tx superset (default ON; =false keeps them out, v1/v2 ProTx unaffected)")
  C2P_ALIAS("embedded.include_v24_provider_txs", BIN_DASH, "--embedded-include-v24-provider-txs", FLAG_OPT_EQFALSE)

C2P_PARAM("embedded.fresh_datum_race", Embedded, TRISTATE_BOOL, LIVE, C_DASH, NONE, "", NONE, "race freshest getmnlistd (default ON)")
  C2P_ALIAS("embedded.fresh_datum_race", BIN_DASH, "--embedded-fresh-datum-race", FLAG_OPT_EQFALSE)

C2P_PARAM("embedded.fresh_datum_race_k", Embedded, INT64, LIVE, C_DASH, LIT, "2", NONE, "race K netgroups")
  C2P_ALIAS("embedded.fresh_datum_race_k", BIN_DASH, "--embedded-fresh-datum-race-k", VALUE)

C2P_PARAM("embedded.getmnlistd_tracker", Embedded, TRISTATE_BOOL, LIVE, C_DASH, NONE, "", NONE, "10s slot re-ask tracker (default ON)")
  C2P_ALIAS("embedded.getmnlistd_tracker", BIN_DASH, "--embedded-getmnlistd-tracker", FLAG_OPT_EQFALSE)

C2P_PARAM("embedded.compact_blocks", Embedded, TRISTATE_BOOL, RESTART, C_DASH, NONE, "", NONE, "BIP 152 compact-block receive for new tip bodies (default ON; =false fetches every body whole)")
  C2P_ALIAS("embedded.compact_blocks", BIN_DASH, "--embedded-compact-blocks", FLAG_OPT_EQFALSE)

C2P_PARAM("embedded.compact_announce", Embedded, TRISTATE_BOOL, RESTART, C_DASH, NONE, "", NONE, "BIP 152: sendcmpct(0,1); a found block goes as cmpctblock first to peers that sent sendcmpct(1,1), then whole to every peer (default ON; needs embedded.compact_blocks)")
  C2P_ALIAS("embedded.compact_announce", BIN_DASH, "--embedded-compact-announce", FLAG_OPT_EQFALSE)

C2P_PARAM("embedded.asn_diversity", Embedded, TRISTATE_BOOL, LIVE, C_DASH, NONE, "", NONE, "require >=2 ASNs in racing set")
  C2P_ALIAS("embedded.asn_diversity", BIN_DASH, "--embedded-asn-diversity", FLAG_OPT_EQFALSE)

C2P_PARAM("embedded.proactive_rotate", Embedded, BOOL, LIVE, C_DASH, LIT, "false", NONE, "low-rate peer rotation")
  C2P_ALIAS("embedded.proactive_rotate", BIN_DASH, "--embedded-proactive-rotate", FLAG)

C2P_PARAM("embedded.peer_latency_score", Embedded, TRISTATE_BOOL, LIVE, C_DASH, NONE, "", NONE, "latency tie-break")
  C2P_ALIAS("embedded.peer_latency_score", BIN_DASH, "--embedded-peer-latency-score", FLAG_OPT_EQFALSE)

C2P_PARAM("embedded.fold_live", Embedded, PATH, RESTART, C_DASH, LIT, "", NONE, "PR-C1 fold store live path (pairs with expect)")
  C2P_ALIAS("embedded.fold_live", BIN_DASH, "--embedded-fold-live", VALUE)

C2P_PARAM("embedded.fold_live_expect", Embedded, HEX, RESTART, C_DASH, LIT, "", HEX_EVEN, "fold-live hash_serialized_2 expect")
  C2P_ALIAS("embedded.fold_live_expect", BIN_DASH, "--embedded-fold-live-expect", VALUE)

C2P_PARAM("embedded.fold_checkscripts", Embedded, BOOL, RESTART, C_DASH, LIT, "false", NONE, "consensus-exact input-script check")
  C2P_ALIAS("embedded.fold_checkscripts", BIN_DASH, "--embedded-fold-checkscripts", FLAG)

C2P_PARAM("embedded.tx_inject", Embedded, BOOL, MONEY_LIVE, C_DASH, LIT, "false", NONE, "#157 miner/user tx-injection arm (opt-in, default OFF, reward-neutral; MONEY-path: arming changes mined-block body -> the full two-phase money-nonce + M0 tripwire gate, Slice B)")
  C2P_ALIAS("embedded.tx_inject", BIN_DASH, "--embedded-tx-inject", FLAG)

// D-MINER.7 miner-offline alert relay over the sharechain p2p (non-consensus,
// default OFF; see src/impl/dash/alert_service.hpp). RESTART: read at launch.
C2P_PARAM("alert_relay.origin", Global, BOOL, RESTART, C_DASH, LIT, "false", NONE, "origin role: detect offline stratum workers and relay signed alerts over the sharechain p2p")
  C2P_ALIAS("alert_relay.origin", BIN_DASH, "--alert-relay-origin", FLAG)

C2P_PARAM("alert_relay.telegram", Global, BOOL, RESTART, C_DASH, LIT, "false", NONE, "relay role: accept allowlisted alerts addressed to this node for the Telegram sidecar")
  C2P_ALIAS("alert_relay.telegram", BIN_DASH, "--alert-relay-telegram", FLAG)

C2P_PARAM("alert_relay.forward", Global, BOOL, RESTART, C_DASH, LIT, "false", NONE, "store-and-forward alerts not addressed to this node")
  C2P_ALIAS("alert_relay.forward", BIN_DASH, "--alert-relay-forward", FLAG)

C2P_PARAM("alert_relay.test", Global, BOOL, RESTART, C_DASH, LIT, "false", NONE, "origin: send one test alert ~30s after start")
  C2P_ALIAS("alert_relay.test", BIN_DASH, "--alert-relay-test", FLAG)

C2P_PARAM("alert_relay.show_key", Meta, BOOL, COMPILE_TIME_READONLY, C_DASH, LIT, "false", NONE, "print this node's alert pubkey (creating the key if needed) and exit")
  C2P_ALIAS("alert_relay.show_key", BIN_DASH, "--alert-relay-show-key", FLAG)

C2P_PARAM("alert_relay.key_file", Global, PATH, RESTART, C_DASH, LIT, "", NONE, "alert secp256k1 key file (created 0600 on first use; default <data-dir>/<net>/alert_relay/alert.key)")
  C2P_ALIAS("alert_relay.key_file", BIN_DASH, "--alert-relay-key-file", VALUE)

C2P_PARAM("alert_relay.to", Global, HEX, RESTART, C_DASH, LIT, "", HEX_EVEN, "origin: relay pubkey to seal alerts for (repeatable)")
  C2P_ALIAS("alert_relay.to", BIN_DASH, "--alert-relay-to", VALUE)

C2P_PARAM("alert_relay.accept", Global, HEX, RESTART, C_DASH, LIT, "", HEX_EVEN, "relay: allowlisted origin pubkey (repeatable)")
  C2P_ALIAS("alert_relay.accept", BIN_DASH, "--alert-relay-accept", VALUE)

C2P_PARAM("alert_relay.accept_file", Global, PATH, RESTART, C_DASH, LIT, "", NONE, "relay: file of allowlisted origin pubkeys (one hex per line)")
  C2P_ALIAS("alert_relay.accept_file", BIN_DASH, "--alert-relay-accept-file", VALUE)

C2P_PARAM("alert_relay.label", Global, STRING, RESTART, C_DASH, LIT, "", NONE, "origin: short label shown in the alert text (<=32 chars)")
  C2P_ALIAS("alert_relay.label", BIN_DASH, "--alert-relay-label", VALUE)

C2P_PARAM("alert_relay.offline_after", Global, INT64, RESTART, C_DASH, LIT, "300", NONE, "origin: seconds a worker must be down before OFFLINE fires")
  C2P_ALIAS("alert_relay.offline_after", BIN_DASH, "--alert-relay-offline-after", VALUE)

C2P_PARAM("alert_relay.online_after", Global, INT64, RESTART, C_DASH, LIT, "60", NONE, "origin: seconds a worker must be back before BACK_ONLINE fires")
  C2P_ALIAS("alert_relay.online_after", BIN_DASH, "--alert-relay-online-after", VALUE)

C2P_PARAM("alert_relay.min_interval", Global, INT64, RESTART, C_DASH, LIT, "600", NONE, "origin: minimum seconds between OFFLINE alerts for one worker")
  C2P_ALIAS("alert_relay.min_interval", BIN_DASH, "--alert-relay-min-interval", VALUE)

C2P_PARAM("alert_relay.startup_grace", Global, INT64, RESTART, C_DASH, LIT, "600", NONE, "origin: no OFFLINE alerts this many seconds after start")
  C2P_ALIAS("alert_relay.startup_grace", BIN_DASH, "--alert-relay-startup-grace", VALUE)

C2P_PARAM("alert_relay.stall_after", Global, INT64, RESTART, C_DASH, LIT, "900", NONE, "origin: connected worker with no accepted share this long counts as down (0=off)")
  C2P_ALIAS("alert_relay.stall_after", BIN_DASH, "--alert-relay-stall-after", VALUE)

C2P_PARAM("alert_relay.retry_every", Global, INT64, RESTART, C_DASH, LIT, "60", NONE, "origin: seconds between retransmits of an unacked alert")
  C2P_ALIAS("alert_relay.retry_every", BIN_DASH, "--alert-relay-retry-every", VALUE)

C2P_PARAM("alert_relay.retry_max", Global, INT64, RESTART, C_DASH, LIT, "60", NONE, "origin: total transmissions per alert before it is recorded undelivered")
  C2P_ALIAS("alert_relay.retry_max", BIN_DASH, "--alert-relay-retry-max", VALUE)

C2P_PARAM("alert_relay.serve_stall_after", Global, INT64, RESTART, C_DASH, LIT, "300", NONE, "origin: no work handed to hashing miners this long => WORK_STALLED, then WORK_RESUMED (0=off)")
  C2P_ALIAS("alert_relay.serve_stall_after", BIN_DASH, "--alert-relay-serve-stall-after", VALUE)

C2P_PARAM("alert_relay.hashrate_min", Global, STRING, RESTART, C_DASH, LIT, "0", NONE, "origin: page HASHRATE LOW when a worker's credited rate stays below RATE (e.g. 1.35T, 1350G; 0=off), HASHRATE OK on recovery")
  C2P_ALIAS("alert_relay.hashrate_min", BIN_DASH, "--alert-relay-hashrate-min", VALUE)

C2P_PARAM("alert_relay.hashrate_window", Global, INT64, RESTART, C_DASH, LIT, "900", NONE, "origin: seconds of credited work per HASHRATE LOW/OK evaluation (120-86400)")
  C2P_ALIAS("alert_relay.hashrate_window", BIN_DASH, "--alert-relay-hashrate-window", VALUE)

C2P_PARAM("embedded.tx_inject_hex", Embedded, PATH, RESTART, C_DASH, LIT, "", NONE, "#157 local tx-inject submit file (raw tx hex per line)")
  C2P_ALIAS("embedded.tx_inject_hex", BIN_DASH, "--embedded-tx-inject-hex", VALUE)

C2P_PARAM("embedded.utxo_fold_fees", Embedded, PATH, RESTART, C_DASH, LIT, "", NONE, "W5 fold fee pricing path (pairs with expect)")
  C2P_ALIAS("embedded.utxo_fold_fees", BIN_DASH, "--embedded-utxo-fold-fees", VALUE)

C2P_PARAM("embedded.utxo_fold_expect", Embedded, HEX, RESTART, C_DASH, LIT, "", HEX_EVEN, "fold-fees hash expect")
  C2P_ALIAS("embedded.utxo_fold_expect", BIN_DASH, "--embedded-utxo-fold-expect", VALUE)

C2P_PARAM("embedded.creditpool_publish_at_serve_tip", Embedded, BOOL, MONEY_RESTART, C_DASH, LIT, "false", NONE, "PR-5 creditpool publish (MONEY)")
  C2P_ALIAS("embedded.creditpool_publish_at_serve_tip", BIN_DASH, "--embedded-mined-commitment-index", FLAG)
  C2P_ALIAS("embedded.creditpool_publish_at_serve_tip", BIN_DASH, "--embedded-publish-at-serve-tip", FLAG)

C2P_PARAM("embedded.sml_publish_at_serve_tip", Embedded, BOOL, MONEY_RESTART, C_DASH, LIT, "false", NONE, "tip SML and quorum set published at the serve tip (MONEY)")
  C2P_ALIAS("embedded.sml_publish_at_serve_tip", BIN_DASH, "--embedded-sml-publish-at-serve-tip", FLAG)

C2P_PARAM("embedded.no_dashd_mn_seed", Embedded, BOOL, RESTART, C_DASH, LIT, "false", NONE, "cut E2c protx-list seed")
  C2P_ALIAS("embedded.no_dashd_mn_seed", BIN_DASH, "--embedded-no-dashd-mn-seed", FLAG)

C2P_PARAM("embedded.fold_only_proof", Embedded, BOOL, RESTART, C_DASH, LIT, "false", NONE, "strict fold-only payee population")
  C2P_ALIAS("embedded.fold_only_proof", BIN_DASH, "--embedded-fold-only-proof", FLAG)

C2P_PARAM("embedded.sml_auth", Embedded, ENUM_STR, RESTART, C_DASH, LIT, "strict", ENUM_MEMBER, "tip mnlistdiff check: strict (apply only a diff whose cbTx is proven against the best-chain header and whose roots match) or shadow (apply as before, count the same checks)")
  C2P_ALIAS("embedded.sml_auth", BIN_DASH, "--coin-sml-auth", VALUE)

C2P_PARAM("embedded.mn_bridge_max", Embedded, INT64, RESTART, C_DASH, LIT, "0", NONE, "anchor staleness bound")
  C2P_ALIAS("embedded.mn_bridge_max", BIN_DASH, "--embedded-mn-bridge-max", VALUE)

C2P_PARAM("embedded.mn_bridge_no_cursor", Embedded, BOOL, RESTART, C_DASH, LIT, "false", NONE, "disable bridge cursor")
  C2P_ALIAS("embedded.mn_bridge_no_cursor", BIN_DASH, "--embedded-mn-bridge-no-cursor", FLAG)

C2P_PARAM("embedded.oracle_shadow", Embedded, BOOL, RESTART, C_DASH, LIT, "false", NONE, "observe-only dashd cross-check")
  C2P_ALIAS("embedded.oracle_shadow", BIN_DASH, "--embedded-oracle-shadow", FLAG)

C2P_PARAM("embedded.shadow_compare", Embedded, BOOL, RESTART, C_DASH, LIT, "false", NONE, "observe-only serve-vs-dashd diff")
  C2P_ALIAS("embedded.shadow_compare", BIN_DASH, "--embedded-shadow-compare", FLAG)

C2P_PARAM("embedded.oracle_graduation_blocks", Embedded, INT64, LIVE, C_DASH, LIT, "5000", NONE, "oracle graduation block count")
  C2P_ALIAS("embedded.oracle_graduation_blocks", BIN_DASH, "--oracle-graduation-blocks", VALUE)

C2P_PARAM("embedded.oracle_class_coverage", Embedded, INT64, LIVE, C_DASH, LIT, "20", NONE, "oracle class coverage")
  C2P_ALIAS("embedded.oracle_class_coverage", BIN_DASH, "--oracle-class-coverage", VALUE)

C2P_PARAM("embedded.bestcl_policy", Embedded, ENUM_STR, MONEY_RESTART, C_DASH, LIT, "consensus-exact", ENUM_MEMBER, "bestCL policy consensus-exact|freshness")
  C2P_ALIAS("embedded.bestcl_policy", BIN_DASH, "--bestcl-policy", VALUE)

C2P_PARAM("embedded.serve_gate_state_file", Embedded, PATH, RESTART, C_DASH, LIT, "", NONE, "cross-restart serve-gate accounting file")
  C2P_ALIAS("embedded.serve_gate_state_file", BIN_DASH, "--serve-gate-state-file", VALUE)

C2P_PARAM("embedded.regtest_force_won_block", Embedded, BOOL, MONEY_RESTART, C_DASH, LIT, "false", NONE, "fail-closed regtest E5 harness")
  C2P_ALIAS("embedded.regtest_force_won_block", BIN_DASH, "--regtest-force-won-block", FLAG)

C2P_PARAM("embedded.regtest_force_won_share", Embedded, BOOL, MONEY_RESTART, C_DGB, LIT, "false", NONE, "regtest-only forced won share")
  C2P_ALIAS("embedded.regtest_force_won_share", BIN_DGB, "--regtest-force-won-share", FLAG)

C2P_PARAM("embedded.dev_relax_algo_softforks", Embedded, BOOL, MONEY_RESTART, C_DGB, LIT, "false", NONE, "dev-only softfork relax (mainnet fail-closed)")
  C2P_ALIAS("embedded.dev_relax_algo_softforks", BIN_DGB, "--dev-relax-algo-softforks", FLAG)

C2P_PARAM("tx_ingestion.pin_local_tx_hex", TxIngestion, PATH, MONEY_RESTART, C_DASH, LIT, "", NONE, "PIN donation-tx blob path")
  C2P_ALIAS("tx_ingestion.pin_local_tx_hex", BIN_DASH, "--pin-local-tx-hex", VALUE)

C2P_PARAM("tx_ingestion.pin_splice_xcheck_arm", TxIngestion, BOOL, MONEY_RESTART, C_DASH, LIT, "false", NONE, "PIN splice cross-check arm")
  C2P_ALIAS("tx_ingestion.pin_splice_xcheck_arm", BIN_DASH, "--pin-splice-xcheck-arm", FLAG)

C2P_PARAM("tx_ingestion.pin_splice_block_budget", TxIngestion, INT64, MONEY_RESTART, C_DASH, LIT, "0", NONE, "PIN splice block budget")
  C2P_ALIAS("tx_ingestion.pin_splice_block_budget", BIN_DASH, "--pin-splice-block-budget", VALUE)

C2P_PARAM("replay.utxo_db", Replay, PATH, RESTART, C_DASH, LIT, "", NONE, "standalone fold status utility")
  C2P_ALIAS("replay.utxo_db", BIN_DASH, "--replay-utxo-db", VALUE)

C2P_PARAM("replay.utxo_hash", Replay, BOOL, RESTART, C_DASH, LIT, "false", NONE, "compute hash_serialized_2")
  C2P_ALIAS("replay.utxo_hash", BIN_DASH, "--replay-utxo-hash", FLAG)

C2P_PARAM("replay.utxo_expect", Replay, HEX, RESTART, C_DASH, LIT, "", HEX_EVEN, "gate compare hash")
  C2P_ALIAS("replay.utxo_expect", BIN_DASH, "--replay-utxo-expect", VALUE)

C2P_PARAM("replay.bulk", Replay, BOOL, RESTART, C_DASH, LIT, "false", NONE, "bulk replay")
  C2P_ALIAS("replay.bulk", BIN_DASH, "--replay-bulk", FLAG)

C2P_PARAM("replay.bulk_capture", Replay, PATH, RESTART, C_DASH, LIT, "", NONE, "bulk capture dir (implies bulk)")
  C2P_ALIAS("replay.bulk_capture", BIN_DASH, "--replay-bulk-capture", VALUE)

C2P_PARAM("replay.bulk_start", Replay, INT64, RESTART, C_DASH, LIT, "0", NONE, "bulk start height")
  C2P_ALIAS("replay.bulk_start", BIN_DASH, "--replay-bulk-start", VALUE)

C2P_PARAM("replay.fold_prestate", Replay, PATH, RESTART, C_DASH, LIT, "", NONE, "fold prestate path (implies bulk)")
  C2P_ALIAS("replay.fold_prestate", BIN_DASH, "--replay-fold-prestate", VALUE)

C2P_PARAM("replay.fold_quorums", Replay, BOOL, RESTART, C_DASH, LIT, "false", NONE, "fold quorums")
  C2P_ALIAS("replay.fold_quorums", BIN_DASH, "--replay-fold-quorums", FLAG)

C2P_PARAM("replay.fold_qsnapshot", Replay, PATH, RESTART, C_DASH, LIT, "", NONE, "fold qsnapshot path")
  C2P_ALIAS("replay.fold_qsnapshot", BIN_DASH, "--replay-fold-qsnapshot", VALUE)

C2P_PARAM("replay.fold_worklists", Replay, PATH, RESTART, C_DASH, LIT, "", NONE, "fold worklists path")
  C2P_ALIAS("replay.fold_worklists", BIN_DASH, "--replay-fold-worklists", VALUE)

C2P_PARAM("replay.mnlist_seed_height", Replay, INT64, RESTART, C_DASH, LIT, "0", NONE, "mnlist seed height (implies bulk)")
  C2P_ALIAS("replay.mnlist_seed_height", BIN_DASH, "--replay-mnlist-seed-height", VALUE)

C2P_PARAM("replay.mnlist_seed_source", Replay, STRING, RESTART, C_DASH, LIT, "", NONE, "mnlist seed source")
  C2P_ALIAS("replay.mnlist_seed_source", BIN_DASH, "--replay-mnlist-seed-source", VALUE)

C2P_PARAM("replay.mnlist_seed_file", Replay, PATH, RESTART, C_DASH, LIT, "", NONE, "mnlist seed file")
  C2P_ALIAS("replay.mnlist_seed_file", BIN_DASH, "--replay-mnlist-seed-file", VALUE)

C2P_PARAM("replay.mined_commitment_index", Replay, BOOL, RESTART, C_DASH, LIT, "false", NONE, "replay mined commitment index")
  C2P_ALIAS("replay.mined_commitment_index", BIN_DASH, "--replay-mined-commitment-index", FLAG)

C2P_PARAM("utility.submit_block", Meta, HEX, RESTART, C_DASH, LIT, "", HEX_EVEN, "one-shot submitblock hex")
  C2P_ALIAS("utility.submit_block", BIN_DASH, "--submit-block", VALUE)

C2P_PARAM("utility.submit_block_file", Meta, PATH, RESTART, C_DASH, LIT, "", NONE, "one-shot submitblock file")
  C2P_ALIAS("utility.submit_block_file", BIN_DASH, "--submit-block-file", VALUE)

C2P_PARAM("utility.dump_mn_checkpoint", Meta, STRING, RESTART, C_DASH, LIT, "", NONE, "dump MN checkpoint H FILE")
  C2P_ALIAS("utility.dump_mn_checkpoint", BIN_DASH, "--dump-mn-checkpoint", TWO_ARGS)

C2P_PARAM("utility.max_nonce", Meta, INT64, RESTART, C_DASH, LIT, "4294967295", NONE, "mine-block max nonce")
  C2P_ALIAS("utility.max_nonce", BIN_DASH, "--max-nonce", VALUE)

C2P_PARAM("bls.allow_stub", Gate, BOOL, RESTART, C_DASH, LIT, "false", NONE, "knowingly run a bls=stub (BLS-dark) build in a BLS-relying config")
  C2P_ALIAS("bls.allow_stub", BIN_DASH, "--allow-stub-bls", FLAG)

// #866: staged stratum drain (opt-in, SIGUSR1). RESTART: the SIGUSR1 handler
// and the ramp-down scheduler are set up once at start, and only when one of
// these keys is set (flag or settings file). Either value key also arms the
// drain. Data rows only: main_dash applies the file values through
// dash::drain::apply_drain_file, and the 1..1000 bounds live in
// dash::drain::validate() (impl/dash/drain_controller.hpp).
C2P_PARAM("stratum.drain_on_sigusr1", Stratum, BOOL, RESTART, C_DASH, LIT, "false", NONE, "#866: arm the staged stratum drain on SIGUSR1 (default 4 steps x 25 share periods)")
  C2P_ALIAS("stratum.drain_on_sigusr1", BIN_DASH, "--drain-on-sigusr1", FLAG)
C2P_PARAM("stratum.drain_steps", Stratum, INT64, RESTART, C_DASH, NONE, "", NONE, "#866: equal ramp-down steps for the drain, 1..1000, default 4 (arms the drain)")
  C2P_ALIAS("stratum.drain_steps", BIN_DASH, "--drain-steps", VALUE)
C2P_PARAM("stratum.drain_step_share_periods", Stratum, INT64, RESTART, C_DASH, NONE, "", NONE, "#866: share periods between drain steps, 1..1000, default 25 (arms the drain)")
  C2P_ALIAS("stratum.drain_step_share_periods", BIN_DASH, "--drain-step-share-periods", VALUE)
C2P_PARAM("dash.v24_activation_height", Embedded, INT64, RESTART, C_DASH, NONE, "", NONE, "pin the Dash Core v24 activation height once locked in (unset: follow the EHF signals)")
  C2P_ALIAS("dash.v24_activation_height", BIN_DASH, "--dash-v24-activation-height", VALUE)

#undef C2P_PARAM
#undef C2P_ALIAS
