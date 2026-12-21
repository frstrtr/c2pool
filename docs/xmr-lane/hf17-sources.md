# Hard fork 17 (FCMP++ / Carrot): our values beside Monero's source

Every hard fork 17 value and rule in `xmr_hf_table.hpp`, `xmr_hf_policy.hpp`, `xmr_block_parse.hpp`
(all `src/impl/xmr/native/consensus/`) and `src/impl/xmr/pathb/test/v37_xmr_monero_rules_digest_kat.cpp`,
each beside the Monero source line that fixes it. Read on 2026-12-19. `scripts/xmr_hf17_sources.py`
reads both sides again and prints every row; line numbers below are the ones it prints.

## Sources read

| key | repository, ref, commit (date) | what it is |
|---|---|---|
| S | seraphis-migration/monero `fcmp++-stage` 01a30a80a46b52292d4a6d2093066e793ba80e9b (2026-12-12) | FCMP++/Carrot integration branch; the only place the v17 rules exist |
| B | seraphis-migration/monero tag `v0.19.0.0-beta.3.1` d80596ad18110390b6ca97a77e29aba36f4644c9 (2026-10-16) | stressnet beta build, branch `fcmp++-beta-stressnet-v3` |
| M | monero-project/monero `master` ac5ef17c0a7e0a857e8ee3a575487d5108469190 (2026-12-18) | merged code |
| R | monero-project/monero tag `v0.18.5.5` (branch `release-v0.18` 618450bc6b3c, 2026-12-03) | latest release |

Status words: **proposed** = in S only, not in M or R; **merged** = in M; **released** = in R.
M has only the new output type (`txout_to_carrot_v1`, tag 0x01) and the input, output and layer limits,
none of the fork rules; it still says `MAX_HF_VERSION 16`
(M `src/cryptonote_config.h:204`). monero-project carries no v0.19 tag; the v0.19 tags are on S's repository.

## Is there a date or a height?

No upstream source gives one. S `src/hardforks/hardforks.cpp:77-79` has mainnet rows
`{17, 2689609}` and `{18, 2689610}` under the comment "Mock values for tests" (heights just after v16, so
not a schedule); S has no testnet or stagenet v17 row. B has a testnet row `{17, 3102800}`
(`hardforks.cpp:109`) for the stressnet. Our tables have no v17 row on any network, which matches
(`xmr_hf_table.hpp:102-123`).

## Values (ours = c2pool 75bbcdbf19c97797e7fda05a665e788d437ca580)

File keys, ours: T `xmr_hf_table.hpp`, P `xmr_hf_policy.hpp`, BP `xmr_block_parse.hpp`, K the digest KAT,
PP `pathb/pathb_params.hpp`, PE `pathb/pathb_emission.hpp`, TW `consensus/xmr_tx_weight.hpp`.
Upstream: cfg `src/cryptonote_config.h`, bc `src/cryptonote_core/blockchain.cpp`, cb `src/cryptonote_basic/cryptonote_basic.h`,
fu `src/cryptonote_basic/cryptonote_format_utils.cpp`. All upstream lines are S unless marked.

| # | value or rule | ours | ours at | Monero | Monero at | status |
|---|---|---|---|---|---|---|
| 1 | fork number HF_VERSION_FCMP_PLUS_PLUS / _CARROT | 17 / 17 | PP:75-76 (K hf17 column keys on it) | 17 / 17 | cfg:204-205 | proposed |
| 2 | highest version: our fence / MAX_HF_VERSION | 16 | T:94 | 18 (M: 16) | cfg:213 | different meaning; shown only |
| 3 | v17 activation height, every net | none | T:102-123 | none (mainnet mock only) | hardforks.cpp:77-79 | see above |
| 4 | HF_VERSION_REJECT_MANY_MINER_OUTPUTS | 17 | BP:349 | 17 | cfg:209 | proposed |
| 5 | FCMP_PLUS_PLUS_MAX_MINER_OUTPUTS, `vout.size() <=` | 10000, `<=` | BP:350, BP:360; K:57 (entry 14) | 10000, `<=` | cfg:233; bc:1462-1466 | proposed |
| 6 | MAX_COINBASE_VOUT_COUNT (parse ceiling) | 3125000 | TW:145 (used BP:355) | 100000000/32 | cb:61 | released |
| 7 | v17 coinbase output type | 0x02/0x03 only | BP:316-323 | `txout_to_carrot_v1` 0x01 only | cb:787; fu:1319-1321 | type merged (M); rule proposed |
| 8 | v17 coinbase: tx v2, rct Null, unlock = h+60 | v2 + Null from v12 | BP:168-175 | same | carrot_impl/format_utils.cpp:411-416; bc:1425-1439 | proposed |
| 9 | highest rct type | 6 | T:220 | 7 `RCTTypeFcmpPlusPlus` | ringct/rctTypes.h:308 | **differs** (dormant) |
| 10 | rct type 6 refused from | never (0) | T:262 | v18 ("allow only FCMP++") | bc:3514-3522 | **differs** (v18) |
| 11 | ring 0 (FCMP++ input) allowed at v17 | no such case | T:205-211 | yes | bc:3781-3784 | upstream only (dormant) |
| 12 | ring_size, legacy inputs (still legal at v17) | 16 | K:56 (entry 13); T:193 | mixin 15 + 1 | cfg:187 | released |
| 13 | view tags from | 15 | T:306 | 15 | cfg:202 | released |
| 14 | RandomX from / RandomX v2 + PoW commitment from | 12 / comment only | T:175 / P:66 | 12 / 17, 17 | hash-def.h:36 / cfg:211-212; fu:2024, :2044 | v2: proposed |
| 15 | TRAILER: bytes after tx_hashes at v17 (u8 layers + root) | 0 / 33 | K:62 (entry 24); BP:207-209 | 0 / 1+32 | cb:706-714 | proposed |
| 16 | X_hf: Merkle leaves after miner tx at v17 | 0 / 2 | K:58 (entry 16) | 2 | fu:1969-1993 | proposed |
| 17 | ZONE (penalty-free zone) v16 / v17 | 300000 / 625000 | K:55 (entry 10); PP:77 | 300000 / 625000 (B: 10000000, stressnet) | cfg:60-61; basic_impl.cpp:73-75 | v17 proposed |
| 18 | SURGE v16 / v17 | 50 / 8 | K:58 (entry 17) | 50 / 8 | cfg:63-64; bc:5121-5126 | v17 proposed |
| 19 | fee reference tx weight v16 / v17 | 3000 / 12500 | K:54 (entry 9); PE:126-127 | 3000 / 12500 | cfg:76-77; bc:4008-4014 | v17 proposed |
| 20 | the 0.95 fee factor: up to v16, none from v17 | `hf < HF_VERSION_CARROT` | K:56 (entry 12); PE:151 | `hf < HF_VERSION_2026_SCALING` | bc:4035-4036 | proposed (both 17) |
| 21 | zone switch symbol | HF_VERSION_FCMP_PLUS_PLUS | pathb_caps.hpp:109 | HF_VERSION_2026_SCALING | basic_impl.cpp:73 | both 17; names differ |
| 22 | block weight limit = median x | 2 | K:61 (entry 23); pathb_caps.hpp:129 | 2 | bc:5146 | released |
| 23 | fee quantum 10^(12-8) | 10000 | K:55 (entry 11) | 10^(12-8) | cfg:66, :215 | released |
| 24 | OUT(17) base bytes per coinbase output | 84 | PE:73 (behind K entry 25) | 1+32+3+16+32 | cb:787, :77-91; carrot_core/core_types.h:51, :92; bc:1456-1457 | proposed |
| 25 | OVH(17) | 61 | K:63 (entry 26); PE:71 | no constant | - | no upstream source (lane layout) |
| 26 | kInputWeight / w_min / OUT formula version | 659 / 1459 / 1 | K:54, :57, :62 | no constant | - | no upstream source (derived) |
| 27 | digest scalars unchanged at v17: target 120, window 720, lag 15, unlock 60, supply 2^64-1, speed 20, tail 3e11, reward window 100, long-term window 100000, timestamp window 60, seed epoch 2048 / lag 64 | as Monero | K:50-61 | same | cfg:43-85; crypto/rx-slow-hash.c:168-169 | released |
| 28 | highest tx version understood | 2 | P:76 | CURRENT_TRANSACTION_VERSION 2 | cfg:44 | released |
| 29 | header version rule | reject `major < table`; `minor < major` from v8; `major > table` accepted (rolled) | T:337-353; P:358-379 | `major == table` and vote (minor, 0 read as 1) `>= table` | hardfork.cpp:109-113 (also R) | **differs**; no effect at v16: a block with a major above 16 is refused before this rule (`src/impl/xmr/native/chain/xmr_block_eval.hpp:123-135`) |
| 30 | v17 parse: miner tx then 2 tree fields; unknown-fork peek | header-first peek | BP:199-248; P:63-80 | layers <= FCMP_PLUS_PLUS_MAX_LAYERS 12 | cb:706-714; cfg:238 | parse rule proposed; the constant merged (M) |
| 31 | UnknownForkWatch stall 30 min, quorum 2, clear 2, 64 groups | as named | P:235-238 | none | - | no upstream source (pool policy) |

## Upstream v17 rules our four files do not name

All proposed (S only): `HF_VERSION_REJECT_UNLOCK_TIME` (cfg:206; non-coinbase unlock_time must be 0,
tx_verification_utils.cpp:350); `HF_VERSION_REJECT_LARGE_EXTRA` (cfg:207; miner extra <
1060 + 32 x outputs, bc:1454-1459); `HF_VERSION_REJECT_UNMIXABLE_V1` (cfg:208); `HF_VERSION_2026_SCALING`
(cfg:210; also moves the long-term weight bounds to 5/6 and 6/5, bc:5070-5075, where our
`xmr_weight.hpp:129-133` keeps 10/17 and 17/10 for every hf >= 15); miner outputs sorted by key
(bc:1450); `FCMP_PLUS_PLUS_MAX_TX_WEIGHT 178063` (cfg:234).

## Re-running

```
python3 -I scripts/xmr_hf17_sources.py --c2pool C2POOL_DIR --c2pool-ref 75bbcdbf19c97797e7fda05a665e788d437ca580 \
    --monero MONERO_DIR --monero-ref 01a30a80a46b52292d4a6d2093066e793ba80e9b \
    --also-ref origin/master --also-ref origin/release-v0.18 --also-ref v0.19.0.0-beta.3.1
```

MONERO_DIR is one clone of monero-project/monero with seraphis-migration/monero added as a second remote.
Without `--*-ref` the working tree is read. Exit 1 when a value row differs; at the commits above
the two differing rows are #9 and #10, both behind the v17 fence (`hf_rules_version`, P:151).
