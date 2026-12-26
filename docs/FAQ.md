# c2pool FAQ

Common questions from operators running `./c2pool`. See the
[README](../README.md) for the full option reference and `./c2pool --help`
for every flag. Unless stated otherwise the answers below describe the LTC
binary (`c2pool-ltc`, dev alias `c2pool`); the per-coin binaries
(`c2pool-dash`, `-btc`, `-bch`, `-dgb`, `-bip110`) have their own flag
surfaces, documented in the README's
[per-binary launch reference](../README.md#per-binary-launch-reference).

---

## Merged mining

### How do I add merged coins? Do I implement them in code, or is there a command?

It's a **runtime command-line flag — no code changes**.

- **LTC + DOGE are built in.** They run as **embedded SPV** nodes (no coin
  daemon, no config). DOGE merged mining activates automatically — running
  `./c2pool` with no arguments already merge-mines LTC + DOGE.

- **Other aux chains** are added by running *their* daemon and passing
  `--merged`:

  ```bash
  ./c2pool --merged PEP:63:127.0.0.1:29377:rpcuser:rpcpass
  ```

  Format: `COIN:chain_id:host:port:rpcuser:rpcpass`. c2pool drives the aux
  daemon over its `createauxblock` / `submitauxblock` RPC. Repeat `--merged`
  for multiple chains.

| Coin  | chain_id | Backend                | Notes                              |
|-------|----------|------------------------|------------------------------------|
| DOGE  | 98       | **Embedded SPV**       | auto-configured, on by default     |
| PEP   | 63       | External daemon        | `--merged PEP:63:host:port:user:pass`   |
| BELLS | 16       | External daemon        | `--merged BELLS:16:host:port:user:pass` |
| LKY   | 8211     | External daemon        | `--merged LKY:8211:host:port:user:pass` |
| JKC   | 8224     | External daemon        | `--merged JKC:8224:host:port:user:pass` |
| SHIC  | 74       | External daemon        | `--merged SHIC:74:host:port:user:pass`  |

Only **LTC and DOGE** are daemonless (embedded SPV). Every other aux chain
needs its own full node running locally with AuxPoW RPC
(`createauxblock`/`submitauxblock`) enabled.

---

### Can I merge-mine DigiByte (DGB)? Is DigiByte "SPV" now?

**No — DGB cannot be merge-mined as a child of LTC, and it is not an embedded
SPV coin today.**

DigiByte does **not** support AuxPoW (auxiliary proof-of-work) and has **no
AuxPoW chain ID**. Unlike Dogecoin (chain_id 98) or Namecoin (chain_id 1),
which are child chains that inherit security from a parent's hashrate, DigiByte
secures its own chain directly through a **MultiAlgo** consensus: five
independent proof-of-work algorithms — **Scrypt, SHA-256d, Qubit, Skein, and
Odocrypt** — each mined directly on the DGB main chain with its own independent
difficulty adjustment. Because DGB is a primary chain with no aux-chain role, it
is **not** a valid `--merged` target. The `--merged` flag is only for true
AuxPoW coins (DOGE, PEP, BELLS, LKY, JKC, SHIC).

In c2pool, DGB-Scrypt is therefore handled as its **own parent chain** — a
standalone DGB-Scrypt P2Pool node running its own sharechain (Scrypt-only in
V36; the other four DGB algos are out of scope for now). It is a **separate
binary, `c2pool-dgb`** (`src/c2pool/main_dgb.cpp`), released per-coin alongside
`c2pool-ltc`, and it runs daemonless:

```bash
./c2pool-dgb --run --coin-p2p-discover --stratum 0.0.0.0:9434 --http 127.0.0.1:8084 \
  --sharechain-addnode 92.53.224.27:5024
```

A public node runs this posture at `dgb.voidbind.com`. There is no LTC-side
path to mine DGB — `--net digibyte` on the LTC binary is that binary's legacy
chain selector, not the DGB pool. The full `c2pool-dgb` flag surface is in the
README's [per-binary launch reference](../README.md#c2pool-dgb--digibyte-scrypt).

---

## Payouts & funds

### Where does it mine to when using SPV? How do I access the funds?

**c2pool holds no wallet and never custodies coins.** The embedded SPV nodes
are header-only — they validate the chain but store no keys. Block rewards are
paid **directly in the block's coinbase** to an address **you** control in your
own wallet (Litecoin Core, Dogecoin Core, etc.). There is nothing to "withdraw"
from c2pool — the coins land in your address the moment a block matures.

You set your payout address as your **stratum username** (the P2Pool
convention):

```
LcYourLitecoinAddress.worker1
```

**You normally supply just one address.** c2pool **auto-derives** the payout
address for every merged chain from that single primary address — LTC, DOGE and
the other Scrypt aux chains all share the same secp256k1 keys, so the same
`hash160` is re-encoded into each chain's address format automatically. Give
your LTC address and your DOGE reward is paid to the matching DOGE address with
no extra configuration.

**This auto-conversion is conditional on your address type:**

| Primary address type | Merged payout auto-derived? |
|----------------------|-----------------------------|
| P2PKH  (`L...`, legacy)      | ✅ yes |
| P2SH   (`M...` / `3...`)     | ✅ yes, as P2SH — ⚠️ supply your DOGE address if segwit-wrapped |
| P2WPKH (`ltc1q...`, segwit)  | ✅ yes |
| P2WSH  (`ltc1q...`, 32-byte) | ❌ no: a share cannot carry it; give a DOGE address, else the work is redistributed |
| P2TR   (`ltc1p...`, taproot) | ❌ no: a share cannot carry it; give a DOGE address, else the work is redistributed |

A P2SH address is paid on the merged chains as the P2SH of the same hash.
That is right for a legacy P2SH (a multisig) but not for a segwit-wrapped
wallet address (P2SH-P2WPKH/P2WSH, e.g. `M...`): on DOGE (no segwit) such an
output becomes spendable by anyone once the redeem script is public. A P2SH
login without an explicit merged address is therefore warned ("P2SH address:
if segwit-wrapped, give a DOGE address" in the workers list): give your DOGE
address explicitly, `LTC_ADDRESS,DOGE_ADDRESS`. The 32-byte
witness programs (P2WSH/P2TR) can't be carried by a V36 share (a 20-byte
payout hash). Give a merged address with it (`LTC_ADDRESS,DOGE_ADDRESS`,
`LTC_ADDRESS/98:DOGE_ADDRESS`, or `mining.set_merged_addresses` after the
authorize, or before the first one on a new connection): the LTC payout is
then paid to that address's key (DOGE's, else the lowest configured chain's;
a P2PKH or P2SH address, not a bech32 one) and the merged chains to the
addresses you gave, with the node's normal donation, so you are paid on both
chains ("P2WSH/P2TR address → parent paid to the DOGE address's
key"). Without a merged address its payout is redistributed like an invalid
address's ("P2WSH/P2TR address → redistributed": by default 50% to the node
owner, 50% to the donation).

**To override or set addresses per chain explicitly**, use any of:

- **Slash + chain_id** (most explicit):
  `LTCADDR/98:DOGEADDR` — pays DOGE (chain_id 98) to `DOGEADDR`.
  Chain multiple: `LTCADDR/98:DOGEADDR/63:PEPADDR`.
- **Simple separator** (`,` `|` `;` or space): `LTCADDR,DOGEADDR` — first is
  the parent (LTC), second is the merged child.
- **Stratum method**: send `mining.set_merged_addresses`.

c2pool also **auto-corrects a swapped order** (if it detects the merged-chain
address first and the LTC address second) and, if you enter a DOGE address as
the primary, **reverse-derives** the LTC payout from the same key.

Worker names (`.worker1` or `_worker1`) are stripped from each address before
use.

With several merged chains configured, a second address two of them could
take (DOGE's `D...` is also a Bellscoin P2SH; P2SH `A...`/`9...` is shared by
DOGE, PEP and SHIC) or that none of them identifies is ignored, with a warning
in the node's log, and those chains pay your LTC address's key: name its chain
with the slash form (`LTCADDR/98:DOGEADDR`) to be paid there. An address with a
bad checksum is ignored the same way.

An empty username, an invalid address or another coin's address is not
refused. With a P2PKH/P2SH merged address in the login (or set with
`mining.set_merged_addresses`), the
LTC payout is that address's key, with the node's normal donation ("address
invalid → parent paid to the DOGE address's key"); without one its shares are
redistributed by the node's `--redistribute` mode (on LTC and on every merged
chain); the dashboard's workers list marks such logins "address invalid →
redistributed". The default mode, `split`, pays each such
share 50% to the node owner and 50% to the donation (the share pays the node
owner with donation 32768/65535); a node without a node-owner address uses
`pplns` (spread over the PPLNS window, as p2pool does).

### Which mode pays whom?

| Mode | CLI flag | Who gets paid |
|------|----------|---------------|
| **Integrated** (default) | *(none)* | All miners in the PPLNS window, by sharechain weight — paid to each miner's stratum-username address |
| **Solo** | `--solo` | Your connected miners, proportional to hashrate — paid to their addresses |
| **Custodial** | `--custodial --address ADDR` | **100% to the operator's `--address`**; miners are tracked off-chain via `/stratum_stats` |

In integrated and solo modes the miner's address appears **directly in the
coinbase** — the pool never holds the funds. Only `--custodial` routes
everything to the operator for off-chain accounting.

On DGB a coinbase carries at most 4000 PPLNS payout outputs (p2pool's
`[-4000:]` rule): the 4000 largest by amount are kept (on equal amounts the
larger script is kept; on V35, the larger address string). On V36 the donation
is a separate output besides them; V35 shares count the donation among the
4000 (at most 3999 payouts). The donation is the subsidy plus fees minus all
window payouts, taken before the cut; on V36 it is at least 1 satoshi (if it
would be 0, 1 satoshi moves from the largest payout). The payouts below the
cut are in no output.

`--solo` and `--custodial` are disabled in this release: c2pool-ltc refuses
to start in them (their blocks were invalid: the coinbase had no room for
the miners' extranonce). Use the integrated (default) mode.

---

## Dashboard & explorer

### How do I add the dashboard? The docs don't have the integration files anymore.

**The dashboard is built in — there is nothing to install.** Whenever c2pool
runs (integrated, solo, or custodial mode), it serves the web dashboard and
REST API automatically:

```
http://localhost:8080/
```

Just open that URL in a browser. Change the port with `--web-port PORT`
(`web_port:` in YAML). The dashboard files live in `web-static/` and are
fully user-customizable — edit the HTML/JS/CSS there to restyle it.

**Lite block explorer** — a separate bundled Python app for browsing recent
blocks, decoded coinbase scripts, and THE commitment proofs. c2pool-ltc serves
its API by default (`explorer: false` or `--no-explorer` turns it off; without
a YAML config, `web.explorer = false` in the TOML settings file), and
`start.sh` / `start.bat` start it on 127.0.0.1:9090 (`explorer_host:` in the
config names another address) unless it is off. On 127.0.0.1 the dashboard
shows its Explorer link to a visitor on the node's host only; `explorer_url`
sets a link for every visitor:

```yaml
# in your config
explorer_url: "http://localhost:9090"
```

```bash
python3 explorer/explorer.py \
  --ltc-c2pool http://127.0.0.1:8080/api/explorer \
  --host 127.0.0.1 --web-port 9090
```

It reads the node token from `~/.c2pool/web-admin.token`; for a node run with
`--data-dir DIR`, add `--c2pool-token-file DIR/web-admin.token`. Then browse
`http://localhost:9090/`.

The full REST API reference and the dashboard/explorer integration guide are in
[DASHBOARD_INTEGRATION.md](DASHBOARD_INTEGRATION.md) (the earlier gap tracked in
[#677](https://github.com/frstrtr/c2pool/issues/677) is closed — the file is in
the tree).

On the non-LTC binaries the dashboard is **off until bound**: `c2pool-btc`,
`c2pool-dgb`, `c2pool-bch` and `c2pool-bip110` take `--http [HOST:]PORT`, and
`c2pool-dash` serves on `--web-port` (default 8080; `0` disables). Those
binaries serve the dashboard from a `web-static` directory relative to the
working directory (DASH: `--dashboard-dir`), so start them from the directory
that holds `web-static`.

---

## Ports (defaults)

LTC binary (`c2pool-ltc` / `c2pool`):

| Port  | Purpose                          | Override         |
|-------|----------------------------------|------------------|
| 9326  | P2Pool sharechain (peer-to-peer) | `--p2pool-port`  |
| 9327  | Stratum mining                   | `-w PORT`        |
| 8080  | Web dashboard + REST API         | `--web-port`     |

On `--testnet`, P2P shifts to 19326 and stratum to 19327.

The other binaries have different sharechain ports (BTC 9333, DGB 5024, BCH
9349, DASH 8999, BIP-110 9337) and leave Stratum/dashboard off until bound —
see the README's [default ports by binary](../README.md#default-ports-by-binary).
