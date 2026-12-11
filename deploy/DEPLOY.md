# c2pool Deployment — Mining OS Integration

Integration templates for HiveOS, MinerStat, and RaveOS.

c2pool is a **pool node**, not a miner. Rigs mine on a c2pool node through its
Stratum port. A mining OS works with c2pool in two ways:

1. **Point the rigs at a node.** This is the usual setup. Each rig runs its
   normal Scrypt miner, and the pool address is the Stratum address of a
   c2pool node. See [Point rigs at a node](#point-rigs-at-a-node).
2. **Run the node on a rig.** The templates in this directory (`hiveos/`,
   `minerstat/`, `raveos/`) start `c2pool-ltc` as a custom miner. See
   [HiveOS](#hiveos), [MinerStat](#minerstat) and [RaveOS](#raveos).

A dedicated Linux host is the simpler place for a node: see
[Run your own node](../README.md#run-your-own-node-recommended) in the README.

## Prerequisites

On every machine running c2pool:
- The `c2pool-ltc` binary from the Linux release package
  (`c2pool-ltc-<version>-linux-x86_64.tar.gz`), or a build from source
  (`--target c2pool-ltc`). The Linux packages need glibc 2.38 or later
  (Ubuntu 24.04+, Debian 13+).
- **No litecoind and no dogecoind.** `c2pool-ltc` runs embedded Litecoin and
  Dogecoin nodes by default, and DOGE merged mining is on by default.
- An external coin daemon only for an extra merged chain (PEP, LKY or SHIC),
  see [Merged mining](#merged-mining-ltc--doge--more).

## Point rigs at a node

The pool address is the node's Stratum address: a public node such as
`stratum+tcp://ltc.voidbind.com:9327`, or your own node at
`stratum+tcp://NODE_IP:9327`.

On HiveOS, set these in the flight sheet of your Scrypt miner:

| Field | Value |
|-------|-------|
| Pool URL | the node's Stratum address, e.g. `stratum+tcp://ltc.voidbind.com:9327` |
| Wallet and worker template | `LTC_ADDRESS.worker`, e.g. `%WAL%.%WORKER_NAME%` with your LTC address as the wallet |
| Pass | `x` |

On MinerStat and RaveOS, use the same values: the node's host and Stratum
port, your LTC address with an optional `.worker` suffix, and the password
`x`.

Use a single-key LTC address: legacy (`L...`) or native segwit (`ltc1q...`).
DOGE is paid to the key behind that address, so no DOGE address is needed.
See [Stratum Miner Configuration](#stratum-miner-configuration).

## HiveOS

### Quick Setup

1. Package c2pool from the release tarball. Run this from the root of a c2pool
   checkout (for the `deploy/hiveos` scripts):
```bash
VERSION=0.2.12.19.1   # the newest release: https://github.com/frstrtr/c2pool/releases/latest
wget https://github.com/frstrtr/c2pool/releases/download/v${VERSION}/c2pool-ltc-${VERSION}-linux-x86_64.tar.gz
wget https://github.com/frstrtr/c2pool/releases/download/v${VERSION}/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
tar xzf c2pool-ltc-${VERSION}-linux-x86_64.tar.gz

# Package for HiveOS: the whole release directory (the binary loads lib/ from
# next to itself), with the binary named c2pool, which h-run.sh starts
mkdir -p /tmp/c2pool-pkg
cp -r c2pool-ltc-${VERSION}-linux-x86_64 /tmp/c2pool-pkg/c2pool
mv /tmp/c2pool-pkg/c2pool/c2pool-ltc /tmp/c2pool-pkg/c2pool/c2pool
cp deploy/hiveos/h-manifest.conf /tmp/c2pool-pkg/c2pool/
cp deploy/hiveos/h-run.sh /tmp/c2pool-pkg/c2pool/
cp deploy/hiveos/h-stats.sh /tmp/c2pool-pkg/c2pool/
cp deploy/hiveos/h-config.sh /tmp/c2pool-pkg/c2pool/
chmod +x /tmp/c2pool-pkg/c2pool/{h-run.sh,h-stats.sh,h-config.sh,c2pool}
cd /tmp/c2pool-pkg && tar czf c2pool-1.0.0.tar.gz c2pool/
```
   To verify the signature of `SHA256SUMS` too, see
   [Verify downloads](../README.md#verify-downloads).

2. Upload `c2pool-1.0.0.tar.gz` to a URL accessible from your HiveOS rigs.

3. Create a Flight Sheet:
   - **Miner**: Custom
   - **Installation URL**: `https://your-server/c2pool-1.0.0.tar.gz`
   - **Hash algorithm**: (leave blank)
   - **Wallet and worker template**: Your LTC address (e.g., `ltc1q...`)
   - **Pool URL**: the node's own Stratum address, `stratum+tcp://127.0.0.1:9327`
   - **Pass**: `x`
   - **Extra config arguments** (optional):
     ```
     --fee 1.0
     ```

### Flight Sheet Fields

`h-config.sh` turns the flight sheet into c2pool flags:

| Field | Passed to c2pool as | Example |
|-------|---------------------|---------|
| Wallet | `--address`: the node owner's LTC address (node fee, and work from logins with no usable address) | `ltc1qkek8r3uymzqyajzezqgl99d2f948st5v67a5h3` |
| Pool URL | `--coind-address HOST --coind-rpc-port PORT` (the script requires a value) | `stratum+tcp://127.0.0.1:9327` |
| Password | `--rpcuser` / `--rpcpassword`, from `user:password` | `x` |
| Extra config | Additional c2pool CLI flags | `--fee 1.0` |

With the embedded Litecoin node (the default), c2pool uses the Pool URL and
Password fields only for an optional block-submit fallback to a litecoind, and
only when the password has the form `user:password`. With the password `x`
they have no effect. To use that fallback, set the Pool URL to the litecoind
RPC address (e.g. `127.0.0.1:9332`) and the password to its `user:password`.
Found blocks always go out over the embedded node's peer-to-peer relay first.

### Merged Mining (LTC + DOGE + more)

DOGE is merged-mined by the embedded Dogecoin node with no flag and no
dogecoind. Each further chain needs its own daemon running externally; c2pool
connects to it over RPC (`createauxblock`/`submitauxblock`). Add to **Extra
config arguments**, per chain, one `--merged` spec and one
`--merged-payout-address` (an address of that chain for `createauxblock`;
the merged coinbase itself pays the miners):
```
--merged SYMBOL:CHAIN_ID:RPC_HOST:RPC_PORT:RPC_USER:RPC_PASS
--merged-payout-address SYMBOL:ADDRESS
```

Merged chains through an external daemon (not production-tested):

| Coin | chain_id | Example |
|------|----------|---------|
| PEP | 63 | `--merged PEP:63:127.0.0.1:29377:peprpc:peppass --merged-payout-address PEP:<PEP address>` |
| LKY | 8211 | `--merged LKY:8211:127.0.0.1:9916:lkyrpc:lkypass --merged-payout-address LKY:<LKY address>` |
| SHIC | 74 | `--merged SHIC:74:127.0.0.1:33863:shicrpc:shicpass --merged-payout-address SHIC:<SHIC address>` |

A chain reached over RPC without a valid `--merged-payout-address` is not
mined. Every chain c2pool knows, and its status (BELLS and JKC, segwit chains,
are not supported yet), is in the README's
[Merged mining](../README.md#merged-mining) section.

### Monitoring

HiveOS dashboard shows:
- Total hashrate (kH/s)
- Accepted/rejected shares
- Pool efficiency
- Per-worker hashrate breakdown

Stats are scraped from c2pool's REST API on port 8080.

## MinerStat

### Setup

1. In MinerStat dashboard, add a **Custom Miner**.
2. Upload the release directory of `c2pool-ltc`, with the binary renamed to
   `c2pool` (the name the launch script starts), as in the HiveOS packaging
   above.
3. Set the launch script to `deploy/minerstat/minerstat-config.sh`.
4. Configure pool settings:

| Field | Value |
|-------|-------|
| Pool Host | `127.0.0.1` |
| Pool Port | `9332` |
| Wallet | Your LTC address |
| Password | `user:password`, with a user that differs from the password |
| Algorithm | `scrypt` |
| Extra params | e.g. `--fee 1.0` (optional) |

`minerstat-config.sh` was written for a node attached to a litecoind: it
always passes Pool Host and Pool Port as `--coind-address` /
`--coind-rpc-port`, and the password as `--rpcuser` / `--rpcpassword`, so the
password must have the `user:password` form, with a user that differs from
the password. With the embedded Litecoin node
(the default) these values are used only for the optional block-submit
fallback described under [Flight Sheet Fields](#flight-sheet-fields). With no
litecoind at that address, that fallback fails and is logged; found blocks
still go out over the embedded node's relay.

## RaveOS

### Setup

1. Package c2pool for RaveOS, from the unpacked release directory (see the
   HiveOS packaging above) and the root of a c2pool checkout:
```bash
mkdir -p /tmp/c2pool-raveos/RAVINOS
# VERSION as in the HiveOS steps above
cp -r c2pool-ltc-${VERSION}-linux-x86_64/. /tmp/c2pool-raveos/
mv /tmp/c2pool-raveos/c2pool-ltc /tmp/c2pool-raveos/c2pool
cp deploy/raveos/manifest.json /tmp/c2pool-raveos/RAVINOS/
cp deploy/raveos/start.sh /tmp/c2pool-raveos/RAVINOS/
cp deploy/raveos/stats.sh /tmp/c2pool-raveos/RAVINOS/
chmod +x /tmp/c2pool-raveos/RAVINOS/{start.sh,stats.sh} /tmp/c2pool-raveos/c2pool
cd /tmp && zip -r c2pool-1.0.0.zip c2pool-raveos/
```

2. Upload to RaveOS Custom Miner Manager.
3. Configure pool settings as for MinerStat: Pool 1 host and port, Wallet 1
   (your LTC address), Password 1 in the `user:password` form. `start.sh`
   passes them on the same way as `minerstat-config.sh`.

## Stratum Miner Configuration

Miners (ASICs, GPU rigs) connect to c2pool's Stratum port:

```
stratum+tcp://C2POOL_HOST:9327
```

### Worker Name Formats

| Format | Example | Description |
|--------|---------|-------------|
| `LTC_ADDR` | `ltc1q...` | LTC payout; DOGE is paid to the same key |
| `LTC_ADDR.worker` | `ltc1q....rig1` | With worker name |
| `LTC_ADDR+N` | `ltc1q...+1` | Fixed difficulty N (internal units: `+1` sends the miner 65536) |

The password is `x`, or `d=N` for a start difficulty. Explicit merged-chain
addresses and the other login forms are described in the README:
[Who is paid on a merged chain](../README.md#who-is-paid-on-a-merged-chain-c2pool-ltc-sharechain-mode)
and [Stratum difficulty](../README.md#stratum-difficulty-n-dn-miningsuggest_difficulty).

### Ports

| Port | Protocol | Purpose |
|------|----------|---------|
| 9327 | Stratum (TCP) | Miner connections |
| 8080 | HTTP (REST) | Dashboard + API |
| 9326 | P2P (TCP) | Sharechain network |
