# c2pool: decentralized mining pool (P2Pool in C++)

[![CI](https://github.com/frstrtr/c2pool/actions/workflows/build.yml/badge.svg)](https://github.com/frstrtr/c2pool/actions/workflows/build.yml)
[![Claude for Open Source](https://img.shields.io/badge/Claude%20for%20Open%20Source-supported-D97757?logo=claude&logoColor=white)](https://claude.com/contact-sales/claude-for-oss)
[![c2pool Dash pool: live hashrate on MiningBoard](https://miningboard.com/widget/pools/dash.voidbind.com.svg?coin=DASH)](https://miningboard.com/pools/dash.voidbind.com)

Mine Dash or Litecoin + Dogecoin with no pool operator holding your coins.
Every block pays miners directly in the coinbase. No account, no sign-up, no
coin daemon needed.

Current release: [v0.2.12.20](https://github.com/frstrtr/c2pool/releases/tag/v0.2.12.20) (2026-12-12).
Checked against c2pool v0.2.12.20 (2026-12-12).
Downloads: [GitHub Releases](https://github.com/frstrtr/c2pool/releases). History: [CHANGELOG.md](CHANGELOG.md#release-summaries).

## Running on mainnet

| Coin | Node | Credentials on the server | Example |
|---|---|---|---|
| Litecoin + Dogecoin (merged) | `c2pool-ltc` runs embedded Litecoin and Dogecoin nodes: no litecoind, no dogecoind. Share chain: LTC, share version 3601. | No coin daemon, so no daemon RPC password. | Twin block LTC [#3223422](https://blockchair.com/litecoin/block/3223422) + DOGE [#6482529](https://blockchair.com/dogecoin/block/6482529) (2026-12-03); [Credits](#credits) |
| Dash | `c2pool-dash --run` runs an embedded Dash node: no dashd on the serve path. | No RPC credentials, no wallet access, no daemon admin access ([Daemonless Dash](#daemonless-dash)). | Blocks [#2579253](https://blockchair.com/dash/block/2579253) and [#2579254](https://blockchair.com/dash/block/2579254) (2026-11-27), built with no Dash Core node on the serve path |
| Dash, signed transactions | A running node can carry an already-signed transaction in its template. The node holds no keys; transactions are signed on an offline machine (`c2wallet-qt-signer`, [details](#runtime-transaction-injection-and-the-offline-signer)). | Control token on loopback only. | Block [#2577188](https://blockchair.com/dash/block/2577188) carries a zero-fee transaction with 242 inputs signed this way |
| Bitcoin, DigiByte, Bitcoin Cash | Public nodes run with no coin daemon on the serve path (btc, dgb and bch.voidbind.com). Running; less tested than LTC and Dash. | No coin daemon. | [Supported chains](#supported-chains) |
| BIP-110 (Knots BLAKE2b fork) | Embedded node, experimental (bip110.voidbind.com). | No coin daemon. | [Daemonless BIP-110](#daemonless-bip-110) |

Monero is not on mainnet as a pool: its node runs mainnet only in
`--follow-only` mode ([Supported chains](#supported-chains)).

## Quick start

### Mine now (no install)

Point your miner at a public c2pool node. The username is your payout
address. The password is `x`.

| Coin | Stratum URL | Share chain | Username |
|---|---|---|---|
| Dash (X11) | `stratum+tcp://dash.voidbind.com:7913` | c2pool Dash share chain | `DASH_ADDRESS.worker` |
| Dash (X11) | `stratum+tcp://dash.voidbind.com:7903` | p2pool-dash compatible share chain | `DASH_ADDRESS.worker` |
| Litecoin + Dogecoin (Scrypt) | `stratum+tcp://ltc.voidbind.com:9327` | LTC share chain, DOGE merged | `LTC_ADDRESS.worker` |

- **TLS:** each of these ports has a TLS twin at port + 10000:
  `stratum+ssl://dash.voidbind.com:17913`,
  `stratum+ssl://dash.voidbind.com:17903` and
  `stratum+ssl://ltc.voidbind.com:19327`.
- **Asia server:** the same pools also run at
  `stratum+tcp://sg.dash.voidbind.com:7913`,
  `stratum+tcp://sg.dash.voidbind.com:7903` and
  `stratum+tcp://sg.ltc.voidbind.com:9327`. It is a second server of the
  same pool: the same share chain and the same payouts. TLS there:
  `stratum+ssl://sg.dash.voidbind.com:17913`,
  `stratum+ssl://sg.dash.voidbind.com:17903` and
  `stratum+ssl://sg.ltc.voidbind.com:19327`.
- **Fee:** 0.5%. Shares mined on these nodes carry a 0.5% author donation
  (`--give-author 0.5`, the program's default). There is no node fee.
  bip110.voidbind.com does the same. The nodes btc, bch and dgb.voidbind.com
  take a 0.5% node fee and no author donation.
- **Dash address:** use a standard Dash address (it starts with `X`). The
  node pays only that address type.
- **Litecoin address:** use a single-key address: legacy (`L...`) or native
  segwit (`ltc1q...`). Dogecoin is paid to the key behind that address, so
  you need no DOGE address. The same private key spends the DOGE. Details:
  [Who is paid on a merged chain](#who-is-paid-on-a-merged-chain-c2pool-ltc-sharechain-mode).
- **Worker name:** the `.worker` part is optional. It names the rig.
- **Difficulty:** there are no separate difficulty ports. Each connection
  gets its own difficulty (vardiff, between a floor and a ceiling). To pick a
  start difficulty, set the password to `d=N` or send
  `mining.suggest_difficulty`. See
  [Stratum difficulty](#stratum-difficulty-n-dn-miningsuggest_difficulty).
- **Stats:** <https://dash.voidbind.com> and <https://ltc.voidbind.com>. The
  stats pages are https only. The stratum ports serve no web pages.
- **Help:** [Telegram](https://t.me/c2pooldev) or
  [Discord](https://discord.gg/yb6ujsPRsv).

### Run your own node (recommended)

A node of your own is the decentralized way to mine: your rigs depend on no
one else's server, and you set the fee.

1. Download the package for your coin and `SHA256SUMS` from the
   [latest release](https://github.com/frstrtr/c2pool/releases/latest), and
   [verify them](#verify-downloads). Linux packages need Ubuntu 24.04+ or
   Debian 13+ (glibc 2.38 or later). For macOS and Windows packages, see
   [Download](#download).
2. Unpack the package and start the node. The commands below are for Linux.

**Dash.** This command joins the c2pool Dash share chain, the one behind
port 7913 above:

```bash
tar xzf c2pool-dash-*-linux-x86_64.tar.gz
cd c2pool-dash-*-linux-x86_64/
./c2pool-dash --run \
  --network-id 82488c0699193a07 --prefix 9ec80c40b2250cb4 \
  --addnode dash.voidbind.com:8996 --addnode 109.123.238.32:8996 \
  --listen 8996 --stratum 7913 \
  --node-owner-address YOUR_DASH_ADDRESS
```

- `--run` starts the node. Without `--coin-rpc` it needs no dashd: it syncs
  the Dash chain over the Dash peer-to-peer network itself.
- `--network-id` and `--prefix` select the c2pool Dash share chain.
- `--addnode` names the first share-chain peers. Dash has no built-in
  share-chain seed list, so keep these flags.
- `--listen 8996` is the share-chain port (default 8999). `--stratum 7913`
  opens stratum for your miners; stratum is off unless you set it. The
  dashboard is on port 8080 (`--web-port`).
- `--node-owner-address` is your own Dash address (`X...`). It receives the
  node fee (`--fee`). By default it also receives half of the payout of work
  whose login has no usable address (`--redistribute split`).

To join the p2pool-dash compatible share chain (port 7903 above) instead,
leave out `--network-id`, `--prefix` and `--listen`, and use
`--addnode dash.voidbind.com:8999 --addnode 109.123.238.32:8999 --stratum 7903`.

**Litecoin + Dogecoin.**

```bash
tar xzf c2pool-ltc-*-linux-x86_64.tar.gz
cd c2pool-ltc-*-linux-x86_64/
./c2pool-ltc
```

With no flags the node:

- runs embedded Litecoin and Dogecoin nodes, so it needs no litecoind and no
  dogecoind;
- finds the LTC share chain through its built-in list of bootstrap nodes;
- opens stratum on port 9327 once share-chain peers have sent it shares. The
  share chain uses port 9326 and the dashboard port 8080.

`--node-owner-address YOUR_LTC_ADDRESS` works as on Dash.

**Fees on your node.** The node fee is `--fee PERCENT` (default 0). The dev
donation to the c2pool developers is `--give-author PERCENT` (default 0.5).

**Point your miners** at `stratum+tcp://YOUR_NODE_IP:7913` (Dash) or
`stratum+tcp://YOUR_NODE_IP:9327` (Litecoin), with the same username and
password as above. Open the stratum port to your miners. Open the share-chain
port (8996 for Dash with the command above, 9326 for Litecoin) so that other
nodes can reach yours.

Every flag: [Per-binary launch reference](#per-binary-launch-reference). For
Litecoin, also [Operating modes](#operating-modes) and
[Configuration reference](#configuration-reference-ltc-binary).

### c2pool and a hosted pool

| | c2pool | Hosted (custodial) pool |
|---|---|---|
| Who holds the mined coins | Nobody. Each block pays the miners in its coinbase. | The pool, until it pays you out. |
| Sign-up | None. Your payout address is your username. | Depends on the pool. |
| Fee | Set by each node operator. 0% on the Dash and Litecoin nodes in [Mine now](#mine-now-no-install). | Set by the pool operator. |
| Who runs it | Anyone can run a node. The nodes of a share chain work as one pool. | One operator. |

### p2pool (Python) and c2pool (C++)

| | p2pool (Python) | c2pool (C++) |
|---|---|---|
| Updates | The Python implementations (p2pool-dash, p2pool-merged-v36) are no longer updated. | Releases on the v0.2.x line. |
| Coin daemon | Older P2Pool forks need RPC credentials to a local coin daemon (for Dash, Dash Core). | Embedded nodes for LTC, DOGE, Dash, BTC, DGB, BCH and BIP-110; a coin daemon is optional. |
| LTC share chain | Not on it since 2026-11-13 00:00:00 UTC (share version 3601). | On it from v0.2.12.1. |
| LTC share format | V36 is the last one shared with c2pool. | V36 now; v37 is C++ only, at design and prototype stage. |
| Default author donation | 1% in p2pool and p2pool-dash; 0% in p2pool-merged-v36 | 0.5% (`--give-author`); 0.1% on BTC, BCH and DGB while they mint V35 shares |
| Web API on the stratum port | Served on the worker port. | Off by default; `--stratum-http` turns it on. |

### Security

- To report a vulnerability, encrypt it to the release key and send it by direct message to the bot https://t.me/c2pool_dev_bot; [SECURITY.md](SECURITY.md) has the steps. Please don't open a public issue.
- Release checksums are signed (`SHA256SUMS.asc`), key
  `99556F8DE6AD66057A1A10EC50AB1379285EFE76` ([Verify downloads](#verify-downloads)).
- Minimum test counts per CI lane: [test-floors.json](test-floors.json), enforced by
  [scripts/ci/test_floor_guard.sh](scripts/ci/test_floor_guard.sh). A lane that runs no tests fails.
- Required checks before a merge to `master`: [CI / repo state](#ci--repo-state).

---

## About c2pool

C++ reimplementation of [forrestv/p2pool](https://github.com/p2pool/p2pool) targeting the **V36 share format**, with **per-coin binaries** for six parent chains and their merged-mining children. Two of them are in production use:

- **Litecoin**, with **DOGE** merged mining in production on the V36 share chain (embedded DOGE node). More Scrypt AuxPoW chains (PEP, LKY, SHIC, BELLS, JKC) can be added through external daemons. They are not production-tested, and segwit aux chains (BELLS, JKC) are not supported yet.
- **Dash**, with a daemonless embedded node in production. It needs no dashd and is ready for Dash Core 24 (v24). It covers compact blocks (BIP 152), superblock governance and the full UTXO set from a pinned snapshot.

The other parent chains are **Bitcoin** (+ Namecoin), **DigiByte** (Scrypt), **Bitcoin Cash**, and **BIP-110** (the Bitcoin Knots BLAKE2b minority hard fork; embedded daemonless, experimental). See [Supported chains](#supported-chains) for the full matrix and status.

Bitcoin wiki: <https://en.bitcoin.it/wiki/P2Pool>

Original forum thread: <https://bitcointalk.org/index.php?topic=18313>

c2pool announcement thread on Bitcointalk: <https://bitcointalk.org/index.php?topic=5601060.0>

The Python p2pool implementations ([p2pool-dash](https://github.com/frstrtr/p2pool-dash), [p2pool-merged-v36](https://github.com/frstrtr/p2pool-merged-v36)) are no longer maintained. All updates, including security fixes and Dash Core 24 support, ship only in c2pool.

## Supported chains

c2pool builds one binary per **parent chain** (`c2pool-<coin>`). Several parents also merge-mine **AuxPoW child chains** in the same coinbase.

| Parent chain | Algorithm | Merged-mining children | Status |
|---|---|---|---|
| **Litecoin** (LTC) | Scrypt | DOGE (embedded); PEP, LKY, SHIC via external daemons (untested); BELLS, JKC not yet (segwit) | **Production** (V36; live LTC+DOGE blocks) — `c2pool-ltc` |
| **Dash** (DASH) | X11 | — | **Production**, daemonless (`c2pool-dash --run`; dash.voidbind.com): v24-ready, compact blocks, superblock governance, full UTXO set; dashd-attached posture via `--coin-rpc` still supported |
| **Bitcoin** (BTC) | SHA256d | Namecoin (NMC) | Live, daemonless (`c2pool-btc --coin-p2p-discover`; btc.voidbind.com); NMC embedded merged mining in development |
| **DigiByte** (DGB) | Scrypt¹ | DOGE (embedded, `-DAUX_DOGE`) | Live, daemonless (`c2pool-dgb --run --coin-p2p-discover`; dgb.voidbind.com) — mainnet only, no testnet mode |
| **Bitcoin Cash** (BCH) | SHA256d | — | Live, daemonless (`c2pool-bch --pool`; bch.voidbind.com) |
| **BIP-110** (Knots BLAKE2b fork) | BLAKE2b² (SHA256d until height 961640) | — | **Experimental** (new fork; daemonless embedded; live on bip110.voidbind.com) — `c2pool-bip110 --run` |
| **Monero** (XMR) | RandomX | none | **Experimental** (v37 lane, Path B payouts; `c2pool-v37-xmr`, can run daemonless; not built by the release workflow): regtest, stagenet and testnet run a pool; mainnet runs only `--follow-only` and needs `--i-understand-mainnet` even for that; see [docs/xmr-lane](docs/xmr-lane/README.md) |

"Live" means a public voidbind node runs that per-coin binary with no coin
daemon on the serve path. It is not a production-maturity claim: only the LTC
and Dash lines are in production use (LTC with the V35→V36 crossing-soak record,
Dash as a daemonless node finding mainnet blocks). Each binary's real flag surface is
in [Per-binary launch reference](#per-binary-launch-reference).

¹ DigiByte is a MultiAlgo chain; c2pool runs its **Scrypt** algorithm as a standalone parent — it is **not** an AuxPoW child of Litecoin.

² BIP-110 is a minority Bitcoin hard fork (Bitcoin Knots): its proof-of-work switches SHA256d→BLAKE2b at block height 961640 with a one-off difficulty reset, and it uses a reduced block weight of 800000 WU (RDTS). It shares Bitcoin mainnet's network magic and port until the fork; fork peers advertise `NODE_BLAKE2B` (service bit 28).

---

## Tested platforms

| OS | Version | Compiler | Boost | Arch | Status |
|----|---------|----------|-------|------|--------|
| Ubuntu | 24.04.4 LTS | GCC 13.3 | 1.90 (Conan) | x86_64 | Working |
| macOS | 26.6 (Tahoe) | Apple Clang 21.0 | 1.90 (Conan) | arm64; x86_64 cross-compiled, run under Rosetta 2 | Working |
| Windows | 11 (26100) | MSVC 2022 | 1.90 (Conan) | x86_64 | Working |

---

## Download

Pre-built binaries are available on the [Releases page](https://github.com/frstrtr/c2pool/releases). The current release line is **v0.2.x** (V36). Packages are built **per parent chain** and named `c2pool-<coin>-<version>-<platform>` (`ltc`, `btc`, `dgb`, `dash`, `bch`, `bip110` — the coin matrix in `.github/workflows/release.yml`).

| Platform | Package | Notes |
|----------|---------|-------|
| Linux x86_64 | `.tar.gz` | Extract and run `./c2pool-<coin>` (or `./start.sh`); requires glibc 2.38 and libstdc++ from GCC 13 or later (Ubuntu 24.04+, Debian 13+). The packages do not start on older distributions (Ubuntu 22.04, Debian 11/12); build from source there (see doc/build-unix.md; tested on Ubuntu 24.04). |
| macOS (universal) | `.dmg` or `.zip` | One universal binary for Apple Silicon and Intel Macs; requires macOS 26.0 or later; no Homebrew needed |
| Windows x86_64 | `.zip` or `setup.exe` | Windows 10 or later. From v0.2.12.22 on, both bring the Microsoft Visual C++ runtime files the programs need; `setup.exe` also installs the runtime itself and adds firewall rules. The packages up to v0.2.12.21 do not bring them: install the [Visual C++ Redistributable (x64)](https://aka.ms/vs/17/release/vc_redist.x64.exe) first. |

macOS packages are built on an Apple Silicon build host. The arm64 slice is a
native build; the x86_64 slice is cross-compiled there and started under
Rosetta 2 before the package is published. Both slices link the same pinned
libraries, statically. Intel Macs remain a supported target through the
x86_64 slice. Details: [docs/ci-macos.md](docs/ci-macos.md).

### Verify downloads

Each release includes a `SHA256SUMS` file, and recent releases also include a
detached signature `SHA256SUMS.asc` (from v0.2.7; added to v0.2.8 on 2026-10-03).
Check the signature with the release key,
[docs/keys/release-key-99556F8D.asc](docs/keys/release-key-99556F8D.asc)
(fingerprint `99556F8DE6AD66057A1A10EC50AB1379285EFE76`):

```bash
curl -fsSLO https://raw.githubusercontent.com/frstrtr/c2pool/master/docs/keys/release-key-99556F8D.asc
gpg --import release-key-99556F8D.asc
gpg --fingerprint 99556F8DE6AD66057A1A10EC50AB1379285EFE76
gpg --verify SHA256SUMS.asc SHA256SUMS
```

The fingerprint gpg prints must match the one above, and `gpg --verify` must
say `Good signature`. gpg may add that the key is not certified with a trusted
signature; that is expected for a key you have not signed yourself.

Then verify the files:

```bash
# Linux / macOS
sha256sum -c --ignore-missing SHA256SUMS

# Windows (PowerShell)
Get-FileHash c2pool-*-setup.exe -Algorithm SHA256
# Compare with the hash in SHA256SUMS
```

#### Check an installed or unpacked binary

Releases that include `SHA256SUMS-CONTENTS` list the SHA256 of every file
inside every package (the binary, its libraries, `start.sh` or `start.bat`,
`web-static/`, `config/`, `explorer/`), one line per file:

```
<sha256>  <package>/<path>
```

`<package>` is the package file name as in `SHA256SUMS`. `<path>` is the path
inside the `.tar.gz` or `.zip` (top-level directory included), or from the
root of the `.dmg` volume. The Windows installer (`setup.exe`) is listed in
`SHA256SUMS` only: the release build packs it from the same files as the
portable `.zip` of the same coin, so look a file it installed up under that
`.zip`'s lines. The one file that is not there is `vc_redist.x64.exe`,
Microsoft's installer of the VC++ runtime, which `setup.exe` runs and removes.
The file carries its own detached signature, `SHA256SUMS-CONTENTS.asc`.
Check it first, with the key imported above:

```bash
gpg --verify SHA256SUMS-CONTENTS.asc SHA256SUMS-CONTENTS
```

Then hash the installed file and look the hash up. A match prints the line
with the package and path the file came from; no output means the file is
not in the release.

```bash
# Linux (example path; set f to your binary)
f=./c2pool-dash-0.2.12.20-linux-x86_64/c2pool-dash
grep "^$(sha256sum "$f" | cut -d' ' -f1)  " SHA256SUMS-CONTENTS

# macOS (example path; set f to your binary)
f=/Volumes/c2pool-dash-0.2.12.20/c2pool-dash
grep "^$(shasum -a 256 "$f" | cut -d' ' -f1)  " SHA256SUMS-CONTENTS
```

```powershell
# Windows (PowerShell; setup.exe installs to C:\Program Files\c2pool-<coin>)
$h = (Get-FileHash "C:\Program Files\c2pool-dash\c2pool-dash.exe" -Algorithm SHA256).Hash.ToLower()
Select-String -Path SHA256SUMS-CONTENTS -Pattern "^$h  "
```

To check every file of an unpacked `.tar.gz` or `.zip` at once, run this in
the directory you unpacked it in (on macOS use `shasum -a 256 -c`):

```bash
p=c2pool-dash-0.2.12.20-linux-x86_64.tar.gz
grep -F "  $p/" SHA256SUMS-CONTENTS | sed "s|  $p/|  |" | sha256sum -c
```

On Windows, `gpg` comes with [Gpg4win](https://www.gpg4win.org). In
PowerShell, fetch and import the release key with
`curl.exe -fsSLO https://raw.githubusercontent.com/frstrtr/c2pool/master/docs/keys/release-key-99556F8D.asc`
and `gpg --import release-key-99556F8D.asc`, then run the same
`gpg --fingerprint` and `gpg --verify` commands.

### Reproducible builds

All release binaries are built from the tagged git commit. To verify a binary matches the source:

1. Check the git tag: `git log <tag> --oneline -1`, where `<tag>` is `v` followed by the version in the package name
2. Build from that tag following the platform-specific guide
3. Compare the SHA256 of your binary with the release `SHA256SUMS`

> Exact binary reproducibility depends on compiler version and build environment.
> The `SHA256SUMS` file in each release documents the official build output.

---

## Build from source

**Linux (Ubuntu 24.04)**
```bash
sudo apt-get update
sudo apt-get install -y g++ cmake make git libleveldb-dev libsecp256k1-dev python3-pip
pip install "conan>=2.0,<3.0" --break-system-packages
export PATH="$PATH:$HOME/.local/bin"   # so `conan` is on PATH (add to ~/.bashrc to persist)
conan profile detect --force

git clone https://github.com/frstrtr/c2pool.git
cd c2pool && git checkout v0.2.12.20     # or the newest tag on the Releases page; omit to build master
mkdir build && cd build
conan install .. --build=missing --output-folder=. --settings=build_type=Release
cmake .. -DCMAKE_TOOLCHAIN_FILE=conan_toolchain.cmake -DCMAKE_BUILD_TYPE=Release
cmake --build . --target c2pool-ltc -j$(nproc)
./src/c2pool/c2pool-ltc
```

This builds the LTC node (`c2pool-ltc`). Every coin has its own target
(`c2pool-dash`, `c2pool-btc`, … — see [Build targets](#build-targets)), and the
release packages ship one binary per coin (`c2pool-<coin>-VERSION-…`). The
target `c2pool` is a dev alias of the LTC node. **For Dash, build with BLS** —
see [Dash: build with BLS](#dash-build-with-bls) below; the plain
`--target c2pool-dash` build is BLS-dark. For a production node, prefer the
signed binaries from
[Releases](https://github.com/frstrtr/c2pool/releases) (see
[Verify downloads](#verify-downloads)), or build **Release** as above: a Debug
build (`build_type=Debug` + `--preset conan-debug`) is several times larger
and slower and is meant for development only.

**libsecp256k1 version.** The release packages link libsecp256k1 **v0.8.0**
(bitcoin-core/secp256k1, commit `6e2c8bc4`, recovery module on) on Linux,
macOS and Windows, built from source by `scripts/ci/build_linux_secp256k1.sh`,
`scripts/ci/build_macos_deps.sh` and the Windows release job. A source build
needs 0.2.0 or newer with the schnorrsig, extrakeys and recovery modules, so
Ubuntu 24.04's `libsecp256k1-dev` (0.2.0) above is enough. Upstream leaves the
recovery module off, so a library built from source needs
`-DSECP256K1_ENABLE_MODULE_RECOVERY=ON`. To link the same library
as the release packages, build v0.8.0 with the steps in
[build libsecp256k1 from source](doc/build-unix.md#ubuntu-2204-build-libsecp256k1-from-source)
and point CMake at it.

**Linux (Ubuntu 22.04)** — the 24.04 steps above apply, except libsecp256k1:
Ubuntu 22.04's `libsecp256k1-dev` (0.1) is too old. Build libsecp256k1 v0.8.0
from source first, with the recovery module on, and point CMake at it:
[Ubuntu 22.04: build libsecp256k1 from source](doc/build-unix.md#ubuntu-2204-build-libsecp256k1-from-source).
The release Linux packages need glibc 2.38 or newer, so they do not run on 22.04.

**Linux (Ubuntu 26.04 LTS)** — *theoretical: CI builds on 24.04, so the 26.04 path below is documented from known toolchain deltas, not yet exercised in the CI matrix. Report any gotcha via an issue.*

The 24.04 steps above apply unchanged; the build is Conan-managed, so it is largely toolchain-version agnostic. Expect only these deltas on 26.04:
- **Newer default compiler.** 26.04 LTS ships a newer default GCC (15.x) / libstdc++. No action needed — `conan profile detect --force` picks up the system toolchain, and `conan install --build=missing` builds the C++ dependencies (Boost 1.90, etc.) against it. If the newer compiler turns a dependency warning into an error, `--build=missing` already rebuilds that dependency from source with your toolchain.
- **Externally-managed pip (PEP 668).** As on 24.04, install Conan with `pip install "conan>=2.0,<3.0" --break-system-packages`, or prefer an isolated `pipx install "conan>=2.0,<3.0"` (`sudo apt-get install -y pipx`) so the tool does not touch the system Python. (Conan is c2pool's **C++** dependency manager — a pip-distributed tool — and is unrelated to any Python component of a pool.)
- **apt package names are unchanged**: `g++ cmake make libleveldb-dev libsecp256k1-dev python3-pip`.

Everything else — `conan install` → `cmake` (Release toolchain) → `cmake --build` — is identical to 24.04.

**macOS (Intel & Apple Silicon)**
```bash
xcode-select --install
brew install cmake boost leveldb secp256k1 nlohmann-json yaml-cpp

git clone https://github.com/frstrtr/c2pool.git
cd c2pool && mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
cmake --build . --target c2pool-ltc -j$(sysctl -n hw.ncpu)
./src/c2pool/c2pool-ltc
```

**Windows (setup.exe or build from source)**

Download `c2pool-ltc-VERSION-windows-x86_64-setup.exe` from [Releases](https://github.com/frstrtr/c2pool/releases) and run the installer. Or build from source — see [doc/build-windows.md](doc/build-windows.md).

That's it. No litecoind, no dogecoind, no config file. The node starts in
**integrated P2P pool mode** with embedded LTC and DOGE template nodes, connects
to p2pool sharechain peers via hardcoded bootstrap hosts, and waits for
shares before opening stratum to miners.

Miners connect to stratum and set their LTC payout address as the username
(p2pool convention). No `--address` flag needed.

### Dash: build with BLS

`c2pool-dash` verifies Dash quorum commitments, ChainLocks, InstantSend locks
and governance votes with **dashbls** — the BLS12-381 library dashd itself
links. It is not on ConanCenter, so it is built once from dash's own
`src/dashbls` subtree by `scripts/build_dashbls.sh`. Continue from the Linux
build above (still inside `build/`):

```bash
sudo apt-get install -y autoconf automake libtool libgmp-dev
../scripts/build_dashbls.sh "$HOME/.c2pool-deps/dashbls"
cmake .. -DCMAKE_TOOLCHAIN_FILE=conan_toolchain.cmake -DCMAKE_BUILD_TYPE=Release \
  -DC2POOL_DASH_BLS=ON -DDASHBLS_ROOT="$HOME/.c2pool-deps/dashbls"
cmake --build . --target c2pool-dash -j$(nproc)
./src/c2pool/c2pool-dash --version   # the last line must end in: bls=dashbls
```

Check the last line of `--version`:

| `--version` ends in | Meaning |
|---|---|
| `bls=dashbls` | BLS verification armed. This is what the release packages ship. |
| `bls=stub` | Built with `-DC2POOL_DASH_ALLOW_NO_BLS=ON` (see below). Quorum/ChainLock/InstantSend/governance verification is inert, and the daemonless posture (a bare `c2pool-dash --run`) **refuses to start** with `[BLS-STUB] refusing to start` (exit 2). Only a dashd-attached node (`--coin-rpc`) runs on a stub build. `--allow-stub-bls` overrides the refusal for testing only — never in production. |

**dashbls is found automatically** on a fresh configure (one that does not pass
`-DC2POOL_DASH_BLS` at all) when it is installed under `$DASHBLS_ROOT`,
`$HOME/.c2pool-deps/dashbls` (where the command above puts it), `/usr/local`
or `/opt/dashbls`; configure then prints `dashbls auto-detected at <prefix>`.
**Without dashbls the `c2pool-dash` target fails to build** with a message that
says how to fix it; every other binary builds as usual. A stub build is only
for a node attached to its own dashd, or for CI: configure with
`-DC2POOL_DASH_ALLOW_NO_BLS=ON`.

`-DC2POOL_DASH_BLS=ON` with the library missing is a configure-time error, not
a silent fallback. The script builds the `src/dashbls` subtree of the dash
release tag pinned in it (`DASH_REF`, currently `v23.1.7`) — dashd's own BLS
code, not the standalone bls-signatures repo. It clones into
`/tmp/dashbls-build`, so `git` and network access are needed. On macOS install the same tools with
`brew install autoconf automake libtool gmp`.

Full step-by-step guides: [Linux](doc/build-unix.md) | [macOS](doc/build-macos.md) | [Windows](doc/build-windows.md)

Common operator questions (merged coins, payouts, dashboard): [docs/FAQ.md](docs/FAQ.md)

---

## Dashboard

![DASH pool dashboard, 2026-12-14](doc/images/dashboard-dash-20261214.png)

DASH node dashboard, 2026-12-14: pool-wide 51.84 TH/s and 1-day pool luck 221% (95% interval 140–331%, 23 blocks); the chart notes that blocks came faster than the reported hashrate predicts.

## Daemonless Dash

Security model: no RPC and no local credentials. Older P2Pool forks need RPC
credentials to a local Dash Core daemon. c2pool speaks the Dash P2P wire protocol
itself, so it needs no RPC credentials, no local wallet access and no
administrative access to a daemon.

c2pool-dash builds valid Dash mainnet blocks from embedded coin-state. The
deterministic masternode list, LLMQ quorums, ChainLocks and the DIP-4 coinbase
are reconstructed inside c2pool. No Dash Core node is required on the serve path.
Dash Core 24 (hard fork) is supported from v0.2.11.1: the v24 rules are built
into the node, so a daemon-less pool has no dashd to upgrade. A node that runs
with `--coin-rpc` must be on v0.2.12.18 or later before v24 activates, and its
dashd should run Dash Core 24.0.6: Dash Core asks miners, masternodes and nodes
that follow governance to upgrade to 24.0.6 before v24 activates. v24 locked in
at block 2,584,512 and activates at block 2,588,544. c2pool is compatible with
Dash Core 24.0.6 peers.
Blocks built this way have been accepted on Dash mainnet, including the pool
development-fee split. A bare `c2pool-dash --run` is daemonless: with no
`--coin-rpc` given, every embedded serving lever defaults ON
(`src/c2pool/main_dash.cpp` banner, "ALL embedded serving levers default ON
when NO dashd arm is given"; resolver in
`src/impl/dash/coin/good_citizen_defaults.hpp`). The public node
`dash.voidbind.com` runs this posture with no dashd on the host. A node started
with `--coin-rpc H:P` keeps dashd as the reward-safe fallback arm — the
operator's private deployment still runs dashd-attached — so both postures are
supported by the same binary. The remaining work is retiring the `--coin-rpc`
fallback entirely. See
[Per-binary launch reference](#per-binary-launch-reference) for the flags.

**DASH v36 network (code merged 2026-10-03, no public seed nodes yet).**
`c2pool-dash --net dash-v36` joins a separate DASH sharechain that uses the V36
share format. It has its own identity (network id `ac2785363c0180b8`, protocol
3601), so it never mixes with the v16 `p2pool-dash` sharechain, and its own P2P
port **8998**. The v16 network keeps 8999 and is unchanged. What the v36 network
adds:
- v36 shares commit the template's transactions, and the node that finds a block
  assembles the full block (PR #1856);
- cheap pre-checks before X11, plus size and count caps on incoming shares
  (PR #1850);
- a graded misbehaviour score and ban for sharechain peers (PR #1858);
- built-in seed support on port 8998 (PR #1859).
The public v36 network has no deployed seed nodes yet; until it does, start
with `--addnode` to a known v36 peer.

## Governance

Daemonless-Dash finalization has not been funded by Dash on-chain governance yet.

- **c2pool-daemonless-dash** (current, submitted 2026-11-23): 50 DASH at each of six
  superblocks, December 2026 to May 2027 (window 2026-11-22 to 2027-06-03), to
  XdgF55wEHBRWwbuBniNYH4GvvaoYMgL84u. Each superblock is decided separately.
  DashCentral: https://www.dashcentral.org/p/c2pool-daemonless-dash;
  governance object fef748433af0d10120a4033f1e8edf2146b95d19d97fa63d47a71f556349342d;
  collateral 41b080a7d6ae9ee1c37a7d31ccc3d99a984b663c630f0afcc3a9079b22da415e (zero fee,
  242 inputs), mined in block 2577188 by this pool through runtime transaction
  injection (below). Check the tally on any Dash Core node with
  `dash-cli gobject get fef748433af0d10120a4033f1e8edf2146b95d19d97fa63d47a71f556349342d`.
- **c2pool-daemonless-delivered** (252 DASH, one payment at superblock 2575480,
  2026-11-20): at the voting cutoff it had 190 net yes votes (206 yes, 16 no),
  short of the threshold of 10 percent of the masternode voting weight. It could not
  have been paid there in any case: of that superblock's 6828.26 DASH budget,
  6710.00 DASH went to 19 approved payments, leaving 118.26 DASH. Superblock
  2575480 did not pay it, and its window ends before the next superblock.
  DashCentral: https://www.dashcentral.org/p/c2pool-daemonless-delivered;
  governance object c7b462b7c8d81df10ce34ebd4436afd715f288c25a7c949835f889015248b247;
  collateral 639a53cfa9f19f16414a9dd679ebfdc930633e18eedd8cd5f06ff4a90925b705, mined in
  block 2565421 by this pool through runtime transaction injection (below).
- **c2pool-daemonless-finalize**
  (fa758340f1bd2391d17bb43667f76c5d9070d737b68e018e42ed75b09c6ba631, 2 x 125.5 DASH)
  reached the threshold only after the last superblock inside its window (2558864)
  had passed. Its window ended on 2026-11-04, so it was never paid.

Votes do not carry over to a new proposal hash.

## Runtime transaction injection and the offline signer

A running c2pool-dash node can carry an already-signed transaction in its own block
template, with no restart. This includes zero-fee transactions that ordinary nodes do
not relay. The node never holds keys; transactions are signed on an offline machine.

- **Control plane.** Start the node once with `--control-plane-token-file FILE`
  (mode 0600, owned by the node user, 32 to 128 printable characters). Without it
  `/api/config/apply` answers `503 {"armed":false}` and `/api/tx-inject/submit` refuses
  with 403.
- **Arm at runtime.** `POST /api/config/apply` with `embedded.tx_inject=true`. This is a
  money-path key, so it needs the control token plus a two-phase nonce bound to the
  exact change. `--embedded-tx-inject` arms it at start-up instead and survives
  restarts.
- **Submit.** `POST /api/tx-inject/submit` with `{"control_token": ..., "raw_tx": ...}`.
  Status: `GET /api/tx-inject-status`. All three endpoints are
  [local-only](#local-only-routes): direct loopback requests with the node token;
  forwarded requests are refused. A remote node is reached through an SSH
  port-forward.
- **What to expect.** A transaction without an InstantSend lock waits 10 minutes before
  it is selected (the same rule as Dash Core), then rides every template until the pool
  finds a block. A coinbase input must be mature in the block being built.
- **Examples on mainnet.** Block 2565253 carries a zero-fee consolidation of 189 outputs
  (539aa4b7aeceeb17c302cd51f402f3371f527ef73178466b5e3c2f80b9b40a28). Block 2565421
  carries the collateral of c2pool-daemonless-delivered. Block 2577188 carries the
  collateral of c2pool-daemonless-dash: zero fee, 242 inputs, spending every output
  of the payment address that was mature when it was built, 1-duff outputs included.

Tools in this repository, under `ui/c2wallet-qt/` (see its README):

- **c2wallet-qt-signer**, the air-gapped signer. It is built with no network code, and
  a link guard checks this. It builds and signs zero-fee consolidations and governance
  collaterals (PageDashInject) and exports the signed hex. It also has a Sign / Verify
  Message page at Dash Core parity (#2127).
- **The inject scheduler** in the key-free companion. It queues signed transactions and
  submits them when their inputs mature, at a height or time, or after a parent
  transaction is ChainLocked. The core (#2120) and the headless daemon
  `c2wallet-qt-schedd` (#2123) are merged.

## Daemonless BIP-110

c2pool-bip110 follows the BLAKE2b hard-fork chain over coin P2P with no bitcoind
on the serve path. It is an embedded SPV header-follower: below height 961640 it
validates SHA256d, and at/after the fork it validates the byte-exact BLAKE2b
proof-of-work of the 164-byte v2 header — a SHA256d block past the fork is
rejected, so the node tracks the BLAKE2b chain rather than the higher-work
canonical Bitcoin chain. A known-answer test reproduces the canonical hash of
live fork block 961640 (a block the fork network mined, not c2pool). This
fork-following node is on `master` and is running live: `bip110.voidbind.com` is
synced to the BLAKE2b fork tip.

The mining and reward-safe daemonless mempool-serving stack — Stratum-v1 work
source, block assembler, and fail-closed reward-safety cross-checks
(`coinbasevalue == subsidy + fees`, committed tx-merkle/txcount, refuse-to-serve
on mismatch, submit-side merkle re-verify), plus the author-donation split (default 0.5%) —
is on `master` (merged via #1439). The live node at `bip110.voidbind.com` serves
the fork mempool and accepts Stratum miners at `stratum+tcp://bip110.voidbind.com:9336`,
behind a full coin-generic dashboard.

The value of this lane is strategic, not revenue: BIP-110 is a minority fork
whose coin is effectively unlisted (block reward ≈ 0 in fiat), and mining a demo
block requires renting BLAKE2b (Sia-algorithm) hashrate. The goal is to be a
working *decentralized* pool on a fresh fork — a P2Pool-style alternative to
centralized fork-mining gateways — not an earnings lane. This lane imports **zero
Dash consensus machinery**; it is Bitcoin-native.

`bip110.voidbind.com` is part of the **voidbind daemonless-standalone fleet** —
public pools that run with no coin daemon on the serve path:
`btc.voidbind.com`, `bch.voidbind.com`, `dgb.voidbind.com`, `dash.voidbind.com`,
and `bip110.voidbind.com`.

Mining (experimental, live): point a BLAKE2b (Sia-algorithm) miner at `stratum+tcp://bip110.voidbind.com:9336` with username `<BIP-110-address>.<worker>` and any password. Daemonless standalone node on the BLAKE2b fork; block reward is effectively zero today (coin unlisted) — a decentralized-pool proof, not a revenue venue.

## Status & Maturity — read this before evaluating

c2pool is a decentralized mining-pool codebase and the home of the **v37 research
line** (Roundabout / Work Receipts / MRR). This section states, plainly, what does
and does not yet exist, so the work can be judged on what it actually is.

**v37 is design- and prototype-stage. Do not run it in production.**

### What exists
- A **formally specified** settlement/lanes core: TLA⁺ specs, model-checked with
  TLC (green over the bounded configurations checked in). This is a proof over a
  *model*, not evidence at scale. `proto/tla/Settlement.tla` revision 2 records
  the owed-sign decisions (a per-key floor, a non-negative aggregate, no
  clawback; PR #1846).
- **A v37 engine consumer tree implemented in C++** under `src/c2pool/v37/` — the
  Work Receipts / Roundabout settlement pipeline as a **reference/prototype engine
  behind CI, not a production node.** Merged behind CI: the W1 O1 executor and W2
  receipt ingestion (admission-first, carrier-position credit — PR #1483), the W4
  prerequisites (identity view + read-at-version ring — PR #1485), W4 per-lane
  settlement (OWED-ledger fold + O2 cut + O5.5 — PR #1486), W5 coinbase assembly
  (oldest-owed-first K_fair + h_min carry + §13 root — PR #1487), and W3 carrier
  relay over the v36 p2p (wire extension + R_MAX — PR #1484), and W6 persistence /
  restart-recovery (PR #1506).
- An isolated **"Family B: XMR lane"** (Monero / RandomX) under `src/impl/xmr/`,
  which does **not** touch the v37 consensus digest. Merged: the lane foundation
  (scaffold + vendored RandomX + X0 — PR #1500), buildable KAT-tested primitives
  (RandomX CI-gated — PR #1502), the monerod adapter + descriptor-finalize + receipt
  envelope (PR #1503), and stratum + carrier wire (PR #1507). Goldens,
  real-RandomX verify, and the end-to-end KAT are **merged** (PR #1512).
  Since the Path B flag day (PR #2010) the lane has one payout model, Path B: Work
  Receipt Settlement (WRS), also called pay per receipt (PPR). There is no owed
  ledger, no carried balance and no payout queue; each pool block's coinbase pays
  that block's full reward to the Work Receipts in its window. The node is
  `c2pool-v37-xmr` (`src/c2pool/v37/xmr/`, PRs #1992 / #2010), and several nodes
  can run one pool together. The lane also has a node package with a run-a-node
  guide (PR #1817, [docs/xmr-lane/RUN-A-NODE.md](docs/xmr-lane/RUN-A-NODE.md)),
  peer discovery and a persistent peer book (PR #1820), and the node's fees
  disclosed in every stratum login reply (PR #1880). The earlier owed-ledger
  model and its rules (PRs #1697 / #1704, #1872, #1884, #1894, #1895) are retired
  on this lane. Payout rules by track (the V36 share chain, the v37 reference
  engine and Path B), with Path B's verification status, are in
  [docs/xmr-lane/payout-fairness.md](docs/xmr-lane/payout-fairness.md); the
  c2pool tracks next to other pools, one track at a time, are in
  [docs/xmr-lane/comparison.md](docs/xmr-lane/comparison.md). Both pages were
  first written for the earlier owed-ledger model (PRs #1879, #1901) and now
  keep it only in an archive section.
- **Rule upgrades (XMR lane).** Rule upgrades are voted by miners' work (PR
  #1962, wired at PR #2010): a node operator can set `--vote no`; a miner can set
  `vote=<n>` as the password in a stock xmrig. Every build today compiles only
  the first epoch. The pool identity does not change with the rules.
- **Reference prototypes** under `proto/` (TLA⁺, MRR refimpl + goldens, the M4 sync
  feasibility harness, testbeds) and the v37 design-track spec/headers under
  `src/sharechain/v37/`. These are for study and reproduction, not deployment.
- **Machine-checked proofs for the XMR lane's payout split (Path B), in
  progress.** The payout arithmetic is being written as a Lean 4 model, with
  theorems to be proved that every paying block's outputs sum to exactly the
  block reward, that a larger contribution never lowers that payee's output
  within the window, and that the order in which work arrives does not change
  the outputs, plus theorems about the arithmetic's integer widths and division
  by zero. The statements are fixed and locked with the maintainer's signature,
  so the proofs cannot weaken them, and each proof will be re-checked by several
  independent proof kernels in an isolated gate. A differential fuzzer will run
  the model against the production C++. This will prove the *model*; the C++ is
  tied to it by fuzzing, not by proof. The Lean project will live under
  `proto/lean/`, next to the TLA⁺ specs.
- The production multi-coin pool code (v36 line) that c2pool actually runs.

### What does NOT yet exist — the honest gaps
- **Not wired into a production node.** Outside the XMR lane, the v37 engine is a
  **reference/prototype behind CI** and nothing settles on a live network. The
  XMR lane's node can run a pool on Monero regtest, stagenet and testnet; it is
  not in production anywhere.
- **No public v37 network.** The XMR lane's pool mode is for Monero's test
  networks only; the other lanes exercise **simnet / loopback only**.
- **No performance benchmark.** The only performance artifact is a Python
  *feasibility* harness (M4). There is **no benchmark of the real engine**;
  throughput, latency, and scaling claims are **unproven** until one exists.
- **XMR lane has no mainnet pool mode.** Its RandomX verify runs CI-gated in
  light mode; the XMR PayoutDescriptor kind-bytes (0x10 / 0x11) are activated
  add-only (PR #1518). On mainnet the node runs only `--follow-only`, and needs
  `--i-understand-mainnet` even for that. Mainnet pool mode is disabled in code.
  Open items before mainnet are tracked privately; mainnet pool mode stays off
  until they close and an independent review and a multi-node stagenet soak
  pass.
- **Monero CCS:** the funding proposal (MR !699) was withdrawn by its author on
  2026-10-04 while the payout model is replaced by Work Receipts (Path B). No
  funding application is open.
- **No token, no production deployments.** There is no v37 token, and nothing v37 is
  deployed in production.
- **Formal ≠ empirical.** Model-checking bounds behavior over small configurations;
  it does **not** substitute for a benchmark or a live network.

### v36 consensus note
- In July 2026 the LTC v36 line hit a consensus incident: specific **false-activation
  modes** of the AutoRatchet (an automatic protocol-upgrade latch) could trip on
  absence-as-assent and flap without hysteresis, desynchronizing the share chain.
  Those specific modes were caught and are now **guarded by regression tests** — see
  commit `a7e5b29b8` (LTC ratchet mode-2 false-activation guard, PR #930) and its C5
  regression KATs. A deeper redesign — deterministic ancestry-depth activation with
  hysteresis and chain self-heal, to close the whole *class* rather than the known
  modes — is **in progress on the design track and not yet landed. We do not claim
  the class is fully closed.**
- **Donation script (legacy key, disclosed):** the v36 donation output of the
  parent share's coinbase (LTC, BTC, DGB, BCH) currently uses a P2SH script that
  **inherits a legacy p2pool donation key** from the upstream codebase. This is
  **not an endorsement by, or involvement of, any third party** — it is inherited
  code. It is scheduled for replacement with a **c2pool-only script in v37**. v36
  blocks already produced with the inherited script are immutable consensus
  history and cannot be retroactively changed; the clean script becomes the
  default at the v37 boundary. The merged-chain coinbases c2pool builds itself
  (DOGE, NMC and the other aux chains) no longer pay it: their donation output
  pays a single c2pool key (P2PKH, see
  [Who is paid on a merged chain](#who-is-paid-on-a-merged-chain-c2pool-ltc-sharechain-mode)),
  the key c2pool-dash donates to.

### v36 ratchet complete — the last generation shared with Python p2pool
- **The LTC line ratcheted to V36.** Since 2026-11-13 00:00:00 UTC
  the LTC share chain runs share version 3601 (the V36 share format under share
  type 3601). Only c2pool v0.2.12.1 and later are on it; Python `p2pool` nodes are
  not.
- **V36 is the end of the line for the Python implementation.** The Python `p2pool`
  is no longer maintained. V36 is the **final share format shared between the
  Python codebase and c2pool (C++).**
- **v37 is C++ only.** The next generation — **Work Receipts** and the **MRR
  Roundabout** settlement/lanes core — is being built exclusively in c2pool. There
  is no Python v37, and the v37 sharechain does not interoperate with Python
  `p2pool`. v37 remains design- and prototype-stage per the notes above and must not
  be run in production.

### CI / repo state
- The v37 research line is merged to `master` (PR #809, "V37 dev"), and the v37
  engine consumer tree (`src/c2pool/v37/`, W1 to W6) and the isolated XMR Family-B lane
  (`src/impl/xmr/`) now build behind CI on both build legs. The checks required
  before a merge to `master` are `attribution-gate`, `canon-check`, the DASH gates G1 and G3a,
  the BCH gates G3a and G3b, `PR path filter`, `PR platform coverage status` and
  `Test allowlist drift-guard`. The coin matrix (DASH / LTC / BCH / DGB / DOGE),
  the Linux x86_64 and ASan/UBSan legs and the other CI lanes are not required
  checks; the CI badge above shows the state of the latest master run. The
  RandomX-dependent XMR checks run CI-gated in light mode, and the CodeQL
  security scan is a non-gating job. Two v37 relay KATs have known timing
  flakes (#1885, #1890) and are retried up to 3 times; CI reports every
  retry as a warning. `v37_convergence_soak` is an undiagnosed safety pin
  (#1905) and is not retried.

### Provenance
c2pool builds on ideas from p2pool but is an **independent codebase**. No outside
party is represented as endorsing, maintaining, or being involved in c2pool.

---

## Credits

c2pool is an independent C++ implementation of the P2Pool sharechain concept originally created by Forrest Voight (forrestv, <https://github.com/forrestv/p2pool>).

Development is supported by Anthropic's [Claude for Open Source](https://claude.com/contact-sales/claude-for-oss) program (2026). The design, the consensus rules, and responsibility for every byte shipped remain with the maintainers.

Found by the c2pool project: an overflow in Dash Core's superblock payment check (IsSuperblockValid), reported privately to security@dash.org on 2026-11-23 and fixed upstream in [dashpay/dash#8229](https://github.com/dashpay/dash/pull/8229) (c2pool's own fix: [#2312](https://github.com/frstrtr/c2pool/pull/2312)).

> **LTC + DOGE twin block found by c2pool** (2026-12-03 01:04:24 UTC) LTC [#3223422](https://blockchair.com/litecoin/block/3223422) + DOGE [#6482529](https://blockchair.com/dogecoin/block/6482529) — one proof of work, 6.257 LTC + 10,033 DOGE, found by a public c2pool node at 84% of the expected effort (pool at about 187 GH/s). Both blocks are confirmed.
>
> **Two Dash blocks in a row from the daemonless pool, a third time** (2026-11-27 11:42:07 and 11:43:12 UTC) — [#2579253](https://blockchair.com/dash/block/2579253) and [#2579254](https://blockchair.com/dash/block/2579254), 65 seconds apart. Both were built from embedded coin-state with no Dash Core node on the serve path, and both are confirmed.
>
> **Two Dash blocks in a row from the daemonless pool, again** (2026-11-23 02:37:02 and 02:37:35 UTC) — [#2576844](https://blockchair.com/dash/block/2576844) and [#2576845](https://blockchair.com/dash/block/2576845), 33 seconds apart. Both were built from embedded coin-state with no Dash Core node on the serve path, and both are confirmed.
>
> **Two Dash blocks in a row from the daemonless pool** (2026-11-15 03:40:39 and 03:42:26 UTC) — [#2572489](https://blockchair.com/dash/block/2572489) and [#2572490](https://blockchair.com/dash/block/2572490), 107 seconds apart. Both were built from embedded coin-state with no Dash Core node on the serve path, and both are confirmed.
>
> **First LTC + DOGE twin block found by c2pool in production** (2026-11-12 15:46:10 UTC) LTC [#3211872](https://blockchair.com/litecoin/block/3211872) + DOGE [#6454700](https://blockchair.com/dogecoin/block/6454700) — one proof of work, 6.256 LTC + 10,001 DOGE, found by a public V36 pool node (about 210 GH/s) eleven hours after it moved from Python p2pool to c2pool v0.2.12.2.
>
> **LTC share chain on share version 3601** (2026-11-13 00:00:00 UTC) — the flag day passed without a split. Python p2pool and c2pool before v0.2.12.1 can no longer join the share chain; the nodes on it run c2pool.
>
> **First merged-mined DOGE block:** [#6135703](https://blockchair.com/dogecoin/block/f84500c25a4cce2a08887f29763726bd5ecec7b66fed65a88b181fb0b0ab2383) (2026-03-23) — decentralized LTC+DOGE merged mining via P2Pool V36, cross-validated with c2pool on shared share chain
>
> **First daemonless DOGE block:** (2026-03-27) — DOGE block accepted on testnet4alpha via embedded SPV P2P, no dogecoind RPC needed
>
> **Daemonless DASH chain state at the live tip** (2026-07-29) — an embedded DASH node started from an empty data dir reached mainnet tip #2513008 in about four minutes with no `dashd` in the path: 16 MB of headers, 57 tip advances, and the full masternode set (8,620 deltas over 59 `mnlistdiff` messages) acquired entirely over coin P2P rather than from `protx list`. Chain-state acquisition only — this is not a block found daemonlessly on DASH.
>
> **First V36 Twin Block:** LTC [#3085349](https://blockchair.com/litecoin/block/3085349) + DOGE [#6154761](https://blockchair.com/dogecoin/block/6154761) (2026-04-05) — simultaneous LTC+DOGE block found by v36-signalling nodes running p2pool v36 producing V35 shares with `desired_version=36`; detected and displayed by c2pool's embedded block scanner
>
> **Sharechain Transparency Explorer** (2026-04-07) — defragmenter-style sharechain visualization with interactive PPLNS treemaps, animated hover effects, per-miner LTC+DOGE payout breakdown, V36 upgrade pressure for V35 miners
> 
> **Bitcoin block mined by P2Pool** (2026-06-27 05:34:44 UTC) BTC [#955609](https://blockchair.com/bitcoin/block/955609)
> 
> **Bitcoin block mined by P2Pool** (2025-03-07 06:08:22 UTC) BTC [#886688](https://blockchair.com/bitcoin/block/886688)
>
> **First DASH block, c2pool** (2026-07-20 01:15:15 UTC) DASH [#2507753](https://blockchair.com/dash/block/2507753) — a solo X11 block. The DIP4 coinbase pays the masternode the network requires at that height, and dashd accepted it. The payee is checked against the template before the block is broadcast; work built on a stale template is discarded, not mined.
>
> **DASH block at a full-payment height** (2026-07-20 23:25:32 UTC) DASH [#2508254](https://blockchair.com/dash/block/2508254) — six transactions, three consensus-mandated payments in the coinbase. The full payee set was assembled and verified against the template before submission, and dashd accepted the block. The demanding case takes the same path as the trivial one.

---

## Operating modes

> The **Operating modes**, **Defaults**, **Peer discovery**, **Merged mining**,
> **Ports** and **Configuration reference** sections below describe the LTC
> binary (`c2pool-ltc`, dev alias `c2pool`, `src/c2pool/main_ltc.cpp`). The
> other per-coin binaries have their own, smaller flag surfaces — see
> [Per-binary launch reference](#per-binary-launch-reference).

c2pool has four operating modes. The default is a full P2P pool — no flags required.

| Mode | CLI flag | P2P sharechain | Coinbase payouts | Use case |
|------|----------|:-:|---|---|
| **Integrated** | *(default)* | yes | PPLNS from sharechain | Decentralized pool node |
| **Solo** | `--solo` | no | Proportional by miner hashrate | Private pool for own ASICs |
| **Custodial** | `--custodial` | no | 100% to `--address` | Hosted pool, off-chain accounting |
| **Sharechain** | `--sharechain` | yes | *(no mining)* | P2P relay node only |

> **`--solo` and `--custodial` are disabled (since v0.2.11.1):** c2pool-ltc
> refuses to start in them. Their coinbase has no room for the miners'
> extranonce, so every block they found was invalid while the shares were
> accepted. Use the integrated (default) mode.

Legacy `--standalone` mode (minimal stratum + RPC daemon, no embedded node) is available for backwards compatibility.

### DASH daemonless masternode-set checkpoint — trust anchor

**If you run DASH without a dashd arm (a bare `--run` is daemonless by default),
you are trusting the c2pool release build for one specific piece of data. This
section says exactly which, and why.**

To build a DASH block, c2pool must know which masternode is next in the DIP-3
payment queue. Paying the wrong one produces a coinbase the network rejects
(`bad-cb-payee`) — a mined block thrown away. Ranking the queue needs each
masternode's `scriptPayout` and `nLastPaidHeight`, and **neither is available
from the DASH P2P network**: the Simplified MN List (`mnlistdiff`) omits both,
and neither is committed in `merkleRootMNList`, so there is no header
commitment to check them against.

So c2pool ships a **release-pinned masternode set** — a trust anchor of the
same class as Bitcoin Core's `assumeutxo` — and replays blocks forward from it
to the current tip.

**What the node verifies for itself, with no trust:**

- **chain position** — the anchor names a block hash, and is rejected unless
  c2pool's own X11-PoW + DGW-validated header chain holds exactly that hash at
  exactly that height;
- **integrity** — a SHA-256 digest over the anchor's contents (an integrity
  check on the file, *not* a signature: whoever can change the source can
  recompute the digest — it catches accidents, not malice);
- **forward consistency** — every block replayed from the anchor re-derives
  the projected payee and compares it against that block's real coinbase, and
  a contradiction fails the bridge closed. This proves the payout state of
  every masternode **paid inside the replayed window**. A wrong `scriptPayout`
  or `nLastPaidHeight` of an eligible masternode not yet paid there surfaces
  only at its first payment: our block names the wrong payee, the network
  rejects it (`bad-cb-payee`), and that block's reward is lost. Nothing is paid
  to a wrong address, because every node checks the payee. One full payment
  cycle (every eligible masternode paid once, about 3,100 blocks on mainnet in
  November 2026) covers the whole eligible set.

**What you are trusting:** the membership and payout state of the masternode
set *at the anchor height*. Nothing available to the node can prove it.

A fully trustless alternative exists — replaying every block from DIP-3
activation (~1.5M blocks) — and is **planned as a later opt-in verify-mode**.
It is not implemented today.

**Fail-closed by design.** If the anchor is missing, corrupt, for the wrong
network, in the wrong chain position, further behind the tip than
`--embedded-mn-bridge-max` (default 80000 blocks, ≈139 days; measured from the
persisted cursor when a node resumes, so in practice this only stops a cold
start from an old release), or contradicted
by a replayed block, c2pool logs the refusal at `ERROR` and **refuses to serve
embedded DASH templates**. It falls back to a configured dashd, or serves
nothing. It never guesses a masternode payee.

Running DASH with a dashd RPC configured does **not** use the anchor at all —
`protx list registered true` is authoritative and is used instead.

Both the anchor and the RPC seed carry the **registered** masternode set, not
the valid one: `protx list valid` filters PoSe-banned masternodes out entirely,
which makes "banned" and "does not exist" the same observation. Because the
replay's only insertion path is `ProRegTx`, a `ProUpServTx` that later revives
such a masternode would have no entry to revive, and it could never re-enter the
DIP-3 payment queue — leaving every later payee projection one queue slot ahead
of the chain's. Carrying banned masternodes as **present but ineligible**
(eligibility is derived from `poseBanHeight`) keeps the revive path working.

Details, provenance of the shipped anchor, and the release-time re-pinning
procedure: [`src/impl/dash/coin/checkpoints/README.md`](src/impl/dash/coin/checkpoints/README.md).

#### Verifying the anchor yourself

Each level reduces the trust the anchor needs; the last one removes it.

| Level | What it proves | Status |
|---|---|---|
| 1. Reproduce | The pinned set equals what your own synced dashd reports at the anchor height, in all 17 columns of every masternode. | Available: `tools/dash/gen_mn_checkpoint.py compare` (below). |
| 2. Attest | Several independent masternode operators reproduced the same content digest and signed it with a key tied to their masternode. | Procedure below; no round has been run yet. |
| 3. Payout-verified window | Before the first template, every eligible masternode has been paid at least once in a replayed, PoW-validated block, so each `scriptPayout` and `nLastPaidHeight` is confirmed by a real coinbase. | Not enforced by code; a design is under review. Today a cold start from the h=2,563,800 anchor replays more than one full payment cycle before serving. |
| 4. Full replay | No trust: the set is rebuilt from DIP-3 activation (~1.5M blocks). | Planned opt-in verify-mode; not implemented. |

The anchor in this tree: height 2,563,800, blockhash
`0000000000000016a129aa626ea761e08a389af18b4a64a2f8556596edd08e22`, content
digest `a2fbc0b51258f8cf479a3035887c6927ae6e3c425f1b3eabdd16f212b6c9a6fc`.

**How an operator attests an anchor**

1. Check out the release tag and print the anchor's height, blockhash and
   digests:

   ```bash
   python3 tools/dash/gen_mn_checkpoint.py verify \
       src/impl/dash/coin/checkpoints/dash_mn_checkpoint_mainnet.inc --network mainnet
   ```

2. Compare it with your own synced dashd (Dash Core 24 or later):

   ```bash
   python3 tools/dash/gen_mn_checkpoint.py compare \
       src/impl/dash/coin/checkpoints/dash_mn_checkpoint_mainnet.inc --network mainnet \
       --rpc-url http://127.0.0.1:9998 --rpc-user <user> --rpc-password <password>
   ```

   The result must be `MATCH`, with the same content digest on both lines. Do
   not compare the FILE digest with one you generate yourself: it also covers
   the provenance lines and the key encoding, so it differs even when every row
   agrees. The content digest does not.
   [`checkpoints/README.md`](src/impl/dash/coin/checkpoints/README.md#reproducing-an-anchor-compare-and-the-content-digest)
   has an offline variant from `dash-cli` captures.

3. Publish the height, blockhash, content digest, your Dash Core version and
   the result, signed with a key tied to your masternode. For example, with
   the owner or collateral address in your wallet:

   ```bash
   dash-cli signmessage <address> "c2pool-dash anchor mainnet 2563800 <blockhash> content <content digest> MATCH"
   ```

   Anyone can check it with `dash-cli verifymessage <address> <signature>
   "<message>"` and `dash-cli protx info <proTxHash>` (the address must be that
   masternode's owner or collateral address).

4. A release counts as attested when at least N independent operators have
   published matching content digests (N: to be set by the project). Release
   notes link the attestations.

### Startup examples

```bash
# Default: full P2P pool, embedded nodes, wait for peers
./c2pool

# Same, with explicit address for node-owner fee
./c2pool --address YOUR_LTC_ADDRESS --fee 1

# Solo pool for own miners (no sharechain, proportional payouts)
# (disabled since v0.2.11.1: c2pool-ltc refuses to start, see above)
./c2pool --solo

# Custodial pool (all coinbase to operator, stratum for accounting)
./c2pool --custodial --address YOUR_LTC_ADDRESS

# With external LTC daemon instead of the embedded node
./c2pool --no-embedded-ltc \
  --coind-address 127.0.0.1 --coind-rpc-port 9332 \
  --rpcuser user --rpcpassword pass

# Testnet
./c2pool --testnet

# With config file
./c2pool --config config/c2pool_mainnet.yaml

# Full option reference
./c2pool --help
```

### Feature matrix

| Feature | Integrated | Solo | Custodial | Sharechain |
|---------|:---:|:---:|:---:|:---:|
| Embedded LTC node | on | on | on | -- |
| Embedded DOGE node | on | on | on | -- |
| Stratum server | yes | yes | yes | -- |
| VARDIFF | yes | yes | yes | -- |
| P2P share exchange | yes | -- | -- | yes |
| PPLNS payouts | yes | -- | -- | -- |
| Proportional payouts | -- | yes | -- | -- |
| Single-address coinbase | -- | -- | yes | -- |
| Merged mining (DOGE etc.) | yes | yes | yes | -- |
| Web dashboard + REST API | yes | yes | yes | -- |
| Per-worker accounting | yes | yes | yes | -- |
| `--address` required | no | no | **yes** | no |
| `--fee` supported | yes | yes | -- | -- |
| Redistribute modes | yes | -- | -- | -- |
| ShareTracker / LevelDB | yes | -- | -- | yes |
| Think loop / monitoring | yes | -- | -- | -- |

### What the embedded LTC and DOGE nodes check

The embedded LTC and DOGE nodes are template nodes, not SPV clients: each rebuilds its own mempool and block template from the coin's P2P network. Headers start at a pinned checkpoint (height:hash), and the DOGE UTXO build follows a pinned hash schedule that must link into that checkpoint.

Each embedded node follows headers from a checkpoint (LTC 3,088,000, DOGE 6,160,000), checking proof of work, difficulty and how each header connects, and keeps its own mempool. A template takes a mempool transaction only when all of these pass:

- Core `CheckTransaction`; no coinbase; weight at most 400,000 (DOGE: below 400,000); sigop cost at most 16,000.
- Final in the next block (`IsFinalTx` at the tip's height + 1 and median time past). LTC: BIP68 relative lock-times of the next block. DOGE: no witness data and no BIP68.
- Inputs: each spent coin is in the UTXO view or is an output of an in-pool parent, with coinbase maturity, money range and outputs not above inputs (Core `CheckTxInputs`). A transaction with an input the view does not hold has no known fee and is never selected.
- Scripts: every input passes the vendored Bitcoin Core v27.2 interpreter under the next block's consensus flags, on one worker thread per pool. A failure under P2SH alone disconnects the sender and its address is not dialed for 24 h; a failure under the block's other flags refuses the transaction. A pool without script flags gives templates no transactions.
- Relay: the local daemon, or peers in at least 2 network groups, announced the transaction. A `tx` message is taken only as the answer to a `getdata`.
- Bounds: up to 50,000 refused wtxids are kept until the tip changes; at most 5,000 script checks wait; the pool holds up to 300 MiB, each transaction for up to 14 days. On master since 2026-12-13 (not in v0.2.12.20): witness bytes count toward the 300 MiB, and the pool holds at most 200,000 transactions.

UTXO view: by default DOGE builds its set from genesis and connects every block strictly (each input an unspent coin). LTC by default keeps a partial view built forward from where it started; `--ltc-utxo-full` builds the LTC set from genesis the same way.

Measured on 2026-12-14 on a node holding both full UTXO sets: DOGE UTXO set 13.0 GiB, LTC UTXO set 3.0 GiB, LTC and DOGE headers 0.9 GiB on disk, and 2.8 GiB resident memory.

Received blocks: the transactions match the header's Merkle root, the tree is not mutated, and the coinbase is first and the only one. DOGE blocks carry no witness data.

MWEB (LTC): a template carries c2pool's own HogEx, which spends output 0 of the previous HogEx, and an empty `mw::Block` that carries the previous block's MWEB roots forward. It carries no MWEB transaction, peg-in or peg-out. Of a received block's MWEB data the node checks that its last transaction is its only HogEx, that the HogEx commits to the MWEB header, and that the MWEB header height is the block height. While the tip's MWEB data is missing, the node keeps the previous template. With `--ltc-mweb-ext litecoind`, a template carries the local litecoind's MWEB extension (its peg-ins, HogEx and `mw::Block`) when it matches the node's own MWEB state, and the empty body otherwise.

Block relay: in embedded mode a block the pool finds on LTC or DOGE is sent as a full `block` message to every connected peer of that coin's P2P network, with no local daemon needed. Outbound peers are spread across network groups: at most 2 per IPv4 /16 or IPv6 /32, and up to 20 peers per coin.

Not checked:

- Scripts of the transactions inside a received block.
- Headers below the checkpoint.
- MWEB kernels, range proofs and signatures. The vendored `secp256k1-zkp` is not linked into the node.
- With the default LTC view, coins it does not hold: transactions spending them stay out of templates.

### MWEB on the dashboard, MWEB checks, and DOGE payouts per LTC address type

This section builds on [What the embedded LTC and DOGE nodes check](#what-the-embedded-ltc-and-doge-nodes-check). Every `path:line` reference is to commit `1f9e0fce`.

**What "MWEB active" means.** The LTC row of the dashboard's node card shows "MWEB active" when the node's current work template names the `mweb` rule (`web-static/dashboard.html:4261-4265`, `src/c2pool/ltc/mweb_topology_state.hpp:25`). The template names that rule once the node has taken MWEB state from any block, or when the next height is at or above the chain's MWEB activation height (`src/impl/ltc/coin/template_builder.hpp:671-672`, `:732-734`). The label says that the blocks the node builds follow Litecoin's MWEB layout: a HogEx as the last transaction and an `mw::Block`. It does not say that the node verifies MWEB data, and it does not say that its blocks carry MWEB transactions. "MWEB degraded" means the node serves work without MWEB state for the tip (`web-static/dashboard.html:4262-4263`).

**Are MWEB transactions selected into templates?**

- Default (`--ltc-mweb-ext none`): no. The mempool refuses every transaction with an MWEB part (peg-in, peg-out, MWEB-to-MWEB, or mixed) and every peg-in output without its kernel (`src/impl/ltc/coin/mempool.hpp:845-869`), so none can be selected. The template carries c2pool's own HogEx and an empty `mw::Block` (`src/impl/ltc/coin/template_builder.hpp:692-713`). The template check refuses a block transaction that carries MWEB data (`src/core/coin/template_txs_check.hpp:14`, `src/impl/ltc/coin/template_builder.hpp:758`).
- With `--ltc-mweb-ext litecoind`: yes, as the local litecoind selected them. The template carries litecoind's `mw::Block` (its MWEB-to-MWEB transactions, peg-in kernels and peg-outs), litecoind's HogEx, and the canonical peg-in transactions with their in-template ancestors (`src/impl/ltc/coin/template_builder.hpp:572-580`, `:675-689`). The node checks that the extension fits its own MWEB state and its UTXO view (`src/impl/ltc/coin/mweb_ext_import.hpp:21-46`, called at `src/impl/ltc/coin/template_builder.hpp:470`). It leaves the body's signatures, range proofs and sums, the new roots, the kernel fees, and the imported transactions' scripts to litecoind (`src/impl/ltc/coin/mweb_ext_import.hpp:50-54`). When a check fails, the template falls back to the empty body (`src/impl/ltc/coin/template_builder.hpp:786-802`).

**What is checked and what is not.** "Mempool candidate" is a transaction on its way into a template. "Received block" is a block body from the coin's P2P network. "MWEB data" is the MWEB part of an LTC transaction or block. DOGE has no MWEB.

| Check | Mempool candidate (LTC and DOGE) | Received block | MWEB data |
|-------|----------------------------------|----------------|-----------|
| Transaction structure | Checked: Core `CheckTransaction` (`src/impl/ltc/coin/mempool.hpp:819`); weight (`:830`); a loose HogEx is refused (`:836`) | Not checked per transaction. The coinbase must be first and the only one (`src/impl/ltc/coin/compact_blocks.hpp:536-545`) | Mempool: the MWEB part is parsed, then the transaction is refused (`src/impl/ltc/coin/mempool.hpp:845-866`). Block: a canonical transaction that carries MWEB data stops the MWEB state from being taken (`src/impl/ltc/coin/mweb_builder.hpp:232-236`) |
| Merkle root | Not applicable | Checked, mutated trees included: LTC (`src/impl/ltc/coin/p2p_node.hpp:846`, `src/impl/ltc/coin/compact_blocks.hpp:547`), compact blocks (`:636`, `:678`), DOGE (`src/impl/doge/coin/body_gate.hpp:21`, used at `src/c2pool/main_ltc.cpp:10157`) | The HogEx must commit to the blake3 hash of the MWEB header (`src/impl/ltc/coin/mweb_builder.hpp:489-491`) |
| Witness data | DOGE: refused (`src/impl/ltc/coin/mempool.hpp:838`) | DOGE: a body with witness data is refused (`src/impl/doge/coin/body_gate.hpp:23-25`). LTC witness commitment: no check found in source | Not applicable |
| Finality and relative lock-times | Checked for the next block: `IsFinalTx` (`src/impl/ltc/coin/mempool.hpp:874`), BIP68 on LTC (`:895`), again at selection (`:1885`) | No check found in source | MWEB kernel lock heights: not checked; every MWEB transaction is refused first (`src/impl/ltc/coin/mempool.hpp:180-181`) |
| Inputs exist and are unspent | Checked against the UTXO view or an in-pool parent (`src/impl/ltc/coin/mempool.hpp:2380-2407`); orphans wait (`:909`); a HogEx output 0 spend is refused (`:884`) | Full UTXO set (DOGE default, LTC with `--ltc-utxo-full`): every input must be in the set or earlier in the block, and spent once (`src/core/coin/utxo_view_cache.hpp:284`, `src/core/coin/utxo_lane.hpp:1258`). Default LTC partial view: a missing input is recorded as unknown (`src/core/coin/utxo_view_cache.hpp:273-275`) | MWEB inputs: not checked. The node has no MWEB UTXO set (`src/impl/ltc/coin/mweb_ext_import.hpp:50-54`) |
| Amounts, maturity, fees | Checked: coinbase maturity, money range, outputs not above inputs (`src/impl/ltc/coin/mempool.hpp:2389-2418`) | Not checked: the strict connect checks only that inputs exist (`src/core/coin/utxo_view_cache.hpp:273-283`). Coinbase amount: no check found in source | Range proofs and commitment sums: not checked. The vendored `secp256k1-zkp` builds as `EXCLUDE_FROM_ALL` (`src/impl/ltc/third_party/secp256k1-zkp/CMakeLists.txt:46`) and only its test links it (`src/impl/ltc/test/CMakeLists.txt:883-885`). The node links the plain libsecp256k1 (`src/impl/ltc/CMakeLists.txt:14`). With `--ltc-mweb-ext litecoind`: peg-in, peg-out, HogAddr and HogEx fee values are checked against the body (`src/impl/ltc/coin/mweb_ext_import.hpp:31-38`) |
| Scripts and signatures | Checked: every input against the vendored Core interpreter under the next block's flags (`src/impl/ltc/coin/mempool.hpp:3192`); selection takes only passed transactions (`:1864`) | Not checked: the body goes from the Merkle check (`src/impl/ltc/coin/p2p_node.hpp:846`) to the UTXO connect (`src/core/coin/utxo_lane.hpp:1244-1270`) with no script call | Kernel signatures: not checked (same build facts as the row above). With `--ltc-mweb-ext litecoind`, the imported peg-in transactions' scripts are not checked either (`src/impl/ltc/coin/mweb_ext_import.hpp:50-54`) |
| Sigops and weight | Checked per transaction (`src/impl/ltc/coin/mempool.hpp:922`) and against the block budget at selection (`:1943`, `:1950`) | Block weight and block sigops: no check found in source | Not applicable |
| Relay | A transaction joins a template only when its announcers qualify (`src/impl/ltc/coin/mempool.hpp:1849`) | Not applicable | Not applicable |
| HogEx and MWEB header | Not applicable | Only when the node takes MWEB state from a best-chain block (`src/impl/ltc/coin/mweb_builder.hpp:515`, called for example at `src/c2pool/main_ltc.cpp:5212-5213`): the last transaction is the only HogEx (`src/impl/ltc/coin/mweb_builder.hpp:524`), the MWEB header height is the block height (`:492`), the `mw::Block` parses to its last byte and its header kernel count matches the body (`:297-308`). A block that fails is still used for the UTXO set; the node takes no MWEB state from it | Kernels, outputs and the output and kernel MMR roots of a received block: not checked. The empty body the node builds carries the previous header's roots forward (`src/impl/ltc/coin/mweb_builder.hpp:338-350`) |

**DOGE payout per LTC address type** (`c2pool-ltc`, sharechain mode; `--solo` and `--custodial` are refused at startup, `src/c2pool/main_ltc.cpp:2734-2739`). The login is `LTC_ADDRESS.worker`, and DOGE is derived from it automatically. Rules in prose: [Who is paid on a merged chain](#who-is-paid-on-a-merged-chain-c2pool-ltc-sharechain-mode).

| LTC login | Accepted | DOGE output | Spendable on DOGE | Code |
|-----------|----------|-------------|-------------------|------|
| P2PKH (`L...`) | Yes | P2PKH (`D...`) of the same hash160 | Yes, by the same key | `src/core/merged_chain_addr.hpp:307-316`, `src/core/address_utils.cpp:186-200` |
| P2WPKH (`ltc1q...`, 20-byte program) | Yes | P2PKH (`D...`) of the 20-byte program | Yes, by the same key | `src/core/address_utils.cpp:104-111`, `src/core/merged_chain_addr.hpp:309`, `src/core/address_utils.cpp:186-200` |
| P2SH (`M...`, or legacy `3...`) | Yes, with the worker note "P2SH address: if segwit-wrapped, give a DOGE address" | P2SH of the same hash160 | Yes for a legacy P2SH (multisig) whose redeem script is valid on DOGE | `src/core/address_utils.cpp:162-166`, `src/core/merged_chain_addr.hpp:318-325`, `src/core/stratum_server.cpp:2112-2113` |
| P2SH-wrapped segwit (`M...`) | Yes. The code cannot tell it from plain P2SH and gives the same note | P2SH of the same hash160 | No: DOGE has no segwit, so anyone who knows the redeem script can spend the output, and the redeem script is public once the address is spent from on LTC | `src/core/merged_chain_addr.hpp:301-306`, `:318-325` |
| P2WSH (`ltc1q...`, 32-byte program), without a DOGE address in the login | Yes, but a share cannot carry it | None for the miner. The work is redistributed by `--redistribute` (default `split`: half to the node owner, half to the donation, on LTC and DOGE) | The miner is paid nothing on either chain | `src/core/address_utils.cpp:113-117`, `src/core/merged_chain_addr.hpp:334-340`, `src/core/stratum_server.cpp:2108-2111`, `src/core/web_server.cpp:653-667`, `src/core/author_fee.hpp:39` |
| P2TR (`ltc1p...`), without a DOGE address in the login | Yes, but a share cannot carry it | Same as P2WSH | Same as P2WSH | `src/core/segwit_login.hpp:43-46`, `src/core/address_utils.cpp:118-122`; rest as P2WSH |
| Explicit `LTC_ADDRESS,DOGE_ADDRESS` (also `\|`, `;`, space, or `LTC_ADDRESS/98:DOGE_ADDRESS`) | Yes | The named DOGE address: `D...` as P2PKH, `9...`/`A...` as P2SH. With a P2WSH or P2TR LTC address, the LTC payout also goes to the DOGE address's key | Yes: the miner's own DOGE address | `src/core/stratum_username.hpp:107-114`, `src/core/merged_chain_addr.hpp:227-232`, `:361-386` |

### Payout model by mode

| Mode | Who gets paid | How amounts are calculated |
|------|---------------|---------------------------|
| **Integrated** | All miners in PPLNS window | Share weight from sharechain (decentralized consensus) |
| **Solo** | Connected stratum miners | Proportional to real-time hashrate from RateMonitor |
| **Custodial** | Node operator only | 100% of block reward to `--address`; miners tracked in `/stratum_stats` |

LTC PPLNS (share version 36): a share's coinbase is split over the 8,640 shares before it (`REAL_CHAIN_LENGTH`; about 36 h at the 15 s share period). A share at depth d counts its work times (1 - ln 2 / 2,160)^d, about 2^(-d/2,160): the weight halves every 2,160 shares (`CHAIN_LENGTH / 4`, about 9 h). The window has no work cap and no finder bonus: each payout script gets the coinbase value times its weight divided by the total weight, and the donation script gets the rest. The dashboard's «Expected» tile is the expected time to a block at the pool's hashrate.

In **integrated** and **solo** modes, miners set their payout address as
their stratum username (e.g., `LcAddress.worker1`). The address appears
directly in coinbase outputs. `--address` is optional — it serves as the
node operator's fee destination and fallback when no miners are connected.

In **custodial** mode, miner stratum usernames are used for accounting only
and never appear in coinbase outputs. The backoffice polls `/stratum_stats`
for per-worker hashrate, accepted shares, and connection time.

### Stratum difficulty (`+N`, `d=N`, `mining.suggest_difficulty`)

Every connection has its own pseudoshare difficulty (vardiff). It starts at
the vardiff floor (0.0005 by default); on `c2pool-dash` it starts at 1
instead (`--stratum-start-difficulty`), and its floor stays 0.0005. It moves
toward one pseudoshare every target time (3 s; 10 s on `c2pool-dash`). A
miner can set it in three ways. They use two different units:

- **Internal units**: the node's difficulty, as python p2pool reads
  `ADDRESS+N`. Logins carried over from p2pool keep their meaning.
- **Wire units**: the number the miner sees in `mining.set_difficulty`.
  On scrypt coins (`c2pool-ltc`, `c2pool-dgb`) wire = 65536 × internal,
  p2pool's `DUMB_SCRYPT_DIFF`. On `c2pool-btc` (SHA256d) and `c2pool-dash`
  (X11) the two are the same.

| Where | Units | Example | Effect |
|-------|-------|---------|--------|
| Username suffix `+N` | internal | `ADDRESS+1`, `ADDRESS.rig+1` | Fixed difficulty N for the connection; vardiff is off. `c2pool-dash` rounds N down to a power of two, as its vardiff does. |
| Password `d=N` | wire | `d=65536`, `x,d=65536`, `d=65536;x` | Start difficulty N; vardiff continues from it. |
| `mining.suggest_difficulty` | wire | `[65536]` | Sets the difficulty when it arrives; vardiff continues from it. |

On a scrypt coin, `ADDRESS+1` and `d=65536` both send the miner
`mining.set_difficulty` 65536. The difference is that `+1` stays fixed,
while `d=65536` is where vardiff starts. On BTC or DASH, `ADDRESS+4096` and
`d=4096` both send 4096.

- `+N` wins. With it, `d=N` and `mining.suggest_difficulty` are ignored.
- Without `+N`, `d=N` and `mining.suggest_difficulty` each set the
  difficulty when they arrive, and the later one wins. `d=N` is read once
  per connection, at the first successful `mining.authorize`. In the
  password it can be the whole value or one `key=value` token separated by
  `,` or `;`.
- A value that is not a positive finite number is ignored, and the node logs
  it once per connection.

Each value, whether a miner set it or vardiff computed it, stays within the
vardiff floor and ceiling (`--stratum-min-diff` / `--stratum-max-diff` on
`c2pool-ltc`). It also never goes above the pool-share difficulty of the job,
as in p2pool. So a hash that would make a sharechain share is always worth
submitting, and a miner never withholds one. The node sends
`mining.set_difficulty` before any job whose difficulty differs from the
last one it sent.

---

## Defaults

Running `c2pool` with no arguments is equivalent to:

```
--integrated --embedded-ltc --embedded-doge --wait-for-peers
--header-checkpoint 3088000:4a7fc8d4...
--doge-header-checkpoint 6160000:51efd04d...
```

| Setting | Default | Override |
|---------|---------|----------|
| Operating mode | Integrated P2P pool | `--solo`, `--custodial`, `--sharechain`, `--standalone` |
| LTC backend | Embedded node (DNS seeds) | `--no-embedded-ltc` (requires RPC daemon) |
| DOGE backend | Embedded node | `--no-embedded-doge` (disables merged mining) |
| LTC bootstrap | Block 3,088,000 | `--header-checkpoint HEIGHT:HASH` |
| DOGE bootstrap | Block 6,160,000 | `--doge-header-checkpoint HEIGHT:HASH` |
| Startup mode | Wait for peers (persist=true) | `--genesis` or `--startup-mode auto` |
| Coin daemon | Not required | `--coind-address` / `--coind-rpc-port` |
| `--address` | Optional (miners use stratum username) | Required only for `--custodial` |
| `--fee` | 0% | `-f 1` (1% to `--address`) |
| Stratum port | 9327 | `-w PORT` |
| P2P port | 9326 | `--p2pool-port PORT` |
| Web port | 8080 | `--web-port PORT` |
| Data directory | `~/.c2pool` (`%APPDATA%\c2pool` on Windows) | `--data-dir PATH` |

> **Running two instances on one host?** Give each its own `--data-dir`.
> All per-instance on-disk state — the sharechain LevelDB, address store,
> whitelist, logs, ratchet, and found-blocks db — is rooted there, so
> co-located instances never contend the same LevelDB `LOCK`. Leaving it
> unset keeps the historical `~/.c2pool` path, byte-for-byte unchanged.

### Testnet overrides

On `--testnet`, mainnet header checkpoints are automatically cleared (testnet
uses a different chain). Ports shift to testnet defaults (P2P 19326,
stratum 19327).

---

## Peer discovery and sharechain bootstrap

The sharechain P2P layer discovers peers from multiple sources:

| Source | Config | Priority |
|--------|--------|----------|
| CLI seed nodes | `-n HOST:PORT` (repeatable) | Highest |
| YAML config | `seed_nodes:` list | Appended to CLI |
| `~/.c2pool/ltc/pool.yaml` | `bootstrap_addrs:` (auto-generated, persists learned peers) | Medium |
| Hardcoded bootstrap hosts | `ltc.voidbind.com`, `p2p-spb.xyz`, `usa.p2p-spb.xyz`, + 3 IPs (V36 share-chain nodes only) | Fallback |

With `startup_mode: wait` (default), the node refuses miners until it has a
best share: a login gets the reason ("p2pool is downloading shares" or "p2pool
is not connected to any peers"), so a rig goes to its next pool. This matches
p2pool's `PERSIST=True` behavior. A restart with a filled share store serves at
once. While a share-chain peer is connected, only a verified share is a best
share; with no peer the node also builds on its tallest stored share.

| Startup mode | CLI flag | Behavior |
|-------------|----------|----------|
| **wait** (default) | `--wait-for-peers` | Wait for peers to deliver shares, then mine |
| genesis | `--genesis` | Create first share immediately (new chain), unless a connected peer names a best share or stored shares still wait for their parents |
| auto | `--startup-mode auto` | As genesis: serve, and refuse miners only while a peer's best share is being downloaded |

### Startup with no share-chain peer (non-LTC binaries)

The startup modes above (`--wait-for-peers`, `--genesis`, `--startup-mode`) exist
only in `c2pool-ltc`: a grep of `src/` for `startup_mode` / `wait_for_peers`
finds them in `src/c2pool/main_ltc.cpp` alone. The other five binaries have no
such switch. What they do when no share-chain peer answers:

- **None of them exits** for lack of a share-chain peer. They keep dialing:
  one pass at start, then every 30 s (src: src/impl/btc/node.cpp:2215-2219,
  src/impl/bch/node.cpp:1863, src/impl/dgb/node.cpp:1934-1939,
  src/impl/dash/node.cpp:1339-1344, src/impl/bip110/pool/node.cpp:2161-2167).
  A peer that fails is retried after a back-off that starts at 30 s and
  doubles, up to 120 s for bootstrap and operator-named peers and 1800 s for
  others (src: src/pool/peer_link_rule.hpp:135-137).

| Binary | Peers dialed by default | Stratum work with no share-chain peer | Own share chain started? |
|--------|-------------------------|---------------------------------------|--------------------------|
| `c2pool-btc` | Compiled seed list on 9333; target 4 outbound (src: src/impl/btc/config_pool.hpp:212-223, src/c2pool/main_btc.cpp:1927-1939, 1950-1953) | Served once the embedded header chain gives a block template; with no peer the share gate holds only until the first dials have ended (src: src/c2pool/main_btc.cpp:3031-3040, src/core/stratum_server.cpp:3339, 3361) | Yes |
| `c2pool-bch` | Compiled seed list on 9349; target 8 outbound (src: src/impl/bch/config_pool.hpp:255-263, src/impl/bch/node.hpp:1295-1297) | Held until the coin headers catch up (header IBD); with no peer the share gate holds only until the first dials have ended (src: src/impl/bch/pool_entrypoint.hpp:326, src/impl/bch/stratum/work_source.cpp:221-229) | Yes |
| `c2pool-dgb` | Compiled seed list on 5024, `dgb.voidbind.com` on 9435; target 4 outbound (src: src/impl/dgb/config_pool.hpp:151-156, src/c2pool/main_dgb.cpp:1014) | **Held on mainnet**: miners are refused while the node has no share-chain peer (src: src/impl/dgb/stratum_work_gate.hpp:67-72, src/c2pool/main_dgb.cpp:2341, 2362) | No (mainnet) |
| `c2pool-dash` | **None**: no compiled seeds; only `--addnode` / `--connect` and peers saved in `addrs.json` (src: src/c2pool/main_dash.cpp:1772-1774, 1809-1810) | Served once the embedded coin state can build a template; with no peer the share gate holds only until the first dials have ended (src: src/c2pool/main_dash.cpp:5768-5772, src/impl/dash/stratum/work_source.cpp:2657) | Yes |
| `c2pool-bip110` | No share chain unless `--bip110-sharechain`; with it, `bip110.voidbind.com:9337` and `109.123.238.32:9337`, target 4 (src: src/c2pool/main_bip110.cpp:790-791, 652-654, src/impl/bip110/pool/config_pool.hpp:141-144) | Held while the header chain syncs; with `--bip110-sharechain` and no peer the share gate holds only until the first dials have ended (src: src/c2pool/main_bip110.cpp:815-816, src/impl/bip110/stratum/work_source.cpp:112-119) | Yes, with `--bip110-sharechain` |

**The share gate.** `c2pool-dash`, `c2pool-btc`, `c2pool-bch` and
`c2pool-bip110` (with `--bip110-sharechain`) refuse miners while the node has
no best share and still asks its peers for one: a connected peer names a best
share this node lacks, or stored shares wait for a missing parent. A login
gets `p2pool is downloading shares` (error 24), so a rig goes to its next
pool; sessions already open are closed after 15 s; the log reads
`[<coin>-STRATUM] work held, miners refused: p2pool is downloading shares`.
The hold ends with the first verified share, or once three requests for each
share asked for have failed, sent at least 15 s apart (30 s of empty answers,
45 s at a silent peer); then the node serves and may start its own chain. It
does not hold with no peer connected, with peers that name no best share, or
after a restart with a verified chain in the store. A node that starts with an
empty store and dials peers gives no work either (`p2pool is not connected to
any peers`) until one of them has answered or all these dials have ended: 10 s
when nobody answers, 20 s when a peer accepts and stays silent. While a peer
is connected only a verified share is a best share. A block solved on a job
from before a hold is submitted as always (src: src/core/share_gate.hpp,
src/pool/share_gate_wiring.hpp).

Details per binary:

- **`c2pool-btc`.** With an empty share chain and no peer, the best share is
  `uint256::ZERO` (src: src/impl/btc/node.cpp:1467-1469), so the first share
  is a genesis share (`absheight = 1`) (src: src/c2pool/main_btc.cpp:2482-2487).
  It then builds on its own head and logs `[best_share] using RAW head
  (genesis, no peers)` (src: src/impl/btc/node.cpp:1482). Once a peer
  connects, it waits for a verified chain (`[best_share] waiting for verified
  chain`) and then takes the verified head with the most work; a switch is
  logged as `[SUPERSEDE] head FLIPPED to challenger chain` (src:
  src/impl/btc/node.cpp:1458-1464, 2724). While the outbound shortfall
  persists, a seed-escalation step adds public Bitcoin coin-network seeds
  (port 8333) to the share-chain address book; `--sharechain-addnode` or
  `--network-id` turns it off (src: src/c2pool/main_btc.cpp:1954-1960,
  src/impl/btc/coin/chain_seeds.hpp:63-71). The status line shows
  `Peers: 0 (0 incoming)` (src: src/impl/btc/node.cpp:2959).
- **`c2pool-bch`.** Same rule: no peer and an empty chain give a genesis
  share (`absheight = 1`), and the node builds on its own head, logging
  `[best_share] using RAW head (genesis, no peers)` (src:
  src/impl/bch/node.cpp:1245-1277, src/impl/bch/pool_entrypoint.hpp:392-393,
  543). Once a peer connects it logs `[best_share] waiting for verified chain`
  until a verified head exists (src: src/impl/bch/node.cpp:1251-1258). While
  the headers sync, the log reads `[BCH-STRATUM] header IBD (height X of Y) --
  jobs held until the headers catch up` (src:
  src/impl/bch/stratum/work_source.cpp:228-229).
- **`c2pool-dgb`.** On mainnet the work gate holds jobs for three reasons,
  checked in this order: `p2pool is not connected to any peers`, `lost
  contact with digibyted` (no servable template for 60 s), and `p2pool is
  downloading shares` (no verified best share) (src:
  src/impl/dgb/stratum_work_gate.hpp:50, 67-72). While held,
  `mining.authorize` is refused with that reason, sessions already open are
  closed after 15 s, and the log reads `[DGB-STRATUM] work held, miners
  refused: <reason>` (src: src/impl/dgb/stratum/work_source.cpp:901-905, 526;
  src/impl/dgb/stratum_work_gate.hpp:52, 159). The peer requirement is off
  only on testnet and regtest (src: src/c2pool/main_dgb.cpp:2341), so the
  genesis path in `best_share_hash` (src: src/impl/dgb/node.cpp:1203-1215)
  is not reached on mainnet.
- **`c2pool-dash`.** A fresh data directory started without `--addnode` or
  `--connect` has no share-chain address to dial: the public-default mode
  adds none, and the `--net dash-v36` seed list is empty too (src:
  src/c2pool/main_dash.cpp:1809-1810, src/impl/dash/config_pool.hpp:768-771).
  Learned peers are kept in `<data dir>/<net>/addrs.json` (src:
  src/core/addr_store.hpp:56, 67). The `[run] outbound dialing started` line
  is printed only when there is a seed to dial (src:
  src/c2pool/main_dash.cpp:1946-1949). With no peer, the node mints on its
  own chain from genesis; once a peer connects it builds only on a verified
  head, and the share gate says whether it may start a chain (src: src/impl/dash/mint_runloop.hpp:1809-1816,
  src/impl/dash/share_producer.hpp:565). The public example above passes
  `--addnode <sharechain-peer>:8999`, and
  [Run your own node](#run-your-own-node-recommended) gives the public peers
  of both Dash share chains.
- **`c2pool-bip110`.** Without `--bip110-sharechain` it is a header follower
  with Stratum and no share chain: `M3 sharechain DISABLED ... nothing minted,
  no sharechain node` (src: src/c2pool/main_bip110.cpp:790-791). With it and
  no peer and an empty store, the best share is `uint256::ZERO` and the first
  share starts a chain (src: src/impl/bip110/pool/node.cpp:1343-1359). Coin-seed escalation is off on
  this binary (src: src/c2pool/main_bip110.cpp:654). When a peer's chain
  wins the work election, miners' jobs are refreshed (src:
  src/impl/bip110/pool/node.cpp:2620-2624).
- **A chain minted alone.** A node that minted a chain of its own while
  alone does not stay on it once peers deliver a better one: it switches
  through the normal share-chain election. On each `think()` pass it scores
  every verified chain tail, first by its verified length, counted up to
  `CHAIN_LENGTH` shares; then by a work rate, the verified work of the newest
  15/16 of the window divided by the age of the coin blocks that the oldest
  `CHAIN_LENGTH`/16 shares build on; then by the work of the tail's best head
  (src: src/impl/btc/share_tracker.hpp:65-76, 812-873, 1510-1568). Within
  the winning tail the heads are ranked by work, and the node builds new
  shares only on the winner (src: src/impl/btc/share_tracker.hpp:1584-1650;
  src/impl/btc/node.cpp:1401-1422). The shares it minted alone are not on
  the peer chain, so they earn nothing there: payouts are computed from the
  share chain (src: README.md:691-693). The other binaries score chains the
  same way (src: src/impl/ltc/share_tracker.hpp:63;
  src/impl/bch/share_tracker.hpp:283; src/impl/dgb/share_tracker.hpp:75;
  src/impl/dash/share_tracker.hpp:66;
  src/impl/bip110/pool/share_tracker.hpp:68).

---

## Merged mining

LTC and DOGE have built-in embedded nodes (enabled by default).
Other chains need their daemon running externally.

| Coin | chain_id | Backend | `--merged` example |
|------|----------|---------|---------------------|
| DOGE | 98 | **Embedded node** | auto-configured |
| PEP | 63 | External | `PEP:63:127.0.0.1:29377:user:pass` |
| BELLS | 16 | External | `BELLS:16:127.0.0.1:19918:user:pass` |
| LKY | 8211 | External | `LKY:8211:127.0.0.1:9916:user:pass` |
| JKC | 8224 | External | `JKC:8224:127.0.0.1:9770:user:pass` |
| SHIC | 74 | External | `SHIC:74:127.0.0.1:33863:user:pass` |
| DINGO | 50 (mainnet) | External | `DINGO:50:HOST:PORT:user:pass` |

DOGE merged mining activates automatically when `--embedded-doge` is on (default).
External daemons use `createauxblock`/`submitauxblock` RPC. Every chain reached
over RPC except DOGE needs `--merged-payout-address SYMBOL:ADDRESS` (an address
of that chain for `createauxblock`; the merged coinbase itself pays PPLNS), or it
is not mined. Exempt: DGB and any chain c2pool has no address parameters for,
which keep their RPC backend without one (as before).

### Who is paid on a merged chain (`c2pool-ltc`, sharechain mode)

The miner's stratum login decides, per merged chain. The payout a share
carries (its LTC payout key and its merged addresses) is fixed when its job is
built and committed in the job's coinbase, as in p2pool.

1. **An LTC address and no address for a merged chain** — the chain pays the
   LTC address's key (its hash160): P2PKH and P2WPKH as P2PKH, P2SH as P2SH.
   A P2SH login without an explicit merged address is warned: if it is a
   segwit-wrapped wallet address (P2SH-P2WPKH/P2WSH, e.g. `M...`), give your
   DOGE address explicitly (`LTC_ADDRESS,DOGE_ADDRESS`); on DOGE (no segwit)
   such an output becomes spendable by anyone once the redeem script is
   public. The dashboard's workers list shows "P2SH address: if
   segwit-wrapped, give a DOGE address". A legacy P2SH (a multisig, the
   pool's own donation script among them) spends on DOGE as it does on LTC.
2. **An address given for the chain** — paid as given: the comma form
   `LTCADDR,MERGEDADDR` (also `|`, `;`, space), the slash form
   `LTCADDR/CHAIN_ID:ADDR` (repeatable), `mining.set_merged_addresses`, a
   swapped `MERGEDADDR,LTCADDR`, or a merged chain's address as the whole login
   (the LTC payout then uses its hash160). With one merged chain configured a
   second address no chain identifies goes to that chain (as before).
3. **An address that cannot be given to exactly one configured chain** never
   loses the miner's work: it is ignored, with a warning in the log, and the
   chains get the LTC address's key (never a guess between chains):
   - not an address at all (bad checksum, junk; comma or slash form, or
     `mining.set_merged_addresses`) — as p2pool does;
   - with several merged chains, an address two of them could take (shared
     version bytes: DOGE P2PKH is Bellscoin P2SH; P2SH 22 is DOGE, PEP and
     SHIC; LKY's P2PKH 47 is Junkcoin's regtest one; on testnet DOGE, PEP, LKY
     and SHIC all use P2PKH 113 and P2SH 196), or that none of them
     identifies. Name the chain with the slash form, e.g.
     `LTCADDR/98:DOGEADDR/63:PEPADDR`.
4. **Empty login, or an LTC address that is invalid or another coin's** — the
   login is accepted and its shares are redistributed by `--redistribute`
   (`split|pplns|fee|boost|donate`, see [Configuration reference](#configuration-reference-ltc-binary)).
   The default, `split`, pays every such share 50% to the node owner and 50%
   to the donation: the share pays the node owner (`--node-owner-address`, else
   `--address`) with donation 32768/65535 instead of `--give-author`'s, so
   PPLNS gives the owner and the donation half of its weight each, on LTC and
   on every merged chain the share names no address for (the owner's merged
   address there: `--node-owner-merged-address` for DOGE, else the owner's key
   converted; a P2SH owner key is not converted, that chain's half goes to the
   donation). Without a usable owner address the node keeps the old `pplns`
   behaviour, or the other terms of a hybrid spec (logged once at startup). The job sent right after
   `mining.subscribe`, built before the login, is such work too: a share found
   on it and submitted after the authorize pays the owner and the donation the
   same way. With the other modes, as p2pool does: the LTC payout goes to the
   recipient the mode picks, and
   every merged chain the share names no address for gets that recipient's key
   (the node owner's merged addresses when it is the owner) — written into the
   share, so every node derives the same payout. Attributable work is never
   halved (p2pool's "case 4", extended): a login whose LTC address is invalid,
   empty or another coin's, or one a V36 share cannot carry (P2WSH/P2TR: a
   32-byte witness program, while a share carries a 20-byte payout hash), and
   that names a merged address has its LTC payout paid to that address's key,
   with the node's normal donation; the merged addresses are paid as given.
   The address must be one the login named (comma or slash form, a
   re-authorize of the same LTC address, `mining.set_merged_addresses` after
   the authorize, or before the first authorize of a new connection), of a
   configured merged chain on this network, in a legacy form: P2PKH (paid as
   P2PKH) or P2SH (paid as P2SH); a bech32 merged address does not count.
   DOGE's is used if named, else the lowest configured chain id's. The
   workers list shows "address invalid → parent paid to the DOGE address's
   key" or "P2WSH/P2TR address → parent paid to the DOGE address's key"
   ("the chain_id=N address's key" for another chain). An address set while
   another login was accepted on the connection never counts. A login naming
   no usable address is redistributed as above, with a warning in the log
   ("address invalid → redistributed", "P2WSH/P2TR address → redistributed"
   in the workers list). A swapped
   pair whose first address is not valid (`DOGE-with-bad-checksum,LTCADDR`)
   pays the valid LTC address, as before.

A re-authorize on the same connection with the same LTC address and no merged
address keeps the merged addresses the previous login gave; with another LTC
address nothing of the previous login is kept (only
`mining.set_merged_addresses` carries over), and the connection gets new work
at once. While the merged chains are still being set up at startup, logins are
refused with "merged mining not ready yet; retry".

Merged payouts are derived from the sharechain, share by share, by the
share's version:

- **V36 shares** keep the rule of p2pool and of earlier c2pool: the share's own
  merged address for the chain, else the first merged address this node has
  seen in a V36 share of the same parent script ("Tier 1.5"), else its parent
  key (P2PKH/P2WPKH as P2PKH, P2SH as P2SH). The V36 shares in the window at
  the flag day keep exactly these payouts: nothing moves at the switch.
- **Share version 3601** (the shares every node makes from the flag day on) is
  resolved from the share alone: its own merged address for the chain, else
  its own parent key (P2PKH/P2WPKH as P2PKH, P2SH as P2SH). A 3601 share
  neither feeds nor uses Tier 1.5, so one share's merged address never pays
  for another share and every node derives the same payout whatever order it
  received the shares in (Tier 1.5 depended on that order, and one share
  naming another miner's parent script could take that miner's address-less
  shares).

The merged coinbase c2pool builds (every chain in multiaddress mode: DOGE
under LTC, and under DGB once its payout provider lands; NMC under BTC; the
other LTC aux chains) ends with its
donation output, which takes the donation and the PPLNS rounding remainder
(at least 1 satoshi). It pays one P2PKH key on every chain: script
`76a914 20cb5c22b1e4d5947e5c112c7696b51ad9af3c61 88ac`, on DOGE
`D88Vn6Dyct7DKfVCfR3syHkjyNx9gEyyiv` (testnet
`nXBZW6xtYrZwCe4PhEhLDhM3DFLSd1pa1R`), the key c2pool-dash donates to. It is
not the parent share's combined P2SH donation, which the LTC/BTC/DGB coinbase
keeps. A merged payout to that combined P2SH (a share redistributed by
`--redistribute donate`, a P2WSH/P2TR `--node-owner-address` without a merged
address) is added to the donation output, never paid as a miner output. A
`createauxblock`-mode chain's coinbase is its daemon's and has no donation
output.

c2pool nodes do not re-derive each other's merged coinbases, so the rule
decides no share's validity, and neither does the merged donation. Python
p2pool V36 nodes do re-derive the DOGE coinbase, with the combined P2SH as its
donation: on LTC testnet, whose shares stay V36 (no flag day), a Python V36
node rejects the c2pool shares that carry a DOGE block. A P2SH `--node-owner-address` without
`--node-owner-merged-address` is paid as the same P2SH on the merged chains,
with the same segwit-wrapped warning at startup. `--solo` / `--custodial` merged payouts do not use per-miner
merged addresses, and `c2pool-btc` (NMC) and `c2pool-dgb` (DOGE) do not carry
them.

#### Share version 3601 (flag day)

From a fixed time (the flag day, set in the release: `ltc::PoolConfig::
V3601_ACTIVATION_TIME`; mainnet **2026-11-13 00:00:00 UTC** from v0.2.12.1,
testnet unscheduled) every share is a **share version 3601** share: the V36
share format under share type 3601. It is not voted through the AutoRatchet:
a share's version follows from its own timestamp. A share timestamped at or
after the flag day must be a 3601 share, one before it must not be, and a 3601
share's child is a 3601 share; the switch does not go through the 60%
upgraded-hash-power gate (the V35 → V36 switch keeps it). What 3601 changes:

- the merged payout rule above (V36 shares keep theirs);
- the AuxPoW commitment of a share carrying several merged chains must be the
  tree over exactly the blocks it carries (counted only, for V36 shares);
- c2pool advertises protocol 3601. From the flag day a peer below it (p2pool,
  c2pool before v0.2.12) is disconnected and refused, without a ban: it cannot
  load a 3601 share and its own V36 shares are invalid from then on. Such a
  node logs "version unsupported" for the 3601 shares it is sent before the
  disconnect and is left on a sharechain of its own. A node older than c2pool
  v0.2.12.1 is no longer on the LTC share chain: **upgrade it to the latest
  release**. p2pool is not supported.
  Our log says "peer ... is too old for share version 3601 ...: peer too old,
  upgrade to c2pool v0.2.12".

`--v3601-activation-time UNIX` moves the flag day on testnet or a private
`--network-id` chain only (every node of the chain must use the same time); a
mainnet node always uses the compiled one.

#### Logins resolved differently with several merged chains

With one merged chain configured (DOGE alone, the default) every login is
resolved as before (except an address that is not an address at all, now
ignored as p2pool does). With two or more (e.g. DOGE + PEP), where the server
before v0.2.12 gave an address to one chain by guessing, it is now
ignored with a warning and the chains get the LTC address's key (as in case 1):

- a second address of a version two configured chains share: a P2SH `9.../A...`
  (22: DOGE, PEP, SHIC), a DOGE `D...` with Bellscoin configured (Bellscoin's
  P2SH is 30), an LKY `L...` (47) with Junkcoin configured; on testnet any
  DOGE/PEP/LKY/SHIC address (113, 196);
- such an address as the only address (the "case 5" primary: the LTC payout
  uses its key) or as the first of a swapped pair;
- a second address no configured chain identifies: another LTC address, a
  Bitcoin address, an address of a chain that is not configured, or one of
  another network (a DOGE testnet address on mainnet).

Name the chain explicitly, e.g. `LTCADDR/98:DOGEADDR/63:PEPADDR`.

**DigiByte Scrypt** is its own parent chain with its own binary and sharechain:
`c2pool-dgb` (`src/c2pool/main_dgb.cpp`, sharechain port 5024). It is not
selected through the LTC binary — `--net digibyte` on `c2pool-ltc` is the LTC
binary's legacy chain selector (`--net CHAIN`, `main_ltc.cpp` usage text), not
the DGB pool. See [c2pool-dgb](#c2pool-dgb--digibyte-scrypt) below.

---

## Ports

| Port | Purpose |
|------|---------|
| 9326 | P2Pool sharechain (peer-to-peer) |
| 9327 | Stratum mining (with `--stratum-http` on, also the read-only REST API; see below) |
| 8080 | Web dashboard + REST API |

**The REST API on the stratum port.** python p2pool served its web API on
the worker port, and tools written for p2pool may read
`http://host:9327/global_stats` there. When `--stratum-http` is on, c2pool answers
such a request on the stratum port too: the stratum server looks at the first
line of a connection, and an
HTTP request line hands the connection to the web server's own request
handler. Same routes and JSON as the web port, but strictly read-only: GET and
HEAD only (other methods get 405), every local-only route
(`/control/*`, `/web/log`, `/logs/export`,
`/api/config*`, `/api/admin/*`, ...) answers 403 there whatever the client's
address, the event stream answers 405, and the connection closes
after one response. Stratum lines are served exactly as before. An HTTP
connection is not a miner session, but it counts toward
`--max-stratum-connections` and the per-IP cap while open. At the stratum
handshake deadline the stratum side shuts the connection down and nothing more
is read or written; the slot is released when the HTTP side closes it. The
response write is closed at write start + the web idle timeout (30 s by
default; 30 s when that timeout is 0) if that comes first. At most
`--stratum-http-budget` (default 16, and at most
`--max-stratum-connections` minus 1) HTTP requests are in progress on the
stratum port at once, at most `--stratum-http-per-ip` (default 6) from one
address (one /64 for IPv6); the others are answered 503 and close at once.
`--stratum-http-budget 0` answers every HTTP request on the stratum port with
503; `--stratum-http-per-ip 0` sets no limit below the budget.
`--stratum-http=true|false|auto` (settings key `stratum.http`, same values;
also on/off/yes/no/1/0), default `false`; `auto`: on when the web server binds `::`,
binds `0.0.0.0` and the stratum listener an IPv4 address, or binds the stratum
listener's own non-loopback address; off when it binds `127.0.0.1` / `::1`
behind a reverse proxy, binds one LAN or VPN address while the stratum port
binds wider, binds `0.0.0.0` while the stratum port binds IPv6, or is disabled.
`auto` cannot see a firewall, a cloud security group or a container that
publishes only the stratum port: if the web port is closed that way, do not
use `auto`; keep `--stratum-http=false` (the default). The startup log says which:
`stratum HTTP: ON (web bound to 0.0.0.0)` or
`stratum HTTP: OFF (web bound to 10.8.0.1, stratum to 0.0.0.0)`.

<a id="local-only-routes"></a>
**Local-only routes.** `/api/explorer/*`, `/api/config*`, `/api/admin/*`, `/api/tx-inject*`, `/api/utxo/scan`, `/mempool_entry`, `/control/*`, `/web/log` and `/logs/export` answer 403 unless every rule below holds; the JSON-RPC methods `setmessageblob`, `getblockcandidate` and the explorer's then give an error or their not-enabled answer (on c2pool-dash `getblockchaininfo` and `getblockhash` answer any client), routes that list peers show their addresses masked, `/merged_stats` has no `rpc_host`, and `/api/coin_peers` lists only public peers the node does not use now.

- **Direct local request.** It comes from a loopback address (IPv4-mapped included) and carries none of the headers `X-Forwarded-For`, `Forwarded`, `X-Real-IP`, `X-Forwarded-Host`, `X-Forwarded-Proto`, `Via`, `X-Forwarded-Server`, `X-Original-Forwarded-For`, `X-Client-IP`, `True-Client-IP`, `CF-Connecting-IP`, `Fastly-Client-IP`; a request on the stratum port is never one. A reverse proxy on the same host must add one of those headers (Caddy `reverse_proxy` adds `X-Forwarded-For` by default; nginx needs `proxy_set_header X-Forwarded-For $remote_addr;`, HAProxy `option forwardfor`), or must not pass those routes. A request through a TCP-level forwarder on the same host (`ssh -L`, socat, stunnel, nginx `stream`, HAProxy `mode tcp`) is a direct local request.
- **Host.** `localhost`, a `127.0.0.0/8` address or `[::1]`, with any port, or a name given with `--web-local-host NAME` (repeatable).
- **Same origin.** `Origin` and `Sec-Fetch-Site`, when present, are the same origin's.
- **Node token.** `Authorization: Basic` with any user name and the token as the password: `printf 'user = ":%s"\n' "$(cat ~/.c2pool/web-admin.token)" | curl --noproxy '*' -K - http://127.0.0.1:8080/api/config`. The node writes the token (64 hex characters) to `<data-dir>/web-admin.token`, readable by its user only, on the first start and keeps it across restarts; to replace it, delete the file and restart the node. Nodes that share a data directory share the token. A file with another mode or owner, or with other content, is left as it is: the log names the path and the reason, and these routes answer 403. Keep the data directory on a filesystem with file modes: on one without them (exFAT, some CIFS and container mounts) the file is never mode 0600. On Windows the file takes the access rights of the data directory: keep it under the user profile.

`getwork`, `submitwork`, `getblocktemplate`, `submitblock` and `mining.submit` need the first three rules only, no token. The `/api/admin/*` routes that change state answer `POST` only. No answer on these routes carries a CORS header, with or without `--cors-origin`. The dashboard sends no token, so a browser on the node's host shows peer addresses masked too.

`scripts/c2pool-admin` and `explorer/explorer.py` read `~/.c2pool/web-admin.token` themselves. For another file, or a URL that does not name this host, give the file with `C2POOL_TOKEN_FILE` or `--c2pool-token-file`. When they run as another user than the node, give them a copy of the file that their user can read (the node's own file stays mode 0600), and copy it again after you replace the token. For a remote node, forward the port (`ssh -L 8080:127.0.0.1:8080 user@host`; any local port works) and give them a copy of the token file. `--web-local-auth loopback` (settings key `web.local_auth`) drops the token rule; it is removed in the next release. `c2pool-qt` and the `c2wallet-qt` companion send the token too: [ui/c2pool-qt](ui/c2pool-qt/README.md#node-token), [ui/c2wallet-qt](ui/c2wallet-qt/README.md).

**TLS stratum (`stratum+ssl://`).** On a plain stratum connection a miner
cannot tell who sends it work: anything on the path (a hijacked route or DNS
name, a middlebox) can pose as the pool and take the hashrate. Firmware that
speaks `stratum+ssl://` (Braiins OS and others) verifies the pool's
certificate instead. `--stratum-tls [HOST:]PORT` opens a second stratum
listener that speaks TLS; `PORT` alone binds the plain stratum listener's
address (`--stratum` host; on LTC `--http-host`). It needs
`--stratum-tls-cert FILE` (PEM, the full chain, leaf first, e.g. Let's
Encrypt's `fullchain.pem`) and `--stratum-tls-key FILE` (PEM, not
passphrase-protected, e.g. `privkey.pem`); settings keys `stratum.tls_bind`,
`stratum.tls_cert`, `stratum.tls_key` (LTC YAML `stratum_tls`,
`stratum_tls_cert`, `stratum_tls_key`). Without `--stratum-tls` nothing
changes.
- After the TLS handshake a connection is an ordinary stratum session of the
  same server: the same JSON-RPC, vardiff and job handling, the same
  `--max-stratum-connections` and per-IP caps (counted together with the
  plain port, keyed on the real remote address), refusal log, drain mode,
  miner list and dashboard rows.
- TLS 1.2 and 1.3 only (TLS 1.2: ECDHE with AES-GCM or ChaCha20-Poly1305), no
  compression, no renegotiation, no session resumption, no client
  certificates. A handshake not done 10 s after the accept, or one that fails
  (a plaintext client on the TLS port), closes the connection; failures are
  counted and logged at most once a minute.
- A TLS handshake costs CPU on the thread that also runs the sharechain and
  the templates, so new TLS connections are limited before it: 200 a second
  from all addresses (400 back to back after a quiet spell), 5 a second from
  one address or IPv6 /64 (20 back to back; `--stratum-tls-rate-per-ip R`,
  `--stratum-tls-burst-per-ip N`), and at most 32 handshakes in progress, 8
  from one address (`--stratum-tls-handshakes N`,
  `--stratum-tls-handshakes-per-ip N`; settings keys `stratum.tls_rate_per_ip`,
  `stratum.tls_burst_per_ip`, `stratum.tls_handshakes`,
  `stratum.tls_handshakes_per_ip`; 0 = no limit). Raise the per-address values
  for a farm behind one NAT or a local proxy. At the handshake limit a new
  connection evicts the oldest handshake that has been in progress for 1.5 s
  or more (counted as a failed handshake); with none that old, the new one is
  closed. A connection over a limit is closed at the accept, counted, and
  logged rate-limited like the other refusals (counted per address, one /64
  for IPv6); a refusal by the handshake limit spends no rate token. The plain
  stratum port is not limited. A connection that has sent no byte 3 s after
  the accept is closed, whatever the 10 s handshake bound. Prefer an ECDSA
  P-256 certificate (certbot `--key-type ecdsa`): its handshake costs the
  server several times less than RSA-2048.
- Renewals: the certificate and key are read again when either file's
  modification time or size changes (checked at each new connection), and on
  `SIGHUP` (`kill -HUP <pid>`, e.g. from a certbot deploy hook). New
  connections get the new pair; open ones keep theirs. A pair that does not
  load (for instance the certificate renewed but not yet the key) is logged
  and the last good pair stays in use. The key file must be readable by the
  user c2pool runs as.
- HTTP on the stratum port (`--stratum-http`) is answered on the plain port
  only.
- A bad set (one flag without the others, a host that is not an IP address, a
  certificate or key that does not load) is refused at start. A build without
  OpenSSL (CMake `-DC2POOL_STRATUM_TLS=OFF`; the default on macOS and Windows
  for now) refuses the three flags; `--version` says `tls=on` or `tls=off`,
  then `openssl=<version>` (the OpenSSL the binary links; `openssl=none`
  without TLS). The Linux release packages link a pinned OpenSSL
  (`scripts/ci/build_linux_openssl.sh`).
  The startup log names the listener and the certificate: `stratum TLS:
  listening on 0.0.0.0:3334 (stratum+ssl://, TLS 1.2+; subject
  /CN=pool.example.org, valid until ...)`, with a warning when the
  certificate is expired or not yet valid, or the key file is readable by
  others or writable by anyone but its owner (group read, as in Debian's
  `root:ssl-cert` 0640, is fine). If the TLS port cannot be bound, that is logged as an error
  and the node runs on without it, as for the plain stratum port. Given to a
  mode that opens no stratum listener (DASH, DGB or BIP110 without `--run`, BCH
  without `--pool`, LTC with `--sharechain`), the flags are warned about and
  have no effect.

Per-coin binaries use their own defaults. For DASH: sharechain 8999 on the v16
network and **8998** on the v36 network (`--net dash-v36`); a private
`--network-id` chain keeps 8999 (18999 on testnet).

---

## Configuration

### Settings file (TOML) — all binaries

Every node binary resolves its launch configuration in three layers
(`src/core/settings_cli.hpp`): **compiled defaults (L0) < settings file (L1) <
command line (L2)**. The CLI always wins, even over a money-class key that the
file has acknowledged. The catalog of every key and its per-binary CLI spelling
is `src/core/param_catalog.inc`. Commented example files for c2pool-ltc, -dash,
-btc, -bch and -dgb, checked against the release binaries, are in
[config/examples/](config/examples/).

| Flag | Binaries | Behaviour |
|------|----------|-----------|
| `--settings PATH` | ltc, dash, btc, dgb, bch | Explicit settings-file path. The file **must exist** — a typo is fatal (exit 78), it never falls through silently. Omitted: `<data-dir>/c2pool.toml` is loaded if present, else the run is pure compiled+CLI. (`settings_cli.hpp` `resolve_settings_path`) |
| `--dump-resolved-config` | ltc, dash, btc, dgb, bch | Print the fully resolved config with the source of every key (compiled / file / CLI) between `=== RESOLVED CONFIG BEGIN ===` / `END` markers, then exit 0 **without starting the node**. Works with no coin endpoint configured. |
| `--ack-money-settings` | ltc, dash, btc, dgb, bch | Compute and print the money-ack hash for the resolved settings file, then exit. Requires a settings file (`--settings PATH` or the data-dir default); exit 78 otherwise. |
| `--data-dir PATH` | ltc, dash, btc, dgb, bch | Root all per-instance state (sharechain LevelDB, addr store, logs, …) under `PATH` (default `~/.c2pool`). Handled before the settings probe, so the default `c2pool.toml` is looked up under the final data dir. Requires a non-empty, non-flag argument (exit 1 otherwise). |
| `--analytics-id ID` | ltc, dash, btc, dgb, bch, bip110 | Off by default. Google Analytics (GA4) page views, only after the visitor accepts the consent bar, with addresses and query strings stripped; the operator is responsible for the privacy notice. Settings key `web.analytics_id` (`[<coin>.web] analytics_id`, not on bip110, which reads no settings file); the CLI wins. See [Google Analytics tag](#google-analytics-tag). |
| `--web-local-auth token\|loopback` | ltc, dash, btc, dgb, bch, bip110 | How [local-only routes](#local-only-routes) are authorised. `token` (default): a loopback request with the token from `<data-dir>/web-admin.token` (HTTP Basic, any user name). `loopback`: a loopback request without the token; removed in the next release. Settings key `web.local_auth` (`[<coin>.web] local_auth`, not on bip110); the CLI wins. |
| `--web-local-host NAME` | ltc, dash, btc, dgb, bch, bip110 | Also accept NAME as a local `Host` on [local-only routes](#local-only-routes) (repeatable; default `localhost`, `127.0.0.0/8`, `[::1]`). A host name or an IP address, no port. Command line only. |

**Money gate.** A settings file can never silently arm a money-class key
(`MONEY_*` rows in the catalog: fees, donation, payout addresses, network
identity, `embedded.null_arm`, …). A file that sets such a key without a
matching `[gate].money_ack_hash` is refused and the node exits 78 (`EX_CONFIG`)
before anything starts (`src/core/settings_file.hpp`). Run
`--ack-money-settings` to obtain the hash for the file as it stands, put it in
`[gate].money_ack_hash`, and the file is accepted; any later edit to a money key
invalidates the hash.

#### Google Analytics tag

**Off by default.** Nothing is added to any page unless the operator sets
`--analytics-id G-XXXXXXXXXX` (or `web.analytics_id` in the settings file). Then
the node puts a Google Analytics (GA4) tag and a consent bar into the HTML pages
it serves (`src/core/analytics_tag.hpp`, one helper for every page).

- **What is collected: GA4 page views only, and only after consent.** Before a
  visitor accepts there is no contact with Google at all: the page carries no
  external script, and Google's script (`gtag.js`) is not loaded, so not even the
  visitor's IP address or browser reaches Google, and no cookie is set. On Decline,
  or with no answer, it is never loaded. On Accept (or on a later visit after an
  Accept) the page creates the one `gtag.js` script element, with no referrer,
  then sets every Consent Mode type (`analytics_storage`, `ad_storage`,
  `ad_user_data`, `ad_personalization`) to `denied`, grants `analytics_storage`,
  and makes the config call (`send_page_view: false`) and the one `page_view`.
- **Addresses and query strings are stripped.** The page view carries an
  explicit `page_location`, `page_path`, `page_referrer` and `page_title`, never
  the raw URL: the query string and fragment are dropped, and any path segment
  that holds 20 or more letters and digits in a row (an address), or follows a
  per-miner route, becomes `:addr` (`/miner_payouts/<address>` →
  `/miner_payouts/:addr`, `/miner.html?address=<address>` → `/miner.html`). The
  page's referrer policy is `no-referrer`, so no request carries the raw URL.
- **Consent bar.** A small bar at the bottom reads "This site uses Google
  Analytics cookies to count visits." with **Accept** and **Decline**. Accept
  grants `analytics_storage` only (no `ad_*` type is ever granted); Decline loads
  and sends nothing. The choice is kept in the browser's `localStorage`
  (`c2pool_ga_consent`) and the bar is not shown again. A page without `</body>`
  gets no bar, so it never loads or sends anything.
- **Never on** `/control/*`, `/api/*` (admin, config, tx-inject), `/web/log`,
  `/logs/*`, a request that carries a token, or a non-HTML response. A page
  without `</head>`, or one that already loads `gtag.js`, is left unchanged.
- **Only a measurement ID.** The value must be `G-` followed by 4–20 upper-case
  letters or digits (the legacy `UA-<digits>-<digits>` form is also accepted).
  A bad command-line value refuses the start (non-zero exit); a bad settings-file
  value (also the LTC YAML `analytics_id`) is logged as a warning and ignored.
- **Pages.** The dashboard's static `.html` / `.htm` files (also on the Stratum
  port with `--stratum-http`) and the generated pages of
  [`explorer/explorer.py`](#api-endpoints), which takes the same
  `--analytics-id ID` flag: pass it there too, since the explorer is a separate
  process.
- **The operator who enables it is responsible for their own privacy notice**
  (and for the GA4 property's settings). Turn off Enhanced measurement in the
  GA4 web stream: otherwise GA adds its own events after consent, and an
  outbound-click event carries the link URL, which can hold an address.

`c2pool-bip110` does not take `--settings` / `--data-dir` / `--dump-resolved-config`
(no `BIN_BIP110` alias for those rows in `param_catalog.inc`); its money
defaults are seeded from the catalog and overridden only by CLI flags
(`main_bip110.cpp` `main()`).

### Legacy YAML config (`--config`, LTC only, deprecated)

`--config FILE` loads a YAML overlay on the LTC binary only. It is catalogued as
`meta.config_yaml` — "DEPRECATED legacy YAML config overlay"
(`param_catalog.inc`) — and is kept this release for byte-identical behaviour of
existing YAML deployments. If both a `--config` YAML and a TOML settings file
resolve, the **TOML is skipped with a loud warning and the YAML wins** for this
release (`main_ltc.cpp`, M0b wiring block). Migrate to the TOML settings file;
the YAML path will be removed.

```bash
# Legacy (LTC only, deprecated)
./c2pool --config config/c2pool_mainnet.yaml
```

See [config/c2pool_mainnet.yaml](config/c2pool_mainnet.yaml) (mainnet) and
[config/c2pool_testnet.yaml](config/c2pool_testnet.yaml) (testnet) for the
legacy YAML key set.

### Configuration reference (LTC binary)

| CLI flag | YAML key | Default | Description |
|----------|----------|---------|-------------|
| `--version` | -- | | Print `c2pool-ltc <version> tls=on\|off openssl=<version\|none> embedded=ltc,doge,nmc` (the TLS listener, the OpenSSL it links, and the coins with an embedded node in this binary) and exit |
| `--integrated` | `integrated` | **true** | Full P2P pool mode |
| `--solo` | `solo` | false | Solo pool (no sharechain) |
| `--custodial` | `custodial` | false | Custodial pool (single-address coinbase) |
| `--sharechain` | `sharechain` | false | P2P node only (no mining) |
| `--standalone` | -- | false | Legacy solo (RPC daemon, no embedded node) |
| `--embedded-ltc` | `embedded_ltc` | **true** | Embedded LTC template node |
| `--no-embedded-ltc` | | | Disable embedded LTC, use RPC daemon |
| `--embedded-doge` | `embedded_doge` | **true** | Embedded DOGE template node for merged mining |
| `--no-embedded-doge` | | | Disable embedded DOGE: no DOGE P2P connection or DNS seed lookup, also when a `--merged DOGE:...` RPC spec is given (DOGE is then mined over that RPC only) |
| `--net` | -- | litecoin | LTC-binary chain selector (`--net CHAIN`; alias `--blockchain`). Not the way to run DGB/BTC/BCH/DASH pools — those are separate binaries |
| `--testnet` | `testnet` | false | Enable testnet mode |
| `--settings FILE` | -- | `<data-dir>/c2pool.toml` | TOML settings file (all binaries; see above) |
| `--dump-resolved-config` | -- | -- | Print resolved config with sources, exit 0 |
| `--ack-money-settings` | -- | -- | Print the money-ack hash for the settings file, exit |
| `--config FILE` | -- | -- | **Deprecated** legacy YAML overlay (LTC only); takes precedence over TOML this release |
| `--address` | `solo_address` | -- | Node operator payout address (optional) |
| `--give-author` | `donation_percentage` | 0.5 | Developer fee % (p2pool and p2pool-dash default: 1%) |
| `-f` / `--fee` | `node_owner_fee` | 0 | Node owner fee %: with that probability a job (decided when it is built, as p2pool does) is the owner's, on LTC and on every merged chain |
| `--node-owner-address` | `node_owner_address` | -- | Node owner payout address |
| `--redistribute` | `redistribute` | split | Mode: split/pplns/fee/boost/donate — where the shares of an empty, invalid or other-coin login (and of the job built before the login) go, on the parent and every merged chain (accepted, not refused; see [Who is paid on a merged chain](#who-is-paid-on-a-merged-chain-c2pool-ltc-sharechain-mode)). `split`: 50% node owner / 50% donation (each such share pays the owner with donation 32768/65535); pplns without a node-owner address |
| `--merged SYMBOL:CHAIN_ID:HOST:PORT:USER:PASS[:P2P_PORT]` | `merged` | DOGE:98 (embedded) | Merged-mined aux chain (repeatable) |
| `--merged-payout-address SYMBOL:ADDRESS` | `merged_payout_addresses` | DOGE built-in | That chain's address for `createauxblock` (required for every RPC chain but DOGE; DGB and chains without address parameters are exempt); the node owner's address on that chain for its node-fee shares (chains other than DOGE) (repeatable) |
| `--node-owner-merged-address` | `node_owner_merged_address` | -- | Node owner's DOGE address (alias `--merged-operator-address`, as in p2pool): the DOGE address written into the owner's own shares (node-fee shares, redistributed shares landing on the owner's key). Unset or not a DOGE address of the network: the owner's LTC key, converted (P2PKH/P2WPKH only; a P2SH `--node-owner-address` is not converted and the donation script is written, with a warning). It is not a payout-time redirect: peers derive the same payouts from the shares |
| `-n HOST:PORT` | `seed_nodes` | -- | Sharechain seed peer (repeatable) |
| `--startup-mode` | `startup_mode` | **wait** | Bootstrap: `wait`, `genesis`, `auto` |
| `--genesis` | | | Shortcut for `--startup-mode genesis` |
| `--wait-for-peers` | | | Shortcut for `--startup-mode wait` |
| `--header-checkpoint` | `header_checkpoint` | mainnet default | LTC header-chain starting point (`HEIGHT:HASH`) |
| `--doge-header-checkpoint` | `doge_header_checkpoint` | mainnet default | DOGE header-chain starting point |
| `--p2pool-port` | `port` | 9326 | P2P sharechain port |
| `-w` / `--worker-port` | `stratum_port` | 9327 | Stratum mining port |
| `--web-port` | `web_port` | 8080 | HTTP API / dashboard port |
| `--http-host` | `http_host` | 0.0.0.0 | HTTP bind address |
| `--stratum-http[=true\|false\|auto]` | `stratum_http` | false | Also answer the read-only REST API on the stratum port (python p2pool parity); auto = on when the HTTP bind address is not loopback (the LTC stratum port binds the same address) |
| `--stratum-http-budget N` | `stratum_http_budget` | 16 | HTTP requests in progress on the stratum port at once, at most N and at most max_stratum_connections - 1; others are answered 503 (0 = every HTTP request on the stratum port is answered 503) |
| `--stratum-http-per-ip N` | `stratum_http_per_ip` | 6 | HTTP requests in progress on the stratum port at once from one address, one /64 for IPv6: at most N; others are answered 503 (0 = no limit below `--stratum-http-budget`) |
| `--stratum-tls [HOST:]PORT` | `stratum_tls` | off | Second stratum listener speaking TLS (`stratum+ssl://`); PORT alone binds `--http-host`; same sessions and limits as the stratum port (see [Ports](#ports)) |
| `--stratum-tls-cert FILE` | `stratum_tls_cert` | -- | PEM certificate chain (leaf first) for `--stratum-tls`; re-read with the key when either file changes and on SIGHUP |
| `--stratum-tls-key FILE` | `stratum_tls_key` | -- | PEM private key for `--stratum-tls` (no passphrase) |
| `--stratum-tls-rate-per-ip R` / `--stratum-tls-burst-per-ip N` | `stratum_tls_rate_per_ip` / `stratum_tls_burst_per_ip` | 5 / 20 | TLS accepts a second from one address (IPv6 /64), and how many back to back (0 = no limit) |
| `--stratum-tls-handshakes N` / `--stratum-tls-handshakes-per-ip N` | `stratum_tls_handshakes` / `stratum_tls_handshakes_per_ip` | 32 / 8 | TLS handshakes in progress at once, in total and from one address (0 = no limit) |
| `--coind-address` | `ltc_rpc_host` | 127.0.0.1 | Coin daemon RPC host |
| `--coind-rpc-port` | `ltc_rpc_port` | auto | Coin daemon RPC port |
| `--rpcuser` | `ltc_rpc_user` | -- | RPC username |
| `--rpcpassword` | `ltc_rpc_password` | -- | RPC password |
| `--max-conns` | -- | 8 | Target outbound P2P peers |
| `--stratum-min-diff` | `min_difficulty` | 0.0005 | Vardiff floor |
| `--stratum-max-diff` | `max_difficulty` | 65536 | Vardiff ceiling |
| `--stratum-target-time` | `target_time` | 3.0 | Seconds between pseudoshares |
| `--no-vardiff` | `vardiff_enabled` | true | Disable auto-difficulty |
| `--max-coinbase-outputs` | `max_coinbase_outputs` | 4000 | Max coinbase outputs |
| `--max-stratum-connections` | `max_stratum_connections` | 100 | Max concurrent miners on this node (0 = unlimited) |
| `--max-stratum-connections-per-ip` | `max_stratum_connections_per_ip` | 0 | Max concurrent miners from one IP address (0 = unlimited). An IPv6 address counts by its /64, since one host can be handed a whole /64. Rigs behind one NAT share an address, so set it to at least the most rigs behind any one address. |
| `--network-id` | `network_id` | 0 | Private chain identifier (hex) |
| `--v3601-activation-time` | `sharechain.v3601_activation_time` | compiled | Share version 3601 flag day, unix time — testnet or a private `--network-id` chain only (see [Share version 3601](#share-version-3601-flag-day)) |
| `--log-level` | `log_level` | trace | trace/debug/info/warning/error |
| `--log-file` | `log_file` | debug.log | Log filename |
| `--log-rotation-mb` | `log_rotation_size_mb` | 100 | Log rotation threshold (MB) |
| `--log-max-mb` | `log_max_total_mb` | 1000 | Total size cap across all rotated log files (MB) |
| `--p2p-max-peers` | `p2p_max_peers` | 30 | Max total P2P peers |
| `--ban-duration` | `ban_duration` | 300 | P2P ban duration (seconds) |
| `--rss-limit-mb` | `rss_limit_mb` | 5000 | RSS memory abort limit (MB) |
| `--cors-origin` | `cors_origin` | -- | CORS Allow-Origin header; never sent on [local-only routes](#local-only-routes) |
| `--payout-window` | `payout_window_seconds` | 86400 | PPLNS window (seconds) |
| `--storage-save-interval` | `storage_save_interval` | 300 | Sharechain save interval |
| `--dashboard-dir` | `dashboard_dir` | web-static | Static dashboard directory |
| `--analytics-id` | `analytics_id` | -- (off) | Google Analytics measurement ID (`G-XXXXXXXXXX`): GA4 page views after the visitor accepts the consent bar, addresses and query strings stripped (see [Google Analytics tag](#google-analytics-tag)); TOML `web.analytics_id` |
| `--web-local-auth token\|loopback` | -- | token | How [local-only routes](#local-only-routes) are authorised; TOML `web.local_auth` |
| `--web-local-host NAME` | -- | -- | Another local `Host` name on [local-only routes](#local-only-routes) (repeatable) |
| -- | `address_explorer_prefix` | Blockchair | Custom address explorer URL prefix |
| -- | `block_explorer_prefix` | Blockchair | Custom block explorer URL prefix |
| -- | `tx_explorer_prefix` | Blockchair | Custom tx explorer URL prefix |
| `--explorer` / `--no-explorer` | `explorer` | true | Lite block explorer: `/api/explorer` ([local-only](#local-only-routes)) + recent-block store (`explorer: false` or `--no-explorer` turns it off; the command line wins); TOML `web.explorer` |
| -- | `explorer_host` | 127.0.0.1 | `start.sh` / `start.bat`: the address `explorer.py` binds for c2pool-ltc (`0.0.0.0` = every interface). While it is `127.x`, `localhost` or `::1`, the dashboard shows its Explorer link to a visitor on the node's host only |
| -- | `explorer_url` | -- | Explorer URL injected into dashboard nav (e.g. `http://localhost:9090`); set, it is shown to every visitor |
| -- | `explorer_depth_ltc` | 288 | LTC blocks to keep in explorer store |
| -- | `explorer_depth_doge` | 1440 | DOGE blocks to keep in explorer store |
| `--coinbase-text` | `coinbase_text` | see below | Custom coinbase scriptSig text |
| `--message-blob-hex` | -- | -- | V36 authority message blob |
| `--doge-testnet4alpha` | `doge_testnet4alpha` | false | Use DOGE testnet4alpha |
| `--import-found-blocks FILE` (repeatable, or `A,B`) | `import_found_blocks` (path or list) | -- | Restore the pool's found-block history from another node's `/recent_blocks` and `/recent_merged_blocks` (see [Restore found-block history](#restore-found-block-history)) |

---

## Per-binary launch reference

Each parent chain ships as its own binary with its own hand-written argv parser.
The tables below are transcribed from those parsers on `master` — the `--help`
text of some binaries lags the parser, so the parser is the source of truth
cited here (`src/c2pool/main_<coin>.cpp`; canonical key names in
`src/core/param_catalog.inc`). The `--settings` / `--dump-resolved-config` /
`--ack-money-settings` / `--data-dir` control-plane flags are described once
under [Settings file (TOML)](#settings-file-toml--all-binaries) and only
listed here.

Common conventions:

- `[HOST:]PORT` — a bare port binds `0.0.0.0`; `HOST:PORT` binds one interface.
- Stratum and the web dashboard are **off unless bound** on `btc`, `dgb`, `bch`
  and `dash` (`--stratum` / `--http`; DASH's dashboard is the exception and is
  on at 8080 by default). `bip110` binds Stratum on 9336 by default.
- Unknown flags: `dash`, `btc`, `dgb`, `bch` reject them with a non-zero exit;
  `bip110` **silently ignores** them (its parse loop has no trailing `else`).
- Coin-daemon RPC credentials are never taken on argv: every `--coin-rpc-auth`
  / `--rpc-conf` points at a `bitcoin.conf`-style file.

### Default ports by binary

| Binary | Sharechain P2P | Stratum | Web dashboard | Coin P2P (embedded) |
|--------|---------------:|--------:|--------------:|--------------------:|
| `c2pool-ltc` | 9326 (`--p2pool-port`) | 9327 (`-w`) | 8080 (`--web-port`) | embedded LTC + DOGE template nodes (DNS seeds) |
| `c2pool-btc` | 9333 (`--sharechain-port`) | off (`--stratum`) | off (`--http`) | 8333 (`--coin-p2p-discover`) |
| `c2pool-dgb` | 5024 (`--sharechain-port`) | off (`--stratum`) | off (`--http`) | 12024 (`--coin-p2p-discover` / `--coin-daemon`) |
| `c2pool-bch` | 9349 (fixed) | off (`--stratum`) | off (`--http`) | 8333 (`--peer`, or seed ladder when `--peer` port is 0) |
| `c2pool-dash` | 8999 mainnet / 18999 testnet (`--listen`) | off (`--stratum`) | 8080 (`--web-port`; 0 disables) | 9999 (`--coin-p2p-connect` / `--coin-p2p-discover`) |
| `c2pool-bip110` | 9337 (`--bip110-sharechain` to enable) | 9336 (`--no-stratum` to disable) | off (`--http`) | 8333 (`--peer` / `--coin-p2p-discover`) |

Sources: `src/impl/{btc,dgb,bch,dash}/config_pool.hpp` `P2P_PORT`;
`src/impl/bip110/params.hpp` `SHARECHAIN_P2P_PORT` / `SHARECHAIN_WORKER_PORT` /
`COIN_P2P_PORT`; each `main_<coin>.cpp` local-variable defaults.

### Log files by binary

Only `c2pool-ltc` writes a log file. The five other binaries log to the
console only, so under a service manager their output is wherever the
manager puts stdout and stderr (for systemd, the journal).

| Binary | Log file | Location |
|--------|----------|----------|
| `c2pool-ltc` | `debug.log` (`--log-file NAME`, YAML `log_file:`) | `<data dir>/debug.log`; rotated files in `<data dir>/logs/` |
| `c2pool-btc` | none | console (stderr) |
| `c2pool-bch` | none | console; no logger set up in the binary |
| `c2pool-dgb` | none | console; no logger set up in the binary |
| `c2pool-dash` | none | console; no logger set up in the binary |
| `c2pool-bip110` | none | console (stderr) |

`<data dir>` is `--data-dir PATH`, else `$HOME/.c2pool` on Linux and macOS and
`%APPDATA%\c2pool` on Windows (src: src/core/filesystem.hpp:33-52).

- **`c2pool-ltc`.** After its options are read, the binary adds a file sink
  (src: src/c2pool/main_ltc.cpp:2548-2556). The file name is `debug.log`
  unless `--log-file` or the YAML `log_file` key names another (src:
  src/c2pool/main_ltc.cpp:1133, 2004-2006, 2343-2344;
  src/core/log.cpp:133), and it is placed in the data directory (src:
  src/core/log.cpp:131-133). It rotates at 100 MB (`--log-rotation-mb`),
  keeps at most 1000 MB of rotated files (`--log-max-mb`), and logs at
  `trace` unless `--log-level` says otherwise (src:
  src/c2pool/main_ltc.cpp:1134-1136, 2009-2023). Rotated files go to
  `<data dir>/logs/`, and a `debug.log` already over the rotation size at
  start is moved there first (src: src/core/log.cpp:161-191). The same lines
  also go to the console (src: src/core/log.cpp:124-126). On a crash, Linux
  and macOS builds append to `/tmp/c2pool_crash.log`, Windows builds to
  `<data dir>\crash.log` (src: src/c2pool/main_ltc.cpp:117-118, 225-226).
- **`c2pool-btc`, `c2pool-bip110`.** They call only the console-only
  `Logger::init()` (src: src/c2pool/main_btc.cpp:280,
  src/c2pool/main_bip110.cpp:272), which writes to `std::clog`, that is
  stderr (src: src/core/log.cpp:63-82). The `--data-dir` comment in
  `main_btc.cpp` lists "logs" among the state it moves (src:
  src/c2pool/main_btc.cpp:369-370), but the binary adds no file sink.
- **`c2pool-bch`, `c2pool-dgb`, `c2pool-dash`.** They never call
  `Logger::init` (its only callers are `main_ltc.cpp`, `main_btc.cpp`,
  `main_bip110.cpp` and test programs), so they set up no log sink of their
  own and write no file; their output goes to the console. Many of their
  startup lines are printed with `std::cout`
  directly, for example `[DGB] stratum listening on` and `[run] stratum
  listening on` (src: src/c2pool/main_dgb.cpp:2289,
  src/c2pool/main_dash.cpp:5772).
- **Dashboard log endpoints.** `/web/log` and `/logs/export` read
  `<data dir>/debug.log` (src: src/core/http_session.cpp:818-821, 826-836;
  src/core/web_server.cpp:9242-9256). The non-LTC binaries do not write that
  file, so where these endpoints are served, `/logs/export` answers
  `# log file not found` (src: src/core/web_server.cpp:9255).

### Stratum usernames on `c2pool-btc`, `c2pool-bch` and `c2pool-dgb`

All three use the shared Stratum login parser, the p2pool rule: the text
before the first `+` or `/` is the payout address and an optional worker
name, separated by `.` or `_` (`_` wins when both appear); `+N` and `/N`
after it set the pseudoshare and share difficulty (see
[Stratum difficulty](#stratum-difficulty-n-dn-miningsuggest_difficulty))
(src: src/core/stratum_server.cpp:1909-1924;
src/core/stratum_username.hpp:122-135, 169-197). The password is not part of
the login; its `d=N` token sets the start difficulty (src:
src/core/stratum_username.hpp:199-238). Each binary then checks that the
address belongs to its own coin and refuses `mining.authorize` otherwise
(src: src/core/stratum_server.cpp:2052-2108; src/c2pool/main_btc.cpp:2123,
src/c2pool/main_dgb.cpp:1767, src/impl/bch/pool_entrypoint.hpp:346).

**`c2pool-btc`** (mainnet): base58 `1...` (P2PKH) or `3...` (P2SH), or
bech32 `bc1...` (src: src/impl/btc/address_encoding.hpp:24-37).

```text
1<your-BTC-address>.rig1
3<your-BTC-address>_rig1
bc1q<your-BTC-address>.rig1+4096
```

While the chain mints V35 shares, only base58 P2PKH/P2SH and bech32 v0
addresses (P2WPKH, or P2WSH under the byte condition in the message) are
accepted, so a `bc1p...` (taproot) login is refused (src:
src/impl/btc/stratum/work_source.cpp:1665-1686). A segwit address must pass
the BIP350 checksum rule (src: src/core/stratum_server.cpp:2033-2047).

**`c2pool-bch`** (mainnet): legacy base58 `1...` / `3...` (src:
src/impl/bch/address_encoding.hpp:21-33), or CashAddr, with or without the
`bitcoincash:` prefix (the decoder uses the network's prefix when none is
given) (src: src/impl/bch/coin/cashaddr.hpp:205-229, 368-381;
src/impl/bch/pool_entrypoint.hpp:334). There is no bech32 on BCH (src:
src/impl/bch/address_encoding.hpp:30).

```text
1<your-BCH-address>.rig1
bitcoincash:q<your-CashAddr>.rig1
q<your-CashAddr>_rig1
```

An empty login or an address the node cannot pay is refused with `a BCH
payout address is required (CashAddr or legacy)`; while the chain mints v35
shares, the address must be P2PKH or 20-byte P2SH (src:
src/impl/bch/stratum/work_source.cpp:440-466).

**`c2pool-dgb`** (mainnet): base58 `D...` (P2PKH) or `S...` (P2SH), or
bech32 `dgb1...` (src: src/impl/dgb/address_encoding.hpp:28-32, 42-55).

```text
D<your-DGB-address>.rig1
S<your-DGB-address>_rig1
dgb1q<your-DGB-address>.rig1
D<your-DGB-address>,D<your-DOGE-address>.rig1
```

- A bech32 login must be lowercase; an uppercase `DGB1...` is refused with a
  message giving the lowercase form (src:
  src/impl/dgb/stratum/work_source.cpp:916-929).
- P2WSH and P2TR addresses are refused: `use a D..., S... or dgb1q...
  (20-byte) address` (src: src/impl/dgb/stratum/work_source.cpp:931-936).
- An empty login is refused unless a `--redistribute` policy is set (src:
  src/impl/dgb/stratum/work_source.cpp:907-915).
- The two-address form `DGB_ADDRESS,DOGE_ADDRESS` names the DOGE payout when
  DOGE merged mining is configured (src:
  src/impl/dgb/stratum/work_source.cpp:913-914,
  src/core/stratum_server.cpp:1933-1938).
- Put the worker name after the second address. With `|`, `;` or a space
  between the two addresses, a worker name after the first one makes the
  rest of the login part of the worker name, and the DOGE address is not
  read (src: src/core/stratum_username.hpp:19-25;
  test/test_stratum_username.cpp:404-428). With a comma,
  `D<your-DGB-address>.rig1,D<your-DOGE-address>` is also read as two
  addresses (src: src/core/stratum_username.hpp:169-197;
  test/test_stratum_username.cpp:477).
- While the work gate holds (see the startup section), every login is
  refused with the hold reason (src:
  src/impl/dgb/stratum/work_source.cpp:903-905).

### c2pool-dash — Dash (X11)

Source: `src/c2pool/main_dash.cpp` — `print_banner()` (usage text) and the
`main()` parse loop. Unknown argument → `unknown argument: …`, exit 1.

```bash
# Daemonless public pool (the dash.voidbind.com posture, no dashd on the host)
./c2pool-dash --run --data-dir /var/lib/c2pool/dash \
  --coin-p2p-discover --coin-p2p-peers 8 \
  --listen 0.0.0.0:8999 --addnode <sharechain-peer>:8999 \
  --stratum 0.0.0.0:7903 --web-host 127.0.0.1 --web-port 8082 \
  --dashboard-dir /opt/c2pool/web-static \
  --node-owner-address <your-DASH-address>

# dashd-attached (reward-safe fallback arm kept; creds read from dash.conf)
./c2pool-dash --run --coin-rpc 127.0.0.1:9998 --coin-rpc-auth ~/.dashcore/dash.conf \
  --stratum 3335
```

A bare `--run` **with no `--coin-rpc`** is the daemonless posture: every
embedded serving lever below defaults ON ("ALL embedded serving levers default
ON when NO dashd arm is given", banner text; resolver
`src/impl/dash/coin/good_citizen_defaults.hpp`). With `--coin-rpc` given, the
node is dashd-attached and the `--embedded-*` levers default OFF unless named.
Only the daemonless trust anchor applies to a daemonless node — see
[DASH daemonless masternode-set checkpoint](#dash-daemonless-masternode-set-checkpoint--trust-anchor).

**Modes and control plane**

| Flag | Meaning |
|------|---------|
| `--run` | Stand up the node (sharechain peer, coin feed, Stratum, web). Without it the binary runs the self-test and exits. |
| `--selftest` | Accepted explicitly; same as the default path. |
| `--version` / `--help` | Print and exit. |
| `--data-dir PATH`, `--settings PATH`, `--dump-resolved-config`, `--ack-money-settings` | Control plane, see [Settings file](#settings-file-toml--all-binaries). |
| `--testnet` / `--regtest` | Both set the testnet flag (the parser treats them identically). Sharechain port becomes 18999. |
| `--mine-block [--payout-pubkey-hash HEX] [--max-nonce N]` | One-shot CPU miner harness. |
| `--submit-block HEX` / `--submit-block-file PATH` | Drive one real `submitblock` through the dashd arm, then exit. |
| `--replay-utxo-db PATH [--replay-utxo-hash] [--replay-utxo-expect HEX]` | Standalone UTXO-fold utility; runs and exits, never serves. |
| `--dump-mn-checkpoint H FILE` | Write the self-derived masternode set at height H as a checkpoint `.inc`; two arguments. |

**Coin daemon arm (optional)**

| Flag | Default | Meaning |
|------|---------|---------|
| `--coin-rpc H:P` (alias `--coin-daemon`) | none = daemonless | dashd RPC endpoint. Endpoint only, no secret. |
| `--coin-rpc-auth PATH` | `~/.dashcore/dash.conf` | `dash.conf` with `rpcuser`/`rpcpassword`. |
| `--coin-zmq-hashblock tcp://H:P` | off | Subscribe to dashd ZMQ `hashblock` for instant tip refresh on the fallback arm (needs `zmqpubhashblock` in dashd). |
| `--embedded-oracle-shadow`, `--oracle-graduation-blocks N` (5000), `--oracle-class-coverage K` (20) | off | Observe-only per-block dashd cross-check + graduation ledger. Needs the RPC arm. |
| `--embedded-shadow-compare` | off | Observe-only served-template vs `getblocktemplate` diff on a worker thread. No-op without dashd. |
| `--embedded-no-dashd-mn-seed` [`--embedded-fold-only-proof`] | off | Cut the `protx list` payee seed while keeping dashd for observation (cut rehearsal); the second flag also leaves the checkpoint bridge unarmed. |

**Sharechain and coin P2P**

| Flag | Default | Meaning |
|------|---------|---------|
| `--listen [HOST:]PORT` | `0.0.0.0:8999` | Sharechain (pool P2P) bind. |
| `--addnode H:P` (repeatable) | — | Persistent outbound sharechain peers. |
| `--connect H:P` (repeatable) | — | Connect-only sharechain peers. |
| `--net dash-v36` | off (v16 sharechain) | Join the DASH v36 network: share v36 only, P2P port 8998. Mainnet only; cannot be combined with `--network-id`, `--prefix` or `--testnet`. |
| `--network-id HEX` [`--prefix HEX`] | the public p2pool-dash identity | Private sharechain identifier (hex, 1–8 bytes) and prefix. A custom id never dials public seeds and keeps its state in its own `<data-dir>` subdirectory; `--prefix` requires `--network-id`. |
| `--no-p2p-relay` | off | Suppress the embedded won-block P2P relay (isolates the RPC submit arm). |
| `--coin-p2p-connect H:P` (repeatable) | — | Pin explicit DASH coin-network peers (port 9999). |
| `--coin-p2p-discover` | off | Seed-based (dnsseed.dash.org + fixed), scored, group-diverse coin-peer discovery — the network-standalone arm. Pinned peers are kept alongside. |
| `--coin-p2p-peers N` | 8 (cap 16) | Concurrent coin-network peers held. An evidence knob: `qfcommit`/`clsig` are announced once, so more peers = lower miss probability. |
| `--coin-p2p-tip-body-fanout N` | 3 (0 = off, max 8) | The body of a new tip block is also requested (`getdata` block) from up to N peers besides the announcer, at once, in parallel with the compact-block request; the first complete body that binds to its header is used, later copies are dropped. Peers that announced the block go first, then the fastest tip-body deliverers. |
| `--coin-p2p-magic HEX` | mainnet `bf0c6bbd` | Wire-magic override (testnet `cee2caff`, regtest `fcc1b7dc`). |
| `--embedded-fresh-datum-race[=false]`, `--embedded-fresh-datum-race-k N` (2) | off (`fresh_datum_race.hpp`: `static bool f = false`; the catalog help string says "default ON" — the code is authoritative) | Race the freshest `getmnlistd` to K distinct netgroups; fold the first self-checked reply. |
| `--embedded-getmnlistd-tracker[=false]` | off (`getmnlistd_tracker.hpp`: `static bool f = false`; same catalog/code mismatch) | Fixed 10 s per-slot re-ask tracker for the MnListDiff class. |
| `--embedded-asn-diversity[=false]` | off | Require the racing set to span ≥2 ASNs. |
| `--embedded-peer-latency-score[=false]` | off | Latency tie-breaker inside the eligible peer set. |
| `--embedded-proactive-rotate` | off | Low-rate proactive coin-peer rotation (default is stall-only). |
| `--embedded-compact-blocks[=false]` | on | BIP 152 compact-block receive: a new tip body is asked for as `getdata(MSG_CMPCT_BLOCK)` and rebuilt from the mempool. `=false` fetches every body whole. On master since 2026-12-15 (not in v0.2.12.20), `=false` also turns `--embedded-compact-announce` off. |
| `--embedded-compact-announce[=false]` | on | BIP 152 announce of blocks this node finds: `sendcmpct(0,1)` at verack; every found block goes as the full block to every peer, and when its parent is this node's best block it first goes, once per height and after a local rebuild check, as `cmpctblock` to peers that sent `sendcmpct(1,1)`; `getblocktxn` is answered only for the last announced block, only to a peer that block was sent to as a compact block, and at most once per peer and block. `=false` sends no `sendcmpct` and no `cmpctblock`. On master since 2026-12-15; not in v0.2.12.20. |

**Embedded serving levers** (all daemonless-default ON, `=false` opts out;
dashd-attached default OFF)

| Flag | Meaning |
|------|---------|
| `--embedded-mainnet[=false]` | The arm gate: serve embedded templates on mainnet and arm the coin-state feed. `=false` on a mainnet node serves only the dashd fallback. |
| `--embedded-utxo[=false]` | Embedded UTXO / fee lane. |
| `--embedded-null-arm[=false]` | Optimistic null quorum commitment at fresh window-open slots, freshness-gated (#127). |
| `--embedded-superblock[=false]` | Daemonless superblock payee sourcing via govsync. |
| `--embedded-govsync` | Observe-only governance store (inv 17/18 pull). Does not arm serving by itself. |
| `--embedded-serve-mempool-txs[=false]` | Serve fee-carrying templates from the embedded mempool. |
| `--embedded-tx-serve-own-set[=false]` | Serve-time self-validation referee. |
| `--embedded-mempool-ingest[=false]` | Coin-P2P `MSG_TX` pull (fills the mempool). |
| `--embedded-ingest-isdlock[=false]` | `MSG_ISDLOCK` feed (InstantSend conflict locks, BLS-gated). |
| `--embedded-ingest-dstx[=false]` | CoinJoin DSTX lane. |
| `--embedded-include-mn-special-txs[=false]` | DIP special-tx superset (types 1–4). |
| `--embedded-include-v24-provider-txs[=false]` | Dash Core v24 provider types 10–12 (ProDisTx, ProUpShareTx, ProUpSharedRegTx) and v3 (ExtAddr) ProTx payloads of types 1–4, including shared registrations, with the superset, from v24 activation. Default ON in both postures; `=false` keeps them out, v1/v2 ProTx unaffected. |
| `--embedded-accrue-asset-locks[=false]` / `--embedded-accrue-asset-unlocks[=false]` | Type-8 / type-9 asset-lock/unlock fold. |
| `--embedded-utxo-immature-serve-empty` | Serve coinbase-only until the UTXO view is mature. |
| `--embedded-creditpool-publish-at-serve-tip` | Publish the derived credit pool at the serve tip (money path, default OFF). |
| `--embedded-mined-commitment-index` | Arm the mined-commitment store on live tips. |
| `--embedded-mn-bridge-max N` | Max blocks the pinned masternode anchor (or, on a resume, the persisted cursor) may lag the tip before the bridge refuses it as stale (default 80000, ≈139 days, `mn_checkpoint_lane.hpp`). |
| `--embedded-mn-bridge-no-cursor` | Replay the whole window from the anchor on every start instead of resuming the saved cursor. |
| `--embedded-fold-live PATH` + `--embedded-fold-live-expect HASH`, `--embedded-fold-checkscripts` | Wire a full-history UTXO fold store as the live input-pricing view (store hash must match); consensus-exact input-script check. |
| `--embedded-utxo-fold-fees DBPATH` + `--embedded-utxo-fold-expect HEX` | Graduated fold fee pricing; both required together. |
| `--bestcl-policy consensus-exact\|freshness` | How the bestCL gate decides: `consensus-exact` (default) is dashcore's CheckCbTxBestChainlock rule; `freshness` is the stricter rollback proxy. |
| `--serve-staleness-sentinel[=off]` | Report-only served-height staleness detector, ON by default; `=off`/`=0`/`=false` disables. |
| `--serve-gate-state-file PATH` | Cross-restart serve-gate accounting (soak convenience). |
| `--regtest-force-won-block` | Regtest-only: drive one won block through the dual-path dispatch. |

**Transactions, replay, checkpoints**

| Flag | Meaning |
|------|---------|
| `--embedded-tx-inject`, `--embedded-tx-inject-hex FILE` | Opt-in miner/user tx injection (#157), default OFF. Runtime arming and submit: see *Runtime transaction injection* above. |
| `--control-plane-token-file FILE` | Registers the loopback control token (0600, owner-only, 32-128 chars) that unlocks `/api/config/apply` and `/api/tx-inject/submit`. Absent: apply answers 503, submit 403. |
| `--pin-local-tx-hex FILE`, `--pin-splice-xcheck-arm`, `--pin-splice-block-budget` | Pin a zero-fee self-mined tx (e.g. donation consolidation) into served templates; splice policy knobs default OFF. |
| `--replay-bulk`, `--replay-bulk-capture DIR`, `--replay-bulk-start H` | Full-history bulk block-fetch lane from DIP3 (1028160); capture caches bodies. |
| `--replay-fold-prestate FILE`, `--replay-fold-quorums`, `--replay-fold-qsnapshot FILE`, `--replay-fold-worklists FILE` | Anchor-seeded DML fold driven by the bulk lane, with derived quorum member sets. |
| `--replay-mnlist-seed-height H --replay-mnlist-seed-source getmnlistdiff --replay-mnlist-seed-file FILE` | Optional V20 `getmnlistdiff` seed instead of deriving from DIP3 (implies `--replay-bulk`). |
| `--replay-mined-commitment-index` | Mined-commitment store fed from replay. |
| `--embedded-utxo-snapshot FILE` (alias `--utxo-snapshot`), `--embedded-utxo-snapshot-pin PINFILE` | Full UTXO set: import a pinned `dumptxoutset` into `<net>/utxo_full_leveldb` at start, then connect strictly from its base. |
| `--embedded-utxo-full=false` | Open the accrual view instead of the full UTXO set. |
| `--utxo-import FILE[,PART...]` [`--embedded-utxo-snapshot-pin PINFILE`] | Import into `<data-dir>/<net>/utxo_full_leveldb` and exit; the next start opens it. |
| `--embedded-credit-pool-seed` | Seed the credit-pool follower from the v20 height over coin P2P. |
| `--dash-v24-activation-height N` | Emergency pin of the Dash Core v24 activation height (a window boundary). It decides only where the versionbits/EHF tracker cannot, and the node fails closed where they disagree. |

**Web, money, misc**

| Flag | Default | Meaning |
|------|---------|---------|
| `--stratum [HOST:]PORT` | off | Miner-facing Stratum listener. |
| `--web-port PORT` (alias `--http-port`) | 8080 | Dashboard + JSON API; `0` disables. If it collides with the Stratum port it moves to stratum+1. |
| `--web-host ADDR` | `0.0.0.0` | Dashboard bind interface. |
| `--stratum-http[=true\|false\|auto]` | false | Also answer the read-only JSON API on the Stratum port (python p2pool parity); auto = on when `--web-host` is `::`, is `0.0.0.0` with an IPv4 Stratum bind, or is the same non-loopback address as the Stratum bind. |
| `--stratum-http-budget N` | 16 | HTTP requests in progress on the Stratum port at once, at most N and at most max_stratum_connections - 1; others are answered 503 (0 = every HTTP request on the Stratum port is answered 503). |
| `--stratum-http-per-ip N` | 6 | HTTP requests in progress on the Stratum port at once from one address, one /64 for IPv6: at most N; others are answered 503 (0 = no limit below `--stratum-http-budget`). |
| `--stratum-start-difficulty N` | 1 | First `mining.set_difficulty` of a session whose miner names no difficulty (no password `d=N`, no `+N`, no `mining.suggest_difficulty`); firmware that reads it as an integer reads a smaller value as 0 and never submits. 1 or more is rounded down to a power of two; 0 = the vardiff floor (0.0005). Vardiff moves it after shares, below it too. A very slow miner without a hint waits for its first share at this difficulty: the password `d=N` sets a lower start (so does the login suffix `+N`, which also fixes the difficulty). Settings key `stratum.start_difficulty`. |
| `--stratum-tls [HOST:]PORT` | off | Second Stratum listener speaking TLS (`stratum+ssl://`); PORT alone binds the `--stratum` host; same sessions and limits as the Stratum port (see [Ports](#ports)). Needs the two flags below. |
| `--stratum-tls-cert FILE` | — | PEM certificate chain (leaf first); re-read with the key when either file changes and on SIGHUP. |
| `--stratum-tls-key FILE` | — | PEM private key (no passphrase). |
| `--stratum-tls-rate-per-ip R`, `--stratum-tls-burst-per-ip N` | 5, 20 | TLS accepts a second from one address (IPv6 /64), and how many back to back (0 = no limit). |
| `--stratum-tls-handshakes N`, `--stratum-tls-handshakes-per-ip N` | 32, 8 | TLS handshakes in progress at once, in total and from one address (0 = no limit). |
| `--dashboard-dir PATH` | `web-static` | Static dashboard root. |
| `--analytics-id ID` | off | GA4 page views after the visitor accepts the consent bar, addresses and query strings stripped ([Google Analytics tag](#google-analytics-tag)); settings key `web.analytics_id`. |
| `--external-ip ADDR` (aliases `--stratum-advertise`, `--public-host`) | auto-detect | Miner-facing host shown in the dashboard Stratum URL (NAT). |
| `--explorer` / `--no-explorer` | on | `/api/explorer` surface ([local-only](#local-only-routes)) + raw-block retention. |
| `--web-local-auth token\|loopback`, `--web-local-host NAME` | `token` | Which requests [local-only routes](#local-only-routes) answer; settings key `web.local_auth`. |
| `--give-author PCT` (alias `--dev-donation`) | 0.5 | Author donation percent. |
| `-f` / `--fee PCT` | 0 | Node-owner fee percent. |
| `--node-owner-address ADDR` | — | Fee destination. |
| `--redistribute split\|pplns\|fee\|boost\|donate` | `split` | Where the shares of a login with no usable (P2PKH) payout address go. `split`: 50% node owner / 50% donation (the share pays `--node-owner-address` with donation 32768/65535); pplns without a usable `--node-owner-address`. |
| `--coinbase-text TEXT` | `/P2Pool-DASH/c2pool/` | Coinbase scriptSig text, max 64 bytes (see [Coinbase structure](#coinbase-structure)). |
| `--message-blob-hex HEX` (alias `--transition-message`) | — | Encrypted authority message blob. |
| `--deferred-mint` / `--no-deferred-mint` | off | A share solved while the tracker is busy is minted at the next free lock instead of being declined. |
| `--mempool-entry-probe` | off | Wire the [local-only](#local-only-routes) `GET /mempool_entry?txid=` probe. |
| `--allow-stub-bls` | off | Run a `bls=stub` build in a configuration that relies on BLS. Testing only, never in production (see the BLS section above). |

Alert relay: see `c2pool-dash --help`.

### c2pool-btc — Bitcoin (SHA256d)

Source: `src/c2pool/main_btc.cpp` — `print_usage()` and the `main()` parse
loop. Unknown argument → `unknown arg: …` + usage, exit 1. A coin source is
mandatory: without `--bitcoind` **or** `--coin-p2p-discover` the binary prints
usage and exits 1.

```bash
# Daemonless public pool (btc.voidbind.com posture)
./c2pool-btc --data-dir /var/lib/c2pool/btc --coin-p2p-discover \
  --http 127.0.0.1:8083 --stratum 0.0.0.0:9334 \
  --fee 0.1 --node-owner-address <your-BTC-address> --give-author 0

# Against a local bitcoind P2P port, with the submitblock RPC backup
./c2pool-btc --bitcoind 127.0.0.1:8333 --coin-rpc 127.0.0.1:8332 \
  --coin-rpc-auth ~/.bitcoin/bitcoin.conf --stratum 9332
```

| Flag | Default | Meaning |
|------|---------|---------|
| `-h` / `--help` | | Usage and exit 0. |
| `--version` | | Print `c2pool-btc <version>` and exit 0. |
| `--data-dir PATH`, `--settings PATH`, `--dump-resolved-config`, `--ack-money-settings` | | Control plane, see [Settings file](#settings-file-toml--all-binaries). `--dump-resolved-config` runs before the mandatory-coin-source check, so it works with no endpoint. |
| `--testnet` / `--testnet4` / `--regtest` | mainnet | Chain selection (testnet4 also sets the testnet flag). |
| `--bitcoind HOST:PORT` | — | bitcoind **P2P** endpoint (8333 / 18333 / 48333 testnet4 / 18443 regtest). Required unless `--coin-p2p-discover`. |
| `--coin-p2p-discover` | off | BTC-isolated scored, group-diverse coin-peer discovery (DNS + fixed + HTTP seeds); streams headers with no bitcoind. |
| `--p2pool HOST:PORT` | — | Single BTC p2pool peer; folds into `--sharechain-addnode` as an exclusive target. |
| `--sharechain-addnode HOST:PORT` (repeatable) | — | Explicit sharechain peers. When given, the public seed list is **not** dialed and the saved addr book is reset. |
| `--sharechain-port P` | 9333 | Sharechain listener port (second instance on one host). |
| `--network-id HEX` (≤8 bytes), `--prefix HEX` | public BTC | Private sharechain identifier / prefix — two independent constants. Setting `--network-id` alone also suppresses the public seed list. |
| `--stratum [HOST:]PORT` | off | Stratum listener. |
| `--http [HOST:]PORT` | off | Operator dashboard (`web-static` relative to the working directory; parser only — not in the `--help` text). |
| `--analytics-id ID` | off | GA4 page views of the `--http` pages after the visitor accepts the consent bar, addresses and query strings stripped ([Google Analytics tag](#google-analytics-tag)); settings key `web.analytics_id`. |
| `--web-local-auth token\|loopback`, `--web-local-host NAME` | `token` | Which requests [local-only routes](#local-only-routes) answer; settings key `web.local_auth`. |
| `--explorer` / `--no-explorer` | on | With `--http`: `/api/explorer` for `explorer/explorer.py --coin btc --c2pool`, [local-only](#local-only-routes), plus the block bodies within 288 heights of the header tip, kept for its `getblock`; settings key `web.explorer`. |
| `--coin-rpc HOST:PORT` | — | `submitblock` RPC backup endpoint (no secret on argv). |
| `--coin-rpc-auth PATH` | `~/.bitcoin/bitcoin.conf` | `rpcuser`/`rpcpassword` file for the backup. Omit both to run daemonless. |
| `--merged SYMBOL:CHAIN_ID:HOST:PORT:USER:PASS[:P2P_PORT]` (repeatable) | — | Embedded merged-mined aux chain (NMC under BTC). |
| `-f` / `--fee PCT` | 0 | Node-owner fee as a committed payout-identity substitution (not a separate output). Requires `--node-owner-address`. |
| `--node-owner-address ADDR` | — | Fee destination (P2PKH/P2SH/P2WPKH). Undecodable → fee disabled. |
| `--give-author PCT` (alias `--dev-donation`) | 0.1 while the node mints V35 shares, 0.5 from its first V36 share (`core::author_fee_pct`) | Donation **amount** only; a value given is used for every share version; `0` allowed (dust-marker output still emitted). The donation script is never changed. |
| `--import-found-blocks FILE` (repeatable, or `A,B`) | — | Restore the pool's found-block history from another node's `/recent_blocks` or a list of block hashes, each validated against the embedded BTC header chain; needs `--http` (see [Restore found-block history](#restore-found-block-history)). The ledger is kept across restarts in `<data-dir>/bitcoin/found_blocks_db` (`bitcoin_testnet`, `bitcoin_testnet4`, `bitcoin_regtest` on the test networks). |

### c2pool-dgb — DigiByte (Scrypt)

Source: `src/c2pool/main_dgb.cpp` — `print_banner()` and the `main()` parse
loop. Unknown argument → `unknown argument: …`, exit 1. **Mainnet only**: there
is no `--testnet` flag and `make_coin_params(/*testnet=*/false)` is hardwired;
a settings file that sets `network.testnet` is refused. Operator payout goes
through `-f`/`--fee` or `--redistribute`, with `--node-owner-address` as the
destination.

```bash
# Daemonless public pool (dgb.voidbind.com posture)
./c2pool-dgb --run --coin-p2p-discover --data-dir /var/lib/c2pool/dgb \
  --http 127.0.0.1:8084 --stratum 0.0.0.0:9434 \
  --sharechain-port 5024 --sharechain-addnode 92.53.224.27:5024
```

| Flag | Default | Meaning |
|------|---------|---------|
| `--version` / `--help` | | Print and exit. |
| `--data-dir PATH`, `--settings PATH`, `--dump-resolved-config`, `--ack-money-settings` | | Control plane, see [Settings file](#settings-file-toml--all-binaries). |
| `--run` | | Stand up the run-loop (io_context + sharechain peer + Stratum). Without it (or with `--selftest`) the binary runs the self-test and exits. |
| `--stratum [HOST:]PORT` | off | Stratum listener. |
| `--http [HOST:]PORT` | off | Dashboard + stats persistence (`web-static` relative to the working directory). |
| `--analytics-id ID` | off | GA4 page views of the `--http` pages after the visitor accepts the consent bar, addresses and query strings stripped ([Google Analytics tag](#google-analytics-tag)); settings key `web.analytics_id`. |
| `--web-local-auth token\|loopback`, `--web-local-host NAME` | `token` | Which requests [local-only routes](#local-only-routes) answer; settings key `web.local_auth`. |
| `--sharechain-port P` | 5024 | Sharechain listener port. |
| `--sharechain-addnode HOST:PORT` (repeatable) | public defaults | Pin sharechain peers; suppresses the default bootstrap list. `92.53.224.27:5024` is the live public DGB sharechain seed named in the source. |
| `--coin-p2p-discover` | off | DGB-isolated scored, diverse coin-peer discovery — daemonless. |
| `--coin-daemon HOST:PORT` | — | Explicit embedded coin-P2P producer target (a `digibyted` P2P port). |
| `--coin-magic HEX`, `--coin-genesis HASH` | mainnet | Wire-magic / genesis overrides (regtest). |
| `--coin-rpc HOST:PORT`, `--coin-rpc-auth PATH` | — | External `digibyted` `submitblock` arm; creds stay in `digibyte.conf`. |
| `--regtest`, `--regtest-force-won-share` | off | Regtest marker; forced won share is refused unless `--regtest` **and** `--coin-daemon` are both given. |
| `--no-p2p-relay` | off | Suppress the embedded won-block relay (isolates the RPC arm). |
| `--dev-relax-algo-softforks` | off | Dev-only: relax the algo-softfork readiness gate for an isolated tuned testnet; ignored on mainnet. |
| `--redistribute SPEC` | `pplns` | `pplns\|fee\|boost\|donate` or hybrid `boost:70,donate:20`. `split` is not available on DGB yet: a spec naming it is warned about and binds no policy. |
| `--node-owner-address ADDR` | — | Operator payout identity for the `fee` arm and for `-f`/`--fee`. |
| `-f` / `--fee PCT` | 0 | Node-owner fee percent; needs `--node-owner-address`. |
| `--give-author PCT` (alias `--dev-donation`) | 0.1 while the node mints V35 shares, 0.5 from its first V36 share | Author donation percent. A value given is used for every share version. |
| `--merged SYMBOL:CHAIN_ID[:HOST:PORT:USER:PASS[:P2P_PORT]]` (repeatable) | — | Embedded DOGE aux backend (`-DAUX_DOGE` build; DOGE chain_id 98, P2P 22556). |
| `--doge-p2p-address HOST`, `--doge-p2p-port PORT`, `--embedded-doge` | — | DOGE peer overrides; `--embedded-doge` forces the embedded path. |
| `--embedded-serve-mempool-txs[=true\|=false]` | on | Arm / opt out of the embedded UTXO fee-proof lane (S1): a fee-bearing advisory template. It does not put mempool txs in the stratum jobs. CLI wins over the settings file. |
| `--embedded-serve-mempool-body[=true\|=false]` | off | S2: the stratum jobs carry the fee-proven mempool body (settings key `embedded.serve_mempool_body`). Needs the fee-proof lane; only an explicit `true` arms it. No tx is served until the announce quorum is wired (every tx is refused). CLI wins over the settings file. |

### c2pool-bch — Bitcoin Cash (SHA256d)

Source: `src/c2pool/main_bch.cpp` — `print_banner()` and the `main()` parse
loop. Unknown argument → `unknown argument: …`, exit 1. The pool mode is
`--pool`; the other modes are harnesses.

```bash
# Daemonless public pool (bch.voidbind.com posture): --peer with port 0 means
# "no explicit BCHN peer" and turns on the DNS/fixed/HTTP seed ladder
./c2pool-bch --pool --peer 0.0.0.0:0 --data-dir /var/lib/c2pool/bch \
  --http 127.0.0.1:8085 --stratum 0.0.0.0:9534 \
  --sharechain-addnode 92.53.224.27:9349
```

| Flag | Default | Meaning |
|------|---------|---------|
| `--version` / `--help` | | Print and exit (help prints the banner after the settings probe). |
| `--data-dir PATH`, `--settings PATH`, `--dump-resolved-config`, `--ack-money-settings` | | Control plane, see [Settings file](#settings-file-toml--all-binaries). |
| `--pool` | | Pool run-loop: embedded daemon + sharechain + Stratum. |
| `--selftest` | default | ABLA budget self-test, exit. |
| `--ibd [--near-tip] [--auto-kick]`, `--with-peer-verify`, `--max-seconds N` (600) | | Headers-first IBD / peer-verify harnesses against one BCHN peer. |
| `--leg-c-capture [--rpc-conf PATH]`, `--leg-c-capture-p2p [--p2p-port N]` (18444) | | Regtest capture harnesses; `--rpc-conf` defaults to `~/bch-regtest/bitcoin.conf` here. **`--p2p-port` is the leg-C BCHN regtest port, not the sharechain port** (the catalog maps it to `sharechain.listen`; the parser does not). |
| `--peer HOST[:PORT]` | none (port 8333) | BCHN coin-P2P peer. `--pool` refuses to start without `--peer` or `--coin-p2p-discover`. Port `0` = no explicit peer → SeedTier discovery ladder (`src/impl/bch/coin/embedded_daemon.hpp` `maybe_start_p2p`). |
| `--testnet` / `--testnet4` / `--regtest` | mainnet | Chain selection; also moves the default peer port (18333 / 28333 / 18444). |
| `--anchor N` | 0 | Cold-start ABLA floor anchor height. |
| `--stratum [HOST:]PORT` | off | Stratum listener. |
| `--http [HOST:]PORT` | off | Dashboard. |
| `--analytics-id ID` | off | GA4 page views of the `--http` pages after the visitor accepts the consent bar, addresses and query strings stripped ([Google Analytics tag](#google-analytics-tag)); settings key `web.analytics_id`. |
| `--web-local-auth token\|loopback`, `--web-local-host NAME` | `token` | Which requests [local-only routes](#local-only-routes) answer; settings key `web.local_auth`. |
| `--rpc-conf PATH` | — | BCHN `bitcoin.conf` for the external-RPC fallback (`rpcuser`/`rpcpassword`; endpoint is `127.0.0.1:<rpcport>`). |
| `--coin-p2p-discover` | off | Daemonless coin-peer discovery (CoinAddrMan); no `--peer` needed. |
| `--explorer` / `--no-explorer` | on | With `--http`: `/api/explorer` for `explorer/explorer.py --coin bch --c2pool`, [local-only](#local-only-routes), plus the bodies of the last 288 best-chain blocks, kept in `<chain state>/explorer_blocks` for its `getblock`; settings key `web.explorer`. |
| `--sharechain-addnode HOST:PORT` (repeatable) | public defaults | Pin sharechain peers (`92.53.224.27:9349` is the public BCH sharechain node `p2p-spb.xyz` of the built-in list). |
| `--give-author PCT` (alias `--dev-donation`) | 0.1 while the node mints V35 shares, 0.5 from its first V36 share | Author donation percent. A value given is used for every share version. |
| `-f` / `--fee PCT` | 0 | Node-owner fee percent; needs `--node-owner-address`. |
| `--node-owner-address ADDR` | — | Node-owner fee destination. |
| `--import-found-blocks FILE` (repeatable, or `A,B`) | — | Restore the pool's found-block history from another node's `/recent_blocks` or a list of block hashes, each validated against the embedded BCH header chain; needs `--http` (see [Restore found-block history](#restore-found-block-history)). The ledger is kept across restarts in `<data-dir>/bitcoincash/found_blocks_db` (`bitcoincash_testnet`, `bitcoincash_testnet4`, `bitcoincash_regtest` on the test networks). On master since 2026-12-15; not in v0.2.12.20. |

### c2pool-bip110 — Bitcoin Knots BLAKE2b fork

Source: `src/c2pool/main_bip110.cpp` — `print_banner()` and the `main()` parse
loop. **Unknown flags are ignored silently** (no trailing `else`), and the
binary takes no `--data-dir` / `--settings` / `--dashboard-dir`: the dashboard
is served from `web-static` relative to the working directory
(`web_server->set_dashboard_dir("web-static")` in `run_embedded`), so deploy a
`web-static` copy next to the binary and start it from that directory.

```bash
# Public fork pool (bip110.voidbind.com posture)
cd /opt/c2pool-bip110 && ./c2pool-bip110 --run --coin-p2p-discover \
  --coin-externalip <your-public-ip> --fork-checkpoint \
  --http 127.0.0.1:8086 --stratum 9336 --serve-mempool-txs \
  --give-author 0.5 --fee 0 --node-owner-address <your-BTC-address> \
  --bip110-sharechain --explorer
```

| Flag | Default | Meaning |
|------|---------|---------|
| `--version`, `-h` / `--help` | | Print and exit. |
| `--run` | | Embedded daemonless BLAKE2b fork follower + Stratum. Without it (or with `--selftest`) the KAT self-test runs and exits. If neither `--coin-p2p-discover` nor `--peer` is given, discovery is switched on automatically. |
| `--coin-p2p-discover` | auto with `--run` | Discover `NODE_BLAKE2B` fork peers (DNS + fixed seeds). |
| `--peer IP[:PORT]` (repeatable) | port 8333 | Explicit fork peer. |
| `--coin-externalip IP` | peer-echo auto | Operator-pinned reachable IP for self-advertisement (bare IP; port 8333 substituted). |
| `--fork-checkpoint` | off | Seed the Knots 961640 checkpoint for a fast proof. |
| `--http [HOST:]PORT` | off | Shared coin-generic dashboard (`/`, `/node_info`, `/api/node_topology`, `/broadcaster_status`). |
| `--analytics-id ID` | off | GA4 page views of the `--http` pages after the visitor accepts the consent bar, addresses and query strings stripped ([Google Analytics tag](#google-analytics-tag)); command line only (no settings file). |
| `--stratum [HOST:]PORT` / `--no-stratum` | `0.0.0.0:9336` on | Stratum listener; `--no-stratum` disables. |
| `--serve-mempool-txs` / `--no-serve-mempool-txs` | on | Include real network txs in served templates (M3 good-citizen); the `--no-` form is the coinbase-only escape hatch. |
| `--bip110-sharechain` | off | Arm the M3 sharechain mint on `:9337` and dial the federation sharechain. First outbound is irreversible (params-freeze checkpoint). Absent → M2 header-follower only. |
| `--sharechain-addnode HOST:PORT` (repeatable) | beacon list | Override the default sharechain bootstrap beacons. |
| `--explorer` / `--no-explorer` | on | `/api/explorer` ([local-only](#local-only-routes)) + raw-block retention. |
| `--web-local-auth token\|loopback`, `--web-local-host NAME` | `token` | Which requests [local-only routes](#local-only-routes) answer; command line only (no settings file). The token is in `~/.c2pool/web-admin.token`. |
| `--node-owner-address ADDR` (alias `--donation`) | — | Node-owner fee destination and subsidy fallback when a miner's username has no resolvable address. |
| `--give-author PCT` (alias `--dev-donation`) | 0.5 (catalog `money.give_author_pct`) | Author donation percent. With `--bip110-sharechain` every share the node mints carries it. |
| `-f` / `--fee PCT` | 0 | Node-owner fee percent. |

## Running as a systemd service

The repository ships no unit file for these six binaries. The `.service`
files under `deploy/systemd/` run the miner-notification and alert scripts
(src: deploy/systemd/README.md:1-13), and `scripts/xmr-node/c2pool-xmr.service`
runs an XMR node (src: scripts/xmr-node/c2pool-xmr.service:15). The units
below start each binary with the flags `start.sh` gives it (src:
start.sh:59-99), plus `--data-dir` and `--node-owner-address`, which
`start.sh` passes through from its own arguments (src: start.sh:16, 146,
226); `c2pool-dash` also gets an `--addnode` peer (see its unit), and the
dashboard is bound to the loopback address (see **Dashboard** below). Every flag used is parsed by that binary's `main_<coin>.cpp` (cited per
unit).

What the units take from the source:

- **Working directory.** `start.sh` runs the node from the package directory
  (src: start.sh:277-279): `c2pool-btc`, `-dgb`, `-bch` and `-bip110` serve
  the dashboard from `web-static` relative to the working directory (src:
  src/c2pool/main_btc.cpp:3211, src/c2pool/main_dgb.cpp:2637,
  src/impl/bch/pool_entrypoint.hpp:1061, src/c2pool/main_bip110.cpp:1909).
  Hence `WorkingDirectory=`.
- **Libraries.** `start.sh` puts the package's `lib/` on `LD_LIBRARY_PATH`
  (src: start.sh:280). Hence `Environment=LD_LIBRARY_PATH=`.
- **Run mode.** Without `--run`, `c2pool-dgb`, `c2pool-bip110` and
  `c2pool-dash` run their self-test and exit (src: start.sh:85, 95;
  README.md:1842). `c2pool-bch` runs the pool only with `--pool`, which needs
  `--peer` or `--coin-p2p-discover` (src: start.sh:90); `c2pool-btc` needs a
  coin source such as `--coin-p2p-discover` (src: start.sh:79).
- **Stopping.** `c2pool-ltc`, `-btc`, `-dgb`, `-dash` and `-bip110` handle
  SIGTERM, systemd's default stop signal (src: src/c2pool/main_ltc.cpp:956,
  src/c2pool/main_btc.cpp:1091, src/c2pool/main_dgb.cpp:472,
  src/c2pool/main_dash.cpp:1615, src/c2pool/main_bip110.cpp:2887).
  `c2pool-bch` in v0.2.12.20 and earlier releases (the packages these
  units run) installs no SIGTERM or SIGINT handler, so a systemd stop ends
  it at once, without the save of its statistics log that runs after a
  graceful stop: what it gathered since its last periodic save, every
  100 s, is lost (src at tag v0.2.12.20:
  src/impl/bch/pool_entrypoint.hpp:1514-1526, 1571-1595). From the next
  release (master since #2779, a96bdb019), `c2pool-bch --pool` stops on
  SIGINT/SIGTERM through the shutdown flush and saves its statistics log
  (src: src/impl/bch/pool_entrypoint.hpp:170-196, 1662-1676). Only
  `--pool` has the handler: `standup_pool_run` installs it, and only
  `run_pool` calls that (src: src/c2pool/main_bch.cpp:759, 862). The
  `--ibd`, `--with-peer-verify`, `--leg-c-capture` and
  `--leg-c-capture-p2p` modes run their own loops without it (src:
  src/c2pool/main_bch.cpp:259, 387, 527, 605).
- **Stop timeout.** `c2pool-ltc` stops its workers within 28 s and then closes
  its stores. It sets no limit on the close and logs a line while a long one
  goes on: systemd's `TimeoutStopSec` is the only bound, and a kill during a
  close can leave a store to be recovered at the next start. Keep it well
  above 28 s. The units set none, which leaves systemd's default, 90 s (src:
  src/c2pool/main_ltc.cpp:3021-3029, src/core/shutdown_watch.hpp).
- **State.** Without `--data-dir`, state goes to `$HOME/.c2pool` (src:
  src/core/filesystem.hpp:33-52). `c2pool-bip110` has no `--data-dir`
  (src: README.md:2089-2090), so its unit sets `HOME` to choose the directory.
- **Readiness.** The binaries do not notify systemd (no `sd_notify` /
  `NOTIFY_SOCKET` in `src/`), so the units use the default `Type=simple`.
- **Restarts and memory.** The source expects systemd to restart a node
  whose watchdog fires (src: src/impl/btc/node.cpp:861-866) and suggests a
  `MemoryMax=` cap without a value (src: src/c2pool/main_btc.cpp:1798-1801).
  The units use one rule: twice the highest resident memory (`VmHWM`) seen
  on the public voidbind nodes, rounded up to a whole GiB, and at least 2G.
  On 2026-12-16 the peaks were 1.9 GiB for `c2pool-ltc` and `c2pool-btc`,
  0.8 GiB for `c2pool-bip110`, 0.5 GiB for `c2pool-dash`, 0.4 GiB for
  `c2pool-bch` and 0.25 GiB for `c2pool-dgb` (the Dash nodes had run a few
  hours, the others three to five days): `MemoryMax=4G` for `c2pool-ltc` and
  `c2pool-btc`, `2G` for the others. A node that keeps both full UTXO sets
  (`--ltc-utxo-full`) was measured at 2.8 GiB resident (src:
  README.md:894-896); by the same rule, give it `6G`. A node that goes over
  its cap is killed by the kernel.
- **Dashboard.** The units bind the dashboard to the loopback address, so
  it stays off the internet: `--http 127.0.0.1:8080` on `c2pool-btc`,
  `-bch`, `-dgb` and `-bip110` (`HOST:PORT` binds one interface), and
  `--web-host 127.0.0.1` on `c2pool-dash` (src:
  src/c2pool/main_btc.cpp:447-452, src/c2pool/main_bch.cpp:993-997,
  src/c2pool/main_dgb.cpp:3541-3546, src/c2pool/main_bip110.cpp:3011-3012,
  src/c2pool/main_dash.cpp:14630-14631). In these five binaries the
  dashboard's own stratum port is 0, and stratum is a separate listener on
  the `--stratum` address, so a loopback dashboard leaves the stratum port
  open to miners (src: src/c2pool/main_btc.cpp:3027-3028, 3103;
  src/impl/bch/pool_entrypoint.hpp:966-967, 1069;
  src/c2pool/main_dgb.cpp:2288-2289, 2617;
  src/c2pool/main_dash.cpp:5754-5755, 2495;
  src/c2pool/main_bip110.cpp:800-801, 1885;
  src/core/web_server.cpp:15718-15720). `c2pool-ltc` differs: its web
  server opens stratum itself, on the `--http-host` address (src:
  src/c2pool/main_ltc.cpp:1004, 2950, 3237;
  src/core/web_server.cpp:16233-16237), so a loopback `--http-host` would
  close stratum to miners too. Its unit keeps the default (0.0.0.0); keep
  port 8080 closed in the firewall.
- **Explorer.** `start.sh` also starts `explorer/explorer.py` for `ltc`,
  `dash` and `bip110` (src: start.sh:164-168, 281-283); these units do not.
  To keep it, set `ExecStart=/opt/c2pool-<coin>/start.sh <extra flags>`
  instead (it picks the coin from the binary in its directory, src:
  start.sh:51): `start.sh` appends your flags to its own (src: start.sh:226) and
  replaces itself with the node (`exec`), so systemd still tracks
  the node as the main process (src: start.sh:284).

Not from the source, ordinary systemd choices: `User=`, `After=` /
`Wants=network-online.target`, `Restart=on-failure`, `WantedBy=`, the
install path `/opt/c2pool-<coin>` (the unpacked release package, with its
`lib/` and `web-static/`) and the data path `/var/lib/c2pool/<coin>`, which the README examples
above also use (src: README.md:1818, 1974, 2018, 2058). Create the data directory,
owned by the service user, before the first start. Replace every
`<placeholder>`; `--node-owner-address` is optional (drop the line to run
without one).

**`/etc/systemd/system/c2pool-ltc.service`** (flags: `--integrated`,
`--net`, `--dashboard-dir`, `--data-dir`, `--node-owner-address`; src:
src/c2pool/main_ltc.cpp:1402, 1368, 2054, 1337, 1728)

```ini
[Unit]
Description=c2pool-ltc (Litecoin + DOGE p2pool node)
Wants=network-online.target
After=network-online.target

[Service]
User=c2pool
WorkingDirectory=/opt/c2pool-ltc
Environment=LD_LIBRARY_PATH=/opt/c2pool-ltc/lib
ExecStart=/opt/c2pool-ltc/c2pool-ltc --integrated --net litecoin \
    --dashboard-dir /opt/c2pool-ltc/web-static \
    --data-dir /var/lib/c2pool/ltc \
    --node-owner-address <your-LTC-address>
Restart=on-failure
MemoryMax=4G

[Install]
WantedBy=multi-user.target
```

With a YAML config, `start.sh` passes `--config FILE --dashboard-dir DIR`
instead of `--integrated --net litecoin` (src: start.sh:65-69;
src/c2pool/main_ltc.cpp:1704). Stratum 9327 and web 8080 are the defaults
(src: start.sh:22, 64). `--http-host` (default 0.0.0.0) binds both, so the
unit keeps the default; keep port 8080 closed in the firewall (see
**Dashboard** above).

**`/etc/systemd/system/c2pool-btc.service`** (flags: `--coin-p2p-discover`,
`--stratum`, `--http`, `--data-dir`, `--node-owner-address`; src:
src/c2pool/main_btc.cpp:390, 443, 457, 367, 526)

```ini
[Unit]
Description=c2pool-btc (Bitcoin p2pool node)
Wants=network-online.target
After=network-online.target

[Service]
User=c2pool
WorkingDirectory=/opt/c2pool-btc
Environment=LD_LIBRARY_PATH=/opt/c2pool-btc/lib
ExecStart=/opt/c2pool-btc/c2pool-btc --coin-p2p-discover \
    --stratum 9332 --http 127.0.0.1:8080 \
    --data-dir /var/lib/c2pool/btc \
    --node-owner-address <your-BTC-address>
Restart=on-failure
MemoryMax=4G

[Install]
WantedBy=multi-user.target
```

**`/etc/systemd/system/c2pool-bch.service`** (flags: `--pool`,
`--coin-p2p-discover`, `--stratum`, `--http`, `--data-dir`,
`--node-owner-address`; src: src/c2pool/main_bch.cpp:975, 976, 985, 995,
956, 1099)

```ini
[Unit]
Description=c2pool-bch (Bitcoin Cash p2pool node)
Wants=network-online.target
After=network-online.target

[Service]
User=c2pool
WorkingDirectory=/opt/c2pool-bch
Environment=LD_LIBRARY_PATH=/opt/c2pool-bch/lib
ExecStart=/opt/c2pool-bch/c2pool-bch --pool --coin-p2p-discover \
    --stratum 9348 --http 127.0.0.1:8080 \
    --data-dir /var/lib/c2pool/bch \
    --node-owner-address <your-BCH-address>
Restart=on-failure
MemoryMax=2G

[Install]
WantedBy=multi-user.target
```

**`/etc/systemd/system/c2pool-dgb.service`** (flags: `--run`,
`--coin-p2p-discover`, `--stratum`, `--http`, `--data-dir`,
`--node-owner-address`; src: src/c2pool/main_dgb.cpp:3521, 3578, 3522, 3533,
3504, 3586)

```ini
[Unit]
Description=c2pool-dgb (DigiByte p2pool node)
Wants=network-online.target
After=network-online.target

[Service]
User=c2pool
WorkingDirectory=/opt/c2pool-dgb
Environment=LD_LIBRARY_PATH=/opt/c2pool-dgb/lib
ExecStart=/opt/c2pool-dgb/c2pool-dgb --run --coin-p2p-discover \
    --stratum 5025 --http 127.0.0.1:8080 \
    --data-dir /var/lib/c2pool/dgb \
    --node-owner-address <your-DGB-address>
Restart=on-failure
MemoryMax=2G

[Install]
WantedBy=multi-user.target
```

**`/etc/systemd/system/c2pool-dash.service`** (flags: `--run`, `--addnode`, `--stratum`,
`--web-host`, `--dashboard-dir`, `--data-dir`, `--node-owner-address`; src:
src/c2pool/main_dash.cpp:14104, 14123, 14671, 14630, 14662, 14094, 14581)

```ini
[Unit]
Description=c2pool-dash (Dash p2pool node)
Wants=network-online.target
After=network-online.target

[Service]
User=c2pool
WorkingDirectory=/opt/c2pool-dash
Environment=LD_LIBRARY_PATH=/opt/c2pool-dash/lib
ExecStart=/opt/c2pool-dash/c2pool-dash --run \
    --addnode dash.voidbind.com:8999 --stratum 7903 \
    --web-host 127.0.0.1 --dashboard-dir /opt/c2pool-dash/web-static \
    --data-dir /var/lib/c2pool/dash \
    --node-owner-address <your-DASH-address>
Restart=on-failure
MemoryMax=2G

[Install]
WantedBy=multi-user.target
```

The dashboard is on port 8080 by default (src: start.sh:74), here on
127.0.0.1 only. A daemonless
start of a build without BLS exits with status 2 unless `--allow-stub-bls`
is given (src: src/c2pool/main_dash.cpp:15188-15205). `c2pool-dash` has no
compiled share-chain seeds, so the unit names a public peer of the
p2pool-dash compatible share chain with `--addnode` (src: README.md:82-84).
[Run your own node](#run-your-own-node-recommended) gives the command for
the c2pool Dash share chain, and
[Startup with no share-chain peer](#startup-with-no-share-chain-peer-non-ltc-binaries)
says what a node does without a peer.

**`/etc/systemd/system/c2pool-bip110.service`** (flags: `--run`, `--http`,
`--node-owner-address`; src: src/c2pool/main_bip110.cpp:2985, 3001, 3070)

```ini
[Unit]
Description=c2pool-bip110 (BIP-110 BLAKE2b fork pool node)
Wants=network-online.target
After=network-online.target

[Service]
User=c2pool
WorkingDirectory=/opt/c2pool-bip110
Environment=LD_LIBRARY_PATH=/opt/c2pool-bip110/lib
Environment=HOME=/var/lib/c2pool/bip110
ExecStart=/opt/c2pool-bip110/c2pool-bip110 --run --http 127.0.0.1:8080 \
    --node-owner-address <your-BTC-address>
Restart=on-failure
MemoryMax=2G

[Install]
WantedBy=multi-user.target
```

`--run` binds Stratum on 9336 by default (src: start.sh:95-97). This binary
ignores unknown flags without an error (src: README.md:2089), so a typo in
`ExecStart` does not stop the service; check the startup log.

Install and start one of them:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now c2pool-btc
journalctl -u c2pool-btc -f
```

---

## Restore found-block history

A node's found-block ledger only holds the blocks the node saw itself, so a
node that joined the pool late (or lost its `found_blocks_db`) shows a short
Recent Blocks list, and its luck and effort start from there. The pool's
history is on every other node. To bring it in (`c2pool-ltc`):

```bash
# 1. Take the history from any node of the pool (its dashboard / web URL):
#    the LTC blocks, and the merged (DOGE) blocks.
curl -s https://ltc.voidbind.com/recent_blocks -o blocks.json
curl -s https://ltc.voidbind.com/recent_merged_blocks -o merged.json

# 2. Start your node once with both files, imported in this order:
./c2pool-ltc <your usual options> \
    --import-found-blocks blocks.json --import-found-blocks merged.json
```

`--import-found-blocks` may be given more than once or as a comma list
(`--import-found-blocks blocks.json,merged.json`); in the legacy YAML,
`import_found_blocks: [blocks.json, merged.json]` or a single path. Any node of
the pool will do: `http://<node>:<web-port>/recent_blocks` (8080 by default).
Each file is checked when the options are read, at its canonical path (a
symlink is followed to its target, which must be a regular file): a missing
or unreadable file, a directory, a device or FIFO, a value that is another
option (`--import-found-blocks --testnet`), a second file without its own
flag, or a file above 64 MiB or 100,000 entries stops the node at once with
an error (exit 1).

The import runs at startup, after the embedded header chains are synced (it
waits for the sync and says so in the log). Each file gets a summary line, then
the run a total, counted per chain:

```
found-block import merged.json: 9 rows: imported 8 (DOGE 8), ..., rejected 1 (DOGE: below_header_chain=1); ...
found-block import DONE (2 files): 15 rows: imported 12 (DOGE 8, LTC 4), ..., rejected 3 (DOGE: below_header_chain=1; LTC: not_on_chain=2); ...
```

It is safe to run again: a block the ledger already holds only gains the
fields it lacks, nothing the node recorded itself is replaced. There is no HTTP
write endpoint for this, on purpose.

What gets in:

- **Only blocks of their chain.** Each row's hash must be on the best chain of
  the node's own header chain for that chain: LTC rows against the embedded LTC
  header chain, merged (DOGE) rows from `/recent_merged_blocks` against the
  embedded DOGE header chain. Height, time and difficulty are then taken from
  that header (a wrong height in the file is repaired). A hash the chain does
  not hold (`not_on_chain`), a side-branch block (`not_main_chain`), another
  chain's row (`other_chain`), a duplicate and a malformed entry are refused
  and counted against the chain they name. Blocks below a header chain's
  starting checkpoint cannot be checked and are skipped as
  `below_header_chain` of that chain: LTC below `--header-checkpoint` (by
  default 3,088,000), DOGE below `--doge-header-checkpoint` (by default
  6,160,000). Merged rows on a node without the embedded DOGE header chain are
  `merged_unvalidated`.
- **Pool blocks on the source's word.** Where the node still has the block's
  body (the lite explorer's recent blocks) its coinbase must pay the p2pool
  donation script (`not_pool_block` otherwise). For older blocks it cannot be
  checked, and the row says where it came from: `"provenance": "imported"` on
  `/recent_blocks` (and `found_locally: false`, `luck_method: "relayed"`).
- **Luck and effort** count the imported rows like any other (`src/core/pool_luck.hpp`):
  integrated over the node's own rate history where it covers a round,
  otherwise a single sample at the pool rate the source recorded at find
  (`pool_hashrate_at_find`). A rate that is not plausibly the pool's is not
  stored, and that round reads `hashrate_unavailable` instead of an absurd
  luck: below the share chain's floor for the winning share's difficulty,
  below 1 % of the node's own rate history near the block (or of the median
  of the file's rates where that history does not reach), or above the whole
  network's rate.

A plain list of block hashes (one per line, `#` comments allowed, or a JSON
array of strings) works too; those rows carry no pool rate, so their rounds
have no luck unless the node's own history covers them.

`c2pool-btc` takes the same flag (no YAML key): each row is checked against
the embedded BTC header chain under the `BTC` label, and there is no merged
chain to import and no coinbase check. The ledger lives in the dashboard, so
the node needs `--http`. For example, the pool's two BTC blocks as a hash list:

```bash
cat > btc-blocks.txt <<'LIST'
# 886688 (2025-03-07), 955609 (2026-06-27)
00000000000000000001822dc3db70b75d281687f8baa10d1818d0703f49fec0
00000000000000000000c9f3c1b80c0f3fd57d18a8fc223cbec004f92b716fb7
LIST
./c2pool-btc <your usual options> --import-found-blocks btc-blocks.txt
```

The rows are then kept in `<data-dir>/bitcoin/found_blocks_db` like the
node's own finds, so the flag is needed once.

`c2pool-bch` takes the same flag (no YAML key; on master since 2026-12-15, not in
v0.2.12.20): each row is checked against
the embedded BCH header chain under the `BCH` label, with no merged chain and
no coinbase check, and the node needs `--http`. On mainnet that chain starts
at the built-in cold-start anchor (height 955,700). An older block with a
height in the file is skipped as `below_header_chain`; one given by hash
only is skipped as `not_on_chain`. The ledger is kept in
`<data-dir>/bitcoincash/found_blocks_db`:

```bash
curl -s https://bch.voidbind.com/recent_blocks -o bch-blocks.json
./c2pool-bch <your usual options> --import-found-blocks bch-blocks.json
```

---

## API endpoints

| Endpoint | Description |
|----------|-------------|
| `/local_stats` | Local node statistics (peers, hashrates, shares) |
| `/global_stats` | Pool-wide statistics |
| `/current_payouts` | Current PPLNS payout distribution |
| `/recent_blocks` | Recently found blocks |
| `/connected_miners` | Connected stratum workers |
| `/stratum_stats` | Per-worker stratum statistics (hashrate, difficulty, accepted/rejected) |
| `/sharechain/stats` | Share chain state |
| `/miner_thresholds` | Minimum viable hashrate, dust range |
| `/merged_stats` | Merged mining block statistics |
| `/current_merged_payouts` | Current merged mining payouts |
| `/recent_merged_blocks` | Recent merged-mined blocks |
| `/broadcaster_status` | Parent chain broadcaster status |
| `/api/explorer/getblockchaininfo` | Chain info ([local-only](#local-only-routes); off with `explorer: false` / `--no-explorer`) |
| `/api/explorer/getblockhash` | Block hash by height ([local-only](#local-only-routes)) |
| `/api/explorer/getblock` | Full block JSON by hash or height ([local-only](#local-only-routes)) |

See [docs/DASHBOARD_INTEGRATION.md](docs/DASHBOARD_INTEGRATION.md) for the
complete REST API reference and dashboard/explorer integration guide (and
[docs/FAQ.md](docs/FAQ.md) for common questions).

**Web dashboard** — served from `web-static/` by default:

```bash
xdg-open http://localhost:8080/
```

**Lite block explorer** — bundled Python app in `explorer/` for browsing recent blocks:

```yaml
# On by default (stores recent blocks + serves the REST API); "explorer: false" turns it off
# (without a YAML config: web.explorer = false in the TOML settings file)
explorer_url: "http://localhost:9090"
# start.sh / start.bat bind explorer.py to 127.0.0.1; name another address to open it
# explorer_host: 0.0.0.0
```

```bash
# Run the explorer UI against c2pool's API. It reads the node token from
# ~/.c2pool/web-admin.token; for a node run with --data-dir DIR, add
# --c2pool-token-file DIR/web-admin.token
python3 explorer/explorer.py --ltc-c2pool http://127.0.0.1:8080/api/explorer --web-port 9090
```

`--analytics-id G-XXXXXXXXXX` (off by default; a bad value exits 2) puts the same
Google Analytics tag and consent bar as the node's into every page the explorer
generates: GA4 page views only, after consent, with addresses and query strings
stripped. It is a separate process, so give it the flag as well as the node
(see [Google Analytics tag](#google-analytics-tag)).

The explorer shows block details, decoded coinbase scripts, THE commitment proofs for c2pool-found blocks, and links to Blockchair for transactions/addresses outside the stored range.

**Customization** — both the dashboard (`web-static/`) and the explorer (`explorer/explorer.py`)
are user-customizable components. Edit HTML/JS/CSS in `web-static/` or modify
`explorer/explorer.py` to change the design, add features, or integrate with your
own infrastructure. Block explorer links default to Blockchair but can be overridden
per-node via YAML config:

```yaml
address_explorer_prefix: "https://your-explorer.example.com/address/"
block_explorer_prefix: "https://your-explorer.example.com/block/"
tx_explorer_prefix: "https://your-explorer.example.com/tx/"
```

---

## Coinbase structure

Every block found by c2pool embeds structured data in the coinbase scriptSig:

```
[4]  BIP34 block height (consensus)
[44] AuxPoW merged mining commitment (when active)
[N]  Operator text (--coinbase-text, see per-lane defaults below)
[32] THE state root (sharechain state commitment)
[M]  THE metadata (pool analytics, fills remaining space)
     Total: 100 bytes (Bitcoin consensus limit)
```

The THE state root commits the sharechain state at block-find time (PPLNS
distribution, chain height, difficulty). Any node can verify a found block's
payouts match the committed state root.

### Operator text defaults

`--coinbase-text` is capped at 64 bytes (20 when merged mining is active, since
the AuxPoW commitment shares the same 100-byte budget).

| Lane | Default operator text |
|------|-----------------------|
| LTC (`c2pool`) | `/c2pool/` |
| DASH (`c2pool-dash`) mainnet | `/P2Pool-DASH/c2pool/` |
| DASH (`c2pool-dash`) testnet / regtest | `/P2Pool-tDASH/c2pool/` |

The DASH default embeds the canonical p2pool marker (`COINBASEEXT` from the
p2pool-dash oracle `networks/dash.py`) because block explorers attribute blocks
to a pool by coinbase text — [chainz.cryptoid.info](https://chainz.cryptoid.info/dash/extraction.dws?30.htm)
lists the pool as `P2Pool-DASH` and does not know the string `c2pool`. The
`c2pool/` suffix records which implementation mined the block. The coinbase text
is not consensus-bearing (peers never re-derive it), so overriding it cannot
orphan a share — but an override that drops `/P2Pool-DASH/` makes your blocks
unattributable on explorers.

DASH sources this default from its coin SSOT (`src/impl/dash/config_pool.hpp`);
the same pattern is available for the other lanes but is not yet wired there.

---

## Authority message blobs (V36)

```bash
# Create transition signal (authority key holder)
python3 util/create_transition_message.py create \
    --privkey <64-hex> \
    --from 36 --to 37 --msg "Upgrade to V37" --urgency recommended

# Pass blob at startup (node operator)
./c2pool --message-blob-hex 01a2b3c4...
```

See [util/README.md](util/README.md) for full documentation.

---

## Private sharechains

```bash
# Start a private chain
./c2pool --network-id DEADBEEF12345678

# Join the same chain
./c2pool --network-id DEADBEEF12345678 -n OPERATOR_IP:9326
```

The `--network-id` overrides the IDENTIFIER hashed into every share's
verification hash. Nodes without the correct ID cannot forge valid shares.
See [above](#configuration-reference-ltc-binary) for details.

---

## Build targets

| Target | Description |
|--------|-------------|
| `c2pool-ltc` | Primary binary — release packages ship this per-coin name (`c2pool` is the dev-build alias) |
| `c2pool-btc` | Bitcoin parent (`src/c2pool/main_btc.cpp`) |
| `c2pool-dgb` | DigiByte Scrypt parent (`src/c2pool/main_dgb.cpp`; `-DAUX_DOGE` for embedded DOGE) |
| `c2pool-bch` | Bitcoin Cash parent (`src/c2pool/main_bch.cpp`) |
| `c2pool-dash` | Dash parent (`src/c2pool/main_dash.cpp`); configure with `-DC2POOL_DASH_BLS=ON` — see [Dash: build with BLS](#dash-build-with-bls) |
| `c2pool-bip110` | BIP-110 BLAKE2b fork (`src/c2pool/main_bip110.cpp`) |
| `test_hardening` | Softfork gate + reply-matcher regression tests |
| `test_share_messages` | V36 authority message decrypt/verify tests |
| `test_coin_broadcaster` | Coin peer-manager and broadcaster tests |

```bash
cd build && ctest --output-on-failure -j$(nproc)
```

---

## Status

| Area | Status |
|---|---|
| V36 share format (LTC parent chain) | Production. Share version 3601 (V36 format) on mainnet since 2026-11-13 00:00:00 UTC (v0.2.12.1) |
| V36 share format (DGB Scrypt parent chain) | Running — `c2pool-dgb` daemonless public node (dgb.voidbind.com), joined to the live DGB sharechain via `--sharechain-addnode` |
| Daemonless per-coin nodes (BTC, BCH) | Running — public voidbind nodes with no coin daemon on the serve path |
| DASH (`c2pool-dash`) | Production on mainnet, daemonless by default (embedded coin state; `--coin-rpc` optional fallback) |
| Merged mining | DOGE in production (embedded); PEP, LKY, SHIC through external daemons, not production-tested; BELLS, JKC (segwit) not supported yet |
| Embedded LTC node | Working |
| Embedded DOGE node | Working |
| Embedded BIP-110 daemonless pool (BLAKE2b fork) | Experimental (live on bip110.voidbind.com; fork-follow + Stratum mining + reward-safe mempool-serving on `master` #1439) |
| Coin daemon RPC/P2P | Hardened |
| Stratum mining server | Working |
| VARDIFF | Working |
| Payout / PPLNS | Working |
| Authority message blobs (V36) | Working |
| Solo / Custodial modes | Disabled since v0.2.11.1, still in v0.2.12.12.2 (`c2pool-ltc` refuses to start: their blocks were invalid); not yet fixed |
| Test suite | About 6,500 test cases across about 970 suites |

> **Need a pool running today?** Use the
> [latest c2pool release](https://github.com/frstrtr/c2pool/releases/latest).
> The Python [p2pool-merged-v36](https://github.com/frstrtr/p2pool-merged-v36)
> is no longer maintained and has not been on the LTC share chain since the
> share version 3601 flag day (2026-11-13 00:00:00 UTC).

---

## Community

- Telegram: <https://t.me/c2pooldev>
- Discord: <https://discord.gg/yb6ujsPRsv>

---

## V37 development

- **V37 Purple Paper** (Work Receipts design): https://frstrtr.github.io/c2pool/purple-paper.html
  Erratum E-1: section 9 said the coinbase pays owed amounts "largest first"; the
  rule is **oldest first**. Corrected on the site (PR #1881) and in the repository
  copy (PR #1884).
- Dev chat (Telegram): https://t.me/c2pooldev
- V37 dev-branch primitives (diff): https://github.com/frstrtr/c2pool/compare/master...v37-dev

---

## Derived projects

- [Mercatura P2Pool](https://git.mercaturacore.com/Mercatura-Core/Mercatura-P2Pool):
  derived from c2pool V36 at
  [`1b70becb`](https://github.com/frstrtr/c2pool/commit/1b70becb08f3f424ab2de3846edff705218626ac)
  (committed 2026-12-06 UTC), AGPL-3.0-or-later, experimental, no wire
  compatibility with c2pool promised
  ([NOTICE](https://git.mercaturacore.com/Mercatura-Core/Mercatura-P2Pool/src/branch/v0.1/NOTICE)).

---

## License

- **c2pool daemon** (this repository): [AGPL-3.0-or-later](LICENSE). Network use triggers the AGPL source-provision obligation.
- **c2pool-core-engine** (extracted primitive layer): Apache-2.0, in the separate [c2pool-core-engine](https://github.com/frstrtr/c2pool-core-engine) repository.
- **Bundled `src/btclibs/` and third-party crypto**: retain their original MIT licenses (notices preserved in-file).
- **V37 Purple Paper** (frstrtr.github.io/c2pool): MIT License (as with the Bitcoin whitepaper). The remaining site articles are © technocore.one, all rights reserved.

### Install guides
- [Ubuntu / Debian / Linux](doc/build-unix.md)
- [macOS (Intel & Apple Silicon)](doc/build-macos.md)
- [Windows](doc/build-windows.md)

See [deploy/DEPLOY.md](deploy/DEPLOY.md) for HiveOS/MinerStat/RaveOS setup.
