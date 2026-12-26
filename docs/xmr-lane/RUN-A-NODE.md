# Run a daemonless XMR node (c2pool-v37-xmr)

This guide takes you from a clean Linux account to a running
`c2pool-v37-xmr` node that joins a pool and serves work to your miners.
It covers stagenet. On mainnet the node runs follow-only (see
[Mainnet](#11-mainnet)).

There are two ways to get the node: install the release package
(section 2, no compiler needed), or build it from source (section 3). The
pool pays miners by WRS / PPR (Work Receipt Settlement, pay per receipt):
every pool block pays the miners whose shares the pool has booked.

"Daemonless" means the node needs no monerod. It talks to the Monero
network over levin (the Monero P2P protocol), keeps its own verified chain
index, builds block templates itself and sends found blocks over levin. It
makes no monerod RPC call. It starts from a pinned snapshot instead of
genesis. The pool's nodes keep the Path B carrier chain of the shares they
book and relay to each other; every pool block pays the window of that
chain.

The node is an experimental prototype. Read [Known limits](#known-limits)
before you point real hashrate at it.

Commands marked `<!-- check -->` in the source of this file are run by
`scripts/xmr-run-a-node-check.sh`, so they stay correct.

## 1. What you need

- Linux x86_64. Tested on Ubuntu 24.04 (glibc 2.39) and Ubuntu 26.04
  (glibc 2.43). The release package needs the glibc named in its
  `GLIBC_FLOOR` file or newer, and libstdc++ from GCC 13 or newer
  (`BUILDINFO.txt` names both). Ubuntu 22.04 is too old.
- 4 CPU threads or more, 4 GB RAM to run the node (8 GB to build it), 20 GB
  free disk for stagenet. Measured numbers are in [Resources](#resources).
- A shell account. You need `sudo` only for a system-wide install or to
  install build packages.
- For stagenet: a stagenet payout address (`5...`), and from your pool's
  operator the pool identity and one or more relay peers
  (see [Join a pool](#6-join-a-pool)).
- The payout address must be a MAIN (standard) address: `4...` on mainnet,
  `5...` on stagenet. Subaddresses and integrated addresses are not
  supported as payees. The node refuses a subaddress for
  `--node-owner-address` and for `--payout-address` (with `--mine`) at
  start, and a miner's stratum login with one is refused and closed.

## 2. Install the release package

The package is `c2pool-xmr-<version>-linux-x86_64.tar.gz`, with a
`.sha256` file next to it. It holds the stripped binary (RandomX on,
libgcc linked in; it uses the system's libstdc++, which must come from
GCC 13 or newer, as on Ubuntu 24.04), the dashboard files, these docs, the
systemd unit and `install.sh`. It is built by
`scripts/xmr-node/build-release.sh`.

```sh
sha256sum -c c2pool-xmr-<version>-linux-x86_64.tar.gz.sha256
tar xzf c2pool-xmr-<version>-linux-x86_64.tar.gz
cd c2pool-xmr-<version>-linux-x86_64
./install.sh --user
```

As a normal user (install.sh --user) it installs into `~/.local/c2pool-xmr`
with data in `~/.c2pool-xmr`. Change these with the install.sh options
--prefix DIR and --data DIR. Run as root without --user and it installs into
`/opt/c2pool-xmr`, keeps data in `/var/lib/c2pool-xmr` and creates the
system user `c2pool-xmr`. Add --systemd to also install the unit
(a user unit or a system unit). The unit is written but not enabled or
started.

`install.sh` checks the package against `SHA256SUMS`, the glibc version,
RAM and free disk. It writes `node.env` into the data directory only if
there is none yet, and it never starts, stops or changes any other service.

Check the installed binary:

```sh
~/.local/c2pool-xmr/bin/c2pool-v37-xmr --version
```

It prints the build, the default network and the pinned snapshot heights.
Then go on with [The pinned snapshot](#4-the-pinned-snapshot).

## 3. Or build from source

For the full, tested walk-through on a fresh Ubuntu 24.04 (pinned Conan,
commit check, tests, hash comparison, packaging your own binary) see
[BUILD-FROM-SOURCE.md](BUILD-FROM-SOURCE.md). The short version follows.

### 3.1 Install packages (admin, once)

<!-- check build -->
```sh
sudo apt-get update
sudo apt-get install -y --no-upgrade build-essential g++-13 git python3-venv libsecp256k1-dev curl openssl rsync
```

If `apt-get` says `Could not get lock /var/lib/dpkg/lock-frontend ... held by
... unattended-upgr`, the system is updating itself. Wait until that process
exits and run the command again.

- `g++-13`: the pinned compiler. The build profile uses GCC 13 even where
  the system default `g++` is newer (Ubuntu 26.04 ships GCC 15).
- `libsecp256k1-dev`: the one library that comes from the system.
- Boost is **not** needed from the system. Conan builds the pinned Boost
  (see [doc/build-unix.md](../../doc/build-unix.md)).

### 3.2 Build from a tag

Install Conan and CMake into a private venv (no system CMake needed):

<!-- check build -->
```sh
python3 -m venv ~/c2pool-tools
~/c2pool-tools/bin/pip install --quiet "conan>=2.0,<3" "cmake>=3.28"
export PATH="$HOME/c2pool-tools/bin:$PATH"
conan profile detect --force
```

Get the source and pick the ref to build. `REF` is a release tag. **No
release tag for the XMR node exists yet (not yet).** Until one does, use
the commit your pool operator names, or `master`, and set it before the
block below (`REF=<that commit>` or `REF=master`). `master` has the pinned
snapshot boot (c2pool #1777). Every node of one pool should run the same
commit.

To build the release package yourself instead, run
`scripts/xmr-node/build-release.sh` in the checkout after the venv and
packages above. It writes the tarball to `dist/`.

<!-- check build -->
```sh
: "${REF:?set REF first, e.g. REF=1a2b3c4 (the release tag or commit your pool operator names)}"
git clone --filter=blob:none https://github.com/frstrtr/c2pool.git ~/c2pool
cd ~/c2pool
git checkout "$REF"
```

Build. `JOBS` is the number of parallel compile jobs. Lower it on a small
machine.

<!-- check build -->
```sh
cd ~/c2pool
export PATH="$HOME/c2pool-tools/bin:$PATH"
export CC=gcc-13 CXX=g++-13
JOBS=4
conan install . -pr:a=ci/conan/linux-gcc13.profile --build=missing \
  --output-folder=build -c tools.build:jobs=$JOBS
cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE=build/conan_toolchain.cmake \
  -DCMAKE_BUILD_TYPE=Release -DXMR_BUILD_RANDOMX=ON
cmake --build build --target c2pool-v37-xmr -j$JOBS
```

- The first `conan install` downloads the dependencies into `~/.conan2`
  (prebuilt where Conan Center has them, otherwise it builds them from
  source, which is slow). Later builds reuse them.
- `-DXMR_BUILD_RANDOMX=ON` is required. Without RandomX the node cannot
  verify the proof of work of the blocks it receives.
- If `conan install` stalls downloading bzip2 sources, see the mirror fix in
  [doc/build-unix.md](../../doc/build-unix.md#conan-install-hangs--fails-downloading-from-sourcewareorg-bzip2).

Check the binary and its flags:

<!-- check -->
```sh
cd ~/c2pool
./build/src/c2pool/c2pool-v37-xmr --help | grep -- '--native-output-set'
```

## 4. The pinned snapshot

The node does not replay Monero from genesis. It starts from a pinned
snapshot with two parts:

1. **The anchor.** A block at height H_a with its difficulty and weight
   windows and the roots of the output set and spent set. It is compiled
   into the binary from
   `src/impl/xmr/native/anchor/xmr_chain_anchor_stagenet_f2.inc`.
2. **The output-set file.** Every RingCT output and spent key image up to
   H_a. It is too big to compile in (stagenet 1.1 GiB, mainnet 17.1 GiB), so
   you obtain it separately and pass it with `--native-output-set`.

At boot the node hashes the whole file and refuses to start unless its size
and sha256 equal the pin in the binary. Then it checks the file's roots
against the anchor. Then it fetches the block at H_a from live peers and
checks that it hashes to the pinned id ("gate 4"). The pinned values and the
full procedure are in
[PINNED-SNAPSHOTS.md](PINNED-SNAPSHOTS.md). The stagenet pin:

| | |
|---|---|
| H_a | `2213803` |
| Anchor block id | `571f97ae8e7cd7816065c08260a3b65d0192b85d57e9961fa93e102629e6d3ee` |
| Output-set file | `xmr_stagenet_output_set.bin`, `1170058729` bytes |
| Output-set sha256 | `186b23c3b43cbc61e6132a9b4927e4eeb3666f153d2f2c5f9d52814d670dcb7d` |

Check that the anchor in your checkout is the pinned one:

<!-- check -->
```sh
cd ~/c2pool
echo "7e39e1a206c4f18776f6f6d83b518fd7146cdd66eacd6d28752446168e88a4a5  src/impl/xmr/native/anchor/xmr_chain_anchor_stagenet_f2.inc" | sha256sum -c -
```

### 4.1 Obtain the output-set file

There are three ways. Whichever you use, the node checks the sha256 at
every boot, so a wrong file cannot start it.

| Way | Status |
|---|---|
| Download the published file from the release | **not yet**: no release carries it. The URL in PINNED-SNAPSHOTS.md is a placeholder. |
| Mint it with your own monerod and the repo tool | available today |
| Copy it from someone who already has it | available today |

**Download it.** When a release carries the file, or your pool operator
publishes a download URL, fetch it straight into the data directory and
check it before the first start (`~/.c2pool-xmr` is the package's default
data directory; the source build below uses `~/xmr-stagenet`):

```sh
cd ~/.c2pool-xmr
curl -L -C - -o xmr_stagenet_output_set.bin "<URL from your pool operator or the release>"
echo "186b23c3b43cbc61e6132a9b4927e4eeb3666f153d2f2c5f9d52814d670dcb7d  xmr_stagenet_output_set.bin" | sha256sum -c -
```

`sha256sum` must print `OK`. `-C -` resumes a broken download. The file is
1.1 GiB, so the check takes a few seconds.

**Mint it yourself.** The mint tool is in the source tree
(`tools/xmr-anchor-gen/`), not in the package. You need your own synced, unrestricted monerod (no
`--restricted-rpc`) past H_a. The tool is read-only. The stagenet mint took
about 36 minutes and 1.5 GB RAM.

```sh
cd ~/c2pool
mkdir -p ~/xmr-stagenet
python3 tools/xmr-anchor-gen/xmr_anchor_gen.py \
  --rpc http://127.0.0.1:38081 --net stagenet --height 2213803 \
  --output-set --output-set-out ~/xmr-stagenet/xmr_stagenet_output_set.bin \
  --out ~/xmr-stagenet/xmr_chain_anchor_stagenet_f2.inc
```

`--height 2213803` is required: without it the tool picks `tip - 720`, which
is a different anchor. If the walk stops, run the same command again with
`--resume` added.

**Copy it.** Any copy works. Set `SRC` to where the file is: a local path
(a disk, or a directory another user shared with you) or `<user>@<host>:<dir>`
for a copy over ssh from a pool member.

```sh
SRC=<user>@<host>:<dir>    # or a local directory
mkdir -p ~/xmr-stagenet
rsync --partial --progress "$SRC/xmr_stagenet_output_set.bin" ~/xmr-stagenet/
```

**Verify it** (the node repeats this check at boot):

```sh
cd ~/xmr-stagenet
echo "186b23c3b43cbc61e6132a9b4927e4eeb3666f153d2f2c5f9d52814d670dcb7d  xmr_stagenet_output_set.bin" | sha256sum -c -
```

### 4.2 Check the pin against your own monerod

You do not have to trust the pin. With your own synced monerod:

1. Ask it for the block id at H_a. It must equal the pinned anchor block id:

   ```sh
   curl -s http://127.0.0.1:38081/json_rpc \
     -d '{"jsonrpc":"2.0","id":"0","method":"get_block_header_by_height","params":{"height":2213803}}' \
     | grep '"hash"'
   # expect "hash": "571f97ae8e7cd7816065c08260a3b65d0192b85d57e9961fa93e102629e6d3ee"
   ```

2. For a full check, mint the files yourself as in 4.1 and compare them with
   the pins. The output-set sha256 must match byte for byte, and so must the
   anchor body. See "Compare your result with the pins" in
   [PINNED-SNAPSHOTS.md](PINNED-SNAPSHOTS.md#compare-your-result-with-the-pins).
3. Point the node's levin peer at your monerod with
   `--native-connect 127.0.0.1:38080`. Gate 4 then fetches the anchor block from your own
   monerod and re-hashes it before the node serves anything.

## 5. Before you start

Make a data directory:

<!-- check -->
```sh
mkdir -p ~/xmr-stagenet/data
```

Set these values. Your pool operator gives you `POOL_IDENTITY` and
`RELAY_PEER`.

```sh
ADDR=5...                       # your stagenet payout address
POOL_IDENTITY='<H>:<64 hex digits>:<headline>'   # the pool identity
RELAY_PEER=<host:port>          # a relay address of a node already in the pool
RELAY_LISTEN=0.0.0.0:<port>     # where this node accepts relay peers
LEVIN_PEER=<ip>:38080           # a monerod levin port you trust (yours if you have one)
STRATUM_BIND=0.0.0.0            # 127.0.0.1 if the miners run on this machine
STRATUM_PORT=3333
```

Use at least two relay peers when the pool has them: repeat `--relay-peer` in
the command of section 6. A node that is new to a running pool takes over the
pool's payout state only while it is linked to at least two of the pool's nodes
(`--join-min-peers`, default 2).
If the pool has only one other node, set `--join-min-peers 1`; otherwise the
new node keeps waiting. It then relies on that one node to name the pool's best
position.
A node that already works on a chain of its own compares it with its peers'
chains itself, and one linked pool node is enough for it to go over to a heavier
one while both still hold the shares down to the place where the two chains
parted. Where they do not, it waits for a second pool node, and the `split:`
line says so. Such a link is compared once: if this node's chain counted more
then, only a new link, to the same pool node or to another one, compares again.
Across a passed vote on new rules a second pool node is needed as well. Where
the pool's chain became the heavier one only after more than 120,960 positions
past the fork, the node stays on its own chain until its own chain stands 1,153
positions past the fork, and then goes over by itself soon after. Lines that
begin with `split:` in the log and in the status say how many positions ago the
two chains parted, and which one counts more.

**A new node compares before it works.** A node that holds no chain of the pool
does not take the first one it is given. It first asks each address of your
`--relay-peer` list, and of the built-in bootstrap list, for the short records of
its chain, and fetches the whole of a chain only where those show more work than
the best one so far. Then it takes the best one, once. Until then nothing of any
chain is stored or named to other nodes, your miners stay connected and get no
job, and the status block has a line `comparing: ...`. List the pool nodes you
trust: one honest node on the list is enough for its chain to be compared.
In the first hours of a pool it is different: its nodes still give every share
from the first one, so the node can verify a whole chain itself meanwhile. From
then on it gives jobs on that chain and compares beside them. If it takes a peer's
chain in the end, the shares your miners found since the two chains parted count
no more.

How long: a few minutes with peers that answer well. A peer that answers slowly,
or not at all, holds the node until it used the time its own chain needs: the
number of requests, at least 6, times 11 s (`--pathb-abandon-timeout`). A silent
one: 66 s. One that sends everything as slowly as it may: 38 min 30 s for the shortest
pool, about 68 min for a usual one, for each address, one after another. An
address that nobody answers at costs up to 13 s. When no address of the lists
answers, the node compares the pool nodes that are linked at that moment. The
line `comparing: ...` gives the time left at most: that of the peers still to go,
one after another, as far as they showed their chains. On top come the rest of an
answer that a peer was asked for in time (once for each peer, 3 min 7 s at most),
the checks this machine makes itself, the addresses not tried yet, and a last look
at the newest shares of a peer already compared, before another chain replaces its.
While the node's Monero view is still syncing, a chain that waits for a Monero
block has no limit. A restart begins the comparison again. An address can be a
name: the node behind it counts as listed also where it linked in by itself.

After it the node catches up with what the pool did meanwhile. Its jobs begin at
once, unless the newest share of the chain it took is more than two Monero blocks
behind. Then a job could not find a Monero block any more, and the node first waits
for its peers (`template=catching up ...`): 11 s at most by the clock
(`--pathb-abandon-timeout`) from the moment it took the chain, whatever is still
missing by then, its own checks included. After that it gives jobs on the old block
and goes on catching up beside them. At a node that had a chain at its start and had
not caught up before, the wait runs from its first linked pool node on, and at one
that verifies its chain itself from the first share on. It comes once after a start:
no peer can make it longer, and a chain that the node takes over later does not begin
it again. When a peer offers another chain later, the node compares it beside the
jobs, however long that peer takes. A `--pathb-launch` order does not count while the
node compares.

The chain with more work wins, and at the same work the one whose newest share has
the lower id. The log says what was weighed: `relay: two chains weighed by ...`, with
both sums. `weighed=start`: all the work of both chains. `weighed=fork`: the work
above the last share they have in common (each sum may hold the same work below it as
well). `weighed=height`: neither can be read, as when the two parted more than some
9 hours of the other chain's shares ago (at the pool's usual pace), or they lie on the
two sides of a rules change, or a node weighs an old chain of its peers against one it
began itself while it was new; then the work at the Monero heights that both count
decides. A new node picks among the chains of its peers in the same way. The chain that
was left, offered back, is weighed by the same measure within the same reach; past it the
node can go back once. The `switches:` line of the status block repeats the last of these
words (`-`: none since the start).

Open `STRATUM_PORT` to your miners and `RELAY_LISTEN` to the other pool
nodes. The node opens no levin listen port. It only dials out: to
`LEVIN_PEER`, and to other Monero peers it learns from it.

monerod accepts one connection per IP address by default
(`--max-connections-per-ip 1`). If another node on your IP address already
uses `LEVIN_PEER`, gate 4 fails with `no peer confirmed the anchor block`.
Then use a different `LEVIN_PEER`, or raise that limit on your monerod. If
you have no monerod, add `--native-seeds` to the command below to start from
the network's seed nodes. On a slow link also add
`--anchor-confirm-timeout-ms 180000`.

## 6. Join a pool

### 6.1 With the package

All launch flags live in `node.env` in the data directory, one flag per
line, each with a comment. Replace every `<placeholder>`: the pool identity
(`--pool-genesis-from`), the two public relay nodes (`--relay-peer`), your
relay port, and your MAIN payout address. `--give-author-pct 0.1` gives
0.1% of the weight of this node's jobs to the author; set it to 0 to opt
out. `--node-owner-fee-pct` with `--node-owner-address` is optional: the
node owner's weight share in this node's jobs. `--mine` stays commented
out. Relative paths in `node.env` are under the data directory.

Start it by hand:

```sh
cd ~/.c2pool-xmr
nohup ~/.local/c2pool-xmr/bin/run-node.sh ~/.c2pool-xmr/node.env > node.log 2>&1 &
```

or with the unit (after ./install.sh --user --systemd):

```sh
systemctl --user daemon-reload
systemctl --user start c2pool-xmr
journalctl --user -u c2pool-xmr -f
```

For a user unit that keeps running after you log out, an admin runs
`loginctl enable-linger <user>` once.

`run-node.sh` also starts `memguard.sh`. It watches `MemAvailable` and
stops the node cleanly (SIGINT) when it falls below `MEMGUARD_MIN_MB`
(1024 MB by default, set in `node.env`). The unit sets `OOMScoreAdjust=1000`
and a `MemoryMax=4G` hint.

The dashboard is at `http://127.0.0.1:8080/` (the `--web-host` and
`--web-port` lines). To see it from another machine, forward the port
over ssh rather than binding it to `0.0.0.0`.

### 6.2 By hand (source build)

Start the node. Run it under `nohup`, `tmux` or a service manager so it
keeps running when you log out:

```sh
cd ~/xmr-stagenet
nohup ~/c2pool/build/src/c2pool/c2pool-v37-xmr --network stagenet \
  --xmr-template-source native --arm-order p2p-first \
  --native-connect "$LEVIN_PEER" \
  --native-output-set ~/xmr-stagenet/xmr_stagenet_output_set.bin \
  --native-snapshot-path ~/xmr-stagenet/data/native.snap \
  --data-dir ~/xmr-stagenet/data --randomx \
  --pool-genesis-from "$POOL_IDENTITY" --relay-listen "$RELAY_LISTEN" --relay-peer "$RELAY_PEER" \
  --payout-address "$ADDR" --give-author-pct 0.1 \
  --web-port 8080 --web-host 127.0.0.1 --dashboard-dir ~/c2pool/web-static \
  --stratum-bind-host "$STRATUM_BIND" --stratum-port "$STRATUM_PORT" \
  --status-every 30 > ~/xmr-stagenet/node.log 2>&1 &
echo "node pid $!"
```

What the flags do:

| Flag | Meaning |
|---|---|
| `--network stagenet` | the Monero network (mainnet: [follow-only](#11-mainnet)) |
| `--xmr-template-source native` | the embedded node builds the template, not monerod. The pool needs this flag: it does not run on an outside monerod's templates yet, and a start without the flag ends at once with a line that says what to type. |
| `--arm-order p2p-first` | the embedded node is the tip and sends found blocks over levin. No monerod RPC. |
| `--native-connect <ip:port>` | a levin peer to use. Repeat it for more peers. |
| `--native-seeds` | use the network's seed nodes instead of, or as well as, `--native-connect` |
| `--native-output-set <file>` | the output-set file. Without `--native-anchor` the node boots from the compiled-in pinned anchor. |
| `--native-snapshot-path <file>` | save the chain index here so a restart resumes (see [Restart](#9-restart-and-resume)) |
| `--data-dir <dir>` | the Path B store (`pathb_db`) |
| `--randomx` | verify RandomX proof of work (the pool node needs it) |
| `--pool-genesis-from <H>:<hash64>:"<headline>"` | the pool identity, derived (every network) |
| `--pool-genesis <hex64>:<H>` | a raw pool genesis with its height, for test networks only (regtest, testnet, stagenet). It names no Monero block, so a new node can join such a pool only when its own Monero walk begins at or below `<H>`: it then holds the block there. |
| `--pathb-launch` | the launch order: this node may begin the pool's chain, on the launch day only (see [The pool's first node](#63-the-pools-first-node)). Every other node waits for the chain. With a raw genesis there is no launch day: on test networks with a raw identity a second chain can still begin on any day. |
| `--journal-depth <n>` | how many positions the node can rewind by itself (default and floor 1152; raise only). After a raise the node starts at the largest depth its own store carries. If that is less than you asked for, the log says how much higher the best position must be before one restart reaches it. A larger depth keeps more of the chain, on the disk and in memory: about twice the depth you asked for plus 3,500 positions (a pool makes about one position every 10 seconds). Before you go back to an older version, stop the node, copy its store (`pathb_db`) and set the depth back to the default, also when the log said nothing about it. |
| `--relay-listen <host:port>` | accept relay connections from other pool nodes |
| `--relay-peer <host:port>` | dial a pool node. Repeat it for more peers. |
| `--join-min-peers <n>` | pool nodes this node must be linked to before it takes over the pool's payout state (default 2) |
| `--no-relay-bootstrap` | do not dial the network's bootstrap peers (see [BOOTSTRAP-NODES.md](BOOTSTRAP-NODES.md)) |
| `--relay-discovery <on\|off>` | ask the peers for more peers, keep a list of them and dial them (default on) |
| `--payout-address <addr>` | the payee of the in-process miner's jobs |
| `--stratum-bind-host <ip>`, `--stratum-port <p>` | where miners connect (default `127.0.0.1:3333`) |
| `--stratum-tell-not-counted` | tell a miner in one line when a share that was answered OK did not count (default off, see [Shares that do not count](#72-shares-that-do-not-count)) |
| `--give-author-pct <p>` | the author's weight share in this node's jobs, in percent |
| `--node-owner-fee-pct <p>`, `--node-owner-address <addr>` | the node owner's weight share in this node's jobs, and its standard address |
| `--mine [threads]` | the in-process RandomX CPU miner on this node's jobs |
| `--web-port <p>`, `--web-host <ip>` | the dashboard (`http://<web-host>:<web-port>/`). Off unless `--web-port` is set. |
| `--dashboard-dir <dir>` | the dashboard files (`web-static/`). `run-node.sh` sets it for the package. |
| `--status-every <s>` | seconds between status blocks in the log |

When the relay link is up, the `relay:` status line shows `ready=1` and
`hello ok=1` for one peer.

Every node of one pool uses the same pool identity. The relay compares the
pool id in its HELLO and refuses a peer from another pool
(`TAG_MISMATCH field=pool_id`). It compares the pool's rules too and refuses a
peer whose program has other rules (`LANE_RULES_MISMATCH`, with the name of
the rule).

The share difficulty is the pool's `d` (the `template` line). Miners get
jobs at `d`; `--stratum-min-diff-shift <s>` serves stratum shares at
`max(1, d >> s)`.

The author's share: `--give-author-pct <p>` gives p percent of the weight of
this node's jobs to the author; it defaults to 0.1 (`--give-author-pct 0` opts out).
The value rides in each share and every node splits the share's weight by
it, so it is never a separate output. The node owner's share
(`--node-owner-fee-pct`, `--node-owner-address`, a MAIN address) defaults
to 0.

### 6.3 The pool's first node

A pool's chain begins once, and one node begins it: the node whose owner
starts it with `--pathb-launch`. Every other node waits for the chain, with
peers or without them. It gives out no work, its miners may stay connected,
and its status block says
`template=waiting for the pool's chain: no launch order on this node`. When
the first carrier reaches it, it goes on by itself.

**Be at the Monero tip before the starting block is known.** The pool identity
names the hash of the pool's starting block (`<H>`), so nobody can write it
down before that block is mined. The launch day begins 60 blocks later, about
two hours, and it is three blocks long. A fresh node first has to walk from the
anchor of its release to the tip of the network, and that walk has to be over by
then. The older the anchor, the longer the walk. A release says how old its
anchor may be for a start on the launch day; where it does not say so, walk
before.

Walk with a pool identity of your own on the anchor's own block, both values
from [The pinned snapshot](#4-the-pinned-snapshot), with no relay and without
`--pathb-launch`:

```sh
cd ~/xmr-stagenet
nohup ~/c2pool/build/src/c2pool/c2pool-v37-xmr --network stagenet \
  --xmr-template-source native --arm-order p2p-first \
  --native-connect "$LEVIN_PEER" \
  --native-output-set ~/xmr-stagenet/xmr_stagenet_output_set.bin \
  --native-snapshot-path ~/xmr-stagenet/data/native.snap \
  --data-dir ~/xmr-stagenet/data --randomx \
  --pool-genesis-from "2213803:571f97ae8e7cd7816065c08260a3b65d0192b85d57e9961fa93e102629e6d3ee:warm-up" \
  --no-relay-bootstrap --relay-discovery off \
  --stratum-bind-host 127.0.0.1 \
  --payout-address "$ADDR" --status-every 30 > ~/xmr-stagenet/warm-up.log 2>&1 &
```

Send no miner to the warm-up. Its port is open from the start and it has no work
to give, so a miner that logs in there stands still.
`--stratum-bind-host 127.0.0.1` keeps the other machines away.

In the log, `monero=` on the `status:` line goes up to the height of the
network. Leave the node running until the starting block is known. Then stop it
with `SIGINT` and wait for `c2pool-v37-xmr: stopped`.

**The real start has `--pathb-launch`.** Without that flag nobody begins the
chain and the launch day passes. Set `POOL_IDENTITY` to the real identity, keep
the **same** `--native-snapshot-path` and `--data-dir`, and start the node with
your usual flags. It goes on from the tip:

```sh
cd ~/xmr-stagenet
nohup ~/c2pool/build/src/c2pool/c2pool-v37-xmr --network stagenet \
  --xmr-template-source native --arm-order p2p-first \
  --native-connect "$LEVIN_PEER" \
  --native-output-set ~/xmr-stagenet/xmr_stagenet_output_set.bin \
  --native-snapshot-path ~/xmr-stagenet/data/native.snap \
  --data-dir ~/xmr-stagenet/data --randomx \
  --pool-genesis-from "$POOL_IDENTITY" --pathb-launch \
  --relay-listen "$RELAY_LISTEN" \
  --stratum-bind-host "$STRATUM_BIND" --stratum-port "$STRATUM_PORT" \
  --payout-address "$ADDR" --status-every 30 > ~/xmr-stagenet/node.log 2>&1 &
```

The command has no `--relay-peer`: no node is in the pool yet, and `RELAY_PEER`
has no value. The other owners' nodes dial this one: give them the public address
and the port of `RELAY_LISTEN`. When another owner's node already waits for this
pool, you can add `--relay-peer` with its address too.

The warm-up leaves a store directory and a launch sign of its own pool id behind;
no other pool reads them.

**Point at least one miner at the node before the launch day begins.** The chain
begins with a miner's first share: with no miner the three blocks pass and nobody
has a chain. The miner finds the port closed until the starting block is 60 blocks
deep, keeps trying and comes in by itself. Then the log shows

1. `template 1: tip=... x=1 ...`: the launch order counts and the miners have
   work;
2. `best pos=1` or more on the `status:` line, after the first share: the chain
   has begun. The end of the launch day does not matter to it any more, and the
   other nodes take the chain from this one.

If `template 1` does not come, `template=` on the `status:` line names the reason.
`no launch order on this node` means that the flag is missing: stop the node and
start it with `--pathb-launch`.

With the package, do the same in `node.env`: the warm-up identity in the
`--pool-genesis-from` line, the `--relay-listen` and `--relay-peer` lines commented
out, `127.0.0.1` in the `--stratum-bind-host` line, and two lines more for
`--no-relay-bootstrap` and `--relay-discovery off`. Before the real start put the
lines back, take the `#` away from the `--pathb-launch` line, and leave the
`--relay-peer` lines out unless another owner's node already waits for this pool.

`--follow-only` does not do this, even with the same `--native-snapshot-path`.
It keeps the block weights in a directory of its own, and a node that starts on
its snapshot has none for the 60 blocks below `<H>`, unless you stopped it no
more than four blocks above `<H>`. Without them the launch node logs
`template=defer` for the whole launch day.

**Before the launch day.** A node that is started early waits until the starting
block is 60 Monero blocks deep. Until then it opens no store, no relay and no
miners' port. It logs one `start: waiting ...` line per status interval, and
`SIGINT` stops it at any time:

- `start: waiting for the starting block: ...`: the block is there and not deep
  enough yet.
- `start: waiting for this node's own Monero walk to reach the starting block:
  this node is at ..., H=... (... blocks to go), its Monero peers are at ...`:
  the node still walks up to `<H>`. Compare the two heights to see whether it will
  be in time. A start that waited like this opens the miners' port only once it
  is level with its Monero peers and has work to give: the pool's first node when
  its launch order counts, any other node when it has the pool's chain. Miners
  find the port closed until then and come by themselves later (see [A second pool](#71-a-second-pool-for-the-time-this-node-is-down)).

**A typing error in the pool identity** looks like this:

| Wrong | What you see |
|---|---|
| `<H>`, the hash is right | `REFUSED: genesis: block ... is not height ... on this chain` at once when the node holds a block at that height; else `REFUSED: genesis: block ... is at height ..., the pool identity given says H=...`, within the minute the Monero peers have to answer |
| the hash, `<H>` is in the past | `REFUSED: genesis: block ... is not height ... on this chain`, or, for a block older than the rows the node keeps, `REFUSED: ... none served it` |
| the hash, the node still walks up to `<H>` | the line `start: asked ... Monero peers for the starting block ...: none served it. The walk goes on`, and the refusal only when the walk reaches `<H>`. Check the hash when you see this line. |
| `<H>` above the network's tip | when a Monero peer serves the block of that hash, the refusal of the first row; when nobody serves it, the waiting line says `This node is level with its peers, so their chain has no block there yet`, and the start waits on |
| the headline | nothing on the Monero side. The node starts and every pool node refuses it: `TAG_MISMATCH field=pool_id` |
| `<H>`, the node has a store of this pool | `REFUSED: genesis: the pool identity given says H=..., but this node's own store of this pool began at H=...`. When it goes on with `It is at its first position and holds no share`, the store may be the one that is wrong: the line names the directory to move away. |

**The launch day is three blocks long.** The launch order counts while the
starting block is 60, 61 or 62 blocks deep. The node's own Monero chain must
be synced, and no connected peer may name a chain of this pool. Synced means
level with the Monero peers the node is connected to: the monerod you connect to
must itself be synced. A launch node whose only peers are still syncing takes
their height for the network's. The order does not count while the newest Monero
block the node holds is more than two hours old by the node's clock, so such a
node can still count the launch day up to two hours after it, four at worst.
Keep the node's clock right. The node
checks all of this again for every template. Once its first carrier is in its
store, the flag gives no work any more; you can leave it or take it out. One
difference stays until the launch day is over: a node with the flag stops when
it cannot write the launch sign (below), a node without it goes on.

**The pool's first share stands on the newest Monero block,** 60 to 62 blocks
above the starting block, and can itself be a Monero block. Every node refuses
a first share that stands more than 95 blocks above it and, on every network but
regtest, one that stands less than 60 above it. There is no strike. A program
from before this rule makes one two blocks above it, so every node of a new pool
needs a program with the rule. The two programs do not link; each logs
`HELLO REFUSED: LANE_RULES_MISMATCH refused field=fresh_max -> drop`. Update
the older one. A peer named with `--relay-peer` is dialled again after 1 to 16
seconds, and the line comes each time, until the older program is updated or the
address is taken out.

If the order stops counting before the first carrier is made, the node takes
its jobs back, and one `launch:` log line names the reason:

- It waits: the Monero view is not synced, the newest Monero block is more than
  two hours old by the node's clock, a peer names a chain of this pool,
  or the starting block is less than 60 blocks deep. The miners stay
  connected. A share on an old job is answered `Stale share`; a Monero block
  found on one still goes out. New work comes when the order counts again or
  the pool's chain arrives.
- It is over: the starting block is more than 62 blocks deep, or is not among
  this node's Monero rows, or another block stands there. The node closes its
  miners' connections
  (`lane SUSPEND: causes=launch-order-over`). New work comes when the pool's
  chain arrives, or when a change of the Monero chain makes the order count
  again: the starting block is 62 deep once more, or back on the chain.

**A peer's name can keep the order waiting.** The log then says
`the launch order waits: a peer names a chain of this pool`. It waits as long
as that peer is connected, also when the chain turns out not to be valid. Ask
the other owners first. If one of them holds a chain of this pool, do nothing:
it comes to your node. Go on without peers only when you know that nobody
holds one and that no other node has `--pathb-launch`. If a chain does exist,
you begin a second one, and work is lost when the two meet.

1. Stop the node and start it with the same flags, but without
   `--relay-listen` and `--relay-peer`, and with `--no-relay-bootstrap` and
   `--relay-discovery off`. The log says `listen=off peers=0 seeds=0
   discovery=off`: nobody can reach the node and it dials nobody. The launch
   day goes on meanwhile. If you expect this case, start like this from the
   beginning, as soon as the pool identity is known: the node waits for the
   launch day by itself. You cannot start it on the day before: the starting
   block is about two hours old when the launch day begins.
2. Wait for the first carrier: the `status:` line shows `best pos=1` or more.
   Each carrier is on the disk before the node goes on, so a power cut loses
   none. The node then goes on alone after a restart too.
3. Take your miners off and wait until the `status:` line shows `pending=0`.
   A clean stop writes the pending shares beside the store and the next start
   takes them back ([Restart and resume](#9-restart-and-resume)), but a kill or a
   power cut loses them, and without a peer no other node has them. If the number
   stays above 0, connect one miner until its next share has taken them in. With
   `--mine`, stop at a moment when the line shows `pending=0`.
4. Stop the node and start it with its usual flags. Its peers take the chain
   from it. The launch sign keeps it from beginning a second one.

The price: from the first carrier until a peer has taken the chain in step 4,
the chain stands in one store only. If that store is lost, all the work in it
is lost, and the node does not begin again. Keep this time short.

**If the three blocks pass without a carrier,** nobody can begin this pool's
chain any more. Every node of the pool needs a new pool identity with a new
starting block. Who names that block is not planned yet.

**The launch sign** is a small file next to the `pathb_db` directory,
`launch_sign_<network>_<pool id>.txt`. It says whether this node ever held a
chain of this pool. A node that held one and lost its store does not begin a
second chain: it waits for the pool's chain from its peers, with
`--pathb-launch` too. The same holds when the file cannot be read whole, or
when a damaged store was moved aside to `<store>.corrupt-<time>`. One log
line names the reason. Do not delete or copy this file.

When a node with `--pathb-launch` cannot write the sign before the launch day
is over, it sends no carrier, gives out no work, and the program ends. The log line
`launch sign ... NOT WRITTEN` names the file and the reason. The store is good:
remove the reason (a full disk, for example) and start the node again with the
same command. Any other node goes on with its work: one log line,
`launch sign ... not written`, names the file and the reason, and the node
tries again at every new carrier of its chain. Remove the reason there too: a
node that loses its store in those days has no sign that keeps it from
beginning a second chain if you later start it with `--pathb-launch`.

**A node that has a chain but no peer** builds templates only when its store
says that it had caught up with the pool. A store written by an older version
does not say so: after the update the node waits for a peer first. A damaged
entry counts as none.

If no other node of the pool is left, start a second one yourself: the same
pool identity, its own empty directory, no `--pathb-launch`, and
`--relay-peer <host:port>` with the address of the first node. The second node
holds no chain, so the first one has nothing to catch up with. It logs
`relay: caught up`, writes that into its store and gives out work; the second
node takes the chain from it. After that the first node needs no peer.

A raw genesis (`--pool-genesis`, `--pool-genesis-height`) is for test
networks only. There the launch order has no last block. On testnet and stagenet
it waits, as above, while the starting block is less than 60 blocks deep; on
regtest it counts at any depth. Its other conditions hold.

## 7. Point a miner at it

Each miner logs in with its **own** payout address, a MAIN address (`4...`
on mainnet, `5...` on stagenet). That address is bound into the shares it
finds and is paid in the pool's blocks. Do not use a subaddress or an
integrated address. Point the miner at the node's `--stratum-port` (3333 in
`node.env`) on the address in `--stratum-bind-host`.

```sh
xmrig -o <node-ip>:3333 -u <your-XMR-address> -p <worker-name> -a rx/0 -k
```

To check the stratum without mining, send a login and read the job. Run
this in the shell where you set `ADDR` and `STRATUM_PORT` (section 5):

```sh
python3 - "$ADDR" 127.0.0.1 "$STRATUM_PORT" <<'EOF'
import json, socket, sys
addr, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
s = socket.create_connection((host, port), timeout=30)
login = {"id": 1, "jsonrpc": "2.0", "method": "login",
         "params": {"login": addr, "pass": "x", "agent": "login-check", "algo": ["rx/0"]}}
s.sendall((json.dumps(login) + "\n").encode())
line = s.makefile().readline()
job = json.loads(line)["result"]["job"]
print("job height", job["height"], "target", job["target"], "job_id", job["job_id"])
EOF
```

The job height is the network tip plus one.

### 7.1 A second pool for the time this node is down

Give the miner a second entry in the `pools` list of its configuration: this
node first, then another node of the same pool, both with the **same** payout
address. The shares then count for the same address, whichever node takes them.

XMRig (read at version 6.27.0) goes to the second entry after `retries` failed
connections to the first one in a row, with `retry-pause` seconds between them.
It keeps trying the first one and comes back when that login works again.

The miner does **not** move while this node is up but has no work to give (the
log says `template: none`). The node keeps its miners connected then and sends
a new job as soon as it has a template. Work on the job it took back still
counts for some reasons (no peer, catching up, a missing input, a wait for a pool
with the new rules, pool rules this program does not know), as long as a Monero
block on that job can still win and the node can check the share. Such a block
can still win while the node knows of one newer Monero block at most; with two it
cannot. Any other share on that job is answered `Stale share`.

If that lasts, put the second node first in the miner's list, or stop this
node: its miners then move on. A stopped node does not catch up with the
network, so start it again later.

One case is different: a node whose program is older than the pool's rules. No
work comes there until its owner installs the new program, so the node does not
keep its miners waiting. It closes their connections and refuses every login, and
both times the miner's log says why: `This pool has new rules, and this node runs
an old program: ...`. A miner with a second entry goes there after `retries`
closes in a row and comes back when the new program runs. A miner without one
keeps trying this node. A node that was off when the rules changed, or that has
no chain of the pool yet, learns it from the first pool node with the new rules
whose chain it has checked, and does the same from then on. Until then the first
one gives work and the second one keeps its miners waiting.

The same goes for a node whose data is broken, for example because a write to a
full disk failed. It can judge no share any more and nothing mends it while it
runs, so it closes its miners' connections and refuses every login, and the
miner's log says why: `This node has stopped: its data is broken, ...`. Your own
log says `THIS NODE HAS STOPPED: ...` once, and every status block has
`ALARM: store-poisoned`. Look at the disk first, then stop the node and start it
again: it takes the pool's chain from another pool node. A clean stop keeps the
shares that wait, if the disk can take their file. Too little free disk to take
over the pool's chain is another state, with words of its own (`This pool node
has too little free disk ...`): nothing is broken then, and the node goes on by
itself, without a restart, when there is room.

A node whose Monero rows do not hold the pool's starting block when it starts
keeps the miners' port closed until it is level with its Monero peers and has a
job to give. That is a first start that has to walk up to the starting block, and
every start once the pool is older than the rows the node keeps (see
[Restart](#9-restart-and-resume)). Such a node is often behind the Monero network
at first, and a new one has to take the pool's chain from its peers. The log says
`stratum: ... is not open yet: ...` at the start and in every status block, with
what is missing: the node is not level with its Monero peers yet, or it has no job
yet. A job waits for the pool's chain, for the launch order of the pool's first
node, or for what `template=` on the `status:` line names. The log says
`stratum: listening on ...` when the port opens. The port then stays open.

A miner that finds the port closed needs no help. With this node as its only
pool it keeps trying, every `retry-pause` seconds. With a second entry it goes
there after `retries` failed tries, keeps trying this node, and comes back once
the port is open and its login works. A restart of a node with its own store
opens the port within moments when its Monero view and its chain are level with
the network.

### 7.2 Shares that do not count

A share is checked before it is answered. `OK` says that its hash meets the
difficulty of the job, no more. The pool's rules judge it before that answer
goes out, or later when it waits for a missing block; then a carrier has to
place it. If it does not count in the end, the log says so, one line each:

`client 7 share NOT COUNTED: <reason> (<which share>)`

| Reason | What it means |
|---|---|
| `its job was withdrawn`, `its job is not kept any more` | the share came too late for its job |
| `too old for its place in the pool's chain`, `its block height is closed in the pool's chain` | the pool's chain went on without it |
| `below the pool's share difficulty`, `refused by the pool's rules (row R..)` | the rules do not accept it |
| `this node's data is broken`, `this node is still taking over the pool's chain`, `this node took over another chain of the pool`, `the chain switched and its body is not held`, `this node stops`, `this node could not judge it` | this node cannot count it. With broken data, restart the node. A share that was already with the node waits meanwhile, and a clean stop keeps it. |

A node that takes over another chain of the pool keeps the shares that count
there too: those found on a part of the chain that both have, while their block
height is open. They wait for a carrier of the new chain, and no line is
printed for them. `this node took over another chain of the pool` stands for the
others: they were found on shares that the new chain does not have, or for the
very position where a change of rules parts the two chains, or their block
height is closed there, or this node does not hold their Monero block.

With `--stratum-tell-not-counted` the miner gets the same reason in its own
log, `Share not counted: <reason>.`, once per connection and reason until a
share counts again. No reply changes and no connection is closed. It is off
because it was read in the code of XMRig 6.27.0 only: other miner programs and
proxies may answer such a line in another way.

A miner whose connection breaks does not lose the shares that had reached
this node by then: they are still checked, after those of the connected miners,
only the reply is missing. A share that waits to be checked keeps its job, however
long the queue is; only a job that the node has taken back for good ends it. This
holds within the limits that every connection has for its submits, and up to a
total of waiting shares of all closed connections: by default 6,144, that is 256
connections times `--stratum-submit-burst` (24). The log says how many went over
that. What is not checked when the node stops is kept for its next start
([Restart and resume](#9-restart-and-resume)).

A share whose hash this node cannot compute, because the machine is short of
memory for example, waits too. The node tries one waiting share again every
`--poll-ms` (5 seconds), a new share at once, and checks them all as soon as a hash
works. The miner gets its answer then, and goes on mining meanwhile. A share whose
Monero height is 96 blocks old counts no more; at its next try it gets the answer
`Couldn't check PoW`. At a stop the waiting shares are kept for the next start. The
queue's limits hold here as well: when more than 24 shares of a connection wait,
the oldest one gives way (`Busy: share not checked`).

A share that claims a Monero block goes over these limits: when a connection
ends, one such share of it is kept and checked even when nothing else of it has
room any more, for up to 256 connections at a time.

### 7.3 What a miner is told, and when it is turned away

| Answer to a share | What it means |
|---|---|
| `OK` | its hash meets the difficulty of the job (section 7.2) |
| `Stale share` | it came too late: its job is too old, or was taken back and no longer counts |
| `Busy: share not checked` | more shares of this connection waited than the node keeps (24). The oldest one goes unchecked, the newest are checked first |
| `Couldn't check PoW` | this node could not compute the hash, and the share can count no more. Or the miner sent a share again that waits here for its hash: the first one is still answered |
| `Low diff share`, `Duplicate share` | the hash does not meet the difficulty; the same share came twice |
| `Invalid job id` | the connection was never given such a job |

A share that proves its work costs the miner nothing at the door, however fast
such shares come. A good share answered `Stale share` costs nothing in the budget
either, if the node still kept its job when the share came. One that comes later
than that does. A share the node could not check costs nothing. A share that
claims a Monero block is checked first.

The node closes a connection and refuses its address for 120 seconds
(`--stratum-ban-seconds`) for these reasons only:

- submits that prove nothing: 24 of them, and one more every 5 seconds, are
  answered (`--stratum-submit-burst`; the hash is too weak, or the job is
  unknown or no longer kept as the submit comes); the next one is not;
- three bad shares in a row (`Low diff share`, `Duplicate share`);
- no login within 5 seconds;
- a submit that cannot be read.

Miners behind one address share such a ban: the ones that are connected stay,
a new connection from that address is refused until the ban ends. A mining proxy
is one connection: what one of its miners sends counts for all of them.

When the connection's 24 places are full and 24 of its shares went unchecked
since the last answer from a check, the node reads nothing more from it until
the next one. The shares wait in the network buffers; nothing is closed.

XMRig (read at version 6.27.0) goes on mining at any of these answers but
`Invalid job id` while this node is the first entry in its `pools` list, or the
only one. As the **second** entry it closes its connection at every error answer,
`Busy` and `Stale share` among them, and is back after `retry-pause` (5 seconds).
What had reached the node is still checked, but only when no connected miner has
a share waiting. A node that gets more shares than it can check never comes to it,
except to shares that claim a Monero block. So put the node a miner should use
first in its list. [What miner programs do](miner-programs.md) has the details.

A node has 256 places for miners. One more connection is closed without an
answer; the log says so once a status period and the status block counts them.

### 7.4 How far back a block pays

While the pool has less than about 0.05 % of Monero's hashrate, each block pays
the pool's last four to five days of work, 133 hours at most, and nothing
older. A larger pool pays the work of two average waits for a block. The two
figures are for a block reward of 0.6 XMR and Monero's lowest fee.

As long as the pool's hashrate stays level, the same work is paid the same on
average, whenever it was done. When the hashrate falls, the work of those last
days is paid less, also for those who mine all the time: a fall to a half takes
about a quarter of it, or roughly one day of your pay. A fall to an eighth
takes about two days of your pay, and about four when it comes slowly, over
five weeks. Only a later rise of the pool can bring that back.

An address whose whole part of a block is too small to spend, less than about
0.0000125 XMR, gets nothing in that block; the others share that part. See
`floor-left-out` in [section 8](#8-read-the-status-block).

## 8. Read the status block

Every `--status-every` seconds the node prints a block of lines to its log.
The lines to watch:

| Line | What it tells you |
|---|---|
| `[pinned] output-set snapshot sha256 ... matches the pin` | the output-set file is the pinned one (printed once at boot) |
| `[GATE-4] anchor confirmed: height ...` | a live peer served the anchor block and it hashed to the pinned id |
| `status: up=... monero=<h> best pos=<n> id=... cum_work=... pending=... template=ok` | `monero` is the Monero tip, `best pos` the position of the best carrier, `pending` the receipts waiting for a carrier |
| `time: t=<unix ms>` | the line after `status: up=`: the node's wall clock when it printed the status block, in Unix milliseconds |
| `roots: tip=<16 hex>` | the line after `time: t=`: the tip of the current template; `window_root` and `mmr_root` on `status: up=` are that tip's (`-`: no template). The web view's `roots_tip` is the same tip. |
| `behind Monero: the newest share this node holds is on Monero block ...` | that share stands more than two blocks below the Monero tip. After a restart this is usual for a while: the node has not taken the newer shares yet. If it stays, the pool stood still or is slow, or this node has no pool peer or says `template=defer`. A pool climbs back by itself, two blocks a share at most. Until it is level no Monero block can be found; the recorded shares are paid by the blocks found after that. No line: level with Monero, or the node says `Waiting since ...` instead ([Restart and resume](#9-restart-and-resume)). |
| `comparing: this node has not taken a chain of the pool yet ...` | a node new to the pool, or one whose store did not load, compares the chains of its peers before it takes one ([Before you start](#5-before-you-start)). The line says how many are left and for how long at most, or that the node works on a chain it verified itself meanwhile. The log line `relay: the comparison is over: ...` ends it. |
| `split: this node's chain left the chain of peer <p> <n> positions ago; ...` | a linked pool node works on another chain than this one. The line says how many positions ago the two parted, which one counts more and what this node waits for; it goes over to a heavier chain by itself ([Before you start](#5-before-you-start)). Where it ends with `this link does not compare them again, a new link does`, a link to another pool node or a restart of this node has them compared again. |
| `linked to <n> pool nodes, begins at <m> (--join-min-peers)` | this node holds no chain of the pool yet. It takes one once it is linked to `<m>` pool nodes. |
| `new pool rules were voted in, and this program does not know them. They take effect at position <n> ...` | the pool's miners decided on new rules by a vote, and your program is older than they are. The line stands in every status block and comes into the log once a day. Install the new program before the pool reaches that position; `best pos` says where it is now. At that position this node stops giving work and closes its miners' connections ([Restart and resume](#9-restart-and-resume)). No line: your program knows the rules, or there was no vote, or this node's own chain ends before the vote: then the next line comes once it has checked the chain of a pool node with the new rules. |
| `new pool rules are in force from position <n> on, and this program does not know them. ...` | the change is there and your program is still the old one: no work, no miner connected, `template=none: the pool has new rules, ...` on the `status:` line. Without `from position <n> on`: this node's own chain ends before the vote, or it has none, and it saw the change in the chain of another pool node. Install the new program now ([Restart and resume](#9-restart-and-resume)). |
| `relay: join attempt at peer ... -> adopted, lost <n>; <k> receipt(s) that waited here wait on, <m> that the old chain had placed wait again` | this node took over another chain of the pool. `<k>` and `<m>` are shares, this node's own and the others', that count on the new chain too and wait there for a carrier. `<n>` counts the shares of the old chain whose block height is still open, less `<m>`: also those that both chains hold and nobody lost. |
| `template=defer (...) the newest share this node holds is on Monero block ...` | this node does not have the Monero rows under that share, or their weights, and gives no work. The line says what is missing and what to do ([Restart and resume](#9-restart-and-resume)). When it says that there is nothing to do, or that the node asks its peers for a block, leave the node as it is: it goes on by itself. |
| `window: payees=... floor-left-out=<n> floor-left-out-work=<w>` | the split of the block this node works on: the addresses it pays, and how many it leaves out because their whole part is too small to spend, with their work together in hashes. The others share that part. Such an address is paid again as soon as its part is large enough. The log names none of them. The web view has the same two numbers under `floor_left_out`. `shortened-to-fit=1`: the block would have had more payouts than fit in it, so the oldest shares are not paid by this one. |
| `template <n>: tip=... x=... h=... d=... R=... n_tx=...` | a new template: the carrier tip it builds on, the Monero height `h`, the pool's `d`, the reward `R`, the transactions |
| `found h=... id=... landed=...` | a Monero block found on this node's job |
| `relay: peers in= out= ready= ... hello ok= rej= ...` | relay links to other pool nodes. `ready` should equal your peer count. |
| `stratum: conns= ... own receipts=` | miner connections and the shares this node booked |
| `miners' door: not checked busy= ... bans= ... refused banned= no-place=` | since the start: shares that went unchecked, connections that were banned or refused ([what a miner is told](#73-what-a-miner-is-told-and-when-it-is-turned-away)). `busy` grows: the miners send more than this node can check. `no-place` grows: all places are taken. `wait for this node's hash=<n>` at its end: see the next row |
| `ALARM: this node could not compute a share's RandomX hash ...` | the machine has no memory for the hash (some 256 MB for its cache), or the hash engine failed. The shares wait and are tried again; `this node computes RandomX hashes again` says that none waits any more. When it lasts, free memory or restart the node: a clean stop keeps the shares |
| `receipts: waiting own= others= ... oldest= blocks old ...` | receipts that wait for a place in a carrier, this node's own and the others'. One that finds no place within 96 Monero blocks is lost; `oldest` says how near that is. The numbers after `dropped at the peers' door` count what this node did not take from its peers. When more waits there than fits, the peer with the most waiting gives way first, of its receipts the newest. A receipt dropped so is no loss by itself: a peer that holds it gives it again once a carrier shows it missing. `others over the cap` is another list: when more receipts of others wait for a place than `at most` says, the oldest go. |
| `omissions: total= peers= given-again=` | receipts that the peers' carriers left out although they had room, and receipts this node gave to a peer again because a carrier of it showed them, or others of their Monero block, missing |
| `txpool: gate= ... warm=` | the transaction pool gate and the warm latch after a restart. `rings=OFF` or `damaged_parts=N` at its end: the node takes no relayed transactions, or not all of them, see [Restart and resume](#9-restart-and-resume) |
| `follower: rows= recorded= events ...` | the Monero chain index |
| `wire RPC to monerod: TOTAL=0` | monerod RPC calls made. It stays 0 in this setup. |
| `run-node: <binary> <flags>` | printed once by `run-node.sh`: the exact command it started (package installs) |
| `memory: in-use= held= big= windows= keys=` | the node's memory in bytes: what its heap uses, what the heap holds for that, the large blocks beside the heap (RandomX among them, unless it has large pages), and two caches that fill for some time after a start and then keep their size (`-`: the system does not tell) |
| `medians: judged-after-pow= seeds-without-median=` | how often this node checked a share's time only after its proof of work, and how often it asked for the RandomX seed of a Monero block, for a share it judged or for a job it was making, and got the seed without the median time of the 60 blocks that end there. The second number should stay 0: while it grows, shares on that block can be placed here without a check of their time. There is nothing to repair: keep the chain snapshot (`--native-snapshot-path`) as it is and tell us. |
| `memguard[<pid>]: watching, stop threshold ...` | memguard is running. `sending SIGINT (clean stop)` means the machine ran low on memory and memguard stopped the node. |

`floor-left-out-work` on the `window:` line is the work those addresses would
have been paid for: what fees leave of their shares, with the parts that came
back to them. It can be less than the work of their shares.

A healthy node, some minutes after boot, shows `template=ok`, a `template`
line at the Monero tip plus one, `ready` equal to its relay peers and
`TOTAL=0`.

## 9. Restart and resume

Stop the node with `SIGINT` (Ctrl-C, or `kill -INT <pid>`). It saves the
chain index to `--native-snapshot-path` on a clean stop, and also every 300
seconds (`--native-snapshot-every`), with the output-set overlay next to it
(`<snapshot>.outset`).

**The shares that wait.** A clean stop writes your miners' shares that have no
place in the pool's chain yet into one file beside the pool's store,
`pathb_db/<pool>-<rules>.waiting` in the data directory: the ones that wait for a
carrier, for a missing block or for their check, and what the miners had sent and
nobody had checked. The next start takes them back and judges each again as it
judges a share from any other node. The log says both:

- at the stop, `stop: own shares that wait: <n> kept for the next start in
  <file>, <m> NOT KEPT`, with the reason when the file cannot be written. A full
  disk leaves the pool's store as it is;
- at the start, `store: <n> own share(s) that waited when this node stopped last
  are judged again; <m> more NOT COUNTED: its block height is closed in the
  pool's chain`.

A share is taken in while its block height is open, 96 Monero blocks, about 3.2
hours: so start the node again soon. It weighs what any late share weighs: in full,
unless the pool's share in the place it was found for stands on a newer Monero
block than it does; then nothing. Its miner gets no second reply. Do not move or
delete the file. Each clean stop replaces it, and one that a start cannot read, or
that is larger than this program writes, is moved aside to
`<file>.corrupt-<time>`. When the store itself is moved aside, the
file goes with it, and its shares are judged all the same. A kill, a crash or a
power cut writes nothing: what waited is lost, but for what the other nodes have.

At the stop a Monero block that no peer has taken yet is offered again first
(`--arm-order p2p-first`). Then the shares are written, and only then the ones that
claim a Monero block are checked, so a service that ends the node after its time
limit costs no share. With thousands of such claims it can come to that. What is
lost then is a Monero block among the claims not checked yet, and the last save of
the chain index, of the row weights and of the peer list; the saves before it
stand. When the first write fails, the log gives the reason before that check
starts.

**A pool of one node.** The first new share after the start takes in up to 16 of all
the shares that waited; the next ones take the rest, 16 at a time. A share that was
found on the pool's newest share can lose its weight by waiting: it weighs nothing
when it is not among the first 16 and the first new share stands on a newer Monero
block than it does. When the two stand on the same Monero block it weighs in full,
whatever Monero does later. Those that would lose their weight or their place by
waiting go first, whoever found them, up to 16 of them: such shares, the ones whose
block height closes with that new share, and the ones found on a chain that the pool
left 1,152 shares ago, or on a later one that carries a share of such a chain: no
later share can take these in. A share that gives way for them keeps its weight, and
its place too: it gives way only while everything that waits still fits into the
shares that are sure to come before its block height closes and before such a chain
is left behind for good. When more wait than that, the oldest block heights go
first. Where the node lacks what tells how long such a chain has left, it takes the
next new share for the last one that can take in a share found there. A share that
gives way is placed one share later, some 10 seconds at the pool's usual pace, and a
Monero block that the pool finds in that time does not pay it. It waits longer only
when more than 16 shares then stand before it or beside it: others put back, new
ones that are as old or older, and new ones that would lose. It can still lose its
place to shares as old or older that come in later, more than there is room for, or
when the next new shares come from nodes that do not hold it, or when the waiting
set fills up meanwhile. A share that stands behind one that gave way, that waited
already or comes in later, can lose its place or its weight to it when more come in
once more. A share found on a job made before the list last changed comes in as one
that waits, and loses no weight by that alone. So before a stop look at `pending=`
on the `status:` line: with up to 16 that wait in all nobody loses. With another
node linked that goes on, that node carries the shares that yours had judged. The
ones nobody had checked, and those that waited for a missing block or for their
check, are at your node alone: they come back when it starts, and weigh nothing when
the pool's next share stood on a newer Monero block than they do.

**The files of a snapshot.** They stand beside each other, and a restart needs
all of them:

| File | What it holds |
|---|---|
| `<snapshot>` | the chain index |
| `<snapshot>.outset` | the outputs and key images of the newest Monero blocks, at most 4,094 of them at the tip, and the list of the parts |
| `<snapshot>.outset.part-<height>-<sha256>` | those of the older blocks since the anchor: a part, 2,048 blocks a file, written once and never changed. A new one comes about every three days. |

To copy or move a snapshot, stop the node first and take every file whose name
begins with the snapshot's (`cp native.snap* /new/place/`). When a part is
missing, or its bytes do not give the digest in its name, the start names that
file and walks again from the anchor. Do not delete a part by hand: the node
removes those it no longer needs. One that is taken away while the node runs is
written again by its next save.

The parts are what grows: 10 to 15 MB each at the average of Monero's past
blocks, 1.3 to 1.9 GB a year. They begin anew with each newer anchor.

A save writes the new index and its new overlay beside the old ones
(`<snapshot>.tmp`, `<snapshot>.outset.next`) and lets the old ones go only
when both new files are whole. So the disk needs free room for a second copy
of these two: two indexes and two overlays are there at once. With less, the
log says `[snapshot] WRITE FAILED ... No space left on device; a save needs
room for a second image and a second overlay ...`. The files on the disk stay
as they were, and a restart resumes from that older index and walks the rest.
Free some room and the next save goes through; or stop the node, copy all its
files to a larger disk and start it with `--native-snapshot-path` there.
`[snapshot] a part of final output-set blocks was not written ... the disk has
room for ...` comes before that: parts are only begun when they and the two new
files fit. Their blocks stay in the overlay, which grows until there is room.

**A start that could not read its snapshot just then.** When it finds no memory
for it, or cannot open or read one of the files, the node walks from its anchor
and keeps them: `[snapshot] KEPT: ...`. No save takes their place until the walk
stands as high; when the index file itself does not open its height is not
known, and they stay until it opens again or the walk is at the network's tip.
The line says which. Until then the walk itself is not saved. So free the
memory, or mend what kept the file from being read,
and restart: that start looks at them once more and resumes. When it cannot
either, its walk replaces them. The row weights in the data directory (below)
wait with them. A small file, `<snapshot>.kept`, is the note from
the one start to the other. On a nearly full disk the parts of the walk need room
of their own only when they differ from the kept ones (a release that keeps more
rows).

`[snapshot] cannot sync the directory of ...` (said once) means that this file
system does not promise that new files keep their names over a power cut. The
saves go on, and a stop or a kill costs nothing.

Wait until the log ends with `c2pool-v37-xmr: stopped` and the process has
exited (`kill -0 <pid>` fails) before you start it again.

Restart it with the same command. It confirms the anchor again (gate 4),
then resumes from the saved index when the index and its overlay match.
Otherwise it re-walks from the anchor. The Path B store in `--data-dir`
keeps the carrier chain. Do not delete `--data-dir` between restarts.

**From an older release and back.** The files of a release that made no parts
are taken as they are. The first start makes the parts out of them before it
gives work (`[snapshot] 30 parts of 2048 final output-set blocks each written`:
one every 2,048 blocks since the anchor), so it needs free room for one more
overlay and takes longer than the later ones. The way back costs a walk: an older release does
not read an overlay that lists parts (`overlay version is not one this build
writes`) and starts from its anchor again.

`[output-set] ALARM: the output set ...` means that the node's list of outputs
no longer matches the Monero chain. The node goes on, but it takes no new
transactions with ring signatures into its blocks and saves no snapshot; the
`txpool:` line ends in `rings=OFF`. Nearly every Monero transaction has ring
signatures, so its blocks bring the block reward and no fees until you restart
it. Do so: it resumes from the last good snapshot.
The line ends in `rings=OFF` without this alarm, too: on a node whose anchor is of
format 1 (it commits to no output set), from every start on. There a restart
changes nothing; an anchor of format 2 with `--native-output-set` does.

`[output-set] ALARM: the part ... is cut short or damaged` means that a file of
the snapshot changed on the disk while the node ran; behind each save the node
reads one of them again. From then on it takes no transaction with a ring member
in the blocks of that part, and the `txpool:` line ends in `damaged_parts=1`. All
others are taken as before, so the node may go on: it loses a part of the fees. A
restart costs more: the next start walks from the anchor, and miners get no
work from this node before that is over. Choose when, and look at the disk first.

A damaged part lets no second spend into a block. The node keeps the first eight
bytes of every key image of the parts in memory and refuses a transaction that
has one with the same eight, in every part, damaged or not (`ki_spent` in the
`txpool:` line). Once in some 10^12 key images that hits an honest one: this node
then goes without its fee, and the rest of the network takes the transaction.

How soon such damage is found: a round over all parts takes as many saves as
there are parts, about 11 hours with a year of them at the default interval, and
longer with a larger `--native-snapshot-every`. With `0` the node looks at one
part, at its stop. A transaction with a key image that begins like one of a part
and goes on otherwise has that part read at the next save. Until damage is found an
honest transaction with a ring member in a damaged row looks wrong, and the peer
that sent it is dropped.
With the pinned anchor its output-set file is read against its digest at every
start. It is not read again while the node runs.

**The same command works at any pool age.** The node keeps at least the last 2,048
Monero blocks as rows, about 2.8 days. While the pool's starting block is among
the rows it holds, the node checks it there. When it is older, a node that has a store of this pool
goes on from that store and says so in one `start:` line. A node without one asks
its Monero peers for the block by its hash and checks the answer itself:
`start: the starting block at H=... is below this node's rows; asked ... Monero
peers: confirmed`. That takes up to a minute (the limits of gate 4,
`--anchor-confirm-peers`, `--anchor-confirm-peer-ms` and
`--anchor-confirm-timeout-ms`). If no peer serves the block, the start is refused
with the reason: check the identity, and start again if it is right. In both
cases the miners' port opens once the node is level with its Monero peers and has
work to give. A new node first has to join the pool from its peers.

**A pool that stood still goes on.** Every share is judged with the Monero rows
under the one before it, so the node keeps those for as long as the pool needs
them, also when its newest share is weeks old: one row for each Monero block since
then, about half a megabyte of memory a day. A node that was off all that time
takes them from its chain snapshot, so keep `--native-snapshot-path`.

Under its newest share it keeps them as deep as the pool's shares it holds: about
1,200 rows, up to 13,300 (some 9 megabytes) after a pool has climbed back from a
long pause. So it can also join the heavier side of a split while the pool is far
behind Monero, when that side's newest share is about as new as its own. A node
that is new to the pool can meet the lighter side first: for 1,152 shares after it
joined, about 3.2 hours, it keeps the rows from the pool's start on, which it had
before, so that it can still take the heavier side. That costs about half a megabyte
for each day of the pool's age and ends by itself. A restart in that time ends it
too: the rows are in memory only.
`--pathb-body-keep` and `--pathb-header-keep` add no row: a node that keeps every
share of the pool has the same rows as one that does not. They raise what the node
keeps by itself and never lower it: with less it could not join the other side of a
split. A smaller number changes nothing and saves no disk; the start says so. While another node joins
from this one, the rows under its oldest shares stay until that join ends, about a
day at most.

One chain snapshot file belongs to one pool. Another pool on the same file, or
`--follow-only`, lets the old rows go. No share is lost by it, but the node gives
no work until it has them again: when the `template=defer` line says that rows or
their weights are missing, stop the node, move the snapshot file aside and start
it again. It walks from its anchor and keeps them.

The anchor must lie at least 60 blocks below the Monero block of the pool's newest
share. A new release has a newer anchor, and a chain snapshot made with another
anchor is not read. If the pool stood still when the release came out, its anchor
can be too new. Each release therefore carries the anchor before it too, with that
anchor's output-set file. What a node does then depends on what it has:

| This node | What it does with the new anchor | When it goes on |
|---|---|---|
| has this pool's store: it was in the pool before | gives no work; its `template=defer` line says that its walk begins too late | when you stop it, move its chain snapshot aside and start it with the older anchor and its file: `--native-anchor <file> --native-output-set <file>`. It walks from there, gives no work meanwhile, and then goes on. **Every** node with a store needs this. Left as it is it gives no work for thousands of the pool's shares. |
| is new to this pool | waits, and asks its peers for the pool's chain | about a day and a half after the pool is level with Monero again: a node that joins reads some 3,340 shares back and the 735 Monero blocks under the oldest of them, and all of these must lie above its anchor. A node whose peers stay connected asks them only once, so if it has not joined two days after the pool is level, start it again. With the older anchor it joins as soon as its walk is done. |

Once the pool is level again and has gone on for two days, start the nodes with the
new anchor as usual.

**A node whose program is older than the rules the pool voted in** gives its last
job for the position before the change. The line `new pool rules were voted in`
says so 14 days ahead. From the change on it gives no work, closes its miners'
connections and refuses logins with the reason ([A second pool](#71-a-second-pool-for-the-time-this-node-is-down)),
so that nobody works for nothing. What its miners found before counts as usual:
those shares went to the other nodes when they came. The node goes on relaying,
checks what it gets by the rules it has, and keeps its store. Install the new
program and start it with the same data: it goes on from that chain with the new
rules, and the miners come back by themselves. If nearly all nodes are late, the
pool goes on with the new rules without them until they are updated. Should
another program carry the old chain on past the change, this node follows it
without giving work until about four months after the vote. Then that chain shows
the vote no more, and the node gives work on it, unless it knows of a chain with
the new rules that holds more work.

The same node gives no work either when it was off at the change, or is empty, or
goes over to another chain without the vote, as long as it has seen headers with
the new rules that hold more work than its own chain at the same Monero heights.
It computes the hash of each of these headers itself, and none may be below the
pool's least difficulty: a peer's word alone stops no node. What stands behind the
headers past the change it cannot check, for it does not know those rules. An
empty node, or one whose chain ends below those heights, has no work of its own to
set against them. The least that stops it is 3,336 headers in a row at the least
difficulty, some 61 million hashes. It then gives no work, its miners' connections
stay closed, and it goes on asking its peers for the pool's chain. The stop ends
when the node's own chain holds more work at those heights, or when it takes a
chain that does. Both need an honest peer: without one the stop does not end by
itself. Nothing of it is stored: a restarted node gives work on its own chain until
it has checked such headers again.

It cannot see every change. A vote that changes the first part of a share's header
(the hashed part, or where the number of the rules, the difficulty and the parent
stand), how its number or its hash is made, that lowers the least difficulty of a
share, or that changes how nodes greet each other and serve headers and the shares
from before the change, can be invisible to it: a node that was off then works for
nothing until its owner updates it. Where a vote changes the difficulty, the order
of heights, the time or the size of a share, a node on a lighter chain without the
vote goes on working there, apart from the pool. And any node that was off works
for nothing from its first job until it has read the first pages of the pool's
chain. So look for a new release before you start a node that was off for long.

A start that prints `store: the pool's rules changed at position <H> and this
store's chain kept the old ones (epoch <e>): the node goes on with its chain,
the miners keep their work` is a node updated late. The chain in its store
went past the position where the new release changes the pool's rules, and did
not change them. The node loads that chain with the older rules and goes on
with it. If it meets a heavier chain that took the new rules, it moves to that
chain by itself. If the second load fails as well, the start prints
`store: ... load failed (fault ...)`: the node gives miners no jobs and joins a
peer's chain, and the store stays on disk as it is until then.

A node that prints `Waiting since <time> UTC, miners get no jobs: new pool rules
were due, and the pool this node found went on with the old ones` is late for
the pool's change of rules, and the pool it found did not take that change. It
keeps its chain, follows the pool's headers and gives its miners no jobs, so
that no share is made on a chain nobody else mines. A pool with the new rules
ends the wait by itself, without a restart. If the pool stays with the old
rules, install the next program; the old one gives no work on that chain either,
until about four months after the vote. The line stands in every
status print until the wait ends. Nothing of it is stored: a restarted node
looks again. An empty node waits at once, with `--pathb-launch` too: that pool's
chain has begun. So does a node whose own chain lies more than 96 Monero
heights behind that pool's, because it was off for long. A node level with the
pool gives jobs up to the position of the change.
At that position a node may also give no jobs
(`template=comparing with a pool that kept the old rules`) while it counts how
far the other chain goes, up to a limit of 22 seconds by default (two more
replies of the other node, each with `--pathb-abandon-timeout`, 11 seconds by
default; more replies where the node's own chain once had more shares in those
heights than two of them hold). If that chain goes no further than 96 Monero
heights, or the limit runs out first, the node goes on with the new rules, at
the latest one refresh of its job loop after the limit.

In both cases the node still takes a share on a job it gave before and keeps it
for a later carrier of its chain. If it goes over to the chain of a pool with the
new rules instead, a share that counts there too waits on; for each of the
others the log says `this node took over another chain of the pool`
([Shares that do not count](#72-shares-that-do-not-count)).

The follower keeps its Monero rows across a restart in the node's data
directory: `row_weights`, `row_weights_kept` (the rows within 720 blocks of the tip,
off the main chain too, and off it those the pool still needs, because its newest
share can stand on a Monero block that lost its race) and `row_weights_kept_blobs` (the blocks of the
kept rows off the main chain). A restarted node serves those blocks to the
pool's other nodes. `--alt-max-blocks <n>` sets how many alternative Monero
blocks it keeps (default 720, at least 1). A `row_weights_kept_blobs` that
does not decode is moved aside to `row_weights_kept_blobs.corrupt-<time>`
and the node starts without it.

## 10. Other modes

**Follow-only.** The node follows Monero and logs the template record of the
Monero tip for an empty window: no pool, no store, no job, no relay, no
monerod endpoint. Its start line reads
`c2pool-v37-xmr: FOLLOW-ONLY network=... pool=none stratum=off relay=off`.

```sh
~/c2pool/build/src/c2pool/c2pool-v37-xmr --network stagenet --follow-only \
  --native-connect "$LEVIN_PEER" \
  --native-output-set ~/xmr-stagenet/xmr_stagenet_output_set.bin \
  --native-snapshot-path ~/xmr-stagenet/follow.snap --randomx
```

**Solo (regtest).** A one-node pool without peers, monerod or anchor: the
chain starts at the locally assembled genesis block. Templates need
`--pathb-launch`; a found block counts as landed when the node's own index
accepts it (`landed=own-index`).

```sh
~/c2pool/build/src/c2pool/c2pool-v37-xmr --network regtest --native-solo \
  --arm-order p2p-first --xmr-template-source native --randomx \
  --pool-genesis-height 0 --pathb-launch --payout-address "$ADDR" \
  --data-dir ~/xmr-regtest --native-snapshot-path ~/xmr-regtest/chain.snap --mine 1
```

**The regtest K30 set.** `--pathb-regtest-k30 <L,GRACE,TIMEOUT>` sets the
regtest rig's K30 values; the pool identity's G follows from it. A set whose
kept windows (floor((GRACE - 1) / L) + 1) exceed 4 or whose vote windows
(floor(TIMEOUT / L)) exceed 26 is refused at start. Any other network refuses
it: `REFUSED: --pathb-regtest-k30 is regtest only`.

## 11. Mainnet

On mainnet the node runs follow-only, behind `--i-understand-mainnet`:

```sh
~/c2pool/build/src/c2pool/c2pool-v37-xmr --network mainnet --i-understand-mainnet --follow-only \
  --native-connect <ip>:18080 --native-output-set ~/xmr-mainnet/xmr_mainnet_output_set.bin \
  --native-snapshot-path ~/xmr-mainnet/follow.snap --randomx
```

The mainnet output set: `xmr_mainnet_output_set.bin`, 17.1 GiB, sha256
`506aa2480fcab4ec6d4514f68898ca638065548675de9740e56a1b80b571390d` (H_a
`3765865`). Mint it with `--net mainnet --height 3765865` and your monerod
RPC on port 18081. The levin port is 18080.

Every other mainnet start is refused, before anything is written:

| Start | Line |
|---|---|
| without `--i-understand-mainnet` | `REFUSED: mainnet requires --i-understand-mainnet (prototype safety)` |
| without `--follow-only` | `REFUSED: mainnet requires --follow-only` |
| `--follow-only` with `--pathb-launch` | `REFUSED: mainnet refuses --pathb-launch` |
| `--follow-only` with a stratum, mining or relay flag | `REFUSED: mainnet refuses <flag>` |

<!-- check -->
```sh
cd ~/c2pool
out=$(./build/src/c2pool/c2pool-v37-xmr --network mainnet --i-understand-mainnet 2>&1 || true)
echo "$out" | grep -x 'REFUSED: mainnet requires --follow-only'
```

## Resources

Measured on stagenet, Ubuntu 26.04, i5-14500T, one levin peer, 2026-09-25:

| | |
|---|---|
| Venv with Conan and CMake (pip, about 40 MB download) | 95-353 s on a 60-100 KB/s link |
| `git clone --filter=blob:none` | 93 s on the same link |
| Build: `conan install` from an empty `~/.conan2`, configure, compile `c2pool-v37-xmr` with `JOBS=6` | 148-177 s (Conan downloads prebuilt Boost and builds only gtest and zeromq) |
| Disk: `~/.conan2` + `~/c2pool` (with `build`) + venv | 171 MB + 107 MB + 80 MB |
| Disk: output-set file | 1.1 GiB (mainnet 17.1 GiB) |
| Boot to the chain index synced | 36 s (3.4 s of that is the sha256 of the output set) |
| Node memory | peak RssAnon 0.99 GB, VmHWM 1.18 GB |
| Levin traffic in the first 407 s (two levin peers) | 1.6 MB in, 0.11 MB out |

The output-set file is memory-mapped, so it also shows up in the page
cache. Mainnet needs 20 GB of disk for the output set.

## Known limits

- **FCMP++ / Carrot is not supported.** The node does not follow the chain
  past that Monero hard fork.
- **Block withholding.** A miner can submit shares and keep a found block to
  itself. The pool cannot detect this. The same is true of every pool.
- **Prototype.** No release tag exists yet, and the output-set download is
  not published yet.
- **Payee addresses.** Only MAIN (standard) addresses are supported as
  payees: the node refuses the others at start and at the stratum login.
- **Mainnet** runs follow-only (see [Mainnet](#11-mainnet)).
