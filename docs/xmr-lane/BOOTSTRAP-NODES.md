# XMR pool: relay bootstrap nodes

A c2pool v37 XMR node finds the other nodes of its pool through the receipt
relay. So that a new node does not need a peer address from anyone, the
binary carries a built-in bootstrap list, the same way the v36 nodes carry
`DEFAULT_BOOTSTRAP_HOSTS`. This file lists the same nodes.

## Mainnet

| Node | IP | Relay port | Stratum port | Dashboard port |
|---|---|---|---|---|
| pool node 1 | `109.123.238.32` | 59321 | 3334 | 8097 |
| pool node 2 | `158.220.92.171` | 59321 | 3334 | 8097 |

Stagenet, testnet and regtest have no built-in list. Get a relay peer from
your pool's operator and pass it with `--relay-peer`.

## How the node uses the list

- The list is used only when the relay is on (`--relay-listen` or
  `--relay-peer`). The node dials the built-in peers in addition to every
  `--relay-peer`.
- With peer discovery on (`--relay-discovery on`, the default) the built-in
  peers are discovery seeds: they enter the peer book as candidates, become
  good peers once their HELLO is accepted, and are then handed out to other
  nodes like any good peer. With `--relay-discovery off` they are dialled
  like `--relay-peer` values.
- `--no-relay-bootstrap` turns the built-in list off. Then the node dials
  only its `--relay-peer` values.
- A node does not dial itself: a built-in entry whose port is the
  `--relay-listen` port, on the listen host or on one of the machine's own
  addresses, is skipped. An entry that is also a `--relay-peer` is dialled
  once.
- An unreachable peer is redialled with backoff and never stops the node.
  A seed is dialled again after 5 s, then after twice as long each time, up
  to 320 s, while the node has a free place for a link. No failed dial takes
  it out of the peer book, whether other links stand or not. So a node whose
  own network was away finds the seeds again by itself, as a rule within six
  minutes. A seed that was linked before and now turns the node away at its
  HELLO waits longer, up to an hour; one of another pool is not dialled again
  before the next start. With discovery off: 1 to 60 s.
- Any other address leaves the peer book after 8 failed dials in a row while
  another link stands. Without the list (`--no-relay-bootstrap`, the test
  networks) give a node a `--relay-peer` outside your own network: that one
  is dialled as long as the node runs. A plain restart does not replace it:
  the node saves its peer book, and the addresses that left it are not in
  the saved one either.
- At start the node logs one line with the peers it uses:
  `relay: bootstrap ON: dial=... self_skipped=... already_peer=...`.

## Add a node

1. Run a mainnet node with the pool's settings and the relay listening on a
   public address (`--relay-listen 0.0.0.0:59321`). Keep it up.
2. Open a pull request against `frstrtr/c2pool` that adds the node to both:
   - the table above (IP, relay port, stratum port, dashboard port), and
   - `DEFAULT_BOOTSTRAP_HOSTS_MAINNET` in
     `src/c2pool/v37/xmr/relay/xmr_relay_bootstrap.hpp`, as `IP:PORT`.
3. Update the expected list in `v37_xmr_cli_strict_kat`
   (`src/c2pool/v37/test/v37_xmr_cli_strict_kat.cpp`, the R rows) so the
   test pins the new list.

The list changes only which peers a node dials first. It is not part of the
wire or of consensus.
