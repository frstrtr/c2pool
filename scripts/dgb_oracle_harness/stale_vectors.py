#!/usr/bin/env python2
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The python DGB oracle's stale_info and DOA verdicts, for the c2pool-dgb
stale ledger KAT (src/impl/dgb/test/stale_report_test.cpp, #2250).

usage: stale_vectors.py ORACLE_DIR

ORACLE_DIR  a checkout of frstrtr/p2pool-dgb-scrypt (22761e7); its root is the
            p2pool package itself.

Builds the oracle's own WorkerBridge (work.py) over a stub node whose tracker
is the oracle's forest.Tracker (with its verified subset), then:

  ledger   replays share scenarios: adds shares, records the node's own
           mints in my_share_hashes / my_doa_share_hashes exactly as
           got_response does (work.py:569-571), moves best_share_var, prunes
           shares through the verified tracker (the removed_unstales watcher,
           work.py:61-71), and prints the stale_info get_work would commit
           (work.py:373-377 over get_stale_counts, work.py:138-151);
  events   moves one part of the node's work at a time and prints whether
           new_work_event fired (work.py:125-133), i.e. whether a solve on
           the job handed out before is on time (work.py:454, :517).

Prints one JSON object. The C++ KAT embeds the result. Needs python 2.7 and
twisted (WorkerBridge imports it).
"""
import json
import os
import sys
import tempfile


def main():
    if len(sys.argv) != 2:
        sys.stderr.write(__doc__)
        return 2
    oracle = os.path.abspath(sys.argv[1])
    # The oracle prints its own notices (work.py: 'Got new merged mining
    # work!'): they go to stderr, the JSON alone to stdout.
    out_stream = sys.stdout
    sys.stdout = sys.stderr
    pkg_dir = tempfile.mkdtemp(prefix='dgb-oracle-pkg-')
    os.symlink(oracle, os.path.join(pkg_dir, 'p2pool'))
    sys.path.insert(0, pkg_dir)

    import p2pool
    p2pool.DEBUG = False
    p2pool.BENCH = False
    from p2pool import work
    from p2pool.util import forest, variable

    class Bits(object):
        def __init__(self, v):
            self.v = v
            self.target = 2**256 - 1

        def __eq__(self, other):
            return isinstance(other, Bits) and other.v == self.v

        def __ne__(self, other):
            return not self.__eq__(other)

    class Item(object):
        def __init__(self, h, prev, stale_info):
            self.hash = h
            self.previous_hash = prev
            self.share_data = dict(stale_info=stale_info)

    class Obj(object):
        pass

    def bitcoind_work(prev, version=0x20000002, bits=0x1b0404cb, txs=(), time_=1795600000):
        return dict(version=version, previous_block=prev, bits=Bits(bits), coinbaseflags='',
                    height=20000000, time=time_, transactions=list(txs), transaction_hashes=[],
                    transaction_fees=[], merkle_link=None, subsidy=72000, last_update=0)

    def make_bridge():
        node = Obj()
        node.net = Obj()
        node.net.PARENT = Obj()
        node.net.PARENT.POW_FUNC = lambda data: 0
        node.net.PARENT.SUBSIDY_FUNC = lambda height: 0
        node.tracker = forest.Tracker()
        node.tracker.verified = forest.SubsetTracker(subset_of=node.tracker)
        node.best_share_var = variable.Variable(None)
        node.bitcoind_work = variable.Variable(bitcoind_work(0xb10c))
        node.best_block_header = variable.Variable(None)
        args = Obj()
        args.donation_percentage = 0
        args.worker_fee = 0
        wb = work.WorkerBridge(node, None, 0, [], 0, args, [], None, 1)
        return node, wb

    def stale_info(wb):
        # work.py:373-377, over the oracle's get_stale_counts.
        return (lambda (orphans, doas), total, (orphans_recorded_in_chain, doas_recorded_in_chain):
                'orphan' if orphans > orphans_recorded_in_chain else
                'doa' if doas > doas_recorded_in_chain else
                None
                )(*wb.get_stale_counts())

    # -- ledger scenarios ---------------------------------------------------
    # Ops: ["add", h, prev, si]       a share in the tracker (and verified)
    #      ["mint", h, prev, si, doa] the node's own share (got_response)
    #      ["best", h]                best_share_var
    #      ["prune", h]               leaves the verified tracker, then the tracker
    #      ["query"]                  -> the stale_info of a job on best_share_var
    def chain(start, prev, n):
        ops = []
        for i in range(n):
            ops.append(["add", start + i, prev, None])
            prev = start + i
        return ops, prev

    bury, buried_tip = chain(100, 37, 22)
    scenarios = {
        # the LTC lane's ledger walk, on the DGB oracle
        "walk": [
            ["add", 1, None, None], ["best", 1], ["query"],
            ["mint", 2, 1, None, False], ["best", 2], ["query"],
            ["add", 11, 1, None], ["add", 12, 11, None], ["best", 12], ["query"],
            ["mint", 3, 12, "orphan", False], ["best", 3], ["query"],
            ["mint", 4, 3, None, True], ["best", 4], ["query"],
            ["add", 24, 3, None], ["add", 25, 24, None], ["best", 25], ["query"],
            ["add", 5, 4, None], ["add", 6, 5, None], ["best", 6], ["query"],
            ["mint", 7, 6, None, False], ["best", 7], ["query"],
            ["add", 37, 6, None], ["best", 37], ["query"],
            ["prune", 7], ["query"],
        ] + bury + [
            ["best", buried_tip], ["query"],
            ["mint", 200, buried_tip, "orphan", False], ["best", 200], ["query"],
        ],
        # pruned while on the best chain: no orphan (removed_unstales)
        "pruned_on_chain": [
            ["add", 1, None, None], ["mint", 2, 1, None, False], ["add", 3, 2, None],
            ["best", 3], ["query"],
            ["add", 4, 3, None], ["best", 4],
            ["prune", 1], ["prune", 2], ["query"],
        ],
        # pruned while off it: an orphan
        "pruned_off_chain": [
            ["add", 1, None, None], ["mint", 2, 1, None, False], ["add", 21, 1, None],
            ["add", 22, 21, None], ["best", 22], ["query"],
            ["prune", 2], ["query"],
        ],
        # a DOA mint pruned while on the chain (removed_doa_unstales), then a
        # DOA mint that loses, announced, then a second unannounced orphan
        "doa_pruned_and_announced": [
            ["add", 1, None, None], ["mint", 2, 1, None, True], ["add", 3, 2, None],
            ["best", 3], ["query"],
            ["prune", 1], ["prune", 2], ["query"],
            ["mint", 4, 3, None, True], ["add", 14, 3, None], ["add", 15, 14, None],
            ["best", 15], ["query"],
            ["mint", 5, 15, "doa", False], ["best", 5], ["query"],
            ["mint", 6, 5, None, False], ["add", 16, 5, None], ["add", 17, 16, None],
            ["best", 17], ["query"],
            ["mint", 8, 17, "orphan", False], ["best", 8], ["query"],
        ],
        # a DOA mint on the current best share is not elected at its mint
        # (work.py:580-581): announced as doa until it, or a share on it,
        # becomes the best
        "doa_on_the_current_best": [
            ["add", 1, None, None], ["best", 1], ["query"],
            ["mint", 2, 1, None, True], ["query"],
            ["best", 2], ["query"],
            ["mint", 3, 2, None, False], ["best", 3], ["query"],
            ["mint", 4, 3, None, True], ["query"],
            ["mint", 5, 3, "doa", False], ["best", 5], ["query"],
            ["mint", 6, 5, None, True], ["query"],
            ["add", 7, 6, None], ["best", 7], ["query"],
        ],
    }

    ledger = {}
    for name in sorted(scenarios):
        node, wb = make_bridge()
        out = []
        for op in scenarios[name]:
            kind = op[0]
            if kind in ("add", "mint"):
                item = Item(op[1], op[2], op[3])
                if kind == "mint":
                    wb.my_share_hashes.add(item.hash)
                    if op[4]:
                        wb.my_doa_share_hashes.add(item.hash)
                node.tracker.add(item)
                node.tracker.verified.add(item)
            elif kind == "best":
                node.best_share_var.set(op[1])
            elif kind == "prune":
                node.tracker.verified.remove(op[1])
                node.tracker.remove(op[1])
            elif kind == "query":
                out.append(stale_info(wb))
            else:
                raise ValueError(kind)
        ledger[name] = dict(ops=scenarios[name], stale_info=out)

    # -- new-work events (DOA) ----------------------------------------------
    def event(change):
        node, wb = make_bridge()
        node.best_share_var.set(1)
        wb.merged_work.set({0x62: dict(hash=0xd06e, target='p2pool', merged_proxy=None)})
        node.bitcoind_work.set(bitcoind_work(0xb10c, txs=['aa']))
        lp_count = wb.new_work_event.times   # get_work, work.py:454
        change(node, wb)
        return wb.new_work_event.times == lp_count   # got_response, work.py:517

    events = [
        ("nothing", lambda n, w: None),
        ("best_share", lambda n, w: n.best_share_var.set(2)),
        ("previous_block", lambda n, w: n.bitcoind_work.set(bitcoind_work(0xb10d, txs=['aa']))),
        ("bits", lambda n, w: n.bitcoind_work.set(bitcoind_work(0xb10c, bits=0x1b0404cc, txs=['aa']))),
        ("version", lambda n, w: n.bitcoind_work.set(bitcoind_work(0xb10c, version=0x20000006, txs=['aa']))),
        ("transactions_changed", lambda n, w: n.bitcoind_work.set(bitcoind_work(0xb10c, txs=['bb']))),
        ("time", lambda n, w: n.bitcoind_work.set(bitcoind_work(0xb10c, txs=['aa'], time_=1795600015))),
        ("merged_work", lambda n, w: w.merged_work.set({0x62: dict(hash=0xd06f, target='p2pool',
                                                                    merged_proxy=None)})),
    ]
    on_time = {}
    for name, change in events:
        on_time[name] = event(change)

    # transactions from none to some (the job's template had none)
    node, wb = make_bridge()
    lp_count = wb.new_work_event.times
    node.bitcoind_work.set(bitcoind_work(0xb10c, txs=['aa']))
    on_time["transactions_from_none"] = wb.new_work_event.times == lp_count

    out_stream.write(json.dumps(dict(oracle="p2pool-dgb-scrypt", ledger=ledger, on_time=on_time),
                                sort_keys=True, indent=1) + '\n')
    return 0


if __name__ == '__main__':
    sys.exit(main())
