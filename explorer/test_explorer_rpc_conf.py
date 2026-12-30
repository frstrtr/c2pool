#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Self-test for explorer.py --rpc-conf.

The daemon login and port come from a bitcoin.conf-style file; the command
line wins; a file without a login, or with a bad port, stops the start with
exit code 2. No message shows the password. Runs the real main() up to the
engine; nothing connects.

Run from the repo root:  python3 explorer/test_explorer_rpc_conf.py
"""

import contextlib
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import explorer as ex  # noqa: E402

LOGIN = "rpcuser=alice\nrpcpassword=test-only\n"


class Started(Exception):
    """main() reached the engine."""


class ExplorerRpcConf(unittest.TestCase):

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = os.path.join(tmp.name, "coin.conf")

    def write(self, text):
        with open(self.path, "w", encoding="utf-8") as f:
            f.write(text)

    def start(self, *argv):
        """The (port, user, password) of each daemon client."""
        self.out = io.StringIO()
        with mock.patch.object(ex, "RpcClient") as client, \
             mock.patch.object(ex, "ExplorerEngine", side_effect=Started), \
             mock.patch.object(sys, "argv", ["explorer.py", "--rpc-host", "127.0.0.1", *argv]), \
             contextlib.redirect_stdout(self.out), contextlib.redirect_stderr(self.out), \
             self.assertRaises(Started):
            client.return_value.detect_profile.return_value = ("ltc", "main")
            ex.main()
        self.assertNotIn("test-only", self.out.getvalue())
        return [call.args[1:4] for call in client.call_args_list]

    def refused(self, reason):
        with self.assertRaises(SystemExit) as stop:
            self.start("--coin", "ltc", "--rpc-conf", self.path)
        self.assertEqual(stop.exception.code, 2)
        self.assertIn("bad value: --rpc-conf", self.out.getvalue())
        self.assertIn(reason, self.out.getvalue())
        self.assertNotIn("test-only", self.out.getvalue())

    def test_login_and_port_come_from_the_file(self):
        self.write("# a comment\nserver=1\nrpcuser = alice\nrpcpassword=test-only  # a comment\n"
                   "rpcport=1\nrpcport=19332\nrpcport=\n")
        self.assertEqual(self.start("--coin", "ltc", "--rpc-conf", self.path), [(19332, "alice", "test-only")])

    def test_the_coin_probe_uses_the_file(self):
        self.write(LOGIN + "rpcport=19332\n")
        self.assertEqual(self.start("--rpc-conf", self.path), [(19332, "alice", "test-only")] * 2)

    def test_without_a_port_the_coins_default_is_used(self):
        self.write(LOGIN)
        self.assertEqual(self.start("--coin", "ltc", "--rpc-conf", self.path), [(9332, "alice", "test-only")])

    def test_the_command_line_wins(self):
        self.write(LOGIN + "rpcport=19332\n")
        self.assertEqual(self.start("--coin", "ltc", "--rpc-conf", self.path, "--rpc-port", "1", "--rpc-user", "bob",
                                    "--rpc-pass", "pw"), [(1, "bob", "pw")])
        # The login is a pair: one half alone does not take the other from the file.
        self.assertEqual(self.start("--coin", "ltc", "--rpc-conf", self.path, "--rpc-user", "bob"),
                         [(19332, "bob", "")])
        self.assertEqual(self.start("--coin", "ltc", "--rpc-conf", self.path, "--rpc-pass", "pw"),
                         [(19332, "", "pw")])
        cookie = self.path + ".cookie"
        with open(cookie, "w", encoding="utf-8") as f:
            f.write("__cookie__:c")
        self.assertEqual(self.start("--coin", "ltc", "--rpc-conf", self.path, "--rpc-cookie", cookie),
                         [(19332, "__cookie__", "c")])

    def test_without_the_option_nothing_changes(self):
        self.assertEqual(self.start("--coin", "ltc", "--rpc-user", "bob", "--rpc-pass", "pw"), [(9332, "bob", "pw")])

    def test_a_file_that_gives_no_login_is_refused(self):
        self.refused("No such file")
        for text in ("", "rpcuser=alice\n", "rpcpassword=test-only\n", "rpcuser=\nrpcpassword=test-only\n"):
            self.write(text)
            self.refused("no rpcuser and rpcpassword")

    def test_an_empty_file_name_is_refused(self):
        self.path = ""
        self.refused("No such file")

    def test_a_mode_that_does_not_read_the_file_refuses_it(self):
        self.write(LOGIN)
        for argv in ([], ["--c2pool", "http://127.0.0.1:1"], ["--coin", "ltc", "--c2pool", "http://127.0.0.1:1"]):
            out = io.StringIO()
            with mock.patch.object(ex, "RpcClient"), mock.patch.object(ex, "C2PoolClient"), \
                 mock.patch.object(ex, "ExplorerEngine", side_effect=Started), \
                 mock.patch.object(sys, "argv", ["explorer.py", "--rpc-conf", self.path, *argv]), \
                 contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), \
                 self.assertRaises(SystemExit) as stop:
                ex.main()
            self.assertEqual(stop.exception.code, 2)
            self.assertIn("--rpc-conf needs --coin or --rpc-host, without --c2pool", out.getvalue())

    def test_a_bad_port_is_refused(self):
        for port in ("abc", "65536", "-1", "1.5", "\u0661", "1 rpcpassword=test-only"):
            self.write(LOGIN + "rpcport=" + port + "\n")
            self.refused("rpcport is not a port number")


if __name__ == "__main__":
    unittest.main()
