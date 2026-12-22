#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check the vendored fmt headers against MANIFEST and the upstream ids
(stdlib only).

  verify.py   every file MANIFEST lists exists with its sha256 and git blob
              id, no other file is present, and the git tree id rebuilt from
              the include/fmt entries equals the upstream tree id of
              include/fmt at the pinned commit ("include-tree")

Exit status 0 when every check passes, 1 otherwise.
"""
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PINNED = {
    "commit": "7bdf0628b1276379886c7f6dda2cef2b3b374f0b",
    "include-tree": "2c96b9a386825a47b3bf1b4cc1424f7918262fdb",
}
OURS = {"MANIFEST", "PROVENANCE.txt", "verify.py"}


def entry(path):
    with open(path, "rb") as fh:
        data = fh.read()
    blob = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
    return blob, hashlib.sha256(data).hexdigest()


def main():
    meta, want = {}, {}
    with open(os.path.join(HERE, "MANIFEST"), encoding="utf-8") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if line.startswith("#"):
                if ":" in line:
                    k, v = line[1:].split(":", 1)
                    meta[k.strip()] = v.strip()
            elif line.strip():
                mode, blob, sha, path = line.split()
                want[path] = (mode, blob, sha)
    bad = ["MANIFEST %s %s != pinned %s" % (k, meta.get(k), v)
           for k, v in PINNED.items() if meta.get(k) != v]
    have = {}
    for base, dirs, files in os.walk(HERE):
        dirs.sort()
        for f in files:
            rel = os.path.relpath(os.path.join(base, f), HERE).replace(os.sep, "/")
            if rel not in OURS and "__pycache__" not in rel:
                have[rel] = ("100644",) + entry(os.path.join(HERE, rel))
    for p in sorted(set(want) | set(have)):
        if have.get(p) != want.get(p):
            bad.append("differs or missing: " + p)
    items = sorted((p.rsplit("/", 1)[1], e) for p, e in want.items()
                   if p.startswith("include/fmt/"))
    body = b"".join(e[0].encode() + b" " + n.encode() + b"\0"
                    + bytes.fromhex(e[1]) for n, e in items)
    tid = hashlib.sha1(b"tree %d\0" % len(body) + body).hexdigest()
    if tid != PINNED["include-tree"]:
        bad.append("include/fmt tree %s != %s" % (tid, PINNED["include-tree"]))
    for line in bad:
        print("FAIL " + line)
    if bad:
        return 1
    print("OK %d files; include/fmt tree %s" % (len(have), tid))
    return 0


if __name__ == "__main__":
    sys.exit(main())
