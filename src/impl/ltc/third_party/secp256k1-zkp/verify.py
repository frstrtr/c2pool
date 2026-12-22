#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check the vendored secp256k1-zkp tree against MANIFEST (stdlib only).

  verify.py                  every file under upstream/ has the sha256 and git
                             blob id MANIFEST lists, no file is missing or extra,
                             MANIFEST's commit and tree ids equal PINNED below,
                             the git tree id rebuilt from MANIFEST equals the
                             pinned upstream tree id ("tree"), and the one rebuilt
                             from the vendored entries equals "vendored-tree"
                             (= git rev-parse HEAD:<this dir>/upstream)
  verify.py --upstream DIR   the same, and DIR (an extracted upstream
                             src/secp256k1-zkp, e.g. from the archive named in
                             PROVENANCE.txt) is exactly the MANIFEST tree,
                             excluded files included
  verify.py --write-manifest DIR --commit SHA
                             write MANIFEST from DIR (used once per pin bump)

Exit status 0 when every check passes, 1 otherwise.
"""
import argparse
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MANIFEST = os.path.join(HERE, "MANIFEST")
VENDORED = os.path.join(HERE, "upstream")
# The pin, held here as well as in MANIFEST's header: a change to MANIFEST alone
# (its ids, or a file entry together with its bytes) cannot pass. A pin bump
# edits both.
PINNED = {
    "commit": "ec1b6489a900d09cf5991e220dce089c77a232a2",
    "tree": "55a3b6c49cfa3702ff22afbe6605217e475d9773",
    "vendored-tree": "d1c6b2e8f266fd571f4dcd1270c220ec6687f5d5",
}

# Upstream files that are not vendored, with the reason. Their blob ids stay in
# MANIFEST so the upstream tree id can still be rebuilt from it.
EXCLUDED = {
    "src/tests.c": "upstream test runner, not built; line 1114 matches a "
                   "ci/attribution-patterns.txt marker",
    "src/gen_context.c": "upstream build-time generator of the ecmult_gen "
                         "table, not built (USE_ECMULT_STATIC_PRECOMPUTATION "
                         "is not set); it creates its output file without "
                         "restricting permissions",
}


def blob_id(data):
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def tree_id(entries):
    """git tree id of {path: (mode, blob_hex)}."""
    root = {}
    for path, (mode, blob) in entries.items():
        node = root
        parts = path.split("/")
        for d in parts[:-1]:
            node = node.setdefault(d, {})
        node[parts[-1]] = (mode, blob)

    def build(node):
        items = []
        for name, val in node.items():
            if isinstance(val, dict):
                items.append((name + "/", b"40000 " + name.encode() + b"\0"
                              + bytes.fromhex(build(val))))
            else:
                items.append((name, val[0].encode() + b" " + name.encode()
                              + b"\0" + bytes.fromhex(val[1])))
        body = b"".join(e for _, e in sorted(items, key=lambda x: x[0].encode()))
        return hashlib.sha1(b"tree %d\0" % len(body) + body).hexdigest()

    return build(root)


def scan(directory):
    out = {}
    for base, dirs, files in os.walk(directory):
        dirs.sort()
        for f in files:
            full = os.path.join(base, f)
            rel = os.path.relpath(full, directory).replace(os.sep, "/")
            if os.path.islink(full):
                raise SystemExit("symlink not supported: " + rel)
            with open(full, "rb") as fh:
                data = fh.read()
            mode = "100755" if os.access(full, os.X_OK) else "100644"
            out[rel] = (mode, blob_id(data), hashlib.sha256(data).hexdigest())
    return out


def read_manifest():
    meta, entries = {}, {}
    with open(MANIFEST, encoding="utf-8") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if line.startswith("#"):
                if ":" in line:
                    k, v = line[1:].split(":", 1)
                    meta[k.strip()] = v.strip()
                continue
            if not line.strip():
                continue
            f = line.split()
            excluded = len(f) == 5 and f[4] == "x"
            if len(f) != 4 and not excluded:
                raise SystemExit("bad MANIFEST line: " + line)
            entries[f[3]] = (f[0], f[1], f[2], excluded)
    return meta, entries


def write_manifest(directory, commit):
    files = scan(directory)
    tid = tree_id({p: (m, b) for p, (m, b, _) in files.items()})
    vid = tree_id({p: (m, b) for p, (m, b, _) in files.items() if p not in EXCLUDED})
    lines = [
        "# secp256k1-zkp, vendored from litecoind (see PROVENANCE.txt)",
        "# upstream: https://github.com/litecoin-project/litecoin",
        "# commit: " + commit,
        "# path: src/secp256k1-zkp",
        "# tree: " + tid,
        "# vendored-tree: " + vid,
        "# columns: git mode, git blob id, sha256, path, x = not vendored",
    ]
    for p in sorted(files):
        m, b, s = files[p]
        lines.append(" ".join([m, b, s, p] + (["x"] if p in EXCLUDED else [])))
    with open(MANIFEST, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    print("wrote %s: %d entries, tree %s" % (MANIFEST, len(files), tid))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--upstream")
    ap.add_argument("--write-manifest")
    ap.add_argument("--commit")
    a = ap.parse_args()
    if a.write_manifest:
        if not a.commit:
            raise SystemExit("--write-manifest needs --commit")
        write_manifest(a.write_manifest, a.commit)
        return 0

    meta, entries = read_manifest()
    bad = []
    for key, want in PINNED.items():
        if meta.get(key) != want:
            bad.append("MANIFEST %s %s != pinned %s" % (key, meta.get(key), want))
    rebuilt = tree_id({p: (m, b) for p, (m, b, _, _) in entries.items()})
    if rebuilt != meta.get("tree"):
        bad.append("tree id rebuilt from MANIFEST %s != pinned %s"
                   % (rebuilt, meta.get("tree")))
    vendored = tree_id({p: (m, b) for p, (m, b, _, x) in entries.items() if not x})
    if vendored != meta.get("vendored-tree"):
        bad.append("vendored tree id rebuilt from MANIFEST %s != %s"
                   % (vendored, meta.get("vendored-tree")))
    if set(p for p, e in entries.items() if e[3]) != set(EXCLUDED):
        bad.append("MANIFEST exclusions differ from EXCLUDED")

    def compare(directory, want, label):
        have = scan(directory)
        for p in sorted(set(want) | set(have)):
            if p not in have:
                bad.append("%s: missing %s" % (label, p))
            elif p not in want:
                bad.append("%s: not in MANIFEST %s" % (label, p))
            elif have[p] != want[p][:3]:
                bad.append("%s: differs %s" % (label, p))
        return len(have)

    n = compare(VENDORED, {p: e for p, e in entries.items() if not e[3]},
                "vendored")
    if a.upstream:
        compare(a.upstream, entries, "upstream")
    for b in bad:
        print("FAIL " + b)
    if bad:
        return 1
    print("OK %d vendored files, %d excluded, tree %s (%s:%s), vendored tree %s"
          % (n, len(EXCLUDED), rebuilt, meta.get("commit"), meta.get("path"),
             vendored))
    return 0


if __name__ == "__main__":
    sys.exit(main())
