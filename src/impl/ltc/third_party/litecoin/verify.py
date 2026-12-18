#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check the vendored Litecoin sources (libmw and the Core files it builds
against) against MANIFEST (stdlib only).

  verify.py                  every file under src/ has the sha256 and git blob
                             id MANIFEST lists, no file is missing or extra,
                             MANIFEST's ids equal PINNED below, and:
                               - the git tree id rebuilt from the libmw/
                                 entries (excluded ones included) equals the
                                 upstream tree id of src/libmw ("libmw-tree");
                               - the tree id rebuilt from the other entries
                                 equals "core-set" (each of those entries is
                                 the upstream blob of the same path);
                               - the tree id rebuilt from the vendored
                                 entries equals "vendored-tree"
                                 (= git rev-parse HEAD:<this dir>/src)
  verify.py --upstream DIR   the same, and every MANIFEST entry, excluded ones
                             included, equals the file of the same path under
                             DIR (an extracted upstream src/, e.g. from the
                             archive named in PROVENANCE.txt)
  verify.py --write-manifest DIR --commit SHA --files LIST
                             write MANIFEST from DIR for the paths in LIST
                             (used once per pin bump)

Exit status 0 when every check passes, 1 otherwise.
"""
import argparse
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MANIFEST = os.path.join(HERE, "MANIFEST")
VENDORED = os.path.join(HERE, "src")
# The pin, held here as well as in MANIFEST's header: a change to MANIFEST
# alone (its ids, or a file entry together with its bytes) cannot pass. A pin
# bump edits both.
PINNED = {
    "commit": "ec1b6489a900d09cf5991e220dce089c77a232a2",
    "libmw-tree": "987493297decc2da2c388968df7252a37bfe58e8",
    "core-set": "3c28bf00cc90afd4dfa0b1f1b5f01bc83edc30b2",
    "vendored-tree": "0e115554e1e683927768893ab23f2e5a2232df08",
}

# Upstream libmw files that are not vendored, with the reason. Their blob ids
# stay in MANIFEST so the upstream libmw tree id can still be rebuilt from it.
WALLET = "wallet code; c2pool validates and builds blocks, it holds no keys"
EXCLUDED = {
    "libmw/include/mw/wallet/Keychain.h": WALLET,
    "libmw/include/mw/wallet/TxBuilder.h": WALLET,
    "libmw/src/wallet/Keychain.cpp": WALLET,
    "libmw/src/wallet/TxBuilder.cpp": WALLET,
    "libmw/test/tests/wallet/Test_Keychain.cpp": WALLET,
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


def file_entry(full):
    if os.path.islink(full):
        raise SystemExit("symlink not supported: " + full)
    with open(full, "rb") as fh:
        data = fh.read()
    mode = "100755" if os.access(full, os.X_OK) else "100644"
    return (mode, blob_id(data), hashlib.sha256(data).hexdigest())


def scan(directory):
    out = {}
    for base, dirs, files in os.walk(directory):
        dirs.sort()
        for f in files:
            full = os.path.join(base, f)
            rel = os.path.relpath(full, directory).replace(os.sep, "/")
            out[rel] = file_entry(full)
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


def is_libmw(path):
    return path.startswith("libmw/")


def ids(entries):
    """(libmw-tree, core-set, vendored-tree) of {path: (mode, blob, ...)}."""
    libmw = {p[len("libmw/"):]: e[:2] for p, e in entries.items() if is_libmw(p)}
    core = {p: e[:2] for p, e in entries.items() if not is_libmw(p)}
    vend = {p: e[:2] for p, e in entries.items() if p not in EXCLUDED}
    return tree_id(libmw), tree_id(core), tree_id(vend)


def write_manifest(directory, commit, listing):
    with open(listing, encoding="utf-8") as fh:
        paths = sorted(line.split()[-1] for line in fh if line.strip())
    files = {p: file_entry(os.path.join(directory, p)) for p in paths}
    lt, cs, vt = ids(files)
    lines = [
        "# Litecoin sources for MWEB, vendored from litecoind (see PROVENANCE.txt)",
        "# upstream: https://github.com/litecoin-project/litecoin",
        "# commit: " + commit,
        "# paths: relative to the upstream src/ directory",
        "# libmw-tree: " + lt,
        "# core-set: " + cs,
        "# vendored-tree: " + vt,
        "# columns: git mode, git blob id, sha256, path, x = not vendored",
    ]
    for p in paths:
        m, b, s = files[p]
        lines.append(" ".join([m, b, s, p] + (["x"] if p in EXCLUDED else [])))
    with open(MANIFEST, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    print("wrote %s: %d entries, libmw-tree %s, core-set %s, vendored-tree %s"
          % (MANIFEST, len(files), lt, cs, vt))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--upstream")
    ap.add_argument("--write-manifest")
    ap.add_argument("--commit")
    ap.add_argument("--files")
    a = ap.parse_args()
    if a.write_manifest:
        if not a.commit or not a.files:
            raise SystemExit("--write-manifest needs --commit and --files")
        write_manifest(a.write_manifest, a.commit, a.files)
        return 0

    meta, entries = read_manifest()
    bad = []
    for key, want in PINNED.items():
        if meta.get(key) != want:
            bad.append("MANIFEST %s %s != pinned %s" % (key, meta.get(key), want))
    for key, rebuilt in zip(("libmw-tree", "core-set", "vendored-tree"),
                            ids(entries)):
        if rebuilt != meta.get(key):
            bad.append("%s rebuilt from MANIFEST %s != %s"
                       % (key, rebuilt, meta.get(key)))
    if set(p for p, e in entries.items() if e[3]) != set(EXCLUDED):
        bad.append("MANIFEST exclusions differ from EXCLUDED")

    def compare(have, want, label):
        for p in sorted(set(want) | set(have)):
            if p not in have:
                bad.append("%s: missing %s" % (label, p))
            elif p not in want:
                bad.append("%s: not in MANIFEST %s" % (label, p))
            elif have[p] != want[p][:3]:
                bad.append("%s: differs %s" % (label, p))
        return len(have)

    n = compare(scan(VENDORED),
                {p: e for p, e in entries.items() if not e[3]}, "vendored")
    if a.upstream:
        up = {}
        for p in entries:
            full = os.path.join(a.upstream, p)
            if os.path.isfile(full):
                up[p] = file_entry(full)
        compare(up, entries, "upstream")

    for line in bad:
        print("FAIL " + line)
    if bad:
        return 1
    print("OK %d vendored files; libmw-tree %s; core-set %s; vendored-tree %s"
          % (n, meta["libmw-tree"], meta["core-set"], meta["vendored-tree"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
