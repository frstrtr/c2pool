#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Write SHA256SUMS-CONTENTS: the sha256 of every file inside every release package.

Usage: package_contents_sha256.py <dist-dir> <c2pool-setup.iss>  > SHA256SUMS-CONTENTS

One line per file, in the sha256sum text format:

    <sha256>  <package>/<path>

<package> is the package file name exactly as it appears in SHA256SUMS.
<path> is where the file sits inside that package:

  .tar.gz      the member path, top-level directory included
  .zip         the entry path, top-level directory included ('\\' written as '/')
  .dmg         the path from the root of the disk image volume (read with 7z)
  -setup.exe   the path under the install directory ({app}). No released tool
               on Linux reads Inno Setup 6 data, so these lines are the files
               setup.exe compiles in, hashed from the portable .zip of the same
               coin, which is the same staged directory ISCC packs (release.yml
               windows job, /DPACKAGE_DIR). Inno Setup installs them unchanged.
               The mapping is c2pool-setup.iss [Files]; this script stops when
               that section no longer matches the table below. The bundled VC++
               runtime ({tmp}\\vc_redist.x64.exe) is not in the .zip and is not
               listed.

Only regular files are listed; directories and symbolic links are not.
Lines are sorted by package, then path. Every package in <dist-dir> must be
read in full, and must hold its coin binary, or the script exits 1 without
writing a partial list. Python standard library only, plus 7z for .dmg.
"""
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
import zlib

CHUNK = 1 << 20
PKG_RE = re.compile(r'^c2pool-([a-z0-9]+)-(.+?)-(linux|macos|windows)-[a-z0-9_]+(-setup\.exe|\.tar\.gz|\.zip|\.dmg)$')
SKIP = {'SHA256SUMS', 'SHA256SUMS-CONTENTS'}

# c2pool-setup.iss [Files] entries that take from the package directory, as
# (source under PACKAGE_DIR, DestDir). Keep in step with the .iss.
ISS_FILES = [
    ('{#MyAppExeName}', '{app}'),
    ('lib\\*', '{app}'),
    ('web-static\\*', '{app}\\web-static'),
    ('explorer\\*', '{app}\\explorer'),
    ('config\\*', '{app}\\config'),
    ('start.bat', '{app}'),
    ('transition_messages\\*', '{app}\\transition_messages'),
]


def die(msg):
    print(f'::error::package contents: {msg}', file=sys.stderr)
    sys.exit(1)


def sha256_stream(f):
    h = hashlib.sha256()
    for block in iter(lambda: f.read(CHUNK), b''):
        h.update(block)
    return h.hexdigest()


def add(entries, path, digest, pkg):
    path = path.lstrip('/')
    if not path or path in entries:
        die(f'{pkg}: empty or duplicate path {path!r}')
    if any(c in path for c in '\n\r') or '..' in path.split('/'):
        die(f'{pkg}: unusable path {path!r}')
    entries[path] = digest


def read_tar(fp, pkg):
    entries = {}
    with tarfile.open(fp, 'r:gz') as t:
        for m in t:
            if m.isfile() or m.islnk():
                f = t.extractfile(m)
                if f is None:
                    die(f'{pkg}: cannot read {m.name}')
                add(entries, m.name, sha256_stream(f), pkg)
    return entries


def read_zip(fp, pkg):
    entries = {}
    with zipfile.ZipFile(fp) as z:
        for i in z.infolist():
            name = i.filename.replace('\\', '/')
            mode = (i.external_attr >> 16) & 0o170000
            if name.endswith('/') or mode == 0o040000 or mode == 0o120000:
                continue
            with z.open(i) as f:
                add(entries, name, sha256_stream(f), pkg)
    return entries


def read_dmg(fp, pkg):
    seven = shutil.which('7z') or shutil.which('7zz')
    if not seven:
        die(f'{pkg}: 7z is not on PATH (7-Zip 23.01 reads the APFS image; '
            'see the checksums job in release.yml)')
    entries = {}
    with tempfile.TemporaryDirectory() as tmp:
        r = subprocess.run([seven, 'x', '-y', '-bd', '-o' + tmp, fp],
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        if r.returncode != 0:
            die(f'{pkg}: 7z exited {r.returncode}: {r.stderr.decode(errors="replace").strip()}')
        for root, dirs, files in os.walk(tmp):
            dirs.sort()
            for n in files:
                p = os.path.join(root, n)
                if os.path.islink(p) or not os.path.isfile(p):
                    continue
                with open(p, 'rb') as f:
                    add(entries, os.path.relpath(p, tmp).replace(os.sep, '/'), sha256_stream(f), pkg)
    return entries


def check_iss(iss_path):
    text = open(iss_path, encoding='utf-8-sig').read()
    m = re.search(r'^\[Files\]\s*$(.*?)^\[', text, re.M | re.S)
    if not m:
        die(f'{iss_path}: no [Files] section')
    found = re.findall(r'^Source:\s*"\{#PACKAGE_DIR\}\\([^"]+)";\s*DestDir:\s*"([^"]+)"', m.group(1), re.M)
    if found != ISS_FILES:
        die(f'{iss_path} [Files] no longer matches the setup.exe mapping in {os.path.basename(__file__)}: '
            f'found {found}, expected {ISS_FILES}')


def setup_from_zip(zip_entries, exe_name):
    """Map the portable .zip's files to the paths c2pool-setup.iss installs them at."""
    out = {}
    for path, digest in zip_entries.items():
        top, _, rel = path.partition('/')
        if rel == exe_name or rel == 'start.bat':
            dest = rel
        elif rel.startswith('lib/'):
            dest = rel[len('lib/'):]
        elif rel.split('/')[0] in ('web-static', 'explorer', 'config', 'transition_messages') and '/' in rel:
            dest = rel
        else:
            continue  # in the .zip only (e.g. the DLL copies next to the exe)
        if dest in out and out[dest] != digest:
            die(f'setup.exe mapping: two different files install to {dest}')
        out[dest] = digest
    return out


def main():
    if len(sys.argv) != 3:
        die('usage: package_contents_sha256.py <dist-dir> <c2pool-setup.iss>')
    dist, iss = sys.argv[1], sys.argv[2]
    names = sorted(n for n in os.listdir(dist)
                   if os.path.isfile(os.path.join(dist, n)) and n not in SKIP and not n.endswith('.asc'))
    if not names:
        die(f'no packages in {dist}')
    parsed = {}
    for n in names:
        m = PKG_RE.match(n)
        if not m:
            die(f'{n}: not a package name this script knows (c2pool-<coin>-<version>-<platform>...)')
        parsed[n] = m.groups()

    contents = {}
    setups = []
    for n in names:
        coin, version, plat, kind = parsed[n]
        fp = os.path.join(dist, n)
        try:
            if kind == '.tar.gz':
                contents[n] = read_tar(fp, n)
            elif kind == '.zip':
                contents[n] = read_zip(fp, n)
            elif kind == '.dmg':
                contents[n] = read_dmg(fp, n)
            else:
                setups.append(n)
        except (tarfile.TarError, zipfile.BadZipFile, zlib.error, EOFError, OSError) as e:
            die(f'{n}: cannot read the package: {type(e).__name__}: {e}')

    if setups:
        check_iss(iss)
    for n in setups:
        coin, version, plat, _ = parsed[n]
        zname = n[:-len('-setup.exe')] + '.zip'
        if zname not in contents:
            die(f'{n}: its portable package {zname} is not in {dist}, so its contents cannot be listed')
        contents[n] = setup_from_zip(contents[zname], f'c2pool-{coin}.exe')

    lines = []
    for n in names:
        coin, _, plat, kind = parsed[n]
        exe = f'c2pool-{coin}.exe' if plat == 'windows' else f'c2pool-{coin}'
        entries = contents[n]
        if not any(p.rsplit('/', 1)[-1] == exe for p in entries):
            die(f'{n}: no {exe} inside ({len(entries)} files read)')
        for p in sorted(entries):
            lines.append(f'{entries[p]}  {n}/{p}\n')
        print(f'{n}: {len(entries)} files', file=sys.stderr)
    sys.stdout.write(''.join(lines))


if __name__ == '__main__':
    main()
