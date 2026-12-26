#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check a finished Windows package: it brings every library it needs, and it starts.

Usage: windows_package_check.py <package.zip> <coin> <version> <commit> [--no-start]

1. Libraries. Reads the import table (and the delay-load table) of c2pool-<coin>.exe
   and of every .dll next to it. Each library named there must sit next to the exe,
   or be in the fixed list WINDOWS below: libraries every Windows 10 (the oldest
   supported) has in System32. A name outside both stops the build; add it to WINDOWS
   only if Windows 10 itself brings it, never because the build host has it. The
   Visual C++ runtime (msvcp140.dll, vcruntime140*.dll) is not part of Windows. The
   build hosts have it installed, so a start there cannot show that a package lacks it.
2. lib/. Every .dll next to the exe is also in lib/, with the same bytes: setup.exe
   installs the ones in lib/.
3. Start. Unpacks the zip into a new directory, runs the exe with --version and only
   the Windows system directories in PATH, and requires exit code 0 and a line
   "c2pool-<coin> <version> ..." (on a tag) or "c2pool-<coin> <commit> ..." (else).
   --no-start leaves this part out, for a host that is not Windows.

Exits 1 and names every fault. Python standard library only.
"""
import os
import re
import struct
import subprocess
import sys
import tempfile
import zipfile

WINDOWS = {'advapi32.dll', 'bcrypt.dll', 'dbghelp.dll', 'iphlpapi.dll', 'kernel32.dll',
           'msvcrt.dll', 'mswsock.dll', 'ntdll.dll', 'ws2_32.dll'}
UCRT = 'api-ms-win-crt-'  # the Universal C Runtime, part of Windows since Windows 10


def imports(b):
    """Names of the libraries a PE file asks for, lower case."""
    if b[:2] != b'MZ':
        raise ValueError('not a PE file')
    pe = struct.unpack_from('<I', b, 0x3C)[0]
    if b[pe:pe + 4] != b'PE\0\0':
        raise ValueError('not a PE file')
    n_sections, = struct.unpack_from('<H', b, pe + 6)
    opt_size, = struct.unpack_from('<H', b, pe + 20)
    opt = pe + 24
    pe32plus = struct.unpack_from('<H', b, opt)[0] == 0x20B
    dirs = opt + (112 if pe32plus else 96)
    sections = []
    for i in range(n_sections):
        vsize, va, rsize, raw = struct.unpack_from('<IIII', b, opt + opt_size + 40 * i + 8)
        sections.append((va, max(vsize, rsize), raw))

    def offset(rva):
        for va, size, raw in sections:
            if va <= rva < va + size:
                return rva - va + raw
        raise ValueError(f'address {rva:#x} is in no section')

    names = []
    # (directory index, entry size, position of the name's address in the entry)
    for index, entry, name_at in ((1, 20, 12), (13, 32, 4)):
        rva, = struct.unpack_from('<I', b, dirs + 8 * index)
        if not rva:
            continue
        at = offset(rva)
        while True:
            name_rva, = struct.unpack_from('<I', b, at + name_at)
            if not name_rva:
                break
            start = offset(name_rva)
            names.append(b[start:b.index(b'\0', start)].decode('ascii').lower())
            at += entry
    return names


def main(argv):
    start = '--no-start' not in argv
    args = [a for a in argv if a != '--no-start']
    if len(args) != 4:
        print(__doc__)
        return 2
    package, coin, version, commit = args
    exe = f'c2pool-{coin}.exe'
    faults = []
    with zipfile.ZipFile(package) as z:
        # Compress-Archive of Windows PowerShell writes '\' into the names.
        files = {i.filename.replace('\\', '/').partition('/')[2]: z.read(i)
                 for i in z.infolist() if not i.filename.endswith(('/', '\\'))}
    top = {n.lower(): b for n, b in files.items() if '/' not in n}
    lib = {n[4:].lower(): b for n, b in files.items() if n.startswith('lib/')}
    if exe not in top:
        print(f'::error::{package}: no {exe}')
        return 1
    dlls = sorted(n for n in top if n.endswith('.dll'))
    for name in [exe] + dlls:
        wanted = imports(top[name])
        if not wanted:
            faults.append(f'{name}: no import table found')
        for w in wanted:
            if w not in top and w not in WINDOWS and not w.startswith(UCRT):
                faults.append(f'{name} needs {w}: not in the package, not part of Windows')
    for name in dlls:
        if lib.get(name) != top[name]:
            faults.append(f'lib/{name}: missing or not the same as {name}')
    print(f'{package}: {exe} and {len(dlls)} libraries read: {", ".join(dlls)}')

    if start:
        with tempfile.TemporaryDirectory() as d:
            for name, data in files.items():
                if '/' not in name:
                    with open(os.path.join(d, name), 'wb') as f:
                        f.write(data)
            root = os.environ['SystemRoot']
            env = dict(os.environ, PATH=os.path.join(root, 'System32') + os.pathsep + root)
            try:
                r = subprocess.run([os.path.join(d, exe), '--version'], cwd=d, env=env, timeout=60,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                out = r.stdout.decode('utf-8', 'replace')
                line = next((x.strip() for x in out.splitlines() if x.startswith(f'c2pool-{coin} ')), '')
                print(f'--version: exit {r.returncode & 0xFFFFFFFF:#010x}: {line}')
                if r.returncode != 0:
                    faults.append(f'{exe} --version: exit code {r.returncode & 0xFFFFFFFF:#010x}')
                said = line.split(' ')[1] if ' ' in line else ''
                on_tag = os.environ.get('GITHUB_REF', '').startswith('refs/tags/v')
                ok = said == version if on_tag else bool(re.search(rf'(^|-g){commit[:12]}$', said))
                if not ok:
                    faults.append(f'{exe} --version says "{said}", expected {version if on_tag else commit[:12]}')
            except subprocess.TimeoutExpired:
                faults.append(f'{exe} --version: still running after 60 s')

    for f in faults:
        print(f'::error::{f}')
    print('FAIL' if faults else 'ok')
    return 1 if faults else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
