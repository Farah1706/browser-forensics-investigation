"""Read-only SQLite deleted-content screening for a digital-forensics coursework exhibit.

Usage: py -3 CSCS403_Q2B_ReadOnly_Recovery_Check.py path/to/6025-places.sqlite

Scans SQLite freelist pages, B-tree unallocated regions, and B-tree freeblocks
for URL-like byte signatures. Reports counts and locations only, not URL content.
It cannot establish deletion intent or recover verified visit records by itself.
"""
import hashlib
import os
from pathlib import Path
import re
import sqlite3
import struct
import sys
from datetime import datetime, timezone

NEEDLE = re.compile(rb'https?://', re.IGNORECASE)
LIMIT = 100 * 1024 * 1024


def u16(a, i):
    return struct.unpack_from('>H', a, i)[0]


def u32(a, i):
    return struct.unpack_from('>I', a, i)[0]


def scan(path):
    with path.open('rb') as f:
        raw = f.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError('File is too large for this small SQLite artifact checker (100 MiB limit).')
    if not raw.startswith(b'SQLite format 3\0'):
        raise ValueError('This is not a supported SQLite 3 database file.')
    ps = u16(raw, 16)
    if ps == 1:
        ps = 65536
    if ps < 512 or ps > 65536 or ps & (ps - 1):
        raise ValueError('Invalid SQLite page size.')
    n_pages = len(raw) // ps
    if len(raw) % ps:
        raise ValueError('Database file size is not a whole number of pages.')

    first_trunk = u32(raw, 32)
    claimed_freelist = u32(raw, 36)
    freepages = set()
    trunk_pages = set()
    seen = set()
    trunk = first_trunk
    malformed = []
    while trunk:
        if trunk in seen or not (1 <= trunk <= n_pages):
            malformed.append('Invalid or repeated freelist trunk pointer')
            break
        seen.add(trunk)
        trunk_pages.add(trunk)
        freepages.add(trunk)
        pos = (trunk - 1) * ps
        nxt = u32(raw, pos)
        count = u32(raw, pos + 4)
        if count > (ps - 8) // 4:
            malformed.append('Invalid freelist leaf pointer count')
            break
        for j in range(count):
            leaf = u32(raw, pos + 8 + 4 * j)
            if 1 <= leaf <= n_pages:
                freepages.add(leaf)
            else:
                malformed.append('Invalid freelist leaf pointer')
        trunk = nxt

    buckets = {'freelist': [], 'btree_unallocated': [], 'btree_freeblock': []}

    def check_bytes(kind, page, absolute_start, part):
        for m in NEEDLE.finditer(part):
            buckets[kind].append((page, absolute_start + m.start()))

    for page in sorted(freepages):
        start = (page - 1) * ps
        check_bytes('freelist', page, start, raw[start:start + ps])

    btree_pages_examined = 0
    for page in range(1, n_pages + 1):
        if page in freepages:
            continue
        start = (page - 1) * ps
        base = start + (100 if page == 1 else 0)
        if base + 12 > start + ps:
            continue
        typ = raw[base]
        if typ not in (2, 5, 10, 13):
            continue
        hsz = 8 if typ in (10, 13) else 12
        count = u16(raw, base + 3)
        cell_start = u16(raw, base + 5)
        if cell_start == 0 and ps == 65536:
            cell_start = 65536
        ptr_start = base + hsz
        ptr_end = ptr_start + 2 * count
        cell_abs = start + cell_start
        if ptr_end > start + ps or cell_abs > start + ps or cell_abs < start:
            continue
        btree_pages_examined += 1
        if ptr_end <= cell_abs:
            check_bytes('btree_unallocated', page, ptr_end, raw[ptr_end:cell_abs])
        fblock = u16(raw, base + 1)
        seen_blocks = set()
        while fblock:
            if fblock in seen_blocks or fblock + 4 > ps:
                break
            seen_blocks.add(fblock)
            bb = start + fblock
            nxt = u16(raw, bb)
            length = u16(raw, bb + 2)
            if length < 4 or fblock + length > ps:
                break
            check_bytes('btree_freeblock', page, bb + 4, raw[bb+4:bb+length])
            fblock = nxt

    sha = hashlib.sha256(raw).hexdigest()
    report = [
        'CSCS403 Q2(B) — READ-ONLY SQLITE DELETED-CONTENT SCREEN',
        f'Examination UTC: {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")}',
        f'Database filename: {path.name}',
        f'File size: {len(raw):,} bytes',
        f'SHA-256 before examination: {sha}',
        f'SQLite page size: {ps:,} bytes',
        f'Physical pages: {n_pages}',
        f'Freelist pages declared by SQLite header: {claimed_freelist}',
        f'Freelist pages accessible via trunk/leaf pointers: {len(freepages)}',
        f'B-tree pages examined for slack/freeblocks: {btree_pages_examined}',
    ]
    for kind, label in [('freelist','Freelist pages'),('btree_unallocated','B-tree unallocated regions'),('btree_freeblock','B-tree freeblocks')]:
        report.append(f'URL-like byte signatures in {label}: {len(buckets[kind])}')
        for page, offset in buckets[kind][:10]:
            report.append(f'  Candidate byte marker at page {page}, file offset {offset} (URL NOT printed)')
        if len(buckets[kind]) > 10:
            report.append(f'  ... {len(buckets[kind])-10} additional candidates omitted')
    if malformed:
        report.append('Structure warnings: ' + '; '.join(sorted(set(malformed))))
    report.extend([
        'INTERPRETATION:',
        'This method searches unused SQLite page regions for URL-like byte signatures.',
        'No matching signatures does NOT prove deleted history never existed.',
        'Any candidate marker is NOT a verified deleted visit, upload, or deliberate deletion.',
        'The original E01 image and this extracted database were not altered by the scanner.',
    ])
    if hashlib.sha256(path.read_bytes()).hexdigest() != sha:
        raise ValueError('SHA-256 changed during examination: halt and investigate')
    report.insert(5, f'SHA-256 after examination:  {sha} (match)')
    return '\n'.join(report) + '\n'


def main():
    if len(sys.argv) != 2:
        print('Usage: py -3 CSCS403_Q2B_ReadOnly_Recovery_Check.py "path-to\\6025-places.sqlite"')
        return 2
    path = Path(sys.argv[1])
    if not path.is_file():
        print(f'Not found: {path}')
        return 2
    result = scan(path)
    out = path.with_name('CSCS403_Q2B_Recovery_Check.txt')
    out.write_text(result, encoding='utf-8')
    print(result)
    print(f'REPORT FILE: {out}')
    return 0

if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as exc:
        print(f'ERROR: {type(exc).__name__}: {exc}')
        sys.exit(1)
