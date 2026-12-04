"""Runnable walkthrough for ProtectedArchive (standard library only).

Builds a small multi-batch export with two rule versions, seals it onto
three local disks, then demonstrates:

  1. sealing and the per-disk storage bound;
  2. reading every record after the source export and disk-a are moved away,
     including policy_blocked for a high-version caller at an old offset;
  3. retirement_check() refusing to retire while only two disks remain;
  4. a takeover cancelled by the before_switch callback, followed by a
     successful retry with a fresh empty directory (how to continue);
  5. the post-takeover verdict, then losing disk-b and corrupting disk-c to
     show archive_unavailable stopping at the first unrecoverable record.

Run:
    python3 -B protected_archive_example.py
"""
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from redacted_export import ProtectedArchive, RollingExport  # noqa: E402


def paginate_all(archive, min_revision=1):
    records = []
    cursor = 0
    stop = None
    while True:
        page = archive.read_page(cursor, min_revision, 64, 256 * 1024)
        records.extend(page['records'])
        cursor = page['next_offset']
        stop = page
        if page['reason'] in ('eof', 'archive_unavailable'):
            break
    return records, stop


def build_two_version_export(root, source_path):
    """Three committed batches across one v1->v2 cut."""
    v1 = [b'order', b'order-id', b'alpha']
    v2 = [b'invoice', b'x']

    r1 = b'order-id=1 ok\n'
    r2 = b'alpha beta second\n'
    cross = b'order-id=cross invoice=9\n'
    cut = len(r1) + len(r2) + len(b'order')   # cut inside 'order-id'
    phase1 = r1 + r2 + cross[:len(b'order')]
    phase2 = cross[len(b'order'):] + b'invoice=3 paid\n'
    # A tail of many single-token records makes the body comfortably > 512 B
    # and pushes the last quarter boundary into the tail.
    tail = b'x' * 200 + b'\n'
    phase2 += tail * 30
    source_path.write_bytes(phase1 + phase2)
    end = len(phase1 + phase2)

    export = RollingExport(root)
    export.initialize(v1)
    with source_path.open('rb') as src:
        export.advance(src, cut, chunk_size=37)
    export.rotate(v2)
    with source_path.open('rb') as src:
        export.advance(src, end)
    with source_path.open('rb') as src:
        export.advance(src, end, final=True)
    return len(r1) + len(r2)


def main():
    with tempfile.TemporaryDirectory() as tmp_name:
        tmp = Path(tmp_name)
        export_root = tmp / 'rolling-export'
        source_path = tmp / 'logs.raw'
        cross_start = build_two_version_export(export_root, source_path)

        # The exact delivery records the archive must preserve.
        expected, _ = paginate_all(RollingExport(export_root))
        body_total = sum(len(r['data']) for r in expected)

        control = tmp / 'control'
        disk_paths = {name: tmp / name for name in ('disk-a', 'disk-b', 'disk-c')}
        for path in disk_paths.values():
            path.mkdir()

        archive = ProtectedArchive(control)
        result = archive.seal(export_root, {name: str(path)
                                            for name, path in disk_paths.items()})
        cap = (3 * body_total + 3) // 4 + 65536
        print('seal result:', result)
        print('sealed records:', len(expected), 'body B=', body_total,
              'per-disk cap=', cap)
        for name, path in disk_paths.items():
            total = sum(f.stat().st_size for f in path.rglob('*') if f.is_file())
            print('disk storage:', name, 'bytes=', total,
                  'within_cap=', total <= cap)

        # The source export and disk-a are moved away (simulate retirement of
        # the source machine and one failed archive disk).
        shutil.move(str(export_root), str(tmp / 'rolling-export-offline'))
        shutil.move(str(disk_paths['disk-a']), str(tmp / 'disk-a-offline'))

        reader = ProtectedArchive(control)  # only control + registered disks
        delivered, stop_page = paginate_all(reader)
        print('fault read: records=', len(delivered),
              'exact_match=', delivered == expected, 'stop=', stop_page['reason'])

        blocked = reader.read_page(cross_start, 2, 64, 256 * 1024)
        print('high revision at old cross offset:', blocked['reason'],
              'cursor=', blocked['next_offset'])

        verdict = reader.retirement_check()
        print('retirement check with disk-a gone:', verdict)

        # First takeover attempt is cancelled from inside before_switch.
        replacement_1 = tmp / 'disk-a-new-1'
        replacement_1.mkdir()

        def cancel_takeover():
            raise RuntimeError('maintenance cancelled before switch')

        try:
            archive.replace_domain('disk-a', replacement_1,
                                   before_switch=cancel_takeover)
        except RuntimeError as error:
            print('cancelled takeover preserved error:', error)
        print('retirement after cancel:',
              ProtectedArchive(control).retirement_check())

        # Continue with a brand-new empty directory; the old registration is
        # still in force and the rebuild uses the two healthy disks.
        replacement_2 = tmp / 'disk-a-new-2'
        replacement_2.mkdir()
        print('retry replace result:',
              archive.replace_domain('disk-a', replacement_2))
        post_takeover_verdict = ProtectedArchive(control).retirement_check()
        print('retirement after takeover:', post_takeover_verdict)

        # Now lose disk-b and corrupt the live body of disk-c with equal-length
        # bad bytes; Q3 then has no verifiable copy among the survivors.
        shutil.move(str(disk_paths['disk-b']), str(tmp / 'disk-b-offline'))
        c_body = disk_paths['disk-c'] / 'body.bin'
        good = c_body.read_bytes()
        c_body.write_bytes(b'\x7f' * len(good))

        damaged_reader = ProtectedArchive(control)
        prefix, stop = paginate_all(damaged_reader)
        sealed_manifest = ProtectedArchive(control)._load_archive()
        q3_start = sealed_manifest['quarters'][3]['start']
        barrier = next(rec for rec in sealed_manifest['records']
                       if rec['stream_off'] + rec['len'] > q3_start)
        print('corrupt disk page stop:', stop['reason'],
              'cursor=', stop['next_offset'],
              'delivered_prefix=', len(prefix),
              'prefix_matches=', prefix == expected[:len(prefix)],
              'barrier_start=', barrier['start'])
        print('retirement after disk-b loss + disk-c corruption:',
              ProtectedArchive(control).retirement_check())

        # Invariants for the script itself.
        assert result is None
        assert delivered == expected
        assert blocked['reason'] == 'policy_blocked'
        assert verdict == {'ready': False, 'blocked_if_lost': ['disk-b', 'disk-c']}
        assert post_takeover_verdict == {'ready': True, 'blocked_if_lost': []}
        assert stop['reason'] == 'archive_unavailable'
        assert stop['next_offset'] == barrier['start']
        assert prefix == expected[:len(prefix)]
        print('protected archive example: OK')


if __name__ == '__main__':
    main()
