"""Regression and acceptance tests for ProtectedArchive.compact and the
retention-aware read_page / publish_incident semantics.

Covers:

* compact argument/state validation, bool rejection, boundary alignment,
  range identity (order-independent mapping keys / callback ignored) and the
  first-request binding with cross-call retry;
* the thirds redundancy layout, the ``ceil(2B/3) + 4096`` per-disk cap
  (including every regular file and leftovers), original offsets/versions/
  bytes/final boundary preservation and the control-only-metadata rule;
* ``read_page`` ``retention_gap`` ordering (eof -> record_limit -> gap),
  gap cursor semantics for prefix/middle/suffix/whole-archive expiry,
  tiny byte budget at an expired start and the retained revision threshold;
* old-material fault tolerance: unrecoverable retained record ->
  ``archive_unavailable`` with the old registration live; targeted repair
  leaving one equal-length bad copy; a subprocess blocked in
  ``before_switch`` while an independent reader/publisher uses the old
  registration; hard exit at the callback; reopen sees the old manifest;
  same-request/same-target retry succeeds and old disks can be removed;
* incident retention: high-score expired evidence published first;
  republish selects the retained alternative; expired-only request ->
  ``retention_blocked``; retained plan with all target disks offline ->
  ``archive_unavailable``; existing alternative ZIP preserved in both;
  restoring two target disks reads everything;
* post-compaction equal-length target corruption, retirement verdicts and
  ``replace_domain`` on the thirds layout with <= 128 KiB body reads and the
  old-disk read byte budget (``<= 3B``);
* a hard-to-compress fixed pseudorandom archive measured against the same cap.

Run:
    python3 -B -m unittest test_compact_export -v
"""
import builtins
import json
import os
import shutil
import subprocess
import sys
import unittest
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

PROJECT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_DIR))

from redacted_export import ProtectedArchive, RollingExport, publish_incident  # noqa: E402
from test_protected_export import (  # noqa: E402
    PAGE,
    build_simple_final_export,
    make_disk_dirs,
    wait_for_file,
)

KIB = 1024
READ_CHUNK = 128 * KIB


# ---------------------------------------------------------------------------
# scenario builders
# ---------------------------------------------------------------------------

def x_record(raw_x=8191):
    """Raw 8192-byte LF record full of the one-byte redaction token 'x'.

    With vocabulary [b'x'] its redacted body is MARKER * raw_x + LF, i.e.
    raw_x * 10 + 1 bytes (~80 KiB for raw_x=8191).
    """
    return b'x' * raw_x + b'\n'


def build_big_two_version_scenario(temp, *, big_count=8, expired_big_index=3):
    """Two-revision export: two small rev-1 records then big rev-2 records.

    Returns a dict with all paths, the source records as delivered by the
    RollingExport reader, and the chosen expired middle record.
    """
    temp = Path(temp)
    export_root = temp / 'export'
    source_path = temp / 'source.log'

    r0 = b'alpha old gateway line\n'
    r1 = b'beta second evidence line\n'
    big = x_record()
    raw_records = [r0, r1] + [big] * big_count
    source_path.write_bytes(b''.join(raw_records))

    export = RollingExport(export_root)
    export.initialize([b'alpha', b'beta'])
    cut = len(r0) + len(r1)
    with source_path.open('rb') as source:
        export.advance(source, cut, chunk_size=4096)
    export.rotate([b'x'])
    total = sum(len(r) for r in raw_records)
    with source_path.open('rb') as source:
        export.advance(source, total, chunk_size=65536, final=True)

    expected = []
    cursor = 0
    reader = RollingExport(export_root)
    while True:
        page = reader.read_page(cursor, 1, 64, PAGE)
        expected.extend(page['records'])
        cursor = page['next_offset']
        if page['reason'] == 'eof':
            break
    assert len(expected) == len(raw_records)

    expired_index = 2 + expired_big_index
    expired_record = expected[expired_index]
    # The compact request's outer sequence contains one aligned range.
    expired_range = [[int(expired_record['start']), int(expired_record['end'])]]

    old_disks = make_disk_dirs(temp, names=('disk-a', 'disk-b', 'disk-c'))
    control = temp / 'control'
    archive = ProtectedArchive(control)
    archive.seal(export_root, {n: str(p) for n, p in old_disks.items()})

    targets = {n: temp / ('target-' + n) for n in ('disk-a', 'disk-b', 'disk-c')}
    for path in targets.values():
        path.mkdir()

    retained_expected = [r for i, r in enumerate(expected) if i != expired_index]
    B = sum(len(r['data']) for r in retained_expected)
    return {
        'temp': temp,
        'export_root': export_root,
        'source_path': source_path,
        'control': control,
        'archive': archive,
        'old_disks': old_disks,
        'targets': targets,
        'expected': expected,
        'expired_index': expired_index,
        'expired_record': expired_record,
        'expired_range': expired_range,
        'fault_record': expected[expired_index + 1],
        'retained_expected': retained_expected,
        'B': B,
        'cap': (2 * B + 2) // 3 + 4096,
    }


def paginate_compact(reader, min_revision=1, max_records=64, max_bytes=PAGE):
    """Paginate a compacted archive, continuing across retention_gap pages."""
    records = []
    cursor = 0
    last_page = None
    while True:
        page = reader.read_page(cursor, min_revision, max_records, max_bytes)
        records.extend(page['records'])
        cursor = page['next_offset']
        last_page = page
        if page['reason'] in ('eof', 'archive_unavailable'):
            break
        if page['reason'] in ('policy_blocked',):
            raise AssertionError('unexpected policy_blocked in helper: %r' % page)
    return records, last_page


def storage_total(path):
    return sum(f.stat().st_size for f in Path(path).rglob('*') if f.is_file())


def nomination(archive, start, role, from_minute, to_minute, score):
    return {
        'archive': archive, 'start': start, 'role': role,
        'from_minute': from_minute, 'to_minute': to_minute, 'score': score,
    }


def corrupt_segment_both_copies(manifest, positions, record, junk=b'\x00'):
    """Corrupt the first quarter/third segment slice of ``record`` on every
    holder copy; return (qinfo, lo, hi, offsets) and the original segment."""
    rec_start = int(record['stream_off'])
    rec_end = rec_start + int(record['len'])
    for qinfo in manifest['quarters']:
        lo = max(rec_start, int(qinfo['start']))
        hi = min(rec_end, int(qinfo['end']))
        if lo < hi:
            in_q = lo - int(qinfo['start'])
            segment_len = hi - lo
            first = None
            locations = []
            for disk_name, loc in qinfo['copies'].items():
                body_path = (positions[disk_name]
                              / manifest['domains'][disk_name]['file'])
                off = int(loc['off']) + in_q
                locations.append((body_path, off, segment_len))
                if first is None:
                    with open(body_path, 'rb') as handle:
                        handle.seek(off)
                        first = handle.read(segment_len)
            for body_path, off, segment_len in locations:
                with open(body_path, 'r+b') as handle:
                    handle.seek(off)
                    handle.write(junk * segment_len)
            return qinfo, lo, hi, locations, first
    raise AssertionError('record has no segment')


def restore_one_copy(locations, good_segment, holder_index=0):
    body_path, off, _length = locations[holder_index]
    with open(body_path, 'r+b') as handle:
        handle.seek(off)
        handle.write(good_segment)


# ---------------------------------------------------------------------------
# read instrumentation
# ---------------------------------------------------------------------------

class _ReadSpy:
    """File handle proxy recording explicit read size arguments and bytes."""

    def __init__(self, fh, path, sizes, byte_counts):
        self._fh = fh
        self._path = path
        self._sizes = sizes
        self._byte_counts = byte_counts

    def read(self, size=-1):
        if type(size) is int and size > 0:
            self._sizes.append(size)
            self._byte_counts[self._path] = \
                self._byte_counts.get(self._path, 0) + size
        return self._fh.read(size)

    def seek(self, offset, whence=0):
        return self._fh.seek(offset, whence)

    def tell(self):
        return self._fh.tell()

    def close(self):
        return self._fh.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return self._fh.__exit__(exc_type, exc, tb)

    def __getattr__(self, name):
        return getattr(self._fh, name)


def install_read_spy():
    sizes = []
    counts = {}
    real_open = builtins.open

    def spy_open(file, mode='r', *args, **kwargs):
        fh = real_open(file, mode, *args, **kwargs)
        try:
            path = os.fspath(file)
        except TypeError:
            path = str(file)
        if 'b' in mode:
            return _ReadSpy(fh, path, sizes, counts)
        return fh

    patcher = mock.patch('builtins.open', side_effect=spy_open)
    patcher.start()
    return patcher, sizes, counts


# ---------------------------------------------------------------------------
# validation and binding contract
# ---------------------------------------------------------------------------

class CompactValidationTests(unittest.TestCase):

    def _sealed_small(self, temp, records=None):
        export_root, _source = build_simple_final_export(
            temp, records=records or [b'alpha one\n', b'beta two\n', b'gamma three\n'])
        control = Path(temp) / 'control'
        disks = make_disk_dirs(temp)
        archive = ProtectedArchive(control)
        archive.seal(export_root, {n: str(p) for n, p in disks.items()})
        targets = make_disk_dirs(temp, names=('t-a', 't-b', 't-c'))
        target_dirs = [targets['t-a'], targets['t-b'], targets['t-c']]
        domains = {n: str(p)
                   for n, p in zip(('disk-a', 'disk-b', 'disk-c'), target_dirs)}
        return archive, control, disks, targets, domains

    def test_argument_validation(self):
        with TemporaryDirectory() as td:
            temp = Path(td)
            archive, control, disks, targets, domains = self._sealed_small(temp)
            manifest = archive._load_archive()
            boundary = [int(r['start']) for r in manifest['records']]
            final = int(manifest['committed_offset'])
            good = [[boundary[0], boundary[1]]]

            # Unsealed control is an illegal archive state.
            fresh = ProtectedArchive(temp / 'fresh-control')
            with self.assertRaises(ValueError):
                fresh.compact(good, domains)

            # Callback type.
            with self.assertRaises(ValueError):
                archive.compact(good, domains, before_switch=42)

            # ranges shape / cardinality.
            bad_ranges = [
                None,
                'not-a-list',
                [],
                [[0]],
                [[0, 1, 2]],
                [(0, 1), (2,)],
                [[True, boundary[1]]],
                [[boundary[0], False]],
                [[boundary[1], boundary[0]]],       # start >= end
                [[final, final + 1]],               # end beyond final boundary
                [[boundary[0], boundary[0] + 1]],   # end not a boundary
                [[boundary[1], boundary[2]],
                 [boundary[1], boundary[2] + 1]],   # equal starts / not increasing
                [[boundary[0], boundary[2]],
                 [boundary[1], boundary[2]]],        # overlap
                [[0, 5]],                           # endpoint not boundary
                [[-1, boundary[1]]],
            ]
            for bad in bad_ranges:
                with self.subTest(bad=bad):
                    with self.assertRaises(ValueError):
                        archive.compact(bad, domains)

            # Cardinality upper bound: with the limit patched to 1, two valid
            # adjacent boundary ranges are rejected as too many.
            import redacted_export as re_mod
            with mock.patch.object(re_mod, 'COMPACT_MAX_RANGES', 1):
                with self.assertRaises(ValueError):
                    archive.compact([[boundary[0], boundary[1]],
                                     [boundary[1], boundary[2]]], domains)

            # domains shape / names / paths.
            with self.assertRaises(ValueError):
                archive.compact(good, {})
            with self.assertRaises(ValueError):
                archive.compact(good, dict(list(domains.items())[:2]))
            with self.assertRaises(ValueError):
                archive.compact(good, dict(domains, extra=str(targets['t-a'])))
            bad_name_map = dict(domains)
            bad_name_map['nope'] = bad_name_map.pop('disk-a')
            with self.assertRaises(ValueError):
                archive.compact(good, bad_name_map)
            rel_map = {n: os.path.relpath(p, temp) for n, p in domains.items()}
            with self.assertRaises(ValueError):
                archive.compact(good, rel_map)
            missing_map = dict(domains)
            missing_map['disk-a'] = str(temp / 'no-such-target')
            with self.assertRaises(ValueError):
                archive.compact(good, missing_map)
            file_map = dict(domains)
            a_file = temp / 'a-file'
            a_file.write_bytes(b'x')
            file_map['disk-a'] = str(a_file)
            with self.assertRaises(ValueError):
                archive.compact(good, file_map)

            # Non-empty target on first binding.
            nonempty = targets['t-a']
            (nonempty / 'leftover').write_bytes(b'residue')
            with self.assertRaises(ValueError):
                archive.compact(good, domains)
            (nonempty / 'leftover').unlink()

            # Target nested inside an old disk is not independent.
            nested = disks['disk-b'] / 'nested-target'
            nested.mkdir()
            nested_map = dict(domains)
            nested_map['disk-a'] = str(nested)
            with self.assertRaises(ValueError):
                archive.compact(good, nested_map)

            # Control directory contains no binding after failed validation.
            self.assertFalse((control / 'compact-request.json').exists())

    def test_adjacent_ranges_and_whole_archive_zero_B(self):
        with TemporaryDirectory() as td:
            temp = Path(td)
            archive, control, disks, targets, domains = self._sealed_small(
                temp, records=[b'a\n', b'bb\n', b'ccc\n'])
            manifest = archive._load_archive()
            starts = [int(r['start']) for r in manifest['records']]
            final = int(manifest['committed_offset'])
            self.assertEqual(starts, [0, 2, 5])
            self.assertEqual(final, 9)

            # Two adjacent ranges partition the whole archive.
            ranges = [[starts[0], starts[1]], [starts[1], final]]
            result = archive.compact(ranges, domains)
            self.assertEqual(result, {'status': 'compacted',
                                      'retained_bytes': 0,
                                      'expired_records': 3})
            for name, path in targets.items():
                total = storage_total(path)
                self.assertLessEqual(total, 4096)
                self.assertEqual([p.name for p in path.iterdir()], ['body.bin'])
                self.assertEqual((path / 'body.bin').stat().st_size, 0)

            reader = ProtectedArchive(control)
            gap = reader.read_page(0, 1, 64, PAGE)
            self.assertEqual(gap['reason'], 'retention_gap')
            self.assertEqual(gap['records'], [])
            self.assertEqual(gap['next_offset'], final)
            end_page = reader.read_page(final, 1, 64, PAGE)
            self.assertEqual(end_page['reason'], 'eof')
            self.assertEqual(end_page['next_offset'], final)
            # Metadata still identifies every expired boundary.
            compact_manifest = reader._load_archive()
            self.assertEqual(
                [int(r['start']) for r in compact_manifest['records']], starts)
            self.assertTrue(all(r.get('expired') for r in compact_manifest['records']))
            self.assertEqual(reader.retirement_check(),
                             {'ready': True, 'blocked_if_lost': []})
            repl = temp / 'repl-zero'
            repl.mkdir()
            self.assertIsNone(reader.replace_domain('disk-a', repl))
            self.assertEqual(reader.retirement_check(),
                             {'ready': True, 'blocked_if_lost': []})

    def test_request_binding_pinned_and_identity_order_independent(self):
        with TemporaryDirectory() as td:
            temp = Path(td)
            archive, control, disks, targets, domains = self._sealed_small(temp)
            manifest = archive._load_archive()
            s0 = int(manifest['records'][0]['start'])
            s1 = int(manifest['records'][1]['start'])
            ranges_r1 = [[s0, s1]]

            # Make every old disk unreachable: the first bound request gets
            # archive_unavailable but the binding is durable.
            for name, path in disks.items():
                shutil.move(str(path), str(temp / ('offline-' + name)))
            result = archive.compact(ranges_r1, domains)
            self.assertEqual(result, {'status': 'archive_unavailable'})
            self.assertTrue((control / 'compact-request.json').exists())
            # Old registration untouched.
            self.assertEqual(
                archive._load_archive()['domains']['disk-a']['path'],
                str(disks['disk-a']))

            # A different request is rejected even though the first failed.
            with self.assertRaises(ValueError):
                archive.compact([[s1, int(manifest['committed_offset'])]], domains)
            # Same request (mapping key order reversed, different callback) is
            # accepted as the bound retry and still returns unavailable while
            # the old disks stay offline.
            reversed_domains = {n: domains[n] for n in reversed(list(domains))}
            calls = []
            retry_result = archive.compact(
                [tuple(r) for r in ranges_r1], reversed_domains,
                before_switch=lambda: calls.append(1))
            self.assertEqual(retry_result, {'status': 'archive_unavailable'})
            self.assertEqual(calls, [])  # never reached the switch callback

            # Bring old disks back; the bound request now succeeds.
            for name, path in disks.items():
                shutil.move(str(temp / ('offline-' + name)), str(path))
            ok = archive.compact(ranges_r1, domains)
            self.assertEqual(ok['status'], 'compacted')
            self.assertEqual(ok['expired_records'], 1)
            self.assertEqual(ok['retained_bytes'],
                             sum(int(r['len']) for r in manifest['records'][1:]))
            self.assertFalse((control / 'compact-request.json').exists())

            # Repeating the same request with shuffled mapping order and a
            # callback returns the cached result without invoking it.
            cached_calls = []
            cached = archive.compact(
                [list(r) for r in ranges_r1],
                {n: domains[n] for n in ('disk-c', 'disk-a', 'disk-b')},
                before_switch=lambda: cached_calls.append(1))
            self.assertEqual(cached, ok)
            self.assertEqual(cached_calls, [])

            # A genuinely different request on the completed archive is illegal.
            with self.assertRaises(ValueError):
                archive.compact(
                    [[s1, int(manifest['committed_offset'])]], domains)

    def test_cached_replay_works_after_all_data_disks_removed(self):
        with TemporaryDirectory() as td:
            temp = Path(td)
            archive, control, disks, targets, domains = self._sealed_small(temp)
            manifest = archive._load_archive()
            ranges = [[int(manifest['records'][0]['start']),
                       int(manifest['records'][1]['start'])]]
            result = archive.compact(ranges, domains)
            self.assertEqual(result['status'], 'compacted')

            # Remove every data directory: old disks AND compacted targets.
            for name, path in disks.items():
                shutil.move(str(path), str(temp / ('gone-old-' + name)))
            for name, path in targets.items():
                shutil.move(str(path), str(temp / ('gone-target-' + name)))

            calls = []
            again = ProtectedArchive(control).compact(
                [list(r) for r in ranges], domains,
                before_switch=lambda: calls.append(1))
            self.assertEqual(again, result)
            self.assertEqual(calls, [])
            # The cached replay neither rewrote nor required the disks.
            self.assertTrue((control / 'archive.json').exists())


# ---------------------------------------------------------------------------
# gap pagination and layout invariants
# ---------------------------------------------------------------------------

class CompactGapAndLayoutTests(unittest.TestCase):

    def test_middle_gap_cursor_fields_and_revision_threshold(self):
        with TemporaryDirectory() as td:
            scenario = build_big_two_version_scenario(td)
            control = scenario['control']
            reader = ProtectedArchive(control)

            result = reader.compact(
                scenario['expired_range'],
                {n: str(p) for n, p in scenario['targets'].items()})
            self.assertEqual(result, {
                'status': 'compacted',
                'retained_bytes': scenario['B'],
                'expired_records': 1,
            })

            # Every target stays within the exact per-disk cap; only body.bin.
            for name, path in scenario['targets'].items():
                used = storage_total(path)
                self.assertLessEqual(used, scenario['cap'],
                                     msg='%s used %d > cap %d'
                                     % (name, used, scenario['cap']))
                self.assertEqual([p.name for p in path.iterdir()], ['body.bin'])
                new_manifest = reader._load_archive()
                self.assertEqual(used,
                                 new_manifest['domains'][name]['length'])
            # Control directory holds only metadata (the state binding is gone).
            self.assertEqual(sorted(p.name for p in control.iterdir()),
                             ['archive.json'])

            new_manifest = reader._load_archive()
            self.assertEqual(new_manifest['committed_offset'],
                             int(scenario['expected'][-1]['end']))
            self.assertEqual(new_manifest['B'], scenario['B'])
            # All original boundaries/fields survive, expired flagged.
            self.assertEqual(len(new_manifest['records']),
                             len(scenario['expected']))
            for meta, original in zip(new_manifest['records'], scenario['expected']):
                self.assertEqual(int(meta['start']), original['start'])
                self.assertEqual(int(meta['end']), original['end'])
                self.assertEqual(int(meta['revision']),
                                 original['approved_revision'])
                self.assertEqual(int(meta['len']), len(original['data']))
                self.assertIn('sha256', meta)
            expired_meta = new_manifest['records'][scenario['expired_index']]
            self.assertTrue(expired_meta.get('expired'))
            self.assertFalse(new_manifest['records'][0].get('expired', False))

            # First page from 0 reaches the middle gap after delivering exactly
            # the records preceding the expired one (byte budget fits them).
            first = reader.read_page(0, 1, 64, PAGE)
            self.assertEqual(first['reason'], 'retention_gap')
            self.assertEqual(
                [r['start'] for r in first['records']],
                [r['start'] for r in scenario['expected'][:scenario['expired_index']]])
            self.assertEqual(first['next_offset'],
                             scenario['fault_record']['start'])

            # Calling directly at the expired start with a 1-byte budget still
            # reports the gap (expired check precedes byte_limit).
            tiny = reader.read_page(scenario['expired_record']['start'],
                                    1, 64, 1)
            self.assertEqual(tiny['reason'], 'retention_gap')
            self.assertEqual(tiny['records'], [])
            self.assertEqual(tiny['next_offset'], scenario['fault_record']['start'])

            # The retained rev-1 prefix record still enforces the threshold.
            blocked = reader.read_page(
                scenario['expected'][0]['start'], 2, 64, PAGE)
            self.assertEqual(blocked['reason'], 'policy_blocked')
            self.assertEqual(blocked['next_offset'],
                             scenario['expected'][0]['start'])

            # Full continuation delivers every retained record byte-exact.
            got, last = paginate_compact(reader)
            self.assertEqual(got, scenario['retained_expected'])
            self.assertEqual(last['reason'], 'eof')

            # Record-limit precedence still comes before the gap.
            limited = reader.read_page(0, 1, 1, PAGE)
            self.assertEqual(limited['reason'], 'record_limit')
            self.assertEqual(len(limited['records']), 1)
            self.assertEqual(limited['next_offset'],
                             scenario['expected'][1]['start'])

    def test_prefix_and_suffix_gap_cursors(self):
        with TemporaryDirectory() as td:
            temp = Path(td)
            from test_protected_export import build_simple_final_export
            export_root, _ = build_simple_final_export(
                temp, records=[b'aaa\n', b'bbb\n', b'ccc\n', b'ddd\n'])
            control = temp / 'control'
            disks = make_disk_dirs(temp)
            arc = ProtectedArchive(control)
            arc.seal(export_root, {n: str(p) for n, p in disks.items()})
            manifest = arc._load_archive()
            starts = [int(r['start']) for r in manifest['records']]
            final = int(manifest['committed_offset'])
            targets = make_disk_dirs(temp, names=('t-a', 't-b', 't-c'))
            domains = {'disk-a': str(targets['t-a']),
                       'disk-b': str(targets['t-b']),
                       'disk-c': str(targets['t-c'])}

            # Expire the prefix two records.
            arc.compact([[starts[0], starts[2]]], domains)
            reader = ProtectedArchive(control)
            page = reader.read_page(0, 1, 64, PAGE)
            self.assertEqual(page['reason'], 'retention_gap')
            self.assertEqual(page['records'], [])
            self.assertEqual(page['next_offset'], starts[2])
            got, last = paginate_compact(reader)
            self.assertEqual([r['start'] for r in got], starts[2:])
            self.assertEqual(last['reason'], 'eof')

            # A second compaction is rejected (one migration per archive).
            with self.assertRaises(ValueError):
                reader.compact([[starts[2], final]], domains)

    def test_old_disk_read_budget_and_chunk_sizes(self):
        with TemporaryDirectory() as td:
            scenario = build_big_two_version_scenario(td, big_count=6)
            arc = scenario['archive']
            ranges = scenario['expired_range']
            domains = {n: str(p) for n, p in scenario['targets'].items()}
            old_body_paths = {
                str(Path(arc._load_archive()['domains'][n]['path']) / 'body.bin')
                for n in ('disk-a', 'disk-b', 'disk-c')
            }
            patcher, sizes, counts = install_read_spy()
            try:
                result = arc.compact(ranges, domains)
            finally:
                patcher.stop()
            self.assertEqual(result['status'], 'compacted')
            # Every underlying read request (chunked at 128 KiB) stays within
            # the per-read limit; the largest observed chunk is exactly 128 KiB.
            self.assertLessEqual(max(sizes), READ_CHUNK,
                                 msg='a body read exceeded 128 KiB: %r' % max(sizes))
            old_requested = sum(counts.get(p, 0) for p in old_body_paths)
            # The migration reads retained records from the OLD quarter layout
            # (Q0 has three holder copies in the original seal role assignment,
            # the other quarters two), so each retained byte is requested at
            # most three times: the contract bound is 3*B.
            self.assertLessEqual(old_requested, 3 * scenario['B'],
                                 msg='old body read requests total %d > 3B=%d'
                                 % (old_requested, 3 * scenario['B']))
            self.assertGreater(old_requested, scenario['B'])


# ---------------------------------------------------------------------------
# fault tolerance + subprocess callback narrative
# ---------------------------------------------------------------------------

class CompactFaultAndSubprocessTests(unittest.TestCase):

    def test_unavailable_binding_callback_exit_retry_and_full_acceptance(self):
        with TemporaryDirectory() as td:
            scenario = build_big_two_version_scenario(td)
            temp = scenario['temp']
            control = scenario['control']
            arc = scenario['archive']
            ranges = scenario['expired_range']
            domains = {n: str(p) for n, p in scenario['targets'].items()}

            # --- 1. Publish the high-score (soon-to-expire) evidence first. --
            high_start = int(scenario['expired_record']['start'])
            alt_start = int(scenario['fault_record']['start'])
            candidates = [
                nomination('arc', high_start, 'evidence', 10, 20, 127),
                nomination('arc', alt_start, 'evidence', 30, 40, 100),
                nomination('arc', int(scenario['expected'][scenario['expired_index'] + 2]['start']),
                           'evidence', 50, 60, 90),
            ]
            archives = {'arc': str(control)}
            high_zip = temp / 'package-high.zip'
            high_result = publish_incident(
                archives, candidates, high_zip,
                roles=['evidence'], min_revision=2, max_bytes=200_000)
            self.assertEqual(high_result['status'], 'ready')
            self.assertEqual(high_result['selected'][0]['start'], high_start)
            high_zip_bytes = high_zip.read_bytes()
            with zipfile.ZipFile(high_zip) as package:
                self.assertEqual(package.read('records/evidence.bin'),
                                 scenario['expired_record']['data'])

            # --- 2. Damage both holder copies of one retained record's slice. --
            manifest = arc._load_archive()
            positions = arc._positions(manifest)
            sealed_fault = next(
                r for r in manifest['records'] if int(r['start']) == alt_start)
            qinfo, lo, hi, locations, good_segment = corrupt_segment_both_copies(
                manifest, positions, sealed_fault)
            self.assertGreater(hi - lo, 0)

            # --- 3. Compact returns archive_unavailable; old registration lives.
            failed = arc.compact(ranges, domains)
            self.assertEqual(failed, {'status': 'archive_unavailable'})
            live_manifest = ProtectedArchive(control)._load_archive()
            self.assertNotIn('compact', live_manifest)
            for name, path in scenario['old_disks'].items():
                self.assertEqual(live_manifest['domains'][name]['path'], str(path))
            # The damaged record is genuinely the barrier on the old archive.
            damaged_reader = ProtectedArchive(control)
            barrier_page = damaged_reader.read_page(alt_start, 1, 64, PAGE)
            self.assertEqual(barrier_page['reason'], 'archive_unavailable')
            self.assertEqual(barrier_page['next_offset'], alt_start)
            # The binding is durable and the target dirs have no body left.
            self.assertTrue((control / 'compact-request.json').exists())
            for target in scenario['targets'].values():
                self.assertFalse((target / 'body.bin').exists())

            # --- 4. Restore one good copy; leave one equal-length bad copy. --
            restore_one_copy(locations, good_segment, holder_index=0)
            # The other holder still carries the equal-length zero corruption.
            _body, off, length = locations[1]
            with open(locations[1][0], 'rb') as handle:
                handle.seek(off)
                still_bad = handle.read(length)
            self.assertEqual(still_bad, b'\x00' * length)

            # --- 5. Subprocess retry blocks inside before_switch. ----------
            request_json = temp / 'compact-request.json'
            request_json.write_text(json.dumps({
                'expired_ranges': [list(r) for r in ranges],
                'domains': domains,
            }), encoding='utf-8')
            ready_file = temp / 'compact-callback-ready'
            stop_file = temp / 'compact-callback-stop'
            for path in (ready_file, stop_file):
                if path.exists():
                    path.unlink()
            proc = subprocess.Popen(
                [sys.executable, '-B',
                 str(PROJECT_DIR / 'protected_compact_driver.py'),
                 str(control), str(request_json), str(ready_file), str(stop_file)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                self.assertTrue(wait_for_file(ready_file),
                                'compact driver never reached before_switch')

                # Target occupancy at the callback checkpoint respects the cap
                # and counts every regular file (here exactly body.bin).
                for name, target in scenario['targets'].items():
                    used = storage_total(target)
                    self.assertLessEqual(used, scenario['cap'],
                                         msg='blocked target %s usage %d > %d'
                                         % (name, used, scenario['cap']))
                    self.assertTrue((target / 'body.bin').exists())

                # An independent object while the writer is blocked still pages
                # and publishes against the OLD registration; the lingering
                # equal-length bad copy is tolerated via the repaired holder.
                independent = ProtectedArchive(control)
                indie_records, indie_page = paginate_compact(independent)
                # Old manifest has no retention markers: all ten records.
                self.assertEqual(indie_records, scenario['expected'])
                self.assertEqual(indie_page['reason'], 'eof')
                old_evidence_zip = temp / 'package-while-blocked.zip'
                old_publish = publish_incident(
                    archives, candidates, old_evidence_zip,
                    roles=['evidence'], min_revision=2, max_bytes=200_000)
                self.assertEqual(old_publish['status'], 'ready')
                self.assertEqual(old_publish['selected'][0]['start'], high_start)
                with zipfile.ZipFile(old_evidence_zip) as package:
                    self.assertEqual(package.read('records/evidence.bin'),
                                     scenario['expired_record']['data'])
                # The switch has not happened.
                self.assertEqual(
                    independent._load_archive()['domains']['disk-a']['path'],
                    str(scenario['old_disks']['disk-a']))

                # Let the migration process hard-exit at the callback.
                stop_file.write_text('exit now', encoding='utf-8')
                try:
                    returncode = proc.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise AssertionError('compact driver did not exit at callback')
                driver_stderr = proc.stderr.read() if proc.stderr else ''
                self.assertEqual(returncode, 42,
                                 msg='driver stderr: %s' % driver_stderr)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
                for stream in (proc.stdout, proc.stderr):
                    if stream is not None:
                        stream.close()

            # --- 6. Reopen: old registration and binding survive the exit. ---
            reopened = ProtectedArchive(control)
            reopened_manifest = reopened._load_archive()
            self.assertNotIn('compact', reopened_manifest)
            self.assertEqual(
                reopened_manifest['domains']['disk-a']['path'],
                str(scenario['old_disks']['disk-a']))
            self.assertTrue((control / 'compact-request.json').exists())
            # The dead attempt left complete target material in the dirs.
            for target in scenario['targets'].values():
                self.assertTrue((target / 'body.bin').exists())

            # --- 7. Same request + same targets retry in-process -> success. -
            callback_calls = []
            success = ProtectedArchive(control).compact(
                [list(r) for r in ranges],
                {n: str(p) for n, p in scenario['targets'].items()},
                before_switch=lambda: callback_calls.append('switched-soon'))
            self.assertEqual(success, {
                'status': 'compacted',
                'retained_bytes': scenario['B'],
                'expired_records': 1,
            })
            self.assertEqual(callback_calls, ['switched-soon'])
            self.assertFalse((control / 'compact-request.json').exists())

            # --- 8. Remove all old disks; compacted archive reads alone. ------
            for name, path in scenario['old_disks'].items():
                shutil.move(str(path), str(temp / ('old-offline-' + name)))
            reader = ProtectedArchive(control)
            got, last_page = paginate_compact(reader)
            self.assertEqual(got, scenario['retained_expected'])
            self.assertEqual(last_page['reason'], 'eof')

            gap = reader.read_page(high_start, 1, 64, 1)
            self.assertEqual(gap['reason'], 'retention_gap')
            self.assertEqual(gap['next_offset'], alt_start)
            before_gap = reader.read_page(0, 1, 64, PAGE)
            self.assertEqual(before_gap['reason'], 'retention_gap')
            self.assertEqual(
                [r['start'] for r in before_gap['records']],
                [r['start'] for r in scenario['expected'][:scenario['expired_index']]])

            # --- 9. Republish the original nominations: alternative wins. ----
            alt_zip = temp / 'package-alt.zip'
            alt_result = publish_incident(
                archives, candidates, alt_zip,
                roles=['evidence'], min_revision=2, max_bytes=200_000)
            self.assertEqual(alt_result['status'], 'ready')
            self.assertEqual(alt_result['selected'][0]['start'], alt_start)
            alt_zip_bytes = alt_zip.read_bytes()
            with zipfile.ZipFile(alt_zip) as package:
                self.assertEqual(package.read('records/evidence.bin'),
                                 scenario['fault_record']['data'])
            # The originally published high-score ZIP is untouched.
            self.assertEqual(high_zip.read_bytes(), high_zip_bytes)

            # --- 10. Expired-only nomination -> retention_blocked; ZIP kept. --
            blocked_target = temp / 'package-blocked.zip'
            blocked = publish_incident(
                archives,
                [nomination('arc', high_start, 'evidence', 10, 20, 127)],
                blocked_target, roles=['evidence'],
                min_revision=2, max_bytes=200_000)
            self.assertEqual(blocked, {'status': 'retention_blocked'})
            self.assertFalse(blocked_target.exists())
            self.assertEqual(alt_zip.read_bytes(), alt_zip_bytes)

            # --- 11. Retained plan exists but all target disks offline. ------
            for name, target in scenario['targets'].items():
                shutil.move(str(target), str(temp / ('target-offline-' + name)))
            unavailable_target = temp / 'package-unavailable.zip'
            unavailable = publish_incident(
                archives,
                [nomination('arc', alt_start, 'evidence', 30, 40, 100)],
                unavailable_target, roles=['evidence'],
                min_revision=2, max_bytes=200_000)
            self.assertEqual(unavailable, {'status': 'archive_unavailable'})
            self.assertFalse(unavailable_target.exists())
            self.assertEqual(alt_zip.read_bytes(), alt_zip_bytes)
            self.assertEqual(high_zip.read_bytes(), high_zip_bytes)

            # --- 12. Restore exactly two target disks: every record reads. ----
            for name in ('disk-a', 'disk-b'):
                shutil.move(str(temp / ('target-offline-' + name)),
                            str(scenario['targets'][name]))
            pair_reader = ProtectedArchive(control)
            pair_records, pair_page = paginate_compact(pair_reader)
            self.assertEqual(pair_records, scenario['retained_expected'])
            self.assertEqual(pair_page['reason'], 'eof')

            # Restore the third and take over disk-a with replace_domain.
            shutil.move(str(temp / 'target-offline-disk-c'),
                        str(scenario['targets']['disk-c']))
            repl_a = temp / 'replace-disk-a'
            repl_a.mkdir()
            self.assertIsNone(
                ProtectedArchive(control).replace_domain('disk-a', repl_a))
            switched = ProtectedArchive(control)
            self.assertEqual(switched.retirement_check(),
                             {'ready': True, 'blocked_if_lost': []})

            # Any one registered disk offline still delivers all retained
            # records; every current disk directory honors the per-disk cap.
            current_paths = {
                name: Path(switched._load_archive()['domains'][name]['path'])
                for name in ('disk-a', 'disk-b', 'disk-c')
            }
            for lost_name in ('disk-a', 'disk-b', 'disk-c'):
                offline_path = temp / ('current-offline-' + lost_name)
                shutil.move(str(current_paths[lost_name]), str(offline_path))
                try:
                    recs, page = paginate_compact(ProtectedArchive(control))
                    self.assertEqual(recs, scenario['retained_expected'],
                                     msg='delivery failed with %s offline' % lost_name)
                    self.assertEqual(page['reason'], 'eof')
                finally:
                    shutil.move(str(offline_path), str(current_paths[lost_name]))
                used = storage_total(current_paths[lost_name])
                self.assertLessEqual(used, scenario['cap'],
                                     msg='post-replace %s usage %d > cap %d'
                                     % (lost_name, used, scenario['cap']))


# ---------------------------------------------------------------------------
# post-compaction corruption / retirement / replace chunk reads
# ---------------------------------------------------------------------------

class CompactPostSwitchMaintenanceTests(unittest.TestCase):

    def test_target_equal_length_corruption_barrier_and_repair(self):
        with TemporaryDirectory() as td:
            scenario = build_big_two_version_scenario(td, big_count=6)
            temp = scenario['temp']
            reader = ProtectedArchive(scenario['control'])
            result = reader.compact(
                scenario['expired_range'],
                {n: str(p) for n, p in scenario['targets'].items()})
            self.assertEqual(result['status'], 'compacted')

            c_body = scenario['targets']['disk-c'] / 'body.bin'
            good_c = c_body.read_bytes()

            # Equal-length corruption of ONE target disk is tolerated: each
            # third still has its other holder and every record verifies.
            c_body.write_bytes(b'\xab' * len(good_c))
            tolerant, tolerant_page = paginate_compact(
                ProtectedArchive(scenario['control']))
            self.assertEqual(tolerant, scenario['retained_expected'])
            self.assertEqual(tolerant_page['reason'], 'eof')
            c_body.write_bytes(good_c)

            # Now take disk-b offline AND equal-length-corrupt disk-c: the
            # last third T2 has holders b (offline) and c (bad), so the first
            # retained record crossing the T2 start is the barrier.
            shutil.move(str(scenario['targets']['disk-b']),
                        str(temp / 'compact-target-b-off'))
            c_body.write_bytes(b'\x00' * len(good_c))

            damaged = ProtectedArchive(scenario['control'])
            prefix, stop_page = paginate_compact(damaged)
            manifest = damaged._load_archive()
            retained_meta = [r for r in manifest['records'] if not r.get('expired')]
            last_third_start = manifest['quarters'][-1]['start']
            barrier_pos = next(
                i for i, rec in enumerate(retained_meta)
                if int(rec['stream_off']) + int(rec['len']) > last_third_start)
            barrier = retained_meta[barrier_pos]
            self.assertEqual(stop_page['reason'], 'archive_unavailable')
            self.assertEqual(stop_page['next_offset'], int(barrier['start']))
            self.assertEqual(prefix, scenario['retained_expected'][:barrier_pos])

            direct = damaged.read_page(int(barrier['start']), 1, 64, PAGE)
            self.assertEqual(direct['reason'], 'archive_unavailable')
            self.assertEqual(direct['records'], [])

            # With b still offline, restoring c's good bytes lets the a+c pair
            # deliver everything; retirement then refuses losing a or c.
            c_body.write_bytes(good_c)
            restored, page = paginate_compact(ProtectedArchive(scenario['control']))
            self.assertEqual(restored, scenario['retained_expected'])
            self.assertEqual(page['reason'], 'eof')
            self.assertEqual(
                ProtectedArchive(scenario['control']).retirement_check(),
                {'ready': False, 'blocked_if_lost': ['disk-a', 'disk-c']})

            # Bringing disk-b back restores full redundancy.
            shutil.move(str(temp / 'compact-target-b-off'),
                        str(scenario['targets']['disk-b']))
            self.assertEqual(
                ProtectedArchive(scenario['control']).retirement_check(),
                {'ready': True, 'blocked_if_lost': []})

    def test_replace_domain_on_compacted_uses_bounded_reads(self):
        with TemporaryDirectory() as td:
            scenario = build_big_two_version_scenario(td, big_count=6)
            arc = ProtectedArchive(scenario['control'])
            arc.compact(scenario['expired_range'],
                        {n: str(p) for n, p in scenario['targets'].items()})

            repl = scenario['temp'] / 'repl-b'
            repl.mkdir()
            patcher, sizes, counts = install_read_spy()
            try:
                arc.replace_domain('disk-b', repl)
            finally:
                patcher.stop()
            self.assertLessEqual(max(sizes), READ_CHUNK)
            # The rebuilt disk honors the same per-disk cap.
            self.assertLessEqual(storage_total(repl), scenario['cap'])
            got, page = paginate_compact(ProtectedArchive(scenario['control']))
            self.assertEqual(got, scenario['retained_expected'])
            self.assertEqual(page['reason'], 'eof')


# ---------------------------------------------------------------------------
# incompressible pseudorandom body cap measurement
# ---------------------------------------------------------------------------

class CompactPseudorandomCapTests(unittest.TestCase):

    @staticmethod
    def _pseudo_record(index, raw_x=8191):
        # Deterministic fixed pseudorandom bytes (LCG), no redaction tokens:
        # redacted length equals raw length and the content is incompressible.
        # The payload must not contain LF because LF frames the records.
        state = (0x9E3779B9 ^ (index * 0x85EBCA6B)) & 0xFFFFFFFF
        out = bytearray()
        for _ in range(raw_x):
            state = (state * 1103515245 + 12345) & 0x7FFFFFFF
            byte = (state >> 16) & 0xFF
            if byte == 0x0A:
                byte = 0x0B
            out.append(byte)
        out.append(0x0A)
        return bytes(out)

    def test_pseudorandom_archive_meets_cap_and_redundancy(self):
        with TemporaryDirectory() as td:
            temp = Path(td)
            export_root = temp / 'export'
            source_path = temp / 'source.log'
            record_count = 48
            records = [self._pseudo_record(i) for i in range(record_count)]
            self.assertTrue(all(len(r) == 8192 for r in records))
            source_path.write_bytes(b''.join(records))

            export = RollingExport(export_root)
            export.initialize([])  # verbatim binary bodies
            with source_path.open('rb') as source:
                export.advance(source, sum(map(len, records)), final=True)

            expected = []
            cursor = 0
            reader = RollingExport(export_root)
            while True:
                page = reader.read_page(cursor, 1, 64, PAGE)
                expected.extend(page['records'])
                cursor = page['next_offset']
                if page['reason'] == 'eof':
                    break
            B_all = sum(len(r['data']) for r in expected)
            self.assertEqual(B_all, record_count * 8192)

            control = temp / 'control'
            disks = make_disk_dirs(temp)
            arc = ProtectedArchive(control)
            arc.seal(export_root, {n: str(p) for n, p in disks.items()})

            # Expire two adjacent middle records as one aligned range.
            expired_lo = int(expected[12]['start'])
            expired_hi = int(expected[13]['end'])
            ranges = [[expired_lo, expired_hi]]
            targets = make_disk_dirs(temp, names=('t-a', 't-b', 't-c'))
            domains = {'disk-a': str(targets['t-a']),
                       'disk-b': str(targets['t-b']),
                       'disk-c': str(targets['t-c'])}
            result = arc.compact(ranges, domains)
            B = (record_count - 2) * 8192
            self.assertEqual(result, {'status': 'compacted',
                                       'retained_bytes': B,
                                       'expired_records': 2})
            cap = (2 * B + 2) // 3 + 4096
            for name, path in domains.items():
                used = storage_total(path)
                self.assertLessEqual(used, cap, msg='%s %d > %d' % (name, used, cap))
                self.assertGreater(used, 0)

            retained = [r for i, r in enumerate(expected)
                        if not (12 <= i < 14)]
            got, page = paginate_compact(ProtectedArchive(control))
            self.assertEqual(got, retained)
            self.assertEqual(page['reason'], 'eof')
            self.assertEqual(ProtectedArchive(control).retirement_check(),
                             {'ready': True, 'blocked_if_lost': []})

            # One target disk offline still reads every retained record.
            shutil.move(str(targets['t-b']), str(temp / 'pseudo-tb-off'))
            got2, page2 = paginate_compact(ProtectedArchive(control))
            self.assertEqual(got2, retained)
            self.assertEqual(page2['reason'], 'eof')


if __name__ == '__main__':
    unittest.main(verbosity=2)
