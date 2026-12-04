"""Acceptance and regression tests for ProtectedArchive.

Covers the task's verification chain:

* sealing a multi-batch, two-revision final export with exact bodies, original
  offsets and approved revisions;
* the per-disk ``ceil(3B/4) + 65536`` storage bound and the
  ``index.json`` open-count limit during seal (large redacted body sample);
* reopening with only the control directory and registered disks after the
  source export and one disk are moved away;
* policy precedence (``policy_blocked`` before body reads);
* retirement_check verdicts in the two-disk and post-takeover states;
* a replace process blocked inside ``before_switch`` (subprocess) while an
  independent object verifies delivery and the old retirement verdict, then
  hard-exit at the callback, reopen, and retry with another empty directory;
* takeover success -> retirement ready -> lose disk-b -> full delivery but
  retirement refuses again;
* equal-length corruption of a live disk producing the contiguous verified
  prefix followed by ``archive_unavailable`` at the barrier record start;
* callback cancellation, injected I/O failure, validation and fallback
  under truncation/corruption.

Run:
    python3 -B -m unittest test_protected_export -v
"""
import builtins
import io
import os
import shutil
import subprocess
import sys
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

from redacted_export import ProtectedArchive, RollingExport
from rolling_scenario import setup_export

PROJECT_DIR = Path(__file__).resolve().parent
PAGE = 256 * 1024


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def wait_for_file(path, timeout=30.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if Path(path).exists():
            return True
        time.sleep(0.02)
    return False


def paginate_all(reader, min_revision=1, max_records=64, max_bytes=PAGE):
    """Paginate until eof / archive_unavailable; return (records, last_page)."""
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
    return records, last_page


def read_all_source_records(export_root):
    reader = RollingExport(export_root)
    return paginate_all(reader)[0]


def make_disk_dirs(temp, names=('disk-a', 'disk-b', 'disk-c')):
    disks = {name: Path(temp) / name for name in names}
    for path in disks.values():
        path.mkdir()
    return disks


def storage_total(path):
    return sum(f.stat().st_size for f in Path(path).rglob('*') if f.is_file())


def cap_for(body_total):
    return (3 * body_total + 3) // 4 + 65536


def build_rich_final_export(temp, big_count=8):
    """Two-version, multi-batch export from rolling_scenario, finalized."""
    export_root = Path(temp) / 'export'
    source_path = Path(temp) / 'source.log'
    layout = setup_export(export_root, source_path, big_count=big_count)
    export = RollingExport(export_root)
    with source_path.open('rb') as source:
        export.advance(source, layout['e2'])
    with source_path.open('rb') as source:
        export.advance(source, layout['e2'], final=True)
    return export_root, source_path, layout


def build_simple_final_export(temp, *, records=None, vocab=None, batches=1):
    """Build a small finalized export; records is a list of raw byte lines."""
    export_root = Path(temp) / 'export'
    source_path = Path(temp) / 'source.raw'
    if records is None:
        records = [b'alpha one\n', b'beta two\n', b'gamma three\n']
    if vocab is None:
        vocab = []
    data = b''.join(records)
    source_path.write_bytes(data)
    export = RollingExport(export_root)
    export.initialize(vocab)
    # Split into `batches` roughly evenly at record boundaries.
    if batches <= 1:
        with source_path.open('rb') as source:
            export.advance(source, len(data), final=True)
    else:
        # Commit record groups one advance at a time with cumulative ends.
        ends = []
        total = 0
        per = max(1, len(records) // batches)
        for i, record in enumerate(records):
            total += len(record)
            if (i + 1) % per == 0 or i == len(records) - 1:
                ends.append(total)
        with source_path.open('rb') as source:
            for index, end in enumerate(ends):
                export.advance(source, end, final=(index == len(ends) - 1))
    return export_root, source_path


def seal_archive(temp, export_root=None, disks=None, names=('disk-a', 'disk-b', 'disk-c')):
    control = Path(temp) / 'control'
    if disks is None:
        disks = make_disk_dirs(temp, names)
    if export_root is None:
        export_root = Path(temp) / 'export'
    archive = ProtectedArchive(control)
    archive.seal(export_root, {name: str(path) for name, path in disks.items()})
    return control, disks, archive


# ---------------------------------------------------------------------------
# seal contract, storage bound and index open count
# ---------------------------------------------------------------------------

class SealContractTests(unittest.TestCase):

    def test_seal_copies_exact_records_offsets_and_revisions(self):
        with TemporaryDirectory() as td:
            temp = Path(td)
            export_root, _source, layout = build_rich_final_export(temp, big_count=6)
            expected = read_all_source_records(export_root)
            self.assertGreater(len(expected), 5)
            self.assertTrue(any(r['approved_revision'] == 2 for r in expected))
            self.assertTrue(any(r['approved_revision'] == 1 for r in expected))

            control, disks, archive = seal_archive(temp, export_root)
            manifest = archive._load_archive()
            self.assertEqual(manifest['format'], 'protected-archive/1')
            self.assertTrue(manifest['sealed'])
            self.assertEqual(manifest['record_count'], len(expected))
            self.assertEqual(manifest['committed_offset'], layout['e2'])
            self.assertEqual(manifest['cut'], layout['cut'])

            # Control directory holds only the manifest; disks hold one body.
            self.assertEqual([p.name for p in control.iterdir()], ['archive.json'])
            for path in disks.values():
                self.assertEqual([p.name for p in path.iterdir()], ['body.bin'])

            # Reconstruct with a brand-new handle and compare every field.
            reader = ProtectedArchive(control)
            got, page = paginate_all(reader)
            self.assertEqual(page['reason'], 'eof')
            self.assertEqual(got, expected)
            for delivered, original in zip(got, expected):
                self.assertEqual(set(delivered.keys()),
                                 {'start', 'end', 'data', 'approved_revision'})
                self.assertEqual(delivered['start'], original['start'])
                self.assertEqual(delivered['end'], original['end'])
                self.assertEqual(delivered['data'], original['data'])
                self.assertEqual(delivered['approved_revision'],
                                 original['approved_revision'])

            # The cross-cut record keeps revision 1 at its original offset.
            cross = reader.read_page(layout['cross_start'], 1, 1, PAGE)
            self.assertEqual(cross['records'][0]['data'], layout['expected_cross'])
            self.assertEqual(cross['records'][0]['approved_revision'], 1)
            blocked = reader.read_page(layout['cross_start'], 2, 64, PAGE)
            self.assertEqual(blocked['reason'], 'policy_blocked')
            self.assertEqual(blocked['next_offset'], layout['cross_start'])

    def test_disk_capacity_bound_after_seal(self):
        with TemporaryDirectory() as td:
            temp = Path(td)
            export_root, _ = build_simple_final_export(
                temp, records=[b'redacted-body-%04d\n' % i for i in range(40)],
                vocab=[b'body'])
            expected = read_all_source_records(export_root)
            body_total = sum(len(r['data']) for r in expected)
            control, disks, archive = seal_archive(temp, export_root)
            manifest = archive._load_archive()
            self.assertEqual(manifest['B'], body_total)
            bound = cap_for(body_total)
            for name, path in disks.items():
                used = storage_total(path)
                self.assertLessEqual(used, bound, msg='%s used %d > cap %d'
                                     % (name, used, bound))
                self.assertEqual(used, manifest['domains'][name]['length'])

    def test_large_body_sample_cap_and_index_opens_at_most_twice(self):
        with TemporaryDirectory() as td:
            temp = Path(td)
            export_root = temp / 'export'
            source_path = temp / 'big.raw'
            record = b'x' * 8191 + b'\n'          # 8192 raw bytes
            batches = 24
            per_batch = 4
            full = record * (batches * per_batch)
            source_path.write_bytes(full)

            export = RollingExport(export_root)
            export.initialize([b'x'])
            with source_path.open('rb') as source:
                for batch_index in range(batches):
                    end = (batch_index + 1) * per_batch * len(record)
                    state = export.advance(
                        source, end, final=(batch_index == batches - 1))
            self.assertTrue(state['final'])
            expected = read_all_source_records(export_root)
            body_total = sum(len(r['data']) for r in expected)
            self.assertGreater(body_total, 512 * 1024)
            self.assertEqual(len(expected), batches * per_batch)
            self.assertEqual(len(expected[0]['data']), 81911)

            disks = make_disk_dirs(temp)
            control = temp / 'control'
            archive = ProtectedArchive(control)

            open_counts = {}
            real_open = builtins.open

            def counting_open(file, *args, **kwargs):
                try:
                    name = os.fspath(file)
                except TypeError:
                    name = str(file)
                if name.endswith('index.json'):
                    open_counts[name] = open_counts.get(name, 0) + 1
                return real_open(file, *args, **kwargs)

            with mock.patch('builtins.open', side_effect=counting_open):
                archive.seal(export_root,
                             {n: str(p) for n, p in disks.items()})

            index_paths = [
                str(export_root / 'batches' / ('b%06d' % seq) / 'index.json')
                for seq in range(1, batches + 1)
            ]
            self.assertEqual(set(open_counts), set(index_paths))
            for path, count in open_counts.items():
                self.assertLessEqual(count, 2, msg='%s opened %d times' % (path, count))
                # The two-pass seal retains entries, so each index opens once.
                self.assertEqual(count, 1, msg='%s opened %d times' % (path, count))

            bound = cap_for(body_total)
            for name, path in disks.items():
                used = storage_total(path)
                self.assertLessEqual(used, bound)
                self.assertGreater(used, 0)

            # The large archive still pages correctly through the new reader.
            got, page = paginate_all(ProtectedArchive(control))
            self.assertEqual(got, expected)
            self.assertEqual(page['reason'], 'eof')

    def test_seal_validation_and_illegal_state(self):
        with TemporaryDirectory() as td:
            temp = Path(td)
            export_root, _ = build_simple_final_export(temp)
            nonfinal_root = temp / 'nonfinal'
            RollingExport(nonfinal_root).initialize([])
            RollingExport(nonfinal_root).advance(io.BytesIO(b'abc\n'), 4)

            control = temp / 'control'
            archive = ProtectedArchive(control)
            disks = make_disk_dirs(temp, names=('d1', 'd2', 'd3'))
            domains = {n: str(p) for n, p in disks.items()}

            # Not finalized.
            with self.assertRaises(ValueError):
                archive.seal(nonfinal_root, domains)
            self.assertFalse((control / 'archive.json').exists())

            # Mapping shape and names (exactly three keys, one bad name).
            with self.assertRaises(ValueError):
                archive.seal(export_root, {})
            with self.assertRaises(ValueError):
                archive.seal(export_root, dict(list(domains.items())[:2]))
            with self.assertRaises(ValueError):
                archive.seal(export_root, dict(domains, extra=str(temp / 'x')))
            for bad_name in ('', 'disk a', 'disk-1!', 'a' * 33, 'disk/a',
                             'disk.name', 1, None):
                bad_mapping = {bad_name: str(disks['d1'])}
                bad_mapping['d2'] = str(disks['d2'])
                bad_mapping['d3'] = str(disks['d3'])
                with self.subTest(bad_name=bad_name):
                    with self.assertRaises(ValueError):
                        archive.seal(export_root, bad_mapping)

            # Boundary names are accepted: three 32-char names from the
            # allowed alphabet (letters, digits, "_" and "-").
            boundary_names = ('A' * 16 + '_' + 'b' * 15,
                               'a0-_Z' * 6 + 'ab',
                               'c' * 32)
            self.assertTrue(all(len(name) == 32 for name in boundary_names))
            boundary_disks = make_disk_dirs(temp, names=boundary_names)
            boundary_control = temp / 'boundary-control'
            boundary_archive = ProtectedArchive(boundary_control)
            self.assertIsNone(boundary_archive.seal(
                export_root,
                {n: str(p) for n, p in boundary_disks.items()}))
            self.assertEqual(
                boundary_archive.retirement_check(),
                {'ready': True, 'blocked_if_lost': []})

            # Paths must be absolute, existing, empty, independent.
            with self.assertRaises(ValueError):
                archive.seal(export_root, {n: os.path.relpath(p, temp)
                                            for n, p in disks.items()})
            missing = dict(domains)
            missing['d1'] = str(temp / 'does-not-exist')
            with self.assertRaises(ValueError):
                archive.seal(export_root, missing)

            nonempty = temp / 'nonempty-disk'
            nonempty.mkdir()
            (nonempty / 'leftover').write_bytes(b'x')
            bad_paths = dict(domains)
            bad_paths['d1'] = str(nonempty)
            with self.assertRaises(ValueError):
                archive.seal(export_root, bad_paths)

            file_path = temp / 'a-file'
            file_path.write_bytes(b'x')
            bad_paths2 = dict(domains)
            bad_paths2['d1'] = str(file_path)
            with self.assertRaises(ValueError):
                archive.seal(export_root, bad_paths2)

            inside = disks['d1'] / 'subdir'
            inside.mkdir()
            nested = dict(domains)
            nested['d2'] = str(inside)
            with self.assertRaises(ValueError):
                archive.seal(export_root, nested)
            shutil.rmtree(inside)

            # Unsealed control: read / verdict / replace are illegal state.
            fresh_control = temp / 'fresh-control'
            fresh = ProtectedArchive(fresh_control)
            with self.assertRaises(ValueError):
                fresh.read_page(0, 1, 64, PAGE)
            with self.assertRaises(ValueError):
                fresh.retirement_check()
            repl = temp / 'repl-x'
            repl.mkdir()
            with self.assertRaises(ValueError):
                fresh.replace_domain('d1', repl)

            # A valid seal works and returns None; sealing again is rejected.
            self.assertIsNone(archive.seal(export_root, domains))
            with self.assertRaises(ValueError):
                archive.seal(export_root, domains)

            # The same call accepts a RollingExport handle as export_root.
            other_control = temp / 'control2'
            other_disks = make_disk_dirs(temp, names=('e1', 'e2', 'e3'))
            handle = RollingExport(export_root)
            other_archive = ProtectedArchive(other_control)
            self.assertIsNone(other_archive.seal(
                handle, {n: str(p) for n, p in other_disks.items()}))
            self.assertEqual(len(paginate_all(other_archive)[0]), 3)

    def test_page_parameters_share_rolling_contract(self):
        with TemporaryDirectory() as td:
            temp = Path(td)
            export_root, _ = build_simple_final_export(
                temp, records=[b'aaa\n', b'bbb\n'])
            control, disks, archive = seal_archive(temp, export_root)
            reader = ProtectedArchive(control)
            for bad_offset in (1, 2, 3, 5, 9, -1):
                with self.subTest(offset=bad_offset):
                    with self.assertRaises(ValueError):
                        reader.read_page(bad_offset, 1, 64, PAGE)
            boundary = reader.read_page(8, 1, 64, PAGE)
            self.assertEqual(boundary, {'records': [], 'next_offset': 8,
                                         'reason': 'eof'})
            for args in ((0, 0, 64, PAGE), (0, 3, 64, PAGE),
                         (0, True, 64, PAGE), (0, 1, 0, PAGE),
                         (0, 1, 65, PAGE), (0, 1, 1.0, PAGE),
                         (0, 1, 64, 0), (0, 1, 64, PAGE + 1),
                         (0, 1, 64, 1.5)):
                with self.subTest(args=args):
                    with self.assertRaises(ValueError):
                        reader.read_page(*args)

    def test_zero_record_final_export(self):
        with TemporaryDirectory() as td:
            temp = Path(td)
            root = temp / 'empty-export'
            RollingExport(root).initialize([])
            RollingExport(root).advance(io.BytesIO(b''), 0, final=True)
            control, disks, archive = seal_archive(temp, root)
            page = archive.read_page(0, 1, 64, PAGE)
            self.assertEqual(page, {'records': [], 'next_offset': 0,
                                     'reason': 'eof'})
            self.assertEqual(archive.retirement_check(),
                             {'ready': True, 'blocked_if_lost': []})
            repl = temp / 'repl-empty'
            repl.mkdir()
            self.assertIsNone(archive.replace_domain('disk-a', repl))
            self.assertEqual(archive.retirement_check(),
                             {'ready': True, 'blocked_if_lost': []})


# ---------------------------------------------------------------------------
# the full acceptance narrative
# ---------------------------------------------------------------------------

class FullAcceptanceNarrativeTests(unittest.TestCase):

    def test_offline_source_and_disk_a_subprocess_cancel_exit_retry_corruption(self):
        with TemporaryDirectory() as td:
            temp = Path(td)
            export_root, _source, layout = build_rich_final_export(temp, big_count=8)
            expected = read_all_source_records(export_root)
            body_total = sum(len(r['data']) for r in expected)

            control = temp / 'control'
            disks = make_disk_dirs(temp)
            archive = ProtectedArchive(control)
            archive.seal(export_root, {n: str(p) for n, p in disks.items()})

            # Storage bound on every disk right after seal.
            bound = cap_for(body_total)
            for name, path in disks.items():
                self.assertLessEqual(storage_total(path), bound)

            # Move the source export and disk-a away: only control + disks b/c
            # remain reachable at the registered paths.
            offline_export = temp / 'export-offline'
            offline_a = temp / 'disk-a-offline'
            shutil.move(str(export_root), str(offline_export))
            shutil.move(str(disks['disk-a']), str(offline_a))

            reader = ProtectedArchive(control)
            delivered, stop_page = paginate_all(reader)
            self.assertEqual(delivered, expected)
            self.assertEqual(stop_page['reason'], 'eof')

            # A high-version caller at the old cross-cut offset still gets
            # policy_blocked (policy precedes any body read).
            blocked = reader.read_page(layout['cross_start'], 2, 64, PAGE)
            self.assertEqual(blocked['reason'], 'policy_blocked')
            self.assertEqual(blocked['records'], [])
            self.assertEqual(blocked['next_offset'], layout['cross_start'])

            # Two disks deliver everything, but the archive cannot lose
            # either of the two remaining registered disks.
            verdict = reader.retirement_check()
            self.assertEqual(verdict,
                             {'ready': False,
                              'blocked_if_lost': ['disk-b', 'disk-c']})

            # --- replace disk-a in a subprocess blocked in before_switch ---
            repl_wait = temp / 'disk-a-replacement-wait'
            repl_wait.mkdir()
            ready_file = temp / 'replace-callback-ready'
            stop_file = temp / 'replace-callback-stop'
            if ready_file.exists():
                ready_file.unlink()
            if stop_file.exists():
                stop_file.unlink()

            proc = subprocess.Popen(
                [sys.executable, '-B',
                 str(PROJECT_DIR / 'protected_replace_driver.py'),
                 str(control), 'disk-a', str(repl_wait),
                 str(ready_file), str(stop_file)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                self.assertTrue(wait_for_file(ready_file),
                                'replace driver never reached before_switch')

                # An independent object while the callback is waiting still
                # serves the full delivery and the old retirement verdict
                # from the old disk combination.
                independent = ProtectedArchive(control)
                indie_records, indie_page = paginate_all(independent)
                self.assertEqual(indie_records, expected)
                self.assertEqual(indie_page['reason'], 'eof')
                self.assertEqual(
                    independent.retirement_check(),
                    {'ready': False,
                     'blocked_if_lost': ['disk-b', 'disk-c']})
                self.assertEqual(
                    independent._load_archive()['domains']['disk-a']['path'],
                    str(disks['disk-a']))

                # Let the maintenance process exit at the callback point.
                stop_file.write_text('exit now', encoding='utf-8')
                try:
                    returncode = proc.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise AssertionError('replace driver did not exit at callback')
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

            # Reopen: the previous registration is still in force and the
            # archive is fully readable / still refuses retirement.
            reopened = ProtectedArchive(control)
            self.assertEqual(
                reopened._load_archive()['domains']['disk-a']['path'],
                str(disks['disk-a']))
            after_exit, after_exit_page = paginate_all(reopened)
            self.assertEqual(after_exit, expected)
            self.assertEqual(after_exit_page['reason'], 'eof')
            self.assertEqual(
                reopened.retirement_check(),
                {'ready': False, 'blocked_if_lost': ['disk-b', 'disk-c']})

            # Retry the takeover with a brand-new empty directory, in-process.
            repl_retry = temp / 'disk-a-replacement-retry'
            repl_retry.mkdir()
            self.assertIsNone(
                ProtectedArchive(control).replace_domain('disk-a', repl_retry))
            switched = ProtectedArchive(control)
            self.assertEqual(
                switched._load_archive()['domains']['disk-a']['path'],
                str(repl_retry))
            self.assertEqual(switched.retirement_check(),
                             {'ready': True, 'blocked_if_lost': []})
            switched_records, _ = paginate_all(switched)
            self.assertEqual(switched_records, expected)

            # --- lose disk-b: new disk-a + disk-c still deliver all -------
            shutil.move(str(disks['disk-b']), str(temp / 'disk-b-offline'))
            after_b = ProtectedArchive(control)
            b_records, b_page = paginate_all(after_b)
            self.assertEqual(b_records, expected)
            self.assertEqual(b_page['reason'], 'eof')
            self.assertEqual(
                after_b.retirement_check(),
                {'ready': False, 'blocked_if_lost': ['disk-a', 'disk-c']})

            # --- equal-length corruption of the remaining live disk-c -----
            c_body = disks['disk-c'] / 'body.bin'
            c_good = c_body.read_bytes()
            self.assertGreater(len(c_good), 0)
            c_body.write_bytes(b'\x00' * len(c_good))

            damaged = ProtectedArchive(control)
            prefix, stop_page = paginate_all(damaged)
            manifest = damaged._load_archive()
            barrier_index = next(
                i for i, rec in enumerate(manifest['records'])
                if rec['stream_off'] + rec['len']
                > manifest['quarters'][3]['start'])
            barrier = manifest['records'][barrier_index]

            # Only the verifiable contiguous prefix is delivered; the page
            # stops at the unrecoverable record's original start.
            self.assertEqual(stop_page['reason'], 'archive_unavailable')
            self.assertEqual(stop_page['next_offset'], barrier['start'])
            self.assertEqual(prefix, expected[:barrier_index])
            self.assertGreater(barrier_index, 0)

            direct = damaged.read_page(barrier['start'], 1, 64, PAGE)
            self.assertEqual(direct['reason'], 'archive_unavailable')
            self.assertEqual(direct['records'], [])
            self.assertEqual(direct['next_offset'], barrier['start'])

            # A single full-quota page from offset 0 delivers exactly the
            # same contiguous prefix and stops at the barrier.
            cursor_page = damaged.read_page(0, 1, 64, PAGE)
            self.assertEqual(cursor_page['reason'], 'archive_unavailable')
            self.assertEqual(cursor_page['next_offset'], barrier['start'])
            self.assertEqual(cursor_page['records'], expected[:barrier_index])

            # Policy is still decided before material reading at the old
            # revision-1 cross offset.
            policy = damaged.read_page(layout['cross_start'], 2, 64, PAGE)
            self.assertEqual(policy['reason'], 'policy_blocked')

            # Restoring disk-c's bytes makes the a+c pair deliver the whole
            # archive again (the corruption was the only bad material);
            # disk-b is still offline, so retirement still refuses because
            # neither remaining disk may be lost next.
            c_body.write_bytes(c_good)
            restored, restored_page = paginate_all(ProtectedArchive(control))
            self.assertEqual(restored, expected)
            self.assertEqual(restored_page['reason'], 'eof')
            self.assertEqual(
                ProtectedArchive(control).retirement_check(),
                {'ready': False, 'blocked_if_lost': ['disk-a', 'disk-c']})

            # Bringing disk-b's directory back restores full redundancy.
            shutil.move(str(temp / 'disk-b-offline'), str(disks['disk-b']))
            self.assertEqual(ProtectedArchive(control).retirement_check(),
                             {'ready': True, 'blocked_if_lost': []})


# ---------------------------------------------------------------------------
# replacement details and material failure fallback
# ---------------------------------------------------------------------------

class ReplaceDomainTests(unittest.TestCase):

    def test_callback_cancel_then_retry_with_another_empty_dir(self):
        with TemporaryDirectory() as td:
            temp = Path(td)
            export_root, _ = build_simple_final_export(temp, batches=3)
            expected = read_all_source_records(export_root)
            control, disks, archive = seal_archive(temp, export_root)

            b_before = (disks['disk-b'] / 'body.bin').read_bytes()
            c_before = (disks['disk-c'] / 'body.bin').read_bytes()

            repl1 = temp / 'repl-cancel'
            repl1.mkdir()
            calls = []

            def cancel():
                calls.append(1)
                raise RuntimeError('maintenance cancelled')

            with self.assertRaises(RuntimeError) as caught:
                archive.replace_domain('disk-a', repl1, before_switch=cancel)
            self.assertEqual(str(caught.exception), 'maintenance cancelled')
            self.assertEqual(len(calls), 1)

            # Old registration and the other two disks are untouched.
            self.assertEqual(
                archive._load_archive()['domains']['disk-a']['path'],
                str(disks['disk-a']))
            self.assertEqual((disks['disk-b'] / 'body.bin').read_bytes(), b_before)
            self.assertEqual((disks['disk-c'] / 'body.bin').read_bytes(), c_before)
            self.assertEqual(archive.retirement_check(),
                             {'ready': True, 'blocked_if_lost': []})
            self.assertEqual(paginate_all(archive)[0], expected)

            # Retry with a fresh empty directory and a normal callback.
            repl2 = temp / 'repl-ok'
            repl2.mkdir()
            callback_calls = []
            self.assertIsNone(archive.replace_domain(
                'disk-a', repl2,
                before_switch=lambda: callback_calls.append('switched-soon')))
            self.assertEqual(callback_calls, ['switched-soon'])
            self.assertEqual(
                archive._load_archive()['domains']['disk-a']['path'], str(repl2))

            # The new disk is genuinely used: move the old directory away.
            shutil.move(str(disks['disk-a']), str(temp / 'old-disk-a-gone'))
            reader = ProtectedArchive(control)
            self.assertEqual(paginate_all(reader)[0], expected)
            self.assertEqual(reader.retirement_check(),
                             {'ready': True, 'blocked_if_lost': []})
            # Other disks' contents were preserved.
            self.assertEqual((disks['disk-b'] / 'body.bin').read_bytes(), b_before)
            self.assertEqual((disks['disk-c'] / 'body.bin').read_bytes(), c_before)

    def test_preparation_io_error_keeps_registration_and_allows_retry(self):
        with TemporaryDirectory() as td:
            temp = Path(td)
            export_root, _ = build_simple_final_export(temp)
            expected = read_all_source_records(export_root)
            control, disks, archive = seal_archive(temp, export_root)

            repl1 = temp / 'repl-io-fail'
            repl1.mkdir()
            with mock.patch.object(ProtectedArchive, '_read_body_segment',
                                   side_effect=OSError('rebuild disk transport down')):
                with self.assertRaises(OSError) as caught:
                    archive.replace_domain('disk-a', repl1)
            self.assertEqual(str(caught.exception), 'rebuild disk transport down')

            self.assertEqual(
                archive._load_archive()['domains']['disk-a']['path'],
                str(disks['disk-a']))
            self.assertEqual(archive.retirement_check(),
                             {'ready': True, 'blocked_if_lost': []})

            repl2 = temp / 'repl-retry-ok'
            repl2.mkdir()
            self.assertIsNone(archive.replace_domain('disk-a', repl2))
            self.assertEqual(ProtectedArchive(control).retirement_check(),
                             {'ready': True, 'blocked_if_lost': []})
            self.assertEqual(paginate_all(ProtectedArchive(control))[0], expected)

    def test_replace_validation(self):
        with TemporaryDirectory() as td:
            temp = Path(td)
            export_root, _ = build_simple_final_export(temp)
            control, disks, archive = seal_archive(temp, export_root)

            repl = temp / 'repl'
            repl.mkdir()
            with self.assertRaises(ValueError):
                archive.replace_domain('unknown', repl)
            with self.assertRaises(ValueError):
                archive.replace_domain(123, repl)
            with self.assertRaises(ValueError):
                archive.replace_domain('disk-a', os.path.relpath(repl, temp))
            missing = temp / 'repl-missing'
            with self.assertRaises(ValueError):
                archive.replace_domain('disk-a', missing)
            nonempty = temp / 'repl-nonempty'
            nonempty.mkdir()
            (nonempty / 'x').write_bytes(b'1')
            with self.assertRaises(ValueError):
                archive.replace_domain('disk-a', nonempty)
            with self.assertRaises(ValueError):
                archive.replace_domain('disk-a', repl, before_switch=42)

            # An empty directory nested inside a registered disk is not
            # independent.
            nested = disks['disk-b'] / 'takeover'
            nested.mkdir()
            with self.assertRaises(ValueError):
                archive.replace_domain('disk-a', nested)

            unsealed = ProtectedArchive(temp / 'never-sealed')
            fresh_repl = temp / 'fresh-repl'
            fresh_repl.mkdir()
            with self.assertRaises(ValueError):
                unsealed.replace_domain('disk-a', fresh_repl)

    def test_corruption_and_truncation_fall_back_to_other_copies(self):
        with TemporaryDirectory() as td:
            temp = Path(td)
            export_root, _ = build_simple_final_export(
                temp, records=[b'fallback record number %03d\n' % i
                                for i in range(30)], vocab=[b'record'])
            expected = read_all_source_records(export_root)
            control, disks, archive = seal_archive(temp, export_root)

            # Equal-length corruption of one disk is caught per record and
            # the duplicated quarter copies on the other disks restore all.
            c_body = disks['disk-c'] / 'body.bin'
            good_c = c_body.read_bytes()
            c_body.write_bytes(b'\xab' * len(good_c))
            records, page = paginate_all(ProtectedArchive(control))
            self.assertEqual(records, expected)
            self.assertEqual(page['reason'], 'eof')

            # Truncation of another disk's body is treated as unavailable
            # material; short reads fall back to the holder copies.
            c_body.write_bytes(good_c)
            a_body = disks['disk-a'] / 'body.bin'
            a_bytes = a_body.read_bytes()
            a_body.write_bytes(a_bytes[:max(0, len(a_bytes) - 1234)])
            records2, page2 = paginate_all(ProtectedArchive(control))
            self.assertEqual(records2, expected)
            self.assertEqual(page2['reason'], 'eof')

            # A disk file that disappears entirely is equivalent to offline.
            a_body.unlink()
            records3, page3 = paginate_all(ProtectedArchive(control))
            self.assertEqual(records3, expected)
            self.assertEqual(page3['reason'], 'eof')

            # Retirement still passes while any pair covers the archive;
            # with disk-a material gone, losing b or c is fatal.
            verdict = ProtectedArchive(control).retirement_check()
            self.assertEqual(verdict['ready'], False)
            self.assertEqual(verdict['blocked_if_lost'], ['disk-b', 'disk-c'])


class ProtectedExampleScriptTests(unittest.TestCase):

    def test_protected_archive_example_script_runs(self):
        proc = subprocess.run(
            [sys.executable, '-B',
             str(PROJECT_DIR / 'protected_archive_example.py')],
            capture_output=True, text=True, timeout=90,
        )
        self.assertEqual(proc.returncode, 0, msg='stderr: %s' % proc.stderr)
        for fragment in (
            'seal result: None',
            'fault read: records= 34 exact_match= True stop= eof',
            'high revision at old cross offset: policy_blocked',
            "['disk-b', 'disk-c']",
            'cancelled takeover preserved error: maintenance cancelled',
            'retirement after takeover: {\'ready\': True, \'blocked_if_lost\': []}',
            'corrupt disk page stop: archive_unavailable',
            'protected archive example: OK',
        ):
            self.assertIn(fragment, proc.stdout,
                          msg='missing %r in:\n%s' % (fragment, proc.stdout))


if __name__ == '__main__':
    unittest.main(verbosity=2)
