"""End-to-end and edge-case tests for RollingExport.

Run with the existing fast suite:

    python3 -B -m unittest -v
"""
import gc
import io
import os
import subprocess
import sys
import threading
import tracemalloc
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from redacted_export import MARKER, Redactor, RollingExport
from rolling_scenario import (
    BIG_RECORD_COUNT,
    SMALL_BIG_COUNT,
    CrashSource,
    make_layout,
    setup_export,
)

PROJECT_DIR = Path(__file__).resolve().parent


def run_advance(root, data, end=None, final=False, chunk_size=65536, vocab=None,
                rotate_vocab=None, rotate_at=None):
    """Small helper: initialize (optional vocab), optionally rotate, advance."""
    export = RollingExport(root)
    export.initialize([] if vocab is None else vocab)
    if rotate_vocab is not None:
        export.rotate(rotate_vocab)
    if isinstance(data, (bytes, bytearray)):
        source = io.BytesIO(bytes(data))
        if end is None:
            end = len(data)
    else:
        source = data
        if end is None:
            raise ValueError('end required for non-bytes source')
    state = export.advance(source, end, final=final, chunk_size=chunk_size)
    return export, state


class HeadlineSyntheticChainTests(unittest.TestCase):
    """The exact delivery chain described in the task."""

    def test_chain_crash_retry_cross_cut_pages_memory_peak_and_final(self):
        with TemporaryDirectory() as temp:
            temp = Path(temp)
            root = temp / 'export'
            source_path = temp / 'source.log'
            layout = setup_export(root, source_path, big_count=BIG_RECORD_COUNT)

            # Scenario preconditions: raw batch < 1 MiB, redacted body > 4 MiB.
            self.assertLess(layout['retry_raw_bytes'], 1024 * 1024)
            self.assertGreater(layout['retry_redacted_bytes'], 4 * 1024 * 1024)
            self.assertLessEqual(layout['retry_record_count'], 128)

            export = RollingExport(root)

            # The next batch fails with a real source OSError after the bounded
            # read has already delivered the complete cross record bytes.
            with open(source_path, 'rb') as raw:
                crashing = CrashSource(raw, trigger=len(layout['rcross']), mode='raise')
                with self.assertRaises(OSError) as caught:
                    export.advance(crashing, layout['e2'])
            self.assertEqual(str(caught.exception), 'synthetic transport stopped')

            # The failed attempt published nothing: previous commit + cut remain.
            self.assertEqual(export.state(), {
                'observed_end': layout['cut'],
                'committed_offset': layout['cross_start'],
                'cut': layout['cut'],
                'final': False,
            })

            reader = RollingExport(root)  # independent reopen
            page = reader.read_page(0, 1, 64, 256 * 1024)
            self.assertEqual(page['reason'], 'awaiting_input')
            self.assertEqual(page['next_offset'], layout['cross_start'])
            self.assertEqual([r['data'] for r in page['records']],
                             [layout['expected_r1'], layout['expected_r2']])
            self.assertTrue(all(r['approved_revision'] == 1 for r in page['records']))

            # The cross-record offset is the current committed boundary here.
            boundary = reader.read_page(layout['cross_start'], 1, 64, 256 * 1024)
            self.assertEqual(boundary['records'], [])
            self.assertEqual(boundary['reason'], 'awaiting_input')
            self.assertEqual(boundary['next_offset'], layout['cross_start'])

            # Successful retry, with a tight Python allocation-peak meter.
            tracemalloc.start()
            gc.collect()
            try:
                with open(source_path, 'rb') as source:
                    committed = export.advance(source, layout['e2'], chunk_size=65536)
                _, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            self.assertEqual(committed['committed_offset'], layout['e2'])
            self.assertLessEqual(
                peak, 4 * 1024 * 1024,
                msg='advance Python allocation peak too high: %d bytes' % peak,
            )

            reader = RollingExport(root)  # reopen after the successful commit

            # Cross-cut record under revision 1: hybrid redaction, rev 1.
            cross_page = reader.read_page(
                layout['cross_start'], 1, 1, 256 * 1024)
            self.assertEqual(cross_page['reason'], 'record_limit')
            self.assertEqual(cross_page['next_offset'], layout['r3_start'])
            self.assertEqual(len(cross_page['records']), 1)
            cross = cross_page['records'][0]
            self.assertEqual(cross['start'], layout['cross_start'])
            self.assertEqual(cross['end'], layout['r3_start'])
            self.assertEqual(cross['data'], layout['expected_cross'])
            self.assertEqual(cross['approved_revision'], 1)

            # Same cross-cut offset requested with min_revision=2 stops before it.
            blocked = reader.read_page(layout['cross_start'], 2, 64, 256 * 1024)
            self.assertEqual(blocked['reason'], 'policy_blocked')
            self.assertEqual(blocked['records'], [])
            self.assertEqual(blocked['next_offset'], layout['cross_start'])

            # The next record boundary serves the new-vocabulary record as rev 2.
            r3_page = reader.read_page(layout['r3_start'], 2, 1, 256 * 1024)
            self.assertEqual(r3_page['reason'], 'record_limit')
            r3 = r3_page['records'][0]
            self.assertEqual(r3['start'], layout['r3_start'])
            self.assertEqual(r3['data'], layout['expected_r3'])
            self.assertEqual(r3['approved_revision'], 2)

            # Small byte quota: a record that does not fit leaves the cursor fixed.
            tiny = reader.read_page(layout['cross_start'], 1, 64, 10)
            self.assertEqual(tiny['reason'], 'byte_limit')
            self.assertEqual(tiny['records'], [])
            self.assertEqual(tiny['next_offset'], layout['cross_start'])

            # Budget exactly covering the cross record delivers it and stops at r3.
            exact = reader.read_page(
                layout['cross_start'], 1, 64, len(layout['expected_cross']))
            self.assertEqual(exact['reason'], 'byte_limit')
            self.assertEqual([r['start'] for r in exact['records']],
                             [layout['cross_start']])
            self.assertEqual(exact['next_offset'], layout['r3_start'])

            # The final high-frequency record is complete and readable.
            last = reader.read_page(
                layout['last_big_start'], 2, 1, 256 * 1024)
            self.assertEqual(last['reason'], 'awaiting_input')
            self.assertEqual(last['next_offset'], layout['e2'])
            self.assertEqual(last['records'][0]['data'], layout['expected_big'])
            self.assertEqual(len(last['records'][0]['data']), 40001)
            self.assertEqual(last['records'][0]['approved_revision'], 2)

            # Full pagination: every record exactly once, revisions as specified.
            seen = []
            cursor = 0
            while True:
                page = reader.read_page(cursor, 1, 64, 256 * 1024)
                seen.extend(page['records'])
                cursor = page['next_offset']
                if page['reason'] in ('eof', 'awaiting_input'):
                    break
            expected_total = 2 + 2 + layout['big_count']
            self.assertEqual(len(seen), expected_total)
            starts = [record['start'] for record in seen]
            self.assertEqual(len(set(starts)), len(starts))
            self.assertEqual(starts[0], 0)
            self.assertEqual(cursor, layout['e2'])
            self.assertEqual(seen[2]['data'], layout['expected_cross'])
            self.assertEqual(
                sum(r['approved_revision'] == 1 for r in seen), 3)
            self.assertEqual(
                sum(r['approved_revision'] == 2 for r in seen),
                1 + layout['big_count'])
            # The cross record exists exactly once.
            self.assertEqual(
                sum(r['start'] == layout['cross_start'] for r in seen), 1)

            # Explicit finish at the same bound, then eof and final-lock retry.
            with open(source_path, 'rb') as source:
                final_state = export.advance(source, layout['e2'], final=True)
            self.assertTrue(final_state['final'])
            self.assertEqual(final_state['observed_end'], layout['e2'])
            self.assertEqual(final_state['committed_offset'], layout['e2'])

            final_reader = RollingExport(root)
            self.assertEqual(
                final_reader.read_page(layout['last_big_start'], 2, 1,
                                       256 * 1024)['reason'],
                'eof')
            with open(source_path, 'rb') as source:
                retry_final = export.advance(source, layout['e2'], final=True)
            self.assertEqual(retry_final, final_state)
            with self.assertRaises(ValueError):
                export.advance(io.BytesIO(b''), layout['e2'], final=False)
            with self.assertRaises(ValueError):
                export.rotate([b'anything'])


class ProcessExitCrashTests(unittest.TestCase):
    """A real writer process killed by os._exit before the commit point."""

    def test_hard_exit_reopen_and_retry_delivers_batch_once(self):
        with TemporaryDirectory() as temp:
            temp = Path(temp)
            root = temp / 'export'
            source_path = temp / 'source.log'
            layout = setup_export(root, source_path, big_count=SMALL_BIG_COUNT)

            driver = PROJECT_DIR / 'rolling_crash_driver.py'
            proc = subprocess.run(
                [sys.executable, '-B', str(driver), str(root),
                 str(source_path), str(layout['e2']),
                 str(len(layout['rcross']))],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(proc.returncode, 42,
                             msg='driver stderr: %s' % proc.stderr)

            # Independent reader after process exit sees only the old commit.
            reader = RollingExport(root)
            self.assertEqual(reader.state(), {
                'observed_end': layout['cut'],
                'committed_offset': layout['cross_start'],
                'cut': layout['cut'],
                'final': False,
            })
            page = reader.read_page(0, 1, 64, 256 * 1024)
            self.assertEqual(len(page['records']), 2)
            self.assertEqual(page['records'][0]['data'], layout['expected_r1'])
            self.assertEqual(page['records'][1]['data'], layout['expected_r2'])

            # Reopen as a new writer and retry from the committed offset.
            writer = RollingExport(root)
            with open(source_path, 'rb') as source:
                state = writer.advance(source, layout['e2'])
            self.assertEqual(state['committed_offset'], layout['e2'])

            # A repeated same-bound non-final call is an idempotent no-op.
            with open(source_path, 'rb') as source:
                writer.advance(source, layout['e2'])

            reader = RollingExport(root)
            page = reader.read_page(0, 1, 64, 256 * 1024)
            self.assertEqual(page['reason'], 'awaiting_input')
            self.assertEqual(len(page['records']),
                             2 + 2 + SMALL_BIG_COUNT)
            cross_records = [r for r in page['records']
                             if r['start'] == layout['cross_start']]
            self.assertEqual(len(cross_records), 1)
            self.assertEqual(cross_records[0]['data'], layout['expected_cross'])


class BlockedWriterConcurrentReaderTests(unittest.TestCase):
    """Readers see the previous commit while a writer is still inside a read."""

    def test_reader_reads_previous_commit_while_writer_blocked(self):
        with TemporaryDirectory() as temp:
            temp = Path(temp)
            root = temp / 'export'
            source_path = temp / 'source.log'
            layout = setup_export(root, source_path, big_count=2)
            writer = RollingExport(root)

            hold = threading.Event()
            reached = threading.Event()
            outcome = {}

            with open(source_path, 'rb') as raw:
                source = CrashSource(
                    raw, trigger=len(layout['rcross']), mode='hold',
                    hold_event=hold, reached_event=reached)

                def run_advance():
                    try:
                        outcome['state'] = writer.advance(source, layout['e2'])
                    except BaseException as error:  # noqa: BLE001
                        outcome['error'] = error

                thread = threading.Thread(target=run_advance)
                thread.start()
                self.assertTrue(reached.wait(15), 'writer never reached source read')

                reader = RollingExport(root)
                self.assertEqual(reader.state()['committed_offset'],
                                 layout['cross_start'])
                self.assertEqual(reader.state()['cut'], layout['cut'])
                page = reader.read_page(0, 1, 64, 256 * 1024)
                self.assertEqual(len(page['records']), 2)

                hold.set()
                thread.join(15)
                self.assertFalse(thread.is_alive())

            self.assertIsInstance(outcome.get('error'), OSError)
            self.assertEqual(str(outcome['error']), 'synthetic transport stopped')

            with open(source_path, 'rb') as src:
                state = writer.advance(src, layout['e2'])
            self.assertEqual(state['committed_offset'], layout['e2'])
            reader = RollingExport(root)
            page = reader.read_page(layout['cross_start'], 1, 1, 256 * 1024)
            self.assertEqual(page['records'][0]['data'], layout['expected_cross'])


class ReadPageStopReasonTests(unittest.TestCase):
    def test_eof_awaiting_and_cursor_at_boundary(self):
        with TemporaryDirectory() as temp:
            root = Path(temp) / 'exp'
            data = b'aaa\nbbb\nccc\n'
            export, _ = run_advance(root, data, vocab=[])
            reader = RollingExport(root)

            page = reader.read_page(0, 1, 64, 256 * 1024)
            self.assertEqual(page['reason'], 'awaiting_input')
            self.assertEqual([r['data'] for r in page['records']],
                             [b'aaa\n', b'bbb\n', b'ccc\n'])
            self.assertEqual(page['next_offset'], len(data))

            at_boundary = reader.read_page(len(data), 1, 64, 256 * 1024)
            self.assertEqual(at_boundary, {
                'records': [], 'next_offset': len(data),
                'reason': 'awaiting_input'})

            # Explicit final at the same boundary flips the reason to eof.
            export.advance(io.BytesIO(data), len(data), final=True)
            eof = reader.read_page(0, 1, 64, 256 * 1024)
            self.assertEqual(eof['reason'], 'eof')
            self.assertEqual(eof['next_offset'], len(data))
            self.assertEqual(
                reader.read_page(len(data), 1, 64, 256 * 1024)['reason'], 'eof')

    def test_record_limit_precedence_and_cursor(self):
        with TemporaryDirectory() as temp:
            root = Path(temp) / 'exp'
            run_advance(root, b'aaa\nbbb\nccc\n', vocab=[])
            reader = RollingExport(root)
            page = reader.read_page(0, 1, max_records=2, max_bytes=256 * 1024)
            self.assertEqual(page['reason'], 'record_limit')
            self.assertEqual([r['start'] for r in page['records']], [0, 4])
            self.assertEqual(page['next_offset'], 8)  # start of 'ccc\n'

            # Quota exactly exhausted on the last record -> boundary reason.
            last = reader.read_page(0, 1, 3, 256 * 1024)
            self.assertEqual(last['reason'], 'awaiting_input')
            self.assertEqual(len(last['records']), 3)

    def test_policy_blocked(self):
        with TemporaryDirectory() as temp:
            root = Path(temp) / 'exp'
            data = b'old record\nnew record\n'
            export = RollingExport(root)
            export.initialize([b'old'])
            export.advance(io.BytesIO(data), 11)
            export.rotate([b'new'])
            export.advance(io.BytesIO(data), len(data))
            reader = RollingExport(root)

            blocked = reader.read_page(0, 2, 64, 256 * 1024)
            self.assertEqual(blocked['reason'], 'policy_blocked')
            self.assertEqual(blocked['records'], [])
            self.assertEqual(blocked['next_offset'], 0)

            allowed = reader.read_page(11, 2, 64, 256 * 1024)
            self.assertEqual(allowed['reason'], 'awaiting_input')
            self.assertEqual(allowed['records'][0]['approved_revision'], 2)
            self.assertEqual(allowed['records'][0]['data'], MARKER + b' record\n')

            rev1 = reader.read_page(0, 1, 64, 256 * 1024)
            self.assertEqual(rev1['records'][0]['approved_revision'], 1)
            self.assertEqual(rev1['records'][0]['data'], MARKER + b' record\n')

    def test_byte_limit_keeps_cursor(self):
        with TemporaryDirectory() as temp:
            root = Path(temp) / 'exp'
            run_advance(root, b'abcdefgh\n', vocab=[])
            reader = RollingExport(root)
            blocked = reader.read_page(0, 1, 64, max_bytes=5)
            self.assertEqual(blocked['reason'], 'byte_limit')
            self.assertEqual(blocked['records'], [])
            self.assertEqual(blocked['next_offset'], 0)
            ok = reader.read_page(0, 1, 64, max_bytes=9)
            self.assertEqual(len(ok['records']), 1)
            self.assertEqual(ok['reason'], 'awaiting_input')

    def test_invalid_offsets_and_parameters(self):
        with TemporaryDirectory() as temp:
            root = Path(temp) / 'exp'
            run_advance(root, b'aaa\nbbb\n', vocab=[])
            reader = RollingExport(root)
            for bad_offset in (1, 2, 3, 5, 9, -1):
                with self.subTest(offset=bad_offset):
                    with self.assertRaises(ValueError):
                        reader.read_page(bad_offset, 1, 64, 256 * 1024)
            # The committed boundary itself is a legal offset.
            boundary = reader.read_page(8, 1, 64, 256 * 1024)
            self.assertEqual(boundary['reason'], 'awaiting_input')
            self.assertEqual(boundary['next_offset'], 8)
            with self.assertRaises(ValueError):
                reader.read_page(0, 0, 64, 256 * 1024)
            with self.assertRaises(ValueError):
                reader.read_page(0, 3, 64, 256 * 1024)
            with self.assertRaises(ValueError):
                reader.read_page(0, True, 64, 256 * 1024)
            with self.assertRaises(ValueError):
                reader.read_page(0, 1, 0, 256 * 1024)
            with self.assertRaises(ValueError):
                reader.read_page(0, 1, 65, 256 * 1024)
            with self.assertRaises(ValueError):
                reader.read_page(0, 1, 1.0, 256 * 1024)
            with self.assertRaises(ValueError):
                reader.read_page(0, 1, 64, 0)
            with self.assertRaises(ValueError):
                reader.read_page(0, 1, 64, 256 * 1024 + 1)
            with self.assertRaises(ValueError):
                reader.read_page(0, 1, 64, 1.5)


class ValidationAndLimitsTests(unittest.TestCase):
    def test_initialize_conflicts_and_empty_directory(self):
        with TemporaryDirectory() as temp:
            temp = Path(temp)
            occupied = temp / 'occupied'
            occupied.mkdir()
            (occupied / 'stray.txt').write_bytes(b'x')
            with self.assertRaises(ValueError):
                RollingExport(occupied).initialize([])

            root = temp / 'fresh'
            export = RollingExport(root)
            self.assertEqual(export.initialize([]), {
                'observed_end': 0, 'committed_offset': 0,
                'cut': None, 'final': False})
            with self.assertRaises(ValueError):
                export.initialize([])
            self.assertEqual(RollingExport(root).state()['committed_offset'], 0)

    def test_literal_limits_and_no_lf(self):
        with TemporaryDirectory() as temp:
            root = Path(temp) / 'exp'
            export = RollingExport(root)
            with self.assertRaises(ValueError):
                export.initialize([b'a'] * 257)
            with self.assertRaises(ValueError):
                export.initialize([b''])
            with self.assertRaises(ValueError):
                export.initialize([b'x' * 257])
            with self.assertRaises(ValueError):
                export.initialize(['not-bytes'])
            with self.assertRaises(ValueError):
                export.initialize([b'has\nlf'])
            # Boundary values accepted: 256 tokens (duplicates allowed) each
            # up to 256 bytes.
            boundary_root = Path(temp) / 'boundary'
            boundary = RollingExport(boundary_root)
            boundary.initialize([b'a' * 256] * 256)
            self.assertEqual(boundary.state()['cut'], None)

            # rotate applies the same rules and rejects LF tokens.
            with self.assertRaises(ValueError):
                boundary.rotate([b'ok', b'bad\n'])
            boundary.rotate([b'ok'])
            with self.assertRaises(ValueError):
                boundary.rotate([b'again'])

    def test_advance_parameter_validation(self):
        with TemporaryDirectory() as temp:
            root = Path(temp) / 'exp'
            export = RollingExport(root)
            export.initialize([])
            for bad_chunk in (0, -1, 1024 * 1024 + 1, 1.0, True, '64'):
                with self.subTest(chunk_size=bad_chunk):
                    with self.assertRaises(ValueError):
                        export.advance(io.BytesIO(b''), 0, chunk_size=bad_chunk)
            for bad_end in (-1, 1.0, '3', True, None):
                with self.subTest(end=bad_end):
                    with self.assertRaises(ValueError):
                        export.advance(io.BytesIO(b''), bad_end)
            with self.assertRaises(ValueError):
                export.advance(io.BytesIO(b''), 0, final=1)

    def test_end_must_be_monotonic_and_observed_cap(self):
        with TemporaryDirectory() as temp:
            root = Path(temp) / 'exp'
            export = RollingExport(root)
            export.initialize([])
            export.advance(io.BytesIO(b'abc\n'), 4)
            with self.assertRaises(ValueError):
                export.advance(io.BytesIO(b'abc\n'), 3)
            with self.assertRaises(ValueError):
                export.advance(None, 256 * 1024 * 1024 + 1)
            # Exactly the export observation cap is allowed at validation level
            # (the source is empty here, so the zero-length... no: end-C huge
            # would hit the per-call 1 MiB cap first; use a fresh export).
            fresh = RollingExport(Path(temp) / 'fresh')
            fresh.initialize([])
            with self.assertRaises(ValueError):
                fresh.advance(io.BytesIO(b''), 1024 * 1024 + 1)

    def test_per_call_record_cap_is_atomic(self):
        with TemporaryDirectory() as temp:
            root = Path(temp) / 'exp'
            export = RollingExport(root)
            export.initialize([])
            records = b'a\n' * 129
            with self.assertRaises(ValueError):
                export.advance(io.BytesIO(records), len(records))
            self.assertEqual(export.state()['committed_offset'], 0)
            self.assertEqual(export.state()['observed_end'], 0)

            ok = b'a\n' * 128
            state = export.advance(io.BytesIO(ok), len(ok))
            self.assertEqual(state['committed_offset'], len(ok))
            reader = RollingExport(root)
            page = reader.read_page(0, 1, 64, 256 * 1024)
            # 128 records cannot fit one page quota of 64; paginate fully.
            count = 0
            cursor = 0
            while True:
                page = reader.read_page(cursor, 1, 64, 256 * 1024)
                count += len(page['records'])
                cursor = page['next_offset']
                if page['reason'] in ('eof', 'awaiting_input'):
                    break
            self.assertEqual(count, 128)

    def test_record_size_boundary(self):
        with TemporaryDirectory() as temp:
            root = Path(temp) / 'exp'
            export = RollingExport(root)
            export.initialize([])
            too_long = b'x' * 8192 + b'\n'          # 8193 bytes including LF
            with self.assertRaises(ValueError):
                export.advance(io.BytesIO(too_long), len(too_long))
            self.assertEqual(export.state()['committed_offset'], 0)

            exactly = b'x' * 8191 + b'\n'            # 8192 bytes including LF
            state = export.advance(io.BytesIO(exactly), len(exactly))
            self.assertEqual(state['committed_offset'], 8192)
            page = RollingExport(root).read_page(0, 1, 1, 256 * 1024)
            self.assertEqual(len(page['records'][0]['data']), 8192)

    def test_truncated_input_and_preserved_io_error(self):
        with TemporaryDirectory() as temp:
            root = Path(temp) / 'exp'
            export = RollingExport(root)
            export.initialize([])
            # Source claims 10 bytes but only 5 exist: short read is accepted
            # once, then EOF before the confirmed bound -> truncation failure.
            with self.assertRaises(ValueError):
                export.advance(io.BytesIO(b'12345'), 10)
            self.assertEqual(export.state()['committed_offset'], 0)

            class Boom(io.BytesIO):
                def read(self, size=-1):
                    raise OSError('disk gone')

            with self.assertRaises(OSError) as caught:
                export.advance(Boom(b'abc'), 3)
            self.assertEqual(str(caught.exception), 'disk gone')

    def test_same_bound_nonfinal_retry_and_final_flip(self):
        with TemporaryDirectory() as temp:
            root = Path(temp) / 'exp'
            data = b'old\npartial-tail'
            export = RollingExport(root)
            export.initialize([])
            first = export.advance(io.BytesIO(data), len(data), final=False)
            self.assertEqual(first['committed_offset'], 4)   # 'old\n' only
            self.assertEqual(first['observed_end'], len(data))
            self.assertFalse(first['final'])

            # Retrying the same non-final bound re-reads the tail and commits
            # nothing new (the tail still has no LF).
            retry = export.advance(io.BytesIO(data), len(data), final=False)
            self.assertEqual(retry, first)

            # Same bound may turn the open export into a final one: the tail
            # non-empty record is delivered without LF.
            finished = export.advance(io.BytesIO(data), len(data), final=True)
            self.assertTrue(finished['final'])
            self.assertEqual(finished['committed_offset'], len(data))

            reader = RollingExport(root)
            page = reader.read_page(0, 1, 64, 256 * 1024)
            self.assertEqual([r['data'] for r in page['records']],
                             [b'old\n', b'partial-tail'])
            self.assertEqual(page['reason'], 'eof')

            # Only the original final request may be retried afterwards.
            self.assertEqual(
                export.advance(io.BytesIO(data), len(data), final=True), finished)
            with self.assertRaises(ValueError):
                export.advance(io.BytesIO(data), len(data), final=False)
            with self.assertRaises(ValueError):
                export.advance(io.BytesIO(data + b'x'), len(data) + 1, final=True)
            with self.assertRaises(ValueError):
                export.rotate([b'x'])

    def test_empty_vocab_preserves_arbitrary_binary(self):
        with TemporaryDirectory() as temp:
            root = Path(temp) / 'exp'
            data = b'\x00\x01\xff\n\xfe\n'
            run_advance(root, data, vocab=[])
            page = RollingExport(root).read_page(0, 1, 64, 256 * 1024)
            self.assertEqual(
                [r['data'] for r in page['records']],
                [b'\x00\x01\xff\n', b'\xfe\n'])

    def test_state_returns_independent_fresh_dict(self):
        with TemporaryDirectory() as temp:
            root = Path(temp) / 'exp'
            export = RollingExport(root)
            export.initialize([b'a'])
            state = export.state()
            state['cut'] = 12345
            state['final'] = True
            fresh = export.state()
            self.assertIsNone(fresh['cut'])
            self.assertFalse(fresh['final'])


class ReadmeExampleTests(unittest.TestCase):
    def _run_script(self, name, expected):
        script = PROJECT_DIR / name
        proc = subprocess.run(
            [sys.executable, '-B', str(script)],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 0, msg='%s stderr: %s' % (name, proc.stderr))
        for fragment in expected:
            self.assertIn(fragment, proc.stdout,
                          msg='%s missing %r in:\n%s' % (name, fragment, proc.stdout))

    def test_readme_minimal_example_runs(self):
        self._run_script('rolling_min_example.py', [
            'init:', 'advance:', 'rotate:', 'failed batch: transport down',
            'retry:', "cross: b'[REDACTED]=cross [REDACTED]=9\\n' rev= 1",
            'policy: policy_blocked cursor= 22',
            'bytes: byte_limit cursor= 22', 'final:', 'end page: eof',
        ])

    def test_readme_full_example_runs(self):
        self._run_script('rolling_example.py', [
            'initialize:',
            'rotate:',
            'advance failed with preserved I/O error:',
            'state after failed attempt/reopen:',
            'retry advance:',
            "policy page: policy_blocked",
            'tiny byte page: byte_limit',
            'final page stop: eof',
        ])


class ExistingRedactorCompatibilityTests(unittest.TestCase):
    """The legacy entry point and its tests must keep working unchanged."""

    def test_publish_still_counts_and_atomically_replaces(self):
        with TemporaryDirectory() as temp:
            target = Path(temp) / 'delivery.log'
            redactor = Redactor([b'ab', b'ababc', b'bc', b'zoo'])
            data = b'ababc-ab-bc-zo'
            expected = b'[REDACTED]-[REDACTED]-[REDACTED]-zo'
            self.assertEqual(redactor.publish(io.BytesIO(data), target,
                                              chunk_size=4), 3)
            self.assertEqual(target.read_bytes(), expected)


if __name__ == '__main__':
    unittest.main(verbosity=2)

