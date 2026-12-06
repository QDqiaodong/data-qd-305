"""Tests for the three-replica quorum failover entries.

Covers ``RollingExport.plan_failover`` / ``apply_failover``: quorum
confirmation across truncated or forked replicas, the observed-tail proof,
takeover publication, cross-replica material assembly, plan staleness and
binding, atomic before_commit crash/retry, read-request metering, the 2 MiB
Python allocation-peak ceiling and the disk occupancy budget.

Run with the existing suite::

    python3 -B -m unittest test_failover_export -v
"""
import gc
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import tracemalloc
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from redacted_export import MARKER, RollingExport

PROJECT_DIR = Path(__file__).resolve().parent


class Metered(io.BytesIO):
    """BytesIO recording every seek and the requested read sizes."""

    def __init__(self, data, short=None):
        super().__init__(data)
        self.seek_count = 0
        self.read_sizes = []
        self.short = short

    def seek(self, offset, whence=0):
        self.seek_count += 1
        return super().seek(offset, whence)

    def read(self, size=-1):
        self.read_sizes.append(size)
        if self.short is not None and size > self.short:
            size = self.short
        return super().read(size)


class RaisingReader(io.BytesIO):
    def read(self, size=-1):
        raise OSError('transport down')


class BadSeekReader(io.BytesIO):
    def seek(self, offset, whence=0):
        raise OSError('cannot position')


class NonBytesReader(io.BytesIO):
    def read(self, size=-1):
        return 'not bytes'


class OversizeReader(io.BytesIO):
    def read(self, size=-1):
        return b'x' * (size + 1)


def make_export(root, observed=b'ok\norder', vocab1=(b'order', b'order-id'),
                vocab2=(b'invoice',)):
    exp = RollingExport(root)
    exp.initialize(list(vocab1))
    exp.advance(io.BytesIO(observed), len(observed))
    exp.rotate(list(vocab2))
    return exp


class QuorumPrecheckTests(unittest.TestCase):
    def test_confirms_only_two_of_three_identical_records(self):
        with TemporaryDirectory() as tmp:
            exp = make_export(Path(tmp) / 'e')
            full = b'ok\norder-id=1 invoice=2\nnext\n'
            fork = b'ok\norder-id=9 invoice=2\nnext\n'
            plan = exp.plan_failover(
                {'a': io.BytesIO(full), 'b': io.BytesIO(full),
                 'c': io.BytesIO(fork)}, len(full))
            self.assertEqual(plan['reason'], 'complete')
            self.assertEqual(len(plan['records']), 2)
            self.assertIsNone(plan['tail'])
            self.assertEqual(plan['committed_offset'], len(full))
            self.assertEqual(plan['observed_end'], len(full))
            # Proofs carry lowercase hex sha256 of the raw whole records.
            first = full[3:24]
            self.assertEqual(
                plan['records'][0]['sha256'],
                hashlib.sha256(first).hexdigest())
            self.assertRegex(plan['records'][0]['sha256'], r'\A[0-9a-f]{64}\Z')

    def test_agreement_pair_may_change_per_record(self):
        with TemporaryDirectory() as tmp:
            exp = make_export(Path(tmp) / 'e')
            prefix = b'ok\norder'
            r1 = b'order-id=1 invoice=2\n'
            fork1 = b'other-xx=1 invoice=2\n'
            r2 = b'second line here!!\n'
            fork2 = b'second line xx??!!\n'
            self.assertEqual(len(r1), len(fork1))
            self.assertEqual(len(r2), len(fork2))
            full = prefix + r1 + r2
            a = prefix + r1 + fork2
            b = prefix + fork1 + r2
            c = full
            plan = exp.plan_failover(
                {'a': io.BytesIO(a), 'b': io.BytesIO(b),
                 'c': io.BytesIO(c)}, len(full))
            # r1 quorum is a+c, r2 quorum is b+c.  Records are framed from the
            # committed boundary (offset 3), so r2 starts after r1 ends.
            r1_end = 3 + len(b'order') + len(r1)
            self.assertEqual(plan['reason'], 'complete')
            self.assertEqual([p['start'] for p in plan['records']],
                             [3, r1_end])

    def test_stops_at_first_unconfirmable_gap(self):
        with TemporaryDirectory() as tmp:
            exp = make_export(Path(tmp) / 'e')
            base = b'ok\norder'
            a = base + b'-a=1\nzzz1\n'
            b = base + b'-a=1\nzzz2\n'
            c = base + b'-c=2\nzzz3\n'
            plan = exp.plan_failover(
                {'a': io.BytesIO(a), 'b': io.BytesIO(b),
                 'c': io.BytesIO(c)}, len(a))
            self.assertEqual(plan['reason'], 'quorum_gap')
            self.assertEqual(len(plan['records']), 1)
            self.assertEqual(plan['committed_offset'],
                             len(base) + len(b'-a=1\n'))
            self.assertEqual(plan['observed_end'], len(a))
            self.assertIsNone(plan['tail'])  # no full-span quorum suffix

    def test_fork_must_share_record_boundary_to_vote(self):
        with TemporaryDirectory() as tmp:
            exp = make_export(Path(tmp) / 'e')
            base = b'ok\norder'
            # b's replacement is the same length but differs in content, so all
            # later absolute boundaries stay aligned and a/c still form quorum.
            r1 = b'-same-length-r1\n'
            fork1 = b'-same-length-r2\n'
            self.assertEqual(len(r1), len(fork1))
            tail = b'shared aligned tail\n'
            a = base + r1 + tail
            b = base + fork1 + tail
            c = a
            plan = exp.plan_failover(
                {'a': io.BytesIO(a), 'b': io.BytesIO(b),
                 'c': io.BytesIO(c)}, max(len(a), len(b)))
            self.assertEqual(plan['reason'], 'complete')
            self.assertEqual(len(plan['records']), 2)

    def test_length_shifting_fork_cannot_vote(self):
        with TemporaryDirectory() as tmp:
            exp = make_export(Path(tmp) / 'e')
            base = b'ok\norder'
            # b's record is longer, shifting every later boundary; only a and c
            # (identical) can confirm anything.
            a = base + b'-a=1\nshared-next-line\n'
            b = base + b'longer-fork-record\nshared-next-line\n'
            c = a
            plan = exp.plan_failover(
                {'a': io.BytesIO(a), 'b': io.BytesIO(b),
                 'c': io.BytesIO(c)}, max(len(a), len(b)))
            # a+c confirm their aligned records; the request then runs past
            # their EOF into bytes only b holds, producing a trailing gap.
            self.assertEqual(plan['reason'], 'quorum_gap')
            self.assertEqual(len(plan['records']), 2)
            self.assertEqual(plan['committed_offset'], len(a))
            # With only the shifted fork plus one aligned donor there is no
            # quorum even at the first boundary.
            plan_gap = exp.plan_failover(
                {'a': io.BytesIO(a), 'b': io.BytesIO(b),
                 'c': io.BytesIO(base + b'-totally-different!!\n')},
                max(len(a), len(b)))
            self.assertEqual(plan_gap['reason'], 'quorum_gap')
            self.assertEqual(plan_gap['records'], [])

    def test_nonfinal_tail_observed_only_final_tail_committed(self):
        with TemporaryDirectory() as tmp:
            exp = make_export(Path(tmp) / 'e')
            tailfull = b'ok\norder-id=9'
            nonfinal = exp.plan_failover(
                {k: io.BytesIO(tailfull) for k in 'abc'}, len(tailfull))
            self.assertFalse(nonfinal['final'])
            self.assertEqual(nonfinal['committed_offset'], 3)
            self.assertEqual(nonfinal['observed_end'], len(tailfull))
            self.assertEqual(nonfinal['tail'], {
                'start': 3, 'end': len(tailfull),
                'sha256': hashlib.sha256(tailfull[3:]).hexdigest()})
            final = exp.plan_failover(
                {k: io.BytesIO(tailfull) for k in 'abc'},
                len(tailfull), final=True)
            self.assertTrue(final['final'])
            self.assertIsNone(final['tail'])
            self.assertEqual(len(final['records']), 1)
            self.assertEqual(final['committed_offset'], len(tailfull))

    def test_empty_request_completes_without_reading(self):
        with TemporaryDirectory() as tmp:
            exp = make_export(Path(tmp) / 'e')
            plan = exp.plan_failover(
                {'a': None, 'b': None, 'c': None}, 8)
            self.assertEqual(plan['reason'], 'complete')
            self.assertEqual(plan['records'], [])
            self.assertIsNone(plan['tail'])
            self.assertEqual(plan['committed_offset'], 3)
            self.assertEqual(plan['observed_end'], 8)

    def test_precheck_does_not_modify_export(self):
        with TemporaryDirectory() as tmp:
            exp = make_export(Path(tmp) / 'e')
            before = exp.state()
            full = b'ok\norder-id=1 invoice=2\n'
            exp.plan_failover({k: io.BytesIO(full) for k in 'abc'}, len(full))
            self.assertEqual(exp.state(), before)

    def test_plan_is_json_safe_and_carries_required_fields(self):
        with TemporaryDirectory() as tmp:
            exp = make_export(Path(tmp) / 'e')
            full = b'ok\norder-id=1 invoice=2\n'
            plan = exp.plan_failover(
                {k: io.BytesIO(full) for k in 'abc'}, len(full))
            restored = json.loads(json.dumps(plan))
            for field in ('records', 'tail', 'committed_offset',
                          'observed_end', 'reason', 'final', 'base',
                          'vocab_cut', 'root', 'request_end'):
                self.assertIn(field, restored)
            self.assertEqual(restored['reason'], 'complete')
            self.assertEqual(restored['base']['cut'], 8)


class ReplicaFailureTests(unittest.TestCase):
    def test_single_replica_oserror_retired(self):
        with TemporaryDirectory() as tmp:
            exp = make_export(Path(tmp) / 'e')
            full = b'ok\norder-id=1 invoice=2\n'
            plan = exp.plan_failover(
                {'a': RaisingReader(full), 'b': io.BytesIO(full),
                 'c': io.BytesIO(full)}, len(full))
            self.assertEqual(plan['reason'], 'complete')

    def test_all_oserrors_gap_without_raising(self):
        with TemporaryDirectory() as tmp:
            exp = make_export(Path(tmp) / 'e')
            full = b'ok\norder-id=1 invoice=2\n'
            plan = exp.plan_failover(
                {'a': RaisingReader(full), 'b': RaisingReader(full),
                 'c': RaisingReader(full)}, len(full))
            self.assertEqual(plan['reason'], 'quorum_gap')
            self.assertEqual(plan['records'], [])

    def test_seek_oserror_retries_replica_only(self):
        with TemporaryDirectory() as tmp:
            exp = RollingExport(Path(tmp) / 'e')
            exp.initialize([])
            good = b'one\ntwo\n'
            plan = exp.plan_failover(
                {'a': BadSeekReader(good), 'b': io.BytesIO(good),
                 'c': io.BytesIO(good)}, len(good))
            self.assertEqual(plan['reason'], 'complete')
            result = exp.apply_failover(
                {'a': BadSeekReader(good), 'b': io.BytesIO(good),
                 'c': io.BytesIO(good)}, json.loads(json.dumps(plan)))
            self.assertEqual(result['status'], 'committed')

    def test_nonbytes_and_oversize_reads_raise_valueerror(self):
        with TemporaryDirectory() as tmp:
            exp = make_export(Path(tmp) / 'e')
            full = b'ok\norder-id=1 invoice=2\n'
            with self.assertRaises(ValueError):
                exp.plan_failover(
                    {'a': NonBytesReader(full), 'b': io.BytesIO(full),
                     'c': io.BytesIO(full)}, len(full))
            with self.assertRaises(ValueError):
                exp.plan_failover(
                    {'a': OversizeReader(full), 'b': io.BytesIO(full),
                     'c': io.BytesIO(full)}, len(full))

    def test_oversize_record_retires_replica(self):
        with TemporaryDirectory() as tmp:
            exp = RollingExport(Path(tmp) / 'e')
            exp.initialize([])
            good = b'small\n'
            overlong = b'y' * 9000 + b'\n'
            plan = exp.plan_failover(
                {'a': io.BytesIO(overlong), 'b': io.BytesIO(good),
                 'c': io.BytesIO(good)}, max(len(overlong), len(good)))
            self.assertEqual(len(plan['records']), 1)
            self.assertEqual(plan['committed_offset'], len(good))

    def test_premature_eof_keeps_prior_records(self):
        with TemporaryDirectory() as tmp:
            exp = RollingExport(Path(tmp) / 'e')
            exp.initialize([])
            full = b'one\ntwo\nthree\n'
            trunc = b'one\ntwo\nth'
            plan = exp.plan_failover(
                {'a': io.BytesIO(trunc), 'b': io.BytesIO(full),
                 'c': io.BytesIO(full)}, len(full))
            self.assertEqual(plan['reason'], 'complete')
            self.assertEqual(len(plan['records']), 3)


class ApplyFailoverTests(unittest.TestCase):
    def test_publish_confirmed_prefix_and_page_parity(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / 'e'
            exp = make_export(root)
            full = b'ok\norder-id=1 invoice=2\nsecond line here!!\n'
            plan = exp.plan_failover(
                {k: io.BytesIO(full) for k in 'abc'}, len(full))
            result = exp.apply_failover(
                {k: io.BytesIO(full) for k in 'abc'},
                json.loads(json.dumps(plan)))
            self.assertEqual(result['status'], 'committed')
            page = RollingExport(root).read_page(3, 1, 64, 256 * 1024)
            self.assertEqual([r['data'] for r in page['records']], [
                b'[REDACTED]=1 [REDACTED]=2\n', b'second line here!!\n'])
            self.assertEqual(page['records'][0]['approved_revision'], 1)
            self.assertEqual(page['records'][1]['approved_revision'], 2)

    def test_observed_prefix_conflict_blocks_publish(self):
        with TemporaryDirectory() as tmp:
            exp = make_export(Path(tmp) / 'e')
            bad = b'ok\nother-id=1 invoice=2\n'
            good = b'ok\norder-id=1 invoice=2\n'
            plan = exp.plan_failover(
                {'a': io.BytesIO(bad), 'b': io.BytesIO(bad),
                 'c': io.BytesIO(good)}, len(bad))
            result = exp.apply_failover(
                {'a': io.BytesIO(bad), 'b': io.BytesIO(bad),
                 'c': io.BytesIO(good)}, json.loads(json.dumps(plan)))
            self.assertEqual(result['status'], 'observed_prefix_conflict')
            self.assertEqual(result['state']['committed_offset'], 3)
            self.assertEqual(result['state']['cut'], 8)
            # The genuinely matching content still publishes afterwards.
            ok_plan = exp.plan_failover(
                {k: io.BytesIO(good) for k in 'abc'}, len(good))
            ok = exp.apply_failover(
                {k: io.BytesIO(good) for k in 'abc'},
                json.loads(json.dumps(ok_plan)))
            self.assertEqual(ok['status'], 'committed')

    def test_material_unavailable_is_atomic(self):
        with TemporaryDirectory() as tmp:
            exp = make_export(Path(tmp) / 'e')
            full = b'ok\norder-id=1 invoice=2\n'
            plan = exp.plan_failover(
                {'a': io.BytesIO(full), 'b': io.BytesIO(full),
                 'c': None}, len(full))
            other = b'ok\norder-id=9 invoice=9\n'
            result = exp.apply_failover(
                {'a': io.BytesIO(other), 'b': None,
                 'c': io.BytesIO(other)}, json.loads(json.dumps(plan)))
            self.assertEqual(result['status'], 'material_unavailable')
            self.assertEqual(result['state']['committed_offset'], 3)

    def test_missing_one_record_rejects_whole_batch(self):
        with TemporaryDirectory() as tmp:
            exp = make_export(Path(tmp) / 'e')
            r1 = b'order-id=1 invoice=2\n'
            r2 = b'second line here!!\n'
            full = b'ok\norder' + r1 + r2
            plan = exp.plan_failover(
                {k: io.BytesIO(full) for k in 'abc'}, len(full))
            # Donors carry r1 but nobody can prove r2.
            only_first = b'ok\norder' + r1 + b'different-tail!!\n'
            result = exp.apply_failover(
                {'a': io.BytesIO(only_first), 'b': io.BytesIO(only_first),
                 'c': io.BytesIO(only_first)}, json.loads(json.dumps(plan)))
            self.assertEqual(result['status'], 'material_unavailable')
            self.assertEqual(exp.state()['committed_offset'], 3)

    def test_records_may_come_from_different_replicas(self):
        with TemporaryDirectory() as tmp:
            exp = make_export(Path(tmp) / 'e')
            prefix = b'ok\norder'
            r1 = b'order-id=1 invoice=2\n'
            fork1 = b'other-xx=1 invoice=2\n'
            r2 = b'second line here!!\n'
            fork2 = b'second line xx??!!\n'
            full = prefix + r1 + r2
            a = prefix + r1 + fork2
            b = prefix + fork1 + r2
            plan = exp.plan_failover(
                {'a': io.BytesIO(a), 'b': io.BytesIO(b),
                 'c': io.BytesIO(full)}, len(full))
            # c unavailable: r1 must come from a, r2 from b.
            result = exp.apply_failover(
                {'a': io.BytesIO(a), 'b': io.BytesIO(b), 'c': None},
                json.loads(json.dumps(plan)))
            self.assertEqual(result['status'], 'committed')

    def test_stale_plan_after_state_advance_and_rotate(self):
        with TemporaryDirectory() as tmp:
            exp = make_export(Path(tmp) / 'e')
            full = b'ok\norder-id=1 invoice=2\n'
            plan = exp.plan_failover(
                {k: io.BytesIO(full) for k in 'abc'}, len(full))
            exp.advance(io.BytesIO(full), len(full))
            result = exp.apply_failover(
                {k: io.BytesIO(full) for k in 'abc'},
                json.loads(json.dumps(plan)))
            self.assertEqual(result['status'], 'stale_plan')

    def test_foreign_export_plan_raises_valueerror(self):
        with TemporaryDirectory() as tmp:
            e1 = RollingExport(Path(tmp) / 'e1')
            e1.initialize([])
            e2 = RollingExport(Path(tmp) / 'e2')
            e2.initialize([])
            plan = e1.plan_failover(
                {k: io.BytesIO(b'x\n') for k in 'abc'}, 2)
            with self.assertRaises(ValueError):
                e2.apply_failover(
                    {k: io.BytesIO(b'x\n') for k in 'abc'},
                    json.loads(json.dumps(plan)))

    def test_same_plan_replay_returns_success_without_source_reads(self):
        with TemporaryDirectory() as tmp:
            exp = RollingExport(Path(tmp) / 'e')
            exp.initialize([])
            data = b'closing no-lf'
            plan = exp.plan_failover(
                {k: io.BytesIO(data) for k in 'abc'}, len(data), final=True)
            plan_obj = json.loads(json.dumps(plan))
            first = exp.apply_failover(
                {k: io.BytesIO(data) for k in 'abc'}, plan_obj)
            self.assertTrue(first['state']['final'])

            calls = []

            class Trap(io.BytesIO):
                def read(self, size=-1):
                    calls.append(size)
                    return super().read(size)

                def seek(self, offset, whence=0):
                    calls.append(('seek', offset))
                    return super().seek(offset, whence)

            replay = exp.apply_failover(
                {'a': Trap(data), 'b': Trap(data), 'c': Trap(data)}, plan_obj)
            self.assertEqual(calls, [])
            self.assertEqual(replay['status'], 'committed')
            self.assertEqual(replay['state'], first['state'])

    def test_noop_when_nothing_to_deliver(self):
        with TemporaryDirectory() as tmp:
            exp = make_export(Path(tmp) / 'e')
            plan = exp.plan_failover(
                {'a': None, 'b': None, 'c': None}, 8)
            result = exp.apply_failover(
                {'a': None, 'b': None, 'c': None},
                json.loads(json.dumps(plan)))
            self.assertEqual(result['status'], 'committed')
            self.assertEqual(result['state']['committed_offset'], 3)


class BeforeCommitCrashTests(unittest.TestCase):
    def test_hard_exit_then_reopen_and_retry_delivers_once(self):
        with TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            root = tmp / 'e'
            payload = tmp / 'payload.bin'
            make_export(root)
            data = b'ok\norder-id=1 invoice=2\nlater rev2 line\n'
            payload.write_bytes(data)
            proc = subprocess.run(
                [sys.executable, '-B', str(PROJECT_DIR / 'failover_crash_driver.py'),
                 str(root), str(len(data)), str(payload)],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 42, msg=proc.stderr)

            reader = RollingExport(root)
            self.assertEqual(reader.state(), {
                'observed_end': 8, 'committed_offset': 3,
                'cut': 8, 'final': False})
            page = reader.read_page(0, 1, 64, 256 * 1024)
            self.assertEqual([r['data'] for r in page['records']], [b'ok\n'])

            plan = json.loads((tmp / 'plan.json').read_text())
            writer = RollingExport(root)
            result = writer.apply_failover(
                {k: io.BytesIO(data) for k in 'abc'}, plan)
            self.assertEqual(result['status'], 'committed')

            full = RollingExport(root).read_page(0, 1, 64, 256 * 1024)
            starts = [r['start'] for r in full['records']]
            self.assertEqual(len(starts), len(set(starts)))
            cross = full['records'][1]
            self.assertEqual(cross['data'],
                             b'[REDACTED]=1 [REDACTED]=2\n')
            self.assertEqual(cross['approved_revision'], 1)
            blocked = RollingExport(root).read_page(3, 2, 64, 256 * 1024)
            self.assertEqual(blocked['reason'], 'policy_blocked')
            rev2 = RollingExport(root).read_page(
                cross['end'], 2, 64, 256 * 1024)
            self.assertEqual(rev2['records'][0]['approved_revision'], 2)

    def test_callback_exception_is_preserved_and_nothing_commits(self):
        with TemporaryDirectory() as tmp:
            exp = RollingExport(Path(tmp) / 'e')
            exp.initialize([])
            data = b'one\ntwo\n'
            plan = exp.plan_failover(
                {k: io.BytesIO(data) for k in 'abc'}, len(data))

            def boom():
                raise RuntimeError('cancel before commit')

            with self.assertRaises(RuntimeError):
                exp.apply_failover(
                    {k: io.BytesIO(data) for k in 'abc'},
                    json.loads(json.dumps(plan)), before_commit=boom)
            self.assertEqual(exp.state()['committed_offset'], 0)
            # Retry with a normal callback then succeeds.
            ok = exp.apply_failover(
                {k: io.BytesIO(data) for k in 'abc'},
                json.loads(json.dumps(plan)))
            self.assertEqual(ok['status'], 'committed')


class MeteringAndResourceTests(unittest.TestCase):
    def test_single_seek_bounded_reads_and_short_reads(self):
        with TemporaryDirectory() as tmp:
            exp = RollingExport(Path(tmp) / 'e')
            exp.initialize([b'x'])
            data = b'line-one\nline-two\nline-three\n'
            sources = {k: Metered(data, short=4) for k in 'abc'}
            plan = exp.plan_failover(sources, len(data), chunk_size=8)
            for key in 'abc':
                self.assertEqual(sources[key].seek_count, 1)
                self.assertTrue(all(s <= 8 for s in sources[key].read_sizes))
            apply_sources = {k: Metered(data, short=3) for k in 'abc'}
            result = exp.apply_failover(
                apply_sources, json.loads(json.dumps(plan)), chunk_size=8)
            self.assertEqual(result['status'], 'committed')
            for key, reader in apply_sources.items():
                if reader.seek_count:
                    self.assertEqual(reader.seek_count, 1)
                    self.assertTrue(all(s <= 8 for s in reader.read_sizes))

    def test_memory_peak_under_two_mib(self):
        with TemporaryDirectory() as tmp:
            exp = RollingExport(Path(tmp) / 'e')
            exp.initialize([b'x'])
            per, count = 7000, 128
            record = b'x' * per + b'\n'
            data = record * count
            self.assertLessEqual(len(data), 1024 * 1024)
            redacted_len = (len(MARKER) * per + 1) * count
            self.assertGreater(redacted_len, 8 * 1024 * 1024)

            gc.collect()
            tracemalloc.start()
            try:
                plan = exp.plan_failover(
                    {k: io.BytesIO(data) for k in 'abc'}, len(data),
                    chunk_size=8192)
                _, plan_peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            self.assertEqual(len(plan['records']), 128)
            self.assertLessEqual(plan_peak, 2 * 1024 * 1024)

            gc.collect()
            tracemalloc.start()
            try:
                result = exp.apply_failover(
                    {k: io.BytesIO(data) for k in 'abc'},
                    json.loads(json.dumps(plan)), chunk_size=8192)
                _, apply_peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            self.assertEqual(result['status'], 'committed')
            self.assertLessEqual(apply_peak, 2 * 1024 * 1024)

            last_start = len(data) - len(record)
            page = RollingExport(Path(tmp) / 'e').read_page(
                last_start, 1, 64, 256 * 1024)
            self.assertEqual(page['records'][0]['data'],
                             MARKER * per + b'\n')

    def test_disk_occupancy_budget(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / 'e'
            exp = RollingExport(root)
            exp.initialize([b'tok'])
            baseline = {str(p) for p in root.rglob('*') if p.is_file()}
            data = b''.join(b'tok-%03d body line\n' % i for i in range(40))
            plan = exp.plan_failover(
                {k: io.BytesIO(data) for k in 'abc'}, len(data))
            span = plan['committed_offset'] - plan['base']['committed_offset']
            result = exp.apply_failover(
                {k: io.BytesIO(data) for k in 'abc'},
                json.loads(json.dumps(plan)))
            self.assertEqual(result['status'], 'committed')
            used = sum(
                p.stat().st_size for p in root.rglob('*')
                if p.is_file() and str(p) not in baseline)
            self.assertLessEqual(used, 10 * span + 256 * 1024)
            staging = root / '.staging'
            self.assertFalse(any(staging.rglob('*')) if staging.exists()
                             else True)

    def test_1024_batch_cap(self):
        with TemporaryDirectory() as tmp:
            exp = RollingExport(Path(tmp) / 'e')
            exp.initialize([])
            offset = 0
            for i in range(1024):
                record = ('rec%04d\n' % i).encode()
                data = b'x' * offset + record
                plan = exp.plan_failover(
                    {k: io.BytesIO(data) for k in 'abc'}, offset + len(record))
                result = exp.apply_failover(
                    {k: io.BytesIO(data) for k in 'abc'},
                    json.loads(json.dumps(plan)))
                self.assertEqual(result['status'], 'committed')
                offset += len(record)
            record = b'onemore\n'
            data = b'x' * offset + record
            plan = exp.plan_failover(
                {k: io.BytesIO(data) for k in 'abc'}, offset + len(record))
            with self.assertRaises(ValueError):
                exp.apply_failover(
                    {k: io.BytesIO(data) for k in 'abc'},
                    json.loads(json.dumps(plan)))


class ParameterValidationTests(unittest.TestCase):
    def test_integer_params_reject_bools_and_bad_types(self):
        with TemporaryDirectory() as tmp:
            exp = RollingExport(Path(tmp) / 'e')
            exp.initialize([])
            sources = {'a': None, 'b': None, 'c': None}
            for bad_end in (True, False, 1.0, -1, '3', None):
                with self.assertRaises(ValueError):
                    exp.plan_failover(sources, bad_end)
            for bad_chunk in (0, 8193, True, 1.0, '8'):
                with self.assertRaises(ValueError):
                    exp.plan_failover(sources, 0, chunk_size=bad_chunk)
            with self.assertRaises(ValueError):
                exp.plan_failover(sources, 0, final=1)
            for bad_sources in ({}, {'a': None, 'b': None},
                                {'a': None, 'b': None, 'c': None, 'd': None}):
                with self.assertRaises(ValueError):
                    exp.plan_failover(bad_sources, 0)

    def test_window_capped_at_one_mib(self):
        with TemporaryDirectory() as tmp:
            exp = RollingExport(Path(tmp) / 'e')
            exp.initialize([])
            big = b'x' * (1024 * 1024 + 1)
            with self.assertRaises(ValueError):
                exp.plan_failover(
                    {k: io.BytesIO(big) for k in 'abc'}, len(big))

    def test_129_records_rejected(self):
        with TemporaryDirectory() as tmp:
            exp = RollingExport(Path(tmp) / 'e')
            exp.initialize([])
            data = b'r\n' * 129
            with self.assertRaises(ValueError):
                exp.plan_failover(
                    {k: io.BytesIO(data) for k in 'abc'}, len(data))


if __name__ == '__main__':
    unittest.main(verbosity=2)
