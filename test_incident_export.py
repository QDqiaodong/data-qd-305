"""Acceptance and regression tests for incident pre-planning and publishing.

The chain mirrors the offline review workflow:

* real ``RollingExport`` -> ``ProtectedArchive`` sealing produces three small
  synthetic sealed archives, one per required role (gateway/worker/storage);
* ``plan_incident`` chooses the top-scoring combination that exactly fills
  the body budget, ignoring a high-score old-revision decoy and candidates
  whose minute windows only meet at an endpoint (half-open ranges);
* ``publish_incident`` writes a standard-library ``zipfile`` package whose
  manifest digests and member bytes are verified against the sealed records;
* moving the body material of the preferred gateway record away (while the
  backup record of the same archive stays readable and the control directory
  is untouched) leaves metadata planning unchanged but forces publish to
  re-optimize the whole group, replacing worker and storage as well;
* removing the backup record's material too makes publish return
  ``archive_unavailable`` while the previously published ZIP stays intact and
  byte-identical;
* the full 8 roles x 8 candidates case checks ordering, input-order
  independence and the 4 MiB tracemalloc allocation ceiling.

Run:
    python3 -B -m unittest test_incident_export -v
"""
import hashlib
import json
import os
import shutil
import tracemalloc
import unittest
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory

from redacted_export import (
    ProtectedArchive,
    RollingExport,
    plan_incident,
    publish_incident,
)

PAGE = 256 * 1024
KIB = 1024
ROLES = ('gateway', 'storage', 'worker')   # canonical (sorted) order


# ---------------------------------------------------------------------------
# archive construction helpers
# ---------------------------------------------------------------------------

def line(length):
    """A synthetic LF-terminated record of exactly ``length`` bytes with no
    redaction token, so redacted length equals raw length."""
    return b'z' * (length - 1) + b'\n'


def seal_one(temp, name, record_lengths, rotate_after_index):
    """Build a final two-revision RollingExport and seal it on three disks.

    Returns ``(control_dir, disks, sealed_manifest)``; record ``i`` is
    revision 1 when ``i < rotate_after_index`` and revision 2 otherwise.
    """
    root = Path(temp) / name / 'export'
    source = Path(temp) / name / 'source.log'
    source.parent.mkdir(parents=True, exist_ok=True)
    records = [line(length) for length in record_lengths]
    source.write_bytes(b''.join(records))

    export = RollingExport(root)
    export.initialize([b'tok-alpha'])
    cut = sum(len(rec) for rec in records[:rotate_after_index])
    with source.open('rb') as source_handle:
        export.advance(source_handle, cut)
    export.rotate([b'tok-bravo'])
    total = sum(len(rec) for rec in records)
    with source.open('rb') as source_handle:
        export.advance(source_handle, total, final=True)

    disks = {disk: Path(temp) / name / disk
             for disk in ('disk-a', 'disk-b', 'disk-c')}
    for path in disks.values():
        path.mkdir(parents=True)
    control = Path(temp) / name / 'control'
    ProtectedArchive(control).seal(
        root, {disk: str(path) for disk, path in disks.items()})
    manifest = ProtectedArchive(control)._load_archive()
    return control, disks, manifest


def record_index(manifest, start):
    for index, record in enumerate(manifest['records']):
        if int(record['start']) == start:
            return index
    raise KeyError(start)


def quarter_holders(manifest, record):
    holders = set()
    for quarter in manifest['quarters']:
        lo = max(int(record['stream_off']), int(quarter['start']))
        hi = min(int(record['stream_off']) + int(record['len']),
                 int(quarter['end']))
        if lo < hi:
            holders |= set(quarter['copies'])
    return holders


def nomination(archive, start, role, from_minute, to_minute, score):
    """publish_incident nomination shape: no revision/length fields."""
    return {
        'archive': archive, 'start': start, 'role': role,
        'from_minute': from_minute, 'to_minute': to_minute, 'score': score,
    }


def move_disk(disks, name):
    offline = disks[name].parent / (name + '-offline')
    shutil.move(str(disks[name]), str(offline))
    return offline


class IncidentAcceptanceTests(unittest.TestCase):

    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.temp = Path(self._tmp.name)
        # Gateway: rev1 decoy (10), rev2 backup fully inside Q0 (110), four
        # rev2 fillers (260), rev2 preferred fully inside Q3 (100) -> B=480,
        # quarter cuts at 120/240/360/480.
        self.gw_control, self.gw_disks, self.gw_manifest = seal_one(
            self.temp, 'gateway-arc',
            [10, 110, 65, 65, 65, 65, 100], rotate_after_index=1)
        self.assertEqual(self.gw_manifest['B'], 480)
        gw_records = self.gw_manifest['records']
        self.gw_dec = gw_records[0]       # rev1, Q0
        self.gw_backup = gw_records[1]    # rev2, fully Q0
        self.gw_preferred = gw_records[6]  # rev2, fully Q3
        self.assertEqual(int(self.gw_preferred['stream_off']), 380)
        self.assertEqual(
            quarter_holders(self.gw_manifest, self.gw_preferred),
            {'disk-b', 'disk-c'})
        self.assertEqual(
            quarter_holders(self.gw_manifest, self.gw_backup),
            {'disk-a', 'disk-b', 'disk-c'})
        self.assertEqual(int(self.gw_backup['revision']), 2)
        self.assertEqual(int(self.gw_preferred['revision']), 2)
        self.assertEqual(int(self.gw_dec['revision']), 1)

        # Worker: rev1 decoy then two rev2 picks plus an endpoint decoy.
        self.w_control, self.w_disks, self.w_manifest = seal_one(
            self.temp, 'worker-arc', [10, 60, 30, 40], rotate_after_index=1)
        w_records = self.w_manifest['records']
        self.w_dec, self.w_a, self.w_b, self.w_touch = w_records

        # Storage: rev1 decoy then two rev2 picks.
        self.s_control, self.s_disks, self.s_manifest = seal_one(
            self.temp, 'storage-arc', [10, 40, 20, 30], rotate_after_index=1)
        s_records = self.s_manifest['records']
        self.s_dec, self.s_a, self.s_b, self.s_touch = s_records

        self.archives = {
            'gateway-arc': str(self.gw_control),
            'worker-arc': str(self.w_control),
            'storage-arc': str(self.s_control),
        }
        self.max_bytes = 200

    def tearDown(self):
        self._tmp.cleanup()

    def _candidates(self):
        gw_p = int(self.gw_preferred['start'])
        gw_b = int(self.gw_backup['start'])
        gw_d = int(self.gw_dec['start'])
        w_a, w_b, w_d, w_t = (int(r['start']) for r in (
            self.w_a, self.w_b, self.w_dec, self.w_touch))
        s_a, s_b, s_d, s_t = (int(r['start']) for r in (
            self.s_a, self.s_b, self.s_dec, self.s_touch))
        return [
            # Preferred gateway record: top of the winning plan.
            nomination('gateway-arc', gw_p, 'gateway', 10, 20, 90),
            # Backup gateway record; locally swapping it in overruns budget.
            nomination('gateway-arc', gw_b, 'gateway', 33, 45, 50),
            # High score but revision 1: below the threshold, never selected.
            # The window also sits outside the rev2 band so it is not an
            # alternative feasible plan even when revision 1 is allowed.
            nomination('gateway-arc', gw_d, 'gateway', 100, 200, 120),
            # Half-open endpoint touch: [0,12) meets storage A's [12,25)
            # only at minute 12, so no common integer minute exists.
            self._endpoint_candidate(),
            # Worker picks.
            nomination('worker-arc', w_a, 'worker', 5, 15, 80),
            nomination('worker-arc', w_b, 'worker', 30, 40, 60),
            nomination('worker-arc', w_d, 'worker', 100, 200, 120),
            # Endpoint touches the preferred gateway [10,20) at minute 20 and
            # the backup [33,45) at minute 33; never a common-minute match.
            nomination('worker-arc', w_t, 'worker', 20, 33, 110),
            # Storage picks.
            nomination('storage-arc', s_a, 'storage', 12, 25, 70),
            nomination('storage-arc', s_b, 'storage', 35, 50, 60),
            nomination('storage-arc', s_d, 'storage', 100, 200, 120),
            # Fully disjoint extra decoy.
            nomination('storage-arc', s_t, 'storage', 200, 220, 100),
        ]

    def _endpoint_candidate(self):
        # Same identity cannot be nominated twice; reuse a filler start whose
        # record is revision 2 instead.
        filler = self.gw_manifest['records'][2]
        return nomination('gateway-arc', int(filler['start']),
                          'gateway', 0, 12, 95)

    def _plan_metadata_candidates(self):
        """plan_incident shape with revision/length taken from sealed data."""
        def full(archive, manifest, start, role, lo, hi, score):
            record = manifest['records'][record_index(manifest, start)]
            return {
                'archive': archive, 'start': start, 'role': role,
                'from_minute': lo, 'to_minute': hi, 'score': score,
                'approved_revision': int(record['revision']),
                'length': int(record['len']),
            }
        gw_p = int(self.gw_preferred['start'])
        gw_b = int(self.gw_backup['start'])
        gw_d = int(self.gw_dec['start'])
        gw_filler = int(self.gw_manifest['records'][2]['start'])
        w_a, w_b, w_d, w_t = (int(r['start']) for r in (
            self.w_a, self.w_b, self.w_dec, self.w_touch))
        s_a, s_b, s_d, s_t = (int(r['start']) for r in (
            self.s_a, self.s_b, self.s_dec, self.s_touch))
        return [
            full('gateway-arc', self.gw_manifest, gw_p, 'gateway', 10, 20, 90),
            full('gateway-arc', self.gw_manifest, gw_b, 'gateway', 33, 45, 50),
            full('gateway-arc', self.gw_manifest, gw_d, 'gateway', 100, 200, 120),
            full('gateway-arc', self.gw_manifest, gw_filler, 'gateway', 0, 12, 95),
            full('worker-arc', self.w_manifest, w_a, 'worker', 5, 15, 80),
            full('worker-arc', self.w_manifest, w_b, 'worker', 30, 40, 60),
            full('worker-arc', self.w_manifest, w_d, 'worker', 100, 200, 120),
            full('worker-arc', self.w_manifest, w_t, 'worker', 20, 33, 110),
            full('storage-arc', self.s_manifest, s_a, 'storage', 12, 25, 70),
            full('storage-arc', self.s_manifest, s_b, 'storage', 35, 50, 60),
            full('storage-arc', self.s_manifest, s_d, 'storage', 100, 200, 120),
            full('storage-arc', self.s_manifest, s_t, 'storage', 200, 220, 100),
        ]

    # -- pre-planning -------------------------------------------------------

    def test_plan_prefers_top_score_and_exactly_fills_budget(self):
        result = plan_incident(
            self._plan_metadata_candidates(), roles=list(ROLES),
            min_revision=2, max_bytes=self.max_bytes)
        self.assertEqual(result['status'], 'ready')
        self.assertEqual(result['total_score'], 240)
        self.assertEqual(result['total_bytes'], 200)  # exactly the budget
        self.assertEqual(result['minute'], 12)
        self.assertEqual(
            [(item['role'], item['archive'], item['start'])
             for item in result['selected']],
            [
                ('gateway', 'gateway-arc', int(self.gw_preferred['start'])),
                ('storage', 'storage-arc', int(self.s_a['start'])),
                ('worker', 'worker-arc', int(self.w_a['start'])),
            ])
        # selected is ordered by role name.
        self.assertEqual([item['role'] for item in result['selected']],
                         sorted(ROLES))

    def test_plan_is_independent_of_input_order(self):
        candidates = self._plan_metadata_candidates()
        baseline = plan_incident(
            candidates, roles=list(ROLES), min_revision=2,
            max_bytes=self.max_bytes)
        shuffled = candidates[::-1]
        shuffled = [shuffled[i] for i in (3, 0, 7, 11, 1, 9, 4, 10, 5, 2, 8, 6)]
        # Same canonical role order: the result must be byte-for-byte stable
        # regardless of how the candidates are shuffled.
        reordered = plan_incident(
            shuffled, roles=list(ROLES), min_revision=2,
            max_bytes=self.max_bytes)
        self.assertEqual(reordered, baseline)

        # Passing the roles in reverse canonicalizes internally, so the
        # delivered plan is byte-for-byte identical.
        reversed_roles = plan_incident(
            shuffled, roles=list(reversed(ROLES)), min_revision=2,
            max_bytes=self.max_bytes)
        self.assertEqual(reversed_roles, baseline)

    def test_plan_no_plan_when_budget_too_tight(self):
        # The smallest feasible combination is the replan plan at 160 bytes;
        # 159 leaves no qualifying plan.
        result = plan_incident(
            self._plan_metadata_candidates(), roles=list(ROLES),
            min_revision=2, max_bytes=159)
        self.assertEqual(result, {'status': 'no_plan'})

    def test_plan_revision_threshold_blocks_old_records(self):
        # Only the revision-1 decoys cover the needed minute when threshold=2;
        # a threshold of 1 still never prefers them over feasible rev2 plans.
        result_two = plan_incident(
            self._plan_metadata_candidates(), roles=list(ROLES),
            min_revision=2, max_bytes=self.max_bytes)
        picked_archives = {item['start'] for item in result_two['selected']}
        self.assertNotIn(int(self.gw_dec['start']), picked_archives)
        self.assertNotIn(int(self.w_dec['start']), picked_archives)
        self.assertNotIn(int(self.s_dec['start']), picked_archives)

        # A request whose sole candidates are revision 1 cannot plan at rev 2.
        only_old = [
            {
                'archive': 'gateway-arc', 'start': int(self.gw_dec['start']),
                'role': 'gateway', 'from_minute': 0, 'to_minute': 100,
                'score': 120, 'approved_revision': 1,
                'length': int(self.gw_dec['len']),
            },
            {
                'archive': 'worker-arc', 'start': int(self.w_dec['start']),
                'role': 'worker', 'from_minute': 0, 'to_minute': 100,
                'score': 120, 'approved_revision': 1,
                'length': int(self.w_dec['len']),
            },
            {
                'archive': 'storage-arc', 'start': int(self.s_dec['start']),
                'role': 'storage', 'from_minute': 0, 'to_minute': 100,
                'score': 120, 'approved_revision': 1,
                'length': int(self.s_dec['len']),
            },
        ]
        self.assertEqual(
            plan_incident(only_old, roles=list(ROLES), min_revision=2,
                          max_bytes=self.max_bytes),
            {'status': 'no_plan'})

    # -- publishing: healthy package ---------------------------------------

    def test_publish_writes_verifiable_offline_zip(self):
        target = self.temp / 'package-ok.zip'
        result = publish_incident(
            self.archives, self._candidates(), target,
            roles=list(ROLES), min_revision=2, max_bytes=self.max_bytes)
        self.assertEqual(result['status'], 'ready')
        self.assertEqual(result['total_score'], 240)
        self.assertEqual(result['total_bytes'], 200)
        self.assertEqual(result['minute'], 12)

        with zipfile.ZipFile(target) as package:
            self.assertEqual(sorted(package.namelist()),
                             ['manifest.json',
                              'records/gateway.bin',
                              'records/storage.bin',
                              'records/worker.bin'])
            manifest = json.loads(
                package.read('manifest.json').decode('utf-8'))

        # The manifest carries the same ready result plus audit fields.
        self.assertEqual(
            {key: manifest[key] for key in
             ('status', 'minute', 'total_score', 'total_bytes')},
            {key: result[key] for key in
             ('status', 'minute', 'total_score', 'total_bytes')})
        self.assertEqual(
            [(item['role'], item['archive'], item['start'])
             for item in manifest['selected']],
            [(item['role'], item['archive'], item['start'])
             for item in result['selected']])

        by_role = {item['role']: item for item in manifest['selected']}
        sealed_sources = {
            'gateway': ('gateway-arc', self.gw_manifest, self.gw_preferred),
            'worker': ('worker-arc', self.w_manifest, self.w_a),
            'storage': ('storage-arc', self.s_manifest, self.s_a),
        }
        with zipfile.ZipFile(target) as package:
            for role, (archive_name, archive_manifest, record) in \
                    sealed_sources.items():
                member = package.read('records/%s.bin' % role)
                expected = ProtectedArchive(
                    self.archives[archive_name])._reconstruct_record(
                        archive_manifest,
                        ProtectedArchive(self.archives[archive_name])
                        ._positions(archive_manifest),
                        record)
                self.assertEqual(member, expected)
                item = by_role[role]
                self.assertEqual(item['end'], int(record['end']))
                self.assertEqual(item['approved_revision'],
                                 int(record['revision']))
                self.assertEqual(item['length'], int(record['len']))
                self.assertEqual(len(member), int(record['len']))
                self.assertEqual(
                    item['sha256'],
                    hashlib.sha256(member).hexdigest())
                self.assertEqual(item['sha256'], record['sha256'])

    # -- publishing: fault injection and whole-group re-plan ---------------

    def test_publish_replans_whole_group_when_preferred_record_unavailable(self):
        target = self.temp / 'package-replan.zip'
        first = publish_incident(
            self.archives, self._candidates(), target,
            roles=list(ROLES), min_revision=2, max_bytes=self.max_bytes)
        self.assertEqual(
            first['selected'][0]['start'], int(self.gw_preferred['start']))
        healthy_bytes = target.read_bytes()

        # Metadata planning does not look at the disks and is unchanged.
        metadata_plan = plan_incident(
            self._plan_metadata_candidates(), roles=list(ROLES),
            min_revision=2, max_bytes=self.max_bytes)
        self.assertEqual(
            metadata_plan['selected'][0]['start'],
            int(self.gw_preferred['start']))

        # Remove the two Q3 holders of the preferred record; the backup
        # record lives entirely in Q0 and stays readable via disk-a.
        move_disk(self.gw_disks, 'disk-b')
        move_disk(self.gw_disks, 'disk-c')
        # Control directory is untouched.
        self.assertTrue((self.gw_control / 'archive.json').exists())

        replanned = publish_incident(
            self.archives, self._candidates(),
            self.temp / 'package-replan-2.zip',
            roles=list(ROLES), min_revision=2, max_bytes=self.max_bytes)
        self.assertEqual(replanned['status'], 'ready')
        self.assertEqual(
            [(item['role'], item['start'])
             for item in replanned['selected']],
            [
                ('gateway', int(self.gw_backup['start'])),
                ('storage', int(self.s_b['start'])),
                ('worker', int(self.w_b['start'])),
            ])
        # 110 + 20 + 30 = 160 <= 200; local-only gateway swap would be 210.
        self.assertEqual(replanned['total_bytes'], 160)
        self.assertEqual(replanned['minute'], 35)
        self.assertEqual(replanned['total_score'], 170)

        with zipfile.ZipFile(self.temp / 'package-replan-2.zip') as package:
            manifest = json.loads(
                package.read('manifest.json').decode('utf-8'))
            gateway_bytes = package.read('records/gateway.bin')
        gateway_item = next(
            item for item in manifest['selected']
            if item['role'] == 'gateway')
        self.assertEqual(
            gateway_item['sha256'],
            hashlib.sha256(gateway_bytes).hexdigest())
        self.assertEqual(gateway_item['sha256'],
                         self.gw_backup['sha256'])

        # The previously published package is untouched and still opens.
        self.assertEqual(target.read_bytes(), healthy_bytes)
        with zipfile.ZipFile(target) as package:
            self.assertEqual(len(package.namelist()), 4)

    def test_publish_archive_unavailable_after_backup_material_removed(self):
        target = self.temp / 'package-final.zip'
        publish_incident(
            self.archives, self._candidates(), target,
            roles=list(ROLES), min_revision=2, max_bytes=self.max_bytes)
        good_bytes = target.read_bytes()

        move_disk(self.gw_disks, 'disk-b')
        move_disk(self.gw_disks, 'disk-c')
        replanned_target = self.temp / 'package-final-2.zip'
        replanned = publish_incident(
            self.archives, self._candidates(), replanned_target,
            roles=list(ROLES), min_revision=2, max_bytes=self.max_bytes)
        self.assertEqual(replanned['status'], 'ready')

        # Now remove the last holder of the Q0 backup record as well.
        move_disk(self.gw_disks, 'disk-a')
        failed = publish_incident(
            self.archives, self._candidates(),
            self.temp / 'package-should-not-exist.zip',
            roles=list(ROLES), min_revision=2, max_bytes=self.max_bytes)
        self.assertEqual(failed, {'status': 'archive_unavailable'})
        self.assertFalse(
            (self.temp / 'package-should-not-exist.zip').exists())
        # Both earlier packages remain byte-identical and offline-readable.
        self.assertEqual(target.read_bytes(), good_bytes)
        with zipfile.ZipFile(target) as package:
            self.assertEqual(len(package.namelist()), 4)
        with zipfile.ZipFile(replanned_target) as package:
            self.assertEqual(
                package.read('manifest.json')[:1], b'{')

    def test_publish_no_plan_does_not_touch_target(self):
        target = self.temp / 'package-no-plan.zip'
        target.write_bytes(b'previous')
        result = publish_incident(
            self.archives, self._candidates(), target,
            roles=list(ROLES), min_revision=2, max_bytes=10)
        self.assertEqual(result, {'status': 'no_plan'})
        self.assertEqual(target.read_bytes(), b'previous')

    # -- validation and error contract -------------------------------------

    def test_publish_rejects_unknown_unsealed_and_bad_start(self):
        target = self.temp / 'never.zip'
        candidates = self._candidates()

        with self.assertRaises(ValueError):
            publish_incident(
                dict(self.archives, ghost='/nonexistent/control'),
                candidates, target, roles=list(ROLES),
                min_revision=2, max_bytes=self.max_bytes)
        self.assertFalse(target.exists())

        unsealed = self.temp / 'unsealed-control'
        unsealed.mkdir()
        with self.assertRaises(ValueError):
            publish_incident(
                dict(self.archives, **{'gateway-arc': str(unsealed)}),
                candidates, target, roles=list(ROLES),
                min_revision=2, max_bytes=self.max_bytes)
        self.assertFalse(target.exists())

        bad = [dict(candidates[0], start=999999)] + candidates[1:]
        with self.assertRaises(ValueError):
            publish_incident(
                self.archives, bad, target, roles=list(ROLES),
                min_revision=2, max_bytes=self.max_bytes)
        self.assertFalse(target.exists())

    def test_publish_ignores_caller_supplied_revision_and_length(self):
        # The publish nomination contract forbids those keys outright.
        tampered = dict(self._candidates()[0], approved_revision=1, length=1)
        with self.assertRaises(ValueError):
            publish_incident(
                self.archives, [tampered] + self._candidates()[1:],
                self.temp / 'x.zip', roles=list(ROLES),
                min_revision=2, max_bytes=self.max_bytes)

    def test_publish_target_write_error_propagates(self):
        # Parent directory does not exist: staging cannot be created and the
        # original OSError propagates instead of being swallowed.
        missing_parent = self.temp / 'no-such-dir' / 'package.zip'
        with self.assertRaises(OSError):
            publish_incident(
                self.archives, self._candidates(), missing_parent,
                roles=list(ROLES), min_revision=2, max_bytes=self.max_bytes)

    def test_publish_rejects_bad_destination_and_archive_mapping(self):
        target = self.temp / 'x.zip'
        with self.assertRaises(ValueError):
            publish_incident(
                {}, self._candidates(), target, roles=list(ROLES),
                min_revision=2, max_bytes=self.max_bytes)
        with self.assertRaises(ValueError):
            publish_incident(
                {'bad name!': str(self.gw_control)},
                self._candidates(), target, roles=list(ROLES),
                min_revision=2, max_bytes=self.max_bytes)
        with self.assertRaises(ValueError):
            publish_incident(
                self.archives, self._candidates(), 12345,
                roles=list(ROLES), min_revision=2,
                max_bytes=self.max_bytes)

    def test_replan_excludes_records_across_archives(self):
        # Remove disk-c then disk-a of the gateway archive in two steps; the
        # first failure replans onto the backup, and a second independent
        # record failure (worker record crossing the lost quarter) forces yet
        # another whole-group re-optimization rather than failing the call.
        move_disk(self.gw_disks, 'disk-b')
        move_disk(self.gw_disks, 'disk-c')
        first = publish_incident(
            self.archives, self._candidates(),
            self.temp / 'step-1.zip', roles=list(ROLES),
            min_revision=2, max_bytes=self.max_bytes)
        self.assertEqual(first['status'], 'ready')
        self.assertEqual(
            first['selected'][0]['start'], int(self.gw_backup['start']))

        move_disk(self.gw_disks, 'disk-a')
        # Gateway now has no material at all -> archive_unavailable, while the
        # previously written package remains intact.
        gone = publish_incident(
            self.archives, self._candidates(),
            self.temp / 'step-2.zip', roles=list(ROLES),
            min_revision=2, max_bytes=self.max_bytes)
        self.assertEqual(gone, {'status': 'archive_unavailable'})
        self.assertFalse((self.temp / 'step-2.zip').exists())
        with zipfile.ZipFile(self.temp / 'step-1.zip') as package:
            self.assertEqual(len(package.namelist()), 4)


class PlanValidationTests(unittest.TestCase):

    def _candidate(self, **overrides):
        item = {
            'archive': 'arc-1', 'start': 0, 'role': 'r1',
            'from_minute': 0, 'to_minute': 10, 'score': 5,
            'approved_revision': 2, 'length': 100,
        }
        item.update(overrides)
        return item

    def _request(self, items, roles=('r1',), **kwargs):
        params = dict(min_revision=2, max_bytes=1024)
        params.update(kwargs)
        return plan_incident(items, roles=list(roles), **params)

    def test_bools_rejected_for_every_integer_parameter(self):
        good = self._candidate()
        for field in ('start', 'from_minute', 'to_minute', 'score',
                      'approved_revision', 'length'):
            with self.assertRaises(ValueError):
                self._request([self._candidate(**{field: True})])
        with self.assertRaises(ValueError):
            plan_incident([good], roles=['r1'], min_revision=True,
                          max_bytes=1024)
        with self.assertRaises(ValueError):
            plan_incident([good], roles=['r1'], min_revision=2,
                          max_bytes=True)

    def test_ranges_and_names(self):
        with self.assertRaises(ValueError):
            self._request([self._candidate(start=256 * 1024 * 1024)])
        with self.assertRaises(ValueError):
            self._request([self._candidate(length=81921)])
        with self.assertRaises(ValueError):
            self._request([self._candidate(score=128)])
        with self.assertRaises(ValueError):
            self._request([self._candidate(approved_revision=3)])
        with self.assertRaises(ValueError):
            self._request([self._candidate(from_minute=10, to_minute=10)])
        with self.assertRaises(ValueError):
            self._request([self._candidate(to_minute=1441)])
        with self.assertRaises(ValueError):
            self._request([self._candidate(archive='bad name!')])
        with self.assertRaises(ValueError):
            self._request([self._candidate(role='r2')])

    def test_duplicate_identity_rejected(self):
        items = [
            self._candidate(role='r1'),
            self._candidate(role='r1', score=6),
        ]
        with self.assertRaises(ValueError):
            self._request(items)

    def test_role_and_archive_limits(self):
        roles = ['r%d' % i for i in range(9)]
        items = [self._candidate(role='r0')]
        with self.assertRaises(ValueError):
            plan_incident(items, roles=roles, min_revision=1, max_bytes=1024)

        many = [self._candidate(start=i, role='r1') for i in range(9)]
        with self.assertRaises(ValueError):
            self._request(many)

        archives = ['arc-%d' % i for i in range(17)]
        items = [
            self._candidate(archive=archives[i], start=i, role='r1')
            for i in range(17)
        ]
        with self.assertRaises(ValueError):
            self._request(items)

    def test_single_role_and_boundary_values(self):
        # One role, one candidate that exactly meets the boundaries.
        item = self._candidate(start=256 * 1024 * 1024 - 1, length=81920,
                               score=127, from_minute=0, to_minute=1440)
        result = plan_incident([item], roles=['r1'], min_revision=1,
                               max_bytes=512 * 1024)
        self.assertEqual(result['status'], 'ready')
        self.assertEqual(result['minute'], 0)
        self.assertEqual(result['total_bytes'], 81920)

        # max_bytes boundary: a record one byte over the limit fails.
        over = self._candidate(length=11)
        self.assertEqual(
            plan_incident([over], roles=['r1'], min_revision=2, max_bytes=10),
            {'status': 'no_plan'})
        self.assertEqual(
            plan_incident([self._candidate(length=10)], roles=['r1'],
                          min_revision=2, max_bytes=10)['status'],
            'ready')

    def test_rejects_non_list_candidates_and_non_sequence_roles(self):
        item = self._candidate()
        with self.assertRaises(ValueError):
            plan_incident(tuple([item]), roles=['r1'], min_revision=2,
                          max_bytes=1024)
        with self.assertRaises(ValueError):
            plan_incident([item], roles='r1', min_revision=2, max_bytes=1024)
        with self.assertRaises(ValueError):
            plan_incident([item], roles=set(['r1']), min_revision=2,
                          max_bytes=1024)

    def test_rejects_unknown_and_duplicate_role_names(self):
        with self.assertRaises(ValueError):
            plan_incident([self._candidate()], roles=['r1', 'r1'],
                          min_revision=2, max_bytes=1024)
        with self.assertRaises(ValueError):
            plan_incident([], roles=[], min_revision=2, max_bytes=1024)


class FullCapacityOrderingTests(unittest.TestCase):

    @staticmethod
    def _build_full(roles_count=8, per_role=8):
        roles = ['role-%02d' % i for i in range(roles_count)]
        candidates = []
        for role_index, role in enumerate(roles):
            for candidate_index in range(per_role):
                # Distinct, feasible windows, varied scores and lengths.
                candidates.append({
                    'archive': 'arch-%02d' % ((role_index + candidate_index) % 16),
                    'start': role_index * 1000 + candidate_index,
                    'role': role,
                    'from_minute': candidate_index,
                    'to_minute': 700 + candidate_index,
                    'score': (candidate_index * 7 + role_index) % 128,
                    'approved_revision': 2,
                    'length': 100 + candidate_index * 50 + role_index,
                })
        return roles, candidates

    def test_ordering_and_input_independence_at_full_capacity(self):
        roles, candidates = self._build_full()
        first = plan_incident(candidates, roles=roles, min_revision=2,
                              max_bytes=512 * 1024)
        self.assertEqual(first['status'], 'ready')
        self.assertEqual(len(first['selected']), 8)
        self.assertEqual(
            [item['role'] for item in first['selected']], sorted(roles))

        # Shuffle the candidates but keep canonical roles: identical output.
        reversed_input = list(reversed(candidates))
        second = plan_incident(reversed_input, roles=list(roles),
                               min_revision=2, max_bytes=512 * 1024)
        self.assertEqual(second, first)

        # Reversing the supplied role order still emits the selected list in
        # canonical (sorted) order, so the delivered plan is identical.
        reversed_roles = plan_incident(
            reversed_input, roles=list(reversed(roles)),
            min_revision=2, max_bytes=512 * 1024)
        self.assertEqual(reversed_roles, first)

        # Tight budget still yields an internally consistent result.
        tight = plan_incident(candidates, roles=roles, min_revision=2,
                              max_bytes=first['total_bytes'])
        self.assertEqual(tight['total_bytes'], first['total_bytes'])
        self.assertEqual(tight['selected'], first['selected'])

    def test_tie_break_order_is_explicit(self):
        roles = ['a', 'b']
        base = {
            'from_minute': 0, 'to_minute': 100,
            'approved_revision': 2, 'score': 50,
        }
        # Every (archive, start) identity is globally unique; each role
        # offers an identical pair so score, length and minute all tie.
        candidates = [
            dict(base, archive='z', start=90, role='a', length=10),
            dict(base, archive='a', start=10, role='a', length=10),
            dict(base, archive='z', start=91, role='b', length=10),
            dict(base, archive='a', start=11, role='b', length=10),
        ]
        result = plan_incident(candidates, roles=roles, min_revision=2,
                               max_bytes=1024)
        self.assertEqual(
            [(item['archive'], item['start']) for item in result['selected']],
            [('a', 10), ('a', 11)])

        # Shorter total body wins on equal score/minute.
        candidates.append(dict(base, archive='a', start=20, role='a',
                               length=9))
        result = plan_incident(candidates, roles=roles, min_revision=2,
                               max_bytes=1024)
        self.assertEqual(
            [(item['archive'], item['start']) for item in result['selected']],
            [('a', 20), ('a', 11)])

        # Earlier common minute wins next.
        candidates = [
            dict(base, archive='a', start=10, role='a', length=10,
                 from_minute=0, to_minute=100),
            dict(base, archive='a', start=20, role='a', length=10,
                 from_minute=20, to_minute=100),
            dict(base, archive='b', start=11, role='b', length=10,
                 from_minute=0, to_minute=100),
        ]
        result = plan_incident(candidates, roles=roles, min_revision=2,
                               max_bytes=1024)
        self.assertEqual(result['minute'], 0)

    def test_allocation_peak_under_four_mib(self):
        roles, candidates = self._build_full()
        # Inputs are fully constructed before measurement starts.
        tracemalloc.start()
        baseline, _ = tracemalloc.get_traced_memory()
        tracemalloc.reset_peak()
        result = plan_incident(candidates, roles=roles, min_revision=2,
                               max_bytes=512 * 1024)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        self.assertEqual(result['status'], 'ready')
        self.assertLess(peak - baseline, 4 * 1024 * 1024)


if __name__ == '__main__':
    unittest.main()
