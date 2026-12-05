"""Minimal operator walkthrough for incident evidence planning/publishing.

Builds two small sealed archives from the real RollingExport ->
ProtectedArchive entry points, then shows the complete workflow:

1. ``plan_incident`` picks one record per required role from metadata only;
2. ``publish_incident`` verifies the exact sealed bytes and atomically writes
   an offline-readable ZIP holding ``manifest.json`` plus one
   ``records/{role}.bin`` per role;
3. the package is re-opened with stdlib-only ``zipfile`` (no source logs,
   vocabularies or archive directories are needed).

Run:
    python3 -B incident_min_example.py
"""
import hashlib
import json
import tempfile
import zipfile
from pathlib import Path

from redacted_export import (
    ProtectedArchive,
    RollingExport,
    plan_incident,
    publish_incident,
)

ROLES = ('gateway', 'worker')


def seal_synthetic_archive(temp, name, raw_records, rotate_after):
    """Create a finalized two-revision RollingExport and seal it."""
    source = Path(temp) / (name + '.log')
    source.write_bytes(b''.join(raw_records))
    export_root = Path(temp) / name / 'export'
    export = RollingExport(export_root)
    export.initialize([b'tok-alpha'])
    cut = sum(len(record) for record in raw_records[:rotate_after])
    with source.open('rb') as handle:
        export.advance(handle, cut)
    export.rotate([b'tok-bravo'])
    total = sum(len(record) for record in raw_records)
    with source.open('rb') as handle:
        export.advance(handle, total, final=True)

    disks = {disk: Path(temp) / name / disk
             for disk in ('disk-a', 'disk-b', 'disk-c')}
    for path in disks.values():
        path.mkdir(parents=True)
    control = Path(temp) / name / 'control'
    ProtectedArchive(control).seal(
        export_root, {disk: str(path) for disk, path in disks.items()})
    return control, ProtectedArchive(control)._load_archive()


def main():
    with tempfile.TemporaryDirectory() as temp_name:
        temp = Path(temp_name)

        gateway_control, gateway_manifest = seal_synthetic_archive(
            temp, 'gateway',
            [b'old gateway line\n', b'gateway evidence payload\n'],
            rotate_after=1)
        worker_control, worker_manifest = seal_synthetic_archive(
            temp, 'worker',
            [b'old worker line\n', b'worker evidence payload\n'],
            rotate_after=1)

        archives = {
            'gateway-arc': str(gateway_control),
            'worker-arc': str(worker_control),
        }

        # plan_incident works purely from caller-held metadata; it never opens
        # a file.  Fields mirror the nomination contract (revision/length here
        # are copied from the sealed manifests just for the metadata-only call).
        gw = gateway_manifest['records'][1]
        wk = worker_manifest['records'][1]
        plan_candidates = [
            {
                'archive': 'gateway-arc', 'start': int(gw['start']),
                'role': 'gateway', 'from_minute': 10, 'to_minute': 20,
                'score': 90, 'approved_revision': int(gw['revision']),
                'length': int(gw['len']),
            },
            {
                'archive': 'worker-arc', 'start': int(wk['start']),
                'role': 'worker', 'from_minute': 12, 'to_minute': 25,
                'score': 80, 'approved_revision': int(wk['revision']),
                'length': int(wk['len']),
            },
        ]
        plan = plan_incident(
            plan_candidates, roles=list(ROLES), min_revision=2,
            max_bytes=512 * 1024)
        print('plan:', plan)

        # publish_incident takes nominations WITHOUT revision/length: those
        # are always taken from the sealed control metadata, never trusted
        # from the caller.
        nominations = [
            {'archive': 'gateway-arc', 'start': int(gw['start']),
             'role': 'gateway', 'from_minute': 10, 'to_minute': 20,
             'score': 90},
            {'archive': 'worker-arc', 'start': int(wk['start']),
             'role': 'worker', 'from_minute': 12, 'to_minute': 25,
             'score': 80},
        ]
        destination = temp / 'incident-package.zip'
        result = publish_incident(
            archives, nominations, destination, roles=list(ROLES),
            min_revision=2, max_bytes=512 * 1024)
        print('publish:', result)

        # Offline review: only the ZIP and the standard library are needed.
        with zipfile.ZipFile(destination) as package:
            print('members:', sorted(package.namelist()))
            manifest = json.loads(
                package.read('manifest.json').decode('utf-8'))
            for item in manifest['selected']:
                body = package.read('records/%s.bin' % item['role'])
                assert hashlib.sha256(body).hexdigest() == item['sha256']
                assert len(body) == item['length']
                print('verified', item['role'], item['archive'],
                      item['start'], '->', item['sha256'][:12], '...')
        print('incident min example: OK')


if __name__ == '__main__':
    main()
