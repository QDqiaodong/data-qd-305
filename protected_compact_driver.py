"""Subprocess driver: run ProtectedArchive.compact with a blocking
``before_switch`` callback.

Invoked by ``test_compact_export.py`` (and the acceptance walkthrough) to
prove that a process dying while the compact maintenance callback is waiting
(after the new target material is written and verified, before the atomic
archive manifest switch) leaves the old registration usable, so a retry with
the same request and the same target directories succeeds after reopening.

Usage:
    python -B protected_compact_driver.py CONTROL REQUEST_JSON READY_FILE STOP_FILE

REQUEST_JSON is a UTF-8 JSON object::

    {"expired_ranges": [[start, end], ...],
     "domains": {"disk-a": "/abs/target-a", ...}}

The callback creates READY_FILE once target verification has completed and
then waits for STOP_FILE and exits with status 42 at the callback point (the
switch has not happened).  On success the driver prints the compact result
JSON and exits 0.
"""
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from redacted_export import ProtectedArchive  # noqa: E402


def main(argv):
    if len(argv) != 5:
        print('usage: protected_compact_driver.py CONTROL REQUEST_JSON '
              'READY_FILE STOP_FILE', file=sys.stderr)
        return 2
    control_root, request_json, ready_file, stop_file = argv[1:5]

    request = json.loads(Path(request_json).read_text(encoding='utf-8'))
    expired_ranges = request['expired_ranges']
    domains = request['domains']

    archive = ProtectedArchive(control_root)

    def before_switch():
        Path(ready_file).write_text(
            'inside-compact-before-switch\n', encoding='utf-8')
        deadline = time.monotonic() + 120
        while not os.path.exists(stop_file):
            if time.monotonic() > deadline:
                print('compact driver: timed out waiting for stop file',
                      file=sys.stderr)
                return 30
            time.sleep(0.05)
        # Hard exit exactly at the callback, before the manifest switch.
        os._exit(42)

    result = archive.compact(expired_ranges, domains,
                             before_switch=before_switch)
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv))
