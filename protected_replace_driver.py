"""Subprocess driver: run ProtectedArchive.replace_domain with a blocking
``before_switch`` callback.

Invoked by ``test_protected_export.py`` to prove that a process dying while
the maintenance callback is waiting (before the atomic manifest switch)
leaves the previous disk registration usable, so a retry with another empty
directory succeeds after reopening.

Usage:
    python -B protected_replace_driver.py CONTROL NAME REPLACEMENT READY_FILE STOP_FILE

The callback creates READY_FILE once the new disk material is written and
verified and the prospective survivability check has passed, then waits for
STOP_FILE and exits with status 42 at the callback point (the switch has not
happened).
"""
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from redacted_export import ProtectedArchive  # noqa: E402


def main(argv):
    if len(argv) != 6:
        print('usage: protected_replace_driver.py CONTROL NAME REPLACEMENT '
              'READY_FILE STOP_FILE', file=sys.stderr)
        return 2
    control_root, name, replacement, ready_file, stop_file = argv[1:6]

    archive = ProtectedArchive(control_root)

    def before_switch():
        Path(ready_file).write_text('inside-before-switch\n', encoding='utf-8')
        deadline = time.monotonic() + 120
        while not os.path.exists(stop_file):
            if time.monotonic() > deadline:
                print('replace driver: timed out waiting for stop file',
                      file=sys.stderr)
                return 30
            time.sleep(0.05)
        # Hard exit exactly at the callback, before the manifest switch.
        os._exit(42)

    archive.replace_domain(name, replacement, before_switch=before_switch)
    print('replace driver: switch completed unexpectedly', file=sys.stderr)
    return 3


if __name__ == '__main__':
    raise SystemExit(main(sys.argv))
