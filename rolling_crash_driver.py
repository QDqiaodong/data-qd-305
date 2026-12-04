"""Subprocess driver: run one crashing RollingExport.advance.

Invoked by ``test_rolling_export.py`` as a separate writer process so the
test can prove that a hard process exit before the commit point leaves the
previous complete commit visible after independent reopening.

Usage:
    python -B rolling_crash_driver.py <export_root> <source_path> <end> <trigger>
"""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from redacted_export import RollingExport  # noqa: E402
from rolling_scenario import CrashSource  # noqa: E402


def main(argv):
    if len(argv) != 5:
        print('usage: rolling_crash_driver.py ROOT SOURCE END TRIGGER', file=sys.stderr)
        return 2
    root, source_path, end_text, trigger_text = argv[1:5]
    end = int(end_text)
    trigger = int(trigger_text)

    export = RollingExport(root)
    with open(source_path, 'rb') as raw:
        source = CrashSource(raw, trigger=trigger, mode='exit')
        # This call never returns: the wrapper calls os._exit(42) once the
        # bounded read has delivered the bytes covering the cross record.
        export.advance(source, end, final=False, chunk_size=65536)
    print('crash driver: advance returned unexpectedly', file=sys.stderr)
    return 3


if __name__ == '__main__':
    raise SystemExit(main(sys.argv))
