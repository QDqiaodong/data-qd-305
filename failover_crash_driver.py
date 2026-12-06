"""Subprocess driver: exit inside apply_failover's before_commit callback.

Usage:
    python3 -B failover_crash_driver.py ROOT END

The driver initializes a takeover export at ROOT (reusing an already prepared
directory is supported by passing a second flag), runs plan_failover against
three identical in-memory replicas and then hard-exits inside before_commit,
after every batch file is staged but before the manifest commit takes effect.
All tokens and log lines are synthetic.
"""
import io
import json
import os
import sys
from pathlib import Path

from redacted_export import RollingExport


def main():
    root = Path(sys.argv[1])
    end = int(sys.argv[2])
    payload_path = Path(sys.argv[3])
    data = payload_path.read_bytes()

    export = RollingExport(root)
    sources = {key: io.BytesIO(data) for key in ('a', 'b', 'c')}
    plan = export.plan_failover(sources, end)
    plan_path = root.parent / 'plan.json'
    plan_path.write_text(json.dumps(plan))

    def exit_before_commit():
        os._exit(42)

    fresh_sources = {key: io.BytesIO(data) for key in ('a', 'b', 'c')}
    export.apply_failover(
        fresh_sources, json.loads(plan_path.read_text()),
        before_commit=exit_before_commit)
    raise SystemExit('apply_failover returned despite the exit callback')


if __name__ == '__main__':
    main()
