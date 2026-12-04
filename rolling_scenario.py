"""Synthetic log scenario for RollingExport verification.

All tokens and records are synthetic.  The layout exercises the required
chain:

* complete old-vocabulary records first;
* a cross-cut record whose first half is observed before ``rotate``;
* an old-vocabulary long/short overlapping pair (``over`` / ``overlong``)
  with the cut inside the selected long match;
* a new-vocabulary match (``newrule``) in the record's post-cut half;
* many short-token high-frequency records whose raw size stays below 1 MiB
  while the redacted body grows past 4 MiB.

The module is imported by the in-process tests and by
``rolling_crash_driver.py`` running in a separate process.
"""
import os
import threading

from redacted_export import MARKER, RollingExport

V1_LITERALS = [b'alpha', b'beta', b'over', b'overlong']
V2_LITERALS = [b'newrule', b'x']

BIG_RECORD_RAW = 4000          # x's per high-frequency record
BIG_RECORD_COUNT = 110         # 112 records in the retry batch (<= 128)
SMALL_BIG_COUNT = 4


def make_layout(big_count=BIG_RECORD_COUNT, big_raw=BIG_RECORD_RAW):
    r1 = b'alpha first record\n'
    r2 = b'beta second record\n'

    cross_head = b'cross-rec:'          # 10 bytes, no rule substring
    long_pair = b'overlong'             # v1 long token, overlaps short 'over'
    cut_inside_long = 4                 # cut after the first 4 bytes ('over')
    cross_mid = b'long-mid-'            # bytes after the consumed long match
    new_token = b'newrule'              # v2-only token in the post-cut half
    cross_tail = b'-tail\n'

    rcross = cross_head + long_pair + cross_mid + new_token + cross_tail
    r3 = b'newrule record three\n'
    big_record = b'x' * big_raw + b'\n'

    split = len(cross_head) + cut_inside_long
    cross_start = len(r1) + len(r2)
    cut = cross_start + split

    prefix = r1 + r2 + rcross[:split]
    remainder = rcross[split:] + r3 + big_record * big_count
    full = prefix + remainder

    expected_cross = (
        cross_head + MARKER + cross_mid + MARKER + cross_tail
    )
    expected_r1 = MARKER + b' first record\n'
    expected_r2 = MARKER + b' second record\n'
    expected_r3 = MARKER + b' record three\n'
    expected_big = MARKER * big_raw + b'\n'

    last_big_start = len(full) - len(big_record)

    return {
        'r1': r1,
        'r2': r2,
        'rcross': rcross,
        'r3': r3,
        'big_record': big_record,
        'big_count': big_count,
        'prefix': prefix,
        'remainder': remainder,
        'full': full,
        'cross_start': cross_start,
        'r3_start': cross_start + len(rcross),
        'cut': cut,
        'e2': len(full),
        'last_big_start': last_big_start,
        'expected_cross': expected_cross,
        'expected_r1': expected_r1,
        'expected_r2': expected_r2,
        'expected_r3': expected_r3,
        'expected_big': expected_big,
        'retry_record_count': 2 + big_count,
        'retry_raw_bytes': len(rcross) + len(r3) + big_count * len(big_record),
        'retry_redacted_bytes': (
            len(expected_cross) + len(expected_r3)
            + big_count * len(expected_big)
        ),
    }


def setup_export(root, source_path, big_count=SMALL_BIG_COUNT, big_raw=BIG_RECORD_RAW):
    """Build the phase-1 source and commit/rotate the prefix chain.

    Writes the source prefix (old records plus the cross record's first
    half), initializes the export with vocabulary 1, advances to the cut
    bound, rotates to vocabulary 2 at that observed end, and appends the
    phase-2 bytes (rest of the cross record, the new record and the
    high-frequency records) to the source file.
    """
    root = os.fspath(root)
    source_path = os.fspath(source_path)
    layout = make_layout(big_count=big_count, big_raw=big_raw)

    with open(source_path, 'wb') as handle:
        handle.write(layout['prefix'])

    export = RollingExport(root)
    export.initialize(V1_LITERALS)
    with open(source_path, 'rb') as source:
        state = export.advance(source, layout['cut'], chunk_size=37)
    if state['committed_offset'] != layout['cross_start']:
        raise AssertionError('phase-1 commit boundary mismatch: %r' % (state,))
    state = export.rotate(V2_LITERALS)
    if state['cut'] != layout['cut']:
        raise AssertionError('cut mismatch: %r' % (state,))

    with open(source_path, 'ab') as handle:
        handle.write(layout['remainder'])
    return layout


class CrashSource:
    """Seekable binary source wrapper with a controllable mid-batch failure.

    The trigger counts bytes returned through ``read`` (metered by actual
    delivered chunks).  Once the trigger is reached the wrapper either
    hard-exits the process (``mode='exit'``), blocks on ``hold_event`` until
    released and then raises the preserved synthetic OSError
    (``mode='hold'``), or raises immediately (``mode='raise'``).
    """

    def __init__(self, raw, trigger=0, mode='raise', hold_event=None, reached_event=None):
        self.raw = raw
        self.trigger = trigger
        self.mode = mode
        self.delivered = 0
        self._hold_event = hold_event
        self._reached_event = reached_event
        self._fired = False

    def seek(self, offset, whence=0):
        return self.raw.seek(offset, whence)

    def tell(self):
        return self.raw.tell()

    def close(self):
        return self.raw.close()

    def read(self, size=-1):
        chunk = self.raw.read(size)
        if chunk:
            self.delivered += len(chunk)
        if not self._fired and self.delivered >= self.trigger:
            self._fired = True
            if self._reached_event is not None:
                self._reached_event.set()
            if self.mode == 'exit':
                os._exit(42)
            if self.mode == 'hold' and self._hold_event is not None:
                self._hold_event.wait(30)
            raise OSError('synthetic transport stopped')
        return chunk
