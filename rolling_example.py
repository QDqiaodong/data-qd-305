"""Minimal runnable example for RollingExport (standard library only).

Run:
    python3 -B rolling_example.py

It builds a tiny synthetic log in a temporary directory, advances a batch
that ends inside a cross-cut record, switches vocabulary once, survives a
simulated source failure by reopening and retrying, and reads pages while
showing every stop reason.
"""
import io
import tempfile
from pathlib import Path

from redacted_export import RollingExport, MARKER


class FlakySource(io.BytesIO):
    """Raises a real OSError once, after the first bounded read."""

    def __init__(self, data, fail_after_reads=1):
        super().__init__(data)
        self._reads = 0
        self._fail_after_reads = fail_after_reads

    def read(self, size=-1):
        self._reads += 1
        if self._reads == self._fail_after_reads:
            raise OSError('synthetic transport stopped')
        return super().read(size)


def main():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / 'export'
        source_path = Path(tmp) / 'logs.raw'

        old_vocab = [b'order', b'order-id']          # long/short overlap pair
        new_vocab = [b'invoice']

        old_records = b'order-id=1 status=ok\norder=2 note\n'
        # The cut is placed inside the long match 'order-id' of the record
        # below: 'order' (the short overlapping token) is its first five bytes.
        cross_record = b'order-id=cross invoice=9\n'
        split = len(b'order')                        # cut after the short token
        cut_end = len(old_records) + split
        phase1 = old_records + cross_record[:split]
        phase2 = cross_record[split:] + b'invoice=3 paid\n'
        source_path.write_bytes(phase1 + phase2)
        end = len(phase1 + phase2)

        # 1) Create version 1 and submit the first batch.
        export = RollingExport(root)
        print('initialize:', export.initialize(old_vocab))
        with source_path.open('rb') as src:
            print('advance #1:', export.advance(src, cut_end, chunk_size=16))

        # 2) Switch to version 2 at the observed end (inside the cross record).
        print('rotate:', export.rotate(new_vocab))

        # 3) A source error before the batch commits: reopen and retry.
        cross_start = len(old_records)
        flaky = FlakySource(source_path.read_bytes())
        try:
            export.advance(flaky, end, chunk_size=16)
        except OSError as error:
            print('advance failed with preserved I/O error:', error)

        reopened = RollingExport(root)              # independent reopen
        print('state after failed attempt/reopen:', reopened.state())
        with source_path.open('rb') as src:
            print('retry advance:', reopened.advance(src, end, chunk_size=16))

        # 4) Read the cross-cut record under revision 1 (it is approved as 1
        #    because its start is before the cut; both vocabularies were used
        #    inside the record).
        page = reopened.read_page(cross_start, min_revision=1,
                                  max_records=64, max_bytes=256 * 1024)
        cross = page['records'][0]
        print('cross record:', cross['data'], 'revision=', cross['approved_revision'])

        # The same offset under min_revision=2 stops before that record.
        blocked = reopened.read_page(cross_start, min_revision=2,
                                     max_records=64, max_bytes=256 * 1024)
        print('policy page:', blocked['reason'], 'records=', len(blocked['records']),
              'next_offset=', blocked['next_offset'])

        # A byte budget smaller than the next record keeps the cursor fixed.
        tiny = reopened.read_page(cross_start, min_revision=1,
                                  max_records=64, max_bytes=10)
        print('tiny byte page:', tiny['reason'], 'records=', len(tiny['records']),
              'next_offset=', tiny['next_offset'])

        # Paginate the rest; at the committed boundary a non-final export
        # reports awaiting_input.
        cursor = 0
        total = 0
        while True:
            page = reopened.read_page(cursor, 1, 64, 256 * 1024)
            total += len(page['records'])
            cursor = page['next_offset']
            print('page stop:', page['reason'], 'delivered=', len(page['records']),
                  'cursor=', cursor)
            if page['reason'] in ('eof', 'awaiting_input'):
                break

        # 5) Explicit finish: append a trailing record without LF to the same
        #    append-only source and close the export at the new bound.
        trailing = b'last line without newline'
        with source_path.open('ab') as handle:
            handle.write(trailing)
        final_end = end + len(trailing)
        with source_path.open('rb') as src:
            print('finalize:', reopened.advance(src, final_end, final=True))
        final_page = reopened.read_page(0, 1, 64, 256 * 1024)
        print('final page stop:', final_page['reason'],
              'records=', len(final_page['records']),
              'last data=', final_page['records'][-1]['data'])


if __name__ == '__main__':
    main()
