"""Publish a byte stream after redacting literal tokens across read boundaries.

``Redactor.publish`` keeps the original whole-file publishing behaviour:
arbitrary binary input, replacement counting and atomic whole-file output.

``RollingExport`` adds batched, resumable, revisioned export delivery:

* ``initialize(literals)`` creates version 1 in an empty trusted directory;
  reopening is simply ``RollingExport(root)``.
* ``advance(source, end, final=..., chunk_size=...)`` reads the confirmed
  range ``[committed_offset, end)`` of an append-only source, redacts whole
  LF-delimited records and publishes the batch together with the new offsets
  and end state in one atomic manifest replacement.
* ``rotate(literals)`` registers the single half-open cut at the current
  ``observed_end`` and switches later matching to vocabulary version 2.
* ``read_page(...)`` serves consecutive committed records from the export
  directory alone, with explicit stop reasons and revision policy.
"""
import json
import os
import shutil
import struct
import tempfile
from pathlib import Path
from tempfile import NamedTemporaryFile


MARKER = b'[REDACTED]'
MAX_READ = 1024 * 1024

# Limits shared with the fixed-vocabulary Redactor.
MAX_LITERALS = 256
MAX_TOKEN_LEN = 256

# Rolling export limits.
MAX_RECORD_BYTES = 8 * 1024              # one raw record including its LF
MAX_OBSERVED_BYTES = 256 * 1024 * 1024   # per export, raw source bytes
MAX_COMMITTED_RECORDS = 100_000          # per export
MAX_ADVANCE_BYTES = 1024 * 1024          # per advance, from committed_offset
MAX_ADVANCE_RECORDS = 128               # per advance, completed records
PAGE_MAX_RECORDS = 64
PAGE_MAX_BYTES = 256 * 1024

_MANIFEST_NAME = 'export.json'
_VOCAB1_NAME = 'vocab-1.bin'
_VOCAB2_NAME = 'vocab-2.bin'
_BATCHES_DIR = 'batches'
_STAGING_DIR = '.staging'
_MANIFEST_FORMAT = 'rolling-export/1'


class Redactor:
    def __init__(self, literals):
        by_prefix = {}
        count = 0
        for token in literals:
            count += 1
            if count > 256 or not isinstance(token, bytes) or not 1 <= len(token) <= 256:
                raise ValueError('expected at most 256 literal byte strings of length 1–256')
            by_prefix.setdefault(token[0], set()).add(token)
        self._rules = {key: sorted(group, key=len, reverse=True) for key, group in by_prefix.items()}
        self._lookahead = max((len(group[0]) for group in self._rules.values()), default=1) - 1

    def _process(self, data, safe):
        output = bytearray()
        replaced = offset = 0
        while offset < safe:
            first = data[offset]
            for token in self._rules.get(first, ()):
                if data.startswith(token, offset):
                    output.extend(MARKER)
                    offset += len(token)
                    replaced += 1
                    break
            else:
                output.append(first)
                offset += 1
        return output, data[offset:], replaced

    def publish(self, source, destination, *, chunk_size=65536):
        """Return the number of substitutions in the newly committed export."""
        if type(chunk_size) is not int or not 1 <= chunk_size <= MAX_READ:
            raise ValueError('invalid chunk size')
        target = Path(destination)
        staged = None
        replacements = 0
        try:
            with NamedTemporaryFile(mode='wb', prefix='.redacted-', dir=target.parent, delete=False) as out:
                staged = Path(out.name)
                pending = b''
                while True:
                    chunk = source.read(chunk_size)
                    if not isinstance(chunk, bytes) or len(chunk) > chunk_size:
                        raise ValueError('expected bounded binary reads')
                    data = pending + chunk
                    safe = len(data) - self._lookahead if chunk else len(data)
                    output, pending, changed = self._process(data, safe)
                    out.write(output)
                    replacements += changed
                    if not chunk:
                        break
                out.flush()
                os.fsync(out.fileno())
            os.replace(staged, target)
            return replacements
        finally:
            if staged is not None:
                staged.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Rolling export helpers
# ---------------------------------------------------------------------------

def _validate_literals(literals, *, forbid_lf):
    tokens = []
    count = 0
    for token in literals:
        count += 1
        if count > MAX_LITERALS or not isinstance(token, bytes) or not 1 <= len(token) <= MAX_TOKEN_LEN:
            raise ValueError('expected at most 256 literal byte strings of length 1–256')
        if forbid_lf and b'\n' in token:
            raise ValueError('rolling export literals must not contain LF')
        tokens.append(token)
    return tokens


def _encode_literals(literals):
    """Length-prefixed binary vocabulary blob (arbitrary bytes per token)."""
    out = bytearray()
    for token in _validate_literals(literals, forbid_lf=True):
        out += struct.pack('>H', len(token))
        out += token
    return bytes(out)


def _decode_literals(blob):
    tokens = []
    i = 0
    n = len(blob)
    while i < n:
        if i + 2 > n:
            raise ValueError('corrupt vocabulary file')
        (length,) = struct.unpack_from('>H', blob, i)
        i += 2
        if length == 0 or i + length > n:
            raise ValueError('corrupt vocabulary file')
        tokens.append(blob[i:i + length])
        i += length
    return tokens


def _build_rule_map(literals):
    """Map first byte -> tokens sorted by descending length (same-start longest)."""
    by_prefix = {}
    for token in _validate_literals(literals, forbid_lf=False):
        by_prefix.setdefault(token[0], set()).add(token)
    return {key: sorted(group, key=len, reverse=True) for key, group in by_prefix.items()}


def _redact_record(record, record_start, cut, rules_v1, rules_v2):
    """Redact one complete record with cut-selected vocabularies.

    The scan is always leftmost with the longest matching token at the current
    position.  The vocabulary is chosen by the absolute position of the
    current match start: positions ``< cut`` use version 1, the rest version 2
    (version 1 for every position when no cut exists).  A match that has been
    selected is consumed in full even when the cut falls inside it; scanning
    resumes at the next unconsumed position with that position's vocabulary.
    """
    output = bytearray()
    i = 0
    size = len(record)
    while i < size:
        absolute = record_start + i
        if cut is None or absolute < cut:
            rules = rules_v1
        else:
            rules = rules_v2
        first = record[i]
        for token in rules.get(first, ()):
            if record.startswith(token, i):
                output.extend(MARKER)
                i += len(token)
                break
        else:
            output.append(first)
            i += 1
    return bytes(output)


def _fsync_directory(path):
    try:
        fd = os.open(str(path), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        # Some filesystems do not support directory fsync; durability of the
        # file contents and the atomic rename/replace still holds.
        pass
    finally:
        os.close(fd)


class RollingExport:
    """A single trusted local directory holding one resumable rolling export."""

    def __init__(self, root):
        self.root = Path(root)

    # -- manifest / state ---------------------------------------------------

    def _manifest_path(self):
        return self.root / _MANIFEST_NAME

    def _load_manifest(self):
        try:
            with self._manifest_path().open('rb') as handle:
                manifest = json.load(handle)
        except FileNotFoundError:
            raise ValueError('RollingExport is not initialized; call initialize(literals)')
        except json.JSONDecodeError as error:
            raise ValueError('invalid export manifest') from error
        if not isinstance(manifest, dict) or manifest.get('format') != _MANIFEST_FORMAT:
            raise ValueError('invalid export manifest')
        return manifest

    def _write_manifest_atomic(self, manifest):
        self.root.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix='.export-', suffix='.tmp', dir=str(self.root))
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, 'wb') as handle:
                handle.write(json.dumps(manifest, separators=(',', ':'), sort_keys=True).encode('utf-8'))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self._manifest_path())
            _fsync_directory(self.root)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise

    def state(self):
        """Return the four public offsets/flags for the committed export."""
        manifest = self._load_manifest()
        return {
            'observed_end': manifest['observed_end'],
            'committed_offset': manifest['committed_offset'],
            'cut': manifest['cut'],
            'final': manifest['final'],
        }

    # -- lifecycle -----------------------------------------------------------

    def initialize(self, literals):
        """Create version 1 in an empty directory and return the initial state."""
        root = self.root
        root.mkdir(parents=True, exist_ok=True)
        if self._manifest_path().exists():
            raise ValueError('export already initialized in this directory')
        if any(root.iterdir()):
            raise ValueError('initialize requires an empty directory')
        # Validates count/length/types and the no-LF rule before writing.
        encoded = _encode_literals(literals)
        self._atomic_write_file(root / _VOCAB1_NAME, encoded)
        manifest = {
            'format': _MANIFEST_FORMAT,
            'observed_end': 0,
            'committed_offset': 0,
            'cut': None,
            'final': False,
            'final_end': None,
            'revision': 1,
            'record_count': 0,
            'batch_seq': 0,
            'batches': [],
        }
        self._write_manifest_atomic(manifest)
        return self.state()

    def _atomic_write_file(self, path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix='.vocab-', dir=str(path.parent))
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, 'wb') as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, path)
            _fsync_directory(path.parent)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise

    def rotate(self, literals):
        """Register the cut at observed_end and switch to vocabulary version 2."""
        manifest = self._load_manifest()
        if manifest['final']:
            raise ValueError('cannot rotate after the export is final')
        if manifest['cut'] is not None:
            raise ValueError('revision can switch from version 1 to version 2 only once')
        encoded = _encode_literals(literals)
        cut = manifest['observed_end']
        # Vocabulary is durable before the manifest advertises the new cut.
        self._atomic_write_file(self.root / _VOCAB2_NAME, encoded)
        manifest['cut'] = cut
        manifest['revision'] = 2
        self._write_manifest_atomic(manifest)
        return self.state()

    # -- batch advancement --------------------------------------------------

    def advance(self, source, end, final=False, chunk_size=65536):
        """Read ``[committed_offset, end)`` and commit the completed records.

        Returns the committed ``state()``.  The whole batch (redacted record
        bytes, per-record metadata, offsets and end flag) becomes visible to
        readers only through the single atomic manifest replacement.
        """
        if type(chunk_size) is not int or not 1 <= chunk_size <= MAX_READ:
            raise ValueError('invalid chunk size')
        if isinstance(end, bool) or not isinstance(end, int) or end < 0:
            raise ValueError('invalid end')
        if not isinstance(final, bool):
            raise ValueError('invalid final flag')

        manifest = self._load_manifest()
        observed_end = manifest['observed_end']
        committed_offset = manifest['committed_offset']
        cut = manifest['cut']
        is_final = manifest['final']

        # A finalized export accepts only a retry of the exact ending request.
        if is_final:
            if not final or end != manifest.get('final_end'):
                raise ValueError('export is final; only the original final request may be retried')
            return self.state()

        if end < observed_end:
            raise ValueError('end must not be smaller than observed_end')
        if end > MAX_OBSERVED_BYTES:
            raise ValueError('export may observe at most 256 MiB of raw source bytes')
        if end - committed_offset > MAX_ADVANCE_BYTES:
            raise ValueError('one advance may receive at most 1 MiB from committed_offset')
        if manifest['record_count'] >= MAX_COMMITTED_RECORDS:
            raise ValueError('export may commit at most 100,000 records')

        rules_v1 = _build_rule_map(_decode_literals((self.root / _VOCAB1_NAME).read_bytes()))
        rules_v2 = None
        if cut is not None:
            rules_v2 = _build_rule_map(_decode_literals((self.root / _VOCAB2_NAME).read_bytes()))

        staging_root = self.root / _STAGING_DIR
        staging_root.mkdir(parents=True, exist_ok=True)
        # Single-writer contract: discard staging leftovers from dead attempts.
        shutil.rmtree(staging_root, ignore_errors=True)
        staging_root.mkdir(parents=True, exist_ok=True)

        seq = manifest['batch_seq'] + 1
        stage = None
        seg = None
        entries = []
        new_records = 0
        bytes_read = 0
        wanted_total = end - committed_offset
        record_start = committed_offset
        pending = bytearray()

        try:
            # Retries always restart from the durable committed boundary.
            source.seek(committed_offset)

            while bytes_read < wanted_total:
                remaining = wanted_total - bytes_read
                wanted = chunk_size if chunk_size < remaining else remaining
                chunk = source.read(wanted)
                if not isinstance(chunk, bytes):
                    raise ValueError('expected bounded binary reads')
                if len(chunk) > wanted:
                    raise ValueError('source read exceeded the requested bounded size')
                if len(chunk) == 0:
                    raise ValueError(
                        'truncated source: %d byte(s) missing before confirmed end=%d'
                        % (wanted_total - bytes_read, end)
                    )
                bytes_read += len(chunk)

                # Frame LF-delimited records directly inside this chunk using
                # offsets (no shrinking slices of the whole chunk), so the
                # live Python footprint stays at one request buffer plus one
                # record and its redaction.
                chunk_pos = 0
                while chunk_pos < len(chunk):
                    newline = chunk.find(b'\n', chunk_pos)
                    if newline < 0:
                        part = chunk[chunk_pos:]
                        if len(pending) + len(part) > MAX_RECORD_BYTES:
                            raise ValueError('raw record exceeds 8 KiB including LF')
                        pending.extend(part)
                        chunk_pos = len(chunk)
                        break
                    line = chunk[chunk_pos:newline + 1]
                    if len(pending) + len(line) > MAX_RECORD_BYTES:
                        raise ValueError('raw record exceeds 8 KiB including LF')
                    pending.extend(line)
                    chunk_pos = newline + 1

                    record = bytes(pending)
                    pending.clear()
                    if seg is None:
                        stage = tempfile.mkdtemp(prefix='b%06d-' % seq, dir=str(staging_root))
                        seg = open(Path(stage) / 'data.bin', 'wb')
                    self._emit_record(
                        record, record_start, cut, rules_v1, rules_v2, seg, entries
                    )
                    record_start += len(record)
                    new_records += 1
                    if new_records > MAX_ADVANCE_RECORDS:
                        raise ValueError('one advance may complete at most 128 records')

            tail = bytes(pending)
            if final and tail:
                if len(tail) > MAX_RECORD_BYTES:
                    raise ValueError('raw record exceeds 8 KiB')
                if seg is None:
                    stage = tempfile.mkdtemp(prefix='b%06d-' % seq, dir=str(staging_root))
                    seg = open(Path(stage) / 'data.bin', 'wb')
                self._emit_record(
                    tail, record_start, cut, rules_v1, rules_v2, seg, entries
                )
                record_start += len(tail)
                new_records += 1
                if new_records > MAX_ADVANCE_RECORDS:
                    raise ValueError('one advance may complete at most 128 records')

            if manifest['record_count'] + new_records > MAX_COMMITTED_RECORDS:
                raise ValueError('export may commit at most 100,000 records')

            batch_ref = None
            if seg is not None:
                seg.flush()
                os.fsync(seg.fileno())
                seg.close()
                seg = None

                index_path = Path(stage) / 'index.json'
                with index_path.open('wb') as handle:
                    handle.write(json.dumps(entries, separators=(',', ':')).encode('utf-8'))
                    handle.flush()
                    os.fsync(handle.fileno())

                batches_dir = self.root / _BATCHES_DIR
                batches_dir.mkdir(parents=True, exist_ok=True)
                batch_name = 'b%06d' % seq
                batch_dir = batches_dir / batch_name
                # A same-named directory can only be an orphan from a process
                # that died after the directory rename but before the manifest
                # commit; no committed manifest references it.
                shutil.rmtree(batch_dir, ignore_errors=True)
                os.rename(stage, batch_dir)
                stage = None
                _fsync_directory(batches_dir)
                batch_ref = {'dir': batch_name, 'records': new_records}

            new_manifest = dict(manifest)
            new_manifest['observed_end'] = end
            new_manifest['committed_offset'] = record_start
            new_manifest['final'] = final
            if final:
                new_manifest['final_end'] = end
            new_manifest['record_count'] = manifest['record_count'] + new_records
            if batch_ref is not None:
                new_manifest['batch_seq'] = seq
                new_manifest['batches'] = manifest['batches'] + [batch_ref]

            # Single atomic commit point: readers see either the old manifest
            # (previous complete commit) or the new one referencing this batch.
            self._write_manifest_atomic(new_manifest)
            return self.state()
        except BaseException:
            if seg is not None:
                seg.close()
            if stage is not None:
                shutil.rmtree(stage, ignore_errors=True)
            raise

    def _emit_record(self, record, start, cut, rules_v1, rules_v2, seg, entries):
        approved_revision = 1 if cut is None or start < cut else 2
        redacted = _redact_record(record, start, cut, rules_v1, rules_v2)
        data_offset = seg.tell()
        seg.write(redacted)
        entries.append({
            'start': start,
            'end': start + len(record),
            'revision': approved_revision,
            'off': data_offset,
            'len': len(redacted),
        })

    # -- reading -------------------------------------------------------------

    def read_page(self, offset, min_revision, max_records, max_bytes):
        """Read consecutive whole records from one committed export.

        Stops at the first applicable condition in this order:
        boundary (``eof``/``awaiting_input``), record quota
        (``record_limit``), revision policy (``policy_blocked``), byte quota
        (``byte_limit``).  ``next_offset`` is the original source offset of
        the first undelivered record (or ``committed_offset`` at the boundary).
        """
        if type(min_revision) is not int or min_revision not in (1, 2):
            raise ValueError('min_revision must be 1 or 2')
        if type(max_records) is not int or not 1 <= max_records <= PAGE_MAX_RECORDS:
            raise ValueError('max_records must be between 1 and 64')
        if type(max_bytes) is not int or not 1 <= max_bytes <= PAGE_MAX_BYTES:
            raise ValueError('max_bytes must be between 1 and 256 KiB')
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError('invalid offset')

        manifest = self._load_manifest()
        committed_offset = manifest['committed_offset']

        refs = []
        for batch in manifest['batches']:
            index_path = self.root / _BATCHES_DIR / batch['dir'] / 'index.json'
            with index_path.open('rb') as handle:
                batch_entries = json.load(handle)
            for entry in batch_entries:
                refs.append((
                    entry['start'],
                    entry['end'],
                    entry['revision'],
                    batch['dir'],
                    entry['off'],
                    entry['len'],
                ))

        if offset == committed_offset:
            index = len(refs)
        else:
            index = None
            for position, ref in enumerate(refs):
                if ref[0] == offset:
                    index = position
                    break
                if ref[0] > offset:
                    break
            if index is None:
                raise ValueError('offset is not a committed record boundary')

        records = []
        byte_budget = max_bytes
        position = index
        next_offset = offset
        reason = None

        while True:
            if position >= len(refs):
                reason = 'eof' if manifest['final'] else 'awaiting_input'
                next_offset = committed_offset
                break

            if len(records) >= max_records:
                reason = 'record_limit'
                next_offset = refs[position][0]
                break

            start, end, revision, batch_dir, data_off, data_len = refs[position]

            if revision < min_revision:
                reason = 'policy_blocked'
                next_offset = start
                break

            if data_len > byte_budget:
                reason = 'byte_limit'
                next_offset = start
                break

            data_path = self.root / _BATCHES_DIR / batch_dir / 'data.bin'
            with data_path.open('rb') as handle:
                handle.seek(data_off)
                data = handle.read(data_len)
            if len(data) != data_len:
                raise OSError('committed record data is truncated')

            records.append({
                'start': start,
                'end': end,
                'data': data,
                'approved_revision': revision,
            })
            byte_budget -= data_len
            position += 1

        return {'records': records, 'next_offset': next_offset, 'reason': reason}
