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
* ``plan_failover(...)`` prechecks the quorum-confirmable prefix of three
  possibly truncated or forked log replicas without modifying the export.
* ``apply_failover(...)`` publishes the proven prefix through the takeover
  entry, reusing the same batches, manifest and page format as ``advance``.
"""
import hashlib
import json
import os
import re
import shutil
import struct
import tempfile
import zipfile
from bisect import bisect_right
from collections.abc import Mapping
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

# Three-replica quorum failover.
_FAILOVER_KEYS = ('a', 'b', 'c')
_FAILOVER_PLAN_FORMAT = 'rolling-failover-plan/1'
_FAILOVER_MAX_BATCHES = 1024        # non-empty batches per takeover export


def _validate_page_arguments(offset, min_revision, max_records, max_bytes):
    """Shared parameter contract for RollingExport.read_page and
    ProtectedArchive.read_page (same ranges and validation order)."""
    if type(min_revision) is not int or min_revision not in (1, 2):
        raise ValueError('min_revision must be 1 or 2')
    if type(max_records) is not int or not 1 <= max_records <= PAGE_MAX_RECORDS:
        raise ValueError('max_records must be between 1 and 64')
    if type(max_bytes) is not int or not 1 <= max_bytes <= PAGE_MAX_BYTES:
        raise ValueError('max_bytes must be between 1 and 256 KiB')
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError('invalid offset')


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
        # Same-handle replay cache of plans that already committed successfully.
        self._failover_cache = []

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
            'observed_tail': None,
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
            observed_tail_proof = None
            if tail:
                observed_tail_proof = {
                    'start': record_start,
                    'end': record_start + len(tail),
                    'sha256': hashlib.sha256(tail).hexdigest(),
                }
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
            # Only length and digest of the raw observed tail are persisted.
            new_manifest['observed_tail'] = (
                None if final else observed_tail_proof)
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
        _validate_page_arguments(offset, min_revision, max_records, max_bytes)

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

    # -- failover: three-replica quorum precheck and takeover ---------------

    def plan_failover(self, sources, end, *, final=False, chunk_size=8192):
        """Precheck the quorum-confirmable raw prefix of three log replicas.

        Each replica is split into LF-delimited records independently and a
        record is confirmed only when at least two replicas hold byte-identical
        whole records at the same absolute start; the agreeing pair may change
        from record to record.  The export is never modified.  Returns a JSON
        dictionary that ``apply_failover`` (possibly in another process) can
        use to publish the confirmed prefix.
        """
        if not isinstance(final, bool):
            raise ValueError('invalid final flag')
        manifest = self._load_manifest()
        self._validate_failover_arguments(sources, end, chunk_size)
        if manifest['final']:
            raise ValueError('export is final')
        base_committed = manifest['committed_offset']
        base_observed = manifest['observed_end']
        if end < base_observed:
            raise ValueError('end must not be smaller than observed_end')
        if end > MAX_OBSERVED_BYTES:
            raise ValueError('export may observe at most 256 MiB of raw source bytes')
        if end - base_committed > MAX_ADVANCE_BYTES:
            raise ValueError('one failover request may cover at most 1 MiB')
        if manifest['record_count'] >= MAX_COMMITTED_RECORDS:
            raise ValueError('export may commit at most 100,000 records')

        target = base_committed
        records_out = []
        tail_proof = None
        readers = {}
        heads = {}
        saved_error = []
        reason = 'quorum_gap'
        # A request that reads nothing still observes the durable boundary.
        observed_bound = max(base_observed, base_committed)

        def pull(name):
            reader = readers.get(name)
            if reader is None:
                source = sources[name]
                if source is None:
                    return ('halt', target, target, b'')
                try:
                    reader = _FailoverReplica(
                        name, source, base_committed, end, chunk_size)
                except OSError:
                    # A positioning failure retires this single replica only.
                    heads[name] = ('halt', target, target, b'')
                    return heads[name]
                readers[name] = reader
            item = reader.next_record()
            if reader.value_error is not None and not saved_error:
                saved_error.append(reader.value_error)
            return item

        if end <= base_committed:
            # No new bytes requested: the empty request can complete.
            reason = 'complete'
            target = base_committed
            observed_bound = max(base_observed, base_committed)
        elif all(source is None for source in sources.values()):
            # No replica can offer any proof; nothing is observed beyond the
            # durable boundary, so the empty request completes as a no-op.
            reason = 'complete'
            target = base_committed
            observed_bound = max(base_observed, base_committed)

        if end > base_committed and reason == 'quorum_gap':
            while target < end:
                # Refresh only the replicas whose cached head lies behind the
                # record currently awaiting confirmation.
                for name in _FAILOVER_KEYS:
                    head = heads.get(name)
                    if head is not None and head[0] == 'halt':
                        continue
                    if head is None or head[1] < target:
                        heads[name] = pull(name)
                # A forked replica may vote only when its own record boundary
                # starts exactly at the record awaiting confirmation.
                matches = {}
                for name in _FAILOVER_KEYS:
                    head = heads.get(name)
                    if head is None or head[0] == 'halt' or head[1] != target:
                        continue
                    status, start, stop, data = head
                    digest = hashlib.sha256(data).hexdigest()
                    matches.setdefault((stop, digest), []).append((name, status))

                chosen = None
                for (stop, digest), voters in matches.items():
                    if len(voters) >= 2 and (chosen is None or stop > chosen[0]):
                        chosen = (stop, digest, voters)
                if chosen is None:
                    break  # first unconfirmable start: never cross the gap
                stop, digest, voters = chosen
                statuses = {status for _, status in voters}
                proof = {'start': target, 'end': stop, 'sha256': digest}

                # The winning heads are consumed whole records; drop them so
                # the next round pulls the following boundary from each donor.
                for name, _ in voters:
                    heads.pop(name, None)

                if 'tail' in statuses:
                    if final:
                        # A final, non-empty no-LF tail reaching end is confirmed
                        # as the closing whole record and counted as one.
                        if len(records_out) >= MAX_ADVANCE_RECORDS:
                            raise ValueError(
                                'one failover request may confirm at most '
                                '128 records')
                        records_out.append(proof)
                        target = stop
                        reason = 'complete'
                    else:
                        # Two identical no-LF tails reaching end confirm only
                        # the observed bytes; the committed boundary does not
                        # move, the observed boundary reaches ``stop``.
                        tail_proof = proof
                        reason = 'complete'
                    break

                if len(records_out) >= MAX_ADVANCE_RECORDS:
                    raise ValueError(
                        'one failover request may confirm at most 128 records')
                records_out.append(proof)
                target = stop
            else:
                reason = 'complete'

            if reason == 'quorum_gap':
                # Retain the raw observed parts of every replica that still
                # sits at the unconfirmable start.  A head that already holds
                # a framed (but unconfirmed) record is captured directly; a
                # replica retired at the boundary gets one more read so a
                # premature-EOF tail can surface as well.
                for name in _FAILOVER_KEYS:
                    head = heads.get(name)
                    reader = readers.get(name)
                    if head is None or reader is None:
                        continue
                    status, start, stop, data = head
                    if status != 'halt' and start <= target < stop:
                        reader.observed_suffix += data[target - start:]
                        heads[name] = ('halt', stop, stop, b'')
                    elif status == 'halt' and start == target:
                        saved_pos = reader.pos
                        saved_pending = bytes(reader.pending)
                        saved_done = reader.done
                        extra = pull(name)
                        if extra[0] != 'halt' and extra[1] <= target < extra[2]:
                            reader.observed_suffix += \
                                extra[3][target - extra[1]:]
                        reader.pos = saved_pos
                        reader.pending = bytearray(saved_pending)
                        reader.done = saved_done
                        heads[name] = ('halt', extra[2], extra[2], b'')

        if reason == 'complete':
            if tail_proof is not None:
                # A non-final quorum tail is observed, never committed.
                observed_bound = tail_proof['end']
            else:
                # Records end at the committed boundary; an empty request still
                # reports the previously durable observed boundary.
                observed_bound = max(target, base_observed)
        else:
            # The observed boundary is the furthest position any replica has
            # streamed to, never past ``end``.
            furthest = target
            for reader in readers.values():
                parts = reader.observed_span(target)
                if parts:
                    last_stop = parts[-1][1]
                    if last_stop > furthest:
                        furthest = last_stop
                if reader.pos > furthest:
                    furthest = reader.pos
            observed_bound = min(end, furthest)

            # An observed tail proof covers the whole span
            # ``[target, observed_bound)`` and is trusted only when at least
            # two replicas observed byte-identical bytes over that exact span
            # (a shorter replica cannot vouch for bytes it never saw).  Only
            # length and digest are ever persisted.
            if observed_bound > target:
                span_votes = {}
                for name in _FAILOVER_KEYS:
                    reader = readers.get(name)
                    if reader is None:
                        continue
                    blob = b''
                    for start, stop, data in reader.observed_span(target):
                        if stop <= target:
                            continue
                        blob += data
                    if len(blob) != observed_bound - target:
                        continue
                    span_votes.setdefault(
                        hashlib.sha256(blob).hexdigest(), set()).add(name)
                for digest, voters in span_votes.items():
                    if len(voters) >= 2:
                        tail_proof = {
                            'start': target,
                            'end': observed_bound,
                            'sha256': digest,
                        }
                        break

        if saved_error:
            raise saved_error[0]

        plan_final = bool(final and reason == 'complete'
                          and observed_bound == end)
        plan = {
            'format': _FAILOVER_PLAN_FORMAT,
            'root': str(Path(os.path.abspath(os.fspath(self.root))).resolve()),
            'base': {
                'committed_offset': base_committed,
                'observed_end': base_observed,
                'cut': manifest['cut'],
                'final': False,
                'final_end': manifest.get('final_end'),
                'revision': manifest['revision'],
                'record_count': manifest['record_count'],
                'batch_seq': manifest['batch_seq'],
                'observed_tail': manifest.get('observed_tail'),
            },
            'vocab_cut': manifest['cut'],
            'request_end': end,
            'records': records_out,
            'tail': tail_proof,
            'committed_offset': target,
            'observed_end': observed_bound,
            'reason': reason,
            'final': plan_final,
        }
        return plan

    def apply_failover(self, sources, plan, *, chunk_size=8192,
                       before_commit=None):
        """Publish the prefix proven by a plan produced by ``plan_failover``.

        Every confirmed record and the observed tail are re-fetched from the
        current replicas and checked against the plan's boundaries and raw
        SHA-256 digests; one matching replica per item is sufficient and
        consecutive items may come from different replicas.  The whole commit
        stays atomic: if any item cannot be materialized, nothing advances.
        """
        if before_commit is not None and not callable(before_commit):
            raise ValueError('before_commit must be callable')
        if type(chunk_size) is not int or not 1 <= chunk_size <= 8192:
            raise ValueError('chunk_size must be between 1 and 8192')
        if not isinstance(sources, Mapping) or len(sources) != 3 \
                or frozenset(sources) != frozenset(_FAILOVER_KEYS):
            raise ValueError('sources must map exactly the keys a, b, c')
        if not isinstance(plan, Mapping):
            raise ValueError('invalid failover plan')

        # A plan that already succeeded on this handle may be replayed without
        # touching any source as long as the committed state has not moved.
        replayed = self._replay_committed_plan(plan)
        if replayed is not None:
            return replayed

        manifest = self._load_manifest()
        binding_error = self._plan_binding_error(manifest, plan)
        if binding_error is not None:
            return {'status': binding_error, 'state': self.state()}

        base_committed = manifest['committed_offset']
        base_observed = manifest['observed_end']
        old_tail = manifest.get('observed_tail')
        plan_committed = plan['committed_offset']
        plan_observed = plan['observed_end']
        plan_tail = plan['tail']
        plan_final = bool(plan['final'])

        # Insufficient coverage is rejectable before reading any material.
        if plan_observed < base_observed or plan_committed < base_committed:
            return {'status': 'observed_prefix_conflict',
                    'state': self.state()}

        items, cursor = self._plan_items(plan, base_committed)

        if base_observed > base_committed:
            # The durable proof of the previously observed raw tail must be
            # covered by the first materialized item (a committed record or the
            # newly observed tail).  When the request neither delivers nor
            # re-observes any new byte, the existing boundary already covers it.
            if items:
                first = items[0][1]
                if (not isinstance(old_tail, Mapping)
                        or old_tail.get('start') != base_committed
                        or old_tail.get('end') != base_observed
                        or first['start'] != base_committed
                        or first['end'] < base_observed):
                    return {'status': 'observed_prefix_conflict',
                            'state': self.state()}
            elif plan_observed < base_observed:
                return {'status': 'observed_prefix_conflict',
                        'state': self.state()}

        readers = {}
        heads = {}
        saved_error = []

        def get_reader(name):
            reader = readers.get(name)
            if reader is None:
                source = sources[name]
                if source is None:
                    return None
                try:
                    reader = _FailoverReplica(
                        name, source, base_committed, plan['request_end'],
                        chunk_size)
                except OSError:
                    # A positioning failure retires this single replica only.
                    heads[name] = ('halt', base_committed,
                                   base_committed, b'')
                    return None
                readers[name] = reader
            return reader

        fetched = []
        for index, (kind, proof) in enumerate(items):
            material = None
            for name in _FAILOVER_KEYS:
                reader = get_reader(name)
                if reader is None:
                    continue
                # Drain this replica's sequential stream up to the proof's
                # start; forked records that end before the proof start are
                # skipped but their bytes stay consumed (never re-requested).
                head = heads.get(name)
                while head is None or (head[0] != 'halt'
                                       and head[1] < proof['start']):
                    head = reader.next_record()
                    heads[name] = head
                    if reader.value_error is not None and not saved_error:
                        saved_error.append(reader.value_error)
                status, start, stop, data = head
                if status == 'halt' or start != proof['start']:
                    continue
                if stop == proof['end'] \
                        and hashlib.sha256(data).hexdigest() == proof['sha256']:
                    material = data
                    heads.pop(name, None)
                    break
            if material is None:
                if saved_error:
                    raise saved_error[0]
                return {'status': 'material_unavailable',
                        'state': self.state()}
            if index == 0 and base_observed > base_committed:
                span = base_observed - base_committed
                prefix = material[:span]
                if len(prefix) != span \
                        or hashlib.sha256(prefix).hexdigest() != old_tail['sha256']:
                    return {'status': 'observed_prefix_conflict',
                            'state': self.state()}
            fetched.append(material)

        if saved_error:
            raise saved_error[0]

        new_records = len(plan['records'])
        state_changes = (
            bool(items) or plan_observed != base_observed
            or plan_committed != base_committed or plan_final
        )
        if not state_changes:
            # Nothing to deliver or observe, and the end state is unchanged.
            return {'status': 'committed', 'state': self.state()}

        if manifest['record_count'] + new_records > MAX_COMMITTED_RECORDS:
            raise ValueError('export may commit at most 100,000 records')
        if new_records > 0 and len(manifest['batches']) >= _FAILOVER_MAX_BATCHES:
            raise ValueError(
                'one takeover export may commit at most 1,024 non-empty batches')

        cut = manifest['cut']
        rules_v1 = _build_rule_map(
            _decode_literals((self.root / _VOCAB1_NAME).read_bytes()))
        rules_v2 = None
        if cut is not None:
            rules_v2 = _build_rule_map(
                _decode_literals((self.root / _VOCAB2_NAME).read_bytes()))

        staging_root = self.root / _STAGING_DIR
        staging_root.mkdir(parents=True, exist_ok=True)
        # Single-writer contract: discard leftovers from dead attempts,
        # including files abandoned by a previous apply of this same request.
        shutil.rmtree(staging_root, ignore_errors=True)
        staging_root.mkdir(parents=True, exist_ok=True)

        seq = manifest['batch_seq'] + 1
        stage = None
        seg = None
        entries = []
        try:
            batch_ref = None
            if new_records:
                stage = tempfile.mkdtemp(prefix='b%06d-' % seq,
                                         dir=str(staging_root))
                seg = open(Path(stage) / 'data.bin', 'wb')
                for (kind, proof), material in zip(items, fetched):
                    if kind == 'record':
                        self._emit_record(
                            material, proof['start'], cut,
                            rules_v1, rules_v2, seg, entries)
                seg.flush()
                os.fsync(seg.fileno())
                seg.close()
                seg = None

                with (Path(stage) / 'index.json').open('wb') as handle:
                    handle.write(json.dumps(
                        entries, separators=(',', ':')).encode('utf-8'))
                    handle.flush()
                    os.fsync(handle.fileno())

                batches_dir = self.root / _BATCHES_DIR
                batches_dir.mkdir(parents=True, exist_ok=True)
                batch_dir = batches_dir / ('b%06d' % seq)
                shutil.rmtree(batch_dir, ignore_errors=True)
                os.rename(stage, batch_dir)
                stage = None
                _fsync_directory(batches_dir)
                batch_ref = {'dir': 'b%06d' % seq, 'records': new_records}

            new_manifest = dict(manifest)
            new_manifest['observed_end'] = plan_observed
            new_manifest['committed_offset'] = plan_committed
            # Only length and digest of the raw observed tail are persisted;
            # observed bytes are never written to disk as raw content.
            new_manifest['observed_tail'] = (
                dict(plan_tail) if plan_tail is not None else None)
            new_manifest['final'] = plan_final
            if plan_final:
                new_manifest['final_end'] = plan_observed
            new_manifest['record_count'] = \
                manifest['record_count'] + new_records
            if batch_ref is not None:
                new_manifest['batch_seq'] = seq
                new_manifest['batches'] = manifest['batches'] + [batch_ref]

            # Everything is staged and verified; the commit is not yet live.
            if before_commit is not None:
                before_commit()
            self._write_manifest_atomic(new_manifest)
        except BaseException:
            if seg is not None:
                seg.close()
            if stage is not None:
                shutil.rmtree(stage, ignore_errors=True)
            raise

        result = {'status': 'committed', 'state': self.state()}
        self._failover_cache.append({
            'plan': plan,
            'post': self._manifest_binding_signature(new_manifest),
            'result': result,
        })
        return result

    def _validate_failover_arguments(self, sources, end, chunk_size):
        if not isinstance(sources, Mapping) or len(sources) != 3 \
                or frozenset(sources) != frozenset(_FAILOVER_KEYS):
            raise ValueError('sources must map exactly the keys a, b, c')
        if type(end) is not int or end < 0:
            raise ValueError('invalid end')
        if type(chunk_size) is not int or not 1 <= chunk_size <= 8192:
            raise ValueError('chunk_size must be between 1 and 8192')

    def _plan_binding_error(self, manifest, plan):
        """Return ``stale_plan`` for a valid plan bound to superseded state.

        Malformed or foreign plans are caller bugs and raise ``ValueError``.
        """
        if plan.get('format') != _FAILOVER_PLAN_FORMAT:
            raise ValueError('invalid failover plan')
        planned_root = plan.get('root')
        if not isinstance(planned_root, str) or Path(planned_root).resolve() \
                != Path(os.path.abspath(os.fspath(self.root))).resolve():
            raise ValueError('failover plan is bound to another export')
        base = plan.get('base')
        if not isinstance(base, Mapping):
            raise ValueError('invalid failover plan')
        signature = self._manifest_binding_signature(manifest)
        for field, value in signature.items():
            if base.get(field) != value:
                return 'stale_plan'
        if plan.get('vocab_cut') != manifest['cut']:
            return 'stale_plan'
        return None

    @staticmethod
    def _manifest_binding_signature(manifest):
        return {
            'committed_offset': manifest['committed_offset'],
            'observed_end': manifest['observed_end'],
            'cut': manifest['cut'],
            'final': manifest['final'],
            'final_end': manifest.get('final_end'),
            'revision': manifest['revision'],
            'record_count': manifest['record_count'],
            'batch_seq': manifest['batch_seq'],
            'observed_tail': manifest.get('observed_tail'),
        }

    def _replay_committed_plan(self, plan):
        cache = getattr(self, '_failover_cache', None)
        if not cache:
            return None
        manifest = self._load_manifest()
        signature = self._manifest_binding_signature(manifest)
        for entry in cache:
            if entry['plan'] is plan and entry['post'] == signature:
                return {'status': 'committed',
                        'state': dict(entry['result']['state'])}
        return None

    @staticmethod
    def _plan_items(plan, base_committed):
        """Ordered (kind, proof) material list plus the ending raw cursor."""
        items = []
        cursor = base_committed
        records = plan['records']
        if not isinstance(records, list):
            raise ValueError('invalid failover plan')
        for proof in records:
            if not isinstance(proof, Mapping) \
                    or proof.get('start') != cursor \
                    or not isinstance(proof.get('end'), int) \
                    or proof['end'] <= cursor \
                    or not isinstance(proof.get('sha256'), str):
                raise ValueError('invalid failover plan')
            items.append(('record', proof))
            cursor = proof['end']
        tail = plan['tail']
        if tail is not None:
            if not isinstance(tail, Mapping) \
                    or tail.get('start') != cursor \
                    or not isinstance(tail.get('end'), int) \
                    or tail['end'] <= cursor \
                    or not isinstance(tail.get('sha256'), str):
                raise ValueError('invalid failover plan')
            items.append(('tail', tail))
            cursor = tail['end']
        # Records end at the committed boundary; a non-final observed tail may
        # extend beyond it up to the observed boundary.
        record_cursor = plan['committed_offset'] if tail is None \
            else tail['start']
        if (tail is None and cursor != plan['committed_offset']) \
                or (tail is not None
                    and tail['start'] != plan['committed_offset']):
            raise ValueError('invalid failover plan')
        if not isinstance(plan['observed_end'], int) \
                or plan['observed_end'] < cursor \
                or not isinstance(plan['reason'], str) \
                or plan['reason'] not in ('complete', 'quorum_gap'):
            raise ValueError('invalid failover plan')
        return items, record_cursor


class _FailoverReplica:
    """One bounded, sequentially read log replica for one failover call.

    The source is located exactly once, at the call's start position, and is
    read strictly in order afterwards: every returned byte stays consumed, no
    read passes the exclusive ``limit`` and no read request exceeds
    ``chunk_size``.  The parser yields whole LF-delimited records and at most
    one non-LF tail; oversize records, premature EOF and single-replica
    ``OSError`` failures retire the replica, while the records already yielded
    remain valid proofs.
    """

    __slots__ = ('name', 'source', 'limit', 'chunk_size', 'pos', 'pending',
                 'done', 'value_error', 'observed_suffix')

    def __init__(self, name, source, start, limit, chunk_size):
        self.name = name
        self.source = source
        self.limit = limit
        self.chunk_size = chunk_size
        self.pos = start
        self.pending = bytearray()
        self.done = False
        self.value_error = None
        # Raw bytes observed but not part of a quorum-confirmed record; kept in
        # memory only (raw content is never staged on disk).
        self.observed_suffix = b''
        # The single positioning call of the call; reads follow sequentially.
        source.seek(start)

    def next_record(self):
        """Return ``(status, start, end, data)``; status is one of the
        ``record`` / ``tail`` / ``end`` / ``halt`` states."""
        if self.done:
            return ('halt', self.pos, self.pos, b'')
        start = self.pos - len(self.pending)
        while True:
            newline = self.pending.find(b'\n')
            if newline >= 0:
                size = newline + 1
                if size > MAX_RECORD_BYTES:
                    self.done = True
                    return ('halt', start, start, b'')
                record = bytes(self.pending[:size])
                del self.pending[:size]
                return ('record', start, start + size, record)
            if len(self.pending) >= MAX_RECORD_BYTES:
                self.done = True
                return ('halt', start, start, b'')
            remaining = self.limit - self.pos
            if remaining <= 0:
                if self.pending:
                    tail = bytes(self.pending)
                    self.pending.clear()
                    return ('tail', start, start + len(tail), tail)
                self.done = True
                return ('end', start, start, b'')
            wanted = self.chunk_size if self.chunk_size < remaining else remaining
            try:
                chunk = self.source.read(wanted)
            except OSError:
                # Single-replica transport failure: retire this replica only.
                self.done = True
                return ('halt', start, start, b'')
            if not isinstance(chunk, bytes) or len(chunk) > wanted:
                self.done = True
                self.value_error = ValueError(
                    'expected bounded binary reads from replica %s' % self.name)
                return ('halt', start, start, b'')
            if not chunk:
                # Premature EOF before the confirmed bound: previously yielded
                # whole records stay valid.  Retire the replica but expose the
                # already observed pending suffix as one final tail proof.
                self.done = True
                if self.pending:
                    tail = bytes(self.pending)
                    tail_start = self.pos - len(tail)
                    self.pending.clear()
                    return ('tail', tail_start, self.pos, tail)
                return ('halt', start, start, b'')
            self.pending.extend(chunk)
            self.pos += len(chunk)

    def observed_span(self, committed):
        """Raw observed bytes beyond ``committed``: the framed divergent
        heads and the not-yet-framed pending buffer, with the absolute span of
        every part.  ``observed_suffix`` is always recorded starting exactly at
        ``committed``; pending bytes follow it contiguously."""
        parts = []
        if self.observed_suffix:
            parts.append((committed, committed + len(self.observed_suffix),
                          self.observed_suffix))
        if self.pending:
            suffix_start = committed + len(self.observed_suffix)
            parts.append((suffix_start,
                          suffix_start + len(self.pending),
                          bytes(self.pending)))
        return parts


# ---------------------------------------------------------------------------
# ProtectedArchive: three-disk redundant sealing of a final RollingExport
# ---------------------------------------------------------------------------

_ARCHIVE_FORMAT = 'protected-archive/1'
_ARCHIVE_MANIFEST_NAME = 'archive.json'
_ARCHIVE_BODY_NAME = 'body.bin'
_ARCHIVE_DOMAIN_COUNT = 3
_DISK_NAME_RE = re.compile(r'[A-Za-z0-9_-]{1,32}\Z')

# Retention compaction (ProtectedArchive.compact).
_COMPACT_STATE_NAME = 'compact-request.json'
_COMPACT_STATE_FORMAT = 'compact-request/1'
_COMPACT_LAYOUT = 'thirds/1'
COMPACT_MAX_RANGES = 2048
# Every body read issued while migrating or repairing a compacted archive is
# bounded to this size (the task's 128 KiB per-read limit).
_BODY_READ_CHUNK = 128 * 1024
# Per-target-disk slack in the compact occupancy bound.
_COMPACT_DISK_SLACK = 4096


class _RecordMaterialUnavailable(Exception):
    """Internal signal: a sealed record has no verifiable disk material."""


def _valid_disk_name(name):
    return isinstance(name, str) and _DISK_NAME_RE.match(name) is not None


def _absolute_path(value):
    """Normalize a caller-supplied absolute filesystem path."""
    if isinstance(value, (str, os.PathLike)):
        text = os.fspath(value)
    else:
        raise ValueError('disk path must be an absolute directory path')
    if not os.path.isabs(text):
        raise ValueError('disk path must be absolute: %r' % (text,))
    return Path(os.path.abspath(text))


def _path_contains(parent, child):
    """True when ``child`` equals ``parent`` or lives below it."""
    try:
        return os.path.commonpath([os.fspath(parent), os.fspath(child)]) == os.fspath(parent)
    except ValueError:
        # Different drives / incompatible paths.
        return False


class ProtectedArchive:
    """A sealed archive whose body is spread over three independent disks.

    The control directory (``control_root``) is the only metadata home: it
    stores the sealed manifest with original offsets, approved rule
    revisions, per-record SHA-256 digests and every disk location.  The
    redacted body stream of total length ``B`` is split into four quarters
    and the three registered disks each carry exactly three quarters with
    every quarter held by two disks::

        sorted name n0 -> Q0 Q1 Q2   (missing Q3)
        sorted name n1 -> Q0 Q1 Q3   (missing Q2)
        sorted name n2 -> Q0 Q2 Q3   (missing Q1)

    Hence any single disk being offline (or its reads being truncated or
    checksum-invalid) still leaves every record reconstructable from the
    other two disks, while each disk body is at most ``ceil(3B/4)`` bytes.
    A record is always reassembled and its whole bytes verified against the
    sealed digest before delivery.
    """

    def __init__(self, control_root):
        self.root = Path(control_root)

    # -- control manifest ---------------------------------------------------

    def _manifest_path(self):
        return self.root / _ARCHIVE_MANIFEST_NAME

    def _load_archive(self):
        try:
            with open(self._manifest_path(), 'rb') as handle:
                manifest = json.load(handle)
        except FileNotFoundError:
            raise ValueError(
                'ProtectedArchive is not sealed in %s; call seal(export_root, domains)'
                % self.root)
        except json.JSONDecodeError as error:
            raise ValueError('invalid protected archive manifest') from error
        if (not isinstance(manifest, dict)
                or manifest.get('format') != _ARCHIVE_FORMAT
                or manifest.get('sealed') is not True):
            raise ValueError('invalid protected archive manifest')
        return manifest

    def _write_archive_atomic(self, manifest):
        self.root.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix='.archive-', suffix='.tmp',
                                        dir=str(self.root))
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, 'wb') as handle:
                handle.write(json.dumps(manifest, separators=(',', ':'),
                                        sort_keys=True).encode('utf-8'))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self._manifest_path())
            _fsync_directory(self.root)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise

    @staticmethod
    def _positions(manifest):
        """One committed snapshot of registered disk locations for a call."""
        return {name: Path(info['path']) for name, info in manifest['domains'].items()}

    @staticmethod
    def _prepare_empty_disk_dir(path, label):
        if not path.exists():
            raise ValueError('disk directory for %s does not exist: %s' % (label, path))
        if not path.is_dir():
            raise ValueError('disk path for %s is not a directory: %s' % (label, path))
        if any(path.iterdir()):
            raise ValueError('disk directory for %s must be empty: %s' % (label, path))

    @staticmethod
    def _assert_disjoint(paths_with_labels):
        items = list(paths_with_labels)
        for i, (label_i, path_i) in enumerate(items):
            for label_j, path_j in items[i + 1:]:
                if _path_contains(path_i, path_j) or _path_contains(path_j, path_i):
                    raise ValueError(
                        'directories must be independent and disjoint: %s (%s) vs %s (%s)'
                        % (label_i, path_i, label_j, path_j))

    # -- sealing ------------------------------------------------------------

    def seal(self, export_root, domains):
        """Copy a final RollingExport into the three-disk protected archive.

        Returns ``None``.  Raises ``ValueError`` for invalid arguments or
        archive state; genuine source/disk I/O errors propagate unchanged.
        """
        if not isinstance(domains, Mapping):
            raise ValueError('domains must be a mapping of exactly three disk names '
                             'to absolute directory paths')
        domain_map = dict(domains)
        if len(domain_map) != _ARCHIVE_DOMAIN_COUNT:
            raise ValueError('domains must map exactly three disk names to directories')
        names = list(domain_map)
        for name in names:
            if not _valid_disk_name(name):
                raise ValueError(
                    'invalid disk name %r: use 1–32 letters, digits, "_" or "-"'
                    % (name,))

        disk_paths = {name: _absolute_path(domain_map[name]) for name in names}
        for name in names:
            self._prepare_empty_disk_dir(disk_paths[name], 'disk %s' % name)

        control = Path(os.path.abspath(os.fspath(self.root)))
        control.mkdir(parents=True, exist_ok=True)
        if self._manifest_path().exists():
            raise ValueError('this control directory already seals one archive')

        self._assert_disjoint(
            [('control', control)] + [('disk %s' % n, disk_paths[n]) for n in names])

        # Accept either the export root path or the RollingExport handle.
        if isinstance(export_root, RollingExport):
            source_export = export_root
            export_root_path = Path(source_export.root)
            source_manifest = source_export._load_manifest()
        else:
            export_root_path = Path(export_root)
            source_export = RollingExport(export_root_path)
            source_manifest = source_export._load_manifest()
        if source_manifest.get('format') != _MANIFEST_FORMAT:
            raise ValueError('seal only supports baseline rolling-export/1 directories')
        if source_manifest.get('final') is not True:
            raise ValueError('seal requires a RollingExport committed with final=True')

        # Quarter boundaries from the total redacted body length B.  The
        # cuts use ceil(k*B/4), so every quarter is at most ceil(B/4) and a
        # disk holding three quarters never exceeds ceil(3B/4) body bytes.
        #
        # Pass 1: each committed batch index.json is opened exactly once (at
        # most twice by contract) and its compact entries are retained.  This
        # keeps sealing efficient for exports with many small batches.
        ordered_records = []
        body_total = 0
        for batch in source_manifest['batches']:
            index_path = export_root_path / _BATCHES_DIR / batch['dir'] / 'index.json'
            with open(index_path, 'rb') as handle:
                entries = json.load(handle)
            if not isinstance(entries, list):
                raise ValueError('invalid batch index: %s' % batch['dir'])
            for entry in entries:
                ordered_records.append((batch['dir'], entry))
                body_total += int(entry['len'])

        cuts = [0,
                (body_total + 3) // 4,
                (2 * body_total + 3) // 4,
                (3 * body_total + 3) // 4,
                body_total]
        quarter_ranges = [(cuts[q], cuts[q + 1]) for q in range(4)]

        # Deterministic role assignment by sorted disk name.  Each disk gets
        # three quarters; each quarter ends up on exactly two disks.
        role_quarters = ((0, 1, 2), (0, 1, 3), (0, 2, 3))
        sorted_names = sorted(names)
        domain_quarters = {
            name: role_quarters[index] for index, name in enumerate(sorted_names)
        }

        disk_base = {}
        disk_length = {}
        for name in names:
            base = 0
            bases = {}
            for q in domain_quarters[name]:
                bases[q] = base
                base += cuts[q + 1] - cuts[q]
            disk_base[name] = bases
            disk_length[name] = base

        quarter_meta = []
        quarter_hashes = [hashlib.sha256() for _ in range(4)]
        for q in range(4):
            q_start, q_end = quarter_ranges[q]
            copies = {}
            for name in names:
                if q in disk_base[name]:
                    copies[name] = {
                        'off': disk_base[name][q],
                        'len': q_end - q_start,
                    }
            quarter_meta.append({
                'q': q,
                'start': q_start,
                'end': q_end,
                'len': q_end - q_start,
                'sha256': None,
                'copies': copies,
            })

        body_handles = {
            name: open(disk_paths[name] / _ARCHIVE_BODY_NAME, 'wb')
            for name in names
        }
        records_meta = []
        try:
            # Pass 2: stream each record's exact redacted bytes from its
            # batch data.bin, hash the whole record, and route its quarter
            # segments to both holder disks.  index.json is not reopened.
            stream_pos = 0
            current_batch = None
            data_handle = None
            try:
                for batch_dir, entry in ordered_records:
                    if batch_dir != current_batch:
                        if data_handle is not None:
                            data_handle.close()
                        data_handle = open(
                            export_root_path / _BATCHES_DIR / batch_dir / 'data.bin', 'rb')
                        current_batch = batch_dir
                    rec_start = int(entry['start'])
                    rec_end = int(entry['end'])
                    revision = int(entry['revision'])
                    data_off = int(entry['off'])
                    data_len = int(entry['len'])

                    data_handle.seek(data_off)
                    data = data_handle.read(data_len)
                    if len(data) != data_len:
                        raise OSError(
                            'committed record data is truncated in batch %s' % batch_dir)

                    records_meta.append({
                        'start': rec_start,
                        'end': rec_end,
                        'revision': revision,
                        'stream_off': stream_pos,
                        'len': data_len,
                        'sha256': hashlib.sha256(data).hexdigest(),
                    })

                    rec_end_stream = stream_pos + data_len
                    for q in range(4):
                        q_start, q_end = quarter_ranges[q]
                        lo = max(stream_pos, q_start)
                        hi = min(rec_end_stream, q_end)
                        if lo >= hi:
                            continue
                        segment = data[lo - stream_pos:hi - stream_pos]
                        quarter_hashes[q].update(segment)
                        segment_offset_in_quarter = lo - q_start
                        for name, loc in quarter_meta[q]['copies'].items():
                            out = body_handles[name]
                            out.seek(int(loc['off']) + segment_offset_in_quarter)
                            out.write(segment)
                    stream_pos = rec_end_stream

                if data_handle is not None:
                    data_handle.close()
                    data_handle = None
            finally:
                if data_handle is not None:
                    data_handle.close()

            for name, handle in body_handles.items():
                handle.flush()
                os.fsync(handle.fileno())
                handle.close()
                body_handles[name] = None

            for q in range(4):
                quarter_meta[q]['sha256'] = quarter_hashes[q].hexdigest()

            for name in names:
                actual_size = (disk_paths[name] / _ARCHIVE_BODY_NAME).stat().st_size
                if actual_size != disk_length[name]:
                    raise OSError(
                        'sealed disk %s body length %d does not match layout %d'
                        % (name, actual_size, disk_length[name]))

            manifest = {
                'format': _ARCHIVE_FORMAT,
                'sealed': True,
                'source_format': _MANIFEST_FORMAT,
                'B': body_total,
                'committed_offset': source_manifest['committed_offset'],
                'cut': source_manifest['cut'],
                'record_count': len(records_meta),
                'switch_seq': 0,
                'domains': {
                    name: {
                        'path': str(disk_paths[name]),
                        'file': _ARCHIVE_BODY_NAME,
                        'length': disk_length[name],
                        'quarters': list(domain_quarters[name]),
                    }
                    for name in names
                },
                'quarters': quarter_meta,
                'records': records_meta,
            }
            # The manifest is the single commit point; readers only ever see
            # the previous (absent) or this complete archive.
            self._write_archive_atomic(manifest)
            return None
        except BaseException:
            for handle in body_handles.values():
                if handle is not None:
                    try:
                        handle.close()
                    except OSError:
                        pass
            for name in names:
                try:
                    (disk_paths[name] / _ARCHIVE_BODY_NAME).unlink(missing_ok=True)
                except OSError:
                    pass
            raise

    # -- material reconstruction -------------------------------------------

    @staticmethod
    def _read_exact_chunks(handle, length, chunk_size=_BODY_READ_CHUNK):
        """Read exactly ``length`` bytes from an open binary handle.

        Each underlying ``read`` request is at most ``chunk_size`` bytes so
        callers (notably compact migration and post-compaction disk rebuild)
        never issue a single body read larger than 128 KiB.  Returns the
        assembled bytes; a short stream yields fewer bytes than requested.
        """
        parts = []
        remaining = length
        while remaining > 0:
            chunk = handle.read(min(remaining, chunk_size))
            if not chunk:
                break
            parts.append(chunk)
            remaining -= len(chunk)
        return b''.join(parts)

    def _read_body_segment(self, body_path, offset, length):
        """Read exactly ``length`` bytes; short reads are truncation errors."""
        if type(length) is not int or length < 0:
            raise ValueError('invalid body segment length')
        with open(body_path, 'rb') as handle:
            handle.seek(offset)
            chunk = self._read_exact_chunks(handle, length)
        if len(chunk) != length:
            raise OSError('truncated archive body: %s' % body_path)
        return chunk

    def _reconstruct_record(self, manifest, positions, record, excluded=frozenset()):
        """Reassemble one record from committed disk positions and verify it.

        Segments are read from the two holders of each overlapped quarter;
        every combination is tried until the whole-record SHA-256 matches
        the sealed digest.  Missing disks, read errors, truncation and
        checksum failures all remove a copy from consideration.

        Raises ``_RecordMaterialUnavailable`` when no verifiable assembly
        exists from the allowed positions.
        """
        rec_start = int(record['stream_off'])
        rec_end = rec_start + int(record['len'])
        plan = []
        for qinfo in manifest['quarters']:
            lo = max(rec_start, int(qinfo['start']))
            hi = min(rec_end, int(qinfo['end']))
            if lo < hi:
                plan.append((qinfo, lo, hi))

        candidates = []
        for qinfo, lo, hi in plan:
            segment_len = hi - lo
            in_quarter = lo - int(qinfo['start'])
            options = []
            for disk_name, loc in qinfo['copies'].items():
                if disk_name in excluded:
                    continue
                disk_path = positions.get(disk_name)
                if disk_path is None:
                    continue
                try:
                    segment = self._read_body_segment(
                        disk_path / manifest['domains'][disk_name]['file'],
                        int(loc['off']) + in_quarter,
                        segment_len)
                except OSError:
                    # Disk offline / unreadable / truncated: this material is
                    # unavailable; the other holder may still provide it.
                    continue
                options.append(segment)
            if not options:
                raise _RecordMaterialUnavailable(
                    'record starting at original offset %d has no readable segment'
                    % record['start'])
            candidates.append(options)

        expected_digest = record['sha256']
        expected_len = int(record['len'])

        def search(index, parts):
            if index == len(candidates):
                data = b''.join(parts)
                if (len(data) == expected_len
                        and hashlib.sha256(data).hexdigest() == expected_digest):
                    return data
                return None
            for option in candidates[index]:
                parts.append(option)
                recovered = search(index + 1, parts)
                if recovered is not None:
                    return recovered
                parts.pop()
            return None

        recovered = search(0, [])
        if recovered is None:
            raise _RecordMaterialUnavailable(
                'record starting at original offset %d failed content verification'
                % record['start'])
        return recovered

    def _all_records_recoverable(self, manifest, positions, excluded=frozenset()):
        for record in manifest['records']:
            # Compacted archives keep expired records only as boundary
            # metadata; their body material was deliberately removed.
            if record.get('expired'):
                continue
            try:
                self._reconstruct_record(manifest, positions, record, excluded)
            except _RecordMaterialUnavailable:
                return False
        return True

    # -- delivery -----------------------------------------------------------

    def read_page(self, offset, min_revision, max_records, max_bytes):
        """Read consecutive sealed records with the RollingExport stop rules.

        Parameter ranges, page shape, offset rules and stop-point priority
        are identical to ``RollingExport.read_page``; the terminal boundary
        is the seal-time final boundary (``eof``).  A compacted archive may
        contain expired records kept only as boundary metadata: calling from
        one of their original starts (or reaching one after the eof/
        record-limit checks) returns ``retention_gap`` with the already
        collected records retained and ``next_offset`` at the first retained
        record after the contiguous expired run, or the original final
        boundary.  For retained records the original policy / byte-budget /
        material-failure stop order is unchanged; if the next retained record
        cannot be reassembled and verified the page returns
        ``archive_unavailable`` with the delivered whole records retained and
        ``next_offset`` at the start of the undelivered record.
        """
        _validate_page_arguments(offset, min_revision, max_records, max_bytes)

        manifest = self._load_archive()
        # One call uses one consistent set of committed disk positions.
        positions = self._positions(manifest)
        records_meta = manifest['records']
        committed_offset = int(manifest['committed_offset'])

        if offset == committed_offset:
            index = len(records_meta)
        else:
            index = None
            for position, record in enumerate(records_meta):
                if record['start'] == offset:
                    index = position
                    break
                if record['start'] > offset:
                    break
            if index is None:
                raise ValueError('offset is not a committed record boundary')

        page_records = []
        byte_budget = max_bytes
        position = index
        next_offset = offset
        reason = None

        while True:
            if position >= len(records_meta):
                # The sealed export is final: its boundary is always eof.
                reason = 'eof'
                next_offset = committed_offset
                break

            if len(page_records) >= max_records:
                reason = 'record_limit'
                next_offset = records_meta[position]['start']
                break

            record = records_meta[position]

            # Retention stop comes right after eof/record_limit and before
            # revision/byte/material checks: expired bodies are gone and an
            # expired start must report the gap even with a zero-ish budget
            # or a high revision threshold.  Skip the whole contiguous run of
            # expired boundary records and resume at the next retained one.
            if record.get('expired'):
                gap_end = position
                while (gap_end < len(records_meta)
                       and records_meta[gap_end].get('expired')):
                    gap_end += 1
                if gap_end < len(records_meta):
                    next_offset = int(records_meta[gap_end]['start'])
                else:
                    next_offset = committed_offset
                reason = 'retention_gap'
                break

            # Original stop priority: policy and byte budget are decided from
            # sealed metadata BEFORE any body material is read.
            if record['revision'] < min_revision:
                reason = 'policy_blocked'
                next_offset = record['start']
                break

            if record['len'] > byte_budget:
                reason = 'byte_limit'
                next_offset = record['start']
                break

            try:
                data = self._reconstruct_record(manifest, positions, record)
            except _RecordMaterialUnavailable:
                reason = 'archive_unavailable'
                next_offset = record['start']
                break

            page_records.append({
                'start': record['start'],
                'end': record['end'],
                'data': data,
                'approved_revision': record['revision'],
            })
            byte_budget -= record['len']
            position += 1

        return {'records': page_records, 'next_offset': next_offset, 'reason': reason}

    # -- retirement judgement and disk takeover -----------------------------

    def retirement_check(self):
        """Judge whether the archive can tolerate one more disk loss.

        Uses one snapshot of committed positions at call start and actually
        reads/verifies every record under each single-disk-loss hypothesis.
        Returns ``{"ready": bool, "blocked_if_lost": [names sorted]}``; a
        disk name is listed when losing it leaves at least one record that
        the remaining two disks cannot restore and verify.
        """
        manifest = self._load_archive()
        positions = self._positions(manifest)
        blocked = []
        for name in sorted(manifest['domains']):
            if not self._all_records_recoverable(
                    manifest, positions, excluded={name}):
                blocked.append(name)
        return {'ready': not blocked, 'blocked_if_lost': blocked}

    def replace_domain(self, name, replacement, *, before_switch=None):
        """Take registered disk ``name`` over to a fresh empty directory.

        The disk's body is rebuilt byte-for-byte from the other two
        registered disks (so the old disk may already be offline), written
        and verified in ``replacement``; the prospective three-disk
        combination is then checked to survive any single loss.  Only after
        the optional ``before_switch`` callback returns is the control
        manifest atomically switched to the new location.

        Returns ``None``.  Invalid arguments/state raise ``ValueError``;
        I/O errors and callback exceptions propagate unchanged.  Any
        failure before the atomic switch leaves the previous registration
        in place, so reopening retries with another empty directory.
        """
        manifest = self._load_archive()
        if not _valid_disk_name(name) or name not in manifest['domains']:
            raise ValueError('unknown registered disk name: %r' % (name,))
        if before_switch is not None and not callable(before_switch):
            raise ValueError('before_switch must be a zero-argument callable')

        repl_path = _absolute_path(replacement)
        self._prepare_empty_disk_dir(repl_path, 'replacement')

        control = Path(os.path.abspath(os.fspath(self.root)))
        old_info = manifest['domains'][name]
        old_registered_path = Path(old_info['path'])
        self._assert_disjoint(
            [('control', control),
             ('old disk %s' % name, old_registered_path)]
            + [('registered disk %s' % other, Path(info['path']))
               for other, info in manifest['domains'].items() if other != name]
            + [('replacement', repl_path)])

        positions = self._positions(manifest)
        qinfo_by_q = {qinfo['q']: qinfo for qinfo in manifest['quarters']}
        assigned_qs = list(old_info['quarters'])
        body_file_name = old_info.get('file', _ARCHIVE_BODY_NAME)
        new_body_path = repl_path / body_file_name

        # Rebuild the replaced disk's exact body layout from donor disks.
        with open(new_body_path, 'wb') as out:
            for q in assigned_qs:
                qinfo = qinfo_by_q[q]
                target_loc = qinfo['copies'][name]
                segment = None
                preserved_error = None
                # Every assigned quarter has at least one other holder; try
                # donors in a deterministic order and require digest match.
                donors = sorted(donor for donor in qinfo['copies'] if donor != name)
                for donor in donors:
                    try:
                        candidate = self._read_body_segment(
                            positions[donor] / manifest['domains'][donor]['file'],
                            int(qinfo['copies'][donor]['off']),
                            int(qinfo['len']))
                    except OSError as error:
                        preserved_error = error
                        continue
                    if hashlib.sha256(candidate).hexdigest() == qinfo['sha256']:
                        segment = candidate
                        break
                    preserved_error = ValueError(
                        'quarter %d checksum mismatch while rebuilding from disk %s'
                        % (q, donor))
                if segment is None:
                    if isinstance(preserved_error, OSError):
                        raise preserved_error
                    raise ValueError(
                        'cannot rebuild disk %s quarter %d from the other disks'
                        % (name, q))
                out.seek(int(target_loc['off']))
                out.write(segment)
            out.flush()
            os.fsync(out.fileno())

        # Verify the newly written material by reading it back.
        if new_body_path.stat().st_size != int(old_info['length']):
            raise OSError(
                'replacement disk %s body length does not match registered layout'
                % name)
        with open(new_body_path, 'rb') as handle:
            for q in assigned_qs:
                qinfo = qinfo_by_q[q]
                loc = qinfo['copies'][name]
                handle.seek(int(loc['off']))
                # Chunked reads keep every body read at or below 128 KiB even
                # for the larger thirds layout produced by compact().
                written = self._read_exact_chunks(handle, int(qinfo['len']))
                if (len(written) != int(qinfo['len'])
                        or hashlib.sha256(written).hexdigest() != qinfo['sha256']):
                    raise OSError(
                        'replacement disk %s quarter %d failed write verification'
                        % (name, q))

        # Confirm the prospective combination survives any one disk offline,
        # reading and verifying every record through the new positions.
        prospective = dict(positions)
        prospective[name] = repl_path
        for lost in sorted(manifest['domains']):
            if not self._all_records_recoverable(
                    manifest, prospective, excluded={lost}):
                raise ValueError(
                    'replacement combination for disk %s cannot survive losing disk %s'
                    % (name, lost))

        # Maintenance hook: a raise (or process exit here) cancels the
        # takeover; the committed manifest still names the old location.
        if before_switch is not None:
            before_switch()

        # Persistent switch is the single atomic commit point.
        manifest['domains'][name]['path'] = str(repl_path)
        manifest['switch_seq'] = int(manifest.get('switch_seq', 0)) + 1
        self._write_archive_atomic(manifest)
        return None

    # -- retention compaction ----------------------------------------------

    def _compact_state_path(self):
        return self.root / _COMPACT_STATE_NAME

    def _load_compact_state(self):
        """Load the durable compact-request binding (metadata only).

        Missing state means no request has ever been bound here.  A present
        state is the first validated request and pins the only request that
        may retry before the archive switch.
        """
        try:
            with self._compact_state_path().open('rb') as handle:
                state = json.load(handle)
        except FileNotFoundError:
            return None
        if not isinstance(state, dict) or state.get('format') != _COMPACT_STATE_FORMAT:
            raise ValueError('invalid compact request state in %s' % self.root)
        return state

    def _write_compact_state(self, state):
        self.root.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix='.compact-state-', suffix='.tmp',
                                        dir=str(self.root))
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, 'wb') as handle:
                handle.write(json.dumps(state, separators=(',', ':'),
                                        sort_keys=True).encode('utf-8'))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self._compact_state_path())
            _fsync_directory(self.root)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise

    @staticmethod
    def _canonical_compact_ranges(expired_ranges, manifest):
        """Validate and normalize ``expired_ranges`` against sealed boundaries.

        Returns a tuple of ``(start, end)`` plain-int pairs.  Booleans are
        rejected as integers; the sequence has 1–2048 strictly increasing,
        non-overlapping half-open ranges whose both endpoints are original
        record boundaries (the final boundary included).
        """
        if not isinstance(expired_ranges, (list, tuple)):
            raise ValueError(
                'expired_ranges must be a list of 1–2048 [start, end) pairs')
        if not 1 <= len(expired_ranges) <= COMPACT_MAX_RANGES:
            raise ValueError('expired_ranges must contain between 1 and 2048 ranges')

        boundaries = {int(manifest['committed_offset'])}
        for record in manifest['records']:
            boundaries.add(int(record['start']))
            boundaries.add(int(record['end']))

        normalized = []
        previous_end = None
        for pair in expired_ranges:
            if not isinstance(pair, (list, tuple)) or len(pair) != 2:
                raise ValueError('each expired range must be a [start, end) pair')
            start, end = pair
            # type(...) is int explicitly: bool is a subclass of int and is
            # rejected everywhere in this module's integer contracts.
            if type(start) is not int or type(end) is not int:
                raise ValueError('range endpoints must be plain integers; bool is not accepted')
            if start < 0 or end < 0 or start >= end:
                raise ValueError('each expired range must satisfy 0 <= start < end')
            if start not in boundaries or end not in boundaries:
                raise ValueError(
                    'range endpoints %d/%d must be original record boundaries'
                    % (start, end))
            if normalized and start <= normalized[-1][0]:
                raise ValueError('range starts must be strictly increasing')
            if previous_end is not None and start < previous_end:
                raise ValueError('expired ranges must be non-overlapping')
            normalized.append((start, end))
            previous_end = end
        return tuple(normalized)

    @staticmethod
    def _canonical_compact_domains(domains, manifest):
        """Validate the three original disk-name -> new-target mapping."""
        if not isinstance(domains, Mapping):
            raise ValueError('domains must be a mapping of the three original disk names '
                             'to absolute target directory paths')
        supplied = dict(domains)
        if len(supplied) != _ARCHIVE_DOMAIN_COUNT:
            raise ValueError('domains must map exactly the three registered disk names')
        registered = set(manifest['domains'])
        paths = {}
        for name, value in supplied.items():
            if not _valid_disk_name(name) or name not in registered:
                raise ValueError(
                    'compact domains keys must be the archive\'s original disk names; '
                    'unknown name %r' % (name,))
            paths[name] = _absolute_path(value)
        return paths

    @staticmethod
    def _compact_request_key(ranges, target_paths):
        """Order-independent identity of a compact request.

        The range sequence is order-significant (it is the request itself);
        the disk-name -> path mapping is compared as a sorted set so mapping
        key order and the ``before_switch`` callback never affect identity.
        """
        payload = {
            'ranges': [[start, end] for start, end in ranges],
            'domains': sorted((name, str(target_paths[name])) for name in target_paths),
        }
        return json.dumps(payload, separators=(',', ':'), sort_keys=True)

    @staticmethod
    def _classify_expired_records(manifest, ranges):
        """Return ``(expired_indexes, expired_count, retained_bytes)``.

        Because every range endpoint is a record boundary and ranges do not
        overlap, a record is expired exactly when one range fully contains
        its ``[start, end)`` span.  ``retained_bytes`` is the sum of retained
        redacted record lengths including each record's original LF.
        """
        range_starts = [start for start, _end in ranges]
        expired_indexes = set()
        expired_count = 0
        retained_bytes = 0
        for index, record in enumerate(manifest['records']):
            rec_start = int(record['start'])
            rec_end = int(record['end'])
            pos = bisect_right(range_starts, rec_start) - 1
            is_expired = False
            if pos >= 0:
                range_start, range_end = ranges[pos]
                if rec_start >= range_start and rec_end <= range_end:
                    is_expired = True
            if is_expired:
                expired_indexes.add(index)
                expired_count += 1
            else:
                retained_bytes += int(record['len'])
        return expired_indexes, expired_count, retained_bytes

    def compact(self, expired_ranges, domains, *, before_switch=None):
        """Migrate this sealed archive to retention-reduced three-disk layout.

        ``expired_ranges`` (1–2048 strictly increasing, non-overlapping
        ``[start, end)`` pairs aligned to original record boundaries) marks
        the records whose bodies are retired.  ``domains`` maps the archive's
        three original disk names to existing empty independent target
        directories.

        Retained records keep their original offsets, approved revisions,
        verified redacted bytes and the original final boundary; all record
        boundaries (expired included) remain in control metadata.  The
        retained body of total length ``B`` is laid out as three thirds with
        every third held by two target disks and each disk holding two
        thirds, so every target's regular-file logical total is at most
        ``ceil(2B/3) + 4096`` and any one target disk being offline still
        delivers every retained record.

        Migration reads only retained records from the OLD disks (at most
        ``3B`` requested body bytes in total, each read <= 128 KiB) and
        verifies each against its sealed digest; old-disk failures, truncation
        and equal-length corruption fall back to whichever sealed material
        still verifies.  If any retained record cannot be verified the call
        returns ``{"status": "archive_unavailable"}`` with the old
        registration still in force.

        After target write/verification and the prospective single-loss
        check, the optional zero-argument ``before_switch`` is called exactly
        once; the atomic archive manifest switch happens afterwards.  A
        failure or process exit before the switch leaves the old registration
        active; the same request and target directories may be retried even
        with this attempt's leftovers.  The first request passing validation
        binds its identity in the control directory; later calls with a
        different request raise ``ValueError``.  A successful repeat of the
        bound request returns the original result without touching old disks
        or invoking the callback.

        Returns ``{"status": "compacted", "retained_bytes": B,
        "expired_records": N}`` on success.  Invalid arguments, directory
        ownership or archive state raise ``ValueError``; genuine target
        write, control-directory and callback exceptions propagate.
        """
        if before_switch is not None and not callable(before_switch):
            raise ValueError('before_switch must be a zero-argument callable')

        manifest = self._load_archive()
        ranges = self._canonical_compact_ranges(expired_ranges, manifest)
        target_paths = self._canonical_compact_domains(domains, manifest)
        request_key = self._compact_request_key(ranges, target_paths)

        completed = manifest.get('compact')
        if isinstance(completed, dict) and completed.get('completed'):
            if completed.get('request_key') == request_key:
                # Idempotent replay: the committed result is served from
                # control metadata alone; no disks and no callback.
                return dict(completed['result'])
            raise ValueError(
                'this control directory already completed a compact under a '
                'different request; one archive is migrated at most once')

        state = self._load_compact_state()
        retrying = state is not None
        if state is not None and state.get('request_key') != request_key:
            raise ValueError(
                'a compact request is already bound to this control directory; '
                'only the original request may be retried')

        control = Path(os.path.abspath(os.fspath(self.root)))
        old_positions = self._positions(manifest)

        # Directory ownership checks.  The first bound attempt requires the
        # targets to exist, be directories and be empty; a retry of the bound
        # request may find this attempt's own leftovers and reuses the dirs.
        for name, path in target_paths.items():
            if not path.exists():
                raise ValueError(
                    'target disk directory for %s does not exist: %s' % (name, path))
            if not path.is_dir():
                raise ValueError(
                    'target disk path for %s is not a directory: %s' % (name, path))
        if not retrying:
            for name, path in target_paths.items():
                if any(path.iterdir()):
                    raise ValueError(
                        'target disk directory for %s must be empty: %s'
                        % (name, path))

        self._assert_disjoint(
            [('control', control)]
            + [('old disk %s' % name, old_positions[name])
               for name in sorted(old_positions)]
            + [('target %s' % name, target_paths[name])
               for name in sorted(target_paths)])

        # Durable binding before any migration work.  The atomic archive
        # switch remains the only reader-visible commit point.
        state_doc = {
            'format': _COMPACT_STATE_FORMAT,
            'request_key': request_key,
            'ranges': [[start, end] for start, end in ranges],
            'domains': {name: str(target_paths[name]) for name in sorted(target_paths)},
            'phase': 'migrating',
        }
        self._write_compact_state(state_doc)

        expired_indexes, expired_count, retained_bytes = \
            self._classify_expired_records(manifest, ranges)
        B = retained_bytes

        # Three equal-ish thirds with ceil(kB/3) cuts; each third is stored on
        # exactly two disks and each sorted-name disk role holds two thirds.
        # Every two-third pair is <= ceil(2B/3) for all B mod 3.
        cuts = [0, (B + 2) // 3, (2 * B + 2) // 3, B]
        third_ranges = [(cuts[q], cuts[q + 1]) for q in range(3)]
        role_pairs = ((0, 1), (0, 2), (1, 2))
        sorted_names = sorted(target_paths)
        domain_thirds = {
            name: role_pairs[index] for index, name in enumerate(sorted_names)
        }

        disk_base = {}
        disk_length = {}
        for name in sorted_names:
            base = 0
            bases = {}
            for q in domain_thirds[name]:
                bases[q] = base
                base += cuts[q + 1] - cuts[q]
            disk_base[name] = bases
            disk_length[name] = base

        third_meta = []
        third_hashes = [hashlib.sha256() for _ in range(3)]
        for q in range(3):
            q_start, q_end = third_ranges[q]
            copies = {}
            for name in sorted_names:
                if q in disk_base[name]:
                    copies[name] = {
                        'off': disk_base[name][q],
                        'len': q_end - q_start,
                    }
            third_meta.append({
                'q': q,
                'start': q_start,
                'end': q_end,
                'len': q_end - q_start,
                'sha256': None,
                'copies': copies,
            })

        body_handles = {}
        new_records = []
        material_failure = False
        try:
            for name in sorted_names:
                body_handles[name] = open(
                    target_paths[name] / _ARCHIVE_BODY_NAME, 'wb')

            stream_pos = 0
            for index, record in enumerate(manifest['records']):
                record_meta = dict(record)
                if index in expired_indexes:
                    # Boundary metadata survives; no body is copied and no
                    # expired bytes are ever read from the old disks.
                    record_meta['expired'] = True
                    new_records.append(record_meta)
                    continue

                # Reads only this retained record's own stream segments from
                # the OLD three-disk quarter layout and verifies the whole
                # record against its sealed digest.
                try:
                    data = self._reconstruct_record(
                        manifest, old_positions, record)
                except _RecordMaterialUnavailable:
                    material_failure = True
                    break

                record_meta['expired'] = False
                record_meta['stream_off'] = stream_pos
                new_records.append(record_meta)

                data_len = len(data)
                rec_end_stream = stream_pos + data_len
                for q in range(3):
                    q_start, q_end = third_ranges[q]
                    lo = max(stream_pos, q_start)
                    hi = min(rec_end_stream, q_end)
                    if lo >= hi:
                        continue
                    segment = data[lo - stream_pos:hi - stream_pos]
                    third_hashes[q].update(segment)
                    segment_in_third = lo - q_start
                    for disk_name, loc in third_meta[q]['copies'].items():
                        out = body_handles[disk_name]
                        out.seek(int(loc['off']) + segment_in_third)
                        out.write(segment)
                stream_pos = rec_end_stream

            for handle in body_handles.values():
                handle.flush()
                os.fsync(handle.fileno())
            for handle in body_handles.values():
                handle.close()
            body_handles.clear()
        except BaseException:
            for handle in body_handles.values():
                if handle is not None:
                    try:
                        handle.close()
                    except OSError:
                        pass
            for name in sorted_names:
                try:
                    (target_paths[name] / _ARCHIVE_BODY_NAME).unlink(missing_ok=True)
                except OSError:
                    pass
            raise

        if material_failure:
            # A retained record has no verifiable old material.  Remove this
            # attempt's partial target files; the binding stays so the same
            # request/targets can be retried after repairing old material.
            for name in sorted_names:
                try:
                    (target_paths[name] / _ARCHIVE_BODY_NAME).unlink(missing_ok=True)
                except OSError:
                    pass
            return {'status': 'archive_unavailable'}

        for q in range(3):
            third_meta[q]['sha256'] = third_hashes[q].hexdigest()

        for name in sorted_names:
            actual_size = (target_paths[name] / _ARCHIVE_BODY_NAME).stat().st_size
            if actual_size != disk_length[name]:
                raise OSError(
                    'compacted disk %s body length %d does not match layout %d'
                    % (name, actual_size, disk_length[name]))

        compact_result = {
            'status': 'compacted',
            'retained_bytes': B,
            'expired_records': expired_count,
        }
        new_manifest = dict(manifest)
        new_manifest['B'] = B
        new_manifest['layout'] = _COMPACT_LAYOUT
        new_manifest['record_count'] = len(new_records)
        new_manifest['domains'] = {
            name: {
                'path': str(target_paths[name]),
                'file': _ARCHIVE_BODY_NAME,
                'length': disk_length[name],
                'quarters': list(domain_thirds[name]),
            }
            for name in sorted_names
        }
        # Reuse the generic segment shape (q/start/end/len/sha256/copies);
        # with three entries this is the compacted thirds layout.
        new_manifest['quarters'] = third_meta
        new_manifest['records'] = new_records
        new_manifest['compact'] = {
            'completed': True,
            'request_key': request_key,
            'ranges': [[start, end] for start, end in ranges],
            'expired_records': expired_count,
            'retained_bytes': B,
            'result': compact_result,
        }
        new_manifest['switch_seq'] = int(manifest.get('switch_seq', 0)) + 1

        new_positions = {name: target_paths[name] for name in sorted_names}

        # Verification 1: read every assigned third back in bounded chunks and
        # check its SHA-256 against the computed third digest.
        for name in sorted_names:
            body_path = target_paths[name] / _ARCHIVE_BODY_NAME
            with open(body_path, 'rb') as handle:
                for q in domain_thirds[name]:
                    qinfo = third_meta[q]
                    loc = qinfo['copies'][name]
                    handle.seek(int(loc['off']))
                    written = self._read_exact_chunks(handle, int(qinfo['len']))
                    if (len(written) != int(qinfo['len'])
                            or hashlib.sha256(written).hexdigest() != qinfo['sha256']):
                        raise OSError(
                            'compacted disk %s third %d failed write verification'
                            % (name, q))

        # Verification 2: every retained record reassembles and passes its
        # original whole-record digest under each single-target-disk loss.
        for lost in sorted_names:
            if not self._all_records_recoverable(
                    new_manifest, new_positions, excluded={lost}):
                raise OSError(
                    'compacted target combination cannot survive losing disk %s'
                    % lost)

        # Migration target verification is complete; the registration switch
        # has not happened, so concurrent readers still use the old manifest.
        if before_switch is not None:
            before_switch()

        # Single atomic commit point: readers see either the old archive
        # manifest (old disks) or this compacted manifest (new targets).
        self._write_archive_atomic(new_manifest)
        self._compact_state_path().unlink(missing_ok=True)
        _fsync_directory(self.root)
        return dict(compact_result)


# ---------------------------------------------------------------------------
# Incident evidence pre-planning and evidence-package publishing
# ---------------------------------------------------------------------------

_INCIDENT_NAME_RE = re.compile(r'[A-Za-z0-9_-]{1,32}\Z')
_INCIDENT_FIELDS = frozenset((
    'archive', 'start', 'role', 'from_minute', 'to_minute', 'score',
    'approved_revision', 'length',
))
_INCIDENT_PUBLISH_FIELDS = frozenset((
    'archive', 'start', 'role', 'from_minute', 'to_minute', 'score',
))
_INCIDENT_MAX_ROLES = 8
_INCIDENT_MAX_PER_ROLE = 8
_INCIDENT_MAX_ARCHIVES = 16
_INCIDENT_MAX_MINUTES = 1440
_INCIDENT_MAX_SCORE = 127
_INCIDENT_MAX_RECORD_BYTES = 81920
_INCIDENT_MAX_START = 256 * 1024 * 1024 - 1
_INCIDENT_MAX_PACKAGE_BYTES = 512 * 1024


def _is_plain_int(value):
    """All integer parameters reject bool explicitly."""
    return type(value) is int


def _valid_incident_name(value):
    return isinstance(value, str) and _INCIDENT_NAME_RE.match(value) is not None


def _parse_nomination(item, allowed_roles, known_archives, *, full_metadata):
    """Validate one candidate dict and return a compact normalized tuple.

    ``full_metadata=True`` parses the plan_incident shape (with
    approved_revision/length); otherwise the publish_incident shape (without
    them, they are supplied from the sealed archive later).
    """
    if not isinstance(item, dict):
        raise ValueError('each candidate must be a dict')
    required = (_INCIDENT_FIELDS if full_metadata
                else _INCIDENT_PUBLISH_FIELDS)
    if frozenset(item) != required:
        raise ValueError('candidate has unexpected or missing fields')

    archive = item['archive']
    if not _valid_incident_name(archive):
        raise ValueError('invalid archive name: %r' % (archive,))
    if known_archives is not None and archive not in known_archives:
        raise ValueError('unknown archive name: %r' % (archive,))

    role = item['role']
    if not _valid_incident_name(role) or role not in allowed_roles:
        raise ValueError('candidate uses a role outside roles: %r' % (role,))

    start = item['start']
    if not _is_plain_int(start) or not 0 <= start <= _INCIDENT_MAX_START:
        raise ValueError('start must be between 0 and 256 MiB - 1')

    from_minute = item['from_minute']
    to_minute = item['to_minute']
    if (not _is_plain_int(from_minute) or not _is_plain_int(to_minute)
            or not 0 <= from_minute < to_minute <= _INCIDENT_MAX_MINUTES):
        raise ValueError('require 0 <= from_minute < to_minute <= 1440')

    score = item['score']
    if not _is_plain_int(score) or not 0 <= score <= _INCIDENT_MAX_SCORE:
        raise ValueError('score must be between 0 and 127')

    if full_metadata:
        revision = item['approved_revision']
        if not _is_plain_int(revision) or revision not in (1, 2):
            raise ValueError('approved_revision must be 1 or 2')
        length = item['length']
        if not _is_plain_int(length) or not 1 <= length <= _INCIDENT_MAX_RECORD_BYTES:
            raise ValueError('length must be between 1 and 81920')
    else:
        revision = None
        length = None

    return (archive, start, role, from_minute, to_minute, score,
            revision, length)


def _validate_common_request(candidates, roles, min_revision, max_bytes,
                             known_archives, *, full_metadata):
    if not isinstance(roles, (list, tuple)) or not 1 <= len(roles) <= _INCIDENT_MAX_ROLES:
        raise ValueError('roles must contain 1 to 8 entries')
    role_list = []
    for role in roles:
        if not _valid_incident_name(role) or role in role_list:
            raise ValueError('roles must be 1-32 chars, unique, using letters '
                             'digits "_" or "-"')
        role_list.append(role)
    # The result is independent of input order: roles are processed and
    # reported in a single canonical ascending order.
    role_list = sorted(role_list)
    role_set = frozenset(role_list)

    if not _is_plain_int(min_revision) or min_revision not in (1, 2):
        raise ValueError('min_revision must be 1 or 2')
    if (not _is_plain_int(max_bytes)
            or not 1 <= max_bytes <= _INCIDENT_MAX_PACKAGE_BYTES):
        raise ValueError('max_bytes must be between 1 and 512 KiB')

    if not isinstance(candidates, list):
        raise ValueError('candidates must be a list')

    parsed = []
    seen = set()
    per_role_count = {role: 0 for role in role_list}
    archives_seen = set()
    for item in candidates:
        entry = _parse_nomination(item, role_set, known_archives,
                                  full_metadata=full_metadata)
        identity = (entry[0], entry[1])
        if identity in seen:
            raise ValueError('candidate identity (archive, start) is duplicated')
        seen.add(identity)
        archives_seen.add(entry[0])
        per_role_count[entry[2]] += 1
        if per_role_count[entry[2]] > _INCIDENT_MAX_PER_ROLE:
            raise ValueError('each role accepts at most 8 candidates')
        parsed.append(entry)
    if len(archives_seen) > _INCIDENT_MAX_ARCHIVES:
        raise ValueError('a request involves at most 16 archives')
    return role_list, parsed


def _group_candidates(parsed, role_list, min_revision):
    """Eligible candidates per canonical role, sorted for deterministic DFS.

    Each tuple keeps
    ``(archive, start, role, from_minute, to_minute, score, revision, length)``.
    Higher score first, then shorter body, earlier window and the lexical
    identity first, so the first feasible leaf already sits close to the
    global optimum and the branch-and-bound prunes aggressively.
    """
    grouped = []
    for role in role_list:
        entries = [entry for entry in parsed
                   if entry[2] == role and entry[6] >= min_revision]
        entries.sort(key=lambda entry: (
            -entry[5], entry[7], entry[3], entry[4], entry[0], entry[1]))
        grouped.append(entries)
    return grouped

def _suffix_score_bounds(grouped):
    """Maximum remaining score from each depth onwards (inclusive)."""
    bounds = [0] * (len(grouped) + 1)
    for depth in range(len(grouped) - 1, -1, -1):
        entries = grouped[depth]
        best_here = entries[0][5] if entries else 0
        bounds[depth] = best_here + bounds[depth + 1]
    return bounds


def _suffix_min_length(grouped):
    """Smallest record length still selectable from each depth onwards."""
    bounds = [0] * (len(grouped) + 1)
    for depth in range(len(grouped) - 1, -1, -1):
        entries = grouped[depth]
        best_here = min((entry[7] for entry in entries), default=0)
        bounds[depth] = best_here + bounds[depth + 1]
    return bounds


def _suffix_min_from(grouped):
    """Smallest from_minute still selectable from each depth onwards.

    A leaf's common minute is the maximum chosen from_minute, which is at
    least the smallest remaining from_minute; this feeds the optimistic key.
    """
    bounds = [0] * (len(grouped) + 1)
    running = _INCIDENT_MAX_MINUTES
    for depth in range(len(grouped) - 1, -1, -1):
        entries = grouped[depth]
        best_here = min((entry[3] for entry in entries),
                        default=_INCIDENT_MAX_MINUTES)
        running = min(running, best_here)
        bounds[depth] = running
    return bounds


def _select_plan(grouped, max_bytes):
    """Branch-and-bound selection shared by planning and publishing.

    Optimization order for feasible plans:

    1. total score descending;
    2. total body length ascending;
    3. earliest common minute ascending (max of chosen from_minutes);
    4. identity tuple ``((archive, start), ...)`` in canonical role order
       ascending.

    The DFS visits each role's candidates in an order matching that priority
    locally, and prunes a node whenever even the most optimistic feasible
    completion cannot beat the incumbent's full ordering key.  Returns the
    chosen entries in canonical role order, or ``None`` with no feasible plan.
    """
    if any(not entries for entries in grouped):
        return None

    depth_count = len(grouped)
    score_bounds = _suffix_score_bounds(grouped)
    min_length_bounds = _suffix_min_length(grouped)
    min_from_bounds = _suffix_min_from(grouped)
    chosen = [None] * depth_count
    best = {'key': None, 'entries': None}

    def visit(depth, score_sum, length_sum, lo_minute, hi_minute):
        if depth == depth_count:
            identities = tuple(
                (chosen[i][0], chosen[i][1]) for i in range(depth_count))
            # Smaller key = better, with every objective oriented directly:
            # total score high (negated), total body short, earliest common
            # minute, then the identity tuple lex-smallest in role order.
            key = (-score_sum, length_sum, lo_minute, identities)
            incumbent = best['key']
            if incumbent is None or key < incumbent:
                best['key'] = key
                best['entries'] = tuple(chosen)
            return

        optimistic_score = score_sum + score_bounds[depth]
        incumbent = best['key']
        if incumbent is not None and -optimistic_score > incumbent[0]:
            return

        for entry in grouped[depth]:
            entry_score = entry[5]
            entry_length = entry[7]
            entry_from = entry[3]
            entry_to = entry[4]
            new_length = length_sum + entry_length
            if new_length > max_bytes:
                continue
            new_lo = entry_from if entry_from > lo_minute else lo_minute
            new_hi = entry_to if entry_to < hi_minute else hi_minute
            if new_lo >= new_hi:
                continue

            # Optimistic "smaller-is-better" key for the best completion
            # below this node; prune when even it cannot beat the incumbent
            # on the three prefix-independent objectives
            # (score/length/minute).  Identity is a whole-tuple tie-break and
            # is resolved exactly at each leaf rather than used for pruning,
            # because a later leaf may replace the incumbent's identity while
            # keeping the first three objectives equal.
            opt_score = score_sum + entry_score + score_bounds[depth + 1]
            opt_length = new_length + min_length_bounds[depth + 1]
            opt_from = min(entry_from, min_from_bounds[depth + 1])
            opt_lo = new_lo if new_lo > opt_from else opt_from
            opt_key = (-opt_score, opt_length, opt_lo)
            if incumbent is not None and opt_key > incumbent[:3]:
                continue

            chosen[depth] = entry
            visit(depth + 1, score_sum + entry_score, new_length, new_lo,
                  new_hi)
            chosen[depth] = None

    visit(0, 0, 0, 0, _INCIDENT_MAX_MINUTES)
    return best['entries']


def _format_ready(role_list, chosen):
    total_score = sum(entry[5] for entry in chosen)
    total_bytes = sum(entry[7] for entry in chosen)
    minute = max(entry[3] for entry in chosen)
    selected = [
        {'role': role_list[index], 'archive': entry[0], 'start': entry[1]}
        for index, entry in enumerate(chosen)
    ]
    return {
        'status': 'ready',
        'minute': minute,
        'total_score': total_score,
        'total_bytes': total_bytes,
        'selected': selected,
    }


def plan_incident(candidates, *, roles, min_revision, max_bytes):
    """Pick one eligible record per required role from candidate metadata only.

    The function never touches the filesystem.  See the module-level contract
    for the tie-breaking order; returns ``{"status": "no_plan"}`` when no
    combination satisfies revision, common-minute and byte-budget limits.
    """
    role_list, parsed = _validate_common_request(
        candidates, roles, min_revision, max_bytes, None,
        full_metadata=True)
    grouped = _group_candidates(parsed, role_list, min_revision)
    chosen = _select_plan(grouped, max_bytes)
    if chosen is None:
        return {'status': 'no_plan'}
    return _format_ready(role_list, chosen)


def _destination_path(destination):
    if not isinstance(destination, (str, os.PathLike)):
        raise ValueError('destination must be a local file path')
    return Path(os.fspath(destination))


def publish_incident(archives, candidates, destination, *,
                     roles, min_revision, max_bytes):
    """Select, verify and atomically publish an offline-readable ZIP package.

    Archive record metadata (revision and exact body length) comes from the
    sealed ``ProtectedArchive`` control directories, never from the caller's
    nominations.  Nominations may reference records retired by
    ``ProtectedArchive.compact``: feasibility is first judged with all sealed
    metadata (``no_plan`` when nothing qualifies), then expired nominations
    are excluded; if the original request had a plan but no retained-only
    plan exists the call returns ``retention_blocked`` without reading any
    body.  Otherwise the best retained plan is selected and records whose
    body material is currently unreadable are excluded for the rest of this
    call with the whole plan re-optimized over the remaining retained
    candidates; only when every retained plan fails on material faults does
    the call return ``archive_unavailable``.
    """
    if not isinstance(archives, Mapping) or not 1 <= len(archives) <= _INCIDENT_MAX_ARCHIVES:
        raise ValueError('archives must map 1 to 16 archive names to control roots')
    archive_handles = {}
    for name, control_root in archives.items():
        if not _valid_incident_name(name):
            raise ValueError('invalid archive name: %r' % (name,))
        if not isinstance(control_root, (str, os.PathLike)):
            raise ValueError('archive control root must be a local directory path')
        # Opening the sealed manifest also rejects unknown/unsealed roots.
        handle = ProtectedArchive(control_root)
        manifest = handle._load_archive()
        positions = handle._positions(manifest)
        record_by_start = {
            int(sealed_record['start']): sealed_record
            for sealed_record in manifest['records']
        }
        archive_handles[name] = (handle, manifest, positions, record_by_start)

    target = _destination_path(destination)
    role_list, parsed_nominations = _validate_common_request(
        candidates, roles, min_revision, max_bytes,
        frozenset(archive_handles), full_metadata=False)

    # Resolve each nomination against its sealed control metadata.
    parsed = []
    for nomination in parsed_nominations:
        archive_name, start = nomination[0], nomination[1]
        _handle, manifest, _positions, record_by_start = \
            archive_handles[archive_name]
        record = record_by_start.get(start)
        if record is None:
            raise ValueError(
                'nomination start %d is not an existing record in archive %r'
                % (start, archive_name))
        parsed.append((
            archive_name,
            start,
            nomination[2],
            nomination[3],
            nomination[4],
            nomination[5],
            int(record['revision']),
            int(record['len']),
        ))

    # Expired records survive only as control metadata after a compact; their
    # bodies are gone and must never be read.  Collect their identities from
    # every opened sealed manifest (uncompacted archives have none).
    expired_identities = set()
    for archive_name, (_handle, _manifest, _positions, record_by_start) \
            in archive_handles.items():
        for start, sealed_record in record_by_start.items():
            if sealed_record.get('expired'):
                expired_identities.add((archive_name, start))

    # First judge feasibility with ALL original sealed metadata, exactly as
    # the pre-retention contract: no qualifying combination at all stays
    # no_plan and no body is touched.
    grouped_all = _group_candidates(parsed, role_list, min_revision)
    chosen_all = _select_plan(grouped_all, max_bytes)
    if chosen_all is None:
        return {'status': 'no_plan'}

    # Retention gate: drop expired nominations and optimize over the retained
    # candidates only.  If the original request had a plan but every plan now
    # needs an expired record, report retention_blocked without reading any
    # body (expired or otherwise).
    parsed_retained = [
        entry for entry in parsed
        if (entry[0], entry[1]) not in expired_identities
    ]
    grouped = _group_candidates(parsed_retained, role_list, min_revision)
    chosen = _select_plan(grouped, max_bytes)
    if chosen is None:
        return {'status': 'retention_blocked'}

    # Re-verify and fetch whole record bodies through ProtectedArchive; any
    # record that currently has no verifiable material is excluded and the
    # full plan is re-optimized over the remaining RETAINED candidates.
    verified = {}
    excluded = set()

    def rebuild_plan(current_chosen):
        while True:
            blocked = None
            for entry in current_chosen:
                identity = (entry[0], entry[1])
                if identity in excluded:
                    blocked = identity
                    break
                if identity in verified:
                    continue
                handle, manifest, positions, _by_start = \
                    archive_handles[entry[0]]
                sealed_record = _by_start[entry[1]]
                try:
                    data = handle._reconstruct_record(
                        manifest, positions, sealed_record)
                except _RecordMaterialUnavailable:
                    blocked = identity
                    break
                verified[identity] = data
            if blocked is None:
                return current_chosen
            excluded.add(blocked)
            remaining = [
                [entry for entry in entries
                 if (entry[0], entry[1]) not in excluded]
                for entries in grouped
            ]
            current_chosen = _select_plan(remaining, max_bytes)
            if current_chosen is None:
                return None
            # The blocked identity is now excluded from every remaining plan,
            # so the next iteration either verifies new material or excludes
            # another record; the loop always terminates.

    chosen = rebuild_plan(chosen)
    if chosen is None:
        return {'status': 'archive_unavailable'}

    ready = _format_ready(role_list, chosen)
    manifest_selected = []
    for index, entry in enumerate(chosen):
        identity = (entry[0], entry[1])
        data = verified[identity]
        _handle, _manifest, _positions, by_start = archive_handles[entry[0]]
        sealed_record = by_start[entry[1]]
        manifest_selected.append({
            'role': role_list[index],
            'archive': entry[0],
            'start': entry[1],
            'end': int(sealed_record['end']),
            'approved_revision': int(sealed_record['revision']),
            'length': int(sealed_record['len']),
            'sha256': hashlib.sha256(data).hexdigest(),
        })

    package_manifest = dict(ready)
    package_manifest['selected'] = manifest_selected
    manifest_bytes = json.dumps(
        package_manifest, separators=(',', ':'), sort_keys=True).encode('utf-8')

    # Stage the whole package next to the target and publish with one atomic
    # replace; any failure before the replace leaves the previous target file
    # untouched and the original I/O exception propagates to the caller.
    fd, tmp_name = tempfile.mkstemp(prefix='.incident-', suffix='.zip.tmp',
                                    dir=str(target.parent))
    staged = Path(tmp_name)
    try:
        with os.fdopen(fd, 'wb') as raw:
            with zipfile.ZipFile(raw, 'w', compression=zipfile.ZIP_DEFLATED) as package:
                package.writestr('manifest.json', manifest_bytes)
                for index, entry in enumerate(chosen):
                    package.writestr(
                        'records/%s.bin' % role_list[index],
                        verified[(entry[0], entry[1])])
            raw.flush()
            os.fsync(raw.fileno())
        os.replace(staged, target)
        _fsync_directory(target.parent)
    except BaseException:
        staged.unlink(missing_ok=True)
        raise
    return ready
