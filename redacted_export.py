"""Publish a byte stream after redacting literal tokens across read boundaries."""
import os
from pathlib import Path
from tempfile import NamedTemporaryFile


MARKER = b'[REDACTED]'
MAX_READ = 1024 * 1024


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
