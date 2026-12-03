import io
from tempfile import TemporaryDirectory
from pathlib import Path

from redacted_export import Redactor


class InterruptedInput(io.BytesIO):
    def read(self, size):
        if self.tell() >= 12:
            raise OSError('synthetic transport stopped')
        return super().read(size)


def exercise(root):
    source = root / 'stream.raw'
    target = root / 'delivery.log'
    source.write_bytes(b'worker tag-demo-long status=ready\nworker tag-demo')
    sanitizer = Redactor([b'tag-demo', b'tag-demo-long'])
    with source.open('rb') as stream:
        count = sanitizer.publish(stream, target, chunk_size=3)
    try:
        sanitizer.publish(InterruptedInput(b'partial stream tag-demo'), target, chunk_size=3)
    except OSError as error:
        assert str(error) == 'synthetic transport stopped'
    else:
        raise AssertionError('interrupted input accepted')
    assert set(root.iterdir()) == {source, target}
    return count, target.read_bytes()


EXPECTED = b'worker [REDACTED] status=ready\nworker [REDACTED]'

if __name__ == '__main__':
    with TemporaryDirectory() as temp:
        assert exercise(Path(temp)) == (2, EXPECTED)
        print('replacements=2 longest_match=true interrupted_export=previous_bytes_preserved')
