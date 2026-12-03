import io
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from demo import EXPECTED, exercise
from redacted_export import Redactor


class RedactionTests(unittest.TestCase):
    def test_split_tokens_and_interrupted_export(self):
        with TemporaryDirectory() as temp:
            self.assertEqual(exercise(Path(temp)), (2, EXPECTED))

    def test_matches_are_independent_of_chunk_boundaries_and_flush_partial_prefix(self):
        with TemporaryDirectory() as temp:
            target = Path(temp) / 'delivery.log'
            sanitizer = Redactor([b'ab', b'ababc', b'bc', b'zoo'])
            data = b'ababc-ab-bc-zo'
            expected = b'[REDACTED]-[REDACTED]-[REDACTED]-zo'
            for size in range(1, len(data) + 1):
                with self.subTest(size=size):
                    self.assertEqual(sanitizer.publish(io.BytesIO(data), target, chunk_size=size), 3)
                    self.assertEqual(target.read_bytes(), expected)

    def test_empty_rules_transmit_binary_bytes_verbatim(self):
        with TemporaryDirectory() as temp:
            target = Path(temp) / 'delivery.log'
            self.assertEqual(Redactor([]).publish(io.BytesIO(b'\x00\xff'), target, chunk_size=1), 0)
            self.assertEqual(target.read_bytes(), b'\x00\xff')
