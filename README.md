# Streaming redaction before log publication

`Redactor.publish(source, destination)` reads a blocking binary source and publishes a log export after replacing configured literal byte strings with `[REDACTED]`. Matches are leftmost and longest at each starting byte. A bounded suffix spans read calls, so token boundaries are independent of the source chunk size. The marker is written directly to output and never rescanned. The complete redacted export is file-synced and atomically replaces the destination. An input error preserves the old export and removes the partial staging file.

The caller supplies up to 256 exact literals of 1–256 bytes. Matching treats bytes literally, with no decoding, transformations, or discovery of unconfigured values. The caller chooses a trusted destination directory and a single publisher for each path. Atomic replacement controls file visibility. The parent directory is not synced by this wrapper.

## Run locally

Python 3.9+ and the standard library. All demo tokens and log lines are synthetic.

```sh
python3 -m venv .venv
.venv/bin/python -m pip check
.venv/bin/python -B -m unittest -v
.venv/bin/python -B demo.py
```

Expected demonstration output

```text
replacements=2 longest_match=true interrupted_export=previous_bytes_preserved
```
