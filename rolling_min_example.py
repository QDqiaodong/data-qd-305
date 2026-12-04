import io
import tempfile
from pathlib import Path

from redacted_export import RollingExport

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp) / "export"          # one trusted directory = one export
    src_path = Path(tmp) / "logs.raw"

    v1 = [b"order", b"order-id"]         # long/short overlapping pair
    v2 = [b"invoice"]

    old = b"order-id=1 ok\norder=2\n"    # two complete old-vocab records
    cross = b"order-id=cross invoice=9\n"
    cut = len(old) + len(b"order")       # cut lands inside 'order-id'
    src_path.write_bytes(old + cross + b"invoice=3 paid\n")
    end = src_path.stat().st_size

    exp = RollingExport(root)
    print("init:", exp.initialize(v1))   # version 1, offsets 0, cut None

    with src_path.open("rb") as src:
        print("advance:", exp.advance(src, cut))  # commits old records;
                                                  # cross prefix is observed
    print("rotate:", exp.rotate(v2))      # persistent cut at observed_end

    class FlakySource(io.BytesIO):
        def read(self, size=-1):
            raise OSError("transport down")       # preserve real I/O errors

    try:
        exp.advance(FlakySource(src_path.read_bytes()), end)
    except OSError as error:
        print("failed batch:", error)

    exp = RollingExport(root)            # reopen: only the last commit is visible
    with src_path.open("rb") as src:
        print("retry:", exp.advance(src, end))   # one atomic batch, no duplicates

    cross_start = len(old)
    page = exp.read_page(cross_start, 1, 64, 256 * 1024)
    cross_record = page["records"][0]
    print("cross:", cross_record["data"], "rev=", cross_record["approved_revision"])

    blocked = exp.read_page(cross_start, 2, 64, 256 * 1024)
    print("policy:", blocked["reason"], "cursor=", blocked["next_offset"])

    tiny = exp.read_page(cross_start, 1, 64, 10)
    print("bytes:", tiny["reason"], "cursor=", tiny["next_offset"])

    with src_path.open("rb") as src:
        print("final:", exp.advance(src, end, final=True))
    print("end page:", exp.read_page(0, 1, 64, 256 * 1024)["reason"])
