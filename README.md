# Streaming redaction before log publication

`Redactor.publish(source, destination)` reads a blocking binary source and publishes a log export after replacing configured literal byte strings with `[REDACTED]`. Matches are leftmost and longest at each starting byte. A bounded suffix spans read calls, so token boundaries are independent of the source chunk size. The marker is written directly to output and never rescanned. The complete redacted export is file-synced and atomically replaces the destination. An input error preserves the old export and removes the partial staging file.

The caller supplies up to 256 exact literals of 1–256 bytes. Matching treats bytes literally, with no decoding, transformations, or discovery of unconfigured values. The caller chooses a trusted destination directory and a single publisher for each path. Atomic replacement controls file visibility. The parent directory is not synced by this wrapper.

`redacted_export.RollingExport(root)` adds **batched, resumable, rule-versioned** delivery on top of the same matching rules: one trusted local directory is one export, a single writer may run concurrently with read-only callers, each `advance` publishes a batch of whole LF-delimited records atomically, `rotate` switches the vocabulary once at a persistent cut, and `read_page` serves committed records using only the export directory.

## Run locally

Python 3.9+ and the standard library. All demo tokens and log lines are synthetic.

```sh
python3 -m venv .venv
.venv/bin/python -m pip check
.venv/bin/python -B -m unittest -v          # all tests (legacy + RollingExport)
.venv/bin/python -B demo.py                 # legacy Redactor demo
.venv/bin/python -B rolling_min_example.py   # minimal RollingExport walkthrough
.venv/bin/python -B rolling_example.py      # fuller chain: crash, retry, pages
```

Expected legacy demonstration output

```text
replacements=2 longest_match=true interrupted_export=previous_bytes_preserved
```

---

# RollingExport：逐批提交、重开续跑、按规则版本交付

## 最小可运行例子

下面的代码与仓库中的 `rolling_min_example.py` 完全一致；把它放在与 `redacted_export.py` 同一目录后执行 `python3 -B rolling_min_example.py` 即可。完整的故障注入与分页停点演示见 `rolling_example.py`（对应测试 `ReadmeExampleTests` 会实际运行它）。

```python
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
```

实际输出（关键行）：

```text
init: {'observed_end': 0, 'committed_offset': 0, 'cut': None, 'final': False}
advance: {'observed_end': 27, 'committed_offset': 22, 'cut': None, 'final': False}
rotate: {'observed_end': 27, 'committed_offset': 22, 'cut': 27, 'final': False}
failed batch: transport down
retry: {'observed_end': 62, 'committed_offset': 62, 'cut': 27, 'final': False}
cross: b'[REDACTED]=cross [REDACTED]=9\n' rev= 1
policy: policy_blocked cursor= 22
bytes: byte_limit cursor= 22
final: {'observed_end': 62, 'committed_offset': 62, 'cut': 27, 'final': True}
end page: eof
```

注意跨切点记录 `order-id=cross invoice=9\n`：切点落在旧词表最长匹配 `order-id` 内部，该完整匹配仍整体替换为一个 `[REDACTED]`；匹配消耗完后，切点之后的 `invoice` 按版本 2 命中。整条记录的 `approved_revision` 仍是 `1`（起点在切点之前）。

## 目录与提交模型

`root` 是一个可信本地目录，一份导出对应一个目录：

```text
root/
  export.json            # 唯一提交点：状态 + 已提交批次清单（原子 replace）
  vocab-1.bin            # 版本 1 词表（长度前缀二进制）
  vocab-2.bin            # 版本 2 词表（rotate 后出现）
  batches/b000001/
    data.bin             # 本批每条记录脱敏后的字节（连续拼接）
    index.json           # 每条记录 start/end/revision/off/len
  batches/b000002/ ...
  .staging/              # 进行中的批次临时目录（失败/重开时清扫）
```

一次 `advance` 把本批全部新记录的脱敏字节、每条元数据、新的 `observed_end`/`committed_offset`、`cut` 与 `final` 一起写入暂存批次，fsync 后 rename 进 `batches/`，最后用一次原子 `os.replace` 更新 `export.json`。读者每次 `read_page`/`state` 都从磁盘重读清单，因此：

- 提交生效前（源出错、进程 `os._exit`、被杀），独立重开只能看到上一份完整提交；
- 提交生效后即使写进程没来得及返回，重开也能看到新批次；
- 等待下一次源读取期间，只读调用方立刻能读到上一份提交；
- 读者仅凭导出目录即可重开并读取，不需要源文件或词表。

## API

### `RollingExport(root)`

构造一个导出句柄；不要求目录已存在。已初始化的目录直接用同一路径重新构造即可续跑（`state()`/`read_page()` 每次读盘）。

### `initialize(literals)`

在**空目录**建立版本 1，写入 `vocab-1.bin` 和初始 `export.json`，返回初始 `state()`：

```python
{'observed_end': 0, 'committed_offset': 0, 'cut': None, 'final': False}
```

词表沿用旧限制：最多 256 个 `bytes`，每个长度 1–256；新入口（`initialize` 与 `rotate`）的词条不得包含 LF（`b'\n'`）。目录非空、`export.json` 已存在或词表非法都会抛 `ValueError`。

### `state()`

返回恰好四个键的新字典：`observed_end`、`committed_offset`、`cut`、`final`。所有偏移都是**原始源字节的绝对位置**；两个偏移初始为 0。

### `advance(source, end, final=False, chunk_size=65536)`

- `source` 为可定位二进制源；调用方确认 `end` 是独占上界。调用内部先 `seek(committed_offset)`，只读取 `[原 committed_offset, end)`。
- 每次调用最多接收 1 MiB 原始字节（`end - committed_offset <= 1 MiB`，否则失败）、最多完成 128 条记录（第 129 条完成即整批失败、不提交）。
- 读取请求大小不超过 `chunk_size`，取值范围沿用旧接口：`type(chunk_size) is int` 且 `1 <= chunk_size <= 1 MiB`；接受有进展的短读；返回非 `bytes`、超过请求长度或在覆盖 `end` 前读到 EOF（截短）都失败。源自身抛出的 `OSError` 原样保留。
- 读齐整个范围后才把 `observed_end` 推进到 `end`；只有完整记录（含 LF，或明确结束时的末尾非空记录）才推进 `committed_offset`。未完成尾记录不落盘原始字节，下一次调用从 `committed_offset` 重新从源读取。
- 每条原始记录含 LF 最多 8 KiB；每份导出最多观察 256 MiB、最多提交 100,000 条记录，超限失败。
- `end` 不得小于当前 `observed_end`。
- `final=False` 时若范围末尾是无 LF 的半条记录，它只被观察、不提交；`final=True` 时提交末尾非空记录（可无 LF）并置 `final=True`、记录 `final_end=end`。
- 同一边界、同一结束状态的重试是幂等的：已提交的完整批次不会重复；允许用**同一个 `end`** 把未结束调用变为 `final=True`。结束后只允许重试原结束请求（必须 `final=True` 且 `end == final_end`），其余调用（包括 `rotate`）一律失败。

### `rotate(literals)`

在当前 `observed_end` 持久登记半开切点 `cut` 并返回 `state()`。每份导出只能从版本 1 切换到版本 2 一次；结束后不能切换；重复切换失败。

匹配规则：扫描一条记录时，在每个当前未消费位置按其**原始绝对起点**选择词表——位置 `< cut` 用版本 1，否则用版本 2；两边都坚持从左到右、同起点取最长词，整个匹配替换为一个 `[REDACTED]`。切点可以落在一个已选中的匹配内部：该完整匹配继续消耗其长度，然后从下一未消费位置按相应版本匹配。LF 原样保留。

每条交付记录保存 `approved_revision`：记录原始起点 `< cut` 为 `1`，`>= cut` 为 `2`，未切换全部为 `1`。**跨切点的整条记录按版本 1 交付**（其后半段可以实际使用版本 2 词表匹配）；已成功提交的历史记录内容与原始范围永不改变。

### `read_page(offset, min_revision, max_records, max_bytes)`

从已提交记录边界读取同一提交历史中的连续整条记录，返回：

```python
{
  "records": [{"start": int, "end": int, "data": bytes, "approved_revision": 1|2}, ...],
  "next_offset": int,   # 第一条未交付记录的原始起点；到边界时为 committed_offset
  "reason": "eof" | "awaiting_input" | "record_limit" | "policy_blocked" | "byte_limit",
}
```

参数：`min_revision ∈ {1,2}`；`max_records ∈ [1,64]`；`max_bytes ∈ [1,256 KiB]`，按**实际脱敏后字节数**计。`offset` 必须是某条已提交记录的起点，或恰好等于当前 `committed_offset`；非法偏移或参数抛 `ValueError`。

停点按以下**优先级**取第一个适用条件：

| 顺序 | 条件 | `reason` | 游标 `next_offset` |
|---|---|---|---|
| 1 | 没有更多已提交记录 | `eof`（`final=True`）/ `awaiting_input`（未结束） | `committed_offset` |
| 2 | 已交付条数达到 `max_records` | `record_limit` | 下一条记录的 `start` |
| 3 | 下一条 `approved_revision < min_revision` | `policy_blocked` | 该条记录的 `start`（空页时等于传入 `offset`） |
| 4 | 下一条脱敏后长度超过剩余字节额度 | `byte_limit` | 该条记录的 `start`（放不下整条时游标不动） |

只交付停点之前的合格记录。典型用法是循环 `read_page(page["next_offset"], ...)` 直到 `eof`/`awaiting_input`；遇到 `policy_blocked` 时可改用更小的 `min_revision` 或从该偏移改用对应版本的读取；遇到 `byte_limit`/`record_limit` 时用返回的 `next_offset` 翻页即可，游标不会跳过或重复记录。

## 失败后如何重开重试

1. `advance` 抛错时（源 I/O 错误、截短、超限、进程退出），本次批次的清单替换从未发生（或新批次目录是无引用孤儿，下次同序号提交会清扫），磁盘上仍是上一份完整提交。
2. 用同一目录重新构造 `RollingExport(root)`（或在原对象上直接重试），以**原 `committed_offset` 对应的源位置和同一个 `end`** 再次调用 `advance`。实现内部会 `seek(committed_offset)` 并重新读取整个范围。
3. 提交是单清单原子发布，因此重试会交齐该批且每条记录只有一份；成功后再用相同参数重试会因为偏移已推进而成为空操作（或命中 final 原请求重试），不会产生重复记录。
4. 写进程硬退出的验证见 `test_rolling_export.py::ProcessExitCrashTests`（子进程 `os._exit(42)` 后独立重开只看到旧提交，重试得到跨切点记录且仅一次）；写进程卡在源读取时读者仍可读旧提交见 `BlockedWriterConcurrentReaderTests`。

## 合成日志验证场景

`rolling_scenario.py` 构造任务要求的完整链路：先提交两条完整旧记录和跨切点记录的前半段（切点落在旧词表 `over`/`overlong` 长短重叠对的长匹配内部），随后 `rotate` 到含 `newrule` 与高频短词 `x` 的版本 2；下一批在读完跨切点记录字节后注入源故障（进程级 `os._exit` 另由 `rolling_crash_driver.py` 执行）；独立读者在写进程停住与退出重开后都只看到先前完整记录且切点仍在；重试从原提交偏移开始，跨切点记录按起点正确混合脱敏且只出现一次；同一跨切点偏移分别按版本 1/2 读取，版本 2 在该条前 `policy_blocked`，下一记录边界可读版本 2 新记录；小字节额度下 `byte_limit` 游标不动；110 条 `x`×4000 的高频记录使重试批原始数据为 440,171 字节（< 1 MiB）而脱敏正文为 4,400,179 字节（> 4 MiB），`tracemalloc` 测得 `advance` 内 Python 分配峰值约 252 KiB（预算 4 MiB），末条记录完整可读。

运行全部验证：

```sh
python3 -B -m unittest -v
```

共 24 个测试：原 3 个 `Redactor`/`demo` 回归测试保持不变（`Redactor` 类与基线逐字一致），新增 21 个覆盖链路、进程崩溃、并发读者、分页停点、全部参数/规模边界与两个 README 示例脚本的可运行性。
