# Streaming redaction before log publication

`Redactor.publish(source, destination)` reads a blocking binary source and publishes a log export after replacing configured literal byte strings with `[REDACTED]`. Matches are leftmost and longest at each starting byte. A bounded suffix spans read calls, so token boundaries are independent of the source chunk size. The marker is written directly to output and never rescanned. The complete redacted export is file-synced and atomically replaces the destination. An input error preserves the old export and removes the partial staging file.

The caller supplies up to 256 exact literals of 1–256 bytes. Matching treats bytes literally, with no decoding, transformations, or discovery of unconfigured values. The caller chooses a trusted destination directory and a single publisher for each path. Atomic replacement controls file visibility. The parent directory is not synced by this wrapper.

`redacted_export.RollingExport(root)` adds **batched, resumable, rule-versioned** delivery on top of the same matching rules: one trusted local directory is one export, a single writer may run concurrently with read-only callers, each `advance` publishes a batch of whole LF-delimited records atomically, `rotate` switches the vocabulary once at a persistent cut, and `read_page` serves committed records using only the export directory.

## Run locally

Python 3.9+ and the standard library. All demo tokens and log lines are synthetic.

```sh
python3 -m venv .venv
.venv/bin/python -m pip check
.venv/bin/python -B -m unittest -v          # all tests (Redactor + Rolling + Protected + Incident)
.venv/bin/python -B demo.py                 # legacy Redactor demo
.venv/bin/python -B rolling_min_example.py   # minimal RollingExport walkthrough
.venv/bin/python -B rolling_example.py      # fuller chain: crash, retry, pages
.venv/bin/python -B protected_archive_example.py  # seal / fault pages / retirement / replace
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

## 三副本接管：预检 `plan_failover` 与接管发布 `apply_failover`

采集机故障后，值班组手上有三份可能截短或分叉的原始日志副本。两个新入口在**不改变普通单源导出入口、批次格式与已存记录**的前提下，让同一份 `RollingExport` 通过多数证明继续脱敏导出。仅使用标准库、本地目录与既有读页格式；`rotate`、`state`、`read_page` 在接管后照常工作。

### `plan_failover(sources, end, *, final=False, chunk_size=8192)`

`sources` 是固定键 `a`、`b`、`c` 到可定位二进制读对象或 `None` 的映射；两个调用可以传不同对象，副本只在单次调用内稳定。预检**不修改导出**，返回可跨进程原样传递的 JSON 字典。

- 每份副本从当前 `committed_offset` 独立按 LF 划分原始记录，逐字节推进连续前缀。只有至少两份副本在**同一个绝对起点**持有字节完全相同的整条记录（原始字节相同，脱敏结果相同不算）才确认该条；一致的两份可以逐条改变。分叉副本只有自身记录边界与待确认起点重合时才能投票。
- 短读有进展时继续；提前 EOF、单份副本 `OSError` 或读到超长记录（>8 KiB）只令该份副本从非法/不完整记录起退役，先前已确认记录仍有效。读对象返回非字节或超过本次请求大小是调用方违约，抛 `ValueError`。
- 停在首个不能确认的起点，绝不越过缺口（`reason="quorum_gap"`）；全部可观察字节都有同意时为 `complete`。`final=True` 时恰好到 `end` 的非空无 LF 尾部按整条记录确认；否则两份一致的无 LF 尾部只确认观察字节（计划的 `tail`，不推进 `committed_offset`）。
- 计划含 `records`（按序的 `start/end/小写十六进制 sha256`，摘要针对原始整条记录）、`tail`（同字段或 `None`）、`committed_offset`、`observed_end`、`reason`、`final`，并通过 `root` 与 `base`（预检时的已提交状态，含词表切点 `vocab_cut` 与观察尾部证明）绑定此导出。只有 `final=True` 且完整确认到 `end` 时计划的 `final` 才为真。
- 上限与 `advance` 一致：窗口最多 1 MiB（`end - committed_offset`）、每次最多 128 条完整记录、`chunk_size` 为 1–8192 的纯 `int`（布尔拒绝）、`end >= observed_end`。

### `apply_failover(sources, plan, *, chunk_size=8192, before_commit=None)`

- 每条完整记录与观察尾部都从**当前副本**重新取字节，逐条校验边界、长度与原始 SHA-256，一份符合证明即可，相邻各条可来自不同副本；当前多数分叉不能替代原证明。任何一项补不齐返回 `material_unavailable`，整次不推进。
- 若计划覆盖不到此前已观察的原始边界，或首条材料无法证明直到旧 `observed_end` 的全部旧尾部字节一致，返回 `observed_prefix_conflict`；检查以持久确认的原始尾部证明为准（只存长度与摘要），预检多数不能覆盖这段已观察原文。有待比对材料读不到时优先 `material_unavailable`，但计划本身覆盖不足可先拒绝。
- 沿用现有绝对起点选词表、同起点最长匹配与跨切点完整匹配；整条记录的 `approved_revision` 取起点所在版本。所有成功交付、偏移、结束状态与观察尾部证明在一次原子清单替换中一起发布。
- 返回 `{"status": ..., "state": ...}`，`status` 为 `committed`、`stale_plan`、`material_unavailable` 或 `observed_prefix_conflict`。词表已切换或状态已推进后用旧计划返回 `stale_plan`；刚成功的同一计划对象在状态未再变时可原样重试，返回同一成功结果且不再读源。`before_commit` 在暂存完毕、提交尚未生效时调用一次；回调中退出后独立重开只看到旧提交，原计划可重试。
- 资源计量：每个副本每次调用至多在开始定位一次，此后顺序读取、不重复请求已返回字节、不读越 `end`、单请求不超过 `chunk_size`；`tracemalloc` 相对进入前基线的新增 Python 峰值不超过 2 MiB；原始正文不落盘（观察尾部只持久保存长度与摘要）；本次新增普通文件逻辑长度总和不超过 `10 × (计划 committed_offset − 原 committed_offset) + 256 KiB`。

验证见 `test_failover_export.py`（`python3 -B -m unittest test_failover_export -v`，32 个测试），覆盖逐档多数、分叉边界投票、截短/超长/单副本故障、观察尾部与 final 收尾、跨副本取料、四种返回状态、`before_commit` 子进程退出与跨进程重试、单定位/有界短读计量、2 MiB 内存峰值、磁盘占用预算与 1,024 批次上限。


## 合成日志验证场景

`rolling_scenario.py` 构造任务要求的完整链路：先提交两条完整旧记录和跨切点记录的前半段（切点落在旧词表 `over`/`overlong` 长短重叠对的长匹配内部），随后 `rotate` 到含 `newrule` 与高频短词 `x` 的版本 2；下一批在读完跨切点记录字节后注入源故障（进程级 `os._exit` 另由 `rolling_crash_driver.py` 执行）；独立读者在写进程停住与退出重开后都只看到先前完整记录且切点仍在；重试从原提交偏移开始，跨切点记录按起点正确混合脱敏且只出现一次；同一跨切点偏移分别按版本 1/2 读取，版本 2 在该条前 `policy_blocked`，下一记录边界可读版本 2 新记录；小字节额度下 `byte_limit` 游标不动；110 条 `x`×4000 的高频记录使重试批原始数据为 440,171 字节（< 1 MiB）而脱敏正文为 4,400,179 字节（> 4 MiB），`tracemalloc` 测得 `advance` 内 Python 分配峰值约 252 KiB（预算 4 MiB），末条记录完整可读。

运行全部验证：

```sh
python3 -B -m unittest -v
```

共 59 个测试：原 3 个 `Redactor`/`demo` 回归测试保持不变（`Redactor` 类与基线逐字一致），`test_rolling_export.py` 的 21 个覆盖链路、进程崩溃、并发读者、分页停点、全部参数/规模边界与两个 README 示例脚本的可运行性；`test_protected_export.py` 的 12 个覆盖三盘封存契约、`ceil(3B/4)+65536` 容量上限、每批次 `index.json` 最多打开两次、移开源导出与 `disk-a` 后的故障读页与版本策略、退役判断、`before_switch` 子进程等待/退出/重试、替盘后再失盘与等长坏数据的连续前缀行为、回调取消与 I/O 错误恢复，以及 `protected_archive_example.py` 的可运行性；`test_incident_export.py` 的 23 个覆盖事故取证预排、证据包发布、故障重选与满额排序/分配上限。

---

# ProtectedArchive：三盘冗余封存、故障读页、退役判断与替盘

`redacted_export.ProtectedArchive(control_root)` 在不引入第三方依赖、不离开本地目录的前提下，把一份已经 `final=True` 的 `rolling-export/1` 导出封存到**一个始终可用的控制目录 + 三块调用方提供的独立空盘目录**中。封存后原始日志和源导出都可以离线：读页、退役判断和替盘只访问控制目录与三块登记盘。

## 冗余布局与容量上界

设全部已脱敏 `data` 顺序拼接后的总长度为 `B`。正文流按 `ceil(kB/4)` 切成四个季度块 `Q0..Q3`，按盘名升序把三块盘固定为三个角色，每块盘保存其中三个季度、每个季度恰好存两份：

```text
盘名排序 n0（如 disk-a）：Q0 Q1 Q2        （缺 Q3）
盘名排序 n1（如 disk-b）：Q0 Q1 Q3        （缺 Q2）
盘名排序 n2（如 disk-c）：Q0 Q2 Q3        （缺 Q1）
```

于是任意一块盘完全离线时，其余两块的并集仍覆盖全部四个季度；每块盘上只有一个 `body.bin`，其长度恰为所存三个季度之和，对任意 `B mod 4` 都不超过 `ceil(3B/4)`，加上控制元数据不占盘空间，满足每盘归档文件长度总和 `≤ ceil(3B/4) + 65536`。

控制目录 `control_root/archive.json` 是唯一提交点，保存：每条记录的原始 `start/end`、`approved_revision`、脱敏长度、在正文流中的偏移与整条 SHA-256；每个季度的区间、摘要与在各盘 `body.bin` 中的偏移/长度；三个登记盘名到绝对路径的映射。盘读取失败（含目录/文件缺失）、截短（短读）和内容校验失败都被当作该份材料不可用；一条记录会尝试各季度的全部副本组合，只有整条字节重算摘要与封存摘要一致才交付。

## 最小可运行例子

完整脚本与下面的流程一致：`protected_archive_example.py`（`python3 -B protected_archive_example.py`，退出码 0）。下面是最小骨架：

```python
import tempfile
from pathlib import Path
from redacted_export import RollingExport, ProtectedArchive

with tempfile.TemporaryDirectory() as tmp:
    tmp = Path(tmp)
    export_root = tmp / "rolling-export"   # 已有的 final=True 基线导出
    control = tmp / "control"              # 控制目录（由本类创建/使用）
    disks = {name: tmp / name for name in ("disk-a", "disk-b", "disk-c")}
    for path in disks.values():
        path.mkdir()                       # 三个初始为空、互不包含、
                                           # 与控制目录分离的绝对目录
    archive = ProtectedArchive(control)
    # seal 返回 None；domains 是恰好三个盘名 -> 绝对目录路径的映射。
    archive.seal(export_root, {n: str(p) for n, p in disks.items()})

    # 之后源导出与 disk-a 都可以移走；只需 control + 登记盘。
    import shutil
    shutil.move(str(export_root), str(tmp / "export-offline"))
    shutil.move(str(disks["disk-a"]), str(tmp / "disk-a-offline"))

    reader = ProtectedArchive(control)     # 重新构造：只认控制目录登记的位置
    page = reader.read_page(0, 1, 64, 256 * 1024)
    print(page["reason"], len(page["records"]), page["next_offset"])
    # eof 12 ... （按实际记录数）

    # 同一旧记录偏移上的高版本调用仍先命中策略停点
    # （cross_start 换成导出中跨切点记录的原始 start；这里用 0 演示）：
    blocked = reader.read_page(0, 2, 64, 256 * 1024)
    print(blocked["reason"], blocked["next_offset"])   # policy_blocked 0

    print(reader.retirement_check())
    # {'ready': False, 'blocked_if_lost': ['disk-b', 'disk-c']}
```

`protected_archive_example.py` 的实际关键输出（合成数据、确定性）：

```text
seal result: None
sealed records: 34 body B= 60117 per-disk cap= 110624
disk storage: disk-a bytes= 45088 within_cap= True
disk storage: disk-b bytes= 45088 within_cap= True
disk storage: disk-c bytes= 45088 within_cap= True
fault read: records= 34 exact_match= True stop= eof
high revision at old cross offset: policy_blocked cursor= 32
retirement check with disk-a gone: {'ready': False, 'blocked_if_lost': ['disk-b', 'disk-c']}
cancelled takeover preserved error: maintenance cancelled before switch
retirement after cancel: {'ready': False, 'blocked_if_lost': ['disk-b', 'disk-c']}
retry replace result: None
retirement after takeover: {'ready': True, 'blocked_if_lost': []}
corrupt disk page stop: archive_unavailable cursor= 4494 delivered_prefix= 26 prefix_matches= True barrier_start= 4494
protected archive example: OK
```

盘名规则为 1–32 个英文字母、数字、`_` 或 `-`；盘路径必须是绝对路径、已存在且为空，三块盘与控制目录两两不得互相包含。参数或封存状态非法抛 `ValueError`；源/盘的真实 `OSError` 原样抛出。

为大量小批次优化：一次 `seal` 先逐批打开一次 `batches/bXXXXXX/index.json` 汇总 `B` 并保留条目，再逐批打开 `data.bin` 流式复制，因此**每个已提交批次的 `index.json` 在一次封存中最多打开两次（本实现恰好一次）**，且不把整块正文读入内存（单条记录按既有 8 KiB 原始记录上限对应的脱敏长度读取并逐条哈希）。

## `read_page`：与 RollingExport 相同的停点，新增 `archive_unavailable`

签名、参数范围（`min_revision ∈ {1,2}`、`max_records ∈ [1,64]`、`max_bytes ∈ [1,256 KiB]`、偏移必须是已提交记录起点或封存时的 `committed_offset`）、页结构与停点优先级与 `RollingExport.read_page` 完全一致，边界使用封存时的最终边界（封存要求源导出 `final=True`，所以正常到尾为 `eof`）：

| 顺序 | 条件 | `reason` | 游标 |
|---|---|---|---|
| 1 | 没有更多记录 | `eof` | `committed_offset` |
| 2 | 已交付条数达到 `max_records` | `record_limit` | 下一条记录 `start` |
| 3 | 下一条 `approved_revision < min_revision` | `policy_blocked` | 该条 `start` |
| 4 | 下一条脱敏长度超过剩余字节额度 | `byte_limit` | 该条 `start` |
| 5 | 以上停点都不适用，但下一条无法从盘材料还原并通过整条校验 | `archive_unavailable` | 该条 `start` |

关键顺序保证：**先用控制元数据按原优先级决定该条是否应交付（版本不足仍是 `policy_blocked`，字节额度按封存长度判定），通过后才读取正文并还原校验**。出现 `archive_unavailable` 时，本页此前已交付的整条记录原样保留，`next_offset` 停在这条尚未交付记录的原始起点；修复盘或替盘后用同一游标重试即可，不会跳过或重复。一次 `read_page`（以及一次 `retirement_check`）在调用开始时加载一次清单并固定一组盘位置快照，调用中途即使盘目录被切换也沿用同一组位置。

等长坏数据场景的行为（`test_protected_export.py` 完整复现）：移走 `disk-b` 后存活组合为新 `disk-a` + `disk-c`；把 `disk-c/body.bin` 覆写成等长坏字节后，`Q3` 失去所有可校验副本，分页只交付坏区之前的连续可校验前缀，停在第一条跨入 `Q3` 的记录的原始起点。

## `retirement_check()`：现在能交齐 ≠ 还能再丢一块

```python
ProtectedArchive(control).retirement_check()
# -> {"ready": bool, "blocked_if_lost": [盘名, ...]}
```

检查在调用开始时固定一组已提交盘位置，并且**实际读取、重组、逐条校验全部记录**：对三个登记盘名分别假设它再离线一次，用其余两块盘尝试还原全部记录；只要有一条记录失败，就把该假设移除的盘名加入 `blocked_if_lost`，按盘名升序返回；列表为空时 `ready=True`。

两种判断必须分开理解：

- 当前 `disk-a` 已被移走、`disk-b/disk-c` 两块仍能交齐全部记录时，`retirement_check()` 返回 `{'ready': False, 'blocked_if_lost': ['disk-b', 'disk-c']}`——因为再假设失去 `disk-b` 就只剩 `disk-c`（`Q1` 无副本），反之亦然；此时不应退役采集机上的最后一份导出。
- 替盘成功、三块盘都健康后返回 `{'ready': True, 'blocked_if_lost': []}`。
- 接管后再移走 `disk-b`，读页仍能由新 `disk-a` + `disk-c` 交齐，但检查重新返回 `['disk-a', 'disk-c']`（排序后），再次拒绝退役。

## `replace_domain(name, replacement, *, before_switch=None)`：替盘与取消后的继续

把已登记盘名 `name` 接管到另一个**独立的绝对空目录** `replacement`：

1. 从其余两个登记盘读取该盘所负责季度的材料（每个季度按摘要校验， donors 按名排序逐个尝试），按与旧盘完全相同的偏移布局写入 `replacement/body.bin`，`flush+fsync` 后读回逐季度校验长度与 SHA-256；其余两盘内容只读不写（测试断言其字节不变）。原盘离线也能完成。
2. 用“新位置 + 其余两盘”的前瞻组合，对三个盘名逐一做“再失一块”的全量还原校验；任一场景不能交齐则抛 `ValueError`，不切换。
3. 若提供了无参 `before_switch`，在此刻调用一次（新盘材料已写入并核验、切换尚未发生）。回调可以抛任意异常取消接管——异常原样透传；此时控制清单仍指向旧位置，独立读者按旧盘组合读页和 `retirement_check()` 结果不变。
4. 回调正常返回后，用一次原子 `os.replace` 更新 `archive.json` 中该盘的绝对路径并递增 `switch_seq`。成功返回 `None`；重开 `ProtectedArchive(control)` 即使用新目录。

**从取消的接管继续**：无论取消来自 `before_switch` 抛异常、准备阶段 `OSError`，还是切换前进程被杀/退出，控制清单都没有改动，重开仍使用此前登记的位置；作废的新目录里可能留下已写好的 `body.bin`，不要再复用它——**另建一个空目录作为 `replacement` 重新调用 `replace_domain` 即可**。`protected_archive_example.py` 演示了第一次回调 `raise RuntimeError('maintenance cancelled before switch')` 后用 `disk-a-new-2` 重试成功；`test_protected_export.py` 还用子进程驱动 `protected_replace_driver.py` 复现“回调中等待 → 独立对象核对交付与退役结果 → 进程在回调点 `os._exit(42)` → 重开核对旧登记 → 换空目录重试成功”的完整链路：

```sh
python3 -B protected_archive_example.py
python3 -B -m unittest test_protected_export -v
```

## 目录与文件

```text
control_root/
  archive.json            # ProtectedArchive 唯一提交点（元数据 + 校验 + 盘位置）
<disk-a>/body.bin         # 三个盘目录各只有一个正文文件（季度副本布局）
<disk-b>/body.bin
<disk-c>/body.bin
```

盘目录与控制目录由调用方提供并保证可信、每档案至多一个写者；读侧每次调用重读控制清单快照，因此写者替盘的原子切换与只读调用方可并发。

---

# 事故取证：预排 `plan_incident` 与证据包发布 `publish_incident`

值班员为每个必需角色提名多条候选记录，离线审核包对每个必需角色恰好交付一条，且这些记录必须覆盖同一个整数分钟、达到修订门槛并满足正文额度。两个新入口只使用 Python 标准库与本地目录，`Redactor`、`RollingExport`、`ProtectedArchive` 的既有入口、格式和已封存目录保持不变。

## `plan_incident(candidates, *, roles, min_revision, max_bytes)`

只依据传入的候选元数据求解，**不访问任何文件**。候选身份是 `(archive, start)`，同一份请求中只能提名一次；每个字典含 `archive`、`start`、`role`、`from_minute`、`to_minute`、`score`、`approved_revision`、`length`。

合格方案恰好为每个必需角色选一条 `approved_revision >= min_revision` 的记录，所有记录的半开分钟区间 `[from_minute, to_minute)` 存在至少一个共同整数分钟（区间只在端点相接不算相交），且完整脱敏正文长度之和不超过 `max_bytes`（只计正文、含记录原有 LF）。择优顺序：

1. 总 `score` 最大；
2. 总正文长度最短；
3. 共同范围的最早分钟（各 `from_minute` 的最大值）最早；
4. 仍同分时，按角色名升序排列的 `(archive, start)` 序列取字典序最小。

结果与候选输入顺序、`roles` 传入顺序无关（内部统一按角色名升序处理并输出）。无合格方案返回 `{"status": "no_plan"}`；有方案时：

```python
{
  "status": "ready",
  "minute": 12,                 # 共同范围最早的整数分钟
  "total_score": 240,
  "total_bytes": 200,
  "selected": [                 # 按角色名升序，每项 role/archive/start
    {"role": "gateway", "archive": "gateway-arc", "start": 380}, ...
  ],
}
```

满额 8 个角色各 8 条候选时为受限的分支限界搜索（8⁸ 以内的组合空间），从输入已构造好到函数返回，`tracemalloc` 相对调用前基线的新增 Python 分配峰值实测约十几 KiB，远低于 4 MiB 上限。所有整数参数（含各候选字段）都用 `type(x) is int` 排除布尔值；名称为 1–32 个 ASCII 字母、数字、下划线或连字符；`roles` 1–8 个不重复角色、每角色最多 8 条候选、一次最多涉及 16 个归档。

## `publish_incident(archives, candidates, destination, *, roles, min_revision, max_bytes)`

`archives` 是归档名到**现有已封存** `ProtectedArchive` 控制目录的映射（1–16 项）。这里的 `candidates` 不含 `approved_revision` 或 `length`——这两项一律取自各归档封存清单的记录元数据，调用方无法伪造；提名的 `start` 必须是该归档中既有记录的起点。未知归档名、非封存归档、不存在的记录起点或任何非法参数都抛 `ValueError` 且不更换目标。

流程：

1. 先按封存元数据执行与 `plan_incident` 完全相同的最优选择；低于修订门槛的记录根本不会读取正文。首次按元数据即无方案时返回 `{"status": "no_plan"}`，不动目标。
2. 对入选记录逐条通过 `ProtectedArchive` 的三盘重组与整条 SHA-256 校验取回正文，已校验正文在本次调用内复用。某条记录当前没有任何可校验材料（`archive_unavailable`）时，**仅排除该记录**（同一归档的其他记录不受牵连），对剩余候选重新求满足全部取证条件的最优方案——因此可能连带更换其他角色的选择。原先存在方案、排除后再无合格方案时返回 `{"status": "archive_unavailable"}`。
3. 成功时在目标父目录暂存整个 ZIP，再用一次原子 `os.replace` 发布；提交前任何失败都保留此前的目标文件，独立的目标写入错误或控制目录 I/O 错误原样抛出，调用方可重试。

成功返回最终实际交付方案的 `ready` 结果（形状同 `plan_incident`）。ZIP 仅含 `manifest.json` 与每个入选角色一个 `records/{role}.bin`，成员正文是该归档的精确脱敏字节，可由标准库 `zipfile` 离线读取。`manifest.json` 内嵌同一个 `ready` 结果，且 `selected` 每项额外带原始 `end`、`approved_revision`、`length` 与该成员正文的十六进制 `sha256`；审核人只持 ZIP 即可逐条核对，无需接触源日志、词表或任何归档目录。

## 最简用法

完整可运行脚本见 `incident_min_example.py`（`python3 -B incident_min_example.py`）。骨架：

```python
from redacted_export import plan_incident, publish_incident

# 1) 纯元数据预排（不碰文件）
plan = plan_incident(plan_candidates, roles=['gateway', 'worker'],
                     min_revision=2, max_bytes=512 * 1024)

# 2) 用不含 revision/length 的提名发布离线证据包
result = publish_incident(
    {'gateway-arc': '/.../gateway/control',
     'worker-arc': '/.../worker/control'},
    nominations, '/.../incident-package.zip',
    roles=['gateway', 'worker'], min_revision=2, max_bytes=512 * 1024)

# 3) 离线审核：只凭 ZIP 与标准库核对
import hashlib, json, zipfile
with zipfile.ZipFile('/.../incident-package.zip') as package:
    manifest = json.loads(package.read('manifest.json').decode('utf-8'))
    for item in manifest['selected']:
        body = package.read('records/%s.bin' % item['role'])
        assert hashlib.sha256(body).hexdigest() == item['sha256']
```

## 验收覆盖

`test_incident_export.py`（`python3 -B -m unittest test_incident_export -v`，23 个测试）从真实 `RollingExport`/`ProtectedArchive` 入口生成 gateway/worker/storage 三份合成封存归档，覆盖：最高分组合恰好用完正文额度、高分旧版本候选与分钟端点相接候选均不被选中、输入重排与角色逆序下结果不变、全参数/规模边界与布尔值拒绝；从 ZIP 核对实际记录、`sha256`、`end`/`length`/修订号与共同分钟；移开首选 gateway 记录的两块季度持有盘（同归档备用记录经剩余盘仍可读、控制目录不变）后元数据预排不变而发布整体重选并连带更换 worker/storage，再移走备用记录材料得到 `archive_unavailable` 且此前 ZIP 字节不变仍可离线打开；以及满额 8×8 候选的排序、确定性与 4 MiB 分配上限。选择器另经 4000 组随机实例与小规模全枚举的独立暴力求解逐案比对一致。

