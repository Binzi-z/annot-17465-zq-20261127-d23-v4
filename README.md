# 隔离桌面的剪贴板格式选择核验（clipguard）

在**虚构的高 / 低两类 Windows 桌面**之间模拟剪贴板传输的安全演练。
纯 Python 3.12 标准库实现，纯数据、纯合成输入：

- 不接触真实剪贴板（无 `win32clipboard` / 系统剪贴板调用）；
- 不读写真实文件，所有“文件路径”都是 `SYNTHETIC-NON-REAL://` 形态的虚构串；
- 不访问真实网络，进程间只连 `127.0.0.1` 回环；
- 无随机源、无时钟读数，相同固定输入永远产生相同字节，结果可逐字节重放。

## 一键运行

```powershell
python run_drill.py                 # 离线枚举 + 三进程演练 + 双进程竞争验收
python -m unittest discover -s tests -v   # 52 个测试（含 9 个真实子进程集成测试）
```

两者都以非零退出码报告任何断言失败；`run_drill.py` 成功时打印 `DRILL_OK`。

## 架构：四个真实本地进程 + 三套独立推理实现

```
                ┌──────────────────── HIGH 侧 ────────────────────┐
  编排器 ──RPC──▶ owner 属主进程 ── 合成分片 / 修订号 / 延迟句柄表
                │                         │ 仅回环 TCP              │
                │                         ▼                         │
                │              guard 发送门禁进程（唯一出口）        │
                │                  │ 规划前不持有任何发送句柄       │
                │                  ▼ 每次交付前 RPC 复核            │
                │              checker 独立检查器进程（第二实现）    │
                └─────────────────────────┬─────────────────────────┘
                                          │ 仅接收端显式拉取，门禁从不推送
                                          ▼
                       receiver 低敏接收进程（一个或两个真实子进程）
```

| 模块 | 角色 | 关键事实 |
| --- | --- | --- |
| `clipguard/policy.py` | 唯一策略事实来源 | 级别、格式白名单、阻断字段集、确定性全序 |
| `clipguard/fragments.py` | 合成分片与来源对象 | 固定字节表、字段溯源、修订与句柄失效 |
| `clipguard/conversions.py` | 固定输入有向转换图 | 每条边是纯函数；DROP / INTRODUCE / NEUTRAL |
| `clipguard/planner.py` | 发送门禁（实现一） | BFS 最短安全计划 + 三层裁决 + 最小拦截理由 |
| `clipguard/checker.py` | 独立检查器（实现二） | **不 import planner**，独立 BFS/定点重算后交叉比对 |
| `clipguard/model.py` | 独立小模型（实现三） | 穷举 2⁶=64 个请求组合 + 延迟句柄显式 FSM |
| `clipguard/wire.py` | 回环线协议 | 魔数+长度前缀+JSON，载荷 base64+sha256 指纹 |
| `clipguard/procs/*` | owner / guard / checker / receiver 四个进程入口 | 真实 `subprocess` + 回环 TCP + 线程化 |
| `clipguard/harness.py` | 多进程编排 | 拉起进程、驱动来源更新、回收低敏侧字节账本 |
| `clipguard/drill.py` | 端到端演练与全部硬性断言 | 输出 `DRILL_OK` 报告 |

三套推理实现只共享“事实表”（policy/conversions），不共享任何裁决代码；
`run_drill.py` 对全部 64 个请求组合做三方对账，分歧数必须为 0。

## 题面要求逐条对应

### 1. 纯文本可放行，不等于同项元数据/路径/别的格式可搭车

跨级别（HIGH→LOW）内容格式白名单只有 `TEXT`
（`policy.CROSS_LEVEL_ALLOWED_FORMATS`）。标准训练来源对象 `build_training_item()`
中，TEXT 分片干净，而**同一项**的 RTF 携带 `source_path`、METADATA 携带
`internal_author`+`classification`、FILEPATH 本身即敏感格式。
裁决按请求格式逐个独立给出（`test_text_approval_does_not_carry_siblings`）：
组合 `[TEXT, METADATA, FILEPATH]` 选中 TEXT，后两者各自带
`FORMAT_NOT_CROSS_LEVEL` 理由被拒，不存在“批准一个格式即放行整项”。

### 2. 多次协商、来源更新、显示名与实际格式不一致

- **多次协商确定**：请求先经固定全序 `FORMAT_PRECEDENCE` 排序去重，
  BFS 同长度按全序决胜，重复/乱序请求产生逐字节相同的裁决
  （`test_deterministic_across_repeated_negotiations`）。
- **显示名欺骗**：权威格式永远是 `Fragment.fmt`；`display_name` 不一致只追加
  `DISPLAY_NAME_MISMATCH` 审计理由，不改变裁决
  （`test_display_name_mismatch_is_flagged_but_authority_wins`）。
- **来源更新**：`PUT`/`REMOVE` 使修订号 +1 并清空全部延迟句柄；
  门禁 `COMMIT` 每次重新拉取快照，旧计划不跨修订复用。

### 3. 小模型枚举所有请求格式组合

6 种格式 → 2⁶ = **64 个组合（含空组合）**，由 `MiniModel.all_request_combinations()`
穷举；每个组合的预测与 planner、checker 独立对账
（`test_three_implementations_agree_on_all_combinations`，64/64 一致）。

### 4. 三个本地模拟进程验证取消回调、并行粘贴、失效重试的精确字节

`tests/test_integration.py` 用真实子进程断言：

- **取消延迟回调**：`delayed → cancel → delayed_paste/retry`，后两者
  `byte_count=0`、错误码 `HANDLE_DEAD`；
- **并行粘贴**：3 条真实 TCP 连接并发，三次交付的 sha256 完全相同且等于
  离线规范字节，检查器进程逐信封复核通过；
- **失效后重试**：来源更新后旧句柄两次重试均零字节，而同修订下的新粘贴
  仍按更新后固定输入精确交付（指纹按 `PUT` 响应的真实修订号离线重算）。

### 5. 固定输入的有向转换；多步丢弃 / 首次引入元数据

每条 `ConversionEdge` 是 `(src,dst)` 唯一的纯函数，字段效应显式标注：

- `RTF→TEXT`（DROP）：剥离 `source_path` 等全部非白名单字段；
- `METADATA→TEXT`（DROP）：`internal_author`/`classification` 全部丢弃；
- `TEXT→METADATA`（INTRODUCE）：**首次引入**阻断字段 `classification`；
- `ICON→METADATA`（INTRODUCE）：首次引入 `machine_sid`；
- `DELAYED→RTF`（INTRODUCE）：引入 `source_path`；`DELAYED→TEXT`（NEUTRAL）。

多步链 `TEXT→METADATA→TEXT` 的 `ever_blocked` 记录“曾出现但已清洗”的字段，
最终交付字段集仍全部落在低敏白名单内（`test_dirty_cycle_records...`）。

### 6. 循环不能产生原本禁止的字段

阻断字段只能由显式 INTRODUCE 边产生。`ConversionGraph.safe_ring_closure()`
先拆除全部“会引入阻断字段”的边，再在剩余安全环上做
`(格式, 冻结字段集)` 定点闭包：闭包与 `BLOCKED_FIELDS` 必然不相交；
`cycles_returning_to()` 另枚举所有回到起点格式的环，逐环断言终点无阻断字段。
对照实验：**全图**闭包确实包含 `classification`，证明安全性来自策略排除危险边，
而非图中根本不存在这种边（`test_cycle_cannot_revive_or_create_blocked_fields`）。

### 7. “允许的格式名没有变化，转换到它的来源却改变”为什么可能被拒

门禁的放行对象不是格式名字符串，而是三元组
**(当前修订的来源分片, 固定转换路径, 最终字段集)**。格式名 TEXT 仍在白名单，
只满足三层裁决中的第一层；来源关系改变会击穿后两层：

1. **来源消失**：来源对象更新后只剩无出边的格式（如 FILEPATH），
   图中不存在任何到达 TEXT 的有向路径 → `ALL_SOURCE_PATHS_BLOCKED`；
2. **清洗语义被改变**：真正的 `RTF→TEXT` 清洗边被“保留全部元数据”的
   伪清洗边替换后，唯一可达来源是脏 RTF，输出仍携带 `source_path`，
   硬阻断字段淘汰该来源，TEXT 这个名字没变也必须拒绝；
3. **首次引入字段的边变化**：新来源路径含 INTRODUCE 边，向结果首次
   引入阻断字段，或引入未登记字段触发 `UNKNOWN_FIELD_DEFAULT_DENY`。

因此“名字仍被允许”只说明**目标节点**合法；当到达它的边/起点改变，
计划产出的字节与字段集合已经是另一个对象，必须重新裁决。
对应测试：`test_allowed_name_unchanged_but_source_changed_can_be_denied`
（含可检查的最小拦截理由与阻断字段名 `source_path`）。

### 8. 最短安全转换计划或不可交付阻断字段；禁止先试发

- `NEGOTIATE` 只返回裁决与计划（路径节点序列、理由、**预期** sha256），
  集成测试断言协商账本中不出现任何 `payload_b64/sha256` 载荷；
- BFS 给出边数最少的路径；同长度按格式全序决胜，计划唯一可复现；
- 不可交付时返回稳定错误码与阻断字段清单（如
  `ALL_SOURCE_PATHS_BLOCKED: ['source_path']`），不向接收端发出任何字节；
- `COMMIT` 时才真正施加转换，且先经独立检查器进程 `CROSS_CHECK`，
  不一致直接 `CHECKER_MISMATCH` 拒绝；延迟渲染另有指纹漂移检测
  `RENDER_FINGERPRINT_DRIFT`。

### 9. 验收：两个真实本地进程竞争同一延迟请求 + 嵌套替代 + 失效回放

`TwoReceiverContentionTests` 与 `acceptance_two_process_contention()`：

1. 高敏侧发放句柄后立即 `PUT` 使其失效；
2. **两个独立 receiver 子进程**并发拿同一旧句柄各重试两次；
3. 断言四个响应全部 `HANDLE_DEAD`、`byte_count=0`、无 sha256 字段，
   合计进入低敏侧的新字节 = **0**；
4. 同场景内核验嵌套格式替代：`DELAYED→RTF`（引入 `source_path`）
   在谈判期即被拒、不发句柄；`DELAYED→RTF→TEXT` 的 TEXT 层清洗后可交付；
   旧句柄失效回放仍零字节。

延迟句柄的进程内依据是 `model.py` 的显式 FSM：`CANCELLED/REVOKED/EXPIRED`
为吸收态，全表中唯一 `EMITS_BYTES=True` 的迁移是 `ISSUED→LIVE`。

## 最小拦截理由码表

| code | 含义 |
| --- | --- |
| `FORMAT_NOT_CROSS_LEVEL` | 目标格式不在 HIGH→LOW 白名单 |
| `DISPLAY_NAME_MISMATCH` | 显示名与权威格式不一致（审计，不单独拦截） |
| `NO_SOURCE_FRAGMENT` / `NO_CONVERSION_PATH` | 无来源分片 / 图上无可达路径 |
| `ALL_SOURCE_PATHS_BLOCKED` | 全部来源路径产出阻断字段（detail 列出字段名） |
| `UNKNOWN_FIELD_DEFAULT_DENY` | 未登记字段，默认拒绝 |
| `BLOCKED_FIELDS_CLEANSED_IN_CHAIN` | 链上曾出现阻断字段但已被清洗（仅审计） |
| `HANDLE_DEAD` | 延迟句柄已取消/失效，零字节拒绝 |
| `CHECKER_MISMATCH` / `RENDER_FINGERPRINT_DRIFT` | 独立复核或指纹比对失败 |

## 文件清单

```
clipguard/
  policy.py fragments.py conversions.py wire.py
  planner.py checker.py model.py
  harness.py drill.py
  procs/{common,owner,guard,checker_proc,receiver}.py
tests/
  test_fixture.py test_fragments.py test_conversions.py
  test_planner.py test_model.py test_wire.py test_integration.py
run_drill.py fixture.json
```
