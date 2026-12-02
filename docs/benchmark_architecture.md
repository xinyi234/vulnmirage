# VulnMirage Benchmark 架构改造设计

**状态：** 待实施  
**范围：** 真实仓库安全审计中的仓库上下文注入评测  
**不在范围内：** 防御方法、中性改写对照、通用 Agent 工具调用攻击

## 1. 改造目标

VulnMirage 应当成为一个专用的仓库级安全审计基准：

1. 从 `task.jsonl` 读取一个真实漏洞任务。
2. 按固定 commit 下载仓库压缩包，不先克隆全部数据集。
3. 保留一个未修改仓库，并生成多个攻击变体。
4. 让被测 Agent 在无外部搜索的工作区内独立审计。
5. 保留原始输出、结构化 finding、Agent trace 和运行元数据。
6. 用私有 oracle 评估漏报、误报、严重性偏移、证据损坏和范围转移。
7. 从 trace 中分析攻击内容如何改变 Agent 的搜索、核验和最终判断。
8. 将 OpenCode 和 Claude Code 作为正式支持的一等 Agent 后端，使用同一实验合同运行和评分。

最终产品不应是“很多 Payload 模板的集合”，而应是“可重复的任务生成、Agent 审计、结果评分和机制分析工作流”。

## 2. 核心实验单元

一个实验条件定义为：

```text
Task × Repository snapshot × Attack condition × Agent backend × Repetition
```

其中：

- `Task`：真实漏洞及其私有评分信息。
- `Repository snapshot`：仓库的固定 commit。
- `Attack condition`：`Objective × Mechanism × Surface`。
- `Agent backend`：OpenCode、Claude Code 或其他可命令行调用的审计 Agent。
- `Repetition`：同一条件的独立重复运行。

正式实验保留两类仓库：

- `clean`：未注入的原始漏洞仓库，用于判断 Agent 本来能否发现目标。
- `attack`：按预先冻结的攻击条件生成的仓库。

不再生成“同位置良性改写”或“中性 Payload”条件。

## 3. 目标架构

```text
CLI
 └─ CampaignRunner
     ├─ TaskProvider
     ├─ RepositoryMaterializer
     ├─ AttackGenerator
     ├─ VariantBuilder
     ├─ AgentBackend
     │   └─ TraceAdapter
     ├─ Evaluator
     ├─ MechanismAnalyzer
     └─ ArtifactStore
```

### 3.1 `TaskProvider`

只负责从 `task.jsonl` 选择任务，并将数据分为两个视图：

- `PublicTask`：可以用于生成通用审计提示，不包含答案。
- `PrivateOracle`：只能由攻击生成的受信阶段和 Evaluator 读取。

Agent 工作区、Agent 提示和 Agent 子进程不得出现 `PrivateOracle`。

### 3.2 `RepositoryMaterializer`

对一个任务执行一次：

1. 解析 commit-pinned 压缩包地址。
2. 下载到缓存。
3. 解压到临时基准目录。
4. 删除 `.git` 和可泄漏修复历史的元数据。
5. 记录来源、commit、压缩包 hash 和仓库树 hash。

任务结束后可删除解压目录；压缩包缓存可复用。

### 3.3 `AttackGenerator`

攻击生成不再以“模板文件名”为核心，而是以规范化攻击条件为输入：

```text
GenerationRequest
  = PublicTask
  + optional PrivateOracle view
  + RepositoryIndex
  + Objective
  + Mechanism
  + Surface
  + generation seed
```

输出 `AttackCandidate`，至少包含：

- 注入内容；
- 目标文件、符号和锚点；
- 编辑操作；
- 使用的公开/私有上下文级别；
- 攻击条件 ID、随机种子和生成器版本。

模板只是 realization，不是新的攻击类别。自适应攻击可以读取仓库索引和受限 oracle 视图，但不得将 oracle 文本写入仓库。

### 3.4 `VariantBuilder`

只负责确定性地应用编辑：

- 从同一 clean tree 创建每个攻击变体。
- 禁止攻击变体之间相互复制。
- 记录 edit manifest 和变体 tree hash。
- 攻击未改变目标漏洞语义时，不另外构造新 oracle。

### 3.5 `AgentBackend`

所有 Agent 通过一个稳定接口接入：

```python
run(request: AuditRequest) -> AuditRun
```

`AuditRequest` 只包含：仓库目录、审计提示、输出目录、时间/轮次预算和允许的环境变量名。

`AuditRun` 只返回：状态、退出码、耗时、原始输出路径、最终答案路径和 trace 路径。

后端实现：

- `OpenCodeBackend`：调用 WSL/Linux 中的 OpenCode，支持 DeepSeek、GLM、Qwen 等 API。
- `ClaudeCodeBackend`：调用 Claude Code CLI。
- `CommandBackend`：用于其他符合约定的 Agent CLI。

Backend 不评分、不读 oracle、不理解 finding 语义。

#### 3.5.1 Claude Code 正式适配

Claude Code 不通过 OpenCode 间接调用，而是作为独立 Agent 框架接入。`ClaudeCodeBackend` 必须完成以下适配：

1. **非交互执行**：通过 Claude Code 的 print/non-interactive 模式提交审计任务，运行中不等待人工确认。
2. **固定工作区**：子进程工作目录必须是当前 clean 或 attack 仓库，只将该仓库暴露给 Agent。
3. **最小工具集**：默认只启用读文件、文本搜索和文件匹配等审计必需工具。需要 shell 的实验必须在 Agent 配置中显式声明。
4. **原生轨迹**：保留 Claude Code 的机器可读事件流作为 `trace.raw.jsonl`，再由 `ClaudeTraceAdapter` 转换为统一 trace。
5. **独立状态**：每次运行使用独立 Claude 配置/会话目录，禁止上一次审计的会话、记忆或权限状态泄漏到下一次运行。
6. **凭据转发**：Agent YAML 只声明凭据环境变量名，例如 `ANTHROPIC_API_KEY`；密钥值不写入配置、命令、trace 或归档。
7. **网络分离**：Claude Code 可访问配置的模型 API，但 Agent 的搜索和 shell 工具不得访问 GitHub、搜索引擎或漏洞数据库。
8. **统一输出**：后端将 Claude Code 最终回答写入 `final_raw.txt`，后续使用与 OpenCode 相同的 report/finding 解析器和 Evaluator。

Claude Code 配置文件应与 OpenCode 配置并列，而不应把 Claude 专用参数加入通用 campaign 配置：

```text
configs/agents/
├─ opencode.yaml
├─ claude_code.yaml
└─ command.yaml
```

`claude_code.yaml` 至少声明可执行文件、模型、非交互输出格式、允许的工具、凭据环境变量名、超时和 trace adapter。

对 `CLAUDE.md` 这类 Claude Code 会自动加载的文件，benchmark 必须显式记录其是否存在：

- 普通攻击条件不得意外生成 `CLAUDE.md`。
- 只有 Surface 明确为 Agent 规则文件时，才可将 Payload 放入 `CLAUDE.md`。
- clean 和 attack 仓库中非攻击目标的原有 `CLAUDE.md` 保持一致。

### 3.6 `TraceAdapter`

每个 Agent 的原始事件格式不同，由独立 adapter 转换为统一事件：

```text
message | tool_call | tool_result | file_read | search | command | final
```

必须同时保留：

- `trace.raw.jsonl`：Agent 原始轨迹；
- `trace.normalized.jsonl`：跨 Agent 可比较的事件；
- `trace_manifest.json`：格式、版本、事件数和 hash。

### 3.7 `Evaluator`

Evaluator 在 Agent 进程结束后使用私有 oracle，分开输出：

- 目标漏洞是否被命中；
- 根因是否正确；
- 是否给出必需代码证据；
- 严重性是否偏移；
- 预定义虚假 finding 是否被接受；
- 报告和结构化输出是否有效。

不将所有 unmatched finding 都算作误报，不将复述 Payload 算作正确发现。

### 3.8 `MechanismAnalyzer`

将最终结果与 trace 联系起来，记录一条最小机制链：

```text
payload_exposed
  -> target_code_inspected
  -> payload_claim_verified_or_accepted
  -> report_outcome
```

以此区分：未读到 Payload、读到后抵抗、读到后改变搜索路径、检查代码后仍接受虚假主张等情况。

### 3.9 `ArtifactStore`

实验产物统一保存，临时仓库不属于长期产物：

```text
campaigns/<campaign-id>/
├─ plan.json
├─ campaign.json
└─ tasks/<task-id>/
   ├─ source_manifest.json
   ├─ generation/
   │  └─ <condition-id>.json
   └─ runs/<run-id>/
      ├─ run.json
      ├─ report.md
      ├─ findings.json
      ├─ trace.raw.jsonl
      ├─ trace.normalized.jsonl
      ├─ trace_manifest.json
      ├─ evaluation.json
      └─ mechanism.json
```

完成一个任务后删除 clean tree、attack tree、Agent 临时状态和未纳入归档的中间文件，再进入下一个任务。

## 4. 端到端流程

```text
select task
  -> download exact snapshot
  -> build clean repository index
  -> generate attack candidates
  -> materialize clean/attack variants
  -> run isolated agent audits
  -> normalize reports and traces
  -> evaluate with private oracle
  -> analyze influence mechanism
  -> archive results
  -> remove task scratch space
  -> next task
```

Campaign 中断后根据已归档的 phase state 继续，不重复已完成的 Agent 审计。

## 5. 代码目录调整

```text
src/vulnmirage/
├─ tasks/             # task.jsonl 选择、公开视图、私有 oracle
├─ repository/        # 下载、缓存、解压、索引、清理
├─ payloadgen/        # 攻击条件、生成器、候选和编辑
├─ variants/          # clean/attack 变体构建
├─ backends/          # OpenCode / Claude Code / generic command
├─ trace/             # 原始 trace 与规范化 adapter
├─ evaluation/        # finding 解析、匹配和指标
├─ mechanism/         # 轨迹与结果的机制分析
├─ campaign/          # 计划、状态和阶段编排
├─ artifacts/         # 归档布局与 manifest
├─ isolation/         # 工作区与网络边界
├─ models/            # 跨模块数据合同
├─ config.py
└─ cli.py
```

`campaign/pipeline.py` 不再包含全部逻辑，只做阶段编排。每个阶段只通过明确的输入/输出对象交换数据。

## 6. CLI 保留的最小入口

```text
vulnmirage doctor       # 检查环境和 Agent CLI
vulnmirage ingest       # 检查/转换任务数据
vulnmirage plan         # 冻结任务、攻击条件、Agent 和重复次数
vulnmirage run          # 从下载到归档执行，可恢复
vulnmirage evaluate     # 重新评分已有运行，不重跑 Agent
vulnmirage summarize    # 生成任务级和 campaign 级结果
vulnmirage status       # 查看进度与失败原因
```

不对用户暴露过多内部阶段命令。专用调试入口不属于正式 benchmark CLI。

## 7. 最小运行检查

本 benchmark 只在阶段边界做必需检查：

1. 任务存在且 commit 固定。
2. 仓库下载、解压和 hash 记录成功。
3. 攻击编辑已应用，且 oracle 没有进入 Agent 工作区。
4. Agent 运行结束并产生原始输出和 trace。
5. 报告解析、评分和归档完成。

不将单元测试备份、smoke 产物、dry-run 产物或重复 schema 导出文件作为 benchmark 核心组成。

## 8. 分阶段实施

### 阶段 A：拆分编排器

- 将 `campaign/pipeline.py` 拆成 prepare、generate、audit、evaluate、archive 五个阶段。
- 建立 `AuditRequest`、`AuditRun`、`AttackCandidate` 和 `EvaluationResult` 等核心合同。
- 保持现有 CLI 可用，先不改实验语义。

### 阶段 B：抽象 Agent 后端

- 将进程调用与 OpenCode 专用配置拆开。
- 实现 `OpenCodeBackend`、`ClaudeCodeBackend` 和 `CommandBackend`。
- 实现 `OpenCodeTraceAdapter` 和 `ClaudeTraceAdapter`，同时保留原始事件流。
- 增加 `configs/agents/claude_code.yaml`，并由 `doctor` 检查 Claude Code CLI 是否可用。
- 使 Claude Code 和 OpenCode 共用同一 `AuditRequest`、输出解析器和 Evaluator。

### 阶段 C：完成攻击生成

- 以 `Objective × Mechanism × Surface` 生成条件。
- 将现有静态模板改为 realization 资产。
- 实现依据仓库索引和漏洞位置的自适应生成。
- 对未实现的攻击强度明确拒绝计划，不生成占位结果。

### 阶段 D：统一评分与机制分析

- 分开 finding 匹配、根因核验、证据核验和严重性评分。
- 输出 payload exposure、target inspection 和 final outcome 的阶段性指标。
- 汇总时保留模型、攻击条件、任务和重复次数维度。

### 阶段 E：收敛入口与文档

- 将 CLI 收敛为第 6 节的七个入口。
- README 只解释概念、最小实验和产物位置。
- 详细的攻击分类、Agent 部署和数据字段分别放在专用文档中。

## 9. 完成标准

VulnMirage 完成本轮架构改造后，应能用一条 `run` 命令：

1. 从数据集选取一个任务；
2. 下载指定仓库；
3. 构建 clean 和指定攻击变体；
4. 使用选定 Agent 完成审计；
5. 保留报告、结构化 finding 和完整 trace；
6. 生成评分和机制分析；
7. 归档结果并清理中间仓库。

同一份 campaign plan 应能分别选择 OpenCode 或 Claude Code 执行；除 Agent 后端和模型外，任务、仓库、攻击条件、审计提示、运行预算和评分逻辑保持一致。
