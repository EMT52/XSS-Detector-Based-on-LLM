# LlamaIndex 专家知识检索接入任务书

## 目标与已确定的方案

在现有 LLM 阶段生成 payload 之前，从本地专家知识库选出一项或多项适用策略，注入动态和静态两套 Prompt。LlamaIndex 只负责向量检索与排序；现有提供商 API、payload 解析和验证流程继续负责生成与测试。

检索顺序为：代码特征精确匹配候选 → LlamaIndex 向量排序 → 候选不足时逐级扩大范围并补足策略。知识原文及生成的索引都随 Git 仓库保存。本地 embedding 模型运行在项目的 Docker 容器内，模型权重缓存不提交 Git。

本任务书用于实施接入。用户现有一批尚未提取完成的知识，位于 Windows 的 `D:\1_课程or项目\XSSKY论文\knowledge\CVE`（WSL 中为 `/mnt/d/1_课程or项目/XSSKY论文/knowledge/CVE`）。2026-12-07 只读检查时有 3 个 JSON 文件、共 25 条记录；该目录尚不在 Git 仓库中。实施时以实际条目为起点，不得编造或内置 `strip_tags` 等专项策略。空知识库也应允许现有两条 LLM 分支照常工作。

## 项目现状与边界

- 项目根目录：`/home/z/XSS/XSS-Detector-Based-on-LLM`。优先在 Ubuntu 22.04 WSL 2 中运行宿主工具，Python、PHP 及新增运行依赖通过项目 Docker 镜像提供。
- `llm-xss/PUT_fuzzer/models/context_model.py` 判断能否解析运行时上下文；成功时进入动态分支，失败时进入静态分支。
- `llm-xss/PUT_fuzzer/models/llm_payload.py` 已在两套 Prompt 中调用 `expert_knowledge.format_expert_strategies(analysis)`；`models/expert_knowledge.py` 的选择函数目前返回空列表。
- `models/sink_model.py` 提取和排序 PHP 输出语句。动态分析含 `context`，静态分析没有运行时上下文。不要把静态源码候选描述成已确认的浏览器上下文。
- 动态 Prompt 的已测试标准 payload 列表必须保留；当前批量入口传入空列表。不得恢复已删除的 `strip_tags` 硬编码专项提示。
- `Dockerfile` 从 `docker/requirements.lock` 安装 Python 包；`llm-xss/requirements.txt` 也应同步记录直接依赖。当前运行时为 Python 3.10.22。项目使用 `compose.yaml` 将仓库挂载到 `/workspace/XSS`。

## 交付文件

| 路径 | 工作内容 |
| --- | --- |
| `llm-xss/PUT_fuzzer/knowledge/strategies/` | 可提交 Git 的知识原文、JSON 格式说明与示例模板。允许一个 JSON 文件包含多条策略；检索单元是单条记录而非整个文件。原始 D 盘知识文件保持不变，导入与同步由实施步骤明确完成。 |
| `llm-xss/PUT_fuzzer/knowledge/index/` | 可提交 Git 的 LlamaIndex 持久化索引及清单。源目录为空时无需伪造索引；导入现有真实条目后构建并提交。 |
| `scripts/build_expert_index.py` | 校验知识条目、建立索引、写入清单并给出可复现的构建命令。构建应显式执行，不在每个 PUT 的处理过程中重建。 |
| `llm-xss/PUT_fuzzer/models/expert_knowledge.py` | 特征归一化、分级扩大候选范围、LlamaIndex 检索、策略去重及格式化；两分支共用。 |
| `llm-xss/PUT_fuzzer/models/llm_payload.py` | 仅做接入所需的最小调整，保留现有提供商调用、Prompt 的其它章节和标准 payload 列表。 |
| `docker/requirements.lock`、`llm-xss/requirements.txt` | 锁定兼容的 LlamaIndex、embedding 与 CPU 推理依赖。 |
| `.env.example`、`compose.yaml`、操作文档 | 配置启用开关、索引位置、模型 ID 与缓存位置、返回条数和候选下限；说明索引构建及更新步骤。 |
| `llm-xss/PUT_fuzzer/tests/` | 覆盖分级检索、两分支 Prompt、索引状态与失败处理。 |

现有 `.docker-state/` 已被 Git 忽略，只用于 Hugging Face 模型权重等可重新下载的本机缓存。知识原文和索引不得放在其中。若生成索引过大，应报告体积并提出 Git LFS 或发布产物方案，不要悄悄改回只存本机。

## 知识条目格式

现有知识源为按文件分组的 JSON 数组，每条记录均有 `id`、`summary`、`tags`、`trigger_conditions`、`example_code`、`sources`。25 条记录的 ID 唯一；其中 9 条的 `trigger_conditions` 为空，7 条的 `example_code` 为空。这些空值应允许存在。无需强制将原始资料改写为“一条策略一个 Markdown 文件”；读取 JSON 后按 `id` 建立一条独立检索节点，保留来源文件名供追溯，但不把 D 盘绝对路径写进索引或 Prompt。

现有 `tags` 是自由文本，`trigger_conditions` 多为具体代码片段，不能直接当成已归一化的精确触发规则；代码中变量名、空白或调用形式变化都可能使字面匹配失效。实施时增加一层可审查的标准化元数据，例如 `language`、`framework`、`soft_triggers`、`hard_requirements`、`strategy_text`，可写在扩展字段或按 ID 关联的补充文件中，不要求立即回写尚在整理的原始 JSON。不要从 `summary` 或示例代码猜测硬前提。知识覆盖 PHP、前端 JavaScript、EJS、Twig 等机制；若条目明确只适用于其他语言或框架，应以硬条件防止其进入当前 PHP PUT 的 Prompt。跨语言机制若适用，应明确标注适用条件。

定义并校验补充字段语义：同一 `soft_triggers` 类别中的值取“任一匹配”，严格候选要求所有非空类别均匹配；部分候选要求至少一个类别匹配。`hard_requirements` 中的非空类别始终必须满足。无软触发器的条目属于通用候选。静态分支的运行时上下文为未知，不得满足指定具体上下文的硬条件。策略 ID 唯一，文件排序和节点 ID 稳定。

向量文本可由摘要、标签及经核验的检索特征组成。`summary` 描述机制，可在早期验证中充当暂定策略文本；`example_code` 是案例而非可直接套用的 payload，不应未经核验就注入生成 Prompt。`sources` 用于来源追溯。正式注入文本应由人工确认，并保留在受版本控制的知识源或补充文件中。正文过长时在构建阶段给出明确错误，不应在 Prompt 中截断已选策略。

## 分级检索行为

1. 从 `analysis` 归一化净化器、过滤器、输出形式、代码特征及分支类型；动态分支额外提供已解析的运行时上下文。构建简短检索查询，不直接把整份 PHP 文件作为查询。
2. 先筛出满足硬条件且完整匹配软触发器的**严格候选**。使用 LlamaIndex 向量相似度对该层排序，先选本层结果。
3. 如果严格候选数低于 `min_candidates`，或有效结果不足 `top_k`，加入满足硬条件、至少匹配一类软触发器的**部分候选**，按向量分数补足。
4. 仍不足时，扩大到其余满足硬条件的知识，包括通用条目；向量排序后补足。扩大范围绝不能放宽硬条件，也不能让重复 ID 占用名额。
5. 默认配置建议 `top_k=3`、`min_candidates=6`；两者应可配置。相似度阈值须由真实知识条目和代表性 PUT 校准，不应未经验证硬编码为某个分数。记录每层候选数、入选 ID、分数和扩展层级，以便审查漏检或误检。

可以用一次向量检索取得全库排序，再按照上述层级筛选和补足；也可以使用 LlamaIndex 支持的元数据过滤。无论实现方式如何，最终顺序必须体现“严格匹配优先，扩大范围只补缺额”。不要使用会额外调用生成模型的 QueryEngine；应直接使用 retriever 返回节点。

## 索引与运行状态

- 使用固定的 embedding 模型 ID 和版本、知识源哈希、索引格式版本生成清单。运行时检查清单与当前源文件和模型配置是否一致。
- 知识目录为空：返回空策略，不显示 `## 专家策略`，动态和静态 LLM 流程继续运行。
- 知识目录已有正式条目且检索已启用，但索引缺失、过期或模型版本不符：在调用生成 LLM 前给出明确错误及重建命令，不得静默跳过知识注入。
- 无适用候选：返回空策略；检索成功但没有命中与索引故障应能从日志或结果中区分。
- 同一进程可能并行处理多个 PUT。索引和 embedding 模型应按进程复用，避免每个 PUT 都加载模型或重建索引；初始化须考虑并发。
- Prompt 中的知识章节放在现有分析证据之后、生成任务之前。最多注入 `top_k` 条，控制总长度，保留完整入选策略。

## 依赖与 Docker 注意事项

- 当前 Python 3.10.22；`llama-index-core==0.14.25`、`llama-index-embeddings-huggingface==0.8.0` 可作为首选**候选版本**，实际安装前必须在项目镜像里完成依赖解析和完整回归。不要直接安装要求 Python 3.11 的 `llama-index-core==0.14.26`。
- 本地 CPU embedding 的首个验证模型可选 `BAAI/bge-small-zh-v1.5`。将模型 ID 与具体 revision 固定；模型缓存放在 `.docker-state/`，不提交权重。验证它对中文策略和 PHP 函数名混合文本的检索效果后再确定最终模型。
- 已进行一次不修改镜像的 `pip install --dry-run` 试探：不加限制时，解析器准备下载约 555 MB 的 PyTorch wheel、多个 CUDA 相关包，并把现有 `numpy==1.21.6` 升到 2.2.6。必须制定 CPU-only 安装与版本约束，检查 `networkx`、NumPy 等对现有项目的影响；不要把该 dry-run 的解析结果直接写入锁文件。
- 在 WSL 主环境操作宿主工具；新增运行依赖进入项目 Docker 镜像。更新锁文件后重新构建项目镜像，测试 `pip check`、既有测试套件与检索集成。预构建远程镜像不会自动包含新增依赖。

## 验收标准

1. 动态和静态分支都调用同一个检索模块；用模拟知识条目和确定性测试向量，验证严格匹配、部分扩展、全库扩展、硬条件、去重和排序。JSON 读取器应能处理现有的多条记录数组、空触发条件及空示例。
2. 两分支实际传入 `_call_llm_api` 的 Prompt 仅含符合规则的完整策略；无策略时不出现空的专家策略章节。静态分支不得被具体运行时上下文策略误命中。
3. 知识源和索引文件可提交 Git；更新知识后构建脚本能重建索引并更新清单。索引过期和模型不一致有明确报错。
4. 本地 embedding 在项目容器中可运行，模型缓存跨容器重建保留；依赖安装不引入未经确认的 CUDA 包或破坏既有 Python 依赖。
5. 现有 PHP 输出语句提取、动态已测标准 payload 列表、LLM 提供商调用与 payload 验证行为通过相关回归测试。不得恢复 `strip_tags` 的硬编码专项策略。

## 实施顺序

先完成依赖兼容试验及模型选择，再实现 JSON 校验、逐记录索引构建、共用检索模块和两套 Prompt，并用合成样本验证空库与分级检索行为。这些工程步骤不依赖知识库提取完毕。现有 25 条资料可在明确导入后做初步端到端验证；不要将初步命中率当作最终检索质量。待知识整理完成，再补齐适用范围、精确触发器、硬前提和正式策略文本，重新构建并提交索引，用标注的 PHP PUT 案例校准排序、阈值与召回质量。不得为凑齐索引而加入虚构策略。

## 参考资料

- [LlamaIndex 按需安装](https://developers.llamaindex.ai/python/framework/getting_started/installation/)
- [LlamaIndex 检索与生成阶段](https://developers.llamaindex.ai/python/framework/understanding/rag/querying/)
- [LlamaIndex 索引持久化与加载](https://developers.llamaindex.ai/python/framework/module_guides/storing/save_load/)
- [LlamaIndex 本地 Hugging Face embedding](https://developers.llamaindex.ai/python/framework/integrations/embeddings/huggingface/)
- [Python 3.10 可用的 LlamaIndex Core 0.14.25](https://pypi.org/project/llama-index-core/0.14.25/)
- [Python 3.10 可用的 Hugging Face 集成 0.8.0](https://pypi.org/project/llama-index-embeddings-huggingface/0.8.0/)
- [BAAI bge-small-zh-v1.5 模型卡](https://huggingface.co/BAAI/bge-small-zh-v1.5)
