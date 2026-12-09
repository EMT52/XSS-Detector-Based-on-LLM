# 本地专家知识库

`strategies/` 保存 JSON 数组；目前有 3 个原始文件、75 条条目，来自用户的 D 盘 CVE 知识目录。每条记录的 `id` 是唯一检索单元。75 条策略的适用规则均保存在 `applicability.json`，不修改原始 JSON；其中 XSS-KB-0029 至 XSS-KB-0078 是本次新增的 50 条策略。以后新增条目也可把 `applicability` 放在同一个 JSON 文件中，参照 `strategy-template.json.example`；同一 ID 只能采用一种规则存放方式。

`soft_triggers` 中，某类的任一值命中即视为该类命中；所有非空类别命中进入严格候选，仅部分命中进入部分候选。`hard_requirements` 必须满足：`functions` 和 `all_terms` 各自列出的值全部出现，`terms`、`technologies`、`contexts` 各自至少命中一个。静态分支没有已确认运行时上下文，不能满足具体 `contexts` 硬条件。候选不足时只扩大软条件，永不放宽硬条件。

当前条目的 `summary` 是注入 Prompt 的经验文本；`example_code` 只保留为案例，不注入 Prompt。知识可能涉及 PHP 之外的框架，适用前提由 `applicability` 规则限制。每次增加或修改知识时都应核对规则与经验文本，避免误用。

更新知识时：

1. 复制 `strategy-template.json.example` 为 `strategies/` 下的一个新 `.json` 文件，填入唯一 `id`、非空 `summary`、来源和适用规则。空触发条件与空示例允许存在；不要把示例代码当作已核验的策略文本。已有条目仍可继续在 `applicability.json` 中维护规则。
2. 在项目根目录运行 `docker compose exec --user xss -T lab bash -lc 'cd /workspace/XSS && python3 scripts/build_expert_index.py'`。构建脚本会校验所有 ID 和规则，重建索引及清单。首次安装时先在 WSL 主机运行 `python3 scripts/download_expert_model.py`。
3. 将新知识文件和更新后的 `index/` 一起提交 Git。`.docker-state/embeddings` 只是本机模型权重缓存，不提交。以后新增策略无需修改检索模块或 Prompt 代码。

索引清单记录知识源哈希、嵌入模型 ID、固定模型修订版及依赖版本。索引缺失或过期时，启用专家检索的 LLM 阶段会明确报错并提示重建。当前索引约 336 KB；模型文件约 91 MB。
