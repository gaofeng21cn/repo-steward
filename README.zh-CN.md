# Repo Steward

**Repo Steward** 是一个面向多仓库生态的全自动 GitHub CI、PR 与 Issue 管家（Agent App）。它采用「**确定性脚本 + Skill 协议 + Antigravity Orchestrator (`Orchestrator (Neon)`) + Codex Supervisor**」四层架构：让零 Token 脚本干掉机械采集和清理，让 Antigravity 编排官专注调研、产品理念判断与防过防审查，再由 Codex 在隔离 `worktree` 中完成重型编码、测试与合入。

[English README](README.md)

## 四层架构

1. **确定性脚本层（`scripts/repo_steward.py`）**：零第三方 Python 依赖（Python 3.10+ 标准库 + `gh` CLI），提供环境自检（`doctor`）、并发全账号快照与精简分诊摘要（`snapshot`）、PR/Issue 上下文打包（`fetch-context`）、间隔 ≥15 秒双快照稳定校验（`verify-closeout`）、按 `YYYYMMDD` 前缀可恢复回收过期审计（`cleanup`）及滚动记忆归档（`rotate-memory`）。
2. **方法论 Skill 层（`skills/repo-steward/SKILL.md`）**：沉淀贡献者准入核验、产品理念契合度判定、**“方向正确但实现有缺陷 → 自主设计最小接替 PR”** 决策树、跨仓前置依赖破局、合入前强制防过度防御 Diff 二审，以及按原语言公开回复与回读规范。
3. **Antigravity 可交互调度层（`examples/sidecar.example.json`）**：通过 `agentapi new-conversation` 定时拉起 `Orchestrator (Neon)` 对话，可在 Antigravity 客户端实时查看步骤进度、调研子代理、Codex 侧边栏面板并随时插队纠偏。
4. **隔离重执行层（`codex-supervisor`）**：通过 `codex-ctl.mjs` 将跨仓编码、`git worktree` 隔离、多语言测试与按精确提交合并委派给 Codex，同时把 Antigravity 主会话稳定控制在轻量状态（`<150k` tokens）。

## 快速开始

### 1. 创建本机解耦配置

将 GitHub 账号、工作区路径、状态目录与可选私有登记配置存放在仓库外（默认 `~/.config/repo-steward/config.json`）：

```bash
mkdir -p ~/.config/repo-steward
cp examples/config.example.json ~/.config/repo-steward/config.json
# 按本机实际路径与账号编辑 ~/.config/repo-steward/config.json
```

### 2. 环境自检与快照冒烟

```bash
python3 scripts/repo_steward.py doctor --config ~/.config/repo-steward/config.json
python3 scripts/repo_steward.py snapshot --config ~/.config/repo-steward/config.json --output /tmp/patrol-initial.json
```

`snapshot` 会将完整归一化 JSON 写入 `--output`，并在标准输出只打印存在 open PR、open Issue 或默认分支非绿 CI 的仓库摘要，避免零变动仓库污染模型上下文。

### 3. 运行离线单元测试

```bash
python3 -m unittest discover -s tests -v
```

## 安全与工程边界

- **零滞留原则与强主观能动性**：默认不留 Open Issue —— 方向正确或调研确认成立的主动修完并推合，方向错误或缺失前置依据无法判断的用发帖者原语言说明后直接关闭。
- **严禁污染主工作树**：所有依赖安装、构建与测试仅在新建临时 `git worktree` 中进行。
- **可恢复垃圾回收**：超期审计目录统一按 `YYYYMMDD` 前缀移入废纸篓，不使用 `rm -rf`。
- **合入前防过度防御二审**：自主编写的接替 PR 在 CI 绿灯后、合入主线前，必须再经编排官对照目标仓 `AGENTS.md` 与边界政策审查真实 `git diff`，防止新增无根据的静态限制或 fail-closed 误伤。

## 开源协议

[Apache-2.0](LICENSE)
