<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/branding/repo-steward-logo-dark.webp" />
    <source media="(prefers-color-scheme: light)" srcset="assets/branding/repo-steward-logo.webp" />
    <img src="assets/branding/repo-steward-logo.webp" alt="Repo Steward logo" width="132" decoding="async" />
  </picture>
</p>

<p align="center"><a href="./README.md">English</a> | <strong>中文</strong></p>

<h1 align="center">Repo Steward</h1>

**Repo Steward** 巡检已配置仓库的 GitHub CI、PR 和 Issue。Python CLI 只读采集快照和上下文。[Skill](skills/repo-steward/SKILL.md) 负责判断 Issue 处置方式、汇报和执行明确授权的维护。

[English README](README.md)

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/branding/repo-steward-overview-dark.webp" />
    <source media="(prefers-color-scheme: light)" srcset="assets/branding/repo-steward-overview.webp" />
    <img src="assets/branding/repo-steward-overview.webp" alt="Repo Steward 仓库巡检与自演进总览" width="100%" decoding="async" loading="lazy" />
  </picture>
</p>

## 仓库结构

- `scripts/repo_steward.py` — GitHub 巡检与审计 CLI
- `skills/repo-steward/SKILL.md` — 巡检与维护指引
- `examples/config.example.json` — 独立于仓库的本机配置模板
- `examples/sidecar.example.json` — Antigravity 定时任务模板
- `tests/test_repo_steward.py` — 离线单元测试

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

### 3. 安装 Skill 与可选定时任务

将 `skills/repo-steward` 链接到 Antigravity 的 Skills 目录（`~/.gemini/config/skills/repo-steward`），按本机路径将 `examples/sidecar.example.json` 调整后存为 `~/.gemini/config/sidecars/daily-repo-steward/sidecar.json`，再在 Antigravity Automations 中启用。

### 4. 运行离线单元测试

```bash
python3 -m unittest discover -s tests -v
```

## 巡检与维护

CLI 原子写入持久化状态，遇到 GitHub API 的 HTTP 502、503、504 或 TLS 握手、连接中断等瞬态故障时自动重试。

经授权维护时，定时巡检可通过 GitHub 的 `dispatch_workflow` 操作触发工作流，并回读该次运行确认结果。定时巡检可将近期发现记入滚动更新的 `memory.md`，将可复用的经验沉淀到本地 `lessons.md`，供后续巡检参考。

定时示例执行只读巡检。授权后的自动关单仅适用于已核实默认分支合入修复或已确认重复的 Issue。真实缺陷、功能需求和仍待跟进的事项保持开放，并在摘要中标明进展或下一步。

经授权的源码修改在隔离 worktree 中完成，并可通过 `audit-diff`（`fetch-context` 时亦会自动生成 `review-checks.json`）与 `audit-hygiene`（`opl-code-audit`）按显式状态机、并发持久化、生产稳定性效率及测试/CI 防回退检查（`SM-R1`–`SM-R4`、`SE-R1`–`SE-R5`、`TEST-R1`–`TEST-R2`、`CI-R1`）扫描 PR、补丁差异与仓库基线。过期本地审计目录可用 `cleanup` 移入废纸篓。

## 开源协议

[Apache-2.0](LICENSE)
