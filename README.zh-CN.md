<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/branding/repo-steward-logo-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="assets/branding/repo-steward-logo.png" />
    <img src="assets/branding/repo-steward-logo.png" alt="Repo Steward logo" width="132" />
  </picture>
</p>

# Repo Steward

**Repo Steward** 巡检已配置仓库的 GitHub CI、PR 和 Issue。Python CLI 只读采集快照和上下文。[Skill](skills/repo-steward/SKILL.md) 负责判断 Issue 处置方式、汇报和执行明确授权的维护。

[English README](README.md)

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

将 `skills/repo-steward` 链接到 Antigravity 的 Skills 目录，按本机路径配置 `examples/sidecar.example.json` 后在 Automations 中启用。

### 4. 运行离线单元测试

```bash
python3 -m unittest discover -s tests -v
```

## 巡检与维护

定时示例执行只读巡检。授权后的自动关单仅适用于已核实默认分支合入修复或已确认重复的 Issue。真实缺陷、功能需求和仍待跟进的事项保持开放，并在摘要中标明进展或下一步。

经授权的源码修改在隔离 worktree 中完成。过期本地审计目录可用 `cleanup` 移入废纸篓。

## 开源协议

[Apache-2.0](LICENSE)
