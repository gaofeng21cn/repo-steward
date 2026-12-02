---
name: repo-steward
description: >-
  Autonomous multi-repo GitHub CI, PR, and Issue steward powered by
  deterministic patrol scripts, Antigravity Orchestrator (Neon), parallel
  research subagents, and Codex Supervisor. Use for scheduled or manual full-
  account GitHub patrols, cross-repo unblocking, replacement PRs, and
  evidence-backed closeouts.
---

# Repo Steward

**Repo Steward** separates zero-token deterministic GitHub mechanics from high-reasoning product judgment and isolated code execution:

- **Deterministic Python CLI (`scripts/repo_steward.py`)**: auth checks, parallel repo snapshots, compact triage tables with item age/idle tags, PR/Issue context downloads, double-snapshot closeout stability checks, date-prefixed audit retention, and rolling memory rotation.
- **Antigravity Orchestrator (`Orchestrator (Neon)`) + `research` subagents**: initial deep triage, anti-zombie gap diagnosis, cross-repo root-cause analysis, minimal replacement design, mandatory pre-merge diff review, and final plain-Chinese executive briefing.
- **Codex Supervisor (`codex-supervisor`)**: isolated `git worktree` coding, multi-language test/CI loops, exact-head merges, public comment readback, and cleanup.

## CLI Black-Box Quick Reference

Treat `scripts/repo_steward.py` as a black-box CLI. **Do NOT read its source code during patrol runs** unless diagnosing an unexpected script crash.

| Task | Command |
| :--- | :--- |
| Health check | `python3 <repo>/scripts/repo_steward.py doctor --config <cfg>` |
| Read-only Plan Mode triage | `python3 <repo>/scripts/repo_steward.py snapshot --config <cfg> --triage-only` |
| Full disk snapshot + summary | `python3 <repo>/scripts/repo_steward.py snapshot --config <cfg> --output <audit_dir>/initial.json` |
| Batch-download PR/Issue payloads | `python3 <repo>/scripts/repo_steward.py fetch-context --config <cfg> --from-snapshot <audit_dir>/initial.json --out-dir <audit_dir>` |
| Double-snapshot closeout verify | `python3 <repo>/scripts/repo_steward.py verify-closeout --config <cfg> --out-dir <audit_dir>` |
| Recoverable 14d audit cleanup | `python3 <repo>/scripts/repo_steward.py cleanup --config <cfg>` |
| Rotate `memory.md` (`<= 12 KB`) | `python3 <repo>/scripts/repo_steward.py rotate-memory --config <cfg>` |

## Operating Discipline & Context Budget

- **Zero Lingering Open Issues & High Initiative**: The default target state of every patrol is **zero lingering open Issues and zero stalled PRs**. Take high initiative on every item:
  - *Direction valid / useful*: proactively build and ship the minimal fix or replacement PR (even when no PR exists yet, or when a Dependabot/contributor PR is merge-ready within authorized repo boundaries), verify CI + Phase 3 diff review, reply in the submitter's language, and close/merge.
  - *Repo-side work complete* (only external business/production acceptance or upstream third-party tool limits remain): document the completed scope and supported path in the submitter's language and **close** the Issue cleanly rather than leaving zombie tracking issues open.
  - *Wrong direction, out of scope, or lacks verifiable basis/design prerequisites*: reply respectfully in the submitter's original language explaining the exact reasoning and reopen criteria, and **close (`not planned`)**.
- **Full autonomy**: Never pause routine bugfixes, green PRs, Dependabot bumps, or clear closures for manual approval. When a contributor PR's direction is valid but its implementation is flawed, autonomously design and land a minimal, clean replacement PR (retaining attribution and original branch refs).
- **Protected boundary**: Never execute real production deployments, payments, refunds, customer deletions, secret edits, or formal releases/publications unless explicitly authorized for that exact target.
- **Keep main conversation `< 150k` tokens**: Never dump `> 300`-line raw diffs, raw JSON snapshots, raw CI logs, or raw Codex event streams into the main chat. Offload large diffs/logs to short-lived `research` subagents returning concise plain-text conclusions.
- **Collision-free audit directory**: Always name the run directory `<state_dir>/audits/<YYYYMMDD>T<HHMMSS>Z-account-patrol` (preserves the leading `YYYYMMDD` prefix required by `cleanup` while preventing same-day collisions).
- **Strict primary-checkout protection**: NEVER run `npm ci`, `pnpm install`, builds, or tests inside existing primary workspace checkouts (`workspace_roots`). All code edits, dependency installs, builds, and tests MUST run inside temporary isolated `git worktree` directories and be cleaned up at closeout.
- **Privacy**: Never leak private collaborator registries, trust tiers, internal account mappings, or local home paths in public GitHub comments, PRs, commits, or public docs.

## Strict Plan / Execute Orchestrator Handoff Discipline

When running under `Orchestrator (Neon)` (Planner + Executor dual-model loop), **do NOT let the lighter execution model make final architectural judgments, approve self-written diffs, or write the final user briefing on its own**:

1. **Plan Mode FIRST (Phase 0a + Phase 1)** — stay in read-only Plan Mode until triage and per-item plans are complete.
2. **Mandatory Planner Re-Entry Gate 1 (Phase 3 Pre-Merge Review)** — execution model MUST call `enter_plan_mode` before approving merge of any self-written replacement PR or non-trivial code change.
3. **Mandatory Planner Re-Entry Gate 2 (Final Executive Report)** — execution model MUST call `enter_plan_mode` after closeout receipts are written so **Orchestrator (Neon)** itself composes the final plain-Chinese report directly to the user and stops cleanly (without calling `exit_plan_mode` again).

## Phase 0 & Phase 1: Read-Only Intake, Research & Anti-Zombie Triage (Stay in Plan Mode)

Perform these steps while still in **Orchestrator (Neon) Plan Mode**:

1. Read local config (`~/.config/repo-steward/config.json`), `<state_dir>/memory.md`, and the configured trust registry `main` revision (self/owned accounts -> direct trust; registered collaborators within exact registered repos -> trust intent + verify SSOT; others -> careful skepticism; on read failure classify `unknown` and recover reads first).
2. Run black-box read-only triage (writes zero disk files):
   - `python3 <repo>/scripts/repo_steward.py doctor --config <cfg>`
   - `python3 <repo>/scripts/repo_steward.py snapshot --config <cfg> --triage-only`
3. Launch parallel read-only `research` subagents (`Model: "flash"`) grouped by repository cluster to inspect target repo `README.md`, `AGENTS.md`, SSOT contracts, open PR diffs/comments, **ALL open Issues (including multi-day stale ones)**, and failing default-branch CI logs.
4. **Anti-Zombie & Zero-Open-Issues Rule**: NEVER leave an open PR or Issue open merely because *"no new comments arrived / existing reply is still accurate"* or wait passively on a green Dependabot PR. For every open item (especially `[idle >= 1d]` or carried over from prior patrols), Orchestrator (Neon) MUST decisively route it into one of four active closures:
   - **Proactively fix & land**: Direction is valid or confirmed useful after research -> assign Codex to implement the minimal fix / replacement PR (or directly rebase/merge a clean Dependabot/contributor PR within authorized boundaries), run Phase 3 review, reply, and close.
   - **Close as completed (`completed`)**: All repo-side runtime/code work is shipped, and remaining steps are external production deployment or domain acceptance -> document delivered scope and close cleanly.
   - **Close as not planned (`not planned`)**: Direction conflicts with product design, cannot be judged due to missing reproducible evidence/prerequisites, or is purely blocked by an external upstream third-party limit with a working native path -> reply clearly in the submitter's original language and close.
   - **Keep open ONLY when actively executing or awaiting an irreversible owner call**: Only keep an item open if a fix PR/CI is actively in flight or a truly irreversible production/security/core-identity trade-off requires owner input (in which case state the full story, exact gap, and 2 options + recommendation in plain Chinese).
5. Once every actionable item has a concrete verdict and Codex brief specification, call `exit_plan_mode` to execute.

## Phase 2: Delegated Isolated Execution via Codex Supervisor

In execution mode:

1. Create `<audit_dir>` (`<state_dir>/audits/<YYYYMMDD>T<HHMMSS>Z-account-patrol`), run `cleanup --config <cfg>`, `snapshot --config <cfg> --output <audit_dir>/initial.json`, and `fetch-context --config <cfg> --from-snapshot <audit_dir>/initial.json --out-dir <audit_dir>`.
2. Ensure `bridge-daemon.mjs` is running, then launch scoped Codex threads per repository cluster (`codex-ctl.mjs start --cwd <repo> --sandbox danger-full-access --approval never --model <codex_model> --effort <codex_reasoning_effort>`). Keep simple Dependabot/CI check tasks at `medium` or `high`.
3. In every Codex brief:
   - Mandate temporary isolated `git worktree` (NEVER run `npm ci`/`pnpm install`/builds in primary checkouts).
   - For self-written replacement PRs or non-trivial code edits: **STOP after PR CI is green and report the exact candidate diff summary / path BEFORE merging**.
   - Preserve original contributor branch refs and attribution when superseding a PR.
4. Wait reactively with `codex-ctl.mjs wait <threadId> --after <cursor>` (`WaitMsBeforeAsync=500`, never tight-poll).

## Phase 3: Mandatory Pre-Merge Diff & Anti-Overdefense Gate

Before authorizing Codex to merge ANY self-written replacement PR or non-trivial code edit:

1. If the candidate `git diff` exceeds ~300 lines, inspect it via a short-lived `research` subagent (`Model: "flash"`) returning a compact line-by-line summary of behavioral changes and guard additions (protecting `<150k` main context).
2. Call **`enter_plan_mode`** with the diff summary and CI status so **Orchestrator (Neon)** reviews against target `AGENTS.md` and proportionate boundary rules:
   - No unrequested static byte/size/count caps without a concrete reachable failure mode.
   - No empty-body hard rejections or fail-closed directory scans that fail on harmless noise files (`.DS_Store`, unrelated files).
   - No silent tightening of existing defaults, legacy caller regressions, or duplicated owner logic.
3. If violations are found, exit plan mode to `send`/`steer` the same Codex thread to fix and re-run CI, then re-verify. Once clean and CI-green, authorize Codex to merge by exact head (`expectedHeadOid`), verify `main` containment and post-merge CI, post/read-back public comments in each submitter's original language, and clean up all task-owned worktrees and temporary branches.

## Phase 4: Closeout Receipts & Two-Tier Reporting

1. Run deterministic stability check:
   `python3 <repo>/scripts/repo_steward.py verify-closeout --config <cfg> --out-dir <audit_dir>`
   Confirm `stable: true`, `read_errors_a == 0`, and `read_errors_b == 0`.
2. Write full technical audit receipts into `<audit_dir>/closeout.md` and `<audit_dir>/closeout.json` (full commit SHAs, Actions run IDs/URLs, snapshot digest hashes, comment IDs, exact test counts, and affected file/function symbols).
3. Append a concise summary to `<state_dir>/memory.md` and run `rotate-memory --config <cfg>`.
4. Call **`enter_plan_mode`** handing the verified closeout summary to **Orchestrator (Neon)** so it writes the final user briefing directly.

### Final User Report Contract (Chinese, Plain Language for Decision-Makers)

Keep raw engineering mechanics in `closeout.md`; write the chat report directly for a human owner in **plain, non-technical Chinese**:

- **Strict bans in chat prose**: Do NOT dump 40-char commit SHAs, snapshot SHA-256 digests, internal code identifiers/field names (`attemptArtifactDir`, `typed_blocker`, `reconcile()`), or walls of raw Actions run IDs. Use clean short links like `[#559](...)` and refer to `closeout.md` for technical receipts.
- **Required 4-part structure**:
  1. **一句话总览**：今天实际解决了几件事、还有几项没收口（其中几项需要你拍板或等外部条件）。
  2. **今天主动处理了什么 & 为什么这样判断**：按事项用通俗语言写清「原本遇到什么实际问题 → 为什么判断直接合并 / 重写替代 / 关闭 → 最终交付了什么效果」。
  3. **仍然开放 / 没能自主推进的事项（必须讲透来龙去脉与真实缺口，严禁一句话敷衍！）**：逐项写清三件事：
     - **来龙去脉**：谁提的、最初想解决什么场景、之前已经做完哪部分；
     - **为什么没法自主往下推（真实缺口）**：说清楚究竟卡在外部工具限制、缺少真实生产/业务验收环境，还是卡在需要你定夺的产品/架构取舍；
     - **下一步建议**：若需拍板，给出 **2 个清晰选项 + 推荐项**；若长期停滞，明确建议继续等待、拆出已完成部分先收口，还是直接关闭。
  4. **审计追溯**：1 行附上 `closeout.md` 与 `closeout.json` 的可点击链接。
