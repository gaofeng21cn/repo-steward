# Repo Steward

**Repo Steward** is an autonomous multi-repo GitHub CI, Pull Request, and Issue steward built as a lightweight Agent App. It pairs zero-token deterministic scripts with **Antigravity Orchestrator (`Orchestrator (Neon)`)** for product judgment and **Codex Supervisor** for isolated `git worktree` coding and CI verification.

[中文文档](README.zh-CN.md)

## Architecture (4 Layers)

1. **Deterministic CLI (`scripts/repo_steward.py`)**: Zero third-party Python dependencies (Python 3.10+ stdlib + `gh` CLI). Handles bounded auth probes, parallel multi-repo snapshots with compact triage tables, PR/Issue context fetching, double-snapshot closeout stability verification, date-prefixed recoverable audit cleanup, and rolling `memory.md` archival.
2. **Operational Skill (`skills/repo-steward/SKILL.md`)**: Encodes contributor trust verification, product-philosophy evaluation, *"direction valid vs. implementation flawed"* replacement PR triage, cross-repo unblocking, mandatory pre-merge anti-overdefense review, and public reply readback rules.
3. **Interactive Antigravity Automation (`examples/sidecar.example.json`)**: Schedules daily runs via `agentapi new-conversation` in Antigravity so you can observe live progress steps, inspect subagents, and steer mid-flight if needed.
4. **Isolated Execution (`codex-supervisor`)**: Offloads heavy multi-repo editing, `git worktree` isolation, builds, test suites, and exact-head merges to Codex while keeping the Antigravity Orchestrator conversation lean (`<150k` tokens).

## Repository Layout

- `scripts/repo_steward.py` — Deterministic GitHub patrol & closeout CLI
- `skills/repo-steward/SKILL.md` — Orchestrator + Codex Supervisor workflow skill
- `examples/config.example.json` — Decoupled local machine configuration template
- `examples/sidecar.example.json` — Antigravity scheduled automation template
- `tests/test_repo_steward.py` — Offline unit test suite

## Quick Start

### 1. Create Your Local Config

Keep account logins, workspace paths, and optional private trust-registry pointers outside this repository (default path: `~/.config/repo-steward/config.json`):

```bash
mkdir -p ~/.config/repo-steward
cp examples/config.example.json ~/.config/repo-steward/config.json
# Edit ~/.config/repo-steward/config.json with your GitHub login and paths
```

### 2. Verify Environment & Run a Snapshot

```bash
python3 scripts/repo_steward.py doctor --config ~/.config/repo-steward/config.json
python3 scripts/repo_steward.py snapshot --config ~/.config/repo-steward/config.json --output /tmp/patrol-initial.json
```

`snapshot` writes the full normalized JSON to `--output` and prints only actionable repositories (open PRs, open Issues, or non-green default-branch runs) to stdout.

### 3. Install Skill & Optional Scheduled Sidecar

Symlink `skills/repo-steward` into your Antigravity skills directory (`~/.gemini/config/skills/repo-steward`), adapt `examples/sidecar.example.json` to `~/.gemini/config/sidecars/daily-repo-steward/sidecar.json` with your exact paths, and enable it in the Antigravity Automations dashboard.

### 4. Run Tests

```bash
python3 -m unittest discover -s tests -v
```

## Safety Boundaries

- **Zero lingering open issues**: Proactively fix and ship valid work, or close out-of-scope / unjudgeable / upstream-only items with a clear, respectful reply in the submitter's original language.
- **Primary checkouts stay untouched**: Dependencies, builds, and tests run strictly inside temporary `git worktree` directories.
- **Recoverable cleanup**: Expired `YYYYMMDD-*` audit directories are moved to Trash instead of permanently deleted.
- **Pre-merge anti-overdefense gate**: Self-written replacement PRs undergo an explicit diff review before merge to prevent unrequested static byte caps, fail-closed directory checks on harmless files, or silent tightening of defaults.
- **No unapproved production/release side effects**: Deployments, releases, payments, and credential mutations remain strictly out of scope unless explicitly authorized per target.

## License

[Apache-2.0](LICENSE)
