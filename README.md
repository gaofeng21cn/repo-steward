<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/branding/repo-steward-logo-dark.webp" />
    <source media="(prefers-color-scheme: light)" srcset="assets/branding/repo-steward-logo.webp" />
    <img src="assets/branding/repo-steward-logo.webp" alt="Repo Steward logo" width="132" decoding="async" />
  </picture>
</p>

<p align="center"><strong>English</strong> | <a href="./README.zh-CN.md">中文</a></p>

<h1 align="center">Repo Steward</h1>

**Repo Steward** surveys GitHub CI, pull requests, and issues across configured repositories. Its Python CLI collects read-only snapshots and context. The [Skill](skills/repo-steward/SKILL.md) guides issue dispositions, reporting and explicitly authorized maintenance.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/branding/repo-steward-overview-dark.webp" />
    <source media="(prefers-color-scheme: light)" srcset="assets/branding/repo-steward-overview.webp" />
    <img src="assets/branding/repo-steward-overview.webp" alt="Repo Steward patrol and self-evolution overview" width="100%" decoding="async" loading="lazy" />
  </picture>
</p>

## Repository Layout

- `scripts/repo_steward.py` — GitHub patrol and audit CLI
- `skills/repo-steward/SKILL.md` — Patrol and maintenance guidance
- `examples/config.example.json` — Decoupled local machine configuration template
- `examples/sidecar.example.json` — Antigravity scheduled automation template
- `tests/test_repo_steward.py` — Offline unit test suite

## Quick Start

### 1. Create Your Local Config

Keep account logins, workspace paths, the state directory, and optional private trust-registry pointers outside this repository (default path: `~/.config/repo-steward/config.json`):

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

## Patrol and Maintenance

The CLI writes saved state atomically and automatically retries transient GitHub API failures such as HTTP 502, 503, 504, and TLS handshake or connection errors.

For authorized maintenance, a scheduled patrol can request a workflow run through GitHub’s `dispatch_workflow` operation and check the resulting run to confirm the outcome. A scheduled patrol can build on prior runs by keeping recent findings in rolling `memory.md` and reusable lessons in local `lessons.md`.

The scheduled example runs a read-only patrol. Authorized automatic closure requires a verified fix on the default branch or a confirmed duplicate. Actionable bugs, feature requests and unresolved follow-ups stay open and appear in the summary.

Use an isolated worktree for approved source changes, and run `audit-diff` (also emitted as `review-checks.json` during `fetch-context`) and `audit-hygiene` (`opl-code-audit`) to screen pull requests, maintenance patches, and repository checkouts against explicit state-machine, concurrent persistence, production stability/efficiency, and test/CI anti-regression checks (`SM-R1`–`SM-R4`, `SE-R1`–`SE-R5`, `TEST-R1`–`TEST-R2`, `CI-R1`). Expired audit directories can be moved to Trash with `cleanup`.

## License

[Apache-2.0](LICENSE)
