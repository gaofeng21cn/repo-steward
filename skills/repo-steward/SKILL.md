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

**Repo Steward** separates zero-token deterministic GitHub mechanics from high-reasoning product triage and isolated code execution:

- **Deterministic Python CLI (`scripts/repo_steward.py`)**: auth checks, parallel repo snapshots, compact triage tables, PR/Issue context downloads, double-snapshot closeout stability checks, date-prefixed audit retention, and rolling memory rotation.
- **Antigravity Orchestrator (`Orchestrator (Neon)`) + `research` subagents**: product philosophy triage, cross-repo root-cause analysis, minimal replacement design, and mandatory pre-merge anti-overdefense diff review.
- **Codex Supervisor (`codex-supervisor`)**: isolated `git worktree` coding, multi-language test/CI loops, exact-head merges, and cleanup.

## Operating Discipline

- **Full autonomy**: Do not pause routine bugfixes, green PRs, Dependabot bumps, or clear closures for human review. When an external PR's direction is valid but its implementation is flawed, autonomously design and land a minimal, clean replacement PR (preserving attribution and original branch refs).
- **Protected boundary**: Never execute real production mutations, payments, refunds, customer deletions, secret edits, or formal releases/publications unless explicitly authorized for that exact object.
- **Keep main conversation lightweight (<150k tokens)**: Never dump raw snapshot JSON or full CI logs into the main conversation. Always inspect compact summaries or delegate raw log reading to `research` subagents.
- **Strict primary-checkout protection**: NEVER run `npm ci`, `pnpm install`, builds, or tests inside existing primary workspace checkouts (`workspace_roots`). All code edits, dependency installs, builds, and local tests MUST run inside newly created isolated `git worktree` directories and be cleaned up at closeout.
- **Privacy**: Never leak private collaborator registries, trust tiers, or internal account lists in public GitHub comments or public docs.

## Phase 0: Context & Deterministic Intake

1. Load local configuration (`~/.config/repo-steward/config.json` or path passed via `--config`): note `owner`, `state_dir`, `workspace_roots`, `trust_registry_*`, `codex_supervisor_*`, `codex_model`, and `codex_reasoning_effort`.
2. Read `<state_dir>/memory.md` (kept compact by `rotate-memory`).
3. If `trust_registry_repo` / `trust_registry_path` is configured, read the latest `main` revision (via `gh api` or local entry) to establish contributor trust tiers:
   - **Self / owned automation accounts**: direct trust of product intent.
   - **Registered repo collaborators** (strictly within registered repo scope): trust intent and verify against current SSOT.
   - **Other contributors**: start with careful skepticism; if reading fails, classify as `unknown` and recover read access before taking any closing action.
4. Create a run directory `<state_dir>/audits/<YYYYMMDD>T-account-patrol` and run deterministic intake:
   - `python3 <repo>/scripts/repo_steward.py doctor --config <config>`
   - `python3 <repo>/scripts/repo_steward.py cleanup --config <config>` (recoverably moves expired `YYYYMMDD-*` directories to Trash)
   - `python3 <repo>/scripts/repo_steward.py snapshot --config <config> --output <audit_dir>/initial.json`
5. If open PRs/Issues exist, download bounded PR/Issue payloads and diffs once:
   - `python3 <repo>/scripts/repo_steward.py fetch-context --config <config> --from-snapshot <audit_dir>/initial.json --out-dir <audit_dir>`

## Phase 1: Parallel Research & Autonomous Triage

Group actionable items by repository cluster (e.g., tightly coupled repos in one cluster, independent Dependabot PRs in another).

1. Launch parallel read-only `research` subagents (`Model: "flash"`) per cluster to read:
   - Target repository `README.md`, `AGENTS.md`, architecture/boundary policies, and SSOT contracts.
   - Saved `meta.json`, `comments.json`, `reviews.json`, and `diff.patch` under `<audit_dir>/objects/`.
   - Any failing default-branch CI run logs (`gh run view <id> --log-failed` bounded to tail lines).
2. Synthesize an explicit per-object verdict in the Orchestrator:
   - **Trusted / Dependabot green PR**: verify head SHA, checks, and lockfile-only / expected scope -> ready for fast merge.
   - **Reproducible pure bugfix**: verify root cause and confirm no unrelated default changes or new static gates -> ready for merge.
   - **Third-party / behavioral / cross-repo PR**: explicitly separate:
     1. *Is the underlying user problem real and aligned with product design philosophy?*
     2. *Can the original PR head be merged as-is, or does it introduce regressions/scope creep?*
     - If direction is sound and implementation is flawed -> design a **minimal replacement PR** specification (exact target files, minimal behavior change, explicit anti-overdefense constraints).
     - If root cause sits in another owned repo (cross-repo blocker) -> plan the upstream minimal fix PR first, then unblock downstream.
     - If out-of-scope, unverified after investigation, or violating design philosophy -> plan respectful closure with clear technical reasoning.

## Phase 2: Delegated Isolated Execution via Codex Supervisor

Delegate heavy multi-repo coding, worktree management, test/CI verification, and exact-head merges to Codex via `codex-supervisor`:

1. Ensure the local bridge daemon is running (`bridge-daemon.mjs`), then start or reuse scoped Codex threads per repository cluster using `codex-ctl.mjs`:
   - Pass `--cwd <repo_path>` and `--sandbox danger-full-access --approval never`.
   - Pass configured `--model <codex_model>` and `--effort <codex_reasoning_effort>` (e.g., `gpt-6.2-sol` / `xhigh`; instruct Codex to use `medium`/`high` for simple Dependabot/CI readback subtasks).
2. Include in every Codex brief:
   - Exact object list (PR/Issue numbers, exact head SHAs) and authorized actions.
   - Mandatory isolated `git worktree` requirement (never install dependencies or build in existing primary checkouts).
   - For self-written replacement PRs: **STOP after PR CI is green and return the exact `git diff` and check-run IDs BEFORE merging** so the Orchestrator executes Phase 3.
   - Preserve original contributor branch refs and retain provenance/attribution when superseding a PR.
3. Wait reactively with `node <codex-ctl.mjs> wait <threadId> --after <cursor>` (`WaitMsBeforeAsync=500`, never poll in a loop). Use `steer` if course correction is needed.

## Phase 3: Mandatory Pre-Merge Anti-Overdefense Review Gate

Before authorizing Codex to merge ANY self-written replacement PR or non-trivial code modification:

1. Inspect the actual candidate `git diff` (triggering Planner review via `enter_plan_mode` when running in Orchestrator Plan/Execute mode, or a dedicated high-reasoning review).
2. Check every changed hunk against target `AGENTS.md` and proportionate engineering boundary principles:
   - Did the patch add unrequested static byte/size/count caps without a concrete reachable failure mode?
   - Did it add empty-body hard rejections or fail-closed directory scans that break on harmless noise files (`.DS_Store`, unrelated metadata)?
   - Did it silently tighten existing defaults, break legacy callers, or duplicate canonical owner logic?
3. If ANY over-defensive check or scope drift is found:
   - Do NOT merge yet. Send concrete fix instructions back to the same Codex thread (`codex-ctl.mjs send <threadId>`), wait for rework + green CI, and re-verify the diff.
4. Once clean and CI-green, authorize Codex (`codex-ctl.mjs send <threadId>`) to merge by exact head (`expectedHeadOid`), verify `main` containment and post-merge CI, post/read-back public comments, and clean up all task-owned worktrees and temporary branches.

## Phase 4: Autonomous Closeout, Public Replies & Verification

1. **Mandatory public replies**: Every disposed PR or Issue (merged, superseded, kept open with new findings, or closed) MUST receive a clear, respectful, evidence-backed public comment written in the submitter's original language, verified via readback.
2. **Stability verification**: Run deterministic closeout check:
   `python3 <repo>/scripts/repo_steward.py verify-closeout --config <config> --out-dir <audit_dir>`
   Confirm `stable: true`, `read_errors_a == 0`, and `read_errors_b == 0`.
3. **Audit & compact memory**:
   - Write full per-object audit records to `<audit_dir>/closeout.md` and `<audit_dir>/closeout.json` (containing every PR, merged SHA, closed-unmerged branch ref, Issue status, CI run URL, and reply readback URL).
   - Append a concise entry to `<state_dir>/memory.md` and run:
     `python3 <repo>/scripts/repo_steward.py rotate-memory --config <config>`
4. **Final report**: Deliver a concise, grouped Chinese summary to the user covering overview + public reply coverage, repo-grouped outcomes (merged / superseded & preserved / still open / CI & release boundaries), links to `closeout.md` and `closeout.json`, and any rare protected manual decisions.
