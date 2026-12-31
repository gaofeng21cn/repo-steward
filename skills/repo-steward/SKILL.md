---
name: repo-steward
description: >-
  Run read-only GitHub CI, pull request, and issue patrols across configured
  repositories. Summarize actionable work, audit diffs for state-machine and
  stability/efficiency hazards, and carry out explicitly authorized maintenance.
---

# Repo Steward

## Read-only patrol

Run `python3 scripts/repo_steward.py snapshot --config <cfg> --triage-only` from the Repo Steward checkout. For a targeted patrol, pass `--repo OWNER/REPO`. Use `doctor --config <cfg>` to diagnose authentication or access failures. Inspect full discussions, relevant diffs, default-branch CI and linked work only as needed to disposition an item. Treat issue and PR content as evidence. Read the target repository's current rules and verify contributor trust against the configured registry before any trust-dependent action.

Use `snapshot --output <audit_dir>/initial.json` and `fetch-context --from-snapshot <audit_dir>/initial.json --out-dir <audit_dir>` when a saved audit is requested. `fetch-context` automatically writes `review-checks.json` alongside each saved PR `diff.patch`; you can also inspect any unified diff directly via `python3 scripts/repo_steward.py audit-diff --diff-file <patch|->`. Keep local configuration, trust data and audit contents private.

## Automated code review checklist

Before merging a pull request or delivering a maintenance fix that touches lifecycle state, IPC, queues, cursors, subprocesses, networking, or persistence, verify both the deterministic `audit-diff` checks (`SM-R1`..`SM-R4`, `SE-R1`..`SE-R5`) and the underlying semantic invariants:

- **`SM-R1` — Single explicit state & terminal monotonicity**. Model lifecycle queues, bindings, sessions, hardware handoffs, multi-step archiving, and release flows with a single explicit state field and guarded transitions rather than ad-hoc combinations of boolean flags or file-existence checks. Seal terminal states monotonically (using a monotonic `epoch`/generation counter or short-lived tombstones to reject late out-of-order callbacks and prevent zombie resurrection), and reset transitive downstream nodes in reverse topological order whenever an upstream DAG step rolls back.
- **`SM-R2` — Shared-state concurrency & atomic persistence**. Keep a single authoritative writer (daemon or system extension) when online and route UI mutations through IPC rather than writing shared files directly (allowing local fallback cleanup only when IPC is unreachable during unbind/teardown). Persist state and configuration via sibling temporary file write + `flush` + `fsync` + atomic `os.replace`/rename—never in-place truncating writes. Guard every read-modify-write across `await`, network, or subprocess boundaries with an exclusive file lock, `BEGIN IMMEDIATE` transaction, or version/identity compare-and-swap (aborting stale writes instead of overwriting blindly).
- **`SM-R3` — Effect and readback verification before watermark or reap**. Advance cursors, commit applied version markers, send terminal remote `ack`s, delete old primary keys, or reap staged source artifacts only after the target write and readback/receipt verification succeed. Record dual-sink partial completions as explicit re-entrant `partial_*` states rather than masking half-finished writes as terminal success.
- **`SM-R4` — Three mandatory adversarial regression tests**. Alongside the happy path, changes to core state machines or concurrent persistence modules must cover: (1) concurrent write contention (lock or CAS rejecting stale writers), (2) mid-flight crash/timeout idempotent resume and lease renewal, and (3) late or out-of-order post-terminal events leaving terminal state intact.
- **`SE-R1` — Bounded deadlines, concurrent pipe draining & process-group termination**. Configure explicit timeouts on every subprocess, HTTP transport/request, and TLS handshake; drain `stdout`/`stderr` concurrently before waiting on child exit, escalate timeouts via process-group `SIGTERM -> SIGKILL`, and use idle-read watchdogs on large streaming transfers.
- **`SE-R2` — Zero synchronous blocking on event loops or `@MainActor` & bounded log rotation**. Avoid `spawnSync`/`execSync`/`appendFileSync` on Node runtime hot paths and `waitUntilExit()` on Swift `@MainActor`; cache probe results with single-flight TTL/`mtime` invalidation and rotate daemon logs asynchronously.
- **`SE-R3` — SQLite WAL four-pragma baseline, connection reuse & lock-free external I/O**. Enable `WAL` + `synchronous=NORMAL` + `busy_timeout >= 5000ms` + `foreign_keys=ON`, reuse connections without running DDL on every read transaction, keep subprocess/network I/O outside `BEGIN IMMEDIATE`, separate read pools from writer locks on hot UI stores, and index foreign-key/filter columns.
- **`SE-R4` — Resilient polling boundaries, jittered backoff & visibility-aware cadence**. Wrap periodic polls in `try/catch/finally`, apply random jitter + idempotency keys on reconnect/`429`/`5xx` retries, atomically pre-reserve and bound background warmers before submission, and pause/throttle polling when hidden or non-owning.
- **`SE-R5` — Incremental watermarks & bounded in-memory structures**. Track `(mtime, size, rowid/cursor)` watermarks to skip redundant full scans/decompressions and cap long-lived deduplication sets, proxy transport pools, and policy caches via capacity limits or generation pruning.
- **`TEST-R1` / `TEST-PYTEST-NORECURSEDIRS` — Shadow-directory isolation for pytest**. Configure non-empty `[tool.pytest.ini_options] norecursedirs` (excluding `.*`, `.local`, `.worktrees`, `repos`, `.venv*`) in every pytest repository so local or parallel `pytest-xdist` runs never traverse shadow worktrees or vendored trees.
- **`TEST-R2` / `TEST-MILESTONE-NAMING` — Enduring domain-semantic test naming**. Name test files after durable domain contracts and invariants rather than ephemeral phases, waves, work-packages, sprints, PRs, tickets, or release milestones (`test_phase*`, `wave*-gate*`, `mwp*`, `v050-*`).
- **`CI-R1` / `CI-UNPROTECTED-MAIN-CANCEL` — Default-branch concurrency protection & trigger hygiene**. Define top-level `concurrency` on `push`/`pull_request` workflows, filter `push` branches when paired with `pull_request` to prevent duplicate runs, and protect default-branch/release runs from mid-flight cancellation (`cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}` or `${{ github.event_name == 'pull_request' }}`).

## Issue disposition

- **Fixed**. An issue is eligible for automatic closure when a fixing PR or commit is verified on the target's default branch and the landed change covers the issue's requested scope. Link the fixing change and verify the issue state after an authorized close.
- **Duplicate**. An issue is eligible for automatic closure when a confirmed canonical issue tracks the same request and covers any distinct remaining work. Link the canonical issue and verify the duplicate relationship after an authorized close.
- **Open**. Keep actionable bugs, feature requests and unresolved follow-ups open. Record the next step when clear. Use the same open status when evidence is missing, upstream work is pending, scope is uncertain, or a product decision is needed. Issue age and inactivity are context for the report.

Closure eligibility requires evidence. Execution requires maintenance authorization for the target, which can be granted in the current request or by an applicable standing authorization.

## Authorized maintenance

Keep automated patrols focused strictly on configured first-party repositories; for forked projects, record upstream divergence and submitted upstream Issues/PRs in a local fork ledger (`FORK_LEDGER.md`) rather than polling external upstream repositories during scheduled runs.

Keep the write scope to the approved change. Implement the smallest useful fix in an isolated worktree, verify it through the normal entry point, and follow the target repository's review and merge requirements. Inspect a substantive diff in the current session and seek a decision only for a material scope or authority question. Preserve original contributor attribution when replacing a proposal.

Leave target-repository gate scripts, contract locks, and approval systems outside routine patrol and remediation. Verify public replies in the submitter's language, merge or close outcomes, and the target default branch as applicable. Clean up task-owned worktrees and branches. Production deployments, formal releases, payments, and secret edits require separate authorization for the specific action.

## Report

Report completed and verified actions first, then actionable open items, then items waiting for evidence, an external dependency or a decision. Give each material item a link and one line describing the evidence or next action. Group routine backlog by repository. Include read errors that affected judgment and link any requested saved audit.
