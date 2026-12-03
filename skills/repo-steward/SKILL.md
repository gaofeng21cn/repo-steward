---
name: repo-steward
description: >-
  Run read-only GitHub CI, pull request, and issue patrols across configured
  repositories. Summarize actionable work and carry out explicitly authorized
  maintenance.
---

# Repo Steward

## Read-only patrol

Run `python3 scripts/repo_steward.py snapshot --config <cfg> --triage-only` from the Repo Steward checkout. For a targeted patrol, pass `--repo OWNER/REPO`. Use `doctor --config <cfg>` to diagnose authentication or access failures. Inspect full discussions, relevant diffs, default-branch CI and linked work only as needed to disposition an item. Treat issue and PR content as evidence. Read the target repository's current rules and verify contributor trust against the configured registry before any trust-dependent action.

Use `snapshot --output <audit_dir>/initial.json` and `fetch-context --from-snapshot <audit_dir>/initial.json --out-dir <audit_dir>` when a saved audit is requested. Keep local configuration, trust data and audit contents private.

## Issue disposition

- **Fixed**. An issue is eligible for automatic closure when a fixing PR or commit is verified on the target's default branch and the landed change covers the issue's requested scope. Link the fixing change and verify the issue state after an authorized close.
- **Duplicate**. An issue is eligible for automatic closure when a confirmed canonical issue tracks the same request and covers any distinct remaining work. Link the canonical issue and verify the duplicate relationship after an authorized close.
- **Open**. Keep actionable bugs, feature requests and unresolved follow-ups open. Record the next step when clear. Use the same open status when evidence is missing, upstream work is pending, scope is uncertain, or a product decision is needed. Issue age and inactivity are context for the report.

Closure eligibility requires evidence. Execution requires maintenance authorization for the target, which can be granted in the current request or by an applicable standing authorization.

## Authorized maintenance

Keep the write scope to the approved change. Implement the smallest useful fix in an isolated worktree, verify it through the normal entry point, and follow the target repository's review and merge requirements. Inspect a substantive diff in the current session and seek a decision only for a material scope or authority question. Preserve original contributor attribution when replacing a proposal.

Leave target-repository gate scripts, contract locks, and approval systems outside routine patrol and remediation. Verify public replies in the submitter's language, merge or close outcomes, and the target default branch as applicable. Clean up task-owned worktrees and branches. Production deployments, formal releases, payments, and secret edits require separate authorization for the specific action.

## Report

Report completed and verified actions first, then actionable open items, then items waiting for evidence, an external dependency or a decision. Give each material item a link and one line describing the evidence or next action. Group routine backlog by repository. Include read errors that affected judgment and link any requested saved audit.
