#!/usr/bin/env python3
"""Deterministic GitHub multi-repo patrol CLI for Repo Steward."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Sequence

SNAPSHOT_SCHEMA = "repo-steward.snapshot.v1"
FOLD_SCHEMA = "repo-steward.fold.v1"
STANDARD_AUDIT_SCHEMA = "repo-steward.standard-audit.v1"
REVIEW_CHECKS_SCHEMA = "repo-steward.review-checks.v1"
CI_HYGIENE_SCHEMA = "repo-steward.ci-hygiene.v1"
DEFAULT_CONFIG_PATH = Path.home() / ".config" / "repo-steward" / "config.json"
DEFAULT_RETENTION_DAYS = 14
DEFAULT_MEMORY_MAX_BYTES = 12288
DEFAULT_MEMORY_KEEP_SECTIONS = 4
DEFAULT_DIFF_MAX_BYTES = 512 * 1024
DATE_PREFIX_RE = re.compile(r"^(\d{8})(?:$|[^0-9].*)")
CJK_CHAR_RE = re.compile(r"[\u4e00-\u9fff]")
IMG_SRC_RE = re.compile(r"""(?:src|srcset)=["']([^"']+)["']""")
MD_IMG_RE = re.compile(r"""!\[[^\]]*\]\(([^)]+)\)""")
FENCED_CODE_RE = re.compile(r"```[\s\S]*?```")
HTML_TAG_PAIR_RE = re.compile(r"<(p|td|th|sub|sup|h[1-6])\b[^>]*>((?:(?!</\1>)[\s\S])*?)</\1>", re.IGNORECASE)
RAW_INLINE_MD_RE = re.compile(r"(\*\*[^*\n]+\*\*|`[^`\n]+`)")
HOME_PATH_LEAK_RE = re.compile(r"/(?:Users|home)/([A-Za-z0-9._-]+)/")
ALLOWED_PUBLIC_HOME_USERS = frozenset(
    {"runner", "alice", "bob", "user", "username", "example", "developer", "operator", "admin", "ubuntu", "debian", "root"}
)


@dataclass(frozen=True)
class CommandFailure(Exception):
    """Structured failure wrapper for subprocess invocations."""

    argv: tuple[str, ...]
    returncode: int
    stderr: str

    def __str__(self) -> str:
        return f"command failed ({self.returncode}): {' '.join(self.argv)}: {self.stderr}"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def run_text(
    argv: Sequence[str],
    *,
    max_bytes: int | None = None,
    timeout: float = 60.0,
) -> tuple[str, bool]:
    """Run a command without shell interpolation and return stdout plus truncation flag."""
    try:
        result = subprocess.run(
            list(argv),
            check=False,
            capture_output=True,
            timeout=timeout,
        )
    except FileNotFoundError as exc:
        raise CommandFailure(tuple(argv), 127, "command not found") from exc
    except subprocess.TimeoutExpired as exc:
        raise CommandFailure(tuple(argv), 124, "timed out") from exc

    stderr = result.stderr.decode("utf-8", errors="replace").strip()
    if result.returncode != 0:
        raise CommandFailure(tuple(argv), result.returncode, stderr)

    raw = result.stdout
    truncated = False
    if max_bytes is not None and len(raw) > max_bytes:
        raw = raw[:max_bytes]
        truncated = True
    return raw.decode("utf-8", errors="replace").strip(), truncated


def run_json(argv: Sequence[str], *, timeout: float = 60.0) -> Any:
    output, _ = run_text(argv, timeout=timeout)
    if not output:
        return None
    try:
        return json.loads(output)
    except json.JSONDecodeError as exc:
        raise CommandFailure(tuple(argv), 65, "command returned invalid JSON") from exc


def error_class(message: str) -> str:
    lowered = message.lower()
    if any(tok in lowered for tok in ("bad credentials", "http 401", "authentication")):
        return "auth_invalid"
    if "http 403" in lowered or "forbidden" in lowered:
        return "permission_denied"
    if "rate limit" in lowered:
        return "rate_limited"
    if any(tok in lowered for tok in ("timed out", "timeout", "tls", "could not resolve", "eof", "connection reset")):
        return "transport_error"
    return "tooling_or_api_error"


def safe_error(exc: CommandFailure) -> dict[str, Any]:
    message = exc.stderr.splitlines()[-1] if exc.stderr else "command failed"
    return {
        "class": error_class(message),
        "command": list(exc.argv[:3]),
        "returncode": exc.returncode,
        "message": message[:500],
    }


def is_transient_failure(exc: CommandFailure) -> bool:
    """Retry only transport failures and HTTP overload/secondary-rate-limit responses."""
    message = exc.stderr.lower()
    if "secondary rate limit" in message:
        return True
    if re.search(r"(?<!\d)(?:http\s*)?(?:502|503|504)(?!\d)", message):
        return True
    transport_patterns = (
        r"\btimed?\s*out\b",
        r"\bconnection reset\b",
        r"\btls\b.*\b(?:reset|eof|handshake)\b",
        r"\bunexpected eof\b",
        r"\bssl\b.*\b(?:reset|eof)\b",
    )
    return any(re.search(pattern, message) for pattern in transport_patterns)


def call_with_transient_retry(fn: Callable[[], Any], *, retries: int = 1, delay: float = 1.5) -> Any:
    """Retry once on transient network/overload errors while letting permanent failures surface."""
    attempt = 0
    while True:
        try:
            return fn()
        except CommandFailure as exc:
            if attempt >= retries or not is_transient_failure(exc):
                raise
            attempt += 1
            time.sleep(delay)


def load_config(config_path: str | None) -> dict[str, Any]:
    """Load JSON config from --config, $REPO_STEWARD_CONFIG, or ~/.config/repo-steward/config.json."""
    chosen: Path | None = None
    explicit = False
    if config_path:
        chosen = Path(config_path).expanduser()
        explicit = True
    elif os.environ.get("REPO_STEWARD_CONFIG"):
        chosen = Path(os.environ["REPO_STEWARD_CONFIG"]).expanduser()
        explicit = True
    elif DEFAULT_CONFIG_PATH.is_file():
        chosen = DEFAULT_CONFIG_PATH

    if chosen is None:
        return {}
    if not chosen.is_file():
        if explicit:
            raise FileNotFoundError(f"Config file not found: {chosen}")
        return {}
    data = json.loads(chosen.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Config file must contain a JSON object: {chosen}")
    if data.get("retention_days") is not None:
        raw_retention = data["retention_days"]
        if isinstance(raw_retention, bool) or int(raw_retention) < 0:
            raise ValueError("retention_days must be >= 0")
        data["retention_days"] = int(raw_retention)
    data["_config_path"] = str(chosen)
    return data


def auth_probe(
    expected_login: str,
    actions_probe_repo: str | None = None,
    *,
    attempts: int = 3,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Verify gh CLI REST, GraphQL, repo inventory, and optional Actions read access."""
    delays = (0.0, 2.0, 5.0)
    records: list[dict[str, Any]] = []
    env_keys = (
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "GH_ENTERPRISE_TOKEN",
        "GITHUB_ENTERPRISE_TOKEN",
        "GH_CONFIG_DIR",
        "XDG_CONFIG_HOME",
    )
    credential_env = sorted(k for k in env_keys if os.environ.get(k))

    for attempt in range(1, attempts + 1):
        if attempt > 1:
            sleep_fn(delays[min(attempt - 1, len(delays) - 1)])
        record: dict[str, Any] = {"attempt": attempt, "errors": []}
        try:
            rest = run_json(["gh", "api", "user"])
            record["rest_login"] = rest.get("login") if isinstance(rest, dict) else None
        except CommandFailure as exc:
            record["errors"].append(safe_error(exc))
        try:
            graphql = run_json(["gh", "api", "graphql", "-f", "query={ viewer { login } }"])
            record["graphql_login"] = (
                graphql.get("data", {}).get("viewer", {}).get("login")
                if isinstance(graphql, dict)
                else None
            )
        except CommandFailure as exc:
            record["errors"].append(safe_error(exc))
        try:
            repos = run_json(["gh", "api", "user/repos?affiliation=owner&per_page=1"])
            record["owner_repo_read"] = isinstance(repos, list)
        except CommandFailure as exc:
            record["errors"].append(safe_error(exc))

        actions_ok = True
        if actions_probe_repo:
            actions_ok = False
            try:
                actions = run_json(["gh", "api", f"repos/{actions_probe_repo}/actions/runs?per_page=1"])
                actions_ok = isinstance(actions, dict) and isinstance(actions.get("workflow_runs"), list)
                record["actions_read"] = actions_ok
            except CommandFailure as exc:
                record["errors"].append(safe_error(exc))
                record["actions_read"] = False
        else:
            record["actions_read"] = None

        record["valid"] = (
            not record["errors"]
            and record.get("rest_login") == expected_login
            and record.get("graphql_login") == expected_login
            and record.get("owner_repo_read") is True
            and actions_ok is True
        )
        records.append(record)
        if record["valid"]:
            return {
                "valid": True,
                "expected_login": expected_login,
                "authenticated_login": expected_login,
                "attempts": records,
                "credential_env_present": credential_env,
            }

    return {
        "valid": False,
        "expected_login": expected_login,
        "authenticated_login": records[-1].get("rest_login") if records else None,
        "attempts": records,
        "credential_env_present": credential_env,
    }


def flatten_pages(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    pages = value if value and all(isinstance(item, list) for item in value) else [value]
    return [item for page in pages for item in page if isinstance(item, dict)]


def paginated(endpoint: str) -> list[dict[str, Any]]:
    return flatten_pages(call_with_transient_retry(lambda: run_json(["gh", "api", "--paginate", "--slurp", endpoint])))


def body_digest(body: object) -> str:
    text = body if isinstance(body, str) else ""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def is_dependabot_pr(author: str | None, head_ref: str | None) -> bool:
    login = (author or "").lower()
    ref = (head_ref or "").lower()
    return login in {"dependabot[bot]", "app/dependabot", "dependabot"} or ref.startswith("dependabot/")


def repo_inventory(owner: str, selected_repos: list[str]) -> list[dict[str, Any]]:
    fields = "nameWithOwner,defaultBranchRef,isArchived,isPrivate,hasIssuesEnabled,updatedAt,pushedAt,url"
    if selected_repos:
        repos = [
            call_with_transient_retry(lambda r=repo: run_json(["gh", "repo", "view", r, "--json", fields]))
            for repo in selected_repos
        ]
    else:
        repos = call_with_transient_retry(
            lambda: run_json(["gh", "repo", "list", owner, "--limit", "1000", "--json", fields])
        )
    if not isinstance(repos, list) or any(not isinstance(r, dict) for r in repos):
        raise CommandFailure(("gh", "repo", "list"), 65, "repository inventory is not a JSON array")
    return sorted(repos, key=lambda r: str(r.get("nameWithOwner", "")))


def latest_default_runs(runs: list[dict[str, Any]], default_branch: str) -> list[dict[str, Any]]:
    latest: dict[str, dict[str, Any]] = {}
    for run in runs:
        if run.get("headBranch") != default_branch or run.get("event") == "pull_request":
            continue
        workflow = str(run.get("workflowName") or "")
        if workflow and workflow not in latest:
            latest[workflow] = run
    return [latest[name] for name in sorted(latest)]


def pr_snapshot(repo: str, item: dict[str, Any]) -> dict[str, Any]:
    head = item.get("head", {}) if isinstance(item.get("head"), dict) else {}
    base = item.get("base", {}) if isinstance(item.get("base"), dict) else {}
    head_sha = str(head.get("sha") or "")
    head_ref = head.get("ref")
    author = (item.get("user") or {}).get("login") if isinstance(item.get("user"), dict) else None
    head_runs: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []
    if head_sha:
        head_runs_raw = call_with_transient_retry(
            lambda: run_json(
                [
                    "gh",
                    "run",
                    "list",
                    "--repo",
                    repo,
                    "--commit",
                    head_sha,
                    "--event",
                    "pull_request",
                    "--limit",
                    "100",
                    "--json",
                    "databaseId,workflowName,status,conclusion,url,headSha,headBranch,event,createdAt,updatedAt",
                ]
            )
        )
        head_runs = head_runs_raw if isinstance(head_runs_raw, list) else []
        check_payload = call_with_transient_retry(
            lambda: run_json(["gh", "api", f"repos/{repo}/commits/{head_sha}/check-runs?per_page=100"])
        )
        raw_checks = check_payload.get("check_runs", []) if isinstance(check_payload, dict) else []
        checks = [
            {
                "id": chk.get("id"),
                "name": chk.get("name"),
                "status": chk.get("status"),
                "conclusion": chk.get("conclusion"),
                "details_url": chk.get("details_url"),
            }
            for chk in raw_checks
            if isinstance(chk, dict)
        ]
    return {
        "number": item.get("number"),
        "url": item.get("html_url"),
        "title": item.get("title"),
        "author": author,
        "author_id": (item.get("user") or {}).get("id") if isinstance(item.get("user"), dict) else None,
        "author_association": item.get("author_association"),
        "draft": bool(item.get("draft")),
        "is_dependabot": is_dependabot_pr(author, str(head_ref) if head_ref else None),
        "created_at": item.get("created_at"),
        "updated_at": item.get("updated_at"),
        "body_sha256": body_digest(item.get("body")),
        "base": {
            "ref": base.get("ref"),
            "sha": base.get("sha"),
            "repo": (base.get("repo") or {}).get("full_name") if isinstance(base.get("repo"), dict) else None,
        },
        "head": {
            "ref": head_ref,
            "sha": head_sha,
            "repo": (head.get("repo") or {}).get("full_name") if isinstance(head.get("repo"), dict) else None,
        },
        "mergeable": item.get("mergeable"),
        "mergeable_state": item.get("mergeable_state"),
        "head_runs": sorted(head_runs, key=lambda r: int(r.get("databaseId") or 0), reverse=True),
        "check_runs": sorted(checks, key=lambda c: (str(c.get("name")), int(c.get("id") or 0))),
    }


def issue_snapshot(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "number": item.get("number"),
        "url": item.get("html_url"),
        "title": item.get("title"),
        "author": (item.get("user") or {}).get("login") if isinstance(item.get("user"), dict) else None,
        "author_id": (item.get("user") or {}).get("id") if isinstance(item.get("user"), dict) else None,
        "created_at": item.get("created_at"),
        "updated_at": item.get("updated_at"),
        "body_sha256": body_digest(item.get("body")),
        "labels": sorted(
            str(lbl.get("name")) for lbl in item.get("labels", []) if isinstance(lbl, dict) and lbl.get("name")
        ),
    }


def collect_repo(repo: dict[str, Any], run_limit: int) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    name = str(repo.get("nameWithOwner") or "")
    default_ref = repo.get("defaultBranchRef") if isinstance(repo.get("defaultBranchRef"), dict) else {}
    default_branch = str(default_ref.get("name") or "")
    errors: list[dict[str, Any]] = []
    result: dict[str, Any] = {
        "name": name,
        "url": repo.get("url"),
        "archived": bool(repo.get("isArchived")),
        "private": bool(repo.get("isPrivate")),
        "issues_enabled": bool(repo.get("hasIssuesEnabled")),
        "default_branch": default_branch,
        "default_sha": None,
        "updated_at": repo.get("updatedAt"),
        "pushed_at": repo.get("pushedAt"),
        "latest_default_runs": [],
        "open_prs": [],
        "open_issues": [],
    }
    if result["archived"]:
        return result, errors

    def capture(surface: str, call: Callable[[], Any], fallback: Any) -> Any:
        try:
            return call()
        except CommandFailure as exc:
            errors.append({"repo": name, "surface": surface, **safe_error(exc)})
            return fallback

    if default_branch:
        commit = capture(
            "default_sha",
            lambda: call_with_transient_retry(lambda: run_json(["gh", "api", f"repos/{name}/commits/{default_branch}"])),
            {},
        )
        result["default_sha"] = commit.get("sha") if isinstance(commit, dict) else None

    runs = capture(
        "actions",
        lambda: call_with_transient_retry(
            lambda: run_json(
                [
                    "gh",
                    "run",
                    "list",
                    "--repo",
                    name,
                    "--limit",
                    str(run_limit),
                    "--json",
                    "databaseId,workflowName,status,conclusion,url,headSha,headBranch,event,createdAt,updatedAt",
                ]
            )
        ),
        [],
    )
    result["latest_default_runs"] = latest_default_runs(runs if isinstance(runs, list) else [], default_branch)

    pull_items = capture("open_prs", lambda: paginated(f"repos/{name}/pulls?state=open&per_page=100"), [])
    for item in pull_items:
        try:
            result["open_prs"].append(pr_snapshot(name, item))
        except CommandFailure as exc:
            errors.append({"repo": name, "surface": f"pr_{item.get('number')}_head_evidence", **safe_error(exc)})
    result["open_prs"].sort(key=lambda it: int(it.get("number") or 0))

    if result["issues_enabled"]:
        issue_items = capture("open_issues", lambda: paginated(f"repos/{name}/issues?state=open&per_page=100"), [])
        result["open_issues"] = sorted(
            [issue_snapshot(it) for it in issue_items if "pull_request" not in it],
            key=lambda it: int(it.get("number") or 0),
        )
    return result, errors


def build_snapshot(
    owner: str,
    expected_login: str,
    actions_probe_repo: str | None,
    selected_repos: list[str],
    run_limit: int,
    auth_attempts: int,
    workers: int,
) -> tuple[dict[str, Any], int]:
    auth = auth_probe(expected_login, actions_probe_repo, attempts=auth_attempts)
    snapshot: dict[str, Any] = {
        "schema": SNAPSHOT_SCHEMA,
        "observed_at": utc_now(),
        "owner": owner,
        "auth": auth,
        "repositories": [],
        "read_errors": [],
    }
    if not auth["valid"]:
        return snapshot, 2
    try:
        repos = repo_inventory(owner, selected_repos)
    except CommandFailure as exc:
        snapshot["read_errors"].append({"surface": "repository_inventory", **safe_error(exc)})
        return snapshot, 3

    max_workers = max(1, min(workers, len(repos) or 1))
    collected: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        future_map = {pool.submit(collect_repo, repo, run_limit): str(repo.get("nameWithOwner") or "") for repo in repos}
        for fut in as_completed(future_map):
            repo_name = future_map[fut]
            value, errors = fut.result()
            collected[repo_name] = value
            snapshot["read_errors"].extend(errors)

    snapshot["repositories"] = [collected[name] for name in sorted(collected)]
    snapshot["summary"] = {
        "repositories": len(snapshot["repositories"]),
        "active_repositories": sum(not r["archived"] for r in snapshot["repositories"]),
        "open_prs": sum(len(r["open_prs"]) for r in snapshot["repositories"]),
        "open_issues": sum(len(r["open_issues"]) for r in snapshot["repositories"]),
        "read_errors": len(snapshot["read_errors"]),
    }
    return snapshot, 3 if snapshot["read_errors"] else 0


def parse_iso_utc(raw: object) -> datetime | None:
    """Parse an ISO-8601 UTC timestamp string into an aware datetime."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    val = raw.strip()
    if val.endswith("Z"):
        val = val[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(val)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def age_idle_tag(created_at: object, updated_at: object, now_dt: datetime) -> str:
    """Format concise age and idle day counters for an open PR or Issue."""
    parts: list[str] = []
    created = parse_iso_utc(created_at)
    updated = parse_iso_utc(updated_at)
    if created is not None:
        parts.append(f"age {max(0, (now_dt - created).days)}d")
    if updated is not None:
        parts.append(f"idle {max(0, (now_dt - updated).days)}d")
    return ", ".join(parts)


def format_triage_summary(
    snapshot: dict[str, Any], *, max_lines: int = 60, now_utc: datetime | None = None
) -> str:
    """Render a compact stdout summary filtering out zero-noise repositories."""
    ref_now = now_utc or parse_iso_utc(snapshot.get("observed_at")) or datetime.now(timezone.utc)
    s = snapshot.get("summary") or {}
    lines = [
        (
            f"[repo-steward] observed={snapshot.get('observed_at')} owner={snapshot.get('owner')} "
            f"repos={s.get('repositories', 0)} active={s.get('active_repositories', 0)} "
            f"open_prs={s.get('open_prs', 0)} open_issues={s.get('open_issues', 0)} "
            f"read_errors={s.get('read_errors', 0)}"
        )
    ]
    actionable: list[str] = []
    for repo in snapshot.get("repositories", []):
        if repo.get("archived"):
            continue
        prs = repo.get("open_prs") or []
        issues = repo.get("open_issues") or []
        failing_runs = [
            r
            for r in (repo.get("latest_default_runs") or [])
            if r.get("status") != "completed" or r.get("conclusion") not in {"success", "neutral", "skipped"}
        ]
        if not prs and not issues and not failing_runs:
            continue
        short_name = str(repo.get("name") or "")
        actionable.append(f"- {short_name} (prs={len(prs)}, issues={len(issues)}, non_green_default_runs={len(failing_runs)})")
        for pr in prs:
            tags: list[str] = []
            if pr.get("is_dependabot"):
                tags.append("dependabot")
            if pr.get("draft"):
                tags.append("draft")
            age_tag = age_idle_tag(pr.get("created_at"), pr.get("updated_at"), ref_now)
            if age_tag:
                tags.append(age_tag)
            tag_str = f"[{', '.join(tags)}] " if tags else ""
            actionable.append(
                f"  PR #{pr.get('number')} {tag_str}by {pr.get('author')}: {str(pr.get('title') or '')[:80]}"
            )
        for iss in issues:
            age_tag = age_idle_tag(iss.get("created_at"), iss.get("updated_at"), ref_now)
            tag_str = f"[{age_tag}] " if age_tag else ""
            actionable.append(
                f"  Issue #{iss.get('number')} {tag_str}by {iss.get('author')}: {str(iss.get('title') or '')[:80]}"
            )
        for run in failing_runs:
            actionable.append(
                f"  CI {run.get('workflowName')} ({run.get('status')}/{run.get('conclusion')}): {run.get('databaseId')}"
            )

    if not actionable:
        lines.append("No open PRs, open Issues, or non-green latest default-branch runs.")
    else:
        budget = max(5, max_lines - len(lines) - 1)
        if len(actionable) > budget:
            lines.extend(actionable[:budget])
            lines.append(f"... ({len(actionable) - budget} more lines in full snapshot JSON)")
        else:
            lines.extend(actionable)
    return "\n".join(lines)


def semantic_projection(snapshot: dict[str, Any]) -> dict[str, Any]:
    repositories: list[dict[str, Any]] = []
    for repo in snapshot.get("repositories", []):
        repositories.append(
            {
                "name": repo.get("name"),
                "archived": repo.get("archived"),
                "private": repo.get("private"),
                "issues_enabled": repo.get("issues_enabled"),
                "default_branch": repo.get("default_branch"),
                "default_sha": repo.get("default_sha"),
                "latest_default_runs": repo.get("latest_default_runs", []),
                "open_prs": repo.get("open_prs", []),
                "open_issues": repo.get("open_issues", []),
            }
        )
    return {
        "schema": snapshot.get("schema"),
        "owner": snapshot.get("owner"),
        "auth_valid": snapshot.get("auth", {}).get("valid"),
        "authenticated_login": snapshot.get("auth", {}).get("authenticated_login"),
        "repositories": repositories,
        "read_errors": snapshot.get("read_errors", []),
    }


def canonical_digest(value: Any) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def compare_snapshots(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    before_sem = semantic_projection(before)
    after_sem = semantic_projection(after)
    before_repos = {r["name"]: r for r in before_sem["repositories"]}
    after_repos = {r["name"]: r for r in after_sem["repositories"]}
    changed = sorted(
        name for name in set(before_repos) | set(after_repos) if before_repos.get(name) != after_repos.get(name)
    )
    return {
        "schema": FOLD_SCHEMA,
        "stable": before_sem == after_sem,
        "before_digest": canonical_digest(before_sem),
        "after_digest": canonical_digest(after_sem),
        "changed_repositories": changed,
        "auth_changed": (before_sem["auth_valid"], before_sem["authenticated_login"])
        != (after_sem["auth_valid"], after_sem["authenticated_login"]),
        "read_errors_changed": before_sem["read_errors"] != after_sem["read_errors"],
    }


def slugify_repo(repo: str) -> str:
    return repo.replace("/", "__")


_CODE_FILE_SUFFIXES: frozenset[str] = frozenset(
    {".py", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".swift", ".go", ".rs", ".java", ".kt", ".rb", ".sh"}
)
_DIFF_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
_TERMINAL_STATES_PAT = r"(?:completed|succeeded|cancelled|canceled|aborted|archived|closed|expired|revoked|superseded)"
_ACTIVE_STATES_PAT = r"(?:pending|queued|running|active|in_progress|retrying|leased|processing)"
_TERMINAL_MAP_REGRESSION_RE = re.compile(
    rf"""["'.]?\b{_TERMINAL_STATES_PAT}\b["']?\s*:\s*[\[{{"'][^\n#]*\b{_ACTIVE_STATES_PAT}\b""",
    re.IGNORECASE,
)
_TERMINAL_BRANCH_GUARD_RE = re.compile(
    rf"""\b(?:state|status|phase)\b[^\n#]*(?:==|\bin\b|\bcase\b)[^\n#]*\b{_TERMINAL_STATES_PAT}\b""",
    re.IGNORECASE,
)
_NEGATED_GUARD_RE = re.compile(r"(?:!=|\bnot\s+in\b)")
_ACTIVE_STATE_ASSIGN_RE = re.compile(
    rf"""\b(?:state|status|phase)\b\s*=\s*["'.]?\b{_ACTIVE_STATES_PAT}\b""",
    re.IGNORECASE,
)
_EPOCH_RESET_GUARD_RE = re.compile(
    r"\b(?:epoch|generation|attempt|new_run|reopen|fork|clone|reset_run)\b",
    re.IGNORECASE,
)
_BOOL_LIFECYCLE_FLAG_RE = re.compile(
    r"\b((?:is|has)_(?:pending|queued|running|active|paused|retrying|closing|completed|succeeded|failed|cancelled|canceled|archived|leased|expired)"
    r"|(?:is|has)(?:Pending|Queued|Running|Active|Paused|Retrying|Closing|Completed|Succeeded|Failed|Cancelled|Canceled|Archived|Leased|Expired))\b\s*(?::|=)"
)
_EXPLICIT_STATE_DECL_RE = re.compile(
    r"\b(?:enum\s+\w*(?:State|Status|Phase)|(?:state|status|phase)\s*(?::|=)\s*[\"'.A-Za-z_])"
)
_DIRECT_TRUNC_WRITE_RE = re.compile(
    r"(?:\.(?:write_text|write_bytes)\s*\("
    r"|\b(?:writeFileSync|os\.WriteFile|ioutil\.WriteFile)\s*\("
    r"|\b(?:fs|fsPromises|promises)\.writeFile\s*\("
    r"|\batomically:\s*false\b"
    r"|\bopen\s*\([^)\n]*,\s*[\"']w[\"'])"
)
_STATE_TARGET_HINT_RE = re.compile(
    r"(?:state|config|manifest|ledger|cursor|watermark|checkpoint|registry|session|snapshot|lease|store|policy|preferences"
    r"|\.(?:json|toml|plist|ya?ml)\b)",
    re.IGNORECASE,
)
_ATOMIC_WRITE_GUARD_RE = re.compile(
    r"(?:NamedTemporaryFile|os\.replace|fs\.rename|renameSync|atomically:\s*true"
    r"|_write_text_atomic|write_atomic|atomic_write|atomicWrite|writeJsonAtomic"
    r"|\.tmp\b|temp_path|tmp_path)"
)
_STATE_READ_RE = re.compile(
    r"(?:\.(?:read_text|read_bytes)\s*\(|\breadFile(?:Sync)?\s*\(|\bjson\.loads\s*\(|\bJSON\.parse\s*\()"
)
_ASYNC_SUSPEND_RE = re.compile(
    r"(?:\bawait\b|\bsubprocess\.|\bfetch\s*\(|\btime\.sleep\s*\(|\basyncio\.sleep\s*\()"
)
_STATE_WRITE_ANY_RE = re.compile(
    r"(?:\.(?:write_text|write_bytes)\s*\(|\bwriteFile(?:Sync)?\s*\(|\bos\.replace\s*\(|_write_text_atomic|write_atomic|atomicWrite)"
)
_CONCURRENCY_GUARD_RE = re.compile(
    r"(?:\bflock\b|\bfcntl\b|\bLock\b|\block\b|BEGIN\s+IMMEDIATE|\bexpected_|\bversion\b|\bepoch\b|\bcas\b|compare_and_swap|\betag\b)",
    re.IGNORECASE,
)
_WATERMARK_OR_REAP_RE = re.compile(
    r"(?:\b(?:cursor|watermark|last_applied|applied_version)\b\s*[+\-]?=|\back\s*\("
    r"|\.(?:unlink|removeItem)\s*\(|\bos\.(?:remove|unlink)\s*\(|\bshutil\.rmtree\s*\(|\bfs\.rm(?:Sync)?\s*\()"
)
_TEMP_CLEANUP_HINT_RE = re.compile(r"\b(?:tmp|temp|staging_tmp|scratch)\b", re.IGNORECASE)
_DURABLE_SINK_WRITE_RE = re.compile(
    r"(?:\bos\.replace\s*\(|_write_text_atomic|write_atomic|atomicWrite|\.(?:write_text|write_bytes)\s*\("
    r"|\bwriteFile(?:Sync)?\s*\(|\bcommit\s*\(|\bupload|\bsave\s*\()"
)
_READBACK_VERIFY_HINT_RE = re.compile(
    r"(?:\breadback\b|\bverified\b|\breceipt\b|\bexists\s*\(|\bis_file\s*\(|\bsha256\b|\bstat\s*\()",
    re.IGNORECASE,
)
_EXCEPT_OR_CATCH_RE = re.compile(r"^\s*(?:except\b|catch\s*\()")
_TERMINAL_SUCCESS_ASSIGN_RE = re.compile(
    r"\b(?:state|status|phase)\b\s*=\s*[\"'.]?\b(?:completed|succeeded)\b",
    re.IGNORECASE,
)
_STATEFUL_CODE_SIGNAL_RE = re.compile(
    r"(?:\bos\.replace\s*\(|\bos\.fsync\s*\(|\bflock\b|BEGIN\s+IMMEDIATE|\btransitions\b|\bstate_machine\b"
    r"|\bwatermark\b|\blease_until\b|\blease_expires\b|\bpartial_[a-z_]+\b|\bexpected_epoch\b|\bexpected_version\b)",
    re.IGNORECASE,
)
_ADVERSARIAL_CONCURRENCY_TEST_RE = re.compile(
    r"(?:concurrent|race|(?<![A-Za-z])cas(?![A-Za-z])|lock|conflict|stale_epoch|version_mismatch|parallel)",
    re.IGNORECASE,
)
_ADVERSARIAL_RESUME_TEST_RE = re.compile(
    r"(?:resume|idempoten|interrupted|partial_|lease|timeout|crash|recover|retry)",
    re.IGNORECASE,
)
_ADVERSARIAL_TERMINAL_TEST_RE = re.compile(
    r"(?:terminal|late_event|out_of_order|zombie|resurrect|monotonic|tombstone|after_cancel|after_complete)",
    re.IGNORECASE,
)
_SE_SUBPROCESS_OR_HTTP_CALL_RE = re.compile(
    r"(?:\bsubprocess\.(?:run|check_output|check_call)\s*\(|\brequests\.(?:get|post|put|delete|patch|head)\s*\()"
)
_SE_SWIFT_WAIT_UNTIL_EXIT_RE = re.compile(r"\.waitUntilExit\s*\(")
_SE_PIPE_DRAIN_HINT_RE = re.compile(
    r"(?:readDataToEndOfFile|readabilityHandler|DispatchGroup|PhotoStewardProcessRunner|runBounded|timeout)"
)
_SE_NODE_SYNC_EXEC_RE = re.compile(
    r"\b(?:spawnSync|execSync|execFileSync|appendFileSync)\s*\("
)
_SE_CLI_SCRIPT_PATH_RE = re.compile(
    r"(?:^|/)(?:scripts|tools|bin|migrations|benchmarks)/", re.IGNORECASE
)
_SE_SQLITE_OPEN_RE = re.compile(
    r"(?:\bsqlite3\.connect\s*\(|\bnew\s+DatabaseSync\s*\(|\bConnection::open\s*\()"
)
_SE_SQLITE_WAL_FULL_SYNC_RE = re.compile(
    r"PRAGMA\s+synchronous\s*=\s*FULL", re.IGNORECASE
)
_SE_BEGIN_IMMEDIATE_RE = re.compile(r"BEGIN\s+IMMEDIATE", re.IGNORECASE)
_SE_SLOW_EXTERNAL_IO_RE = re.compile(
    r"(?:\bsubprocess\.|\bexecFile(?:Sync)?\s*\(|\bspawn(?:Sync)?\s*\(|\bfetch\s*\(|\brequests\.)"
)
_SE_POLL_INTERVAL_RE = re.compile(r"\bsetInterval\s*\(")
_SE_BACKOFF_POW_RE = re.compile(r"(?:\*\*\s*attempt|Math\.pow\s*\(\s*2\s*,|1\s*<<\s*attempt)")
_SE_JITTER_HINT_RE = re.compile(r"(?:jitter|random|uniform|rand\.)", re.IGNORECASE)
_SE_UNBOUNDED_DEDUP_DECL_RE = re.compile(
    r"\b(?:seen[A-Za-z0-9_]*|dedup[A-Za-z0-9_]*|processed_ids|processedIds)\s*(?::[^=]+)?=\s*(?:new\s+Set\s*\(\)|set\s*\(\)|Set<[^>]+>\(\))"
)
_SE_BOUND_HINT_RE = re.compile(
    r"(?:MAX_|max_size|maxEntries|capacity|Bounded|prune|evict|\.delete\s*\(|\.pop\s*\(|\.clear\s*\()",
    re.IGNORECASE,
)


def _is_test_file_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").lstrip("./")
    parts = [p.lower() for p in norm.split("/") if p]
    if any(p in {"test", "tests", "__tests__", "spec", "specs"} or p.endswith("tests") for p in parts[:-1]):
        return True
    name = Path(norm).name
    lower_name = name.lower()
    return (
        lower_name.startswith("test_")
        or "_test." in lower_name
        or ".test." in lower_name
        or ".spec." in lower_name
        or name.endswith("Tests.swift")
    )


_VENDOR_PATH_PREFIXES: tuple[str, ...] = (
    "vendor/",
    "_vendor/",
    "third_party/",
    "node_modules/",
    "repos/",
    "packaged-runtimes/",
    ".local/",
)
_MILESTONE_TEST_FILENAME_RE = re.compile(
    r"(?:^|[_.-])(?:"
    r"phase[-_]?\d+|wave[-_]?\d+|gate[-_]?\d+|m?wp[-_]?\d+|sprint[-_]?\d+|milestone[-_]?\d+"
    r"|pr[-_]?\d{2,}|issue[-_]?\d+|ticket[-_]?\d+|v0\d{2,}|w\d+(?:[-_.]|$)"
    r")(?:[_.-]|$)",
    re.IGNORECASE,
)
_EMPTY_NORECURSE_RE = re.compile(r"""^\s*norecursedirs\s*=\s*(?:\[\s*\]|""|'')\s*(?:#.*)?$""", re.IGNORECASE)
_REPO_HYGIENE_SCHEMA = "opl_repo_hygiene.v1"


def _is_vendored_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").removeprefix("./")
    return any(norm.startswith(p) or f"/{p}" in norm for p in _VENDOR_PATH_PREFIXES)


def _is_milestone_test_filename(rel_path: str) -> bool:
    return bool(_MILESTONE_TEST_FILENAME_RE.search(Path(rel_path).name))


def _is_workflow_file_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").removeprefix("./")
    if not norm.startswith(".github/workflows/"):
        return False
    rest = norm[len(".github/workflows/") :]
    return "/" not in rest and rest.endswith((".yml", ".yaml"))


def _strip_yaml_comment_inline(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:idx]
    return line


def _evaluate_workflow_concurrency_and_triggers(raw_yaml: str) -> dict[str, Any]:
    has_top_concurrency = False
    top_uncond_cancel_true = False
    top_uncond_cancel_line: int | None = None
    has_pr = False
    has_push = False
    has_release = False
    push_filtered = False
    push_has_branches = False
    push_has_tags = False
    push_mentions_default = False
    push_ignores_default = False

    in_top_conc = False
    conc_ind = 0
    in_on = False
    on_ind = 0
    in_push = False
    push_ind = 0
    in_branches = False
    in_branches_ignore = False
    br_ind = 0

    for line_no, raw_ln in enumerate(raw_yaml.splitlines(), start=1):
        ln = _strip_yaml_comment_inline(raw_ln).rstrip()
        st = ln.strip()
        if not st:
            continue
        ind = len(ln) - len(ln.lstrip(" "))
        if re.match(r"^\s{0,6}concurrency\s*:", ln):
            has_top_concurrency = True
            in_top_conc = True
            conc_ind = ind
            continue
        if in_top_conc:
            if ind <= conc_ind:
                in_top_conc = False
            elif re.match(r"^cancel-in-progress\s*:\s*true\s*$", st, re.IGNORECASE):
                top_uncond_cancel_true = True
                if top_uncond_cancel_line is None:
                    top_uncond_cancel_line = line_no
        if re.match(r"^(?:'on'|\"on\"|on)\s*:", ln):
            in_on = True
            on_ind = ind
            inl = ln.split(":", 1)[1].strip()
            if "pull_request" in inl:
                has_pr = True
            if re.search(r"\bpush\b", inl):
                has_push = True
            if re.search(r"\brelease\b", inl):
                has_release = True
            continue
        if in_on:
            if ind <= on_ind:
                in_on = in_push = in_branches = in_branches_ignore = False
            elif re.match(r"^pull_request(_target)?(?:\s*:|$)", st):
                has_pr = True
                in_push = False
            elif re.match(r"^release(?:\s*:|$)", st):
                has_release = True
                in_push = False
            elif re.match(r"^push\s*:", st):
                has_push = True
                in_push = True
                push_ind = ind
                in_branches = in_branches_ignore = False
                aft = st.split(":", 1)[1].strip()
                if aft:
                    push_filtered = True
                    if re.search(r"\b(?:main|master)\b", aft):
                        push_mentions_default = True
            elif in_push:
                if ind <= push_ind:
                    in_push = in_branches = in_branches_ignore = False
                elif re.match(r"^branches\s*:", st):
                    push_filtered = push_has_branches = True
                    in_branches, in_branches_ignore, br_ind = True, False, ind
                    if re.search(r"\b(?:main|master)\b|\*", st.split(":", 1)[1]):
                        push_mentions_default = True
                elif re.match(r"^branches-ignore\s*:", st):
                    push_filtered = True
                    in_branches, in_branches_ignore, br_ind = False, True, ind
                    if re.search(r"\b(?:main|master)\b", st.split(":", 1)[1]):
                        push_ignores_default = True
                elif re.match(r"^tags\s*:", st):
                    push_filtered = push_has_tags = True
                    in_branches = in_branches_ignore = False
                elif re.match(r"^(?:tags-ignore|paths|paths-ignore)\s*:", st):
                    push_filtered = True
                    in_branches = in_branches_ignore = False
                elif in_branches and ind > br_ind:
                    if re.search(r"\b(?:main|master)\b|\*", st):
                        push_mentions_default = True
                elif in_branches_ignore and ind > br_ind:
                    if re.search(r"\b(?:main|master)\b", st):
                        push_ignores_default = True
            elif ind <= on_ind + 2:
                in_push = False

    push_targets_default = (
        has_push
        and not push_ignores_default
        and (push_mentions_default or (not push_has_branches and not push_has_tags))
    )
    return {
        "has_push": has_push,
        "has_pr": has_pr,
        "has_release": has_release,
        "push_filtered": push_filtered,
        "push_targets_default": push_targets_default,
        "has_top_concurrency": has_top_concurrency,
        "top_uncond_cancel_true": top_uncond_cancel_true,
        "top_uncond_cancel_line": top_uncond_cancel_line,
    }


def _extract_workflow_top_name(raw_yaml: str, rel_path: str) -> str:
    for raw_ln in raw_yaml.splitlines():
        cln = _strip_yaml_comment_inline(raw_ln).rstrip()
        if cln.startswith("name:"):
            val = cln.split(":", 1)[1].strip().strip("'\"")
            if val:
                return val
    return rel_path


def _workflow_has_pull_request_target(raw_yaml: str) -> bool:
    in_on = False
    on_ind = 0
    for raw_ln in raw_yaml.splitlines():
        ln = _strip_yaml_comment_inline(raw_ln).rstrip()
        st = ln.strip()
        if not st:
            continue
        ind = len(ln) - len(ln.lstrip(" "))
        if re.match(r"^(?:'on'|\"on\"|on)\s*:", ln):
            in_on = True
            on_ind = ind
            inl = ln.split(":", 1)[1].strip()
            if re.search(r"\bpull_request_target\b", inl):
                return True
            continue
        if in_on:
            if ind <= on_ind:
                in_on = False
            elif re.match(r"^pull_request_target(?:\s*:|$)", st):
                return True
    return False


def _extract_workflow_run_references(raw_yaml: str) -> list[str]:
    refs: list[str] = []
    in_on = in_wfr = in_wfr_list = False
    on_ind = wfr_ind = wfr_list_ind = 0
    for raw_ln in raw_yaml.splitlines():
        ln = _strip_yaml_comment_inline(raw_ln).rstrip()
        st = ln.strip()
        if not st:
            continue
        ind = len(ln) - len(ln.lstrip(" "))
        if re.match(r"^(?:'on'|\"on\"|on)\s*:", ln):
            in_on = True
            on_ind = ind
            in_wfr = in_wfr_list = False
            continue
        if in_on:
            if ind <= on_ind:
                in_on = in_wfr = in_wfr_list = False
                continue
            if in_wfr:
                if ind <= wfr_ind:
                    in_wfr = in_wfr_list = False
                elif st.startswith("workflows:"):
                    aft = st.split(":", 1)[1].strip()
                    if aft.startswith("[") and aft.endswith("]"):
                        for item in aft[1:-1].split(","):
                            v = item.strip().strip("'\"")
                            if v:
                                refs.append(v)
                        in_wfr_list = False
                    else:
                        in_wfr_list = True
                        wfr_list_ind = ind
                    continue
                elif in_wfr_list:
                    if ind <= wfr_list_ind:
                        in_wfr_list = False
                    elif st.startswith("-"):
                        v = st[1:].strip().strip("'\"")
                        if v:
                            refs.append(v)
                        continue
            if re.match(r"^workflow_run(?:\s*:|$)", st):
                in_wfr = True
                wfr_ind = ind
                in_wfr_list = False
    return refs


def _is_opl_pkg_rel_repo_path(tok: str) -> bool:
    if not tok or tok.startswith("-") or "$" in tok or "://" in tok:
        return False
    if tok in {"python", "python3", "node", "uv", "bash", "sh", "npx", "bun", "deno"}:
        return False
    if tok.startswith("./") or "/" in tok or tok.endswith((".py", ".mjs", ".js", ".ts", ".sh", ".json")):
        norm = tok[2:] if tok.startswith("./") else tok
        if any(norm.startswith(seg) or f"/{seg}" in norm for seg in ("dist/", "build/", "target/", ".build/")):
            return False
        return True
    return False


def _audit_opl_package_manifest(repo_dir: Path, doc: dict[str, Any], findings: list[dict[str, Any]]) -> None:
    prov = doc.get("provides")
    if not isinstance(prov, dict):
        return
    cands: list[str] = []
    ag = prov.get("agent")
    if isinstance(ag, dict) and isinstance(ag.get("stages_ref"), str):
        cands.append(ag["stages_ref"])
    if isinstance(prov.get("domain_pack_ref"), str):
        cands.append(prov["domain_pack_ref"])
    for sk in prov.get("skills") or []:
        if isinstance(sk, dict) and isinstance(sk.get("path"), str):
            cands.append(sk["path"])
    for cb in prov.get("cli_bin") or []:
        if isinstance(cb, dict) and isinstance(cb.get("path"), str):
            cands.append(cb["path"])
    ch = prov.get("contribution_handler")
    if isinstance(ch, dict):
        for tok in ch.get("argv") or []:
            if isinstance(tok, str) and _is_opl_pkg_rel_repo_path(tok):
                cands.append(tok)
    for sp in prov.get("supplemental_profiles") or []:
        if isinstance(sp, dict) and isinstance(sp.get("handler"), str) and _is_opl_pkg_rel_repo_path(sp["handler"]):
            cands.append(sp["handler"])
    for ms in prov.get("mcp_servers") or []:
        if isinstance(ms, dict):
            cmd = ms.get("command")
            if isinstance(cmd, str) and _is_opl_pkg_rel_repo_path(cmd):
                cands.append(cmd)
            for tok in ms.get("args") or []:
                if isinstance(tok, str) and _is_opl_pkg_rel_repo_path(tok):
                    cands.append(tok)
    checked_scripts: set[str] = set()
    for raw_p in cands:
        norm = raw_p[2:] if raw_p.startswith("./") else raw_p
        target = repo_dir / norm
        if not target.exists():
            findings.append(
                {
                    "rule": "OPL-PKG-ENTRYPOINT-MISSING",
                    "file": "opl-package.json",
                    "target": raw_p,
                    "message": f"opl-package.json entrypoint '{raw_p}' does not exist in repository",
                }
            )
        elif target.is_file() and target.suffix in {".py", ".mjs", ".js", ".ts"} and norm not in checked_scripts:
            checked_scripts.add(norm)
            combined = target.read_text(encoding="utf-8", errors="ignore")
            sib_kit = target.parent / "_kit.py"
            if sib_kit.is_file():
                combined += "\n" + sib_kit.read_text(encoding="utf-8", errors="ignore")
            if ".ci-deps/" in combined and "_vendor" not in combined and "find_spec" not in combined:
                findings.append(
                    {
                        "rule": "OPL-PKG-CI-DEPS-COUPLED",
                        "file": norm,
                        "message": "OPL package entrypoint references .ci-deps/ without standalone _vendor or find_spec fallback",
                    }
                )


def _audit_python_except_alias_typos(rel: str, raw_py: str, findings: list[dict[str, Any]]) -> None:
    import_line_re = re.compile(r"^\s*(?:from\s+[A-Za-z0-9_.]+\s+)?import\s+(.+)$")
    as_pair_re = re.compile(r"\bas\s+([A-Za-z_][A-Za-z0-9_]*)\b")
    except_line_re = re.compile(r"^\s*except\s+([^:\n#]+):")
    dotted_ident_re = re.compile(r"\b([A-Za-z_][A-Za-z0-9_.]*)\b")
    ident_re = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\b")
    aliases: dict[str, str | None] = {}
    nc_lines: list[str] = []
    for pln in raw_py.splitlines():
        cln = pln.split("#", 1)[0]
        nc_lines.append(cln)
        if import_line_re.match(cln.strip()):
            for am in as_pair_re.finditer(cln):
                al = am.group(1)
                lk = al.lower()
                aliases[lk] = None if (lk in aliases and aliases[lk] != al) else al
    if not aliases:
        return
    nc_joined = "\n".join(nc_lines)
    ident_counts: dict[str, int] = {}
    for tok in ident_re.findall(nc_joined):
        ident_counts[tok] = ident_counts.get(tok, 0) + 1
    exc_roots: list[str] = []
    for cln in nc_lines:
        em = except_line_re.match(cln)
        if em:
            clause = re.sub(r"\s+as\s+[A-Za-z_][A-Za-z0-9_]*\s*$", "", em.group(1)).strip()
            for dm in dotted_ident_re.finditer(clause):
                rt = dm.group(1).split(".", 1)[0]
                if rt and rt != "as":
                    exc_roots.append(rt)
    exc_counts: dict[str, int] = {}
    for rt in exc_roots:
        exc_counts[rt] = exc_counts.get(rt, 0) + 1
    reported_roots: set[str] = set()
    for rt in exc_roots:
        if rt in reported_roots:
            continue
        imp_al = aliases.get(rt.lower())
        if imp_al and imp_al != rt and ident_counts.get(rt, 0) <= exc_counts.get(rt, 0):
            reported_roots.add(rt)
            findings.append(
                {
                    "rule": "PY-EXCEPT-ALIAS-TYPO",
                    "file": rel,
                    "target": rt,
                    "message": f"except clause references '{rt}' which differs only by case from imported alias '{imp_al}'",
                }
            )


def audit_repo_hygiene(repo_dir: Path, *, check_public: bool = False) -> dict[str, Any]:
    """Audit a local git repository against opl_repo_hygiene.v1 (native Rust with Python fallback)."""
    bin_path = _resolve_native_code_audit_bin()
    if bin_path:
        argv = [bin_path, "audit-hygiene", "--repo-dir", str(repo_dir)]
        if check_public:
            argv.append("--public")
        try:
            proc = subprocess.run(argv, check=False, capture_output=True, text=True, timeout=30)
            if proc.returncode == 0 and proc.stdout.strip():
                parsed = json.loads(proc.stdout)
                if isinstance(parsed, dict) and parsed.get("schema") == _REPO_HYGIENE_SCHEMA:
                    return parsed
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            pass
    return _python_audit_repo_hygiene(repo_dir, check_public=check_public)


def _python_audit_repo_hygiene(repo_dir: Path, *, check_public: bool = False) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    ls_proc = subprocess.run(
        ["git", "ls-files"],
        cwd=str(repo_dir),
        check=False,
        capture_output=True,
        text=True,
        timeout=15,
    )
    tracked = [s.strip() for s in ls_proc.stdout.splitlines() if s.strip()] if ls_proc.returncode == 0 else []
    tracked_set = set(tracked)

    md_link_re = re.compile(r"\]\(([^)\s]+)(?:\s+[^)]*)?\)")
    secret_re = re.compile(r"(ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|sk-proj-[A-Za-z0-9_-]{30,})")
    empty_nr_ml_re = re.compile(r"""(?m)^\s*norecursedirs\s*=\s*(?:\[\s*\]|""|'')\s*(?:#.*)?$""")

    sibling_wf_names: set[str] = set()
    for rel in tracked:
        if _is_workflow_file_path(rel) and (repo_dir / rel).is_file():
            sibling_wf_names.add(_extract_workflow_top_name((repo_dir / rel).read_text(encoding="utf-8", errors="ignore"), rel))

    top_docs_md_count = 0
    has_docs_readme = "docs/README.md" in tracked_set
    has_py_tests = False
    has_conftest = False
    wf_mentions_pytest = False

    for rel in tracked:
        if rel.startswith("docs/") and rel != "docs/README.md" and "/" not in rel[5:] and rel.endswith(".md"):
            top_docs_md_count += 1
        fp = repo_dir / rel
        if not fp.is_file():
            continue

        if not _is_vendored_path(rel):
            base_name = Path(rel).name
            lower_base = base_name.lower()
            if base_name == "conftest.py":
                has_conftest = True
            if rel.endswith(".py") and (lower_base.startswith("test_") or lower_base.endswith("_test.py")):
                has_py_tests = True
            if _is_test_file_path(rel) and _is_milestone_test_filename(rel):
                findings.append(
                    {
                        "rule": "TEST-MILESTONE-NAMING",
                        "file": rel,
                        "message": "Test filename uses ephemeral milestone/wave/phase/ticket identifier instead of enduring domain contract naming",
                    }
                )
            if rel.endswith(".py") and fp.stat().st_size < 500_000:
                _audit_python_except_alias_typos(rel, fp.read_text(encoding="utf-8", errors="ignore"), findings)

        if _is_workflow_file_path(rel):
            raw_wf = fp.read_text(encoding="utf-8", errors="ignore")
            if "pytest" in raw_wf.lower():
                wf_mentions_pytest = True
            wf_eval = _evaluate_workflow_concurrency_and_triggers(raw_wf)
            if (wf_eval["has_push"] or wf_eval["has_pr"]) and not wf_eval["has_top_concurrency"]:
                findings.append(
                    {
                        "rule": "CI-MISSING-CONCURRENCY",
                        "file": rel,
                        "message": "Push/pull_request workflow lacks top-level concurrency group",
                    }
                )
            if wf_eval["has_push"] and wf_eval["has_pr"] and not wf_eval["push_filtered"]:
                findings.append(
                    {
                        "rule": "CI-DUPLICATE-PUSH-PR",
                        "file": rel,
                        "message": "Unfiltered push alongside pull_request triggers duplicate CI runs on open PR branches",
                    }
                )
            if (wf_eval["push_targets_default"] or wf_eval["has_release"]) and wf_eval["top_uncond_cancel_true"]:
                findings.append(
                    {
                        "rule": "CI-UNPROTECTED-MAIN-CANCEL",
                        "file": rel,
                        "message": "Workflow sets unconditional 'cancel-in-progress: true' on default-branch/release runs; protect main with '${{ github.ref != 'refs/heads/main' }}' or '${{ github.event_name == 'pull_request' }}'",
                    }
                )
            if "dependabot" in Path(rel).name.lower() and _workflow_has_pull_request_target(raw_wf):
                findings.append(
                    {
                        "rule": "CI-DEPENDABOT-PR-TARGET",
                        "file": rel,
                        "message": "Dependabot workflow uses privileged pull_request_target trigger; migrate to unprivileged workflow_run",
                    }
                )
            if sibling_wf_names:
                for ref_name in _extract_workflow_run_references(raw_wf):
                    if ref_name not in sibling_wf_names:
                        findings.append(
                            {
                                "rule": "CI-WORKFLOW-RUN-ORPHAN",
                                "file": rel,
                                "target": ref_name,
                                "message": f"workflow_run references '{ref_name}' which does not match any sibling workflow name",
                            }
                        )

        if rel.endswith(".md"):
            lines_active: list[str] = []
            in_fence = False
            for ln in fp.read_text(encoding="utf-8", errors="ignore").splitlines():
                if ln.lstrip().startswith(("```", "~~~")):
                    in_fence = not in_fence
                    continue
                if not in_fence:
                    lines_active.append(ln)
            for m in md_link_re.finditer("\n".join(lines_active)):
                target_clean = m.group(1).strip("<>")
                if target_clean.startswith("file://"):
                    findings.append(
                        {
                            "rule": "DOC-FILE-URI",
                            "file": rel,
                            "target": target_clean,
                            "message": "Tracked Markdown link uses machine-local file:// URI",
                        }
                    )
                    continue
                if not target_clean or target_clean.startswith(("#", "mailto:", "data:")) or "://" in target_clean:
                    continue
                path_part = target_clean.split("#", 1)[0].split("?", 1)[0]
                if not path_part:
                    continue
                resolved = (repo_dir / path_part.lstrip("/")) if path_part.startswith("/") else (fp.parent / path_part)
                if not resolved.exists():
                    findings.append(
                        {
                            "rule": "DOC-BROKEN-LINK",
                            "file": rel,
                            "target": path_part,
                            "message": "Broken relative Markdown link in tracked documentation",
                        }
                    )

        if rel in {"package.json", "opl-package.json"} and fp.stat().st_size < 2_000_000:
            try:
                doc = json.loads(fp.read_text(encoding="utf-8"))
            except ValueError as exc:
                findings.append(
                    {
                        "rule": "MANIFEST-INVALID-JSON",
                        "file": rel,
                        "message": f"Invalid JSON manifest: {exc}",
                    }
                )
            else:
                if rel == "opl-package.json" and isinstance(doc, dict):
                    _audit_opl_package_manifest(repo_dir, doc, findings)

        if check_public and not _is_test_file_path(rel) and fp.stat().st_size < 1_000_000:
            if secret_re.search(fp.read_text(encoding="utf-8", errors="ignore")):
                findings.append(
                    {
                        "rule": "SEC-PUBLIC-TOKEN",
                        "file": rel,
                        "message": "Potential credential token pattern detected in public tracked file",
                    }
                )

    if top_docs_md_count >= 3 and not has_docs_readme:
        findings.append(
            {
                "rule": "DOC-MISSING-INDEX",
                "file": "docs/README.md",
                "message": f"docs/ has {top_docs_md_count} top-level Markdown files without docs/README.md lifecycle index",
            }
        )

    if "pyproject.toml" in tracked_set and has_py_tests and (repo_dir / "pyproject.toml").is_file():
        pp_raw = (repo_dir / "pyproject.toml").read_text(encoding="utf-8", errors="ignore")
        if "pytest" in pp_raw.lower() or has_conftest or wf_mentions_pytest:
            has_nr = any(
                cfg_name in tracked_set
                and (repo_dir / cfg_name).is_file()
                and "norecursedirs" in (ct := (repo_dir / cfg_name).read_text(encoding="utf-8", errors="ignore"))
                and not empty_nr_ml_re.search(ct)
                for cfg_name in ("pyproject.toml", "pytest.ini", "setup.cfg", "tox.ini")
            )
            if not has_nr:
                findings.append(
                    {
                        "rule": "TEST-PYTEST-NORECURSEDIRS",
                        "file": "pyproject.toml",
                        "message": "Pytest repository lacks non-empty [tool.pytest.ini_options] norecursedirs guard against shadow/worktree traversal",
                    }
                )

    return {
        "schema": _REPO_HYGIENE_SCHEMA,
        "ok": len(findings) == 0,
        "tracked_files": len(tracked),
        "findings_count": len(findings),
        "findings": findings,
    }


def _is_ignorable_added_line(text: str) -> bool:
    stripped = text.strip()
    if not stripped or stripped.startswith(("#", "//", "/*", "*", '"""', "'''")):
        return True
    if "re.compile(" in stripped or stripped.startswith(('r"', "r'", 'rf"', "rf'")):
        return True
    return False


def _parse_unified_diff(diff_text: str) -> list[dict[str, Any]]:
    files: list[dict[str, Any]] = []
    current_file: dict[str, Any] | None = None
    current_hunk: list[tuple[int, str]] | None = None
    new_line_no = 0

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("diff --git "):
            parts = raw_line.split()
            b_path = parts[-1][2:] if len(parts) >= 4 and parts[-1].startswith("b/") else parts[-1]
            current_file = {"path": b_path, "deleted": False, "hunks": []}
            files.append(current_file)
            current_hunk = None
            continue
        if raw_line.startswith("+++ "):
            target = raw_line[4:].strip()
            if target == "/dev/null":
                if current_file is not None:
                    current_file["deleted"] = True
            else:
                clean_path = target[2:] if target.startswith("b/") else target
                if current_file is None:
                    current_file = {"path": clean_path, "deleted": False, "hunks": []}
                    files.append(current_file)
                else:
                    current_file["path"] = clean_path
            continue
        if raw_line.startswith("--- "):
            continue
        hunk_match = _DIFF_HUNK_HEADER_RE.match(raw_line)
        if hunk_match:
            if current_file is None:
                current_file = {"path": "<unknown>", "deleted": False, "hunks": []}
                files.append(current_file)
            new_line_no = int(hunk_match.group(1))
            current_hunk = []
            current_file["hunks"].append(current_hunk)
            continue
        if current_hunk is None:
            continue
        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            current_hunk.append((new_line_no, raw_line[1:]))
            new_line_no += 1
        elif raw_line.startswith("-") and not raw_line.startswith("---"):
            continue
        elif not raw_line.startswith("\\"):
            new_line_no += 1

    return [f for f in files if not f.get("deleted") and f.get("path") != "/dev/null"]


def _resolve_native_code_audit_bin() -> str | None:
    if os.environ.get("REPO_STEWARD_DISABLE_NATIVE", "").strip().lower() in {"1", "true", "yes"}:
        return None
    repo_root = Path(__file__).resolve().parents[1]
    candidates: list[Path] = []
    env_bin = os.environ.get("OPL_CODE_AUDIT_BIN", "").strip()
    if env_bin:
        candidates.append(Path(env_bin).expanduser())
    candidates.append(repo_root / "native" / "opl-code-audit" / "target" / "release" / "opl-code-audit")
    candidates.append(Path.home() / ".local" / "bin" / "opl-code-audit")
    which_bin = shutil.which("opl-code-audit")
    if which_bin:
        candidates.append(Path(which_bin))
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return None


def _native_audit_code_review_diff(diff_text: str) -> dict[str, Any] | None:
    bin_path = _resolve_native_code_audit_bin()
    if not bin_path:
        return None
    try:
        proc = subprocess.run(
            [bin_path, "audit-diff", "--diff-file", "-"],
            input=diff_text,
            check=False,
            capture_output=True,
            text=True,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None
    if isinstance(parsed, dict) and parsed.get("schema") == REVIEW_CHECKS_SCHEMA:
        return parsed
    return None


def audit_code_review_diff(diff_text: str) -> dict[str, Any]:
    """Audit a unified diff against SM-R1..SM-R4 and SE-R1..SE-R5 engineering invariants."""
    native_report = _native_audit_code_review_diff(diff_text)
    if native_report is not None:
        return native_report
    return _python_audit_code_review_diff(diff_text)


def _python_audit_code_review_diff(diff_text: str) -> dict[str, Any]:
    parsed_files = _parse_unified_diff(diff_text)
    findings: list[dict[str, Any]] = []
    files_changed: list[str] = []
    test_files_changed: list[str] = []
    stateful_files_changed: list[str] = []
    test_added_chunks: list[str] = []

    def add_finding(rule_id: str, severity: str, path: str, line_no: int, snippet: str, rationale: str) -> None:
        findings.append(
            {
                "rule_id": rule_id,
                "severity": severity,
                "file": path,
                "line": line_no,
                "snippet": snippet.strip()[:200],
                "rationale": rationale,
            }
        )

    for fentry in parsed_files:
        path = str(fentry["path"])
        files_changed.append(path)
        suffix = Path(path).suffix.lower()
        is_test = _is_test_file_path(path)
        if is_test:
            if not _is_vendored_path(path) and _is_milestone_test_filename(path):
                first_ln = fentry["hunks"][0][0][0] if (fentry["hunks"] and fentry["hunks"][0]) else 1
                add_finding(
                    "TEST-R2",
                    "warning",
                    path,
                    first_ln,
                    path,
                    "Test filename uses an ephemeral milestone/wave/phase/ticket identifier instead of enduring domain contract naming (TEST-R2).",
                )
            test_files_changed.append(path)
            for hunk in fentry["hunks"]:
                for _ln, txt in hunk:
                    test_added_chunks.append(txt)
            continue

        if path == "pyproject.toml" or path.endswith("/pyproject.toml"):
            added_pytest_header: tuple[int, str] | None = None
            mentions_norecurse = False
            flagged_empty = False
            for hunk in fentry["hunks"]:
                for ln, txt in hunk:
                    st = txt.strip()
                    if not st or st.startswith("#"):
                        continue
                    if "norecursedirs" in st:
                        mentions_norecurse = True
                        if _EMPTY_NORECURSE_RE.match(txt):
                            flagged_empty = True
                            add_finding(
                                "TEST-R1",
                                "error",
                                path,
                                ln,
                                txt,
                                "Pytest norecursedirs cannot be empty; exclude shadow/worktree directories (.local, .worktrees, repos, .venv*) (TEST-R1).",
                            )
                    if st.startswith("[tool.pytest.ini_options]") and added_pytest_header is None:
                        added_pytest_header = (ln, txt)
            if not flagged_empty and not mentions_norecurse and added_pytest_header is not None:
                add_finding(
                    "TEST-R1",
                    "warning",
                    path,
                    added_pytest_header[0],
                    added_pytest_header[1],
                    "New [tool.pytest.ini_options] section lacks norecursedirs guard against shadow/worktree test traversal (TEST-R1).",
                )
            continue

        if _is_workflow_file_path(path):
            added_wf_lines = [(ln, txt) for hunk in fentry["hunks"] for ln, txt in hunk]
            raw_added = "\n".join(txt for _ln, txt in added_wf_lines)
            wf_eval = _evaluate_workflow_concurrency_and_triggers(raw_added)
            pr_only_ctx = (
                wf_eval["has_pr"]
                and not wf_eval["has_push"]
                and not wf_eval["has_release"]
                and "push" not in raw_added
            )
            is_dependabot_wf = "dependabot" in path.lower()
            for ln, txt in added_wf_lines:
                clean = _strip_yaml_comment_inline(txt).rstrip()
                if re.match(r"^\s*cancel-in-progress\s*:\s*true\s*$", clean, re.IGNORECASE) and not pr_only_ctx:
                    add_finding(
                        "CI-R1",
                        "error",
                        path,
                        ln,
                        txt,
                        "Workflow sets unconditional 'cancel-in-progress: true'; protect default-branch runs via '${{ github.ref != 'refs/heads/main' }}' or '${{ github.event_name == 'pull_request' }}' (CI-R1).",
                    )
                if is_dependabot_wf and re.search(r"\bpull_request_target\b", clean):
                    add_finding(
                        "CI-R1",
                        "error",
                        path,
                        ln,
                        txt,
                        "Dependabot workflow introduces privileged pull_request_target trigger; migrate to unprivileged workflow_run (CI-R1).",
                    )
            on_hit = next(
                (
                    (ln, txt)
                    for ln, txt in added_wf_lines
                    if re.match(r"^(?:'on'|\"on\"|on)\s*:", _strip_yaml_comment_inline(txt).rstrip())
                ),
                None,
            )
            if on_hit is not None:
                if (
                    (wf_eval["has_push"] or wf_eval["has_pr"])
                    and not wf_eval["has_top_concurrency"]
                    and "concurrency:" not in raw_added
                ):
                    add_finding(
                        "CI-R1",
                        "warning",
                        path,
                        on_hit[0],
                        on_hit[1],
                        "Push/pull_request workflow lacks a top-level concurrency group (CI-R1).",
                    )
                if wf_eval["has_push"] and wf_eval["has_pr"] and not wf_eval["push_filtered"]:
                    add_finding(
                        "CI-R1",
                        "warning",
                        path,
                        on_hit[0],
                        on_hit[1],
                        "Unfiltered push alongside pull_request triggers duplicate CI runs on open PR branches (CI-R1).",
                    )
            continue

        if suffix not in _CODE_FILE_SUFFIXES:
            continue

        file_is_stateful = False
        bool_flags_seen: dict[str, tuple[int, str]] = {}
        has_explicit_state_decl = False

        for hunk in fentry["hunks"]:
            active_lines = [(ln, txt) for ln, txt in hunk if not _is_ignorable_added_line(txt)]
            if not active_lines:
                continue
            hunk_joined = "\n".join(txt for _ln, txt in active_lines)
            if _STATEFUL_CODE_SIGNAL_RE.search(hunk_joined):
                file_is_stateful = True
            if _EXPLICIT_STATE_DECL_RE.search(hunk_joined):
                has_explicit_state_decl = True

            has_epoch_guard = bool(_EPOCH_RESET_GUARD_RE.search(hunk_joined))
            for idx, (ln, txt) in enumerate(active_lines):
                for m_flag in _BOOL_LIFECYCLE_FLAG_RE.finditer(txt):
                    bool_flags_seen.setdefault(m_flag.group(1), (ln, txt))

                # SM-R1a: Terminal-to-active state regression without explicit epoch/new-run guard
                if _TERMINAL_MAP_REGRESSION_RE.search(txt) and not has_epoch_guard:
                    file_is_stateful = True
                    add_finding(
                        "SM-R1",
                        "error",
                        path,
                        ln,
                        txt,
                        "Terminal state maps back to an active state without an explicit epoch/new-run guard; terminal states must remain monotonically sealed.",
                    )
                elif (
                    _TERMINAL_BRANCH_GUARD_RE.search(txt)
                    and not _NEGATED_GUARD_RE.search(txt)
                    and not has_epoch_guard
                ):
                    window = [txt] + [active_lines[j][1] for j in range(idx + 1, min(idx + 3, len(active_lines)))]
                    for offset, cand in enumerate(window):
                        if _ACTIVE_STATE_ASSIGN_RE.search(cand):
                            file_is_stateful = True
                            hit_ln = active_lines[idx + offset][0]
                            add_finding(
                                "SM-R1",
                                "error",
                                path,
                                hit_ln,
                                cand,
                                "Branch on terminal state reassigns an active non-terminal state without an explicit epoch/new-run reset.",
                            )
                            break

            # SM-R2a: In-place truncating write to state/config file without atomic temp+fsync+replace
            if not _ATOMIC_WRITE_GUARD_RE.search(hunk_joined):
                for ln, txt in active_lines:
                    if _DIRECT_TRUNC_WRITE_RE.search(txt) and (
                        _STATE_TARGET_HINT_RE.search(txt) or _STATE_TARGET_HINT_RE.search(path)
                    ):
                        file_is_stateful = True
                        add_finding(
                            "SM-R2",
                            "error",
                            path,
                            ln,
                            txt,
                            "Direct truncating write on state/config target without sibling temp file + fsync + atomic replace.",
                        )
                        break

            # SM-R2b: Read-modify-write across async/subprocess/network boundary without lock or CAS
            read_idx = next((i for i, (_ln, t) in enumerate(active_lines) if _STATE_READ_RE.search(t)), None)
            if read_idx is not None and not _CONCURRENCY_GUARD_RE.search(hunk_joined):
                suspend_idx = next(
                    (i for i in range(read_idx, len(active_lines)) if _ASYNC_SUSPEND_RE.search(active_lines[i][1])),
                    None,
                )
                if suspend_idx is not None:
                    write_idx = next(
                        (
                            i
                            for i in range(suspend_idx, len(active_lines))
                            if _STATE_WRITE_ANY_RE.search(active_lines[i][1])
                        ),
                        None,
                    )
                    if write_idx is not None:
                        file_is_stateful = True
                        w_ln, w_txt = active_lines[write_idx]
                        add_finding(
                            "SM-R2",
                            "warning",
                            path,
                            w_ln,
                            w_txt,
                            "Read-modify-write spans an async/external boundary without an exclusive lock, transaction, or version/identity CAS check.",
                        )

            # SM-R3a: Advancing watermark/cursor/ack or deleting staged source before durable write & verification
            reap_or_wm_idx = next(
                (
                    i
                    for i, (_ln, t) in enumerate(active_lines)
                    if _WATERMARK_OR_REAP_RE.search(t) and not _TEMP_CLEANUP_HINT_RE.search(t)
                ),
                None,
            )
            if reap_or_wm_idx is not None:
                later_sink_idx = next(
                    (
                        i
                        for i in range(reap_or_wm_idx + 1, len(active_lines))
                        if _DURABLE_SINK_WRITE_RE.search(active_lines[i][1])
                    ),
                    None,
                )
                prior_sink = any(
                    _DURABLE_SINK_WRITE_RE.search(active_lines[i][1]) or _READBACK_VERIFY_HINT_RE.search(active_lines[i][1])
                    for i in range(0, reap_or_wm_idx)
                )
                if later_sink_idx is not None and not prior_sink:
                    file_is_stateful = True
                    r_ln, r_txt = active_lines[reap_or_wm_idx]
                    add_finding(
                        "SM-R3",
                        "error",
                        path,
                        r_ln,
                        r_txt,
                        "Cursor/watermark advance, remote ack, or staged source deletion occurs before durable target persistence and readback verification.",
                    )

            # SM-R3b: Exception/catch handler masking partial dual-sink write as terminal success
            for idx, (ln, txt) in enumerate(active_lines):
                if _EXCEPT_OR_CATCH_RE.search(txt):
                    for j in range(idx + 1, min(idx + 5, len(active_lines))):
                        cand_ln, cand_txt = active_lines[j]
                        if _TERMINAL_SUCCESS_ASSIGN_RE.search(cand_txt) and "partial_" not in hunk_joined:
                            file_is_stateful = True
                            add_finding(
                                "SM-R3",
                                "error",
                                path,
                                cand_ln,
                                cand_txt,
                                "Error handler marks operation as terminal completed/succeeded instead of recording a re-entrant partial_* or failed state.",
                            )
                            break

            # SE-R1: Subprocess / HTTP call without explicit timeout or Swift waitUntilExit without pipe drain/timeout
            for idx, (ln, txt) in enumerate(active_lines):
                if _SE_SUBPROCESS_OR_HTTP_CALL_RE.search(txt):
                    call_window = "\n".join(active_lines[k][1] for k in range(idx, min(idx + 6, len(active_lines))))
                    if "timeout" not in call_window:
                        add_finding(
                            "SE-R1",
                            "warning",
                            path,
                            ln,
                            txt,
                            "Subprocess or HTTP request lacks an explicit timeout deadline (SE-R1).",
                        )
                if suffix == ".swift" and _SE_SWIFT_WAIT_UNTIL_EXIT_RE.search(txt):
                    if not _SE_PIPE_DRAIN_HINT_RE.search(hunk_joined):
                        add_finding(
                            "SE-R1",
                            "warning",
                            path,
                            ln,
                            txt,
                            "Swift Process.waitUntilExit() called without concurrent pipe draining or timeout guard (SE-R1).",
                        )
            if (
                suffix == ".swift"
                and "AF_UNIX" in hunk_joined
                and "listen(" in hunk_joined
                and "SO_NOSIGPIPE" not in hunk_joined
            ):
                hit = next(((ln, txt) for ln, txt in active_lines if "listen(" in txt or "AF_UNIX" in txt), None)
                if hit is not None:
                    add_finding(
                        "SE-R1",
                        "warning",
                        path,
                        hit[0],
                        hit[1],
                        "Swift AF_UNIX listening socket lacks SO_NOSIGPIPE guard against EPIPE/SIGPIPE process termination (SE-R1).",
                    )

            # SE-R2: Event-loop or @MainActor synchronous blocking calls
            if suffix in {".js", ".mjs", ".cjs", ".ts", ".tsx"} and not _SE_CLI_SCRIPT_PATH_RE.search(path):
                for ln, txt in active_lines:
                    if _SE_NODE_SYNC_EXEC_RE.search(txt) and "flushPendingLogsSync" not in hunk_joined:
                        add_finding(
                            "SE-R2",
                            "warning",
                            path,
                            ln,
                            txt,
                            "Synchronous child_process or appendFileSync blocks the Node.js event loop on runtime hot paths (SE-R2).",
                        )
            if suffix == ".swift" and "@MainActor" in hunk_joined:
                for ln, txt in active_lines:
                    if _SE_SWIFT_WAIT_UNTIL_EXIT_RE.search(txt):
                        add_finding(
                            "SE-R2",
                            "error",
                            path,
                            ln,
                            txt,
                            "Synchronous Process.waitUntilExit() inside @MainActor freezes the macOS UI runloop (SE-R2).",
                        )

            # SE-R3: SQLite WAL + synchronous=FULL, missing busy_timeout, or slow external I/O inside BEGIN IMMEDIATE
            for idx, (ln, txt) in enumerate(active_lines):
                if _SE_SQLITE_WAL_FULL_SYNC_RE.search(txt) and "WAL" in hunk_joined.upper():
                    add_finding(
                        "SE-R3",
                        "warning",
                        path,
                        ln,
                        txt,
                        "SQLite WAL mode paired with synchronous=FULL causes excessive fsync churn; prefer synchronous=NORMAL (SE-R3).",
                    )
                if _SE_SQLITE_OPEN_RE.search(txt):
                    if "busy_timeout" not in hunk_joined and "timeout" not in hunk_joined:
                        add_finding(
                            "SE-R3",
                            "warning",
                            path,
                            ln,
                            txt,
                            "SQLite connection opened without busy_timeout / connect timeout configuration (SE-R3).",
                        )
                if _SE_BEGIN_IMMEDIATE_RE.search(txt):
                    lock_window = "\n".join(active_lines[k][1] for k in range(idx + 1, min(idx + 10, len(active_lines))))
                    if _SE_SLOW_EXTERNAL_IO_RE.search(lock_window) and "COMMIT" not in lock_window.split("subprocess")[0]:
                        add_finding(
                            "SE-R3",
                            "error",
                            path,
                            ln,
                            txt,
                            "Slow subprocess or network I/O executed while holding a SQLite BEGIN IMMEDIATE write lock (SE-R3).",
                        )

            # SE-R4: Unprotected setInterval async polling or exponential backoff without jitter
            for idx, (ln, txt) in enumerate(active_lines):
                if _SE_POLL_INTERVAL_RE.search(txt) and ("async" in txt or "fetch(" in hunk_joined):
                    if "try" not in hunk_joined and ".catch" not in hunk_joined and "finally" not in hunk_joined:
                        add_finding(
                            "SE-R4",
                            "warning",
                            path,
                            ln,
                            txt,
                            "Periodic async setInterval poll lacks try/catch/finally error boundary (SE-R4).",
                        )
                if _SE_BACKOFF_POW_RE.search(txt) and not _SE_JITTER_HINT_RE.search(hunk_joined):
                    add_finding(
                        "SE-R4",
                        "warning",
                        path,
                        ln,
                        txt,
                        "Exponential retry/reconnect backoff lacks random jitter to prevent thundering herds (SE-R4).",
                    )

            # SE-R5: Unbounded in-memory deduplication Set without capacity cap or eviction
            for ln, txt in active_lines:
                if _SE_UNBOUNDED_DEDUP_DECL_RE.search(txt) and not _SE_BOUND_HINT_RE.search(hunk_joined):
                    add_finding(
                        "SE-R5",
                        "warning",
                        path,
                        ln,
                        txt,
                        "In-memory deduplication set declared without a capacity bound or eviction policy (SE-R5).",
                    )

        if len(bool_flags_seen) >= 3 and not has_explicit_state_decl:
            file_is_stateful = True
            first_flag = next(iter(bool_flags_seen.values()))
            flag_list = ", ".join(sorted(bool_flags_seen)[:5])
            add_finding(
                "SM-R1",
                "warning",
                path,
                first_flag[0],
                first_flag[1],
                f"Multiple boolean lifecycle flags ({flag_list}) introduced without a single explicit state field/enum.",
            )

        if file_is_stateful:
            stateful_files_changed.append(path)

    joined_tests = "\n".join(test_added_chunks)
    adversarial_signals = {
        "concurrency_or_cas": bool(_ADVERSARIAL_CONCURRENCY_TEST_RE.search(joined_tests)),
        "interrupted_resume_or_lease": bool(_ADVERSARIAL_RESUME_TEST_RE.search(joined_tests)),
        "post_terminal_late_event": bool(_ADVERSARIAL_TERMINAL_TEST_RE.search(joined_tests)),
    }

    if stateful_files_changed and not test_files_changed:
        add_finding(
            "SM-R4",
            "warning",
            stateful_files_changed[0],
            1,
            stateful_files_changed[0],
            "Stateful lifecycle or concurrent persistence code changed without accompanying adversarial regression tests (concurrent contention/CAS, interrupted resume/lease, and post-terminal late events).",
        )

    by_rule: dict[str, int] = {
        "SM-R1": 0,
        "SM-R2": 0,
        "SM-R3": 0,
        "SM-R4": 0,
        "SE-R1": 0,
        "SE-R2": 0,
        "SE-R3": 0,
        "SE-R4": 0,
        "SE-R5": 0,
        "TEST-R1": 0,
        "TEST-R2": 0,
        "CI-R1": 0,
    }
    for item in findings:
        rid = str(item["rule_id"])
        by_rule[rid] = by_rule.get(rid, 0) + 1

    return {
        "schema": REVIEW_CHECKS_SCHEMA,
        "observed_at": utc_now(),
        "ok": len(findings) == 0,
        "summary": {
            "files_changed": len(files_changed),
            "stateful_files_changed": stateful_files_changed,
            "test_files_changed": test_files_changed,
            "findings_count": len(findings),
            "by_rule": by_rule,
            "adversarial_test_signals": adversarial_signals,
            "requires_manual_state_audit": bool(stateful_files_changed or findings),
        },
        "findings": findings,
    }


def fetch_pr_context(repo: str, number: int, out_dir: Path, diff_max_bytes: int) -> dict[str, Any]:
    obj_dir = out_dir / "objects" / slugify_repo(repo) / f"pr-{number}"
    obj_dir.mkdir(parents=True, exist_ok=True)
    meta = call_with_transient_retry(lambda: run_json(["gh", "api", f"repos/{repo}/pulls/{number}"]))
    comments = paginated(f"repos/{repo}/issues/{number}/comments?per_page=100")
    reviews = paginated(f"repos/{repo}/pulls/{number}/reviews?per_page=100")
    review_comments = paginated(f"repos/{repo}/pulls/{number}/comments?per_page=100")
    diff_text, truncated = call_with_transient_retry(
        lambda: run_text(["gh", "pr", "diff", str(number), "-R", repo], max_bytes=diff_max_bytes)
    )
    if truncated:
        diff_text = f"{diff_text}\n\n[TRUNCATED at {diff_max_bytes} bytes by repo-steward]\n"

    write_json(meta, str(obj_dir / "meta.json"))
    write_json(comments, str(obj_dir / "comments.json"))
    write_json(reviews, str(obj_dir / "reviews.json"))
    write_json(review_comments, str(obj_dir / "review-comments.json"))
    _write_text_atomic(obj_dir / "diff.patch", diff_text)
    review_checks = audit_code_review_diff(diff_text)
    write_json(review_checks, str(obj_dir / "review-checks.json"))
    return {
        "kind": "pr",
        "repo": repo,
        "number": number,
        "dir": str(obj_dir),
        "diff_truncated": truncated,
        "review_findings": review_checks["summary"]["findings_count"],
    }


def fetch_issue_context(repo: str, number: int, out_dir: Path) -> dict[str, Any]:
    obj_dir = out_dir / "objects" / slugify_repo(repo) / f"issue-{number}"
    obj_dir.mkdir(parents=True, exist_ok=True)
    meta = call_with_transient_retry(lambda: run_json(["gh", "api", f"repos/{repo}/issues/{number}"]))
    comments = paginated(f"repos/{repo}/issues/{number}/comments?per_page=100")
    write_json(meta, str(obj_dir / "meta.json"))
    write_json(comments, str(obj_dir / "comments.json"))
    return {"kind": "issue", "repo": repo, "number": number, "dir": str(obj_dir)}


def parse_date_prefix(name: str) -> date | None:
    match = DATE_PREFIX_RE.match(name)
    if not match:
        return None
    try:
        return datetime.strptime(match.group(1), "%Y%m%d").date()
    except ValueError:
        return None


def dir_size_bytes(path: Path) -> int:
    total = 0
    for root, _dirs, files in os.walk(path):
        for fn in files:
            try:
                total += (Path(root) / fn).lstat().st_size
            except OSError:
                pass
    return total


def collision_safe_dest(trash_dir: Path, name: str) -> Path:
    dest = trash_dir / name
    if not dest.exists():
        return dest
    idx = 1
    while True:
        candidate = trash_dir / f"{name}-{idx}"
        if not candidate.exists():
            return candidate
        idx += 1


def cleanup_audits(
    audits_dir: Path,
    trash_dir: Path,
    *,
    retention_days: int = DEFAULT_RETENTION_DAYS,
    today: date | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Recoverably move all YYYYMMDD-prefixed subdirectories strictly older than retention_days."""
    if isinstance(retention_days, bool) or retention_days < 0:
        raise ValueError("retention_days must be >= 0")
    ref_day = today or date.today()
    cutoff = ref_day - timedelta(days=retention_days)
    moved: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    bytes_reclaimed = 0

    if not audits_dir.is_dir():
        return {
            "audits_dir": str(audits_dir),
            "trash_dir": str(trash_dir),
            "cutoff_date": cutoff.isoformat(),
            "dry_run": dry_run,
            "moved": moved,
            "skipped": skipped,
            "bytes_reclaimed": 0,
        }

    if not dry_run:
        trash_dir.mkdir(parents=True, exist_ok=True)

    for entry in sorted(audits_dir.iterdir(), key=lambda p: p.name):
        if not entry.is_dir():
            continue
        entry_date = parse_date_prefix(entry.name)
        if entry_date is None:
            skipped.append({"name": entry.name, "reason": "no_yyyymmdd_prefix"})
            continue
        if entry_date >= cutoff:
            skipped.append({"name": entry.name, "reason": "within_retention", "date": entry_date.isoformat()})
            continue

        sz = dir_size_bytes(entry)
        dest = collision_safe_dest(trash_dir, entry.name)
        if not dry_run:
            shutil.move(str(entry), str(dest))
        bytes_reclaimed += sz
        moved.append({"source": str(entry), "destination": str(dest), "bytes": sz, "date": entry_date.isoformat()})

    return {
        "audits_dir": str(audits_dir),
        "trash_dir": str(trash_dir),
        "cutoff_date": cutoff.isoformat(),
        "dry_run": dry_run,
        "moved": moved,
        "skipped": skipped,
        "bytes_reclaimed": bytes_reclaimed,
    }


def split_markdown_sections(text: str) -> tuple[str, list[str]]:
    """Split a memory markdown file into an optional rolling preamble and top-level `# ` sections."""
    lines = text.splitlines(keepends=True)
    heading_indices = [i for i, line in enumerate(lines) if line.startswith("# ")]
    if not heading_indices:
        return text, []

    first_heading = lines[heading_indices[0]].lower()
    if "compact memory" in first_heading and len(heading_indices) >= 2:
        start_idx = heading_indices[1]
        preamble = "".join(lines[:start_idx])
        section_starts = heading_indices[1:]
    else:
        start_idx = heading_indices[0]
        preamble = "".join(lines[:start_idx])
        section_starts = heading_indices

    sections: list[str] = []
    for idx, pos in enumerate(section_starts):
        end = section_starts[idx + 1] if idx + 1 < len(section_starts) else len(lines)
        sections.append("".join(lines[pos:end]))
    return preamble, sections


@contextmanager
def patrol_state_lock(state_dir: Path):
    """Serialize concurrent patrol memory/lesson/receipt mutations via flock."""
    state_dir.mkdir(parents=True, exist_ok=True)
    lock_path = state_dir / ".patrol-state.lock"
    with lock_path.open("a+b") as lock_handle:
        fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
        try:
            yield lock_path
        finally:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)


def rotate_memory_file(
    memory_path: Path,
    history_dir: Path,
    *,
    max_bytes: int = DEFAULT_MEMORY_MAX_BYTES,
    keep_sections: int = DEFAULT_MEMORY_KEEP_SECTIONS,
    today: date | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Archive older top-level markdown sections when memory.md exceeds max_bytes."""
    if not memory_path.parent.exists() and dry_run:
        return {"rotated": False, "reason": "missing", "memory_path": str(memory_path), "bytes_before": 0}

    with patrol_state_lock(memory_path.parent):
        if not memory_path.is_file():
            return {"rotated": False, "reason": "missing", "memory_path": str(memory_path), "bytes_before": 0}

        raw = memory_path.read_text(encoding="utf-8")
        bytes_before = len(raw.encode("utf-8"))
        if bytes_before <= max_bytes:
            return {"rotated": False, "reason": "under_budget", "memory_path": str(memory_path), "bytes_before": bytes_before}

        _preamble, sections = split_markdown_sections(raw)
        keep = max(1, keep_sections)
        if len(sections) <= keep:
            return {
                "rotated": False,
                "reason": "too_few_sections",
                "memory_path": str(memory_path),
                "bytes_before": bytes_before,
                "sections_total": len(sections),
            }

        older = sections[:-keep]
        newer = sections[-keep:]
        ref_day = (today or date.today()).isoformat()
        archive_path = history_dir / f"memory-archive-through-{ref_day}.md"
        if archive_path.exists():
            idx = 1
            while (history_dir / f"memory-archive-through-{ref_day}-{idx}.md").exists():
                idx += 1
            archive_path = history_dir / f"memory-archive-through-{ref_day}-{idx}.md"

        header = (
            "# repo-steward Compact Memory (Rolling)\n\n"
            f"Older patrol records through {ref_day} are archived at `{archive_path}`. "
            f"Keep this file compact (<= {max_bytes} bytes, rolling recent {keep} sections).\n\n"
        )
        new_memory = header + "".join(newer)
        archive_body = "".join(older)

        if not dry_run:
            history_dir.mkdir(parents=True, exist_ok=True)
            _write_text_atomic(archive_path, archive_body)
            _write_text_atomic(memory_path, new_memory)

        return {
            "rotated": True,
            "dry_run": dry_run,
            "memory_path": str(memory_path),
            "archive_path": str(archive_path),
            "archived_sections": len(older),
            "kept_sections": len(newer),
            "bytes_before": bytes_before,
            "bytes_after": len(new_memory.encode("utf-8")),
        }


def _write_text_atomic(path: Path, payload: str) -> None:
    """Replace a UTF-8 text file only after its complete sibling temp file is durable."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            delete=False,
        ) as handle:
            temp_path = Path(handle.name)
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, path)
    except BaseException:
        if temp_path is not None:
            try:
                temp_path.unlink()
            except FileNotFoundError:
                pass
        raise


def write_json(value: Any, output: str) -> None:
    payload = f"{json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True)}\n"
    if output == "-":
        sys.stdout.write(payload)
        return
    path = Path(output).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    _write_text_atomic(path, payload)


def require_arg(val: str | None, name: str) -> str:
    if not val:
        raise ValueError(f"Missing required setting/flag: {name}")
    return val


def run_doctor(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    gh_bin = shutil.which("gh")
    owner = args.owner or cfg.get("owner")
    expected_login = args.expected_login or cfg.get("expected_login") or owner
    actions_probe = args.actions_probe_repo if args.actions_probe_repo is not None else cfg.get("actions_probe_repo")

    auth = (
        auth_probe(expected_login, actions_probe, attempts=1)
        if gh_bin and expected_login
        else {"valid": False, "reason": "missing_gh_or_expected_login"}
    )

    workspace_checks = [
        {"path": str(Path(p).expanduser()), "exists": Path(p).expanduser().is_dir()}
        for p in (cfg.get("workspace_roots") or [])
    ]
    state_dir = args.state_dir or cfg.get("state_dir")
    state_info = None
    if state_dir:
        sd = Path(state_dir).expanduser()
        state_info = {"path": str(sd), "exists": sd.is_dir(), "parent_writable": os.access(sd if sd.exists() else sd.parent, os.W_OK)}

    supervisor_checks = {}
    for key in ("codex_supervisor_ctl", "codex_supervisor_daemon"):
        val = cfg.get(key)
        if val:
            p = Path(val).expanduser()
            supervisor_checks[key] = {"path": str(p), "exists": p.is_file()}

    ok = (
        bool(gh_bin)
        and bool(auth.get("valid"))
        and all(w["exists"] for w in workspace_checks)
        and all(v["exists"] for v in supervisor_checks.values())
    )
    report = {
        "ok": ok,
        "config_path": cfg.get("_config_path"),
        "gh_bin": gh_bin,
        "auth": auth,
        "workspace_roots": workspace_checks,
        "state_dir": state_info,
        "codex_supervisor": supervisor_checks,
    }
    write_json(report, "-")
    return 0 if ok else 2


def build_parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(description=__doc__)
    sub = root.add_subparsers(dest="command", required=True)

    def add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--config", help="Path to JSON configuration file")

    p_doc = sub.add_parser("doctor", help="verify gh auth, workspace roots, state dir, and supervisor paths")
    add_common(p_doc)
    p_doc.add_argument("--owner")
    p_doc.add_argument("--expected-login")
    p_doc.add_argument("--actions-probe-repo")
    p_doc.add_argument("--state-dir")

    p_auth = sub.add_parser("auth", help="run bounded GitHub identity and scope probe")
    add_common(p_auth)
    p_auth.add_argument("--expected-login")
    p_auth.add_argument("--actions-probe-repo")
    p_auth.add_argument("--attempts", type=int, default=3, choices=(1, 2, 3))
    p_auth.add_argument("--output", default="-")

    p_snap = sub.add_parser("snapshot", help="collect parallel read-only multi-repo snapshot")
    add_common(p_snap)
    p_snap.add_argument("--owner")
    p_snap.add_argument("--expected-login")
    p_snap.add_argument("--actions-probe-repo")
    p_snap.add_argument("--repo", action="append", default=[])
    p_snap.add_argument("--run-limit", type=int, default=20)
    p_snap.add_argument("--auth-attempts", type=int, default=3, choices=(1, 2, 3))
    p_snap.add_argument("--workers", type=int)
    p_snap.add_argument("--output", default="-")
    p_snap.add_argument(
        "--triage-only",
        action="store_true",
        help="Print compact triage summary to stdout in memory without writing any file",
    )

    p_fetch = sub.add_parser("fetch-context", help="save PR/Issue metadata, comments, reviews, and bounded diff")
    add_common(p_fetch)
    p_fetch.add_argument("--repo")
    p_fetch.add_argument("--pr", type=int)
    p_fetch.add_argument("--issue", type=int)
    p_fetch.add_argument("--from-snapshot")
    p_fetch.add_argument("--out-dir", required=True)
    p_fetch.add_argument("--diff-max-bytes", type=int, default=DEFAULT_DIFF_MAX_BYTES)
    p_fetch.add_argument("--workers", type=int)

    p_cmp = sub.add_parser("compare", help="compare two normalized snapshots")
    add_common(p_cmp)
    p_cmp.add_argument("--before", required=True)
    p_cmp.add_argument("--after", required=True)
    p_cmp.add_argument("--output", default="-")

    p_vc = sub.add_parser("verify-closeout", help="take two spaced snapshots and assert stability")
    add_common(p_vc)
    p_vc.add_argument("--owner")
    p_vc.add_argument("--expected-login")
    p_vc.add_argument("--actions-probe-repo")
    p_vc.add_argument("--repo", action="append", default=[])
    p_vc.add_argument("--run-limit", type=int, default=20)
    p_vc.add_argument("--workers", type=int)
    p_vc.add_argument("--interval", type=float, default=15.0)
    p_vc.add_argument("--out-dir", required=True)

    p_clean = sub.add_parser("cleanup", help="recoverably move expired YYYYMMDD-prefixed audit directories to Trash")
    add_common(p_clean)
    p_clean.add_argument("--audits-dir")
    p_clean.add_argument("--trash-dir")
    p_clean.add_argument("--retention-days", type=int)
    p_clean.add_argument("--today", help="Override reference date YYYYMMDD")
    p_clean.add_argument("--dry-run", action="store_true")

    p_rot = sub.add_parser("rotate-memory", help="archive older memory.md sections if size exceeds budget")
    add_common(p_rot)
    p_rot.add_argument("--memory-file")
    p_rot.add_argument("--history-dir")
    p_rot.add_argument("--max-bytes", type=int)
    p_rot.add_argument("--keep-sections", type=int)
    p_rot.add_argument("--today", help="Override archive date YYYYMMDD")
    p_rot.add_argument("--dry-run", action="store_true")

    p_std = sub.add_parser("audit-standard", help="deterministically audit repositories against opl_repo_standard.v1")
    add_common(p_std)
    p_std.add_argument("--registry", help="Path to repository-standard-registry.json")
    p_std.add_argument("--workspace-root", help="Base workspace directory containing local checkouts")
    p_std.add_argument("--target-map", help="Optional JSON mapping slug -> {target_dir} for worktree validation")
    p_std.add_argument("--repo", action="append", default=[], help="Optional slug or owner/slug filter")
    p_std.add_argument("--check-github", action="store_true", help="Also verify live GitHub SPDX license, topics, and description")
    p_std.add_argument("--workers", type=int)
    p_std.add_argument("--output", default="-")

    p_diff = sub.add_parser(
        "audit-diff",
        help="audit a unified diff against explicit state-machine and concurrent persistence review checks (SM-R1..SM-R4)",
    )
    add_common(p_diff)
    p_diff.add_argument("--diff-file", default="-", help="Path to unified diff patch, or '-' to read stdin")
    p_diff.add_argument("--output", default="-", help="Output path for JSON report, or '-' for stdout")
    p_diff.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit with code 1 when one or more review findings are detected",
    )

    p_ci = sub.add_parser(
        "audit-ci",
        help="read-only hygiene patrol for .github/workflows/*.yml across local checkouts",
    )
    add_common(p_ci)
    p_ci.add_argument("--repo-dir", action="append", default=[], help="Local repository directory to scan (repeatable)")
    p_ci.add_argument("--workspace-root", help="Scan child directories containing .github/workflows")
    p_ci.add_argument("--output", default="-", help="Output path for JSON report, or '-' for stdout")
    p_ci.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit with code 1 when one or more CI hygiene findings are detected",
    )

    p_hyg = sub.add_parser(
        "audit-hygiene",
        help="run repository hygiene & test/CI regression audit (native opl-code-audit with Python fallback)",
    )
    add_common(p_hyg)
    p_hyg.add_argument("--repo-dir", default=".", help="Target repository directory")
    p_hyg.add_argument("--public", action="store_true", help="Enable public-release credential pattern guard")
    p_hyg.add_argument("--output", default="-", help="Output path for JSON report, or '-' for stdout")
    p_hyg.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit with code 1 when one or more hygiene findings are detected",
    )

    return root


def _extract_local_image_refs(markdown_text: str) -> list[str]:
    refs: list[str] = []
    for pattern in (IMG_SRC_RE, MD_IMG_RE):
        for raw in pattern.findall(markdown_text):
            part = raw.strip().split()[0].split("#")[0].split("?")[0]
            if part and not part.startswith(("http://", "https://", "data:", "#")) and ":" not in part:
                norm = Path(os.path.normpath(part)).as_posix()
                if norm and norm != ".":
                    refs.append(norm)
    return refs


def _find_unrendered_markdown_in_html(markdown_text: str) -> list[str]:
    stripped = FENCED_CODE_RE.sub("", markdown_text)
    hits: list[str] = []
    for match in HTML_TAG_PAIR_RE.finditer(stripped):
        tag = match.group(1).lower()
        inner = match.group(2)
        if "\n\n" in inner.replace("\r\n", "\n") or re.search(r"\n[ \t]+\n", inner):
            continue
        if RAW_INLINE_MD_RE.search(inner):
            hits.append(tag)
    return hits


def _audit_single_repo_standard(
    entry: dict[str, Any],
    repo_dir: Path,
    private_slugs: set[str],
    *,
    check_github: bool = False,
) -> dict[str, Any]:
    slug = str(entry.get("slug") or "")
    repo_full = str(entry.get("repo") or slug)
    visibility = str(entry.get("visibility") or "public")
    kind = str(entry.get("kind") or "project")
    track = str(entry.get("language_track") or "en-primary")
    expected_license = str(entry.get("license") or "Apache-2.0")
    violations: list[str] = []

    if not repo_dir.is_dir():
        return {
            "repo": repo_full,
            "slug": slug,
            "visibility": visibility,
            "kind": kind,
            "language_track": track,
            "license": expected_license,
            "target_dir": str(repo_dir),
            "ok": False,
            "violations": [f"missing_local_checkout:{repo_dir}"],
        }

    readme_main = repo_dir / "README.md"
    readme_zh = repo_dir / "README.zh-CN.md"
    readme_en = repo_dir / "README.en.md"
    active_readmes: list[Path] = []

    if track == "en-single":
        if not readme_main.is_file():
            violations.append("missing_readme:README.md")
        else:
            active_readmes.append(readme_main)
        if readme_zh.exists():
            violations.append("unexpected_secondary_readme:README.zh-CN.md")
        if readme_en.exists():
            violations.append("unexpected_secondary_readme:README.en.md")
    elif track == "zh-single":
        if not readme_main.is_file():
            violations.append("missing_readme:README.md")
        else:
            active_readmes.append(readme_main)
            zh_text = readme_main.read_text(encoding="utf-8", errors="replace")
            zh_cjk = len(CJK_CHAR_RE.findall(zh_text))
            if zh_cjk < 30:
                violations.append(f"language_mismatch:zh-single(zh_cjk={zh_cjk}<30)")
        if readme_zh.exists():
            violations.append("unexpected_secondary_readme:README.zh-CN.md")
        if readme_en.exists():
            violations.append("unexpected_secondary_readme:README.en.md")
    elif track == "en-primary":
        if not readme_main.is_file():
            violations.append("missing_readme:README.md")
        if not readme_zh.is_file():
            violations.append("missing_readme:README.zh-CN.md")
        if readme_en.exists():
            violations.append("stale_duplicate_readme:README.en.md")
        if readme_main.is_file() and readme_zh.is_file():
            active_readmes.extend([readme_main, readme_zh])
            en_text = readme_main.read_text(encoding="utf-8", errors="replace")
            zh_text = readme_zh.read_text(encoding="utf-8", errors="replace")
            if "README.zh-CN.md" not in en_text:
                violations.append("missing_lang_switch:README.md->README.zh-CN.md")
            if "README.md" not in zh_text:
                violations.append("missing_lang_switch:README.zh-CN.md->README.md")
            en_cjk = len(CJK_CHAR_RE.findall(en_text))
            zh_cjk = len(CJK_CHAR_RE.findall(zh_text))
            if zh_cjk < 30 or zh_cjk <= en_cjk:
                violations.append(f"language_mismatch:en-primary(en_cjk={en_cjk},zh_cjk={zh_cjk})")
    elif track == "zh-primary":
        if not readme_main.is_file():
            violations.append("missing_readme:README.md")
        if not readme_en.is_file():
            violations.append("missing_readme:README.en.md")
        if readme_zh.exists():
            violations.append("stale_duplicate_readme:README.zh-CN.md")
        if readme_main.is_file() and readme_en.is_file():
            active_readmes.extend([readme_main, readme_en])
            zh_text = readme_main.read_text(encoding="utf-8", errors="replace")
            en_text = readme_en.read_text(encoding="utf-8", errors="replace")
            if "README.en.md" not in zh_text:
                violations.append("missing_lang_switch:README.md->README.en.md")
            if "README.md" not in en_text:
                violations.append("missing_lang_switch:README.en.md->README.md")
            zh_cjk = len(CJK_CHAR_RE.findall(zh_text))
            en_cjk = len(CJK_CHAR_RE.findall(en_text))
            if zh_cjk < 30 or zh_cjk <= en_cjk:
                violations.append(f"language_mismatch:zh-primary(zh_cjk={zh_cjk},en_cjk={en_cjk})")
    else:
        violations.append(f"unknown_language_track:{track}")

    tracked_files: set[str] | None = None
    if (repo_dir / ".git").exists():
        ls_proc = subprocess.run(
            ["git", "-C", str(repo_dir), "ls-files"],
            check=False,
            capture_output=True,
            text=True,
        )
        if ls_proc.returncode == 0:
            tracked_files = set(ls_proc.stdout.splitlines())

    for rm in active_readmes:
        text = rm.read_text(encoding="utf-8", errors="replace")
        for html_tag in _find_unrendered_markdown_in_html(text):
            violations.append(f"unrendered_markdown_in_html:{rm.name}:{html_tag}")
        refs = _extract_local_image_refs(text)
        check_branding = kind == "project" or (kind == "ops" and (bool(refs) or "<picture>" in text))
        for rel_ref in refs:
            if not (repo_dir / rel_ref).is_file():
                violations.append(f"broken_image:{rm.name}:{rel_ref}")
            else:
                if tracked_files is not None and rel_ref not in tracked_files:
                    violations.append(f"untracked_readme_image:{rm.name}:{rel_ref}")
                if check_branding and not rel_ref.lower().endswith(".webp"):
                    violations.append(f"non_webp_readme_image:{rm.name}:{rel_ref}")
        if check_branding:
            if "<picture>" not in text:
                violations.append(f"missing_picture_tag:{rm.name}")
            img_tags = re.findall(r"<img\b[^>]*>", text, flags=re.IGNORECASE)
            logo_widths: list[str] = []
            for tag in img_tags:
                if any(k in tag.lower() for k in ("logo", "icon", "标志")):
                    wm = re.search(r'\bwidth=["\'](\d+)["\']', tag, flags=re.IGNORECASE)
                    if wm:
                        logo_widths.append(wm.group(1))
            if not logo_widths:
                violations.append(f"missing_logo_width:{rm.name}")
            elif any(w != "132" for w in logo_widths):
                violations.append(f"non_standard_logo_width:{rm.name}:{','.join(logo_widths)}")
            if not re.search(r'width=["\']100%["\']', text):
                violations.append(f"missing_full_width_overview:{rm.name}")

    lic_path = repo_dir / "LICENSE"
    if not lic_path.is_file():
        violations.append("missing_file:LICENSE")
    else:
        lic_text = lic_path.read_text(encoding="utf-8", errors="replace")
        if expected_license == "Apache-2.0":
            if "Apache License" not in lic_text or "Version 2.0, January 2004" not in lic_text:
                violations.append("license_content_mismatch:Apache-2.0")
            if "   Copyright [yyyy] [name of copyright owner]" not in lic_text:
                violations.append("apache_license_appendix_modified:breaks_github_spdx_badge")
            notice_path = repo_dir / "NOTICE"
            if not notice_path.is_file() or not notice_path.read_text(encoding="utf-8", errors="replace").strip():
                violations.append("missing_file:NOTICE")
        elif expected_license == "MIT":
            if "Permission is hereby granted, free of charge" not in lic_text:
                violations.append("license_content_mismatch:MIT")
        elif expected_license.startswith("GPL"):
            if "GNU GENERAL PUBLIC LICENSE" not in lic_text.upper():
                violations.append(f"license_content_mismatch:{expected_license}")

    if kind in {"project", "ops"} and not (repo_dir / "AGENTS.md").is_file():
        violations.append("missing_file:AGENTS.md")

    if visibility == "public" and kind in {"project", "ops"}:
        if not (repo_dir / "SECURITY.md").is_file():
            violations.append("missing_file:SECURITY.md")
        wf_dir = repo_dir / ".github" / "workflows"
        workflows = (
            [p for p in wf_dir.iterdir() if p.is_file() and p.suffix in {".yml", ".yaml"}]
            if wf_dir.is_dir()
            else []
        )
        if not workflows:
            violations.append("missing_ci_workflow:.github/workflows/*.yml")

    if visibility == "public":
        scan_candidates: list[Path] = []
        for top_name in ("README.md", "README.zh-CN.md", "README.en.md", "AGENTS.md", "SECURITY.md", "CONTRIBUTING.md", "NOTICE"):
            cand = repo_dir / top_name
            if cand.is_file():
                scan_candidates.append(cand)
        wf_dir = repo_dir / ".github" / "workflows"
        if wf_dir.is_dir():
            scan_candidates.extend(sorted(p for p in wf_dir.iterdir() if p.is_file() and p.suffix in {".yml", ".yaml"}))
        for doc_path in scan_candidates:
            doc_text = doc_path.read_text(encoding="utf-8", errors="replace")
            rel_doc = str(doc_path.relative_to(repo_dir))
            for m in HOME_PATH_LEAK_RE.finditer(doc_text):
                if m.group(1).lower() not in ALLOWED_PUBLIC_HOME_USERS:
                    violations.append(f"personal_path_disclosure:{rel_doc}:{m.group(0)}")
                    break
            for priv_slug in sorted(private_slugs):
                if priv_slug and re.search(rf"(?<![A-Za-z0-9_-]){re.escape(priv_slug)}(?![A-Za-z0-9_-])", doc_text):
                    violations.append(f"private_repo_name_disclosure:{rel_doc}:{priv_slug}")

    github_meta: dict[str, Any] | None = None
    if check_github:
        try:
            gh_data = call_with_transient_retry(
                lambda: run_json(["gh", "api", f"repos/{repo_full}"])
            )
            if isinstance(gh_data, dict):
                is_priv = bool(gh_data.get("private"))
                desc = str(gh_data.get("description") or "").strip()
                raw_topics = gh_data.get("topics") or []
                topics = [str(t) for t in raw_topics if isinstance(t, str) and t]
                lic_info = gh_data.get("license") if isinstance(gh_data.get("license"), dict) else {}
                spdx_id = str(lic_info.get("spdx_id") or "")
                github_meta = {
                    "is_private": is_priv,
                    "spdx_id": spdx_id,
                    "topics_count": len(topics),
                    "has_description": bool(desc),
                }
                if is_priv != (visibility == "private"):
                    violations.append(f"github_visibility_mismatch:expected_{visibility}")
                if visibility == "public":
                    if expected_license == "Apache-2.0" and spdx_id != "Apache-2.0":
                        violations.append(f"github_spdx_mismatch:expected_Apache-2.0_got_{spdx_id or 'NONE'}")
                    elif expected_license == "MIT" and spdx_id != "MIT":
                        violations.append(f"github_spdx_mismatch:expected_MIT_got_{spdx_id or 'NONE'}")
                    elif expected_license.startswith("GPL") and not spdx_id.startswith("GPL"):
                        violations.append(f"github_spdx_mismatch:expected_GPL_got_{spdx_id or 'NONE'}")
                    if kind in {"project", "ops"}:
                        if not desc:
                            violations.append("github_missing_description")
                        if len(topics) < 5:
                            violations.append(f"github_insufficient_topics:{len(topics)}<5")
        except CommandFailure as exc:
            violations.append(f"github_probe_error:{exc.returncode}")

    result: dict[str, Any] = {
        "repo": repo_full,
        "slug": slug,
        "visibility": visibility,
        "kind": kind,
        "language_track": track,
        "license": expected_license,
        "target_dir": str(repo_dir),
        "ok": len(violations) == 0,
        "violations": violations,
    }
    if github_meta is not None:
        result["github"] = github_meta
    return result


def audit_repo_standard(
    registry: dict[str, Any],
    workspace_root: Path,
    *,
    target_map: dict[str, Any] | None = None,
    selected_repos: Sequence[str] = (),
    check_github: bool = False,
    workers: int = 8,
) -> dict[str, Any]:
    """Deterministically verify repositories against opl_repo_standard.v1."""
    entries = [e for e in (registry.get("repositories") or []) if isinstance(e, dict)]
    private_slugs = {
        str(e.get("slug") or "")
        for e in entries
        if str(e.get("visibility") or "") == "private" and e.get("slug")
    }
    if selected_repos:
        wanted = {r.strip() for r in selected_repos if r.strip()}
        entries = [
            e
            for e in entries
            if str(e.get("slug") or "") in wanted or str(e.get("repo") or "") in wanted
        ]

    tmap = target_map or {}

    def resolve_dir(entry: dict[str, Any]) -> Path:
        slug = str(entry.get("slug") or "")
        override = tmap.get(slug)
        if isinstance(override, dict) and override.get("target_dir"):
            return Path(str(override["target_dir"])).expanduser()
        if isinstance(override, str) and override:
            return Path(override).expanduser()
        return workspace_root / str(entry.get("local_dir") or slug)

    ordered: list[dict[str, Any]] | None = None
    native_bin = _resolve_native_code_audit_bin() if (entries and not check_github) else None
    if native_bin:
        payload = {
            "tasks": [
                {
                    "repo": str(e.get("repo") or e.get("slug") or ""),
                    "slug": str(e.get("slug") or ""),
                    "visibility": str(e.get("visibility") or "public"),
                    "kind": str(e.get("kind") or "project"),
                    "language_track": str(e.get("language_track") or "en-primary"),
                    "license": str(e.get("license") or "Apache-2.0"),
                    "target_dir": str(resolve_dir(e)),
                }
                for e in entries
            ],
            "private_slugs": sorted(private_slugs),
        }
        try:
            proc = subprocess.run(
                [native_bin, "scan-standard"],
                input=json.dumps(payload, ensure_ascii=False),
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                parsed_list = json.loads(proc.stdout)
                if isinstance(parsed_list, list) and len(parsed_list) == len(entries):
                    ordered = parsed_list
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            ordered = None

    if ordered is None:
        results_by_slug: dict[str, dict[str, Any]] = {}
        max_workers = max(1, min(workers, len(entries) or 1))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            fmap = {
                pool.submit(
                    _audit_single_repo_standard,
                    entry,
                    resolve_dir(entry),
                    private_slugs,
                    check_github=check_github,
                ): str(entry.get("slug") or idx)
                for idx, entry in enumerate(entries)
            }
            for fut in as_completed(fmap):
                results_by_slug[fmap[fut]] = fut.result()
        ordered = [results_by_slug[str(e.get("slug") or i)] for i, e in enumerate(entries)]
    passing = sum(1 for r in ordered if r["ok"])
    total_violations = sum(len(r["violations"]) for r in ordered)
    by_track: dict[str, int] = {}
    for r in ordered:
        tr = str(r.get("language_track") or "")
        by_track[tr] = by_track.get(tr, 0) + 1

    return {
        "schema": STANDARD_AUDIT_SCHEMA,
        "standard_version": registry.get("standard_version", "opl_repo_standard.v1"),
        "observed_at": utc_now(),
        "check_github": check_github,
        "summary": {
            "total_repositories": len(ordered),
            "passing_repositories": passing,
            "failing_repositories": len(ordered) - passing,
            "total_violations": total_violations,
            "by_language_track": by_track,
        },
        "repositories": ordered,
    }


_LEGACY_ACTION_TAG_RE = re.compile(r"uses:\s*['\"]?[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@v[1-5](?:\.[0-9]+)*['\"]?(?:\s|$|#)")
_DEPRECATED_RUNNER_RE = re.compile(r"\b(ubuntu-20\.04|ubuntu-22\.04|macos-12|macos-13|windows-2019)\b")


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:idx]
    return line


def _scan_workflow_hygiene(repo_label: str, wf_path: Path) -> list[dict[str, Any]]:
    text = wf_path.read_text(encoding="utf-8", errors="replace")
    rel = f".github/workflows/{wf_path.name}"
    findings: list[dict[str, Any]] = []

    def add(rule: str, line_no: int | None, detail: str) -> None:
        findings.append(
            {
                "repo": repo_label,
                "workflow": rel,
                "rule": rule,
                "line": line_no,
                "detail": detail,
            }
        )

    raw_lines = text.splitlines()
    code_lines = [_strip_yaml_comment(ln).rstrip() for ln in raw_lines]

    has_top_permissions = any(re.match(r"^permissions\s*:", ln) for ln in code_lines)
    has_top_concurrency = any(re.match(r"^\s{0,6}concurrency\s*:", ln) for ln in code_lines)

    if not has_top_permissions:
        add("missing_permissions", None, "Workflow lacks top-level permissions declaration")

    wf_eval = _evaluate_workflow_concurrency_and_triggers(text)
    if (wf_eval["has_pr"] or wf_eval["has_push"]) and not has_top_concurrency:
        add("missing_concurrency", None, "Push/pull_request workflow lacks top-level concurrency group")
    if wf_eval["has_pr"] and wf_eval["has_push"] and not wf_eval["push_filtered"]:
        add("unfiltered_push_pull_request", None, "Both push (unfiltered) and pull_request trigger duplicate runs")
    if (wf_eval["push_targets_default"] or wf_eval["has_release"]) and wf_eval["top_uncond_cancel_true"]:
        add(
            "unprotected_main_concurrency",
            wf_eval["top_uncond_cancel_line"],
            "Workflow sets unconditional 'cancel-in-progress: true' on default-branch/release runs",
        )

    # Line-level checks (tags, deprecated runners, legacy Node 24 env)
    for idx, ln in enumerate(code_lines, start=1):
        stripped = ln.strip()
        if not stripped:
            continue
        if "FORCE_JAVASCRIPT_ACTIONS_TO_NODE24" in stripped:
            add("legacy_node24_env", idx, "Remove obsolete FORCE_JAVASCRIPT_ACTIONS_TO_NODE24 override")
        if _LEGACY_ACTION_TAG_RE.search(stripped):
            add("legacy_action_tag", idx, stripped[:120])
        if re.match(r"^runs-on\s*:", stripped):
            m = _DEPRECATED_RUNNER_RE.search(stripped)
            if m:
                add("deprecated_runner", idx, f"Deprecated runner label: {m.group(1)}")

    # Job-level timeout-minutes check (ignore reusable workflow caller jobs with `uses:`)
    in_jobs = False
    jobs_indent = 0
    cur_job: str | None = None
    cur_job_indent: int | None = None
    cur_job_line = 0
    cur_job_has_timeout = False
    cur_job_is_caller = False

    def flush_job() -> None:
        if cur_job and not cur_job_is_caller and not cur_job_has_timeout:
            add("missing_timeout", cur_job_line, f"Job '{cur_job}' lacks timeout-minutes")

    for idx, ln in enumerate(code_lines, start=1):
        stripped = ln.strip()
        if not stripped:
            continue
        indent = len(ln) - len(ln.lstrip(" "))
        if re.match(r"^jobs\s*:", ln):
            in_jobs = True
            jobs_indent = indent
            continue
        if in_jobs:
            if indent <= jobs_indent:
                flush_job()
                cur_job = None
                in_jobs = False
                continue
            if cur_job_indent is None and re.match(r"^[A-Za-z0-9_-]+\s*:", stripped):
                cur_job_indent = indent
            if cur_job_indent is not None and indent == cur_job_indent and re.match(r"^[A-Za-z0-9_-]+\s*:", stripped):
                flush_job()
                cur_job = stripped.split(":", 1)[0].strip()
                cur_job_line = idx
                cur_job_has_timeout = False
                cur_job_is_caller = False
            elif cur_job and cur_job_indent is not None and indent > cur_job_indent:
                if indent <= cur_job_indent + 4 and re.match(r"^timeout-minutes\s*:", stripped):
                    cur_job_has_timeout = True
                if indent <= cur_job_indent + 4 and re.match(r"^uses\s*:", stripped):
                    cur_job_is_caller = True
    flush_job()

    # Step-level upload-artifact retention-days check
    for idx, ln in enumerate(code_lines, start=1):
        stripped = ln.strip()
        if "actions/upload-artifact@" not in stripped:
            continue
        step_indent = len(ln) - len(ln.lstrip(" "))
        if stripped.startswith("- "):
            step_indent += 2
        has_retention = False
        for nxt in code_lines[idx:]:
            ns = nxt.strip()
            if not ns:
                continue
            ni = len(nxt) - len(nxt.lstrip(" "))
            if ns.startswith("- ") and ni <= step_indent - 2:
                break
            if ni < step_indent - 2:
                break
            if re.match(r"^retention-days\s*:", ns):
                has_retention = True
                break
        if not has_retention:
            add("missing_artifact_retention", idx, "upload-artifact step lacks retention-days")

    return findings


def audit_ci_workflows(repo_dirs: Sequence[Path]) -> dict[str, Any]:
    """Read-only hygiene patrol for GitHub Actions workflows across local repository checkouts."""
    all_findings: list[dict[str, Any]] = []
    workflow_count = 0
    seen: set[Path] = set()
    for raw_dir in repo_dirs:
        repo_dir = raw_dir.expanduser().resolve()
        if repo_dir in seen:
            continue
        seen.add(repo_dir)
        wf_dir = repo_dir / ".github" / "workflows"
        if not wf_dir.is_dir():
            continue
        for wf in sorted(wf_dir.iterdir()):
            if wf.is_file() and wf.suffix in {".yml", ".yaml"}:
                workflow_count += 1
                all_findings.extend(_scan_workflow_hygiene(repo_dir.name, wf))
    by_rule: dict[str, int] = {}
    for item in all_findings:
        rule = str(item["rule"])
        by_rule[rule] = by_rule.get(rule, 0) + 1
    return {
        "schema": CI_HYGIENE_SCHEMA,
        "observed_at": utc_now(),
        "summary": {
            "repositories": len(seen),
            "workflows": workflow_count,
            "findings_count": len(all_findings),
            "by_rule": by_rule,
        },
        "findings": all_findings,
    }


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        cfg = load_config(getattr(args, "config", None))
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"config error: {exc}\n")
        return 2

    if args.command == "doctor":
        return run_doctor(args, cfg)

    if args.command == "auth":
        expected = require_arg(args.expected_login or cfg.get("expected_login") or cfg.get("owner"), "expected_login")
        probe_repo = args.actions_probe_repo if args.actions_probe_repo is not None else cfg.get("actions_probe_repo")
        res = auth_probe(expected, probe_repo, attempts=args.attempts)
        write_json(res, args.output)
        return 0 if res["valid"] else 2

    if args.command == "snapshot":
        owner = require_arg(args.owner or cfg.get("owner"), "owner")
        expected = args.expected_login or cfg.get("expected_login") or owner
        probe_repo = args.actions_probe_repo if args.actions_probe_repo is not None else cfg.get("actions_probe_repo")
        workers = args.workers or int(cfg.get("workers") or 6)
        snap, code = build_snapshot(owner, expected, probe_repo, args.repo, args.run_limit, args.auth_attempts, workers)
        if args.triage_only:
            sys.stdout.write(format_triage_summary(snap) + "\n")
        else:
            write_json(snap, args.output)
            if args.output != "-":
                sys.stdout.write(format_triage_summary(snap) + "\n")
        return code

    if args.command == "fetch-context":
        out_dir = Path(args.out_dir).expanduser()
        workers = args.workers or int(cfg.get("workers") or 6)
        tasks: list[tuple[str, str, int]] = []
        if args.from_snapshot:
            snap = json.loads(Path(args.from_snapshot).expanduser().read_text(encoding="utf-8"))
            for repo in snap.get("repositories", []):
                rname = str(repo.get("name") or "")
                for pr in repo.get("open_prs") or []:
                    tasks.append(("pr", rname, int(pr["number"])))
                for iss in repo.get("open_issues") or []:
                    tasks.append(("issue", rname, int(iss["number"])))
        elif args.repo and args.pr:
            tasks.append(("pr", args.repo, args.pr))
        elif args.repo and args.issue:
            tasks.append(("issue", args.repo, args.issue))
        else:
            sys.stderr.write("fetch-context requires either --from-snapshot or (--repo with --pr/--issue)\n")
            return 2

        saved: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        with ThreadPoolExecutor(max_workers=max(1, min(workers, len(tasks) or 1))) as pool:
            fmap = {}
            for kind, rname, num in tasks:
                if kind == "pr":
                    fut = pool.submit(fetch_pr_context, rname, num, out_dir, args.diff_max_bytes)
                else:
                    fut = pool.submit(fetch_issue_context, rname, num, out_dir)
                fmap[fut] = (kind, rname, num)
            for fut in as_completed(fmap):
                kind, rname, num = fmap[fut]
                try:
                    saved.append(fut.result())
                except CommandFailure as exc:
                    errors.append({"kind": kind, "repo": rname, "number": num, **safe_error(exc)})

        saved.sort(key=lambda it: (it["repo"], it["kind"], it["number"]))
        write_json({"saved": saved, "errors": errors}, "-")
        return 3 if errors else 0

    if args.command == "compare":
        before = json.loads(Path(args.before).expanduser().read_text(encoding="utf-8"))
        after = json.loads(Path(args.after).expanduser().read_text(encoding="utf-8"))
        res = compare_snapshots(before, after)
        write_json(res, args.output)
        return 0 if res["stable"] else 1

    if args.command == "verify-closeout":
        owner = require_arg(args.owner or cfg.get("owner"), "owner")
        expected = args.expected_login or cfg.get("expected_login") or owner
        probe_repo = args.actions_probe_repo if args.actions_probe_repo is not None else cfg.get("actions_probe_repo")
        workers = args.workers or int(cfg.get("workers") or 6)
        out_dir = Path(args.out_dir).expanduser()
        out_dir.mkdir(parents=True, exist_ok=True)
        snap_a, code_a = build_snapshot(owner, expected, probe_repo, args.repo, args.run_limit, 3, workers)
        write_json(snap_a, str(out_dir / "final-a.json"))
        if code_a == 2:
            write_json({"stable": False, "reason": "auth_failed"}, "-")
            return 2
        time.sleep(max(0.0, args.interval))
        snap_b, code_b = build_snapshot(owner, expected, probe_repo, args.repo, args.run_limit, 3, workers)
        write_json(snap_b, str(out_dir / "final-b.json"))
        fold = compare_snapshots(snap_a, snap_b)
        write_json(fold, str(out_dir / "final-compare.json"))
        report = {
            **fold,
            "read_errors_a": len(snap_a.get("read_errors") or []),
            "read_errors_b": len(snap_b.get("read_errors") or []),
            "files": {
                "final_a": str(out_dir / "final-a.json"),
                "final_b": str(out_dir / "final-b.json"),
                "compare": str(out_dir / "final-compare.json"),
            },
        }
        write_json(report, "-")
        return 0 if (fold["stable"] and code_a == 0 and code_b == 0) else 1

    if args.command == "cleanup":
        state_dir = cfg.get("state_dir")
        audits_arg = args.audits_dir or (str(Path(state_dir).expanduser() / "audits") if state_dir else None)
        audits_dir = Path(require_arg(audits_arg, "audits_dir or state_dir")).expanduser()
        trash_dir = Path(args.trash_dir or cfg.get("trash_dir") or (Path.home() / ".Trash")).expanduser()
        raw_retention = args.retention_days if args.retention_days is not None else cfg.get("retention_days")
        if isinstance(raw_retention, bool):
            raise ValueError("retention_days must be >= 0")
        retention = DEFAULT_RETENTION_DAYS if raw_retention is None else int(raw_retention)
        if retention < 0:
            raise ValueError("retention_days must be >= 0")
        ref_day = datetime.strptime(args.today, "%Y%m%d").date() if args.today else None
        res = cleanup_audits(audits_dir, trash_dir, retention_days=retention, today=ref_day, dry_run=args.dry_run)
        write_json(res, "-")
        return 0

    if args.command == "rotate-memory":
        state_dir = cfg.get("state_dir")
        mem_arg = args.memory_file or (str(Path(state_dir).expanduser() / "memory.md") if state_dir else None)
        mem_path = Path(require_arg(mem_arg, "memory_file or state_dir")).expanduser()
        hist_arg = args.history_dir or (str(mem_path.parent / "history"))
        max_bytes = args.max_bytes if args.max_bytes is not None else int(cfg.get("memory_max_bytes") or DEFAULT_MEMORY_MAX_BYTES)
        keep_sections = args.keep_sections if args.keep_sections is not None else int(cfg.get("memory_keep_sections") or DEFAULT_MEMORY_KEEP_SECTIONS)
        ref_day = datetime.strptime(args.today, "%Y%m%d").date() if args.today else None
        res = rotate_memory_file(
            mem_path,
            Path(hist_arg).expanduser(),
            max_bytes=max_bytes,
            keep_sections=keep_sections,
            today=ref_day,
            dry_run=args.dry_run,
        )
        write_json(res, "-")
        return 0

    if args.command == "audit-standard":
        reg_path = Path(
            require_arg(args.registry or cfg.get("standard_registry_path"), "registry or standard_registry_path")
        ).expanduser()
        registry = json.loads(reg_path.read_text(encoding="utf-8"))
        default_ws = (cfg.get("workspace_roots") or [str(Path.home() / "workspace")])[0]
        ws_root = Path(args.workspace_root or default_ws).expanduser()
        target_map = (
            json.loads(Path(args.target_map).expanduser().read_text(encoding="utf-8"))
            if args.target_map
            else None
        )
        workers = args.workers or int(cfg.get("workers") or 8)
        report = audit_repo_standard(
            registry,
            ws_root,
            target_map=target_map,
            selected_repos=args.repo,
            check_github=args.check_github,
            workers=workers,
        )
        write_json(report, args.output)
        return 0 if report["summary"]["total_violations"] == 0 else 1

    if args.command == "audit-diff":
        if args.diff_file == "-":
            diff_text = sys.stdin.read()
        else:
            diff_text = Path(args.diff_file).expanduser().read_text(encoding="utf-8", errors="replace")
        report = audit_code_review_diff(diff_text)
        write_json(report, args.output)
        if args.fail_on_findings and report["summary"]["findings_count"] > 0:
            return 1
        return 0

    if args.command == "audit-ci":
        targets: list[Path] = [Path(p).expanduser() for p in args.repo_dir]
        if args.workspace_root:
            ws = Path(args.workspace_root).expanduser()
            if ws.is_dir():
                for child in sorted(ws.iterdir()):
                    if child.is_dir() and (child / ".github" / "workflows").is_dir():
                        targets.append(child)
        report = audit_ci_workflows(targets)
        write_json(report, args.output)
        if args.fail_on_findings and report["summary"]["findings_count"] > 0:
            return 1
        return 0

    if args.command == "audit-hygiene":
        report = audit_repo_hygiene(Path(args.repo_dir).expanduser(), check_public=bool(args.public))
        write_json(report, args.output)
        if args.fail_on_findings and not report.get("ok", False):
            return 1
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
