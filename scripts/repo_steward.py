#!/usr/bin/env python3
"""Deterministic GitHub multi-repo patrol CLI for Repo Steward."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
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


def run_text(argv: Sequence[str], *, max_bytes: int | None = None) -> tuple[str, bool]:
    """Run a command without shell interpolation and return stdout plus truncation flag."""
    try:
        result = subprocess.run(
            list(argv),
            check=False,
            capture_output=True,
        )
    except FileNotFoundError as exc:
        raise CommandFailure(tuple(argv), 127, "command not found") from exc

    stderr = result.stderr.decode("utf-8", errors="replace").strip()
    if result.returncode != 0:
        raise CommandFailure(tuple(argv), result.returncode, stderr)

    raw = result.stdout
    truncated = False
    if max_bytes is not None and len(raw) > max_bytes:
        raw = raw[:max_bytes]
        truncated = True
    return raw.decode("utf-8", errors="replace").strip(), truncated


def run_json(argv: Sequence[str]) -> Any:
    output, _ = run_text(argv)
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
    (obj_dir / "diff.patch").write_text(diff_text, encoding="utf-8")
    return {
        "kind": "pr",
        "repo": repo,
        "number": number,
        "dir": str(obj_dir),
        "diff_truncated": truncated,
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
        for rel_ref in refs:
            if not (repo_dir / rel_ref).is_file():
                violations.append(f"broken_image:{rm.name}:{rel_ref}")
            else:
                if tracked_files is not None and rel_ref not in tracked_files:
                    violations.append(f"untracked_readme_image:{rm.name}:{rel_ref}")
                if kind == "project" and not rel_ref.lower().endswith(".webp"):
                    violations.append(f"non_webp_readme_image:{rm.name}:{rel_ref}")
        if kind == "project":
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

    if kind == "project" and not (repo_dir / "AGENTS.md").is_file():
        violations.append("missing_file:AGENTS.md")

    if visibility == "public" and kind == "project":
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
                    if kind == "project":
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
        retention = args.retention_days if args.retention_days is not None else int(cfg.get("retention_days") or DEFAULT_RETENTION_DAYS)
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

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
