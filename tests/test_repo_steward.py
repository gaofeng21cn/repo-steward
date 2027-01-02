#!/usr/bin/env python3
"""Offline unit tests for Repo Steward deterministic CLI."""

from contextlib import redirect_stderr, redirect_stdout
from datetime import date, datetime, timezone
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import repo_steward as rs  # noqa: E402


class RepoStewardTests(unittest.TestCase):
    def test_transient_failure_classification_is_narrow(self) -> None:
        retryable = [
            "request timed out",
            "TLS connection reset by peer",
            "HTTP 502 Bad Gateway",
            "HTTP 503 Service Unavailable",
            "HTTP 504 Gateway Timeout",
            "You have exceeded a secondary rate limit",
        ]
        permanent = [
            "HTTP 401 Bad credentials",
            "HTTP 403 Forbidden",
            "HTTP 404 Not Found",
            "HTTP 422 Validation Failed",
            "HTTP 500 Internal Server Error",
            "invalid argument",
        ]
        for message in retryable:
            with self.subTest(message=message):
                self.assertTrue(rs.is_transient_failure(rs.CommandFailure(("gh", "api"), 1, message)))
        for message in permanent:
            with self.subTest(message=message):
                self.assertFalse(rs.is_transient_failure(rs.CommandFailure(("gh", "api"), 1, message)))

    def test_retry_runs_only_for_transient_failures(self) -> None:
        with mock.patch.object(rs.time, "sleep") as sleep:
            attempts = 0

            def flaky():
                nonlocal attempts
                attempts += 1
                if attempts == 1:
                    raise rs.CommandFailure(("gh", "api"), 1, "HTTP 503 Service Unavailable")
                return "ok"

            self.assertEqual(rs.call_with_transient_retry(flaky), "ok")
            self.assertEqual(attempts, 2)
            sleep.assert_called_once()

        for message in ("HTTP 401 Bad credentials", "HTTP 403 Forbidden", "HTTP 404 Not Found"):
            with self.subTest(message=message), mock.patch.object(rs.time, "sleep") as sleep:
                fn = mock.Mock(side_effect=rs.CommandFailure(("gh", "api"), 1, message))
                with self.assertRaises(rs.CommandFailure):
                    rs.call_with_transient_retry(fn)
                fn.assert_called_once()
                sleep.assert_not_called()

    def test_atomic_writers_leave_existing_file_intact_on_replace_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "state" / "snapshot.json"
            output.parent.mkdir()
            output.write_text("old state\n", encoding="utf-8")
            with mock.patch.object(rs.os, "replace", side_effect=OSError("replace failed")):
                with self.assertRaises(OSError):
                    rs.write_json({"new": True}, str(output))
            self.assertEqual(output.read_text(encoding="utf-8"), "old state\n")
            self.assertEqual(list(output.parent.glob(f".{output.name}.*")), [])

            memory = root / "memory.md"
            memory.write_text("old memory\n", encoding="utf-8")
            with mock.patch.object(rs.os, "replace", side_effect=OSError("replace failed")):
                with self.assertRaises(OSError):
                    rs._write_text_atomic(memory, "new memory\n")
            self.assertEqual(memory.read_text(encoding="utf-8"), "old memory\n")
            self.assertEqual(list(root.glob(f".{memory.name}.*")), [])

    def test_compare_snapshots_detects_identical_and_changed(self) -> None:
        base = {
            "schema": rs.SNAPSHOT_SCHEMA,
            "observed_at": "2026-12-01T00:00:00Z",
            "owner": "example-owner",
            "auth": {"valid": True, "authenticated_login": "example-owner"},
            "repositories": [
                {
                    "name": "example-owner/app-a",
                    "archived": False,
                    "private": False,
                    "issues_enabled": True,
                    "default_branch": "main",
                    "default_sha": "abc123",
                    "latest_default_runs": [],
                    "open_prs": [],
                    "open_issues": [],
                }
            ],
            "read_errors": [],
        }
        same_sem = json.loads(json.dumps(base))
        same_sem["observed_at"] = "2026-12-01T00:00:20Z"
        res_same = rs.compare_snapshots(base, same_sem)
        self.assertTrue(res_same["stable"])
        self.assertEqual(res_same["changed_repositories"], [])

        changed = json.loads(json.dumps(base))
        changed["repositories"][0]["default_sha"] = "def456"
        res_changed = rs.compare_snapshots(base, changed)
        self.assertFalse(res_changed["stable"])
        self.assertEqual(res_changed["changed_repositories"], ["example-owner/app-a"])

    def test_format_triage_summary_filters_clean_repos(self) -> None:
        snap = {
            "observed_at": "2026-12-02T00:00:00Z",
            "owner": "example-owner",
            "summary": {
                "repositories": 2,
                "active_repositories": 2,
                "open_prs": 1,
                "open_issues": 0,
                "read_errors": 0,
            },
            "repositories": [
                {
                    "name": "example-owner/quiet-repo",
                    "archived": False,
                    "latest_default_runs": [{"workflowName": "CI", "status": "completed", "conclusion": "success"}],
                    "open_prs": [],
                    "open_issues": [],
                },
                {
                    "name": "example-owner/busy-repo",
                    "archived": False,
                    "latest_default_runs": [{"workflowName": "CI", "status": "completed", "conclusion": "failure", "databaseId": 99}],
                    "open_prs": [
                        {
                            "number": 42,
                            "author": "dependabot[bot]",
                            "is_dependabot": True,
                            "draft": False,
                            "created_at": "2026-11-30T00:00:00Z",
                            "updated_at": "2026-12-01T00:00:00Z",
                            "title": "Bump foo",
                        }
                    ],
                    "open_issues": [
                        {
                            "number": 10,
                            "author": "contrib-a",
                            "created_at": "2026-11-25T00:00:00Z",
                            "updated_at": "2026-11-27T00:00:00Z",
                            "title": "Stale runtime question",
                        }
                    ],
                },
            ],
        }
        out = rs.format_triage_summary(snap, now_utc=datetime(2026, 12, 2, 0, 0, tzinfo=timezone.utc))
        self.assertNotIn("quiet-repo", out)
        self.assertIn("busy-repo", out)
        self.assertIn("PR #42 [dependabot, age 2d, idle 1d]", out)
        self.assertIn("Issue #10 [age 7d, idle 5d]", out)
        self.assertIn("CI CI (completed/failure): 99", out)

    def test_snapshot_triage_only_prints_summary_without_writing_file(self) -> None:
        fake_snap = {
            "schema": rs.SNAPSHOT_SCHEMA,
            "observed_at": "2026-12-02T00:00:00Z",
            "owner": "example-owner",
            "auth": {"valid": True},
            "summary": {
                "repositories": 1,
                "active_repositories": 1,
                "open_prs": 0,
                "open_issues": 1,
                "read_errors": 0,
            },
            "repositories": [
                {
                    "name": "example-owner/app-a",
                    "archived": False,
                    "latest_default_runs": [],
                    "open_prs": [],
                    "open_issues": [
                        {
                            "number": 7,
                            "author": "reporter",
                            "created_at": "2026-11-28T00:00:00Z",
                            "updated_at": "2026-11-30T00:00:00Z",
                            "title": "Needs attention",
                        }
                    ],
                }
            ],
            "read_errors": [],
        }
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "should-not-exist.json"
            buf = io.StringIO()
            with mock.patch.object(rs, "build_snapshot", return_value=(fake_snap, 0)), redirect_stdout(buf):
                rc = rs.main(
                    [
                        "snapshot",
                        "--owner",
                        "example-owner",
                        "--output",
                        str(out_path),
                        "--triage-only",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertFalse(out_path.exists())
            printed = buf.getvalue()
            self.assertIn("Issue #7 [age 4d, idle 2d]", printed)

    def test_cleanup_audits_moves_all_expired_prefixes_collision_safely(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            audits = root / "audits"
            trash = root / "Trash"
            audits.mkdir()
            trash.mkdir()

            expired_patrol = audits / "20261117T-account-patrol"
            expired_other = audits / "20261117T-third-party-retrospective"
            recent = audits / "20261119T-account-patrol"
            non_date = audits / "scratch-notes"
            for d in (expired_patrol, expired_other, recent, non_date):
                d.mkdir()
                (d / "data.txt").write_text("hello", encoding="utf-8")

            # Pre-populate collision in Trash
            (trash / "20261117T-account-patrol").mkdir()

            dry = rs.cleanup_audits(audits, trash, retention_days=14, today=date(2026, 12, 2), dry_run=True)
            self.assertEqual(len(dry["moved"]), 2)
            self.assertTrue(expired_patrol.exists())

            real = rs.cleanup_audits(audits, trash, retention_days=14, today=date(2026, 12, 2), dry_run=False)
            self.assertEqual(len(real["moved"]), 2)
            self.assertEqual(real["bytes_reclaimed"], 10)
            self.assertFalse(expired_patrol.exists())
            self.assertFalse(expired_other.exists())
            self.assertTrue((trash / "20261117T-account-patrol-1").is_dir())
            self.assertTrue((trash / "20261117T-third-party-retrospective").is_dir())
            self.assertTrue(recent.is_dir())
            self.assertTrue(non_date.is_dir())

    def test_run_text_timeout_raises_retryable_124_failure(self) -> None:
        with self.assertRaises(rs.CommandFailure) as ctx:
            rs.run_text([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.1)
        self.assertEqual(ctx.exception.returncode, 124)
        self.assertEqual(ctx.exception.stderr, "timed out")
        self.assertTrue(rs.is_transient_failure(ctx.exception))
        self.assertEqual(rs.error_class(ctx.exception.stderr), "transport_error")

        with self.assertRaises(rs.CommandFailure) as json_ctx:
            rs.run_json([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.1)
        self.assertEqual(json_ctx.exception.returncode, 124)

    def test_cleanup_audits_and_cli_reject_negative_retention_days(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            audits = root / "audits"
            trash = root / "Trash"
            today_dir = audits / "20270101T-account-patrol"
            today_dir.mkdir(parents=True)
            (today_dir / "data.txt").write_text("keep", encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "retention_days must be >= 0"):
                rs.cleanup_audits(audits, trash, retention_days=-1, today=date(2027, 1, 1), dry_run=False)
            self.assertTrue(today_dir.is_dir())

            with self.assertRaisesRegex(ValueError, "retention_days must be >= 0"):
                rs.main([
                    "cleanup",
                    "--audits-dir", str(audits),
                    "--trash-dir", str(trash),
                    "--retention-days", "-1",
                    "--today", "20270101",
                ])
            self.assertTrue(today_dir.is_dir())

            cfg_path = root / "cfg.json"
            cfg_path.write_text(json.dumps({"retention_days": -1}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "retention_days must be >= 0"):
                rs.load_config(str(cfg_path))
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc = rs.main([
                    "cleanup",
                    "--config", str(cfg_path),
                    "--audits-dir", str(audits),
                    "--trash-dir", str(trash),
                    "--today", "20270101",
                ])
            self.assertEqual(rc, 2)
            self.assertIn("retention_days must be >= 0", err_buf.getvalue())
            self.assertTrue(today_dir.is_dir())

            zero_cfg = root / "zero.json"
            zero_cfg.write_text(json.dumps({"retention_days": 0}), encoding="utf-8")
            yesterday_dir = audits / "20261231T-account-patrol"
            yesterday_dir.mkdir()
            with redirect_stdout(io.StringIO()):
                rc = rs.main([
                    "cleanup",
                    "--config", str(zero_cfg),
                    "--audits-dir", str(audits),
                    "--trash-dir", str(trash),
                    "--today", "20270101",
                    "--dry-run",
                ])
            self.assertEqual(rc, 0)
            self.assertTrue(today_dir.is_dir())
            self.assertTrue(yesterday_dir.is_dir())

    def test_rotate_memory_file_archives_old_sections(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mem = root / "memory.md"
            hist = root / "history"

            sections = [f"# Run {i}\n\n" + ("x" * 100) + "\n\n" for i in range(1, 7)]
            mem.write_text("# repo-steward Compact Memory (Rolling)\n\nPointer.\n\n" + "".join(sections), encoding="utf-8")

            under = rs.rotate_memory_file(mem, hist, max_bytes=999999, keep_sections=3, today=date(2026, 12, 2))
            self.assertFalse(under["rotated"])
            self.assertEqual(under["reason"], "under_budget")

            over = rs.rotate_memory_file(mem, hist, max_bytes=400, keep_sections=2, today=date(2026, 12, 2))
            self.assertTrue(over["rotated"])
            self.assertEqual(over["archived_sections"], 4)
            self.assertEqual(over["kept_sections"], 2)
            new_mem = mem.read_text(encoding="utf-8")
            self.assertIn("# Run 5", new_mem)
            self.assertIn("# Run 6", new_mem)
            self.assertNotIn("# Run 1", new_mem)
            arch = Path(over["archive_path"])
            self.assertTrue(arch.is_file())
            arch_text = arch.read_text(encoding="utf-8")
            self.assertIn("# Run 1", arch_text)
            self.assertIn("# Run 4", arch_text)

    def test_rotate_memory_file_replaces_archive_and_memory_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mem = root / "memory.md"
            hist = root / "history"
            sections = [f"# Run {i}\n\n" + ("x" * 100) + "\n\n" for i in range(1, 5)]
            mem.write_text("".join(sections), encoding="utf-8")
            with mock.patch.object(rs, "_write_text_atomic", wraps=rs._write_text_atomic) as atomic:
                result = rs.rotate_memory_file(
                    mem, hist, max_bytes=100, keep_sections=1, today=date(2026, 12, 2)
                )
            self.assertTrue(result["rotated"])
            self.assertEqual(atomic.call_count, 2)
            self.assertEqual([Path(call.args[0]).parent for call in atomic.call_args_list], [hist, root])

    def test_load_config_explicit_missing_raises(self) -> None:
        with self.assertRaises(FileNotFoundError):
            rs.load_config("/nonexistent/repo-steward-missing.json")

        with tempfile.TemporaryDirectory() as tmp:
            cfg_p = Path(tmp) / "cfg.json"
            cfg_p.write_text(json.dumps({"owner": "alice", "workers": 4}), encoding="utf-8")
            loaded = rs.load_config(str(cfg_p))
            self.assertEqual(loaded["owner"], "alice")
            self.assertEqual(loaded["workers"], 4)

    def test_audit_repo_standard_validates_language_tracks_spdx_and_zero_disclosure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            pub_en = ws / "sample-en"
            (pub_en / "assets" / "branding").mkdir(parents=True)
            (pub_en / ".github" / "workflows").mkdir(parents=True)
            for fn in ("logo.webp", "logo-dark.webp", "overview.webp", "overview-dark.webp"):
                (pub_en / "assets" / "branding" / fn).write_bytes(b"RIFFxxxxWEBP")
            header_pic = (
                '<p align="center"><picture>'
                '<source media="(prefers-color-scheme: dark)" srcset="assets/branding/logo-dark.webp" />'
                '<img src="assets/branding/logo.webp" alt="Sample logo" width="132" decoding="async" />'
                '</picture></p>\n'
            )
            overview_pic = (
                '<p align="center"><picture>'
                '<source media="(prefers-color-scheme: dark)" srcset="assets/branding/overview-dark.webp" />'
                '<img src="assets/branding/overview.webp" alt="Overview" width="100%" decoding="async" />'
                '</picture></p>\n'
            )
            (pub_en / "README.md").write_text(
                header_pic + '<p align="center"><a href="./README.zh-CN.md">简体中文</a></p>\n' + overview_pic + "\nGlobal runtime.\n",
                encoding="utf-8",
            )
            (pub_en / "README.zh-CN.md").write_text(
                header_pic
                + '<p align="center"><a href="./README.md">English</a></p>\n'
                + overview_pic
                + "\n面向全球开发者的跨平台统一运行时与协议契约框架，支持完整的零溢出双态视觉规范与确定性自动化测试。\n",
                encoding="utf-8",
            )
            (pub_en / "LICENSE").write_text(
                "Apache License\nVersion 2.0, January 2004\n   Copyright [yyyy] [name of copyright owner]\n",
                encoding="utf-8",
            )
            (pub_en / "NOTICE").write_text("Copyright 2026 Example Contributors\n", encoding="utf-8")
            (pub_en / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
            (pub_en / "SECURITY.md").write_text("# Security\n", encoding="utf-8")
            (pub_en / ".github" / "workflows" / "ci.yml").write_text("name: CI\n", encoding="utf-8")

            priv_zh = ws / "internal-vault"
            (priv_zh / "assets" / "branding").mkdir(parents=True)
            for fn in ("logo.webp", "overview.webp"):
                (priv_zh / "assets" / "branding" / fn).write_bytes(b"RIFFxxxxWEBP")
            zh_pic = (
                '<picture><img src="assets/branding/logo.webp" alt="Vault logo" width="132" /></picture>\n'
                '<picture><img src="assets/branding/overview.webp" alt="Overview" width="100%" /></picture>\n'
            )
            (priv_zh / "README.md").write_text(
                zh_pic + '<a href="./README.en.md">English</a>\n内部中文知识库治理与日常文档同步工作流规范说明，提供完整校验能力。\n',
                encoding="utf-8",
            )
            (priv_zh / "README.en.md").write_text(
                zh_pic + '<a href="./README.md">中文</a>\nInternal vault governance workflow.\n',
                encoding="utf-8",
            )
            (priv_zh / "LICENSE").write_text(
                "Apache License\nVersion 2.0, January 2004\n   Copyright [yyyy] [name of copyright owner]\n",
                encoding="utf-8",
            )
            (priv_zh / "NOTICE").write_text("Copyright 2026 Example Contributors\n", encoding="utf-8")
            (priv_zh / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")

            registry = {
                "standard_version": "opl_repo_standard.v1",
                "repositories": [
                    {
                        "repo": "example/sample-en",
                        "slug": "sample-en",
                        "local_dir": "sample-en",
                        "visibility": "public",
                        "kind": "project",
                        "language_track": "en-primary",
                        "license": "Apache-2.0",
                    },
                    {
                        "repo": "example/internal-vault",
                        "slug": "internal-vault",
                        "local_dir": "internal-vault",
                        "visibility": "private",
                        "kind": "project",
                        "language_track": "zh-primary",
                        "license": "Apache-2.0",
                    },
                ],
            }
            clean_report = rs.audit_repo_standard(registry, ws)
            self.assertEqual(clean_report["summary"]["total_violations"], 0)
            self.assertEqual(clean_report["summary"]["passing_repositories"], 2)

            # Inject private repo name leak & modified Apache appendix into public repo
            (pub_en / "AGENTS.md").write_text("Never sync directly from internal-vault.\n", encoding="utf-8")
            (pub_en / "LICENSE").write_text("Apache License\nVersion 2.0, January 2004\nCopyright 2026 Custom\n", encoding="utf-8")
            leaky_report = rs.audit_repo_standard(registry, ws)
            pub_res = leaky_report["repositories"][0]
            self.assertFalse(pub_res["ok"])
            self.assertIn("private_repo_name_disclosure:AGENTS.md:internal-vault", pub_res["violations"])
            self.assertIn("apache_license_appendix_modified:breaks_github_spdx_badge", pub_res["violations"])

    def test_audit_repo_standard_catches_untracked_git_images_and_html_markdown_traps(self) -> None:
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            repo_dir = ws / "git-sample"
            (repo_dir / "assets" / "branding").mkdir(parents=True)
            (repo_dir / ".github" / "workflows").mkdir(parents=True)
            for fn in ("logo.webp", "overview.webp"):
                (repo_dir / "assets" / "branding" / fn).write_bytes(b"RIFFxxxxWEBP")
            # HTML <td ...> WITH blank lines allows CommonMark bold, whereas <p> WITHOUT blank lines traps `code`
            (repo_dir / "README.md").write_text(
                '<p align="center"><picture><img src="assets/branding/logo.webp" alt="Logo" width="132" /></picture></p>\n'
                '<p align="center"><a href="./README.zh-CN.md">中文</a></p>\n'
                '<p align="center">Shared `web/` core</p>\n'
                '<table><tr><td width="50%">\n\n**Valid CommonMark bold after blank line**\n\n</td></tr></table>\n'
                '<picture><img src="assets/branding/overview.webp" alt="Overview" width="100%" /></picture>\n',
                encoding="utf-8",
            )
            (repo_dir / "README.zh-CN.md").write_text(
                '<picture><img src="assets/branding/logo.webp" alt="Logo" width="132" /></picture>\n'
                '<a href="./README.md">English</a>\n'
                '<picture><img src="assets/branding/overview.webp" alt="Overview" width="100%" /></picture>\n'
                "面向全球开发者的跨平台统一运行时与协议契约框架，支持完整的零溢出双态视觉规范与确定性自动化测试。\n",
                encoding="utf-8",
            )
            (repo_dir / "LICENSE").write_text(
                "Apache License\nVersion 2.0, January 2004\n   Copyright [yyyy] [name of copyright owner]\n",
                encoding="utf-8",
            )
            (repo_dir / "NOTICE").write_text("Copyright 2026 Example\n", encoding="utf-8")
            (repo_dir / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
            (repo_dir / "SECURITY.md").write_text("# Security\n", encoding="utf-8")
            (repo_dir / ".github" / "workflows" / "ci.yml").write_text("name: CI\n", encoding="utf-8")

            subprocess.run(["git", "init", str(repo_dir)], check=True, capture_output=True)
            # Track logo.webp, leave overview.webp untracked on disk
            subprocess.run(["git", "-C", str(repo_dir), "add", "assets/branding/logo.webp", "README.md"], check=True, capture_output=True)

            registry = {
                "standard_version": "opl_repo_standard.v1",
                "repositories": [
                    {
                        "repo": "example/git-sample",
                        "slug": "git-sample",
                        "local_dir": "git-sample",
                        "visibility": "public",
                        "kind": "project",
                        "language_track": "en-primary",
                        "license": "Apache-2.0",
                    }
                ],
            }
            report = rs.audit_repo_standard(registry, ws)
            violations = report["repositories"][0]["violations"]
            self.assertIn("untracked_readme_image:README.md:assets/branding/overview.webp", violations)
            self.assertIn("unrendered_markdown_in_html:README.md:p", violations)
            self.assertNotIn("unrendered_markdown_in_html:README.md:td", violations)
            self.assertNotIn("untracked_readme_image:README.md:assets/branding/logo.webp", violations)

    def test_audit_repo_standard_supports_zh_single_and_ops_kind(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            ops_lab = ws / "ops-lab"
            ops_lab.mkdir(parents=True)
            (ops_lab / "README.md").write_text(
                "# Ops Lab\n\n本私有仓库用于课题组计算节点、存储集群与带外网络联合运维控制面及日常巡检脚本管理。\n",
                encoding="utf-8",
            )
            (ops_lab / "LICENSE").write_text(
                "Apache License\nVersion 2.0, January 2004\n   Copyright [yyyy] [name of copyright owner]\n",
                encoding="utf-8",
            )
            (ops_lab / "NOTICE").write_text("Copyright 2026 Example Contributors\n", encoding="utf-8")
            (ops_lab / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")

            ops_cloud = ws / "ops-cloud"
            (ops_cloud / "assets" / "branding").mkdir(parents=True)
            for fn in ("logo.webp", "overview.webp"):
                (ops_cloud / "assets" / "branding" / fn).write_bytes(b"RIFFxxxxWEBP")
            (ops_cloud / "README.md").write_text(
                '<picture><img src="assets/branding/logo.webp" alt="Cloud logo" width="132" /></picture>\n'
                '<picture><img src="assets/branding/overview.webp" alt="Overview" width="100%" /></picture>\n'
                "本私有仓库承载团队公共云、边缘门户与遥测组件的协同运维配置及自动化检查流程。\n",
                encoding="utf-8",
            )
            (ops_cloud / "LICENSE").write_text(
                "Apache License\nVersion 2.0, January 2004\n   Copyright [yyyy] [name of copyright owner]\n",
                encoding="utf-8",
            )
            (ops_cloud / "NOTICE").write_text("Copyright 2026 Example Contributors\n", encoding="utf-8")
            (ops_cloud / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")

            registry = {
                "standard_version": "opl_repo_standard.v1",
                "repositories": [
                    {
                        "repo": "example/ops-lab",
                        "slug": "ops-lab",
                        "local_dir": "ops-lab",
                        "visibility": "private",
                        "kind": "ops",
                        "language_track": "zh-single",
                        "license": "Apache-2.0",
                    },
                    {
                        "repo": "example/ops-cloud",
                        "slug": "ops-cloud",
                        "local_dir": "ops-cloud",
                        "visibility": "private",
                        "kind": "ops",
                        "language_track": "zh-single",
                        "license": "Apache-2.0",
                    },
                ],
            }
            clean_report = rs.audit_repo_standard(registry, ws)
            self.assertEqual(clean_report["summary"]["total_violations"], 0)
            self.assertEqual(clean_report["summary"]["passing_repositories"], 2)

            (ops_lab / "README.md").write_text("# Short EN\n", encoding="utf-8")
            (ops_lab / "README.en.md").write_text("# English\n", encoding="utf-8")
            (ops_lab / "README.zh-CN.md").write_text("# 中文\n", encoding="utf-8")
            (ops_lab / "AGENTS.md").unlink()
            bad_report = rs.audit_repo_standard(registry, ws)
            lab_v = bad_report["repositories"][0]["violations"]
            self.assertIn("unexpected_secondary_readme:README.en.md", lab_v)
            self.assertIn("unexpected_secondary_readme:README.zh-CN.md", lab_v)
            self.assertTrue(any(v.startswith("language_mismatch:zh-single(") for v in lab_v))
            self.assertIn("missing_file:AGENTS.md", lab_v)

    def test_audit_code_review_diff_flags_sm_r1_to_sm_r4_hazards(self) -> None:
        bad_diff = "\n".join(
            [
                "diff --git a/src/queue_worker.py b/src/queue_worker.py",
                "--- a/src/queue_worker.py",
                "+++ b/src/queue_worker.py",
                "@@ -10,4 +10,22 @@",
                '+TRANSITIONS = {"completed": {"running"}, "queued": {"running"}}',
                "+def process_item(state_path, staged_path):",
                "+    is_running = True",
                "+    is_paused = False",
                "+    is_retrying = False",
                '+    data = json.loads(state_path.read_text(encoding="utf-8"))',
                "+    await fetch_remote(data)",
                "+    staged_path.unlink()",
                '+    state_path.write_text(json.dumps(data), encoding="utf-8")',
                "+    try:",
                "+        sync_secondary_sink(data)",
                "+    except RuntimeError:",
                '+        status = "completed"',
            ]
        )
        report = rs.audit_code_review_diff(bad_diff)
        self.assertFalse(report["ok"])
        by_rule = report["summary"]["by_rule"]
        self.assertGreaterEqual(by_rule["SM-R1"], 1)
        self.assertGreaterEqual(by_rule["SM-R2"], 1)
        self.assertGreaterEqual(by_rule["SM-R3"], 1)
        self.assertEqual(by_rule["SM-R4"], 1)

    def test_audit_code_review_diff_accepts_explicit_atomic_cas_with_adversarial_tests(self) -> None:
        clean_diff = "\n".join(
            [
                "diff --git a/src/queue_worker.py b/src/queue_worker.py",
                "--- a/src/queue_worker.py",
                "+++ b/src/queue_worker.py",
                "@@ -10,4 +10,18 @@",
                '+TRANSITIONS = {"queued": {"running"}, "running": {"partial_synced", "completed"}}',
                "+def persist_verified(state_path, payload, expected_epoch, staged_path):",
                "+    with flock_exclusive(state_path):",
                "+        if payload['epoch'] != expected_epoch:",
                "+            return False",
                "+        with tempfile.NamedTemporaryFile('w', dir=state_path.parent, delete=False) as tmp_path:",
                "+            tmp_path.write(json.dumps(payload))",
                "+            tmp_path.flush()",
                "+            os.fsync(tmp_path.fileno())",
                "+        os.replace(tmp_path.name, state_path)",
                "+        if state_path.is_file():",
                "+            staged_path.unlink()",
                "+        return True",
                "diff --git a/tests/test_queue_worker.py b/tests/test_queue_worker.py",
                "--- a/tests/test_queue_worker.py",
                "+++ b/tests/test_queue_worker.py",
                "@@ -1,3 +1,12 @@",
                "+def test_concurrent_cas_and_stale_epoch_rejected():",
                "+    assert True",
                "+def test_interrupted_partial_resume_and_lease_renewal():",
                "+    assert True",
                "+def test_post_terminal_late_event_monotonic():",
                "+    assert True",
            ]
        )
        report = rs.audit_code_review_diff(clean_diff)
        self.assertTrue(report["ok"], report["findings"])
        self.assertEqual(report["summary"]["findings_count"], 0)
        signals = report["summary"]["adversarial_test_signals"]
        self.assertTrue(signals["concurrency_or_cas"])
        self.assertTrue(signals["interrupted_resume_or_lease"])
        self.assertTrue(signals["post_terminal_late_event"])

        with tempfile.TemporaryDirectory() as tmp:
            patch_file = Path(tmp) / "sample.patch"
            patch_file.write_text(bad_diff := (
                "diff --git a/src/store.py b/src/store.py\n"
                "--- a/src/store.py\n"
                "+++ b/src/store.py\n"
                "@@ -1,2 +1,3 @@\n"
                "+def save(config_path, raw):\n"
                "+    config_path.write_text(raw, encoding='utf-8')\n"
            ), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = rs.main(["audit-diff", "--diff-file", str(patch_file), "--fail-on-findings"])
            self.assertEqual(rc, 1)
            parsed = json.loads(buf.getvalue())
            self.assertGreaterEqual(parsed["summary"]["by_rule"]["SM-R2"], 1)

    def test_audit_code_review_diff_flags_se_r1_to_se_r5_hazards(self) -> None:
        se_bad_diff = "\n".join(
            [
                "diff --git a/src/runtime_daemon.mjs b/src/runtime_daemon.mjs",
                "--- a/src/runtime_daemon.mjs",
                "+++ b/src/runtime_daemon.mjs",
                "@@ -1,4 +1,14 @@",
                "+const seenEventIds = new Set();",
                "+function probeHost() {",
                "+  return spawnSync('git', ['status']);",
                "+}",
                "+setInterval(async () => {",
                "+  await fetch(endpointUrl);",
                "+}, 3000);",
                "+function retryDelay(attempt) {",
                "+  return 500 * (2 ** attempt);",
                "+}",
                "diff --git a/src/db_worker.py b/src/db_worker.py",
                "--- a/src/db_worker.py",
                "+++ b/src/db_worker.py",
                "@@ -1,3 +1,10 @@",
                "+def sync_db(db_path):",
                "+    conn = sqlite3.connect(db_path)",
                "+    conn.execute('PRAGMA journal_mode = WAL')",
                "+    conn.execute('PRAGMA synchronous = FULL')",
                "+    conn.execute('BEGIN IMMEDIATE')",
                "+    subprocess.run(['ps', '-axo', 'pid'])",
                "+    conn.execute('COMMIT')",
            ]
        )
        report = rs.audit_code_review_diff(se_bad_diff)
        self.assertFalse(report["ok"])
        by_rule = report["summary"]["by_rule"]
        self.assertGreaterEqual(by_rule["SE-R1"], 1)
        self.assertGreaterEqual(by_rule["SE-R2"], 1)
        self.assertGreaterEqual(by_rule["SE-R3"], 1)
        self.assertGreaterEqual(by_rule["SE-R4"], 1)
        self.assertGreaterEqual(by_rule["SE-R5"], 1)

    def test_concurrent_rotate_memory_serializes_under_patrol_state_lock(self) -> None:
        from concurrent.futures import ThreadPoolExecutor

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mem = root / "memory.md"
            hist = root / "history"
            sections = [f"# Run {i}\n\n" + ("y" * 180) + "\n\n" for i in range(1, 9)]
            mem.write_text("# repo-steward Compact Memory (Rolling)\n\n" + "".join(sections), encoding="utf-8")

            with ThreadPoolExecutor(max_workers=4) as pool:
                futures = [
                    pool.submit(
                        rs.rotate_memory_file,
                        mem,
                        hist,
                        max_bytes=600,
                        keep_sections=2,
                        today=date(2026, 12, 11),
                    )
                    for _ in range(4)
                ]
                outcomes = [f.result() for f in futures]

            rotated_runs = [o for o in outcomes if o["rotated"]]
            self.assertEqual(len(rotated_runs), 1)
            self.assertTrue((root / ".patrol-state.lock").is_file())
            final_mem = mem.read_text(encoding="utf-8")
            self.assertIn("# Run 7", final_mem)
            self.assertIn("# Run 8", final_mem)
            self.assertNotIn("# Run 1", final_mem)

    def test_native_rust_code_audit_parity_and_multiline_scope_precision(self) -> None:
        sample_diff = "\n".join(
            [
                "diff --git a/src/worker.py b/src/worker.py",
                "--- a/src/worker.py",
                "+++ b/src/worker.py",
                "@@ -1,2 +1,18 @@",
                '+"""',
                "+config_path.write_text('inside multiline docstring should not trigger SM-R2')",
                '+"""',
                "+def run_bounded_git():",
                "+    return subprocess.run(",
                "+        ['git', 'status'],",
                "+        check=False,",
                "+        capture_output=True,",
                "+        text=True,",
                "+        cwd='/tmp',",
                "+        env={},",
                "+        timeout=20,",
                "+    )",
            ]
        )
        py_fallback = rs._python_audit_code_review_diff(sample_diff)
        self.assertEqual(py_fallback["schema"], rs.REVIEW_CHECKS_SCHEMA)

        if rs._resolve_native_code_audit_bin() is not None:
            native_res = rs.audit_code_review_diff(sample_diff)
            self.assertTrue(native_res["ok"], native_res["findings"])
            self.assertEqual(native_res["summary"].get("engine"), "opl-code-audit-rust")

        with mock.patch.dict(rs.os.environ, {"REPO_STEWARD_DISABLE_NATIVE": "1"}):
            self.assertIsNone(rs._resolve_native_code_audit_bin())

    def test_audit_ci_workflows_flags_hygiene_regressions_and_accepts_clean_yaml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad_wf_dir = root / "bad-repo" / ".github" / "workflows"
            bad_wf_dir.mkdir(parents=True)
            (bad_wf_dir / "ci.yml").write_text(
                "\n".join(
                    [
                        "name: CI",
                        "on:",
                        "  push:",
                        "  pull_request:",
                        "env:",
                        "  FORCE_JAVASCRIPT_ACTIONS_TO_NODE24: true",
                        "jobs:",
                        "  build:",
                        "    runs-on: ubuntu-22.04",
                        "    steps:",
                        "      - uses: actions/checkout@v4",
                        "      - uses: actions/upload-artifact@v4",
                        "        with:",
                        "          name: out",
                        "          path: dist/",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            clean_wf_dir = root / "clean-repo" / ".github" / "workflows"
            clean_wf_dir.mkdir(parents=True)
            (clean_wf_dir / "ci.yml").write_text(
                "\n".join(
                    [
                        "name: CI",
                        "on:",
                        "  push:",
                        "    branches: [main]",
                        "  pull_request:",
                        "permissions:",
                        "  contents: read",
                        "concurrency:",
                        "  group: ${{ github.workflow }}-${{ github.ref }}",
                        "  cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}",
                        "jobs:",
                        "  check:",
                        "    runs-on: ubuntu-slim",
                        "    timeout-minutes: 10",
                        "    steps:",
                        "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1",
                        "      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2",
                        "        with:",
                        "          name: out",
                        "          path: dist/",
                        "          retention-days: 7",
                        "  delegate:",
                        "    uses: org/central/.github/workflows/reusable.yml@0123456789abcdef0123456789abcdef01234567",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            report = rs.audit_ci_workflows([root / "bad-repo", root / "clean-repo"])
            self.assertEqual(report["schema"], rs.CI_HYGIENE_SCHEMA)
            self.assertEqual(report["summary"]["workflows"], 2)
            by_rule = report["summary"]["by_rule"]
            for expected_rule in (
                "missing_permissions",
                "missing_concurrency",
                "unfiltered_push_pull_request",
                "legacy_node24_env",
                "legacy_action_tag",
                "deprecated_runner",
                "missing_timeout",
                "missing_artifact_retention",
            ):
                self.assertGreaterEqual(by_rule.get(expected_rule, 0), 1, expected_rule)
            clean_findings = [f for f in report["findings"] if f["repo"] == "clean-repo"]
            self.assertEqual(clean_findings, [])

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = rs.main(["audit-ci", "--repo-dir", str(root / "bad-repo"), "--fail-on-findings"])
            self.assertEqual(rc, 1)

    def test_test_and_ci_anti_regression_gates_parity_across_rust_and_python(self) -> None:
        import subprocess

        bad_diff = "\n".join(
            [
                "diff --git a/pyproject.toml b/pyproject.toml",
                "--- a/pyproject.toml",
                "+++ b/pyproject.toml",
                "@@ -1,2 +1,4 @@",
                " [project]",
                ' name = "demo"',
                "+[tool.pytest.ini_options]",
                '+testpaths = ["tests"]',
                "diff --git a/tests/test_phase3_cutover.py b/tests/test_phase3_cutover.py",
                "new file mode 100644",
                "--- /dev/null",
                "+++ b/tests/test_phase3_cutover.py",
                "@@ -0,0 +1,2 @@",
                "+def test_ok():",
                "+    assert True",
                "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml",
                "new file mode 100644",
                "--- /dev/null",
                "+++ b/.github/workflows/ci.yml",
                "@@ -0,0 +1,9 @@",
                "+name: CI",
                "+on:",
                "+  push:",
                "+    branches: [main]",
                "+  pull_request:",
                "+concurrency:",
                "+  group: ci-${{ github.ref }}",
                "+  cancel-in-progress: true",
            ]
        )
        py_res = rs._python_audit_code_review_diff(bad_diff)
        self.assertFalse(py_res["ok"])
        self.assertEqual(py_res["summary"]["by_rule"]["TEST-R1"], 1)
        self.assertEqual(py_res["summary"]["by_rule"]["TEST-R2"], 1)
        self.assertGreaterEqual(py_res["summary"]["by_rule"]["CI-R1"], 1)

        if rs._resolve_native_code_audit_bin() is not None:
            native_res = rs.audit_code_review_diff(bad_diff)
            self.assertFalse(native_res["ok"])
            self.assertEqual(native_res["summary"]["by_rule"]["TEST-R1"], 1)
            self.assertEqual(native_res["summary"]["by_rule"]["TEST-R2"], 1)
            self.assertGreaterEqual(native_res["summary"]["by_rule"]["CI-R1"], 1)

        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp) / "sample-py"
            (repo_dir / ".github" / "workflows").mkdir(parents=True)
            (repo_dir / "tests").mkdir(parents=True)
            subprocess.run(["git", "init", "-q"], cwd=str(repo_dir), check=True)
            (repo_dir / "pyproject.toml").write_text(
                '[project]\nname = "demo"\nversion = "0.1.0"\n[project.optional-dependencies]\ndev = ["pytest>=8.0"]\n',
                encoding="utf-8",
            )
            (repo_dir / "tests" / "test_mwp4_sync.py").write_text("def test_x():\n    assert True\n", encoding="utf-8")
            (repo_dir / ".github" / "workflows" / "ci.yml").write_text(
                "name: CI\non:\n  push:\n    branches: [main]\n  pull_request:\npermissions:\n  contents: read\nconcurrency:\n  group: ci-${{ github.ref }}\n  cancel-in-progress: true\njobs:\n  test:\n    runs-on: ubuntu-slim\n    timeout-minutes: 10\n    steps:\n      - run: pytest -q\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "-A"], cwd=str(repo_dir), check=True)

            ci_rep = rs.audit_ci_workflows([repo_dir])
            self.assertEqual(ci_rep["summary"]["by_rule"].get("unprotected_main_concurrency"), 1)

            py_hyg = rs._python_audit_repo_hygiene(repo_dir, check_public=False)
            self.assertFalse(py_hyg["ok"])
            py_rules = {f["rule"] for f in py_hyg["findings"]}
            self.assertIn("TEST-PYTEST-NORECURSEDIRS", py_rules)
            self.assertIn("TEST-MILESTONE-NAMING", py_rules)
            self.assertIn("CI-UNPROTECTED-MAIN-CANCEL", py_rules)

            if rs._resolve_native_code_audit_bin() is not None:
                nat_hyg = rs.audit_repo_hygiene(repo_dir, check_public=False)
                self.assertFalse(nat_hyg["ok"])
                self.assertEqual({f["rule"] for f in nat_hyg["findings"]}, py_rules)

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = rs.main(["audit-hygiene", "--repo-dir", str(repo_dir), "--fail-on-findings"])
            self.assertEqual(rc, 1)

    def test_slimming_wave_hygiene_and_diff_guards_parity(self) -> None:
        bad_diff = "\n".join(
            [
                "diff --git a/.github/workflows/dependabot-auto-merge.yml b/.github/workflows/dependabot-auto-merge.yml",
                "new file mode 100644",
                "--- /dev/null",
                "+++ b/.github/workflows/dependabot-auto-merge.yml",
                "@@ -0,0 +1,6 @@",
                "+name: Dependabot Auto-Merge",
                "+on:",
                "+  pull_request_target:",
                "+concurrency:",
                "+  group: dep-${{ github.ref }}",
                "+  cancel-in-progress: ${{ github.event_name == 'pull_request_target' }}",
                "diff --git a/Sources/Bridge/AXServer.swift b/Sources/Bridge/AXServer.swift",
                "new file mode 100644",
                "--- /dev/null",
                "+++ b/Sources/Bridge/AXServer.swift",
                "@@ -0,0 +1,3 @@",
                "+let fd = socket(AF_UNIX, SOCK_STREAM, 0)",
                "+let rc = listen(fd, 16)",
                "",
            ]
        )
        py_diff = rs._python_audit_code_review_diff(bad_diff)
        self.assertFalse(py_diff["ok"])
        self.assertGreaterEqual(py_diff["summary"]["by_rule"].get("CI-R1", 0), 1)
        self.assertEqual(py_diff["summary"]["by_rule"].get("SE-R1", 0), 1)

        if rs._resolve_native_code_audit_bin() is not None:
            nat_diff = rs.audit_code_review_diff(bad_diff)
            self.assertFalse(nat_diff["ok"])
            self.assertGreaterEqual(nat_diff["summary"]["by_rule"].get("CI-R1", 0), 1)
            self.assertEqual(nat_diff["summary"]["by_rule"].get("SE-R1", 0), 1)

        with tempfile.TemporaryDirectory() as tmp:
            import subprocess

            repo_dir = Path(tmp) / "sample-pkg"
            (repo_dir / ".github" / "workflows").mkdir(parents=True)
            (repo_dir / "tools").mkdir(parents=True)
            subprocess.run(["git", "init", "-q"], cwd=str(repo_dir), check=True)
            (repo_dir / ".github" / "workflows" / "verify.yml").write_text(
                "name: Verify Assets\non:\n  push:\n    branches: [main]\n  pull_request:\nconcurrency:\n  group: ci-${{ github.ref }}\n  cancel-in-progress: ${{ github.event_name == 'pull_request' }}\njobs:\n  test:\n    runs-on: ubuntu-slim\n    steps:\n      - run: echo ok\n",
                encoding="utf-8",
            )
            (repo_dir / ".github" / "workflows" / "dependabot-auto-merge.yml").write_text(
                "name: Dependabot Auto-Merge\non:\n  pull_request_target:\n  workflow_run:\n    workflows: [\"CI\"]\n    types: [completed]\nconcurrency:\n  group: dep-${{ github.ref }}\n  cancel-in-progress: ${{ github.event_name == 'pull_request_target' }}\njobs:\n  merge:\n    runs-on: ubuntu-slim\n    steps:\n      - run: echo merge\n",
                encoding="utf-8",
            )
            (repo_dir / "tools" / "query_assets.py").write_text(
                "from pathlib import Path\nfrom urllib import error as urlerror\nfrom pkg import CmdErr as _v4_cmd_err\nROOT = Path(__file__).parents[1] / '.ci-deps/opl-autocast/runtime'\ntry:\n    pass\nexcept (_V4_cmd_err, urlerror.URLError) as exc:\n    pass\n",
                encoding="utf-8",
            )
            (repo_dir / "opl-package.json").write_text(
                json.dumps(
                    {
                        "schema_version": "opl.package.v2",
                        "provides": {
                            "skills": [{"id": "demo", "path": "./skills/missing-skill"}],
                            "contribution_handler": {
                                "kind": "cli",
                                "argv": ["python3", "tools/query_assets.py", "--app-review"],
                            },
                        },
                    }
                ),
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "-A"], cwd=str(repo_dir), check=True)

            expected_rules = {
                "CI-DEPENDABOT-PR-TARGET",
                "CI-WORKFLOW-RUN-ORPHAN",
                "OPL-PKG-ENTRYPOINT-MISSING",
                "OPL-PKG-CI-DEPS-COUPLED",
                "PY-EXCEPT-ALIAS-TYPO",
            }
            py_hyg = rs._python_audit_repo_hygiene(repo_dir, check_public=False)
            self.assertFalse(py_hyg["ok"])
            self.assertEqual({f["rule"] for f in py_hyg["findings"]}, expected_rules)

            if rs._resolve_native_code_audit_bin() is not None:
                nat_hyg = rs.audit_repo_hygiene(repo_dir, check_public=False)
                self.assertFalse(nat_hyg["ok"])
                self.assertEqual({f["rule"] for f in nat_hyg["findings"]}, expected_rules)


if __name__ == "__main__":
    unittest.main()


