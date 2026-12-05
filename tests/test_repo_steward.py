#!/usr/bin/env python3
"""Offline unit tests for Repo Steward deterministic CLI."""

from contextlib import redirect_stdout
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


if __name__ == "__main__":
    unittest.main()
