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
