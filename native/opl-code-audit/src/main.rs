use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{self, Command};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

const REVIEW_CHECKS_SCHEMA: &str = "repo-steward.review-checks.v1";

fn utc_now_iso() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (h, m, s) = (sod / 3600, (sod % 3600) / 60, sod % 60);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if mo <= 2 { y + 1 } else { y };
    format!("{year:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

struct AuditRegexes {
    hunk_header: Regex,
    terminal_map_regression: Regex,
    terminal_branch_guard: Regex,
    negated_guard: Regex,
    active_state_assign: Regex,
    epoch_reset_guard: Regex,
    bool_lifecycle_flag: Regex,
    explicit_state_decl: Regex,
    direct_trunc_write: Regex,
    state_target_hint: Regex,
    atomic_write_guard: Regex,
    state_read: Regex,
    async_suspend: Regex,
    state_write_any: Regex,
    concurrency_guard: Regex,
    watermark_or_reap: Regex,
    temp_cleanup_hint: Regex,
    durable_sink_write: Regex,
    readback_verify_hint: Regex,
    except_or_catch: Regex,
    terminal_success_assign: Regex,
    stateful_code_signal: Regex,
    adv_concurrency: Regex,
    adv_resume: Regex,
    adv_terminal: Regex,
    se_subproc_or_http: Regex,
    se_swift_wait: Regex,
    se_pipe_drain: Regex,
    se_node_sync_exec: Regex,
    se_cli_script_path: Regex,
    se_sqlite_open: Regex,
    se_sqlite_wal_full: Regex,
    se_begin_immediate: Regex,
    se_tx_end: Regex,
    se_slow_external_io: Regex,
    se_poll_interval: Regex,
    se_backoff_pow: Regex,
    se_jitter_hint: Regex,
    se_unbounded_dedup: Regex,
    se_bound_hint: Regex,
}

fn rules() -> &'static AuditRegexes {
    static RULES: OnceLock<AuditRegexes> = OnceLock::new();
    RULES.get_or_init(|| {
        let term = r"(?:completed|succeeded|cancelled|canceled|aborted|archived|closed|expired|revoked|superseded)";
        let act = r"(?:pending|queued|running|active|in_progress|retrying|leased|processing)";
        AuditRegexes {
            hunk_header: Regex::new(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@").unwrap(),
            terminal_map_regression: Regex::new(&format!(
                r#"(?i)["'.]?\b{term}\b["']?\s*(?::|=>)\s*[\[{{"'][^\n#]*\b{act}\b"#
            ))
            .unwrap(),
            terminal_branch_guard: Regex::new(&format!(
                r#"(?i)\b(?:state|status|phase)\b[^\n#]*(?:==|\bin\b|\bcase\b|\bmatches!\b)[^\n#]*\b{term}\b"#
            ))
            .unwrap(),
            negated_guard: Regex::new(r"(?:!=|\bnot\s+in\b)").unwrap(),
            active_state_assign: Regex::new(&format!(
                r#"(?i)\b(?:state|status|phase)\b\s*=\s*["'.]?\b{act}\b"#
            ))
            .unwrap(),
            epoch_reset_guard: Regex::new(
                r"(?i)\b(?:epoch|generation|attempt|new_run|reopen|fork|clone|reset_run)\b",
            )
            .unwrap(),
            bool_lifecycle_flag: Regex::new(
                r"\b((?:is|has)_(?:pending|queued|running|active|paused|retrying|closing|completed|succeeded|failed|cancelled|canceled|archived|leased|expired)|(?:is|has)(?:Pending|Queued|Running|Active|Paused|Retrying|Closing|Completed|Succeeded|Failed|Cancelled|Canceled|Archived|Leased|Expired))\b\s*(?::|=)",
            )
            .unwrap(),
            explicit_state_decl: Regex::new(
                r#"\b(?:enum\s+\w*(?:State|Status|Phase)|(?:state|status|phase)\s*(?::|=)\s*["'.A-Za-z_])"#,
            )
            .unwrap(),
            direct_trunc_write: Regex::new(
                r#"(?:\.(?:write_text|write_bytes)\s*\(|\b(?:writeFileSync|os\.WriteFile|ioutil\.WriteFile|fs::write)\s*\(|\b(?:fs|fsPromises|promises)\.writeFile\s*\(|\batomically:\s*false\b|\bopen\s*\([^)\n]*,\s*["']w["'])"#,
            )
            .unwrap(),
            state_target_hint: Regex::new(
                r"(?i)(?:state|config|manifest|ledger|cursor|watermark|checkpoint|registry|session|snapshot|lease|store|policy|preferences|\.(?:json|toml|plist|ya?ml)\b)",
            )
            .unwrap(),
            atomic_write_guard: Regex::new(
                r"(?:NamedTemporaryFile|os\.replace|fs\.rename|renameSync|fs::rename|renameat|atomically:\s*true|_write_text_atomic|write_atomic|atomic_write|atomicWrite|writeJsonAtomic|\.tmp\b|temp_path|tmp_path)",
            )
            .unwrap(),
            state_read: Regex::new(
                r"(?:\.(?:read_text|read_bytes)\s*\(|\breadFile(?:Sync)?\s*\(|\bfs::read_to_string\s*\(|\bjson\.loads\s*\(|\bJSON\.parse\s*\()",
            )
            .unwrap(),
            async_suspend: Regex::new(
                r"(?:\bawait\b|\.await\b|\bsubprocess\.|\bfetch\s*\(|\btime\.sleep\s*\(|\basyncio\.sleep\s*\()",
            )
            .unwrap(),
            state_write_any: Regex::new(
                r"(?:\.(?:write_text|write_bytes)\s*\(|\bwriteFile(?:Sync)?\s*\(|\bfs::write\s*\(|\bos\.replace\s*\(|_write_text_atomic|write_atomic|atomicWrite)",
            )
            .unwrap(),
            concurrency_guard: Regex::new(
                r"(?i)(?:\bflock\b|\bfcntl\b|\bLock\b|\block\b|BEGIN\s+IMMEDIATE|\bexpected_|\bversion\b|\bepoch\b|\bcas\b|compare_and_swap|\betag\b)",
            )
            .unwrap(),
            watermark_or_reap: Regex::new(
                r"(?:\b(?:cursor|watermark|last_applied|applied_version)\b\s*[+\-]?=|\back\s*\(|\.(?:unlink|removeItem)\s*\(|\bos\.(?:remove|unlink)\s*\(|\bshutil\.rmtree\s*\(|\bfs\.rm(?:Sync)?\s*\(|\bfs::remove_(?:file|dir_all)\s*\()",
            )
            .unwrap(),
            temp_cleanup_hint: Regex::new(r"(?i)(?:\b(?:tmp|temp|staging_tmp|scratch)\b|\btmp_[a-z0-9_]*|[a-z0-9_]*_tmp\b)").unwrap(),
            durable_sink_write: Regex::new(
                r"(?:\bos\.replace\s*\(|\bfs::rename\s*\(|_write_text_atomic|write_atomic|atomicWrite|\.(?:write_text|write_bytes)\s*\(|\bwriteFile(?:Sync)?\s*\(|\bcommit\s*\(|\bupload|\bsave\s*\()",
            )
            .unwrap(),
            readback_verify_hint: Regex::new(
                r"(?i)(?:\breadback\b|\bverified\b|\breceipt\b|\bexists\s*\(|\bis_file\s*\(|\bsha256\b|\bstat\s*\()",
            )
            .unwrap(),
            except_or_catch: Regex::new(r"^\s*(?:except\b|catch\s*\(|Err\s*\()").unwrap(),
            terminal_success_assign: Regex::new(
                r#"(?i)\b(?:state|status|phase)\b\s*=\s*["'.]?\b(?:completed|succeeded)\b"#,
            )
            .unwrap(),
            stateful_code_signal: Regex::new(
                r"(?i)(?:\bos\.replace\s*\(|\bos\.fsync\s*\(|\bsync_all\s*\(|\bflock\b|BEGIN\s+IMMEDIATE|\btransitions\b|\bstate_machine\b|\bwatermark\b|\blease_until\b|\blease_expires\b|\bpartial_[a-z_]+\b|\bexpected_epoch\b|\bexpected_version\b)",
            )
            .unwrap(),
            adv_concurrency: Regex::new(
                r"(?i)(?:concurrent|race|\bcas\b|lock|conflict|stale_epoch|version_mismatch|parallel)",
            )
            .unwrap(),
            adv_resume: Regex::new(
                r"(?i)(?:resume|idempoten|interrupted|partial_|lease|timeout|crash|recover|retry)",
            )
            .unwrap(),
            adv_terminal: Regex::new(
                r"(?i)(?:terminal|late_event|out_of_order|zombie|resurrect|monotonic|tombstone|after_cancel|after_complete)",
            )
            .unwrap(),
            se_subproc_or_http: Regex::new(
                r"(?:\bsubprocess\.(?:run|check_output|check_call)\s*\(|\brequests\.(?:get|post|put|delete|patch|head)\s*\()",
            )
            .unwrap(),
            se_swift_wait: Regex::new(r"\.waitUntilExit\s*\(").unwrap(),
            se_pipe_drain: Regex::new(
                r"(?:readDataToEndOfFile|readabilityHandler|DispatchGroup|PhotoStewardProcessRunner|runBounded|timeout)",
            )
            .unwrap(),
            se_node_sync_exec: Regex::new(
                r"\b(?:spawnSync|execSync|execFileSync|appendFileSync)\s*\(",
            )
            .unwrap(),
            se_cli_script_path: Regex::new(r"(?i)(?:^|/)(?:scripts|tools|bin|migrations|benchmarks)/")
                .unwrap(),
            se_sqlite_open: Regex::new(
                r"(?:\bsqlite3\.connect\s*\(|\bnew\s+DatabaseSync\s*\(|\bConnection::open\s*\()",
            )
            .unwrap(),
            se_sqlite_wal_full: Regex::new(r"(?i)PRAGMA\s+synchronous\s*=\s*FULL").unwrap(),
            se_begin_immediate: Regex::new(r#"(?i)["'`]\s*BEGIN\s+IMMEDIATE\b"#).unwrap(),
            se_tx_end: Regex::new(r"(?i)\b(?:COMMIT|ROLLBACK)\b").unwrap(),
            se_slow_external_io: Regex::new(
                r"(?:\bsubprocess\.|\bexecFile(?:Sync)?\s*\(|\bspawn(?:Sync)?\s*\(|\bfetch\s*\(|\brequests\.)",
            )
            .unwrap(),
            se_poll_interval: Regex::new(r"\bsetInterval\s*\(").unwrap(),
            se_backoff_pow: Regex::new(r"(?:\*\*\s*attempt|Math\.pow\s*\(\s*2\s*,|1\s*<<\s*attempt)")
                .unwrap(),
            se_jitter_hint: Regex::new(r"(?i)(?:jitter|random|uniform|rand\.)").unwrap(),
            se_unbounded_dedup: Regex::new(
                r"\b(?:seen[A-Za-z0-9_]*|dedup[A-Za-z0-9_]*|processed_ids|processedIds)\s*(?::[^=]+)?=\s*(?:new\s+Set\s*\(\)|set\s*\(\)|Set<[^>]+>\(\)|HashSet::new\s*\(\))",
            )
            .unwrap(),
            se_bound_hint: Regex::new(
                r"(?i)(?:MAX_|max_size|maxEntries|capacity|Bounded|prune|evict|\.delete\s*\(|\.pop\s*\(|\.clear\s*\()",
            )
            .unwrap(),
        }
    })
}

#[derive(Serialize)]
struct Finding {
    rule_id: String,
    severity: String,
    file: String,
    line: usize,
    snippet: String,
    rationale: String,
}

struct DiffFile {
    path: String,
    deleted: bool,
    hunks: Vec<Vec<(usize, String)>>,
}

fn parse_unified_diff(diff_text: &str) -> Vec<DiffFile> {
    let re_hunk = &rules().hunk_header;
    let mut files: Vec<DiffFile> = Vec::new();
    let mut cur_hunk_idx: Option<usize> = None;
    let mut new_line_no: usize = 0;

    for raw_line in diff_text.lines() {
        if let Some(rest) = raw_line.strip_prefix("diff --git ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            let last = parts.last().copied().unwrap_or("");
            let b_path = last.strip_prefix("b/").unwrap_or(last).to_string();
            files.push(DiffFile {
                path: b_path,
                deleted: false,
                hunks: Vec::new(),
            });
            cur_hunk_idx = None;
            continue;
        }
        if let Some(target_raw) = raw_line.strip_prefix("+++ ") {
            let target = target_raw.trim();
            if target == "/dev/null" {
                if let Some(f) = files.last_mut() {
                    f.deleted = true;
                }
            } else {
                let clean = target.strip_prefix("b/").unwrap_or(target).to_string();
                if let Some(f) = files.last_mut() {
                    f.path = clean;
                } else {
                    files.push(DiffFile {
                        path: clean,
                        deleted: false,
                        hunks: Vec::new(),
                    });
                }
            }
            continue;
        }
        if raw_line.starts_with("--- ") {
            continue;
        }
        if let Some(caps) = re_hunk.captures(raw_line) {
            if files.is_empty() {
                files.push(DiffFile {
                    path: "<unknown>".to_string(),
                    deleted: false,
                    hunks: Vec::new(),
                });
            }
            new_line_no = caps[1].parse::<usize>().unwrap_or(1);
            let f = files.last_mut().unwrap();
            f.hunks.push(Vec::new());
            cur_hunk_idx = Some(f.hunks.len() - 1);
            continue;
        }
        let Some(h_idx) = cur_hunk_idx else {
            continue;
        };
        if let Some(added) = raw_line.strip_prefix('+') {
            if !raw_line.starts_with("+++") {
                files.last_mut().unwrap().hunks[h_idx].push((new_line_no, added.to_string()));
                new_line_no += 1;
            }
        } else if raw_line.starts_with('-') && !raw_line.starts_with("---") {
            continue;
        } else if !raw_line.starts_with('\\') {
            new_line_no += 1;
        }
    }

    files
        .into_iter()
        .filter(|f| !f.deleted && f.path != "/dev/null")
        .collect()
}

fn is_test_file_path(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    let norm = norm.trim_start_matches("./");
    let parts: Vec<&str> = norm.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() > 1 {
        for p in &parts[..parts.len() - 1] {
            let pl = p.to_ascii_lowercase();
            if matches!(
                pl.as_str(),
                "test" | "tests" | "__tests__" | "spec" | "specs"
            ) || pl.ends_with("tests")
            {
                return true;
            }
        }
    }
    let name = parts.last().copied().unwrap_or("");
    let lower = name.to_ascii_lowercase();
    lower.starts_with("test_")
        || lower.contains("_test.")
        || lower.contains(".test.")
        || lower.contains(".spec.")
        || name.ends_with("Tests.swift")
}

fn is_vendored_path(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    let norm = norm.trim_start_matches("./");
    [
        "vendor/",
        "_vendor/",
        "third_party/",
        "node_modules/",
        "repos/",
        "packaged-runtimes/",
        ".local/",
    ]
    .iter()
    .any(|prefix| norm.starts_with(prefix) || norm.contains(&format!("/{prefix}")))
}

fn is_milestone_test_filename(rel_path: &str) -> bool {
    static MILESTONE_RE: OnceLock<Regex> = OnceLock::new();
    let re = MILESTONE_RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:^|[_.-])(?:phase[-_]?\d+|wave[-_]?\d+|gate[-_]?\d+|m?wp[-_]?\d+|sprint[-_]?\d+|milestone[-_]?\d+|pr[-_]?\d{2,}|issue[-_]?\d+|ticket[-_]?\d+|v0\d{2,}|w\d+(?:[-_.]|$))(?:[_.-]|$)",
        )
        .unwrap()
    });
    let base = Path::new(rel_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    re.is_match(base)
}

fn is_workflow_file_path(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    let norm = norm.trim_start_matches("./");
    if let Some(rest) = norm.strip_prefix(".github/workflows/") {
        !rest.contains('/') && (rest.ends_with(".yml") || rest.ends_with(".yaml"))
    } else {
        false
    }
}

fn strip_yaml_comment(line: &str) -> String {
    let mut in_single = false;
    let mut in_double = false;
    for (idx, ch) in line.char_indices() {
        if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if ch == '"' && !in_single {
            in_double = !in_double;
        } else if ch == '#' && !in_single && !in_double {
            return line[..idx].to_string();
        }
    }
    line.to_string()
}

struct WorkflowConcurrencyEval {
    has_push: bool,
    has_pr: bool,
    has_release: bool,
    push_filtered: bool,
    push_targets_default: bool,
    has_top_concurrency: bool,
    top_uncond_cancel_true: bool,
}

fn evaluate_workflow_concurrency_and_triggers(raw_yaml: &str) -> WorkflowConcurrencyEval {
    static TOP_CONC_RE: OnceLock<Regex> = OnceLock::new();
    static TOP_ON_RE: OnceLock<Regex> = OnceLock::new();
    static CANCEL_TRUE_RE: OnceLock<Regex> = OnceLock::new();
    static WORD_PUSH_RE: OnceLock<Regex> = OnceLock::new();
    static WORD_REL_RE: OnceLock<Regex> = OnceLock::new();
    static DEFAULT_BR_RE: OnceLock<Regex> = OnceLock::new();
    static DEFAULT_ONLY_RE: OnceLock<Regex> = OnceLock::new();

    let top_conc_re = TOP_CONC_RE.get_or_init(|| Regex::new(r"^\s{0,6}concurrency\s*:").unwrap());
    let top_on_re = TOP_ON_RE.get_or_init(|| Regex::new(r#"^(?:'on'|"on"|on)\s*:"#).unwrap());
    let cancel_true_re =
        CANCEL_TRUE_RE.get_or_init(|| Regex::new(r"(?i)^cancel-in-progress\s*:\s*true\s*$").unwrap());
    let word_push_re = WORD_PUSH_RE.get_or_init(|| Regex::new(r"\bpush\b").unwrap());
    let word_rel_re = WORD_REL_RE.get_or_init(|| Regex::new(r"\brelease\b").unwrap());
    let default_br_re = DEFAULT_BR_RE.get_or_init(|| Regex::new(r"\b(?:main|master)\b|\*").unwrap());
    let default_only_re = DEFAULT_ONLY_RE.get_or_init(|| Regex::new(r"\b(?:main|master)\b").unwrap());

    let mut has_top_concurrency = false;
    let mut top_uncond_cancel_true = false;
    let mut has_pr = false;
    let mut has_push = false;
    let mut has_release = false;
    let mut push_filtered = false;
    let mut push_has_branches = false;
    let mut push_has_tags = false;
    let mut push_mentions_default = false;
    let mut push_ignores_default = false;

    let mut in_top_conc = false;
    let mut conc_ind = 0usize;
    let mut in_on = false;
    let mut on_ind = 0usize;
    let mut in_push = false;
    let mut push_ind = 0usize;
    let mut in_branches = false;
    let mut in_branches_ignore = false;
    let mut br_ind = 0usize;

    for raw_ln in raw_yaml.lines() {
        let ln_clean = strip_yaml_comment(raw_ln);
        let ln = ln_clean.trim_end();
        let st = ln.trim();
        if st.is_empty() {
            continue;
        }
        let ind = ln.len() - ln.trim_start_matches(' ').len();

        if top_conc_re.is_match(ln) {
            has_top_concurrency = true;
            in_top_conc = true;
            conc_ind = ind;
            continue;
        }
        if in_top_conc {
            if ind <= conc_ind {
                in_top_conc = false;
            } else if cancel_true_re.is_match(st) {
                top_uncond_cancel_true = true;
            }
        }

        if top_on_re.is_match(ln) {
            in_on = true;
            on_ind = ind;
            let inline = ln.split_once(':').map(|(_, r)| r.trim()).unwrap_or("");
            if inline.contains("pull_request") {
                has_pr = true;
            }
            if word_push_re.is_match(inline) {
                has_push = true;
            }
            if word_rel_re.is_match(inline) {
                has_release = true;
            }
            continue;
        }

        if in_on {
            if ind <= on_ind {
                in_on = false;
                in_push = false;
                in_branches = false;
                in_branches_ignore = false;
            } else if st.starts_with("pull_request:")
                || st == "pull_request"
                || st.starts_with("pull_request_target:")
                || st == "pull_request_target"
            {
                has_pr = true;
                in_push = false;
            } else if st.starts_with("release:") || st == "release" {
                has_release = true;
                in_push = false;
            } else if let Some(after_push) = st.strip_prefix("push:") {
                has_push = true;
                in_push = true;
                push_ind = ind;
                in_branches = false;
                in_branches_ignore = false;
                let aft = after_push.trim();
                if !aft.is_empty() {
                    push_filtered = true;
                    if default_only_re.is_match(aft) {
                        push_mentions_default = true;
                    }
                }
            } else if in_push {
                if ind <= push_ind {
                    in_push = false;
                    in_branches = false;
                    in_branches_ignore = false;
                } else if let Some(aft) = st.strip_prefix("branches:") {
                    push_filtered = true;
                    push_has_branches = true;
                    in_branches = true;
                    in_branches_ignore = false;
                    br_ind = ind;
                    if default_br_re.is_match(aft) {
                        push_mentions_default = true;
                    }
                } else if let Some(aft) = st.strip_prefix("branches-ignore:") {
                    push_filtered = true;
                    in_branches = false;
                    in_branches_ignore = true;
                    br_ind = ind;
                    if default_only_re.is_match(aft) {
                        push_ignores_default = true;
                    }
                } else if st.starts_with("tags:") {
                    push_filtered = true;
                    push_has_tags = true;
                    in_branches = false;
                    in_branches_ignore = false;
                } else if st.starts_with("tags-ignore:")
                    || st.starts_with("paths:")
                    || st.starts_with("paths-ignore:")
                {
                    push_filtered = true;
                    in_branches = false;
                    in_branches_ignore = false;
                } else if in_branches && ind > br_ind {
                    if default_br_re.is_match(st) {
                        push_mentions_default = true;
                    }
                } else if in_branches_ignore && ind > br_ind && default_only_re.is_match(st) {
                    push_ignores_default = true;
                }
            } else if ind <= on_ind + 2 {
                in_push = false;
            }
        }
    }

    let push_targets_default = has_push
        && !push_ignores_default
        && (push_mentions_default || (!push_has_branches && !push_has_tags));

    WorkflowConcurrencyEval {
        has_push,
        has_pr,
        has_release,
        push_filtered,
        push_targets_default,
        has_top_concurrency,
        top_uncond_cancel_true,
    }
}

fn trim_yaml_quotes(val: &str) -> &str {
    let t = val.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

fn extract_workflow_top_name(raw_yaml: &str, rel_path: &str) -> String {
    for raw_ln in raw_yaml.lines() {
        let clean = strip_yaml_comment(raw_ln);
        let ln = clean.trim_end();
        if let Some(rest) = ln.strip_prefix("name:") {
            let name = trim_yaml_quotes(rest);
            if !name.is_empty() {
                return name.to_string();
            }
        }
    }
    rel_path.to_string()
}

fn workflow_has_pull_request_target(raw_yaml: &str) -> bool {
    static TOP_ON_RE: OnceLock<Regex> = OnceLock::new();
    static PRT_WORD_RE: OnceLock<Regex> = OnceLock::new();
    let top_on_re = TOP_ON_RE.get_or_init(|| Regex::new(r#"^(?:'on'|"on"|on)\s*:"#).unwrap());
    let prt_word_re =
        PRT_WORD_RE.get_or_init(|| Regex::new(r"\bpull_request_target\b").unwrap());
    let mut in_on = false;
    let mut on_ind = 0usize;
    for raw_ln in raw_yaml.lines() {
        let clean = strip_yaml_comment(raw_ln);
        let ln = clean.trim_end();
        let st = ln.trim();
        if st.is_empty() {
            continue;
        }
        let ind = ln.len() - ln.trim_start_matches(' ').len();
        if top_on_re.is_match(ln) {
            in_on = true;
            on_ind = ind;
            let inline = ln.split_once(':').map(|(_, r)| r.trim()).unwrap_or("");
            if prt_word_re.is_match(inline) {
                return true;
            }
            continue;
        }
        if in_on {
            if ind <= on_ind {
                in_on = false;
            } else if st == "pull_request_target" || st.starts_with("pull_request_target:") {
                return true;
            }
        }
    }
    false
}

fn extract_workflow_run_references(raw_yaml: &str) -> Vec<String> {
    static TOP_ON_RE: OnceLock<Regex> = OnceLock::new();
    let top_on_re = TOP_ON_RE.get_or_init(|| Regex::new(r#"^(?:'on'|"on"|on)\s*:"#).unwrap());
    let mut refs = Vec::new();
    let mut in_on = false;
    let mut on_ind = 0usize;
    let mut in_wfr = false;
    let mut wfr_ind = 0usize;
    let mut in_wfr_list = false;
    let mut wfr_list_ind = 0usize;

    for raw_ln in raw_yaml.lines() {
        let clean = strip_yaml_comment(raw_ln);
        let ln = clean.trim_end();
        let st = ln.trim();
        if st.is_empty() {
            continue;
        }
        let ind = ln.len() - ln.trim_start_matches(' ').len();
        if top_on_re.is_match(ln) {
            in_on = true;
            on_ind = ind;
            in_wfr = false;
            in_wfr_list = false;
            continue;
        }
        if in_on {
            if ind <= on_ind {
                in_on = false;
                in_wfr = false;
                in_wfr_list = false;
                continue;
            }
            if in_wfr {
                if ind <= wfr_ind {
                    in_wfr = false;
                    in_wfr_list = false;
                } else if let Some(after_wf) = st.strip_prefix("workflows:") {
                    let aft = after_wf.trim();
                    if aft.starts_with('[') && aft.ends_with(']') {
                        for item in aft[1..aft.len() - 1].split(',') {
                            let val = trim_yaml_quotes(item);
                            if !val.is_empty() {
                                refs.push(val.to_string());
                            }
                        }
                        in_wfr_list = false;
                    } else {
                        in_wfr_list = true;
                        wfr_list_ind = ind;
                    }
                    continue;
                } else if in_wfr_list {
                    if ind <= wfr_list_ind {
                        in_wfr_list = false;
                    } else if let Some(item) = st.strip_prefix('-') {
                        let val = trim_yaml_quotes(item);
                        if !val.is_empty() {
                            refs.push(val.to_string());
                        }
                        continue;
                    }
                }
            }
            if st == "workflow_run" || st.starts_with("workflow_run:") {
                in_wfr = true;
                wfr_ind = ind;
                in_wfr_list = false;
            }
        }
    }
    refs
}

fn is_opl_pkg_rel_repo_path(tok: &str) -> bool {
    if tok.is_empty() || tok.starts_with('-') || tok.contains('$') || tok.contains("://") {
        return false;
    }
    if matches!(
        tok,
        "python" | "python3" | "node" | "uv" | "bash" | "sh" | "npx" | "bun" | "deno"
    ) {
        return false;
    }
    let looks_like_path = tok.starts_with("./")
        || tok.contains('/')
        || [".py", ".mjs", ".js", ".ts", ".sh", ".json"]
            .iter()
            .any(|ext| tok.ends_with(ext));
    if !looks_like_path {
        return false;
    }
    let norm = tok.strip_prefix("./").unwrap_or(tok);
    !["dist/", "build/", "target/", ".build/"]
        .iter()
        .any(|seg| norm.starts_with(seg) || norm.contains(&format!("/{seg}")))
}

fn audit_opl_package_manifest(repo_dir: &Path, doc: &Value, findings: &mut Vec<Value>) {
    let Some(prov) = doc.get("provides").and_then(|v| v.as_object()) else {
        return;
    };
    let mut candidates: Vec<String> = Vec::new();
    if let Some(sr) = prov
        .get("agent")
        .and_then(|a| a.get("stages_ref"))
        .and_then(|v| v.as_str())
    {
        candidates.push(sr.to_string());
    }
    if let Some(dpr) = prov.get("domain_pack_ref").and_then(|v| v.as_str()) {
        candidates.push(dpr.to_string());
    }
    if let Some(skills) = prov.get("skills").and_then(|v| v.as_array()) {
        for sk in skills {
            if let Some(p) = sk.get("path").and_then(|v| v.as_str()) {
                candidates.push(p.to_string());
            }
        }
    }
    if let Some(bins) = prov.get("cli_bin").and_then(|v| v.as_array()) {
        for cb in bins {
            if let Some(p) = cb.get("path").and_then(|v| v.as_str()) {
                candidates.push(p.to_string());
            }
        }
    }
    if let Some(argv) = prov
        .get("contribution_handler")
        .and_then(|c| c.get("argv"))
        .and_then(|v| v.as_array())
    {
        for tok in argv.iter().filter_map(|v| v.as_str()) {
            if is_opl_pkg_rel_repo_path(tok) {
                candidates.push(tok.to_string());
            }
        }
    }
    if let Some(sps) = prov.get("supplemental_profiles").and_then(|v| v.as_array()) {
        for sp in sps {
            if let Some(h) = sp.get("handler").and_then(|v| v.as_str()) {
                if is_opl_pkg_rel_repo_path(h) {
                    candidates.push(h.to_string());
                }
            }
        }
    }
    if let Some(mcps) = prov.get("mcp_servers").and_then(|v| v.as_array()) {
        for ms in mcps {
            if let Some(cmd) = ms.get("command").and_then(|v| v.as_str()) {
                if is_opl_pkg_rel_repo_path(cmd) {
                    candidates.push(cmd.to_string());
                }
            }
            if let Some(args) = ms.get("args").and_then(|v| v.as_array()) {
                for tok in args.iter().filter_map(|v| v.as_str()) {
                    if is_opl_pkg_rel_repo_path(tok) {
                        candidates.push(tok.to_string());
                    }
                }
            }
        }
    }

    let mut checked_scripts: HashSet<String> = HashSet::new();
    for raw_p in candidates {
        let norm = raw_p.strip_prefix("./").unwrap_or(&raw_p);
        let target = repo_dir.join(norm);
        if !target.exists() {
            findings.push(json!({
                "rule": "OPL-PKG-ENTRYPOINT-MISSING",
                "file": "opl-package.json",
                "target": raw_p,
                "message": format!("opl-package.json entrypoint '{raw_p}' does not exist in repository")
            }));
        } else if target.is_file()
            && [".py", ".mjs", ".js", ".ts"]
                .iter()
                .any(|ext| norm.ends_with(ext))
            && checked_scripts.insert(norm.to_string())
        {
            let mut combined = fs::read_to_string(&target).unwrap_or_default();
            if let Some(parent) = target.parent() {
                let sib_kit = parent.join("_kit.py");
                if sib_kit.is_file() {
                    if let Ok(kit_raw) = fs::read_to_string(&sib_kit) {
                        combined.push('\n');
                        combined.push_str(&kit_raw);
                    }
                }
            }
            if combined.contains(".ci-deps/")
                && !combined.contains("_vendor")
                && !combined.contains("find_spec")
            {
                findings.push(json!({
                    "rule": "OPL-PKG-CI-DEPS-COUPLED",
                    "file": norm,
                    "message": "OPL package entrypoint references .ci-deps/ without standalone _vendor or find_spec fallback"
                }));
            }
        }
    }
}

fn audit_python_except_alias_typos(rel: &str, raw_py: &str, findings: &mut Vec<Value>) {
    static IMPORT_LINE_RE: OnceLock<Regex> = OnceLock::new();
    static AS_PAIR_RE: OnceLock<Regex> = OnceLock::new();
    static EXCEPT_LINE_RE: OnceLock<Regex> = OnceLock::new();
    static TRAILING_AS_RE: OnceLock<Regex> = OnceLock::new();
    static DOTTED_IDENT_RE: OnceLock<Regex> = OnceLock::new();
    static IDENT_RE: OnceLock<Regex> = OnceLock::new();

    let import_line_re = IMPORT_LINE_RE
        .get_or_init(|| Regex::new(r"^\s*(?:from\s+[A-Za-z0-9_.]+\s+)?import\s+(.+)$").unwrap());
    let as_pair_re =
        AS_PAIR_RE.get_or_init(|| Regex::new(r"\bas\s+([A-Za-z_][A-Za-z0-9_]*)\b").unwrap());
    let except_line_re =
        EXCEPT_LINE_RE.get_or_init(|| Regex::new(r"^\s*except\s+([^:\n#]+):").unwrap());
    let trailing_as_re =
        TRAILING_AS_RE.get_or_init(|| Regex::new(r"\s+as\s+[A-Za-z_][A-Za-z0-9_]*\s*$").unwrap());
    let dotted_ident_re =
        DOTTED_IDENT_RE.get_or_init(|| Regex::new(r"\b([A-Za-z_][A-Za-z0-9_.]*)\b").unwrap());
    let ident_re =
        IDENT_RE.get_or_init(|| Regex::new(r"\b([A-Za-z_][A-Za-z0-9_]*)\b").unwrap());

    let mut aliases: std::collections::HashMap<String, Option<String>> =
        std::collections::HashMap::new();
    let mut nc_lines: Vec<String> = Vec::new();
    for line in raw_py.lines() {
        let cln = line.split('#').next().unwrap_or("").to_string();
        if import_line_re.is_match(cln.trim()) {
            for cap in as_pair_re.captures_iter(&cln) {
                if let Some(m) = cap.get(1) {
                    let al = m.as_str().to_string();
                    let lk = al.to_ascii_lowercase();
                    match aliases.get(&lk) {
                        Some(Some(prev)) if prev != &al => {
                            aliases.insert(lk, None);
                        }
                        Some(None) => {}
                        _ => {
                            aliases.insert(lk, Some(al));
                        }
                    }
                }
            }
        }
        nc_lines.push(cln);
    }
    if aliases.is_empty() {
        return;
    }
    let nc_joined = nc_lines.join("\n");
    let mut ident_counts: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    for cap in ident_re.captures_iter(&nc_joined) {
        if let Some(m) = cap.get(1) {
            *ident_counts.entry(m.as_str().to_string()).or_insert(0) += 1;
        }
    }
    let mut exc_roots: Vec<String> = Vec::new();
    for cln in &nc_lines {
        if let Some(cap) = except_line_re.captures(cln) {
            if let Some(m) = cap.get(1) {
                let stripped = trailing_as_re.replace(m.as_str(), "");
                for dcap in dotted_ident_re.captures_iter(stripped.trim()) {
                    if let Some(dm) = dcap.get(1) {
                        let root_tok = dm.as_str().split('.').next().unwrap_or("");
                        if !root_tok.is_empty() && root_tok != "as" {
                            exc_roots.push(root_tok.to_string());
                        }
                    }
                }
            }
        }
    }
    let mut exc_counts: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    for rt in &exc_roots {
        *exc_counts.entry(rt.clone()).or_insert(0) += 1;
    }
    let mut reported_roots: HashSet<String> = HashSet::new();
    for rt in exc_roots {
        if reported_roots.contains(&rt) {
            continue;
        }
        if let Some(Some(imp_al)) = aliases.get(&rt.to_ascii_lowercase()) {
            if imp_al != &rt
                && ident_counts.get(&rt).copied().unwrap_or(0)
                    <= exc_counts.get(&rt).copied().unwrap_or(0)
            {
                reported_roots.insert(rt.clone());
                findings.push(json!({
                    "rule": "PY-EXCEPT-ALIAS-TYPO",
                    "file": rel,
                    "target": rt,
                    "message": format!("except clause references '{}' which differs only by case from imported alias '{}'", rt, imp_al)
                }));
            }
        }
    }
}

fn is_code_suffix(ext: &str) -> bool {
    matches!(
        ext,
        ".py"
            | ".ts"
            | ".tsx"
            | ".js"
            | ".mjs"
            | ".cjs"
            | ".swift"
            | ".go"
            | ".rs"
            | ".java"
            | ".kt"
            | ".rb"
            | ".sh"
    )
}

/// Lexical pre-filter tracking multi-line comments (`/* ... */` and Python `"""`/`'''`)
/// and regex pattern declarations so commented-out blocks never trigger false positives.
fn filter_active_code_lines(hunk: &[(usize, String)], suffix: &str) -> Vec<(usize, String)> {
    let mut out = Vec::with_capacity(hunk.len());
    let mut in_block_comment = false;
    let mut in_py_docstring: Option<&'static str> = None;
    let is_py = suffix == ".py";
    let is_c_like = matches!(
        suffix,
        ".ts" | ".tsx" | ".js" | ".mjs" | ".cjs" | ".swift" | ".go" | ".rs" | ".java" | ".kt"
    );

    for (ln, txt) in hunk {
        let stripped = txt.trim();
        if stripped.is_empty() {
            continue;
        }
        if is_py {
            if let Some(delim) = in_py_docstring {
                if stripped.contains(delim) {
                    in_py_docstring = None;
                }
                continue;
            }
            for delim in ["\"\"\"", "'''"] {
                if stripped.starts_with(delim) {
                    let rest = &stripped[3..];
                    if !rest.contains(delim) {
                        in_py_docstring = Some(delim);
                    }
                    break;
                }
            }
            if in_py_docstring.is_some()
                || stripped.starts_with("\"\"\"")
                || stripped.starts_with("'''")
                || stripped.starts_with('#')
            {
                continue;
            }
        }
        if is_c_like {
            if in_block_comment {
                if let Some(pos) = stripped.find("*/") {
                    in_block_comment = false;
                    let after = stripped[pos + 2..].trim();
                    if after.is_empty() || after.starts_with("//") {
                        continue;
                    }
                } else {
                    continue;
                }
            }
            if stripped.starts_with("/*") {
                if !stripped.contains("*/") {
                    in_block_comment = true;
                }
                continue;
            }
            if stripped.starts_with("//") || stripped.starts_with('*') {
                continue;
            }
        }
        if stripped.starts_with('#') || stripped.starts_with("//") {
            continue;
        }
        if stripped.contains("re.compile(")
            || stripped.starts_with("r\"")
            || stripped.starts_with("r'")
            || stripped.starts_with("rf\"")
            || stripped.starts_with("rf'")
            || stripped.starts_with("Regex::new(")
        {
            continue;
        }
        out.push((*ln, txt.clone()));
    }
    out
}

/// Extract the full balanced-parenthesis call span starting at `start_idx` (even across 20+ lines).
fn balanced_call_window(lines: &[(usize, String)], start_idx: usize) -> String {
    let mut depth: i32 = 0;
    let mut started = false;
    let mut collected = Vec::new();
    let max_end = (start_idx + 24).min(lines.len());
    for (_, line) in &lines[start_idx..max_end] {
        collected.push(line.as_str());
        for ch in line.chars() {
            if ch == '(' {
                depth += 1;
                started = true;
            } else if ch == ')' {
                depth -= 1;
                if started && depth <= 0 {
                    return collected.join("\n");
                }
            }
        }
    }
    collected.join("\n")
}

/// Extract the structural block body starting after line `header_idx` using Python indentation or C-family braces.
fn structural_block_slice(
    lines: &[(usize, String)],
    header_idx: usize,
    suffix: &str,
    max_lines: usize,
) -> Vec<(usize, String)> {
    let limit = (header_idx + 1 + max_lines).min(lines.len());
    if header_idx + 1 >= limit {
        return Vec::new();
    }
    if suffix == ".py" {
        let base_indent = lines[header_idx]
            .1
            .chars()
            .take_while(|c| c.is_whitespace())
            .count();
        let mut block = Vec::new();
        for item in &lines[header_idx + 1..limit] {
            let ind = item.1.chars().take_while(|c| c.is_whitespace()).count();
            if ind <= base_indent {
                break;
            }
            block.push(item.clone());
        }
        block
    } else {
        let mut brace_depth: i32 = 0;
        let mut saw_open = false;
        for ch in lines[header_idx].1.chars() {
            if ch == '{' {
                brace_depth += 1;
                saw_open = true;
            } else if ch == '}' {
                brace_depth -= 1;
            }
        }
        let mut block = Vec::new();
        for item in &lines[header_idx + 1..limit] {
            for ch in item.1.chars() {
                if ch == '{' {
                    brace_depth += 1;
                    saw_open = true;
                } else if ch == '}' {
                    brace_depth -= 1;
                }
            }
            block.push(item.clone());
            if saw_open && brace_depth <= 0 {
                break;
            }
        }
        block
    }
}

pub fn audit_code_review_diff(diff_text: &str) -> Value {
    let r = rules();
    let parsed_files = parse_unified_diff(diff_text);
    let mut findings: Vec<Finding> = Vec::new();
    let mut files_changed: Vec<String> = Vec::new();
    let mut test_files_changed: Vec<String> = Vec::new();
    let mut stateful_files_changed: Vec<String> = Vec::new();
    let mut test_added_chunks: Vec<String> = Vec::new();

    let mut add_finding =
        |rule_id: &str, severity: &str, path: &str, line_no: usize, snippet: &str, rationale: &str| {
            let trimmed: String = snippet.trim().chars().take(200).collect();
            findings.push(Finding {
                rule_id: rule_id.to_string(),
                severity: severity.to_string(),
                file: path.to_string(),
                line: line_no,
                snippet: trimmed,
                rationale: rationale.to_string(),
            });
        };

    for fentry in parsed_files {
        let path = fentry.path.clone();
        files_changed.push(path.clone());
        let suffix = Path::new(&path)
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| format!(".{}", s.to_ascii_lowercase()))
            .unwrap_or_default();

        if is_test_file_path(&path) {
            if !is_vendored_path(&path) && is_milestone_test_filename(&path) {
                let first_ln = fentry
                    .hunks
                    .first()
                    .and_then(|h| h.first())
                    .map(|(ln, _)| *ln)
                    .unwrap_or(1);
                add_finding(
                    "TEST-R2",
                    "warning",
                    &path,
                    first_ln,
                    &path,
                    "Test filename uses an ephemeral milestone/wave/phase/ticket identifier instead of enduring domain contract naming (TEST-R2).",
                );
            }
            test_files_changed.push(path);
            for hunk in &fentry.hunks {
                for (_, txt) in hunk {
                    test_added_chunks.push(txt.clone());
                }
            }
            continue;
        }

        if path == "pyproject.toml" || path.ends_with("/pyproject.toml") {
            static EMPTY_NR_RE: OnceLock<Regex> = OnceLock::new();
            let empty_nr = EMPTY_NR_RE.get_or_init(|| {
                Regex::new(r#"(?i)^\s*norecursedirs\s*=\s*(?:\[\s*\]|""|'')\s*(?:#.*)?$"#).unwrap()
            });
            let mut added_pytest_header: Option<(usize, String)> = None;
            let mut mentions_norecurse = false;
            let mut flagged_empty = false;
            for hunk in &fentry.hunks {
                for (ln, txt) in hunk {
                    let st = txt.trim();
                    if st.starts_with('#') || st.is_empty() {
                        continue;
                    }
                    if st.contains("norecursedirs") {
                        mentions_norecurse = true;
                        if empty_nr.is_match(txt) {
                            flagged_empty = true;
                            add_finding(
                                "TEST-R1",
                                "error",
                                &path,
                                *ln,
                                txt,
                                "Pytest norecursedirs cannot be empty; exclude shadow/worktree directories (.local, .worktrees, repos, .venv*) (TEST-R1).",
                            );
                        }
                    }
                    if st.starts_with("[tool.pytest.ini_options]") && added_pytest_header.is_none()
                    {
                        added_pytest_header = Some((*ln, txt.clone()));
                    }
                }
            }
            if !flagged_empty && !mentions_norecurse {
                if let Some((h_ln, h_txt)) = added_pytest_header {
                    add_finding(
                        "TEST-R1",
                        "warning",
                        &path,
                        h_ln,
                        &h_txt,
                        "New [tool.pytest.ini_options] section lacks norecursedirs guard against shadow/worktree test traversal (TEST-R1).",
                    );
                }
            }
            continue;
        }

        if is_workflow_file_path(&path) {
            static CANCEL_TRUE_RE: OnceLock<Regex> = OnceLock::new();
            static TOP_ON_RE: OnceLock<Regex> = OnceLock::new();
            let cancel_true_re = CANCEL_TRUE_RE
                .get_or_init(|| Regex::new(r"(?i)^\s*cancel-in-progress\s*:\s*true\s*$").unwrap());
            let top_on_re =
                TOP_ON_RE.get_or_init(|| Regex::new(r#"^(?:'on'|"on"|on)\s*:"#).unwrap());

            let mut added_wf_lines: Vec<(usize, String)> = Vec::new();
            for hunk in &fentry.hunks {
                for (ln, txt) in hunk {
                    added_wf_lines.push((*ln, txt.clone()));
                }
            }
            let raw_added = added_wf_lines
                .iter()
                .map(|(_, t)| t.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            let wf_eval = evaluate_workflow_concurrency_and_triggers(&raw_added);
            let pr_only_context =
                wf_eval.has_pr && !wf_eval.has_push && !wf_eval.has_release && !raw_added.contains("push");

            static PRT_DIFF_RE: OnceLock<Regex> = OnceLock::new();
            let prt_diff_re =
                PRT_DIFF_RE.get_or_init(|| Regex::new(r"\bpull_request_target\b").unwrap());
            let is_dependabot_wf = path.to_ascii_lowercase().contains("dependabot");
            for (ln, txt) in &added_wf_lines {
                let clean = strip_yaml_comment(txt);
                if cancel_true_re.is_match(clean.trim_end()) && !pr_only_context {
                    add_finding(
                        "CI-R1",
                        "error",
                        &path,
                        *ln,
                        txt,
                        "Workflow sets unconditional 'cancel-in-progress: true'; protect default-branch runs via '${{ github.ref != 'refs/heads/main' }}' or '${{ github.event_name == 'pull_request' }}' (CI-R1).",
                    );
                }
                if is_dependabot_wf && prt_diff_re.is_match(&clean) {
                    add_finding(
                        "CI-R1",
                        "error",
                        &path,
                        *ln,
                        txt,
                        "Dependabot workflow introduces privileged pull_request_target trigger; migrate to unprivileged workflow_run (CI-R1).",
                    );
                }
            }
            if let Some((on_ln, on_txt)) = added_wf_lines
                .iter()
                .find(|(_, t)| top_on_re.is_match(strip_yaml_comment(t).trim_end()))
            {
                if (wf_eval.has_push || wf_eval.has_pr)
                    && !wf_eval.has_top_concurrency
                    && !raw_added.contains("concurrency:")
                {
                    add_finding(
                        "CI-R1",
                        "warning",
                        &path,
                        *on_ln,
                        on_txt,
                        "Push/pull_request workflow lacks a top-level concurrency group (CI-R1).",
                    );
                }
                if wf_eval.has_push && wf_eval.has_pr && !wf_eval.push_filtered {
                    add_finding(
                        "CI-R1",
                        "warning",
                        &path,
                        *on_ln,
                        on_txt,
                        "Unfiltered push alongside pull_request triggers duplicate CI runs on open PR branches (CI-R1).",
                    );
                }
            }
            continue;
        }

        if !is_code_suffix(&suffix) {
            continue;
        }

        let mut file_is_stateful = false;
        let mut bool_flags_seen: BTreeMap<String, (usize, String)> = BTreeMap::new();
        let mut has_explicit_state_decl = false;
        let mut in_rust_cfg_test = false;

        for hunk in &fentry.hunks {
            let prod_hunk: Vec<(usize, String)> = if suffix == ".rs" {
                let mut kept = Vec::with_capacity(hunk.len());
                for (ln, txt) in hunk {
                    if !in_rust_cfg_test && (txt.trim().starts_with("#[cfg(test)]") || txt.trim() == "#[test]") {
                        in_rust_cfg_test = true;
                        let tag = format!("{path}#cfg(test)");
                        if !test_files_changed.contains(&tag) {
                            test_files_changed.push(tag);
                        }
                    }
                    if in_rust_cfg_test {
                        test_added_chunks.push(txt.clone());
                    } else {
                        kept.push((*ln, txt.clone()));
                    }
                }
                kept
            } else {
                hunk.clone()
            };
            let active_lines = filter_active_code_lines(&prod_hunk, &suffix);
            if active_lines.is_empty() {
                continue;
            }
            let hunk_joined = active_lines
                .iter()
                .map(|(_, t)| t.as_str())
                .collect::<Vec<_>>()
                .join("\n");

            if r.stateful_code_signal.is_match(&hunk_joined) {
                file_is_stateful = true;
            }
            if r.explicit_state_decl.is_match(&hunk_joined) {
                has_explicit_state_decl = true;
            }
            let has_epoch_guard = r.epoch_reset_guard.is_match(&hunk_joined);

            for (idx, (ln, txt)) in active_lines.iter().enumerate() {
                for cap in r.bool_lifecycle_flag.captures_iter(txt) {
                    let flag_name = cap[1].to_string();
                    bool_flags_seen
                        .entry(flag_name)
                        .or_insert_with(|| (*ln, txt.clone()));
                }

                // SM-R1a: Terminal-to-active state regression
                if r.terminal_map_regression.is_match(txt) && !has_epoch_guard {
                    file_is_stateful = true;
                    add_finding(
                        "SM-R1",
                        "error",
                        &path,
                        *ln,
                        txt,
                        "Terminal state maps back to an active state without an explicit epoch/new-run guard; terminal states must remain monotonically sealed.",
                    );
                } else if r.terminal_branch_guard.is_match(txt)
                    && !r.negated_guard.is_match(txt)
                    && !has_epoch_guard
                {
                    let mut branch_body = vec![(*ln, txt.clone())];
                    let scoped = structural_block_slice(&active_lines, idx, &suffix, 12);
                    if scoped.is_empty() {
                        for item in active_lines.iter().skip(idx + 1).take(3) {
                            branch_body.push(item.clone());
                        }
                    } else {
                        branch_body.extend(scoped);
                    }
                    for (b_ln, b_txt) in branch_body {
                        if r.active_state_assign.is_match(&b_txt) {
                            file_is_stateful = true;
                            add_finding(
                                "SM-R1",
                                "error",
                                &path,
                                b_ln,
                                &b_txt,
                                "Branch on terminal state reassigns an active non-terminal state without an explicit epoch/new-run reset.",
                            );
                            break;
                        }
                    }
                }
            }

            // SM-R2a: Direct truncating write on state/config target without atomic temp+fsync+replace
            if !r.atomic_write_guard.is_match(&hunk_joined) {
                for (ln, txt) in &active_lines {
                    if r.direct_trunc_write.is_match(txt)
                        && (r.state_target_hint.is_match(txt)
                            || r.state_target_hint.is_match(&path))
                    {
                        file_is_stateful = true;
                        add_finding(
                            "SM-R2",
                            "error",
                            &path,
                            *ln,
                            txt,
                            "Direct truncating write on state/config target without sibling temp file + fsync + atomic replace.",
                        );
                        break;
                    }
                }
            }

            // SM-R2b: Read-modify-write spanning async/external suspend boundary without lock or CAS
            if !r.concurrency_guard.is_match(&hunk_joined) {
                if let Some(read_idx) = active_lines
                    .iter()
                    .position(|(_, t)| r.state_read.is_match(t))
                {
                    if let Some(rel_susp) = active_lines[read_idx..]
                        .iter()
                        .position(|(_, t)| r.async_suspend.is_match(t))
                    {
                        let susp_idx = read_idx + rel_susp;
                        if let Some(rel_write) = active_lines[susp_idx..]
                            .iter()
                            .position(|(_, t)| r.state_write_any.is_match(t))
                        {
                            file_is_stateful = true;
                            let (w_ln, ref w_txt) = active_lines[susp_idx + rel_write];
                            add_finding(
                                "SM-R2",
                                "warning",
                                &path,
                                w_ln,
                                w_txt,
                                "Read-modify-write spans an async/external boundary without an exclusive lock, transaction, or version/identity CAS check.",
                            );
                        }
                    }
                }
            }

            // SM-R3a: Watermark/cursor/ack or source deletion before durable sink write & readback
            if let Some(reap_idx) = active_lines.iter().position(|(_, t)| {
                r.watermark_or_reap.is_match(t) && !r.temp_cleanup_hint.is_match(t)
            }) {
                let has_later_sink = active_lines[reap_idx + 1..]
                    .iter()
                    .any(|(_, t)| r.durable_sink_write.is_match(t));
                let has_prior_sink = active_lines[..reap_idx].iter().any(|(_, t)| {
                    r.durable_sink_write.is_match(t) || r.readback_verify_hint.is_match(t)
                });
                if has_later_sink && !has_prior_sink {
                    file_is_stateful = true;
                    let (r_ln, ref r_txt) = active_lines[reap_idx];
                    add_finding(
                        "SM-R3",
                        "error",
                        &path,
                        r_ln,
                        r_txt,
                        "Cursor/watermark advance, remote ack, or staged source deletion occurs before durable target persistence and readback verification.",
                    );
                }
            }

            // SM-R3b: Error handler masking partial dual-sink write as terminal success
            for (idx, (_, txt)) in active_lines.iter().enumerate() {
                if r.except_or_catch.is_match(txt) {
                    let handler_body = structural_block_slice(&active_lines, idx, &suffix, 12);
                    let candidates: Vec<(usize, String)> = if handler_body.is_empty() {
                        active_lines
                            .iter()
                            .skip(idx + 1)
                            .take(4)
                            .cloned()
                            .collect()
                    } else {
                        handler_body
                    };
                    for (c_ln, c_txt) in candidates {
                        if r.terminal_success_assign.is_match(&c_txt)
                            && !hunk_joined.contains("partial_")
                        {
                            file_is_stateful = true;
                            add_finding(
                                "SM-R3",
                                "error",
                                &path,
                                c_ln,
                                &c_txt,
                                "Error handler marks operation as terminal completed/succeeded instead of recording a re-entrant partial_* or failed state.",
                            );
                            break;
                        }
                    }
                }
            }

            // SE-R1: Balanced-call deadline check & Swift waitUntilExit pipe-drain guard
            for (idx, (ln, txt)) in active_lines.iter().enumerate() {
                if r.se_subproc_or_http.is_match(txt) {
                    let call_span = balanced_call_window(&active_lines, idx);
                    if !call_span.contains("timeout") {
                        add_finding(
                            "SE-R1",
                            "warning",
                            &path,
                            *ln,
                            txt,
                            "Subprocess or HTTP request lacks an explicit timeout deadline (SE-R1).",
                        );
                    }
                }
                if suffix == ".swift"
                    && r.se_swift_wait.is_match(txt)
                    && !r.se_pipe_drain.is_match(&hunk_joined)
                {
                    add_finding(
                        "SE-R1",
                        "warning",
                        &path,
                        *ln,
                        txt,
                        "Swift Process.waitUntilExit() called without concurrent pipe draining or timeout guard (SE-R1).",
                    );
                }
            }
            if suffix == ".swift"
                && hunk_joined.contains("AF_UNIX")
                && hunk_joined.contains("listen(")
                && !hunk_joined.contains("SO_NOSIGPIPE")
            {
                if let Some((ln, txt)) = active_lines
                    .iter()
                    .find(|(_, t)| t.contains("listen(") || t.contains("AF_UNIX"))
                {
                    add_finding(
                        "SE-R1",
                        "warning",
                        &path,
                        *ln,
                        txt,
                        "Swift AF_UNIX listening socket lacks SO_NOSIGPIPE guard against EPIPE/SIGPIPE process termination (SE-R1).",
                    );
                }
            }

            // SE-R2: Event-loop or @MainActor synchronous blocking calls
            if matches!(
                suffix.as_str(),
                ".js" | ".mjs" | ".cjs" | ".ts" | ".tsx"
            ) && !r.se_cli_script_path.is_match(&path)
            {
                for (ln, txt) in &active_lines {
                    if r.se_node_sync_exec.is_match(txt)
                        && !hunk_joined.contains("flushPendingLogsSync")
                    {
                        add_finding(
                            "SE-R2",
                            "warning",
                            &path,
                            *ln,
                            txt,
                            "Synchronous child_process or appendFileSync blocks the Node.js event loop on runtime hot paths (SE-R2).",
                        );
                    }
                }
            }
            if suffix == ".swift" && hunk_joined.contains("@MainActor") {
                for (ln, txt) in &active_lines {
                    if r.se_swift_wait.is_match(txt) {
                        add_finding(
                            "SE-R2",
                            "error",
                            &path,
                            *ln,
                            txt,
                            "Synchronous Process.waitUntilExit() inside @MainActor freezes the macOS UI runloop (SE-R2).",
                        );
                    }
                }
            }

            // SE-R3: SQLite WAL + synchronous=FULL, missing busy_timeout, or slow external I/O inside BEGIN IMMEDIATE..COMMIT
            for (idx, (ln, txt)) in active_lines.iter().enumerate() {
                if r.se_sqlite_wal_full.is_match(txt)
                    && hunk_joined.to_ascii_uppercase().contains("WAL")
                {
                    add_finding(
                        "SE-R3",
                        "warning",
                        &path,
                        *ln,
                        txt,
                        "SQLite WAL mode paired with synchronous=FULL causes excessive fsync churn; prefer synchronous=NORMAL (SE-R3).",
                    );
                }
                if r.se_sqlite_open.is_match(txt)
                    && !hunk_joined.contains("busy_timeout")
                    && !hunk_joined.contains("timeout")
                {
                    add_finding(
                        "SE-R3",
                        "warning",
                        &path,
                        *ln,
                        txt,
                        "SQLite connection opened without busy_timeout / connect timeout configuration (SE-R3).",
                    );
                }
                if r.se_begin_immediate.is_match(txt) {
                    let mut slow_in_tx = false;
                    for (_, next_line) in active_lines.iter().skip(idx + 1).take(30) {
                        if r.se_tx_end.is_match(next_line) {
                            break;
                        }
                        if r.se_slow_external_io.is_match(next_line) {
                            slow_in_tx = true;
                            break;
                        }
                    }
                    if slow_in_tx {
                        add_finding(
                            "SE-R3",
                            "error",
                            &path,
                            *ln,
                            txt,
                            "Slow subprocess or network I/O executed while holding a SQLite BEGIN IMMEDIATE write lock (SE-R3).",
                        );
                    }
                }
            }

            // SE-R4: Unprotected setInterval async polling or exponential backoff without jitter
            for (ln, txt) in &active_lines {
                if r.se_poll_interval.is_match(txt)
                    && (txt.contains("async") || hunk_joined.contains("fetch("))
                    && !hunk_joined.contains("try")
                    && !hunk_joined.contains(".catch")
                    && !hunk_joined.contains("finally")
                {
                    add_finding(
                        "SE-R4",
                        "warning",
                        &path,
                        *ln,
                        txt,
                        "Periodic async setInterval poll lacks try/catch/finally error boundary (SE-R4).",
                    );
                }
                if r.se_backoff_pow.is_match(txt) && !r.se_jitter_hint.is_match(&hunk_joined) {
                    add_finding(
                        "SE-R4",
                        "warning",
                        &path,
                        *ln,
                        txt,
                        "Exponential retry/reconnect backoff lacks random jitter to prevent thundering herds (SE-R4).",
                    );
                }
            }

            // SE-R5: Unbounded in-memory deduplication Set
            for (ln, txt) in &active_lines {
                if r.se_unbounded_dedup.is_match(txt) && !r.se_bound_hint.is_match(&hunk_joined) {
                    add_finding(
                        "SE-R5",
                        "warning",
                        &path,
                        *ln,
                        txt,
                        "In-memory deduplication set declared without a capacity bound or eviction policy (SE-R5).",
                    );
                }
            }
        }

        if bool_flags_seen.len() >= 3 && !has_explicit_state_decl {
            file_is_stateful = true;
            let (_, (first_ln, first_txt)) = bool_flags_seen.iter().next().unwrap();
            let flag_list = bool_flags_seen
                .keys()
                .take(5)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            add_finding(
                "SM-R1",
                "warning",
                &path,
                *first_ln,
                first_txt,
                &format!(
                    "Multiple boolean lifecycle flags ({flag_list}) introduced without a single explicit state field/enum."
                ),
            );
        }

        if file_is_stateful {
            stateful_files_changed.push(path);
        }
    }

    let joined_tests = test_added_chunks.join("\n");
    let adv_concurrency = r.adv_concurrency.is_match(&joined_tests);
    let adv_resume = r.adv_resume.is_match(&joined_tests);
    let adv_terminal = r.adv_terminal.is_match(&joined_tests);

    if !stateful_files_changed.is_empty() && test_files_changed.is_empty() {
        let first_stateful = stateful_files_changed[0].clone();
        add_finding(
            "SM-R4",
            "warning",
            &first_stateful,
            1,
            &first_stateful,
            "Stateful lifecycle or concurrent persistence code changed without accompanying adversarial regression tests (concurrent contention/CAS, interrupted resume/lease, and post-terminal late events).",
        );
    }

    let mut by_rule: BTreeMap<String, usize> = [
        "SM-R1", "SM-R2", "SM-R3", "SM-R4", "SE-R1", "SE-R2", "SE-R3", "SE-R4", "SE-R5",
        "TEST-R1", "TEST-R2", "CI-R1",
    ]
    .iter()
    .map(|k| (k.to_string(), 0usize))
    .collect();
    for item in &findings {
        *by_rule.entry(item.rule_id.clone()).or_insert(0) += 1;
    }

    let requires_manual = !stateful_files_changed.is_empty() || !findings.is_empty();
    json!({
        "schema": REVIEW_CHECKS_SCHEMA,
        "observed_at": utc_now_iso(),
        "ok": findings.is_empty(),
        "summary": {
            "engine": "opl-code-audit-rust",
            "files_changed": files_changed.len(),
            "stateful_files_changed": stateful_files_changed,
            "test_files_changed": test_files_changed,
            "findings_count": findings.len(),
            "by_rule": by_rule,
            "adversarial_test_signals": {
                "concurrency_or_cas": adv_concurrency,
                "interrupted_resume_or_lease": adv_resume,
                "post_terminal_late_event": adv_terminal,
            },
            "requires_manual_state_audit": requires_manual,
        },
        "findings": findings,
    })
}

#[derive(Deserialize)]
struct StandardScanTask {
    repo: String,
    slug: String,
    visibility: String,
    kind: String,
    language_track: String,
    license: String,
    target_dir: String,
}

#[derive(Deserialize)]
struct StandardScanRequest {
    tasks: Vec<StandardScanTask>,
    private_slugs: Vec<String>,
}

fn count_cjk(text: &str) -> usize {
    text.chars()
        .filter(|&c| ('\u{4e00}'..='\u{9fff}').contains(&c))
        .count()
}

fn normalize_rel_posix(raw: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if parts.last().map(|&p| p != "..").unwrap_or(false) {
                    parts.pop();
                } else {
                    parts.push("..");
                }
            }
            Component::Normal(s) => {
                if let Some(st) = s.to_str() {
                    parts.push(st);
                }
            }
            _ => {}
        }
    }
    if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

fn extract_local_image_refs(md: &str) -> Vec<String> {
    static IMG_SRC: OnceLock<Regex> = OnceLock::new();
    static MD_IMG: OnceLock<Regex> = OnceLock::new();
    let r1 = IMG_SRC.get_or_init(|| Regex::new(r#"(?:src|srcset)=["']([^"']+)["']"#).unwrap());
    let r2 = MD_IMG.get_or_init(|| Regex::new(r#"!\[[^\]]*\]\(([^)]+)\)"#).unwrap());

    let mut refs = Vec::new();
    for re in [r1, r2] {
        for cap in re.captures_iter(md) {
            let raw = cap[1].trim();
            let first_tok = raw.split_whitespace().next().unwrap_or("");
            let no_frag = first_tok.split('#').next().unwrap_or("");
            let part = no_frag.split('?').next().unwrap_or("");
            if !part.is_empty()
                && !part.starts_with("http://")
                && !part.starts_with("https://")
                && !part.starts_with("data:")
                && !part.starts_with('#')
                && !part.contains(':')
            {
                let norm = normalize_rel_posix(part);
                if !norm.is_empty() && norm != "." {
                    refs.push(norm);
                }
            }
        }
    }
    refs
}

fn find_unrendered_markdown_in_html(md: &str) -> Vec<String> {
    static FENCE: OnceLock<Regex> = OnceLock::new();
    static INLINE_MD: OnceLock<Regex> = OnceLock::new();
    static OPEN_TAG: OnceLock<Regex> = OnceLock::new();
    let fence = FENCE.get_or_init(|| Regex::new(r"(?s)```.*?```").unwrap());
    let inline_md =
        INLINE_MD.get_or_init(|| Regex::new(r"(\*\*[^*\n]+\*\*|`[^`\n]+`)").unwrap());
    let open_re = OPEN_TAG
        .get_or_init(|| Regex::new(r"(?i)<(p|td|th|sub|sup|h[1-6])\b[^>]*>").unwrap());

    let stripped = fence.replace_all(md, "");
    let text = stripped.as_ref();
    let lower = text.to_ascii_lowercase();
    let mut hits = Vec::new();
    let mut pos = 0usize;

    while let Some(m) = open_re.find_at(text, pos) {
        let caps = open_re.captures(&text[m.start()..m.end()]).unwrap();
        let tag = caps[1].to_ascii_lowercase();
        let close_pat = format!("</{tag}>");
        let inner_start = m.end();
        if let Some(rel_end) = lower[inner_start..].find(&close_pat) {
            let inner = &text[inner_start..inner_start + rel_end];
            // Ensure no nested same-tag opening inside inner
            let nested_open = format!("<{tag}");
            if !lower[inner_start..inner_start + rel_end].contains(&nested_open) {
                let norm_inner = inner.replace("\r\n", "\n");
                let has_blank_line = norm_inner.contains("\n\n")
                    || norm_inner
                        .lines()
                        .collect::<Vec<_>>()
                        .windows(2)
                        .any(|w| w[0].trim().is_empty() || w[1].trim().is_empty());
                if !has_blank_line && inline_md.is_match(inner) {
                    hits.push(tag);
                }
                pos = inner_start + rel_end + close_pat.len();
                continue;
            }
        }
        pos = m.end();
    }
    hits
}

fn audit_single_repo_local(task: &StandardScanTask, private_slugs: &BTreeSet<String>) -> Value {
    static IMG_TAG_RE: OnceLock<Regex> = OnceLock::new();
    static WIDTH_ATTR_RE: OnceLock<Regex> = OnceLock::new();
    static FULL_WIDTH_RE: OnceLock<Regex> = OnceLock::new();
    static HOME_LEAK_RE: OnceLock<Regex> = OnceLock::new();

    let img_tag_re = IMG_TAG_RE.get_or_init(|| Regex::new(r"(?i)<img\b[^>]*>").unwrap());
    let width_attr_re =
        WIDTH_ATTR_RE.get_or_init(|| Regex::new(r#"(?i)\bwidth=["'](\d+)["']"#).unwrap());
    let full_width_re =
        FULL_WIDTH_RE.get_or_init(|| Regex::new(r#"width=["']100%["']"#).unwrap());
    let home_leak_re =
        HOME_LEAK_RE.get_or_init(|| Regex::new(r"/(?:Users|home)/([A-Za-z0-9._-]+)/").unwrap());

    let allowed_users: HashSet<&str> = [
        "runner",
        "alice",
        "bob",
        "user",
        "username",
        "example",
        "developer",
        "operator",
        "admin",
        "ubuntu",
        "debian",
        "root",
    ]
    .into_iter()
    .collect();

    let repo_dir = Path::new(&task.target_dir);
    if !repo_dir.is_dir() {
        return json!({
            "repo": task.repo,
            "slug": task.slug,
            "visibility": task.visibility,
            "kind": task.kind,
            "language_track": task.language_track,
            "license": task.license,
            "target_dir": task.target_dir,
            "ok": false,
            "violations": [format!("missing_local_checkout:{}", task.target_dir)],
        });
    }

    let mut violations: Vec<String> = Vec::new();
    let readme_main = repo_dir.join("README.md");
    let readme_zh = repo_dir.join("README.zh-CN.md");
    let readme_en = repo_dir.join("README.en.md");
    let mut active_readmes: Vec<PathBuf> = Vec::new();

    match task.language_track.as_str() {
        "en-single" => {
            if !readme_main.is_file() {
                violations.push("missing_readme:README.md".to_string());
            } else {
                active_readmes.push(readme_main.clone());
            }
            if readme_zh.exists() {
                violations.push("unexpected_secondary_readme:README.zh-CN.md".to_string());
            }
            if readme_en.exists() {
                violations.push("unexpected_secondary_readme:README.en.md".to_string());
            }
        }
        "zh-single" => {
            if !readme_main.is_file() {
                violations.push("missing_readme:README.md".to_string());
            } else {
                active_readmes.push(readme_main.clone());
                let zh_text = fs::read_to_string(&readme_main).unwrap_or_default();
                let zh_cjk = count_cjk(&zh_text);
                if zh_cjk < 30 {
                    violations.push(format!("language_mismatch:zh-single(zh_cjk={zh_cjk}<30)"));
                }
            }
            if readme_zh.exists() {
                violations.push("unexpected_secondary_readme:README.zh-CN.md".to_string());
            }
            if readme_en.exists() {
                violations.push("unexpected_secondary_readme:README.en.md".to_string());
            }
        }
        "en-primary" => {
            if !readme_main.is_file() {
                violations.push("missing_readme:README.md".to_string());
            }
            if !readme_zh.is_file() {
                violations.push("missing_readme:README.zh-CN.md".to_string());
            }
            if readme_en.exists() {
                violations.push("stale_duplicate_readme:README.en.md".to_string());
            }
            if readme_main.is_file() && readme_zh.is_file() {
                active_readmes.push(readme_main.clone());
                active_readmes.push(readme_zh.clone());
                let en_text = fs::read_to_string(&readme_main).unwrap_or_default();
                let zh_text = fs::read_to_string(&readme_zh).unwrap_or_default();
                if !en_text.contains("README.zh-CN.md") {
                    violations.push("missing_lang_switch:README.md->README.zh-CN.md".to_string());
                }
                if !zh_text.contains("README.md") {
                    violations.push("missing_lang_switch:README.zh-CN.md->README.md".to_string());
                }
                let en_cjk = count_cjk(&en_text);
                let zh_cjk = count_cjk(&zh_text);
                if zh_cjk < 30 || zh_cjk <= en_cjk {
                    violations.push(format!(
                        "language_mismatch:en-primary(en_cjk={en_cjk},zh_cjk={zh_cjk})"
                    ));
                }
            }
        }
        "zh-primary" => {
            if !readme_main.is_file() {
                violations.push("missing_readme:README.md".to_string());
            }
            if !readme_en.is_file() {
                violations.push("missing_readme:README.en.md".to_string());
            }
            if readme_zh.exists() {
                violations.push("stale_duplicate_readme:README.zh-CN.md".to_string());
            }
            if readme_main.is_file() && readme_en.is_file() {
                active_readmes.push(readme_main.clone());
                active_readmes.push(readme_en.clone());
                let zh_text = fs::read_to_string(&readme_main).unwrap_or_default();
                let en_text = fs::read_to_string(&readme_en).unwrap_or_default();
                if !zh_text.contains("README.en.md") {
                    violations.push("missing_lang_switch:README.md->README.en.md".to_string());
                }
                if !en_text.contains("README.md") {
                    violations.push("missing_lang_switch:README.en.md->README.md".to_string());
                }
                let zh_cjk = count_cjk(&zh_text);
                let en_cjk = count_cjk(&en_text);
                if zh_cjk < 30 || zh_cjk <= en_cjk {
                    violations.push(format!(
                        "language_mismatch:zh-primary(zh_cjk={zh_cjk},en_cjk={en_cjk})"
                    ));
                }
            }
        }
        other => violations.push(format!("unknown_language_track:{other}")),
    }

    let tracked_files: Option<HashSet<String>> = if repo_dir.join(".git").exists() {
        Command::new("git")
            .args(["-C", &task.target_dir, "ls-files"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .map(|s| s.to_string())
                    .collect()
            })
    } else {
        None
    };

    for rm in &active_readmes {
        let rm_name = rm.file_name().unwrap().to_string_lossy();
        let text = fs::read_to_string(rm).unwrap_or_default();
        for html_tag in find_unrendered_markdown_in_html(&text) {
            violations.push(format!("unrendered_markdown_in_html:{rm_name}:{html_tag}"));
        }
        let refs = extract_local_image_refs(&text);
        let check_branding = task.kind == "project"
            || (task.kind == "ops" && (!refs.is_empty() || text.contains("<picture>")));
        for rel_ref in &refs {
            if !repo_dir.join(rel_ref).is_file() {
                violations.push(format!("broken_image:{rm_name}:{rel_ref}"));
            } else {
                if let Some(ref tracked) = tracked_files {
                    if !tracked.contains(rel_ref) {
                        violations.push(format!("untracked_readme_image:{rm_name}:{rel_ref}"));
                    }
                }
                if check_branding && !rel_ref.to_ascii_lowercase().ends_with(".webp") {
                    violations.push(format!("non_webp_readme_image:{rm_name}:{rel_ref}"));
                }
            }
        }
        if check_branding {
            if !text.contains("<picture>") {
                violations.push(format!("missing_picture_tag:{rm_name}"));
            }
            let mut logo_widths = Vec::new();
            for m in img_tag_re.find_iter(&text) {
                let tag = m.as_str();
                let tl = tag.to_ascii_lowercase();
                if tl.contains("logo") || tl.contains("icon") || tag.contains("标志") {
                    if let Some(wc) = width_attr_re.captures(tag) {
                        logo_widths.push(wc[1].to_string());
                    }
                }
            }
            if logo_widths.is_empty() {
                violations.push(format!("missing_logo_width:{rm_name}"));
            } else if logo_widths.iter().any(|w| w != "132") {
                violations.push(format!(
                    "non_standard_logo_width:{rm_name}:{}",
                    logo_widths.join(",")
                ));
            }
            if !full_width_re.is_match(&text) {
                violations.push(format!("missing_full_width_overview:{rm_name}"));
            }
        }
    }

    let lic_path = repo_dir.join("LICENSE");
    if !lic_path.is_file() {
        violations.push("missing_file:LICENSE".to_string());
    } else {
        let lic_text = fs::read_to_string(&lic_path).unwrap_or_default();
        if task.license == "Apache-2.0" {
            if !lic_text.contains("Apache License")
                || !lic_text.contains("Version 2.0, January 2004")
            {
                violations.push("license_content_mismatch:Apache-2.0".to_string());
            }
            if !lic_text.contains("   Copyright [yyyy] [name of copyright owner]") {
                violations
                    .push("apache_license_appendix_modified:breaks_github_spdx_badge".to_string());
            }
            let notice_path = repo_dir.join("NOTICE");
            let notice_ok = notice_path
                .is_file()
                .then(|| fs::read_to_string(&notice_path).unwrap_or_default())
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            if !notice_ok {
                violations.push("missing_file:NOTICE".to_string());
            }
        } else if task.license == "MIT" {
            if !lic_text.contains("Permission is hereby granted, free of charge") {
                violations.push("license_content_mismatch:MIT".to_string());
            }
        } else if task.license.starts_with("GPL")
            && !lic_text
                .to_ascii_uppercase()
                .contains("GNU GENERAL PUBLIC LICENSE")
        {
            violations.push(format!("license_content_mismatch:{}", task.license));
        }
    }

    if matches!(task.kind.as_str(), "project" | "ops") && !repo_dir.join("AGENTS.md").is_file() {
        violations.push("missing_file:AGENTS.md".to_string());
    }

    if task.visibility == "public" && matches!(task.kind.as_str(), "project" | "ops") {
        if !repo_dir.join("SECURITY.md").is_file() {
            violations.push("missing_file:SECURITY.md".to_string());
        }
        let wf_dir = repo_dir.join(".github/workflows");
        let has_wf = wf_dir
            .is_dir()
            .then(|| fs::read_dir(&wf_dir).ok())
            .flatten()
            .map(|rd| {
                rd.flatten().any(|e| {
                    let p = e.path();
                    p.is_file()
                        && matches!(
                            p.extension().and_then(|s| s.to_str()),
                            Some("yml" | "yaml")
                        )
                })
            })
            .unwrap_or(false);
        if !has_wf {
            violations.push("missing_ci_workflow:.github/workflows/*.yml".to_string());
        }
    }

    if task.visibility == "public" {
        let mut scan_candidates: Vec<PathBuf> = Vec::new();
        for top in [
            "README.md",
            "README.zh-CN.md",
            "README.en.md",
            "AGENTS.md",
            "SECURITY.md",
            "CONTRIBUTING.md",
            "NOTICE",
        ] {
            let p = repo_dir.join(top);
            if p.is_file() {
                scan_candidates.push(p);
            }
        }
        let wf_dir = repo_dir.join(".github/workflows");
        if wf_dir.is_dir() {
            let mut wfs: Vec<PathBuf> = fs::read_dir(&wf_dir)
                .ok()
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && matches!(
                            p.extension().and_then(|s| s.to_str()),
                            Some("yml" | "yaml")
                        )
                })
                .collect();
            wfs.sort();
            scan_candidates.extend(wfs);
        }

        let priv_regexes: Vec<(&str, Regex)> = private_slugs
            .iter()
            .filter(|s| !s.is_empty())
            .filter_map(|slug| {
                let pat = format!(r"(?:^|[^A-Za-z0-9_-]){}(?:$|[^A-Za-z0-9_-])", regex::escape(slug));
                Regex::new(&pat).ok().map(|re| (slug.as_str(), re))
            })
            .collect();

        for doc_path in scan_candidates {
            let doc_text = fs::read_to_string(&doc_path).unwrap_or_default();
            let rel_doc = doc_path
                .strip_prefix(repo_dir)
                .unwrap_or(&doc_path)
                .to_string_lossy()
                .replace('\\', "/");
            for cap in home_leak_re.captures_iter(&doc_text) {
                let uname = cap[1].to_ascii_lowercase();
                if !allowed_users.contains(uname.as_str()) {
                    violations.push(format!("personal_path_disclosure:{rel_doc}:{}", &cap[0]));
                    break;
                }
            }
            for (priv_slug, pre) in &priv_regexes {
                if pre.is_match(&doc_text) {
                    violations.push(format!("private_repo_name_disclosure:{rel_doc}:{priv_slug}"));
                }
            }
        }
    }

    let mut out = Map::new();
    out.insert("repo".to_string(), json!(task.repo));
    out.insert("slug".to_string(), json!(task.slug));
    out.insert("visibility".to_string(), json!(task.visibility));
    out.insert("kind".to_string(), json!(task.kind));
    out.insert("language_track".to_string(), json!(task.language_track));
    out.insert("license".to_string(), json!(task.license));
    out.insert("target_dir".to_string(), json!(task.target_dir));
    out.insert("ok".to_string(), json!(violations.is_empty()));
    out.insert("violations".to_string(), json!(violations));
    Value::Object(out)
}


fn strip_fenced_code_blocks(md: &str) -> String {
    let mut out = String::with_capacity(md.len());
    let mut in_fence = false;
    for line in md.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            out.push('\n');
            continue;
        }
        if !in_fence {
            out.push_str(line);
        }
        out.push('\n');
    }
    out
}

pub fn audit_repo_hygiene(repo_dir: &Path, check_public: bool) -> Value {
    let mut findings: Vec<Value> = Vec::new();
    let tracked_out = process::Command::new("git")
        .args(["ls-files"])
        .current_dir(repo_dir)
        .output();
    let tracked: Vec<String> = match tracked_out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .lines()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        _ => Vec::new(),
    };
    let tracked_set: HashSet<&str> = tracked.iter().map(|s| s.as_str()).collect();

    let md_link_re = Regex::new(r"\]\(([^)\s]+)(?:\s+[^)]*)?\)").unwrap();
    let secret_re = Regex::new(
        r"(ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|sk-proj-[A-Za-z0-9_-]{30,})",
    )
    .unwrap();
    let empty_norecurse_re =
        Regex::new(r#"(?m)^\s*norecursedirs\s*=\s*(?:\[\s*\]|""|'')\s*(?:#.*)?$"#).unwrap();

    let mut sibling_wf_names: HashSet<String> = HashSet::new();
    for rel in &tracked {
        if is_workflow_file_path(rel) {
            let fp = repo_dir.join(rel);
            if let Ok(raw_wf) = fs::read_to_string(&fp) {
                sibling_wf_names.insert(extract_workflow_top_name(&raw_wf, rel));
            }
        }
    }

    let mut top_docs_md_count = 0usize;
    let mut has_docs_readme = false;
    let mut has_py_tests = false;
    let mut has_conftest = false;
    let mut wf_mentions_pytest = false;

    for rel in &tracked {
        if rel == "docs/README.md" {
            has_docs_readme = true;
        } else if let Some(rest) = rel.strip_prefix("docs/") {
            if !rest.contains('/') && rest.ends_with(".md") {
                top_docs_md_count += 1;
            }
        }

        let fp = repo_dir.join(rel);
        if !fp.is_file() {
            continue;
        }

        if !is_vendored_path(rel) {
            let base_name = Path::new(rel)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            let lower_base = base_name.to_ascii_lowercase();
            if base_name == "conftest.py" {
                has_conftest = true;
            }
            if rel.ends_with(".py")
                && (lower_base.starts_with("test_") || lower_base.ends_with("_test.py"))
            {
                has_py_tests = true;
            }
            if is_test_file_path(rel) && is_milestone_test_filename(rel) {
                findings.push(json!({
                    "rule": "TEST-MILESTONE-NAMING",
                    "file": rel,
                    "message": "Test filename uses ephemeral milestone/wave/phase/ticket identifier instead of enduring domain contract naming"
                }));
            }
            if rel.ends_with(".py") && fp.metadata().map(|m| m.len()).unwrap_or(0) < 500_000 {
                if let Ok(raw_py) = fs::read_to_string(&fp) {
                    audit_python_except_alias_typos(rel, &raw_py, &mut findings);
                }
            }
        }

        if is_workflow_file_path(rel) {
            if let Ok(raw_wf) = fs::read_to_string(&fp) {
                if raw_wf.to_ascii_lowercase().contains("pytest") {
                    wf_mentions_pytest = true;
                }
                let wf_eval = evaluate_workflow_concurrency_and_triggers(&raw_wf);
                if (wf_eval.has_push || wf_eval.has_pr) && !wf_eval.has_top_concurrency {
                    findings.push(json!({
                        "rule": "CI-MISSING-CONCURRENCY",
                        "file": rel,
                        "message": "Push/pull_request workflow lacks top-level concurrency group"
                    }));
                }
                if wf_eval.has_push && wf_eval.has_pr && !wf_eval.push_filtered {
                    findings.push(json!({
                        "rule": "CI-DUPLICATE-PUSH-PR",
                        "file": rel,
                        "message": "Unfiltered push alongside pull_request triggers duplicate CI runs on open PR branches"
                    }));
                }
                if (wf_eval.push_targets_default || wf_eval.has_release)
                    && wf_eval.top_uncond_cancel_true
                {
                    findings.push(json!({
                        "rule": "CI-UNPROTECTED-MAIN-CANCEL",
                        "file": rel,
                        "message": "Workflow sets unconditional 'cancel-in-progress: true' on default-branch/release runs; protect main with '${{ github.ref != 'refs/heads/main' }}' or '${{ github.event_name == 'pull_request' }}'"
                    }));
                }
                let wf_base_lower = Path::new(rel)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if wf_base_lower.contains("dependabot")
                    && workflow_has_pull_request_target(&raw_wf)
                {
                    findings.push(json!({
                        "rule": "CI-DEPENDABOT-PR-TARGET",
                        "file": rel,
                        "message": "Dependabot workflow uses privileged pull_request_target trigger; migrate to unprivileged workflow_run"
                    }));
                }
                if !sibling_wf_names.is_empty() {
                    for ref_name in extract_workflow_run_references(&raw_wf) {
                        if !sibling_wf_names.contains(&ref_name) {
                            findings.push(json!({
                                "rule": "CI-WORKFLOW-RUN-ORPHAN",
                                "file": rel,
                                "target": ref_name,
                                "message": format!("workflow_run references '{}' which does not match any sibling workflow name", ref_name)
                            }));
                        }
                    }
                }
            }
        }

        if rel.ends_with(".md") {
            if let Ok(raw) = fs::read_to_string(&fp) {
                let active = strip_fenced_code_blocks(&raw);
                for cap in md_link_re.captures_iter(&active) {
                    let target_raw = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                    let target_clean = target_raw.trim_matches(|c| c == '<' || c == '>');
                    if target_clean.starts_with("file://") {
                        findings.push(json!({
                            "rule": "DOC-FILE-URI",
                            "file": rel,
                            "target": target_clean,
                            "message": "Tracked Markdown link uses machine-local file:// URI"
                        }));
                        continue;
                    }
                    if target_clean.is_empty()
                        || target_clean.starts_with('#')
                        || target_clean.contains("://")
                        || target_clean.starts_with("mailto:")
                        || target_clean.starts_with("data:")
                    {
                        continue;
                    }
                    let path_part = target_clean
                        .split('#')
                        .next()
                        .unwrap_or("")
                        .split('?')
                        .next()
                        .unwrap_or("");
                    if path_part.is_empty() {
                        continue;
                    }
                    let base = fp.parent().unwrap_or(repo_dir);
                    let resolved = if let Some(stripped) = path_part.strip_prefix('/') {
                        repo_dir.join(stripped)
                    } else {
                        base.join(path_part)
                    };
                    if !resolved.exists() {
                        findings.push(json!({
                            "rule": "DOC-BROKEN-LINK",
                            "file": rel,
                            "target": path_part,
                            "message": "Broken relative Markdown link in tracked documentation"
                        }));
                    }
                }
            }
        }

        if (rel == "package.json" || rel == "opl-package.json")
            && fp.metadata().map(|m| m.len()).unwrap_or(0) < 2_000_000
        {
            if let Ok(raw) = fs::read_to_string(&fp) {
                match serde_json::from_str::<Value>(&raw) {
                    Ok(doc) => {
                        if rel == "opl-package.json" {
                            audit_opl_package_manifest(repo_dir, &doc, &mut findings);
                        }
                    }
                    Err(e) => {
                        findings.push(json!({
                            "rule": "MANIFEST-INVALID-JSON",
                            "file": rel,
                            "message": format!("Invalid JSON manifest: {e}")
                        }));
                    }
                }
            }
        }

        if check_public
            && !is_test_file_path(rel)
            && fp.metadata().map(|m| m.len()).unwrap_or(0) < 1_000_000
        {
            if let Ok(raw) = fs::read_to_string(&fp) {
                if secret_re.is_match(&raw) {
                    findings.push(json!({
                        "rule": "SEC-PUBLIC-TOKEN",
                        "file": rel,
                        "message": "Potential credential token pattern detected in public tracked file"
                    }));
                }
            }
        }
    }

    if top_docs_md_count >= 3 && !has_docs_readme {
        findings.push(json!({
            "rule": "DOC-MISSING-INDEX",
            "file": "docs/README.md",
            "message": format!("docs/ has {top_docs_md_count} top-level Markdown files without docs/README.md lifecycle index")
        }));
    }

    if tracked_set.contains("pyproject.toml") && has_py_tests {
        let pp_path = repo_dir.join("pyproject.toml");
        if let Ok(pp_raw) = fs::read_to_string(&pp_path) {
            let uses_pytest = pp_raw.to_ascii_lowercase().contains("pytest")
                || has_conftest
                || wf_mentions_pytest;
            if uses_pytest {
                let has_norecurse = ["pyproject.toml", "pytest.ini", "setup.cfg", "tox.ini"]
                    .iter()
                    .any(|cfg_name| {
                        tracked_set.contains(cfg_name)
                            && fs::read_to_string(repo_dir.join(cfg_name))
                                .ok()
                                .map(|ct| {
                                    ct.contains("norecursedirs") && !empty_norecurse_re.is_match(&ct)
                                })
                                .unwrap_or(false)
                    });
                if !has_norecurse {
                    findings.push(json!({
                        "rule": "TEST-PYTEST-NORECURSEDIRS",
                        "file": "pyproject.toml",
                        "message": "Pytest repository lacks non-empty [tool.pytest.ini_options] norecursedirs guard against shadow/worktree traversal"
                    }));
                }
            }
        }
    }

    json!({
        "schema": "opl_repo_hygiene.v1",
        "ok": findings.is_empty(),
        "tracked_files": tracked.len(),
        "findings_count": findings.len(),
        "findings": findings,
    })
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: opl-code-audit <audit-diff|scan-standard|audit-hygiene> ...");
        process::exit(2);
    }

    match args[1].as_str() {
        "audit-diff" => {
            let mut diff_file = "-".to_string();
            let mut fail_on_findings = false;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--diff-file" if i + 1 < args.len() => {
                        diff_file = args[i + 1].clone();
                        i += 2;
                    }
                    "--fail-on-findings" => {
                        fail_on_findings = true;
                        i += 1;
                    }
                    other => {
                        eprintln!("unknown argument: {other}");
                        process::exit(2);
                    }
                }
            }
            let diff_text = if diff_file == "-" {
                let mut s = String::new();
                io::stdin().read_to_string(&mut s).unwrap_or_default();
                s
            } else {
                fs::read_to_string(&diff_file).unwrap_or_default()
            };
            let report = audit_code_review_diff(&diff_text);
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            let count = report["summary"]["findings_count"].as_u64().unwrap_or(0);
            if fail_on_findings && count > 0 {
                process::exit(1);
            }
        }
        "audit-hygiene" => {
            let mut repo_dir = ".".to_string();
            let mut check_public = false;
            let mut fail_on_findings = false;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--repo-dir" if i + 1 < args.len() => {
                        repo_dir = args[i + 1].clone();
                        i += 2;
                    }
                    "--public" => {
                        check_public = true;
                        i += 1;
                    }
                    "--fail-on-findings" => {
                        fail_on_findings = true;
                        i += 1;
                    }
                    other => {
                        eprintln!("unknown argument: {other}");
                        process::exit(2);
                    }
                }
            }
            let report = audit_repo_hygiene(Path::new(&repo_dir), check_public);
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            if fail_on_findings && !report["ok"].as_bool().unwrap_or(false) {
                process::exit(1);
            }
        }
        "scan-standard" => {
            let mut input = String::new();
            io::stdin().read_to_string(&mut input).unwrap_or_default();
            let req: StandardScanRequest = match serde_json::from_str(&input) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("invalid scan-standard request: {e}");
                    process::exit(2);
                }
            };
            let priv_set: BTreeSet<String> = req.private_slugs.into_iter().collect();
            let results: Vec<Value> = req
                .tasks
                .par_iter()
                .map(|t| audit_single_repo_local(t, &priv_set))
                .collect();
            println!("{}", serde_json::to_string(&results).unwrap());
        }
        other => {
            eprintln!("Unknown subcommand: {other}");
            process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_multiline_call_se_r1_and_block_comment_filtering() {
        let diff = "\
diff --git a/src/worker.py b/src/worker.py
--- a/src/worker.py
+++ b/src/worker.py
@@ -1,2 +1,16 @@
+\"\"\"
+state_path.write_text('inside docstring should be ignored')
+\"\"\"
+def run_bounded():
+    subprocess.run(
+        ['git', 'status'],
+        check=False,
+        capture_output=True,
+        text=True,
+        cwd='/tmp',
+        env={},
+        timeout=15,
+    )
";
        let rep = audit_code_review_diff(diff);
        assert_eq!(rep["ok"], true, "Unexpected findings: {rep}");
    }

    #[test]
    fn test_detects_long_transaction_se_r3_and_sm_r2() {
        let diff = "\
diff --git a/src/db.py b/src/db.py
--- a/src/db.py
+++ b/src/db.py
@@ -1,2 +1,18 @@
+def bad_tx(conn):
+    conn.execute('BEGIN IMMEDIATE')
+    x = 1
+    y = 2
+    z = 3
+    a = 4
+    b = 5
+    c = 6
+    d = 7
+    e = 8
+    f = 9
+    g = 10
+    h = 11
+    subprocess.run(['curl', 'https://example.com'], timeout=5)
+    conn.execute('COMMIT')
";
        let rep = audit_code_review_diff(diff);
        assert_eq!(rep["ok"], false);
        assert!(rep["summary"]["by_rule"]["SE-R3"].as_u64().unwrap() >= 1);
    }

    #[test]
    fn test_audit_repo_hygiene_detects_file_uri_and_broken_link() {
        let tmp = env::temp_dir().join(format!("opl-hygiene-test-{}", process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("docs")).unwrap();
        process::Command::new("git").args(["init", "-q"]).current_dir(&tmp).status().unwrap();
        fs::write(tmp.join("README.md"), "See [bad](file:///tmp/x.md) and [missing](docs/nope.md)\n").unwrap();
        fs::write(tmp.join("package.json"), "{\"name\":\"demo\",\"version\":\"1.0.0\"}\n").unwrap();
        process::Command::new("git").args(["add", "-A"]).current_dir(&tmp).status().unwrap();
        let rep = audit_repo_hygiene(&tmp, true);
        let _ = fs::remove_dir_all(&tmp);
        assert_eq!(rep["ok"], false);
        assert_eq!(rep["findings_count"], 2);
    }

    #[test]
    fn test_audit_repo_hygiene_enforces_norecursedirs_concurrency_and_semantic_test_names() {
        let tmp = env::temp_dir().join(format!("opl-hygiene-testgates-{}", process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join(".github/workflows")).unwrap();
        fs::create_dir_all(tmp.join("tests")).unwrap();
        fs::create_dir_all(tmp.join("repos/vendor_pkg/tests")).unwrap();
        process::Command::new("git").args(["init", "-q"]).current_dir(&tmp).status().unwrap();

        fs::write(
            tmp.join("pyproject.toml"),
            "[project]\nname = \"demo\"\nversion = \"0.1.0\"\n[project.optional-dependencies]\ndev = [\"pytest>=8.0\"]\n",
        )
        .unwrap();
        fs::write(tmp.join("tests/test_v4_wp2_sync.py"), "def test_ok():\n    assert True\n").unwrap();
        fs::write(tmp.join("tests/test_sm_r4_and_ipv4.py"), "def test_domain():\n    assert True\n").unwrap();
        fs::write(tmp.join("repos/vendor_pkg/tests/test_phase1.py"), "def test_vendor():\n    pass\n").unwrap();
        fs::write(
            tmp.join(".github/workflows/ci.yml"),
            "name: CI\non:\n  push:\n  pull_request:\nconcurrency:\n  group: ci-${{ github.ref }}\n  cancel-in-progress: true\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest -q\n",
        )
        .unwrap();
        process::Command::new("git").args(["add", "-A"]).current_dir(&tmp).status().unwrap();

        let bad_rep = audit_repo_hygiene(&tmp, false);
        assert_eq!(bad_rep["ok"], false, "Expected hygiene failures: {bad_rep}");
        let rules_hit: BTreeSet<String> = bad_rep["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|f| f["rule"].as_str().map(|s| s.to_string()))
            .collect();
        assert!(rules_hit.contains("TEST-PYTEST-NORECURSEDIRS"), "{bad_rep}");
        assert!(rules_hit.contains("TEST-MILESTONE-NAMING"), "{bad_rep}");
        assert!(rules_hit.contains("CI-DUPLICATE-PUSH-PR"), "{bad_rep}");
        assert!(rules_hit.contains("CI-UNPROTECTED-MAIN-CANCEL"), "{bad_rep}");
        // Vendored test file and legitimate sm_r4/ipv4 domain file must not be flagged
        let milestone_files: Vec<&str> = bad_rep["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["rule"] == "TEST-MILESTONE-NAMING")
            .filter_map(|f| f["file"].as_str())
            .collect();
        assert_eq!(milestone_files, vec!["tests/test_v4_wp2_sync.py"]);

        // Fix all violations and add a reusable workflow_call workflow (must pass with 0 findings)
        fs::remove_file(tmp.join("tests/test_v4_wp2_sync.py")).unwrap();
        fs::write(tmp.join("tests/test_state_hub_sync.py"), "def test_ok():\n    assert True\n").unwrap();
        fs::write(
            tmp.join("pyproject.toml"),
            "[project]\nname = \"demo\"\nversion = \"0.1.0\"\n[tool.pytest.ini_options]\nnorecursedirs = [\".*\", \"repos\", \".worktrees\"]\n",
        )
        .unwrap();
        fs::write(
            tmp.join(".github/workflows/ci.yml"),
            "name: CI\non:\n  push:\n    branches: [main]\n  pull_request:\nconcurrency:\n  group: ci-${{ github.event.pull_request.number || github.ref }}\n  cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest -q\n",
        )
        .unwrap();
        fs::write(
            tmp.join(".github/workflows/deploy-web.yml"),
            "name: Deploy\non:\n  push:\n    branches: [main]\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    concurrency:\n      group: deploy-prod\n      cancel-in-progress: false\n    steps:\n      - run: echo deploy\n",
        )
        .unwrap();
        fs::write(
            tmp.join(".github/workflows/reusable.yml"),
            "name: Reusable\non:\n  workflow_call:\njobs:\n  call:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
        )
        .unwrap();
        process::Command::new("git").args(["add", "-A"]).current_dir(&tmp).status().unwrap();

        let clean_rep = audit_repo_hygiene(&tmp, false);
        let _ = fs::remove_dir_all(&tmp);
        assert_eq!(clean_rep["ok"], true, "Expected 0 findings: {clean_rep}");
    }

    #[test]
    fn test_audit_diff_enforces_test_r1_test_r2_and_ci_r1() {
        let bad_diff = "\
diff --git a/pyproject.toml b/pyproject.toml
--- a/pyproject.toml
+++ b/pyproject.toml
@@ -1,2 +1,5 @@
 [project]
 name = \"demo\"
+[tool.pytest.ini_options]
+testpaths = [\"tests\"]
diff --git a/tests/wave2-gate1-auth.test.mjs b/tests/wave2-gate1-auth.test.mjs
new file mode 100644
--- /dev/null
+++ b/tests/wave2-gate1-auth.test.mjs
@@ -0,0 +1,2 @@
+import test from 'node:test';
+test('ok', () => {});
diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml
new file mode 100644
--- /dev/null
+++ b/.github/workflows/ci.yml
@@ -0,0 +1,9 @@
+name: CI
+on:
+  push:
+    branches: [main]
+  pull_request:
+concurrency:
+  group: ci-${{ github.ref }}
+  cancel-in-progress: true
";
        let rep = audit_code_review_diff(bad_diff);
        assert_eq!(rep["ok"], false, "{rep}");
        assert_eq!(rep["summary"]["by_rule"]["TEST-R1"].as_u64().unwrap(), 1);
        assert_eq!(rep["summary"]["by_rule"]["TEST-R2"].as_u64().unwrap(), 1);
        assert!(rep["summary"]["by_rule"]["CI-R1"].as_u64().unwrap() >= 1);

        let clean_diff = "\
diff --git a/pyproject.toml b/pyproject.toml
--- a/pyproject.toml
+++ b/pyproject.toml
@@ -1,2 +1,6 @@
 [project]
 name = \"demo\"
+[tool.pytest.ini_options]
+testpaths = [\"tests\"]
+norecursedirs = [\".*\", \".local\", \".worktrees\"]
diff --git a/tests/auth-session-contract.test.mjs b/tests/auth-session-contract.test.mjs
new file mode 100644
--- /dev/null
+++ b/tests/auth-session-contract.test.mjs
@@ -0,0 +1,2 @@
+import test from 'node:test';
+test('ok', () => {});
diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml
new file mode 100644
--- /dev/null
+++ b/.github/workflows/ci.yml
@@ -0,0 +1,9 @@
+name: CI
+on:
+  push:
+    branches: [main]
+  pull_request:
+concurrency:
+  group: ci-${{ github.event.pull_request.number || github.ref }}
+  cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}
";
        let clean_rep = audit_code_review_diff(clean_diff);
        assert_eq!(clean_rep["ok"], true, "Unexpected diff findings: {clean_rep}");
    }

    #[test]
    fn slimming_wave_diff_and_helper_guards() {
        let bad_diff = "\
diff --git a/.github/workflows/dependabot-auto-merge.yml b/.github/workflows/dependabot-auto-merge.yml
new file mode 100644
--- /dev/null
+++ b/.github/workflows/dependabot-auto-merge.yml
@@ -0,0 +1,8 @@
+name: Dependabot Auto-Merge
+on:
+  pull_request_target:
+concurrency:
+  group: dep-${{ github.ref }}
+  cancel-in-progress: ${{ github.event_name == 'pull_request_target' }}
diff --git a/Sources/Bridge/AXServer.swift b/Sources/Bridge/AXServer.swift
new file mode 100644
--- /dev/null
+++ b/Sources/Bridge/AXServer.swift
@@ -0,0 +1,5 @@
+let fd = socket(AF_UNIX, SOCK_STREAM, 0)
+let rc = listen(fd, 16)
";
        let rep = audit_code_review_diff(bad_diff);
        assert_eq!(rep["ok"], false, "{rep}");
        assert!(rep["summary"]["by_rule"]["CI-R1"].as_u64().unwrap() >= 1);
        assert_eq!(rep["summary"]["by_rule"]["SE-R1"].as_u64().unwrap(), 1);

        let safe_swift_diff = "\
diff --git a/Sources/Bridge/AXServer.swift b/Sources/Bridge/AXServer.swift
new file mode 100644
--- /dev/null
+++ b/Sources/Bridge/AXServer.swift
@@ -0,0 +1,6 @@
+let fd = socket(AF_UNIX, SOCK_STREAM, 0)
+var one: Int32 = 1
+_ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
+let rc = listen(fd, 16)
";
        let safe_rep = audit_code_review_diff(safe_swift_diff);
        assert_eq!(safe_rep["ok"], true, "Unexpected findings on SO_NOSIGPIPE socket: {safe_rep}");

        let mut py_findings = Vec::new();
        audit_python_except_alias_typos(
            "runtime/paper_project.py",
            "from pkg import CmdError as _v4_cmd_err\nfrom urllib import error as urlerror\ntry:\n    pass\nexcept (_V4_cmd_err, urlerror.URLError) as exc:\n    pass\n",
            &mut py_findings,
        );
        assert_eq!(py_findings.len(), 1, "{py_findings:?}");
        assert_eq!(py_findings[0]["rule"], "PY-EXCEPT-ALIAS-TYPO");
        assert_eq!(py_findings[0]["target"], "_V4_cmd_err");
    }
}
