//! Tests for the `gkread` executor (1.35.0). The board operations run
//! against a stand-in `docker` script that records its argv and prints a
//! canned `hermes kanban ... --json` answer -- what matters is the argv
//! that leaves (Tier 1 values only), and what comes back (bounded,
//! masked, no payload, no parameters).

use std::path::Path;
use std::sync::Arc;

use chrono::TimeZone;
use indexmap::IndexMap;
use serde_json::json;

use super::*;
use crate::audit::AuditLog;
use crate::tier1::{load_tier1, Tier1};

fn vals(pairs: &[(&str, &str)]) -> Values {
    pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<IndexMap<_, _>>()
}

fn try_tier1(dir: &Path, overrides: Value) -> crate::errors::ConfigResult<Tier1> {
    let mut spec = json!({
        "executor": "gkread",
        "allowed_gkread_operations": ["card_show", "card_list", "pending_list", "audit_query"],
        "docker_binary": dir.join("docker").to_str().unwrap(),
        "kanban_container": "hermes-gatekeeper",
        "hermes_binary": "/opt/hermes/hermes",
        "kanban_board": "default",
        "pending_path": dir.join("pending.yaml").to_str().unwrap(),
        "max_timeout_seconds": 20,
        "max_output_bytes": 16384,
    });
    for (k, v) in overrides.as_object().unwrap() {
        if v.is_null() {
            spec.as_object_mut().unwrap().remove(k);
        } else {
            spec[k] = v.clone();
        }
    }
    let doc = json!({"toolkits": {"gk": spec}, "audit": {"dir": dir.join("logs").to_str().unwrap()}});
    let path = dir.join("toolkits.yaml");
    std::fs::write(&path, crate::yaml::dump(&doc)).unwrap();
    load_tier1(path.to_str().unwrap())
}

/// A fake `docker` that appends its argv to `argv.log` and prints `out`.
fn fake_docker(dir: &Path, out: &Value, exit: i32) {
    let answer = dir.join("answer.json");
    std::fs::write(&answer, serde_json::to_string(out).unwrap()).unwrap();
    let script = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{log}'\ncat '{answer}'\nexit {exit}\n",
        log = dir.join("argv.log").display(),
        answer = answer.display(),
    );
    let path = dir.join("docker");
    std::fs::write(&path, script).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn audit(dir: &Path) -> Arc<AuditLog> {
    Arc::new(AuditLog::new(dir.join("logs").to_str().unwrap()).unwrap())
}

async fn call(dir: &Path, op: &str, values: Values) -> ExecResult {
    let tier1 = try_tier1(dir, json!({})).unwrap();
    let tk = tier1.toolkit("gk").unwrap().clone();
    let log = audit(dir);
    let ctx = Context { audit: &log, env: None, timeout_seconds: 10, max_output_bytes: 16384, redact: None };
    run(op, &values, &tk, &ctx).await
}

fn argv_log(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("argv.log")).unwrap_or_default()
}

fn show_answer(comment_body: &str) -> Value {
    json!({
        "task": {"id": "t_0123abcd", "title": "GK-TOOL-READ-1", "status": "running",
                 "assignee": "dev-worker", "created_at": 1_764_590_400, "body": "BODY-NOT-RETURNED"},
        "latest_summary": "did things",
        "comments": [
            {"author": "a", "body": "first", "created_at": 1_764_590_500},
            {"author": "b", "body": comment_body, "created_at": 1_764_590_600},
        ],
        "events": [{"kind": "x", "payload": {"secret": "EVENT-NOT-RETURNED"}}],
        "runs": [{"profile": "dev-worker", "status": "done", "outcome": "completed",
                  "summary": "old", "ended_at": 1_764_590_700, "metadata": {"m": "RUNMETA-NOT-RETURNED"}}],
    })
}

// -- Tier 1 ---------------------------------------------------------------------

#[test]
fn toolkit_loads_and_refuses_bad_shapes() {
    let dir = tempfile::tempdir().unwrap();
    let t = try_tier1(dir.path(), json!({})).unwrap();
    let tk = t.toolkit("gk").unwrap();
    assert_eq!(tk.kanban_container.as_deref(), Some("hermes-gatekeeper"));
    assert_eq!(tk.kanban_board.as_deref(), Some("default"));
    for (over, needle) in [
        (json!({"allowed_gkread_operations": ["card_delete"]}), "unknown: ['card_delete']"),
        (json!({"allowed_gkread_operations": []}), "non-empty subset"),
        (json!({"hermes_binary": "hermes"}), "absolute path"),
        (json!({"docker_binary": "/usr/bin/../bin/docker"}), "absolute path"),
        (json!({"kanban_container": "a;b"}), "letters, digits"),
        (json!({"kanban_board": "../x"}), "letters, digits"),
        (json!({"kanban_container": null}), "kanban_container"),
        (json!({"pending_path": "pending.yaml"}), "pending_path"),
        (json!({"destinations": ["x"]}), "cannot declare destinations"),
    ] {
        let err = try_tier1(dir.path(), over.clone()).unwrap_err();
        assert!(err.message.contains(needle), "{over}: {}", err.message);
    }
    // Only the audit log: no board fields, no pending_path needed.
    let only_audit = json!({"allowed_gkread_operations": ["audit_query"], "docker_binary": null,
        "kanban_container": null, "hermes_binary": null, "kanban_board": null, "pending_path": null});
    let t = try_tier1(dir.path(), only_audit).unwrap();
    assert!(t.toolkit("gk").unwrap().kanban_container.is_none());
}

// -- Parameters -----------------------------------------------------------------

#[test]
fn values_are_checked_whatever_the_tool_declares() {
    let ok = |op: &str, v: &[(&str, &str)]| check_values(op, &vals(v)).is_ok();
    assert!(ok("card_show", &[("id", "t_0123abcd")]));
    for bad in ["t_0123ABCD", "t_0123abc", "t_0123abcde", "0123abcd", "t_0123abc;", "", "t_../../x"] {
        assert!(!ok("card_show", &[("id", bad)]), "{bad}");
    }
    assert!(ok("card_list", &[("status", "blocked"), ("limit", "50")]));
    assert!(!ok("card_list", &[("limit", "51")]));
    assert!(!ok("card_list", &[("limit", "0")]));
    assert!(!ok("card_list", &[("limit", "-1")]));
    assert!(!ok("card_list", &[("status", "archived")]));
    assert!(!ok("card_list", &[("status", "--all")]));
    assert!(ok("pending_list", &[("status", "pending"), ("target", "freecad")]));
    assert!(!ok("pending_list", &[("status", "ok")]));
    assert!(!ok("pending_list", &[("target", "Free CAD")]));
    assert!(ok("audit_query", &[("status", "denied"), ("since_minutes", "1440"), ("tool", "gk.card_show")]));
    assert!(!ok("audit_query", &[("since_minutes", "1441")]));
    assert!(!ok("audit_query", &[("status", "pending")]));
    assert!(!ok("audit_query", &[("tool", "a b")]));
}

// -- Board ----------------------------------------------------------------------

#[tokio::test]
async fn card_show_runs_the_fixed_argv_and_returns_only_the_view() {
    let dir = tempfile::tempdir().unwrap();
    fake_docker(dir.path(), &show_answer("see token=supersecretvalue123 here"), 0);
    let r = call(dir.path(), "card_show", vals(&[("id", "t_0123abcd")])).await;
    assert_eq!(r.outcome, OUTCOME_OK, "{}", r.stderr);
    assert!(r.external_untrusted);
    assert_eq!(argv_log(dir.path()).trim(), "exec hermes-gatekeeper /opt/hermes/hermes kanban --board default show t_0123abcd --json");
    let v: Value = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(v["title"], "GK-TOOL-READ-1");
    assert_eq!(v["assignee"], "dev-worker");
    assert_eq!(v["created_utc"], "2025-12-01T12:00:00Z");
    assert_eq!(v["latest_summary"], "did things");
    assert_eq!(v["last_run"]["outcome"], "completed");
    assert_eq!(v["comments"].as_array().unwrap().len(), 2);
    for absent in ["BODY-NOT-RETURNED", "EVENT-NOT-RETURNED", "RUNMETA-NOT-RETURNED", "supersecretvalue123"] {
        assert!(!r.stdout.contains(absent), "{absent} leaked");
    }
}

#[tokio::test]
async fn long_comments_are_cut_and_output_stays_under_16k() {
    let dir = tempfile::tempdir().unwrap();
    let mut answer = show_answer("x");
    let many: Vec<Value> = (0..60)
        .map(|i| json!({"author": "a", "body": format!("{i}-{}", "y".repeat(2000)), "created_at": 1_764_590_400 + i}))
        .collect();
    answer["comments"] = Value::Array(many);
    fake_docker(dir.path(), &answer, 0);
    let r = call(dir.path(), "card_show", vals(&[("id", "t_0123abcd")])).await;
    assert_eq!(r.outcome, OUTCOME_OK);
    assert!(r.truncated);
    assert!(r.stdout.len() <= MAX_RESULT_BYTES);
    let v: Value = serde_json::from_str(&r.stdout).unwrap();
    let comments = v["comments"].as_array().unwrap();
    assert!(!comments.is_empty());
    // The newest stay, each at most 800 characters.
    assert!(comments.last().unwrap()["body"].as_str().unwrap().starts_with("59-"));
    assert!(comments.iter().all(|c| c["body"].as_str().unwrap().chars().count() <= MAX_COMMENT_CHARS));
    assert!(v["omitted"].as_u64().unwrap() > 0);
}

#[tokio::test]
async fn unknown_card_and_cli_failure_are_plain_failures() {
    let dir = tempfile::tempdir().unwrap();
    fake_docker(dir.path(), &json!("kanban: no such task t_0123abcd"), 1);
    let r = call(dir.path(), "card_show", vals(&[("id", "t_0123abcd")])).await;
    assert_eq!(r.outcome, OUTCOME_FAILED);
    // The fake prints the answer on stdout; the message is the exit code.
    assert!(r.stderr.contains("exit 1") || r.stderr.contains("No such card"), "{}", r.stderr);
    let bad = call(dir.path(), "card_show", vals(&[("id", "t_xyz")])).await;
    assert_eq!(bad.denial_reason.as_deref(), Some("param_invalid"));
    assert!(argv_log(dir.path()).lines().count() == 1, "a bad id must not reach docker");
}

#[tokio::test]
async fn card_list_filters_sorts_limits_and_cuts_titles() {
    let dir = tempfile::tempdir().unwrap();
    let tasks: Vec<Value> = (0..70)
        .map(|i| json!({"id": format!("t_{i:08x}"), "title": format!("{i} {}", "T".repeat(200)),
                        "status": if i % 2 == 0 { "ready" } else { "done" }, "created_at": 1_764_590_400 + i,
                        "body": "BODY-NOT-RETURNED"}))
        .collect();
    fake_docker(dir.path(), &Value::Array(tasks), 0);
    let r = call(dir.path(), "card_list", vals(&[("status", "ready"), ("limit", "5")])).await;
    assert_eq!(r.outcome, OUTCOME_OK, "{}", r.stderr);
    assert!(argv_log(dir.path()).trim().ends_with("kanban --board default list --status ready --json"));
    let v: Value = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(v["total"], 35);
    let cards = v["cards"].as_array().unwrap();
    assert_eq!(cards.len(), 5);
    assert_eq!(cards[0]["id"], "t_00000044"); // 68, the newest ready one
    assert!(cards.iter().all(|c| c["title"].as_str().unwrap().chars().count() <= MAX_TITLE_CHARS));
    assert!(!r.stdout.contains("BODY-NOT-RETURNED"));
    // The default limit and the 16 KB cap hold without a status.
    let all = call(dir.path(), "card_list", vals(&[("limit", "50")])).await;
    assert!(all.stdout.len() <= MAX_RESULT_BYTES);
}

// -- Pending queue --------------------------------------------------------------

#[tokio::test]
async fn pending_list_never_returns_a_payload() {
    let dir = tempfile::tempdir().unwrap();
    let pending = crate::pending::PendingStore::new(dir.path().join("pending.yaml").to_str().unwrap(), audit(dir.path()));
    for (action, id) in [("tool_enable", "freecad.export"), ("grant_set", "infra"), ("tool_update", "kicad.erc")] {
        let mut payload = Map::new();
        payload.insert("id".into(), json!(id));
        payload.insert("spec".into(), json!({"token": "PAYLOAD-NOT-RETURNED"}));
        pending.propose(action, "hermes", payload, "rev").unwrap();
    }
    fake_docker(dir.path(), &json!([]), 0);
    let r = call(dir.path(), "pending_list", vals(&[("status", "pending"), ("target", "freecad")])).await;
    assert_eq!(r.outcome, OUTCOME_OK, "{}", r.stderr);
    let v: Value = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(v["total"], 1);
    let item = &v["items"][0];
    assert_eq!(item["type"], "tool_enable");
    assert_eq!(item["target"], "freecad.export");
    assert_eq!(item["status"], "pending");
    let keys: Vec<&String> = item.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["id", "type", "target", "status", "created_at", "decided_at", "decided_by"]);
    assert!(!r.stdout.contains("PAYLOAD-NOT-RETURNED"));
    assert_eq!(argv_log(dir.path()), "", "pending_list never runs docker");
    let all = call(dir.path(), "pending_list", vals(&[])).await;
    assert_eq!(serde_json::from_str::<Value>(&all.stdout).unwrap()["total"], 3);
}

// -- Audit log ------------------------------------------------------------------

fn audit_line(ts: &str, kind: &str, tool: &str, outcome: &str, ms: i64) -> String {
    serde_json::to_string(&json!({"ts": ts, "kind": kind, "identity": "homelab", "tool": tool,
        "parameters": {"secret": "PARAM-NOT-RETURNED"}, "command": "CMD-NOT-RETURNED",
        "outcome": outcome, "duration_ms": ms, "detail": "DETAIL-NOT-RETURNED"}))
    .unwrap()
}

#[test]
fn audit_query_reads_only_the_window_and_four_fields() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let rotated = [audit_line("2026-12-01T09:00:00+0000", "call", "kuma.monitor_list", "ok", 5)];
    std::fs::write(format!("{}.1", path.display()), rotated.join("\n") + "\n").unwrap();
    let lines = [
        audit_line("2026-12-01T11:00:00+0000", "call", "gk.card_show", "ok", 10),
        audit_line("2026-12-01T11:30:00+0100", "call", "gk.card_show", "denied", 1),
        audit_line("2026-12-01T11:40:00+0000", "admin", "admin.tool_update", "ok", 2),
        audit_line("2026-12-01T11:50:00+0000", "call", "gk.card_list", "failed", 30),
        "not json".to_string(),
    ];
    std::fs::write(&path, lines.join("\n") + "\n").unwrap();
    let now = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();
    let p = path.to_str().unwrap();

    let v = audit_query(p, None, None, 60, 50, now).unwrap();
    // 11:00Z is exactly the cutoff (kept); 11:30+0100 is 10:30Z (outside).
    let tools: Vec<&str> = v["calls"].as_array().unwrap().iter().map(|c| c["tool"].as_str().unwrap()).collect();
    assert_eq!(tools, ["gk.card_list", "gk.card_show"]);
    assert_eq!(v["calls"][0].as_object().unwrap().keys().collect::<Vec<_>>(), ["ts", "tool", "status", "duration_ms"]);
    let text = v.to_string();
    for absent in ["PARAM-NOT-RETURNED", "CMD-NOT-RETURNED", "DETAIL-NOT-RETURNED", "homelab"] {
        assert!(!text.contains(absent), "{absent}");
    }
    // Into the rotated file, with filters.
    let v = audit_query(p, None, Some("ok"), 240, 50, now).unwrap();
    let tools: Vec<&str> = v["calls"].as_array().unwrap().iter().map(|c| c["tool"].as_str().unwrap()).collect();
    assert_eq!(tools, ["gk.card_show", "kuma.monitor_list"]);
    let v = audit_query(p, Some("gk.card_list"), None, 240, 50, now).unwrap();
    assert_eq!(v["matched"], 1);
    let v = audit_query(p, None, None, 240, 1, now).unwrap();
    assert_eq!((v["matched"].as_u64(), v["calls"].as_array().unwrap().len()), (Some(4), 1));
    // No log at all: an empty answer, not an error.
    let none = audit_query(dir.path().join("nope.jsonl").to_str().unwrap(), None, None, 60, 50, now).unwrap();
    assert_eq!(none["matched"], 0);
}

#[test]
fn fit_never_exceeds_the_cap() {
    let big = json!({"latest_summary": "s".repeat(40_000), "comments": []});
    let (text, truncated) = fit(big, MAX_RESULT_BYTES, &|s: &str| s.to_string());
    assert!(truncated && text.len() <= MAX_RESULT_BYTES);
    let (text, truncated) = fit(json!({"a": 1}), MAX_RESULT_BYTES, &|s: &str| s.to_string());
    assert!(!truncated && text.contains("\"a\": 1"));
}

#[test]
fn ages_read_at_a_glance() {
    assert_eq!(age(59), "0m");
    assert_eq!(age(7 * 60), "7m");
    assert_eq!(age(2 * 3600 + 5 * 60), "2h05m");
    assert_eq!(age(3 * 86400 + 4 * 3600), "3d4h");
    assert_eq!(age(-5), "0m");
}

/// `config/examples/gkread-tools.yaml` loads strictly against the toolkit
/// its header documents.
#[test]
fn shipped_example_loads() {
    let dir = tempfile::tempdir().unwrap();
    let tier1 = try_tier1(dir.path(), json!({})).unwrap();
    let examples = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../config/examples/gkread-tools.yaml");
    let catalog = crate::catalog::load_catalog(examples.to_str().unwrap(), &tier1, true).unwrap();
    let mut ids: Vec<&String> = catalog.tools.keys().collect();
    ids.sort();
    assert_eq!(ids, ["gk.audit_query", "gk.card_list", "gk.card_show", "gk.pending_list"]);
    assert!(catalog.tools.values().all(|t| t.category == "read" && t.gkread_operation.is_some()));
}
