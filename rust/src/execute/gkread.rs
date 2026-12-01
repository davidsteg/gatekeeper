//! Built-in `gkread` executor -- read-only views of the coordination state
//! around gatekeeper (1.35.0): the Hermes Kanban board gatekeeper's own
//! agents work on, the pending-approval queue (`pending.yaml`) and the
//! audit log. It replaces the `gk-status`/`gk-show`/`gk-read` shell
//! scripts agents used to run through `docker exec`.
//!
//! Four operations, all reads, and no fifth:
//!
//! - `card_show` -- one card: title, status, assignee, age (UTC), its
//!   comments (each cut to [`MAX_COMMENT_CHARS`]) and the latest run
//!   summary.
//! - `card_list` -- id, title (cut to [`MAX_TITLE_CHARS`]), status and age
//!   of up to [`MAX_LIMIT`] cards, optionally of one status.
//! - `pending_list` -- id/type/target/status/decided_at/decided_by of the
//!   pending-approval queue. Never a payload.
//! - `audit_query` -- timestamp/tool/status/duration of recent calls.
//!   Never parameters, command lines or bodies.
//!
//! **Nothing about *where* is a parameter.** The container, the board,
//! the hermes binary inside it and the `pending.yaml` path are Tier 1
//! (toolkit) values; the audit log is gatekeeper's own. A call only picks
//! a card id (`^t_[0-9a-f]{8}$`), a status from a fixed set, a limit, a
//! window -- each re-checked here by [`check_values`] whatever the tool
//! definition declares. The board is read through
//! `docker exec <container> <hermes> kanban --board <board> show|list --json`
//! as an argv (no shell); nothing is ever written.
//!
//! Every result is JSON, secret-masked ([`crate::secretmask`] and the
//! credential redactor), and at most [`MAX_RESULT_BYTES`] long. Card and
//! queue content was written by agents, so it is marked
//! `external_untrusted` (FR-8.12).

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};
use std::time::Instant;

use chrono::{DateTime, TimeZone, Utc};
use serde_json::{json, Map, Value};

use crate::errors::{DenialReason, Denied};
use crate::execute::{elapsed_ms, ExecResult, Redact, OUTCOME_FAILED, OUTCOME_OK};
use crate::pending::PendingStore;
use crate::pyfmt::{repr_list, repr_str};
use crate::pyjson::{self, Opts};
use crate::tier1::Toolkit;
use crate::validate::Values;

/// Hard ceiling on one result, whatever the tool or toolkit allows.
pub const MAX_RESULT_BYTES: usize = 16 * 1024;
/// The most rows one list returns; the default when no limit is sent.
pub const MAX_LIMIT: u64 = 50;
pub const DEFAULT_LIMIT: u64 = 20;
/// Per-comment and per-title cuts.
pub const MAX_COMMENT_CHARS: usize = 800;
pub const MAX_TITLE_CHARS: usize = 80;
/// The run summary of `card_show`.
pub const MAX_SUMMARY_CHARS: usize = 1500;
/// `audit_query`'s window, in minutes.
pub const MAX_SINCE_MINUTES: u64 = 1440;
pub const DEFAULT_SINCE_MINUTES: u64 = 60;
/// How much of the newest audit history one `audit_query` reads (the
/// active file, then `audit.jsonl.1`), so a call costs the same however
/// large the log is.
pub const AUDIT_SCAN_BYTES: u64 = 8 * 1024 * 1024;
/// What the kanban CLI may print before the call is refused as too large.
pub const MAX_CLI_OUTPUT_BYTES: i64 = 8 * 1024 * 1024;

/// The statuses each operation's `status` parameter may name.
pub const CARD_STATUSES: &[&str] = &["blocked", "done", "ready", "running", "todo"];
pub const PENDING_STATUSES: &[&str] = &["approved", "pending", "rejected", "stale"];
pub const AUDIT_STATUSES: &[&str] = &["denied", "failed", "ok"];

/// The payload keys a pending action's target is read from, first hit wins.
const TARGET_KEYS: &[&str] = &["id", "identity_id", "name", "toolkit", "tool_id"];

fn invalid(message: impl Into<String>) -> Denied {
    Denied::new(DenialReason::ParamInvalid, message)
}

fn failed(message: impl Into<String>, started: Instant) -> ExecResult {
    ExecResult::new(OUTCOME_FAILED, Some(1), "", message, false, elapsed_ms(started))
}

fn ascii_uint(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 6 || !s.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

fn get<'a>(values: &'a Values, key: &str) -> Option<&'a str> {
    values.get(key).map(String::as_str).filter(|v| !v.is_empty())
}

/// `^t_[0-9a-f]{8}$` -- a Hermes Kanban card id.
pub fn is_card_id(s: &str) -> bool {
    s.len() == 10 && s.starts_with("t_") && s[2..].chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

/// `^[a-z0-9][a-z0-9._-]{0,39}$` -- what a pending target filter may be.
fn is_target_filter(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s.chars().next().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

/// A tool id as `audit_query` accepts it (the tool definition narrows it
/// further to an enum of catalog ids).
fn is_tool_id_shape(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 120
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'))
}

/// The executor's own parameter check, applied when the call is built
/// (an audited denial) and again before it runs -- independent of what
/// the tool definition declares, so a loose definition cannot widen what
/// reaches the CLI or the files.
pub fn check_values(operation: &str, values: &Values) -> Result<(), Denied> {
    if let Some(limit) = get(values, "limit") {
        if !ascii_uint(limit).is_some_and(|n| (1..=MAX_LIMIT).contains(&n)) {
            return Err(invalid(format!("Parameter 'limit' must be 1-{MAX_LIMIT}.")));
        }
    }
    let statuses: &[&str] = match operation {
        "card_list" => CARD_STATUSES,
        "pending_list" => PENDING_STATUSES,
        "audit_query" => AUDIT_STATUSES,
        _ => &[],
    };
    if let Some(status) = get(values, "status") {
        if !statuses.contains(&status) {
            return Err(invalid(format!("Parameter 'status' must be one of {}.", repr_list(statuses))));
        }
    }
    match operation {
        "card_show" => {
            if !is_card_id(get(values, "id").unwrap_or("")) {
                return Err(invalid("Parameter 'id' must be a card id like t_0123abcd."));
            }
        }
        "pending_list" => {
            if get(values, "target").is_some_and(|t| !is_target_filter(t)) {
                return Err(invalid(
                    "Parameter 'target' must be lower-case letters, digits, '.', '_' or '-' (at most 40).",
                ));
            }
        }
        "audit_query" => {
            if let Some(since) = get(values, "since_minutes") {
                if !ascii_uint(since).is_some_and(|n| (1..=MAX_SINCE_MINUTES).contains(&n)) {
                    return Err(invalid(format!("Parameter 'since_minutes' must be 1-{MAX_SINCE_MINUTES}.")));
                }
            }
            if get(values, "tool").is_some_and(|t| !is_tool_id_shape(t)) {
                return Err(invalid("Parameter 'tool' must be a tool id."));
            }
        }
        _ => {}
    }
    Ok(())
}

/// Everything a call needs from the service besides the toolkit.
pub struct Context<'a> {
    /// gatekeeper's own audit log: `audit_query` reads it, `pending_list`
    /// hands it to the (read-only) `PendingStore`.
    pub audit: &'a std::sync::Arc<crate::audit::AuditLog>,
    /// The docker environment (`DOCKER_HOST`); `None` inherits it.
    pub env: Option<&'a HashMap<String, String>>,
    pub timeout_seconds: i64,
    pub max_output_bytes: i64,
    pub redact: Option<&'a Redact>,
}

/// Runs one operation. Never writes anything anywhere.
pub async fn run(operation: &str, values: &Values, toolkit: &Toolkit, ctx: &Context<'_>) -> ExecResult {
    let started = Instant::now();
    if let Err(denial) = check_values(operation, values) {
        return ExecResult::denied(&denial, elapsed_ms(started));
    }
    let limit = get(values, "limit").and_then(ascii_uint).unwrap_or(DEFAULT_LIMIT) as usize;
    let cap = (ctx.max_output_bytes.max(1) as usize).min(MAX_RESULT_BYTES);
    let outcome = match operation {
        "card_show" => card_show(get(values, "id").unwrap_or(""), toolkit, ctx).await,
        "card_list" => card_list(get(values, "status"), limit, toolkit, ctx).await,
        "pending_list" => pending_list(get(values, "status"), get(values, "target"), limit, toolkit, ctx),
        "audit_query" => {
            let since = get(values, "since_minutes").and_then(ascii_uint).unwrap_or(DEFAULT_SINCE_MINUTES);
            audit_query(ctx.audit.path(), get(values, "tool"), get(values, "status"), since, limit, Utc::now())
        }
        other => Err(format!("Unknown gkread operation {}.", repr_str(other))),
    };
    let mask = |text: &str| -> String {
        let masked = crate::secretmask::mask_secrets(text);
        match ctx.redact {
            Some(r) => r(&masked),
            None => masked,
        }
    };
    match outcome {
        Err(message) => failed(mask(&message), started),
        Ok(view) => {
            let (text, truncated) = fit(view, cap, &mask);
            ExecResult::new(OUTCOME_OK, Some(0), text, "", truncated, elapsed_ms(started)).untrusted(true)
        }
    }
}

/// Whether the toolkit can work at all: the docker binary for the board
/// operations, `pending.yaml`'s directory for the queue.
pub async fn probe(toolkit: &Toolkit) -> bool {
    let board = toolkit.allows_gkread_operation("card_show") || toolkit.allows_gkread_operation("card_list");
    if board && !toolkit.docker_binary.as_deref().is_some_and(crate::tier1::is_runnable) {
        return false;
    }
    if toolkit.allows_gkread_operation("pending_list") {
        let dir = toolkit.pending_path.as_deref().and_then(|p| std::path::Path::new(p).parent());
        if !dir.is_some_and(|d| d.is_dir()) {
            return false;
        }
    }
    true
}

// -- Output ---------------------------------------------------------------------

fn dumps(value: &Value) -> String {
    let mut opts = Opts::indented(2);
    opts.ensure_ascii = false;
    pyjson::dumps_with(value, &opts)
}

/// Serializes `view` masked, within `cap` bytes: drops the oldest
/// comments, then trailing rows, then cuts the text. Never returns more.
fn fit(mut view: Value, cap: usize, mask: &dyn Fn(&str) -> String) -> (String, bool) {
    let mut truncated = false;
    loop {
        let text = mask(&dumps(&view));
        if text.len() <= cap {
            return (text, truncated);
        }
        truncated = true;
        let Some(obj) = view.as_object_mut() else { break };
        let mut shrunk = false;
        for key in ["comments", "cards", "items", "calls"] {
            if let Some(Value::Array(rows)) = obj.get_mut(key) {
                if !rows.is_empty() {
                    if key == "comments" {
                        rows.remove(0);
                    } else {
                        rows.pop();
                    }
                    shrunk = true;
                    break;
                }
            }
        }
        if shrunk {
            let omitted = obj.get("omitted").and_then(Value::as_u64).unwrap_or(0) + 1;
            obj.insert("omitted".into(), json!(omitted));
            continue;
        }
        if let Some(Value::String(s)) = obj.get_mut("latest_summary") {
            if s.chars().count() > 200 {
                *s = clip(s, 200);
                continue;
            }
        }
        break;
    }
    let text = mask(&dumps(&view));
    let mut end = cap.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    (text[..end].to_string(), true)
}

/// The first `max` characters, with an ellipsis when cut.
pub fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn utc_iso(epoch: i64) -> String {
    Utc.timestamp_opt(epoch, 0).single().map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string()).unwrap_or_default()
}

/// `3d4h`, `2h05m`, `7m` -- an age a human reads at a glance.
pub fn age(seconds: i64) -> String {
    let s = seconds.max(0);
    let (d, h, m) = (s / 86400, (s % 86400) / 3600, (s % 3600) / 60);
    if d > 0 {
        format!("{d}d{h}h")
    } else if h > 0 {
        format!("{h}h{m:02}m")
    } else {
        format!("{m}m")
    }
}

fn epoch_of(v: Option<&Value>) -> Option<i64> {
    match v? {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        _ => None,
    }
}

fn str_field(obj: &Map<String, Value>, key: &str) -> Value {
    match obj.get(key) {
        Some(Value::String(s)) => Value::String(s.clone()),
        _ => Value::Null,
    }
}

// -- Board ----------------------------------------------------------------------

/// `docker exec <container> <hermes> kanban --board <board> <args> --json`,
/// parsed. The argv is Tier 1 values plus checked parameters only.
async fn kanban_json(toolkit: &Toolkit, args: &[&str], ctx: &Context<'_>) -> Result<Value, String> {
    let (Some(docker), Some(container), Some(hermes), Some(board)) = (
        toolkit.docker_binary.as_deref(),
        toolkit.kanban_container.as_deref(),
        toolkit.hermes_binary.as_deref(),
        toolkit.kanban_board.as_deref(),
    ) else {
        return Err("This toolkit has no kanban board configured.".into());
    };
    let mut argv: Vec<String> =
        [docker, "exec", container, hermes, "kanban", "--board", board].iter().map(|s| s.to_string()).collect();
    argv.extend(args.iter().map(|s| s.to_string()));
    argv.push("--json".into());
    let result = crate::execute::local::run(&argv, ctx.timeout_seconds, MAX_CLI_OUTPUT_BYTES, true, None, ctx.env)
        .await
        .map_err(|d| d.agent_message())?;
    if result.truncated {
        return Err("The board answer is larger than this tool reads; narrow it with a status filter.".into());
    }
    if result.outcome != OUTCOME_OK {
        let why = clip(result.stderr.trim(), 300);
        let lower = why.to_lowercase();
        return Err(if lower.contains("no such task") || lower.contains("not found") {
            "No such card on this board.".to_string()
        } else {
            format!("The kanban CLI failed (exit {}): {why}", result.exit_code.unwrap_or(-1))
        });
    }
    serde_json::from_str(result.stdout.trim()).map_err(|_| "The kanban CLI did not answer with JSON.".to_string())
}

async fn card_show(id: &str, toolkit: &Toolkit, ctx: &Context<'_>) -> Result<Value, String> {
    let raw = kanban_json(toolkit, &["show", id], ctx).await?;
    card_view(&raw, Utc::now().timestamp())
}

/// The `card_show` view of `hermes kanban show --json`.
pub fn card_view(raw: &Value, now: i64) -> Result<Value, String> {
    let task = raw.get("task").and_then(Value::as_object).ok_or("The kanban CLI answer has no task.")?;
    let created = epoch_of(task.get("created_at"));
    let comments: Vec<Value> = raw
        .get("comments")
        .and_then(Value::as_array)
        .map(|cs| {
            cs.iter()
                .filter_map(Value::as_object)
                .map(|c| {
                    json!({
                        "author": str_field(c, "author"),
                        "at_utc": epoch_of(c.get("created_at")).map(utc_iso),
                        "body": clip(c.get("body").and_then(Value::as_str).unwrap_or(""), MAX_COMMENT_CHARS),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let last_run = raw.get("runs").and_then(Value::as_array).and_then(|r| r.last()).and_then(Value::as_object);
    let summary = raw
        .get("latest_summary")
        .and_then(Value::as_str)
        .or_else(|| last_run.and_then(|r| r.get("summary")).and_then(Value::as_str))
        .map(|s| clip(s, MAX_SUMMARY_CHARS));
    Ok(json!({
        "id": str_field(task, "id"),
        "title": str_field(task, "title"),
        "status": str_field(task, "status"),
        "assignee": str_field(task, "assignee"),
        "created_utc": created.map(utc_iso),
        "age": created.map(|c| age(now - c)),
        "last_run": last_run.map(|r| json!({
            "profile": str_field(r, "profile"),
            "status": str_field(r, "status"),
            "outcome": str_field(r, "outcome"),
            "ended_utc": epoch_of(r.get("ended_at")).map(utc_iso),
        })),
        "latest_summary": summary,
        "comments": comments,
    }))
}

async fn card_list(status: Option<&str>, limit: usize, toolkit: &Toolkit, ctx: &Context<'_>) -> Result<Value, String> {
    let mut args = vec!["list"];
    if let Some(s) = status {
        args.extend(["--status", s]);
    }
    let raw = kanban_json(toolkit, &args, ctx).await?;
    list_view(&raw, status, limit, Utc::now().timestamp())
}

/// The `card_list` view of `hermes kanban list --json`, newest first.
pub fn list_view(raw: &Value, status: Option<&str>, limit: usize, now: i64) -> Result<Value, String> {
    let rows = raw.as_array().ok_or("The kanban CLI answer is not a list.")?;
    let mut tasks: Vec<&Map<String, Value>> = rows
        .iter()
        .filter_map(Value::as_object)
        .filter(|t| status.is_none_or(|s| t.get("status").and_then(Value::as_str) == Some(s)))
        .collect();
    tasks.sort_by_key(|t| std::cmp::Reverse(epoch_of(t.get("created_at")).unwrap_or(0)));
    let total = tasks.len();
    let cards: Vec<Value> = tasks
        .into_iter()
        .take(limit)
        .map(|t| {
            json!({
                "id": str_field(t, "id"),
                "title": clip(t.get("title").and_then(Value::as_str).unwrap_or(""), MAX_TITLE_CHARS),
                "status": str_field(t, "status"),
                "age": epoch_of(t.get("created_at")).map(|c| age(now - c)),
            })
        })
        .collect();
    Ok(json!({"total": total, "cards": cards}))
}

// -- Pending queue --------------------------------------------------------------

fn pending_list(
    status: Option<&str>,
    target: Option<&str>,
    limit: usize,
    toolkit: &Toolkit,
    ctx: &Context<'_>,
) -> Result<Value, String> {
    let Some(path) = toolkit.pending_path.as_deref() else {
        return Err("This toolkit has no pending_path configured.".into());
    };
    // `list` only reads; the store's write methods are never reached here.
    let store = PendingStore::new(path, ctx.audit.clone());
    let items = store.list(status).map_err(|e| format!("pending.yaml could not be read: {}", e.message))?;
    Ok(pending_view(&items, target, limit))
}

/// The `pending_list` view, newest first. Payloads never leave: only the
/// target name is taken from one.
pub fn pending_view(items: &[crate::pending::PendingAction], target: Option<&str>, limit: usize) -> Value {
    let mut rows: Vec<Value> = Vec::new();
    let mut total = 0;
    for item in items.iter().rev() {
        let tgt = TARGET_KEYS.iter().find_map(|k| item.payload.get(*k).and_then(Value::as_str)).unwrap_or("");
        if target.is_some_and(|t| !tgt.to_lowercase().contains(t)) {
            continue;
        }
        total += 1;
        if rows.len() < limit {
            rows.push(json!({
                "id": item.id,
                "type": item.action,
                "target": clip(tgt, 120),
                "status": item.status,
                "created_at": item.created_at,
                "decided_at": item.decided_at,
                "decided_by": item.decided_by,
            }));
        }
    }
    json!({"total": total, "items": rows})
}

// -- Audit log ------------------------------------------------------------------

/// The newest `budget` bytes of `path` as lines, newest first, plus
/// whether the whole file was read and how many bytes were.
fn tail_lines(path: &str, budget: u64) -> std::io::Result<(Vec<String>, bool, u64)> {
    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((Vec::new(), true, 0)),
        Err(e) => return Err(e),
    };
    let len = file.metadata()?.len();
    let start = len.saturating_sub(budget);
    file.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::with_capacity((len - start) as usize);
    file.take(len - start).read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    if start > 0 && !lines.is_empty() {
        lines.remove(0); // cut mid-line
    }
    lines.reverse();
    Ok((lines, start == 0, len - start))
}

/// The `audit_query` view: calls (not admin events) of the last
/// `since_minutes`, newest first. Only `ts`, `tool`, `outcome` and
/// `duration_ms` are read out of a record.
pub fn audit_query(
    path: &str,
    tool: Option<&str>,
    status: Option<&str>,
    since_minutes: u64,
    limit: usize,
    now: DateTime<Utc>,
) -> Result<Value, String> {
    let cutoff = now - chrono::Duration::minutes(since_minutes as i64);
    let mut calls: Vec<Value> = Vec::new();
    let mut matched = 0usize;
    let mut budget = AUDIT_SCAN_BYTES;
    let mut window_complete = true;
    let mut reached_cutoff = false;
    for file in [path.to_string(), format!("{path}.1")] {
        let (lines, complete, used) =
            tail_lines(&file, budget).map_err(|_| "The audit log could not be read.".to_string())?;
        budget = budget.saturating_sub(used);
        for line in lines {
            let Ok(Value::Object(rec)) = serde_json::from_str::<Value>(&line) else { continue };
            let Some(ts) = rec.get("ts").and_then(Value::as_str) else { continue };
            let Ok(when) = DateTime::parse_from_str(ts, "%Y-%m-%dT%H:%M:%S%z") else { continue };
            // Not a `break`: lines are in write order, but a DST switch
            // or a clock step can put an older stamp after a newer one.
            if when.with_timezone(&Utc) < cutoff {
                reached_cutoff = true;
                continue;
            }
            if rec.get("kind").and_then(Value::as_str) != Some("call") {
                continue;
            }
            let rec_tool = rec.get("tool").and_then(Value::as_str).unwrap_or("");
            let outcome = rec.get("outcome").and_then(Value::as_str).unwrap_or("");
            if tool.is_some_and(|t| t != rec_tool) || status.is_some_and(|s| s != outcome) {
                continue;
            }
            matched += 1;
            if calls.len() < limit {
                calls.push(json!({
                    "ts": ts,
                    "tool": clip(rec_tool, 120),
                    "status": outcome,
                    "duration_ms": rec.get("duration_ms").cloned().unwrap_or(Value::Null),
                }));
            }
        }
        if reached_cutoff {
            break;
        }
        if !complete || budget == 0 {
            window_complete = false;
            break;
        }
    }
    Ok(json!({
        "since_minutes": since_minutes,
        "matched": matched,
        "window_complete": window_complete,
        "calls": calls,
    }))
}

#[cfg(test)]
#[path = "gkread_tests.rs"]
mod tests;
