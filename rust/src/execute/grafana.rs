//! The `grafana` executor (1.37.0): three read-only questions to one
//! Grafana -- a PromQL query, a LogQL query and the alert-rule list.
//!
//! The boundary, all of it Tier 1 or fixed here:
//!
//! * **One Grafana, fixed paths.** The toolkit's `base_url` names it; its
//!   host is checked against `allowed_hosts`/`allowed_cidrs` at load time
//!   and its resolved address re-checked before every request, which then
//!   connects to exactly that address (FR-8.9). Only `GET` is ever sent,
//!   and only to the paths built below -- there is no write operation.
//! * **Named datasources.** A query names a datasource by UID, which must
//!   be in the toolkit's `grafana_datasources`; before the query its type
//!   is read back from Grafana (`prometheus` for PromQL, `loki` for LogQL),
//!   so an allowlisted UID of the wrong kind is refused, not queried.
//! * **Bounded.** Query text at most [`QUERY_MAX_CHARS`]; PromQL range at
//!   most 24 h with a step of at least 15 s; LogQL window at most 6 h and
//!   at most 200 lines; at most [`SERIES_MAX`] series; and the rendered
//!   answer at most [`OUTPUT_MAX_BYTES`] (or the tool's smaller
//!   `max_output_bytes`), cut at a whole item with the cut reported.
//! * **The token as a header**, from the credential store, never in a URL
//!   or the output. Log lines are passed through `mask_secrets` (tokens,
//!   passwords, URL userinfo); IP addresses stay visible.
//!
//! The answer is external, untrusted data (`external_untrusted`).

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use super::http::{credential_headers, resolve_and_check, seconds};
use super::{elapsed_ms, ExecResult, Redact, OUTCOME_FAILED, OUTCOME_OK};
use crate::credentials::CredentialStore;
use crate::errors::{ConfigError, DenialReason, Denied};
use crate::pyfmt::{repr_list, repr_str};
use crate::tier1::{Toolkit, GRAFANA_OPERATIONS};
use crate::validate::Values;

/// Longest PromQL/LogQL text accepted, in characters.
pub const QUERY_MAX_CHARS: usize = 2000;
/// PromQL: the widest window, in minutes (24 h).
pub const PROMQL_MINUTES_MAX: u64 = 24 * 60;
/// PromQL range: the smallest and largest step, in seconds.
pub const PROMQL_STEP_MIN: u64 = 15;
pub const PROMQL_STEP_MAX: u64 = 3600;
/// LogQL: the widest window, in minutes (6 h).
pub const LOKI_MINUTES_MAX: u64 = 6 * 60;
/// LogQL: the most log lines asked for and returned.
pub const LOKI_LIMIT_MAX: u64 = 200;
/// The most series (PromQL, LogQL metric queries) or streams returned.
pub const SERIES_MAX: usize = 200;
/// The ceiling on the rendered answer, whatever the tool says.
pub const OUTPUT_MAX_BYTES: usize = 16 * 1024;
/// Alert rules: query text per rule is cut to this many characters.
pub const RULE_QUERY_MAX_CHARS: usize = 1000;
/// Alert rules: the longest `title_contains` filter.
pub const TITLE_FILTER_MAX_CHARS: usize = 200;
/// The most a single Grafana answer may weigh before it is refused
/// unparsed (a 24 h range over hundreds of series is easily this).
const RAW_MAX_BYTES: usize = 16 * 1024 * 1024;

fn get<'a>(values: &'a Values, key: &str) -> Option<&'a str> {
    values.get(key).map(String::as_str).filter(|v| !v.is_empty())
}

fn ascii_uint(s: &str) -> Option<u64> {
    if s.is_empty() || !s.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

fn bounded(values: &Values, key: &str, default: u64, min: u64, max: u64, unit: &str) -> Result<u64, Denied> {
    match get(values, key) {
        None => Ok(default),
        Some(v) => ascii_uint(v).filter(|n| (min..=max).contains(n)).ok_or_else(|| {
            Denied::new(DenialReason::ParamInvalid, format!("Parameter {} must be {min}-{max}{unit}.", repr_str(key)))
        }),
    }
}

/// The executor's own floor under whatever the tool definition says --
/// applied by `validate::build_grafana_call` and again by [`run`].
pub fn check_values(operation: &str, values: &Values, toolkit: &Toolkit) -> Result<(), Denied> {
    let invalid = |msg: String| Err(Denied::new(DenialReason::ParamInvalid, msg));
    match operation {
        "promql_query" | "loki_query" => {
            let ds = get(values, "datasource").unwrap_or("");
            if !toolkit.allows_grafana_datasource(ds) {
                return Err(Denied::new(
                    DenialReason::Tier1Violation,
                    format!("Datasource {} is not in this toolkit's grafana_datasources.", repr_str(ds)),
                ));
            }
            let query = get(values, "query").unwrap_or("");
            if query.trim().is_empty() || query.chars().count() > QUERY_MAX_CHARS {
                return invalid(format!("Parameter 'query' must be 1-{QUERY_MAX_CHARS} characters."));
            }
            if operation == "promql_query" {
                let mode = get(values, "mode").unwrap_or("instant");
                if !matches!(mode, "instant" | "range") {
                    return invalid("Parameter 'mode' must be 'instant' or 'range'.".into());
                }
                let minutes = bounded(values, "minutes", 60, 1, PROMQL_MINUTES_MAX, " minutes")?;
                let step = bounded(values, "step_seconds", 60, PROMQL_STEP_MIN, PROMQL_STEP_MAX, " seconds")?;
                if mode == "range" && minutes * 60 / step > 11_000 {
                    return invalid("Range too fine: minutes*60/step_seconds must stay at or below 11000 points.".into());
                }
            } else {
                bounded(values, "minutes", 60, 1, LOKI_MINUTES_MAX, " minutes")?;
                bounded(values, "limit", 100, 1, LOKI_LIMIT_MAX, " lines")?;
            }
        }
        "alert_rule_get" => {
            if get(values, "title_contains").is_some_and(|t| t.chars().count() > TITLE_FILTER_MAX_CHARS) {
                return invalid(format!("Parameter 'title_contains' must be at most {TITLE_FILTER_MAX_CHARS} characters."));
            }
        }
        _ => {
            return Err(Denied::new(
                DenialReason::Tier1Violation,
                format!("Grafana operation {} is unknown (known: {}).", repr_str(operation), repr_list(GRAFANA_OPERATIONS)),
            ))
        }
    }
    Ok(())
}

/// Why one request stopped.
enum Fail {
    Denied(Denied),
    Timeout,
    Error(String),
}

/// Grafana's root: scheme, host (no brackets), port and path prefix
/// (without a trailing slash, so a Grafana under a subpath works).
struct Endpoint {
    url: url::Url,
    host: String,
    port: u16,
}

fn endpoint(base_url: &str) -> Option<Endpoint> {
    let url = url::Url::parse(base_url).ok()?;
    let host = match url.host()? {
        url::Host::Ipv6(addr) => addr.to_string(),
        url::Host::Ipv4(addr) => addr.to_string(),
        url::Host::Domain(d) => d.to_lowercase(),
    };
    let port = url.port_or_known_default()?;
    Some(Endpoint { url, host, port })
}

struct Client<'a> {
    toolkit: &'a Toolkit,
    ep: Endpoint,
    headers: Vec<(String, String)>,
    deadline: Instant,
}

impl Client<'_> {
    /// `GET <base>/<path>?<query>`, JSON answer. The client can only reach
    /// the address just checked: pinned, no proxy, no redirects (FR-8.9).
    async fn get_json(&self, path: &str, query: &[(&str, String)]) -> Result<Value, Fail> {
        let mut url = self.ep.url.clone();
        let prefix = url.path().trim_end_matches('/').to_string();
        url.set_path(&format!("{prefix}{path}"));
        url.set_query(None);
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query {
                pairs.append_pair(k, v);
            }
        }
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Fail::Timeout);
        }
        match tokio::time::timeout(left, self.fetch(url)).await {
            Err(_) => Err(Fail::Timeout),
            Ok(r) => r,
        }
    }

    async fn fetch(&self, url: url::Url) -> Result<Value, Fail> {
        let resolved = resolve_and_check(&self.ep.host, self.ep.port, self.toolkit).await.map_err(Fail::Denied)?;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .resolve(&self.ep.host, SocketAddr::new(resolved.addr.ip(), self.ep.port))
            .build()
            .map_err(|e| Fail::Error(format!("Could not build the HTTP client: {e}")))?;
        let mut req = client.get(url.clone()).header("Accept", "application/json");
        for (name, value) in &self.headers {
            req = req.header(name.as_str(), value.as_str());
        }
        let path = url.path().to_string();
        let mut response = req.send().await.map_err(|e| Fail::Error(format!("GET {path} failed: {}", e.without_url())))?;
        let status = response.status().as_u16();
        if (300..400).contains(&status) {
            return Err(Fail::Error(format!("GET {path} redirected ({status}); redirects are not followed.")));
        }
        let mut raw: Vec<u8> = Vec::new();
        while let Some(chunk) =
            response.chunk().await.map_err(|e| Fail::Error(format!("GET {path} failed while reading: {}", e.without_url())))?
        {
            if raw.len() + chunk.len() > RAW_MAX_BYTES {
                return Err(Fail::Error(format!(
                    "Grafana answered with more than {RAW_MAX_BYTES} bytes; nothing was returned. \
                     Narrow the query (fewer series, shorter window, larger step)."
                )));
            }
            raw.extend_from_slice(&chunk);
        }
        if status == 401 || status == 403 {
            return Err(Fail::Error(format!(
                "GET {path} was refused with {status}: Grafana did not accept the toolkit's credential for this."
            )));
        }
        if !(200..300).contains(&status) {
            let text = String::from_utf8_lossy(&raw);
            let detail: String = text.trim().chars().take(500).collect();
            return Err(Fail::Error(format!("GET {path} returned {status}: {detail}")));
        }
        serde_json::from_slice(&raw).map_err(|_| Fail::Error(format!("GET {path} returned a body that is not JSON.")))
    }

    /// The datasource's type, read back from Grafana, must be `want`.
    async fn check_datasource(&self, uid: &str, want: &str) -> Result<(), Fail> {
        let ds = self.get_json(&format!("/api/datasources/uid/{uid}"), &[]).await?;
        let kind = ds.get("type").and_then(Value::as_str).unwrap_or("");
        if kind != want {
            return Err(Fail::Denied(Denied::new(
                DenialReason::Tier1Violation,
                format!("Datasource {} is of type {}, this operation needs {}.", repr_str(uid), repr_str(kind), repr_str(want)),
            )));
        }
        Ok(())
    }
}

/// Appends items while the rendered answer stays within `budget` bytes;
/// returns how many were left out.
fn fit(items: Vec<Value>, budget: &mut usize) -> (Vec<Value>, usize) {
    let total = items.len();
    let mut kept = Vec::new();
    for item in items {
        let size = item.to_string().len() + 1;
        if size > *budget {
            break;
        }
        *budget -= size;
        kept.push(item);
    }
    let omitted = total - kept.len();
    (kept, omitted)
}

fn render(mut head: Map<String, Value>, key: &str, items: Vec<Value>, cap: usize) -> (String, bool) {
    let total = items.len();
    head.insert("count".into(), json!(total));
    let overhead = Value::Object(head.clone()).to_string().len() + key.len() + 64;
    let mut budget = cap.saturating_sub(overhead);
    let (kept, omitted) = fit(items, &mut budget);
    if omitted > 0 {
        head.insert("omitted".into(), json!(omitted));
        head.insert(
            "note".into(),
            json!(format!("{omitted} of {total} left out to stay within {cap} bytes; narrow the query or filter.")),
        );
    }
    let limited = head.contains_key("series_limit");
    head.insert(key.into(), Value::Array(kept));
    (Value::Object(head).to_string(), omitted > 0 || limited)
}

/// One Prometheus-API series as `{metric, value}` or `{metric, values}`.
fn series(result: &[Value]) -> Vec<Value> {
    result
        .iter()
        .map(|s| {
            let mut out = Map::new();
            out.insert("metric".into(), s.get("metric").cloned().unwrap_or(json!({})));
            if let Some(v) = s.get("value") {
                out.insert("value".into(), v.clone());
            }
            if let Some(v) = s.get("values") {
                out.insert("values".into(), v.clone());
            }
            Value::Object(out)
        })
        .collect()
}

/// `data` of a Prometheus-style answer, or the error it carries.
fn prom_data(answer: &Value) -> Result<&Value, Fail> {
    if answer.get("status").and_then(Value::as_str) == Some("error") {
        let error = answer.get("error").and_then(Value::as_str).unwrap_or("query failed");
        return Err(Fail::Error(format!("The datasource refused the query: {error}")));
    }
    answer.get("data").ok_or_else(|| Fail::Error("The datasource answer has no 'data'.".into()))
}

fn limit_series(mut items: Vec<Value>, head: &mut Map<String, Value>) -> Vec<Value> {
    if items.len() > SERIES_MAX {
        head.insert("series_total".into(), json!(items.len()));
        head.insert("series_limit".into(), json!(SERIES_MAX));
        items.truncate(SERIES_MAX);
    }
    items
}

async fn promql(c: &Client<'_>, values: &Values, cap: usize) -> Result<(String, bool), Fail> {
    let uid = get(values, "datasource").unwrap_or("");
    c.check_datasource(uid, "prometheus").await?;
    let query = get(values, "query").unwrap_or("").to_string();
    let mode = get(values, "mode").unwrap_or("instant");
    let minutes = get(values, "minutes").and_then(ascii_uint).unwrap_or(60);
    let step = get(values, "step_seconds").and_then(ascii_uint).unwrap_or(60);
    let now = chrono::Utc::now().timestamp();
    let base = format!("/api/datasources/proxy/uid/{uid}/api/v1");
    let answer = if mode == "range" {
        let q = [
            ("query", query),
            ("start", (now - (minutes as i64) * 60).to_string()),
            ("end", now.to_string()),
            ("step", step.to_string()),
        ];
        c.get_json(&format!("{base}/query_range"), &q).await?
    } else {
        c.get_json(&format!("{base}/query"), &[("query", query), ("time", now.to_string())]).await?
    };
    let data = prom_data(&answer)?;
    let kind = data.get("resultType").and_then(Value::as_str).unwrap_or("").to_string();
    let mut head = Map::new();
    head.insert("datasource".into(), json!(uid));
    head.insert("mode".into(), json!(mode));
    head.insert("result_type".into(), json!(kind));
    if mode == "range" {
        head.insert("minutes".into(), json!(minutes));
        head.insert("step_seconds".into(), json!(step));
    }
    let items = match data.get("result") {
        Some(Value::Array(result)) => series(result),
        // A scalar or string result: one item.
        Some(other) => vec![json!({"value": other})],
        None => Vec::new(),
    };
    let items = limit_series(items, &mut head);
    Ok(render(head, "series", items, cap))
}

fn ns_to_rfc3339(ns: &str) -> String {
    ns.parse::<i64>()
        .ok()
        .and_then(|n| chrono::DateTime::from_timestamp(n / 1_000_000_000, (n % 1_000_000_000) as u32))
        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
        .unwrap_or_else(|| ns.to_string())
}

async fn loki(c: &Client<'_>, values: &Values, cap: usize) -> Result<(String, bool), Fail> {
    let uid = get(values, "datasource").unwrap_or("");
    c.check_datasource(uid, "loki").await?;
    let query = get(values, "query").unwrap_or("").to_string();
    let minutes = get(values, "minutes").and_then(ascii_uint).unwrap_or(60);
    let limit = get(values, "limit").and_then(ascii_uint).unwrap_or(100);
    let now_ns = chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default();
    let start_ns = now_ns - (minutes as i64) * 60 * 1_000_000_000;
    let q = [
        ("query", query),
        ("start", start_ns.to_string()),
        ("end", now_ns.to_string()),
        ("limit", limit.to_string()),
        ("direction", "backward".to_string()),
    ];
    let answer = c.get_json(&format!("/api/datasources/proxy/uid/{uid}/loki/api/v1/query_range"), &q).await?;
    let data = prom_data(&answer)?;
    let kind = data.get("resultType").and_then(Value::as_str).unwrap_or("").to_string();
    let mut head = Map::new();
    head.insert("datasource".into(), json!(uid));
    head.insert("minutes".into(), json!(minutes));
    head.insert("result_type".into(), json!(kind));
    let result: &[Value] = data.get("result").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
    if kind != "streams" {
        // A LogQL metric query: series like PromQL.
        let items = limit_series(series(result), &mut head);
        return Ok(render(head, "series", items, cap));
    }
    // Log lines, newest first, one item per line, at most `limit`.
    let mut lines: Vec<(String, Value)> = Vec::new();
    for stream in result {
        let labels = stream.get("stream").cloned().unwrap_or(json!({}));
        for entry in stream.get("values").and_then(Value::as_array).into_iter().flatten() {
            let ts = entry.get(0).and_then(Value::as_str).unwrap_or("").to_string();
            let line = entry.get(1).and_then(Value::as_str).unwrap_or("");
            let line = crate::secretmask::mask_secrets(line);
            lines.push((ts.clone(), json!({"ts": ns_to_rfc3339(&ts), "labels": labels, "line": line})));
        }
    }
    // Nanosecond strings of equal length sort as numbers.
    lines.sort_by(|a, b| (b.0.len(), &b.0).cmp(&(a.0.len(), &a.0)));
    lines.truncate(limit as usize);
    let items = lines.into_iter().map(|(_, v)| v).collect();
    Ok(render(head, "lines", items, cap))
}

fn cut(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max).collect();
    out.push('…');
    out
}

/// The queries of one rule's `data` as `A: <expr>; B: <expression>`.
fn rule_query(data: &[Value]) -> String {
    let parts: Vec<String> = data
        .iter()
        .map(|d| {
            let ref_id = d.get("refId").and_then(Value::as_str).unwrap_or("?");
            let model = d.get("model").cloned().unwrap_or(Value::Null);
            let text = ["expr", "expression", "query", "rawSql"]
                .iter()
                .find_map(|k| model.get(*k).and_then(Value::as_str).filter(|s| !s.is_empty()))
                .map(str::to_string)
                .or_else(|| model.get("type").and_then(Value::as_str).map(|t| format!("<{t}>")))
                .unwrap_or_default();
            format!("{ref_id}: {text}")
        })
        .collect();
    cut(&parts.join("; "), RULE_QUERY_MAX_CHARS)
}

/// The threshold(s) of a rule: every `threshold` expression's evaluator
/// and every `classic_conditions` evaluator, as Grafana stores them.
fn rule_threshold(data: &[Value]) -> Value {
    let mut out = Vec::new();
    for d in data {
        let model = d.get("model").cloned().unwrap_or(Value::Null);
        let kind = model.get("type").and_then(Value::as_str).unwrap_or("");
        if kind != "threshold" && kind != "classic_conditions" {
            continue;
        }
        for cond in model.get("conditions").and_then(Value::as_array).into_iter().flatten() {
            if let Some(ev) = cond.get("evaluator") {
                out.push(json!({
                    "ref": d.get("refId"),
                    "input": model.get("expression"),
                    "type": ev.get("type"),
                    "params": ev.get("params"),
                }));
            }
        }
    }
    Value::Array(out)
}

fn rule_item(rule: &Value, folder: Option<&str>, group: Option<&str>) -> Value {
    let data: &[Value] = rule.get("data").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
    let provenance = rule.get("provenance").and_then(Value::as_str).unwrap_or("");
    let receiver = rule
        .get("notification_settings")
        .and_then(|n| n.get("receiver"))
        .and_then(Value::as_str)
        .map(|r| json!(r))
        .unwrap_or(json!("(notification policy)"));
    json!({
        "title": rule.get("title"),
        "uid": rule.get("uid"),
        "folder": folder.map(|f| json!(f)).unwrap_or_else(|| rule.get("folderUID").cloned().unwrap_or(Value::Null)),
        "group": group.map(|g| json!(g)).unwrap_or_else(|| rule.get("ruleGroup").cloned().unwrap_or(Value::Null)),
        "query": rule_query(data),
        "condition": rule.get("condition"),
        "threshold": rule_threshold(data),
        "for": rule.get("for"),
        "contact_point": receiver,
        "labels": rule.get("labels"),
        "paused": rule.get("isPaused"),
        "provisioned": !provenance.is_empty(),
        "provenance": provenance,
        // Grafana's API does not say which provisioning file a rule came
        // from; `provenance: file` is all it exposes.
        "file": Value::Null,
    })
}

async fn alert_rules(c: &Client<'_>, values: &Values, cap: usize) -> Result<(String, bool), Fail> {
    let filter = get(values, "title_contains").map(str::to_lowercase);
    // The ruler API: every folder and group, with folder titles. The
    // provisioning API: every rule with `provenance`. Either alone is
    // enough; a rule seen by both is listed once.
    let ruler = c.get_json("/api/ruler/grafana/api/v1/rules", &[]).await;
    let provisioning = c.get_json("/api/v1/provisioning/alert-rules", &[]).await;
    let mut notes: Vec<String> = Vec::new();
    let mut items: Vec<(String, Value)> = Vec::new();
    let mut seen: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    match &ruler {
        Ok(Value::Object(folders)) => {
            for (folder, groups) in folders {
                for group in groups.as_array().into_iter().flatten() {
                    let gname = group.get("name").and_then(Value::as_str);
                    for r in group.get("rules").and_then(Value::as_array).into_iter().flatten() {
                        let Some(ga) = r.get("grafana_alert") else { continue };
                        let mut rule = ga.clone();
                        if let Value::Object(m) = &mut rule {
                            for k in ["for", "labels"] {
                                if let Some(v) = r.get(k) {
                                    m.insert(k.into(), v.clone());
                                }
                            }
                            if let Some(p) = m.get("is_paused").cloned() {
                                m.insert("isPaused".into(), p);
                            }
                        }
                        let uid = rule.get("uid").and_then(Value::as_str).unwrap_or("").to_string();
                        seen.insert(uid.clone(), items.len());
                        items.push((uid, rule_item(&rule, Some(folder), gname)));
                    }
                }
            }
        }
        Ok(_) => notes.push("ruler API: unexpected answer".into()),
        Err(Fail::Error(e)) => notes.push(format!("ruler API: {e}")),
        Err(Fail::Timeout) => return Err(Fail::Timeout),
        Err(Fail::Denied(d)) => return Err(Fail::Denied(d.clone())),
    }
    match provisioning {
        Ok(Value::Array(rules)) => {
            for rule in rules {
                let uid = rule.get("uid").and_then(Value::as_str).unwrap_or("").to_string();
                match seen.get(&uid) {
                    // The ruler's copy has the folder title; take the
                    // provisioning API's provenance, which is authoritative.
                    Some(&i) => {
                        let p = rule.get("provenance").and_then(Value::as_str).unwrap_or("");
                        if let Value::Object(m) = &mut items[i].1 {
                            m.insert("provisioned".into(), json!(!p.is_empty()));
                            m.insert("provenance".into(), json!(p));
                        }
                    }
                    None => {
                        seen.insert(uid.clone(), items.len());
                        items.push((uid, rule_item(&rule, None, None)));
                    }
                }
            }
        }
        Ok(_) => notes.push("provisioning API: unexpected answer".into()),
        Err(Fail::Error(e)) => notes.push(format!("provisioning API: {e}")),
        Err(Fail::Timeout) => return Err(Fail::Timeout),
        Err(Fail::Denied(d)) => return Err(Fail::Denied(d)),
    }
    if ruler.is_err() && items.is_empty() && notes.len() == 2 {
        return Err(Fail::Error(format!("Neither alert-rule API answered: {}", notes.join(" / "))));
    }
    let total = items.len();
    let mut kept: Vec<Value> = items
        .into_iter()
        .map(|(_, v)| v)
        .filter(|v| match &filter {
            None => true,
            Some(f) => v.get("title").and_then(Value::as_str).is_some_and(|t| t.to_lowercase().contains(f.as_str())),
        })
        .collect();
    kept.sort_by(|a, b| {
        let key = |v: &Value| {
            (
                v.get("folder").map(Value::to_string).unwrap_or_default(),
                v.get("group").map(Value::to_string).unwrap_or_default(),
                v.get("title").map(Value::to_string).unwrap_or_default(),
            )
        };
        key(a).cmp(&key(b))
    });
    let mut head = Map::new();
    head.insert("rules_total".into(), json!(total));
    if let Some(f) = get(values, "title_contains") {
        head.insert("title_contains".into(), json!(f));
    }
    if !notes.is_empty() {
        head.insert("warnings".into(), json!(notes));
    }
    Ok(render(head, "rules", kept, cap))
}

/// One `grafana` operation.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    operation: &str,
    values: &Values,
    toolkit: &Toolkit,
    credentials: Option<&CredentialStore>,
    timeout_seconds: f64,
    max_output_bytes: i64,
    redact: Option<&Redact>,
) -> Result<ExecResult, ConfigError> {
    let started = Instant::now();
    let clean = |text: &str| -> String {
        match redact {
            Some(r) => r(text),
            None => text.to_string(),
        }
    };
    let denied = |denial: Denied| ExecResult::denied(&denial, elapsed_ms(started));

    // Defensive re-checks: the operation is fixed per tool and the values
    // were checked by `validate::build_grafana_call`.
    if !toolkit.allows_grafana_operation(operation) || !GRAFANA_OPERATIONS.contains(&operation) {
        return Ok(denied(Denied::new(
            DenialReason::Tier1Violation,
            format!("Grafana operation {} is not allowed for this toolkit.", repr_str(operation)),
        )));
    }
    if let Err(denial) = check_values(operation, values, toolkit) {
        return Ok(denied(denial));
    }
    let name = toolkit.credential.as_deref().unwrap_or("");
    let (Some(store), false) = (credentials, name.is_empty()) else {
        return Ok(denied(Denied::new(
            DenialReason::CredentialUnavailable,
            "This toolkit needs the Grafana token in the credential store.",
        )));
    };
    let Some(credential) = store.resolve(name)? else {
        return Ok(denied(Denied::new(
            DenialReason::CredentialUnavailable,
            format!("Credential {} is not configured yet.", repr_str(name)),
        )));
    };
    let Some(ep) = endpoint(toolkit.base_url.as_deref().unwrap_or("")) else {
        return Ok(ExecResult::new(OUTCOME_FAILED, None, "", "The toolkit's base_url is not usable.", false, elapsed_ms(started)));
    };
    let client = Client {
        toolkit,
        ep,
        headers: credential_headers(Some(&credential)),
        deadline: started + seconds(timeout_seconds.max(0.0)),
    };
    let cap = if max_output_bytes > 0 { (max_output_bytes as usize).min(OUTPUT_MAX_BYTES) } else { OUTPUT_MAX_BYTES };
    let outcome = match operation {
        "promql_query" => promql(&client, values, cap).await,
        "loki_query" => loki(&client, values, cap).await,
        _ => alert_rules(&client, values, cap).await,
    };
    let duration = elapsed_ms(started);
    Ok(match outcome {
        Ok((text, truncated)) => ExecResult::new(OUTCOME_OK, Some(0), clean(&text), "", truncated, duration).untrusted(true),
        Err(Fail::Denied(denial)) => ExecResult::denied(&denial, duration),
        Err(Fail::Timeout) => ExecResult::new(
            OUTCOME_FAILED,
            None,
            "",
            format!("Timeout of {}s exceeded.", super::http::fmt_seconds(timeout_seconds)),
            false,
            duration,
        )
        .untrusted(true),
        Err(Fail::Error(text)) => ExecResult::new(OUTCOME_FAILED, Some(1), "", clean(&text), false, duration).untrusted(true),
    })
}

/// TCP reachability of the checked Grafana only, for /health/ready.
pub async fn probe(toolkit: &Toolkit) -> bool {
    let Some(ep) = endpoint(toolkit.base_url.as_deref().unwrap_or("")) else { return false };
    let Ok(resolved) = resolve_and_check(&ep.host, ep.port, toolkit).await else { return false };
    matches!(
        tokio::time::timeout(Duration::from_secs(5), tokio::net::TcpStream::connect(resolved.addr)).await,
        Ok(Ok(_))
    )
}

#[cfg(test)]
#[path = "grafana_tests.rs"]
mod tests;
