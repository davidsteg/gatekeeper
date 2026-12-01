//! Tests for the `grafana` executor against a real loopback HTTP server
//! playing Grafana: only GETs to the fixed paths, the token in a header,
//! the datasource type checked before a query, and every bound enforced.

use std::sync::Arc;

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;

use super::*;
use crate::credentials::tests::env;
use crate::tier1::{load_tier1, Tier1};

const TOKEN: &str = "glsa_test-token-value";

/// Every request the fake Grafana saw: (method, path?query, authorization).
type Seen = Arc<parking_lot::Mutex<Vec<(String, String, String)>>>;

fn ok(body: Value) -> hyper::Response<Full<Bytes>> {
    hyper::Response::builder()
        .status(200)
        .header("Content-Type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap()
}

fn rule(uid: &str, title: &str, provenance: &str) -> Value {
    json!({
        "uid": uid, "title": title, "folderUID": "f1", "ruleGroup": "g1", "for": "5m",
        "condition": "C", "provenance": provenance, "labels": {"severity": "warn"},
        "notification_settings": {"receiver": "telegram"},
        "data": [
            {"refId": "A", "model": {"expr": format!("sum(rate(pf_bytes{{dir=\"out\"}}[5m])) /* {} */", "x".repeat(1200))}},
            {"refId": "C", "model": {"type": "threshold", "expression": "A",
              "conditions": [{"evaluator": {"type": "gt", "params": [1000000]}}]}}
        ]
    })
}

async fn handle(req: hyper::Request<Incoming>, seen: Seen) -> Result<hyper::Response<Full<Bytes>>, std::convert::Infallible> {
    let method = req.method().to_string();
    let pq = req.uri().path_and_query().map(|p| p.to_string()).unwrap_or_default();
    let auth = req.headers().get("authorization").map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()).unwrap_or_default();
    seen.lock().push((method, pq.clone(), auth.clone()));
    if auth != format!("Bearer {TOKEN}") {
        return Ok(hyper::Response::builder().status(401).body(Full::new(Bytes::from("{}"))).unwrap());
    }
    let path = req.uri().path().to_string();
    let body = match path.as_str() {
        "/api/datasources/uid/vm" => json!({"uid": "vm", "type": "prometheus"}),
        "/api/datasources/uid/lk" => json!({"uid": "lk", "type": "loki"}),
        "/api/datasources/proxy/uid/vm/api/v1/query" => json!({"status": "success", "data": {"resultType": "vector",
            "result": (0..250).map(|i| json!({"metric": {"__name__": "up", "i": i.to_string()}, "value": [1, "1"]})).collect::<Vec<_>>()}}),
        "/api/datasources/proxy/uid/vm/api/v1/query_range" => json!({"status": "success", "data": {"resultType": "matrix",
            "result": [{"metric": {"job": "pf"}, "values": [[1, "2"], [2, "3"]]}]}}),
        "/api/datasources/proxy/uid/lk/loki/api/v1/query_range" => json!({"status": "success", "data": {"resultType": "streams",
            "result": [
                {"stream": {"job": "pfblockerng"}, "values": [["1764590000000000000", "block 10.10.200.5 -> 1.2.3.4:443 password=hunter2"]]},
                {"stream": {"job": "pfblockerng"}, "values": [["1764590001000000000", "block 10.10.200.6 -> 5.6.7.8:53"]]}
            ]}}),
        "/api/ruler/grafana/api/v1/rules" => json!({"Homelab": [{"name": "homelab-65b", "rules": [
            {"for": "5m", "grafana_alert": rule("r1", "hl-restart-loop", "")}]}],
            "Netz": [{"name": "egress", "rules": [{"for": "10m", "grafana_alert": rule("r2", "pfSense auffaelliger LAN-Egress", "")}]}]}),
        "/api/v1/provisioning/alert-rules" => json!([rule("r2", "pfSense auffaelliger LAN-Egress", "file"), rule("r3", "disk-full", "api")]),
        _ => return Ok(hyper::Response::builder().status(404).body(Full::new(Bytes::from("not found"))).unwrap()),
    };
    Ok(ok(body))
}

async fn grafana() -> (u16, Seen) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let seen2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { return };
            let seen = seen2.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req| handle(req, seen.clone()));
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });
    (port, seen)
}

fn tier1(dir: &std::path::Path, port: u16, cidr: &str) -> Tier1 {
    let path = dir.join("toolkits.yaml");
    std::fs::write(
        &path,
        format!(
            "toolkits:\n  grafana:\n    executor: grafana\n    base_url: \"http://127.0.0.1:{port}\"\n    \
             allowed_cidrs: [\"{cidr}\"]\n    credential: grafana\n    \
             allowed_grafana_operations: [promql_query, loki_query, alert_rule_get]\n    \
             grafana_datasources: [vm, lk]\naudit:\n  dir: {}\n",
            dir.join("logs").display()
        ),
    )
    .unwrap();
    load_tier1(path.to_str().unwrap()).unwrap()
}

fn vals(pairs: &[(&str, &str)]) -> Values {
    pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

fn redact_token() -> Redact {
    Arc::new(|s: &str| s.replace(TOKEN, "***"))
}

#[tokio::test]
async fn promql_instant_checks_type_and_limits_series() {
    let e = env();
    e.store.create("grafana", "bearer", TOKEN, None, None, None, "test", "").unwrap();
    let (port, seen) = grafana().await;
    let t = tier1(e.dir.path(), port, "127.0.0.1/32");
    let v = vals(&[("datasource", "vm"), ("query", "up")]);
    let r = run("promql_query", &v, t.toolkit("grafana").unwrap(), Some(&e.store), 5.0, 1 << 20, Some(&redact_token()))
        .await
        .unwrap();
    assert_eq!(r.outcome, OUTCOME_OK, "{}", r.stderr);
    assert!(r.external_untrusted);
    assert!(r.stdout.len() <= OUTPUT_MAX_BYTES, "capped at 16 KB");
    let out: Value = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(out["series_total"], 250);
    assert_eq!(out["count"], 200);
    assert!(r.truncated, "the series limit is a truncation");
    let seen = seen.lock();
    assert_eq!(seen[0].1, "/api/datasources/uid/vm");
    assert!(seen[1].1.starts_with("/api/datasources/proxy/uid/vm/api/v1/query?query=up&time="));
    assert!(seen.iter().all(|(m, pq, a)| m == "GET" && !pq.contains(TOKEN) && a == &format!("Bearer {TOKEN}")));
}

#[tokio::test]
async fn promql_range_sends_window_and_step() {
    let e = env();
    e.store.create("grafana", "bearer", TOKEN, None, None, None, "test", "").unwrap();
    let (port, seen) = grafana().await;
    let t = tier1(e.dir.path(), port, "127.0.0.1/32");
    let v = vals(&[("datasource", "vm"), ("query", "sum(x)"), ("mode", "range"), ("minutes", "1440"), ("step_seconds", "15")]);
    let r = run("promql_query", &v, t.toolkit("grafana").unwrap(), Some(&e.store), 5.0, 65536, None).await.unwrap();
    assert_eq!(r.outcome, OUTCOME_OK, "{}", r.stderr);
    let out: Value = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(out["result_type"], "matrix");
    assert_eq!(out["series"][0]["values"][1][1], "3");
    let pq = &seen.lock()[1].1;
    assert!(pq.contains("/query_range?") && pq.contains("&step=15"), "{pq}");
    let (start, end) = (param(pq, "start"), param(pq, "end"));
    assert_eq!(end - start, 86_400);
}

fn param(pq: &str, key: &str) -> i64 {
    let q = url::Url::parse(&format!("http://x{pq}")).unwrap();
    q.query_pairs().find(|(k, _)| k == key).unwrap().1.parse().unwrap()
}

#[tokio::test]
async fn bounds_are_denied_before_anything_is_sent() {
    let e = env();
    e.store.create("grafana", "bearer", TOKEN, None, None, None, "test", "").unwrap();
    let (port, seen) = grafana().await;
    let t = tier1(e.dir.path(), port, "127.0.0.1/32");
    let tk = t.toolkit("grafana").unwrap();
    let long = "x".repeat(QUERY_MAX_CHARS + 1);
    for (op, v, reason) in [
        ("promql_query", vals(&[("datasource", "vm"), ("query", "up"), ("minutes", "1441")]), "param_invalid"),
        ("promql_query", vals(&[("datasource", "vm"), ("query", "up"), ("step_seconds", "14")]), "param_invalid"),
        ("promql_query", vals(&[("datasource", "vm"), ("query", "up"), ("mode", "series")]), "param_invalid"),
        ("promql_query", vals(&[("datasource", "vm"), ("query", long.as_str())]), "param_invalid"),
        ("promql_query", vals(&[("datasource", "other"), ("query", "up")]), "tier1_violation"),
        ("loki_query", vals(&[("datasource", "lk"), ("query", "{a=\"b\"}"), ("minutes", "361")]), "param_invalid"),
        ("loki_query", vals(&[("datasource", "lk"), ("query", "{a=\"b\"}"), ("limit", "201")]), "param_invalid"),
    ] {
        let r = run(op, &v, tk, Some(&e.store), 5.0, 65536, None).await.unwrap();
        assert_eq!(r.denial_reason.as_deref(), Some(reason), "{op} {v:?}: {}", r.stderr);
        assert!(check_values(op, &v, tk).is_err());
    }
    assert!(seen.lock().is_empty(), "nothing may be sent");
}

#[tokio::test]
async fn datasource_of_the_wrong_type_is_refused() {
    let e = env();
    e.store.create("grafana", "bearer", TOKEN, None, None, None, "test", "").unwrap();
    let (port, seen) = grafana().await;
    let t = tier1(e.dir.path(), port, "127.0.0.1/32");
    let v = vals(&[("datasource", "lk"), ("query", "up")]);
    let r = run("promql_query", &v, t.toolkit("grafana").unwrap(), Some(&e.store), 5.0, 65536, None).await.unwrap();
    assert_eq!(r.denial_reason.as_deref(), Some("tier1_violation"), "{}", r.stderr);
    assert_eq!(seen.lock().len(), 1, "only the type lookup, no query");
}

#[tokio::test]
async fn loki_lines_newest_first_secrets_masked_ips_kept() {
    let e = env();
    e.store.create("grafana", "bearer", TOKEN, None, None, None, "test", "").unwrap();
    let (port, seen) = grafana().await;
    let t = tier1(e.dir.path(), port, "127.0.0.1/32");
    let v = vals(&[("datasource", "lk"), ("query", "{job=\"pfblockerng\"}"), ("minutes", "360"), ("limit", "200")]);
    let r = run("loki_query", &v, t.toolkit("grafana").unwrap(), Some(&e.store), 5.0, 65536, None).await.unwrap();
    assert_eq!(r.outcome, OUTCOME_OK, "{}", r.stderr);
    let out: Value = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(out["count"], 2);
    assert_eq!(out["lines"][0]["line"], "block 10.10.200.6 -> 5.6.7.8:53");
    let masked = out["lines"][1]["line"].as_str().unwrap();
    assert!(masked.contains("10.10.200.5") && masked.contains("1.2.3.4") && !masked.contains("hunter2"), "{masked}");
    assert!(out["lines"][0]["ts"].as_str().unwrap().ends_with('Z'));
    let pq = &seen.lock()[1].1;
    assert!(pq.starts_with("/api/datasources/proxy/uid/lk/loki/api/v1/query_range?") && pq.contains("limit=200"), "{pq}");
    let (start, end) = (param(pq, "start"), param(pq, "end"));
    assert_eq!((end - start) / 1_000_000_000, 21_600);
}

#[tokio::test]
async fn alert_rules_merge_both_apis_and_filter_by_title() {
    let e = env();
    e.store.create("grafana", "bearer", TOKEN, None, None, None, "test", "").unwrap();
    let (port, _) = grafana().await;
    let t = tier1(e.dir.path(), port, "127.0.0.1/32");
    let tk = t.toolkit("grafana").unwrap();
    let r = run("alert_rule_get", &Values::new(), tk, Some(&e.store), 5.0, 65536, None).await.unwrap();
    assert_eq!(r.outcome, OUTCOME_OK, "{}", r.stderr);
    let out: Value = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(out["rules_total"], 3, "r2 seen by both APIs is listed once");
    let v = vals(&[("title_contains", "lan-EGRESS")]);
    let r = run("alert_rule_get", &v, tk, Some(&e.store), 5.0, 65536, None).await.unwrap();
    let out: Value = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(out["count"], 1);
    let rule = &out["rules"][0];
    assert_eq!(rule["title"], "pfSense auffaelliger LAN-Egress");
    assert_eq!(rule["folder"], "Netz");
    assert_eq!(rule["group"], "egress");
    assert_eq!(rule["for"], "10m");
    assert_eq!(rule["contact_point"], "telegram");
    assert_eq!(rule["provisioned"], true);
    assert_eq!(rule["provenance"], "file");
    assert_eq!(rule["threshold"][0]["type"], "gt");
    assert_eq!(rule["threshold"][0]["params"][0], 1000000);
    assert!(rule["query"].as_str().unwrap().chars().count() <= RULE_QUERY_MAX_CHARS + 1);
}

#[tokio::test]
async fn missing_credential_and_wrong_cidr_are_denied() {
    let e = env();
    let (port, seen) = grafana().await;
    let t = tier1(e.dir.path(), port, "127.0.0.1/32");
    let r = run("alert_rule_get", &Values::new(), t.toolkit("grafana").unwrap(), Some(&e.store), 5.0, 65536, None)
        .await
        .unwrap();
    assert_eq!(r.denial_reason.as_deref(), Some("credential_unavailable"));
    e.store.create("grafana", "bearer", TOKEN, None, None, None, "test", "").unwrap();
    let t = tier1(e.dir.path(), port, "10.0.0.0/8");
    let r = run("alert_rule_get", &Values::new(), t.toolkit("grafana").unwrap(), Some(&e.store), 5.0, 65536, None)
        .await
        .unwrap();
    assert_eq!(r.denial_reason.as_deref(), Some("cidr_not_allowed"), "{}", r.stderr);
    assert!(seen.lock().is_empty());
}

#[test]
fn toolkit_needs_credential_datasources_and_known_operations() {
    let e = env();
    let load = |body: &str| {
        let path = e.dir.path().join("tk.yaml");
        std::fs::write(&path, format!("toolkits:\n  g:\n    executor: grafana\n    base_url: \"http://127.0.0.1:3000\"\n    allowed_cidrs: [\"127.0.0.1/32\"]\n{body}")).unwrap();
        load_tier1(path.to_str().unwrap()).map(|_| ()).map_err(|e| e.to_string())
    };
    let err = load("    allowed_grafana_operations: [alert_rule_get]\n").unwrap_err();
    assert!(err.contains("needs 'credential'"), "{err}");
    let err = load("    credential: g\n    allowed_grafana_operations: [promql_query]\n").unwrap_err();
    assert!(err.contains("need 'grafana_datasources'"), "{err}");
    let err = load("    credential: g\n    allowed_grafana_operations: [dashboard_delete]\n").unwrap_err();
    assert!(err.contains("non-empty subset"), "{err}");
    let err = load("    credential: g\n    allowed_grafana_operations: [loki_query]\n    grafana_datasources: [\"../x\"]\n").unwrap_err();
    assert!(err.contains("not a datasource UID"), "{err}");
    load("    credential: g\n    allowed_grafana_operations: [alert_rule_get]\n").unwrap();
}

#[test]
fn example_tools_load_and_their_datasources_must_be_allowlisted() {
    let e = env();
    let write = |ds: &str| {
        let path = e.dir.path().join("toolkits.yaml");
        std::fs::write(
            &path,
            format!(
                "toolkits:\n  grafana:\n    executor: grafana\n    base_url: \"http://127.0.0.1:3000\"\n    \
                 allowed_cidrs: [\"127.0.0.1/32\"]\n    credential: grafana\n    \
                 allowed_grafana_operations: [promql_query, loki_query, alert_rule_get]\n    \
                 grafana_datasources: [{ds}]\naudit:\n  dir: {}\n",
                e.dir.path().join("logs").display()
            ),
        )
        .unwrap();
        load_tier1(path.to_str().unwrap()).unwrap()
    };
    let examples = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../config/examples/grafana-tools.yaml");
    let t = write("dg050ap8bcr9ce, loki-homelab");
    let catalog = crate::catalog::load_catalog(examples.to_str().unwrap(), &t, true).unwrap();
    for (id, op) in [
        ("grafana.promql_query", "promql_query"),
        ("grafana.loki_query", "loki_query"),
        ("grafana.alert_rule_get", "alert_rule_get"),
    ] {
        assert_eq!(catalog.tools[id].grafana_operation.as_deref(), Some(op));
    }
    let t = write("dg050ap8bcr9ce");
    let err = crate::catalog::load_catalog(examples.to_str().unwrap(), &t, true).unwrap_err().to_string();
    assert!(err.contains("not listed: ['loki-homelab']"), "{err}");
}
