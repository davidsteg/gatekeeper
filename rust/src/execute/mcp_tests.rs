//! Tests for the `mcp` executor, against a real loopback MCP server
//! (streamable HTTP, JSON and event-stream answers), not a mock: that a
//! tool outside the allowlist never leaves gatekeeper, that the bearer
//! lands in a header and nowhere else, and that a redirect is not
//! followed are what a mocked transport would assume away.

use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;

use super::*;
use crate::credentials::tests::env;
use crate::tier1::{load_tier1, Tier1};

/// Every request the fake server saw: (method, headers lower-cased, body).
type Seen = Arc<parking_lot::Mutex<Vec<(String, Vec<(String, String)>, Value)>>>;

const SECRET: &str = "s3cret-bearer-value";

fn reply(status: u16, content_type: &str, body: String) -> hyper::Response<Full<Bytes>> {
    hyper::Response::builder()
        .status(status)
        .header("Content-Type", content_type)
        .header("Mcp-Session-Id", "sess-1")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

async fn handle(
    req: hyper::Request<Incoming>,
    seen: Seen,
    mode: &'static str,
) -> Result<hyper::Response<Full<Bytes>>, std::convert::Infallible> {
    let method = req.method().to_string();
    let headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned()))
        .collect();
    let raw = req.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    seen.lock().push((method.clone(), headers.clone(), body.clone()));
    if method == "DELETE" {
        return Ok(reply(200, "application/json", String::new()));
    }
    let auth_ok = headers.iter().any(|(k, v)| k == "authorization" && v == &format!("Bearer {SECRET}"));
    if mode == "auth" && !auth_ok {
        return Ok(reply(401, "application/json", r#"{"error":"unauthorized"}"#.into()));
    }
    if mode == "redirect" {
        return Ok(hyper::Response::builder()
            .status(307)
            .header("Location", "http://evil.example/mcp")
            .body(Full::new(Bytes::new()))
            .unwrap());
    }
    let id = body.get("id").cloned().unwrap_or(Value::Null);
    let rpc = body.get("method").and_then(Value::as_str).unwrap_or_default().to_string();
    if id.is_null() {
        return Ok(hyper::Response::builder().status(202).body(Full::new(Bytes::new())).unwrap());
    }
    let result = match rpc.as_str() {
        "initialize" => json!({"protocolVersion": "2025-03-26", "capabilities": {"tools": {}},
                               "serverInfo": {"name": "fake", "version": "1"}}),
        "tools/call" => {
            let name = body["params"]["name"].as_str().unwrap_or_default().to_string();
            if name == "slow" {
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
            match name.as_str() {
                "big" => json!({"content": [{"type": "text", "text": "x".repeat(10_000)}]}),
                "fails" => json!({"content": [{"type": "text", "text": "no such document"}], "isError": true}),
                "leak" => json!({"content": [{"type": "text", "text": format!("token={SECRET}")}]}),
                _ => json!({"content": [{"type": "text", "text": format!("called {name}")},
                                        {"type": "text", "text": body["params"]["arguments"].to_string()}]}),
            }
        }
        _ => return Ok(reply(200, "application/json",
                             json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": "nope"}}).to_string())),
    };
    let message = json!({"jsonrpc": "2.0", "id": id, "result": result});
    if mode == "sse" {
        // A progress notification first, then the answer, as a stream.
        let note = json!({"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progress": 1}});
        return Ok(reply(200, "text/event-stream", format!("event: message\ndata: {note}\n\nevent: message\ndata: {message}\n\n")));
    }
    Ok(reply(200, "application/json", message.to_string()))
}

async fn mcp_server(mode: &'static str) -> (u16, Seen) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let seen2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { return };
            let seen = seen2.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req| handle(req, seen.clone(), mode));
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });
    (port, seen)
}

fn tier1(dir: &std::path::Path, port: u16, cidr: &str, credential: bool) -> Tier1 {
    let cred = if credential { "    credential: wrapper\n" } else { "" };
    let path = dir.join("toolkits.yaml");
    std::fs::write(
        &path,
        format!(
            "toolkits:\n  cad:\n    executor: mcp\n    base_url: \"http://127.0.0.1:{port}/mcp\"\n    \
             allowed_cidrs: [\"{cidr}\"]\n    allowed_mcp_tools: [\"get_objects\", \"slow\", \"big\", \"fails\", \"leak\"]\n\
             {cred}audit:\n  dir: {}\n",
            dir.join("logs").display()
        ),
    )
    .unwrap();
    load_tier1(path.to_str().unwrap()).unwrap()
}

fn args(pairs: &[(&str, Value)]) -> IndexMap<String, Value> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

fn redact_secret() -> Redact {
    Arc::new(|s: &str| s.replace(SECRET, "***"))
}

#[tokio::test]
async fn allowed_tool_is_called_with_its_arguments() {
    let e = env();
    let (port, seen) = mcp_server("json").await;
    let t = tier1(e.dir.path(), port, "127.0.0.1/32", false);
    let tk = t.toolkit("cad").unwrap();
    let a = args(&[("doc", json!("part1")), ("depth", json!(2))]);
    let r = run_call("get_objects", &a, tk, Some(&e.store), 5.0, 65536, true, None).await.unwrap();
    assert_eq!(r.outcome, OUTCOME_OK, "{}", r.stderr);
    assert_eq!(r.exit_code, Some(0));
    assert!(r.external_untrusted);
    assert_eq!(r.stdout, "called get_objects\n{\"doc\":\"part1\",\"depth\":2}");
    let seen = seen.lock();
    let methods: Vec<String> =
        seen.iter().map(|(m, _, b)| format!("{m} {}", b["method"].as_str().unwrap_or_default())).collect();
    assert_eq!(methods, ["POST initialize", "POST notifications/initialized", "POST tools/call", "DELETE "]);
    // The negotiated version and the session id ride on every later request.
    let (_, h, _) = &seen[2];
    assert!(h.iter().any(|(k, v)| k == "mcp-protocol-version" && v == "2025-03-26"));
    assert!(h.iter().any(|(k, v)| k == "mcp-session-id" && v == "sess-1"));
    assert!(h.iter().any(|(k, v)| k == "host" && *v == format!("127.0.0.1:{port}")));
}

#[tokio::test]
async fn event_stream_answer_is_read_up_to_the_matching_message() {
    let e = env();
    let (port, _) = mcp_server("sse").await;
    let t = tier1(e.dir.path(), port, "127.0.0.1/32", false);
    let r = run_call("get_objects", &IndexMap::new(), t.toolkit("cad").unwrap(), None, 5.0, 65536, true, None)
        .await
        .unwrap();
    assert_eq!(r.outcome, OUTCOME_OK, "{}", r.stderr);
    assert!(r.stdout.starts_with("called get_objects"));
}

#[tokio::test]
async fn tool_outside_the_allowlist_never_leaves_gatekeeper() {
    let e = env();
    let (port, seen) = mcp_server("json").await;
    let t = tier1(e.dir.path(), port, "127.0.0.1/32", false);
    let r = run_call("execute_code", &IndexMap::new(), t.toolkit("cad").unwrap(), None, 5.0, 65536, false, None)
        .await
        .unwrap();
    assert_eq!(r.outcome, OUTCOME_FAILED);
    assert_eq!(r.denial_reason.as_deref(), Some("rpc_method_denied"));
    assert!(seen.lock().is_empty(), "nothing may be sent");
}

#[tokio::test]
async fn bearer_goes_in_the_header_and_is_masked_from_output() {
    let e = env();
    e.store.create("wrapper", "bearer", SECRET, None, None, None, "test", "").unwrap();
    let (port, seen) = mcp_server("auth").await;
    let t = tier1(e.dir.path(), port, "127.0.0.1/32", true);
    let redact = redact_secret();
    let r = run_call("leak", &IndexMap::new(), t.toolkit("cad").unwrap(), Some(&e.store), 5.0, 65536, true, Some(&redact))
        .await
        .unwrap();
    assert_eq!(r.outcome, OUTCOME_OK, "{}", r.stderr);
    assert_eq!(r.stdout, "token=***");
    for (_, headers, body) in seen.lock().iter() {
        assert!(headers.iter().any(|(k, v)| k == "authorization" && v == &format!("Bearer {SECRET}")));
        assert!(!body.to_string().contains(SECRET), "the credential is never in a body");
    }
}

#[tokio::test]
async fn missing_credential_is_denied_before_connecting() {
    let e = env();
    let (port, seen) = mcp_server("json").await;
    let t = tier1(e.dir.path(), port, "127.0.0.1/32", true);
    let r = run_call("get_objects", &IndexMap::new(), t.toolkit("cad").unwrap(), Some(&e.store), 5.0, 65536, true, None)
        .await
        .unwrap();
    assert_eq!(r.denial_reason.as_deref(), Some("credential_unavailable"));
    assert!(seen.lock().is_empty());
}

#[tokio::test]
async fn rejected_credential_is_reported_without_the_value() {
    let e = env();
    e.store.create("wrapper", "bearer", "wrong-value", None, None, None, "test", "").unwrap();
    let (port, _) = mcp_server("auth").await;
    let t = tier1(e.dir.path(), port, "127.0.0.1/32", true);
    let r = run_call("get_objects", &IndexMap::new(), t.toolkit("cad").unwrap(), Some(&e.store), 5.0, 65536, true, None)
        .await
        .unwrap();
    assert_eq!(r.outcome, OUTCOME_FAILED);
    assert!(r.stderr.contains("refused with 401"), "{}", r.stderr);
    assert!(!r.stderr.contains("wrong-value"));
}

#[tokio::test]
async fn redirect_is_not_followed() {
    let e = env();
    let (port, seen) = mcp_server("redirect").await;
    let t = tier1(e.dir.path(), port, "127.0.0.1/32", false);
    let r = run_call("get_objects", &IndexMap::new(), t.toolkit("cad").unwrap(), None, 5.0, 65536, true, None)
        .await
        .unwrap();
    assert_eq!(r.outcome, OUTCOME_FAILED);
    assert!(r.stderr.contains("redirects are not followed"), "{}", r.stderr);
    assert_eq!(seen.lock().len(), 1);
}

#[tokio::test]
async fn address_outside_allowed_cidrs_is_denied() {
    let e = env();
    let (port, seen) = mcp_server("json").await;
    let t = tier1(e.dir.path(), port, "10.0.0.0/8", false);
    let r = run_call("get_objects", &IndexMap::new(), t.toolkit("cad").unwrap(), None, 5.0, 65536, true, None)
        .await
        .unwrap();
    assert_eq!(r.denial_reason.as_deref(), Some("cidr_not_allowed"));
    assert!(seen.lock().is_empty());
}

#[tokio::test]
async fn timeout_after_the_call_was_sent_is_unknown_unless_idempotent() {
    let e = env();
    let (port, _) = mcp_server("json").await;
    let t = tier1(e.dir.path(), port, "127.0.0.1/32", false);
    let tk = t.toolkit("cad").unwrap();
    let r = run_call("slow", &IndexMap::new(), tk, None, 1.0, 65536, false, None).await.unwrap();
    assert_eq!(r.outcome, OUTCOME_UNKNOWN);
    assert!(r.stderr.contains("UNKNOWN"));
    let r = run_call("slow", &IndexMap::new(), tk, None, 1.0, 65536, true, None).await.unwrap();
    assert_eq!(r.outcome, OUTCOME_FAILED);
}

#[tokio::test]
async fn oversized_answer_is_refused() {
    let e = env();
    let (port, _) = mcp_server("json").await;
    let t = tier1(e.dir.path(), port, "127.0.0.1/32", false);
    let r = run_call("big", &IndexMap::new(), t.toolkit("cad").unwrap(), None, 5.0, 4096, true, None).await.unwrap();
    assert_eq!(r.outcome, OUTCOME_FAILED);
    assert!(r.stderr.contains("more than 4096 bytes"), "{}", r.stderr);
}

#[tokio::test]
async fn tool_error_is_a_failed_outcome() {
    let e = env();
    let (port, _) = mcp_server("json").await;
    let t = tier1(e.dir.path(), port, "127.0.0.1/32", false);
    let r = run_call("fails", &IndexMap::new(), t.toolkit("cad").unwrap(), None, 5.0, 65536, true, None).await.unwrap();
    assert_eq!(r.outcome, OUTCOME_FAILED);
    assert_eq!(r.exit_code, Some(1));
    assert_eq!(r.stderr, "no such document");
}

#[test]
fn sse_events_split_on_blank_lines() {
    let (events, used) = sse_events("event: message\ndata: {\"a\":1}\n\ndata: x\r\n\r\ndata: partial");
    assert_eq!(events, ["{\"a\":1}", "x"]);
    assert_eq!(used, "event: message\ndata: {\"a\":1}\n\ndata: x\r\n\r\n".len());
}

#[test]
fn render_result_prefers_text_then_structured_content() {
    assert_eq!(render_result(&json!({"content": [{"type": "text", "text": "a"}, {"type": "image", "data": "x"}]})),
               "a\n{\"type\": \"image\", \"data\": \"x\"}");
    assert_eq!(render_result(&json!({"content": [], "structuredContent": {"n": 1}})), "{\"n\": 1}");
}

fn load_err(dir: &std::path::Path, body: &str) -> String {
    let path = dir.join("bad.yaml");
    std::fs::write(&path, format!("toolkits:\n  cad:\n    executor: mcp\n{body}audit:\n  dir: {}\n", dir.join("logs").display()))
        .unwrap();
    match load_tier1(path.to_str().unwrap()) {
        Ok(_) => String::new(),
        Err(e) => e.to_string(),
    }
}

#[test]
fn toolkit_config_is_checked_at_load_time() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let ok = "    base_url: \"http://freecad-mcp-wrapper:8000/mcp\"\n    allowed_cidrs: [\"172.16.0.0/12\"]\n";
    // No tool allowlist, an empty one, or a name with a space.
    let e0 = load_err(d, ok);
    assert!(e0.contains("allowed_mcp_tools"), "{e0}");
    assert!(load_err(d, &format!("{ok}    allowed_mcp_tools: []\n")).contains("must not be empty"));
    assert!(load_err(d, &format!("{ok}    allowed_mcp_tools: [\"rm -rf\"]\n")).contains("is not an MCP tool name"));
    // The endpoint's host must be in the host allowlist.
    let other = "    base_url: \"http://evil.example.com:8000/mcp\"\n    allowed_hosts: [\"mcp.example.com\"]\n    allowed_mcp_tools: [\"a\"]\n";
    assert!(load_err(d, other).contains("not in allowed_hosts"));
    // No network allowlist at all.
    assert!(load_err(d, "    base_url: \"http://x:1/mcp\"\n    allowed_mcp_tools: [\"a\"]\n").contains("allowed_cidrs"));
    // No credential placeholder, query or userinfo in the endpoint.
    let q = "    base_url: \"http://x:1/mcp?k=v\"\n    allowed_cidrs: [\"10.0.0.0/8\"]\n    allowed_mcp_tools: [\"a\"]\n";
    assert!(load_err(d, q).contains("must not carry"));
    // A good one loads.
    assert_eq!(load_err(d, &format!("{ok}    allowed_mcp_tools: [\"get_objects\"]\n")), "");
}
