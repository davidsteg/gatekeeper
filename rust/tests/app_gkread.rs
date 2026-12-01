//! `gkread` (1.35.0) through `Service::call`: every call is audited like
//! any other, a bad value is an audited denial before anything runs, and
//! the audit record never carries the result.

mod app_env;

use std::os::unix::fs::PermissionsExt;

use app_env::*;
use gatekeeper::execute::OUTCOME_OK;
use gatekeeper::service::CallError;
use serde_json::{json, Value};

fn env_with_gkread() -> AppEnv {
    let dir = tempfile::tempdir().unwrap();
    let docker = dir.path().join("docker");
    std::fs::write(&docker, "#!/bin/sh\nprintf '%s' '[{\"id\":\"t_0000abcd\",\"title\":\"x\",\"status\":\"ready\",\"created_at\":1}]'\n").unwrap();
    std::fs::set_permissions(&docker, std::fs::Permissions::from_mode(0o755)).unwrap();
    let docker = docker.to_str().unwrap().to_string();
    std::mem::forget(dir); // lives as long as the test process
    let tier1 = json!({"toolkits": {"gk": {
        "executor": "gkread",
        "allowed_gkread_operations": ["card_list", "card_show", "audit_query"],
        "docker_binary": docker, "kanban_container": "hermes-gatekeeper",
        "hermes_binary": "/opt/hermes/hermes", "kanban_board": "default",
        "max_timeout_seconds": 10, "max_output_bytes": 16384,
    }}});
    let tool = |id: &str, op: &str, params: Value| json!({
        "id": id, "toolkit": "gk", "version": 1, "title": id, "description": "read",
        "category": "read", "idempotent": true, "enabled": true, "gkread_operation": op,
        "parameters": params, "required_scopes": [], "timeout_seconds": 10, "max_output_bytes": 16384,
    });
    builder()
        .tier1(tier1)
        .tools(vec![
            tool("gk.card_list", "card_list", json!({
                "status": {"type": "enum", "values": ["ready", "running", "blocked", "done", "todo"], "description": "s"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50, "description": "l"},
            })),
            tool("gk.card_show", "card_show", json!({
                "id": {"type": "string", "required": true, "pattern": "^t_[0-9a-f]{8}$", "description": "card"},
            })),
            tool("gk.audit_query", "audit_query", json!({
                "since_minutes": {"type": "integer", "minimum": 1, "maximum": 1440, "description": "m"},
            })),
        ])
        .build()
}

#[tokio::test]
async fn calls_are_audited_and_bad_values_denied() {
    let e = env_with_gkread();
    let who = agent("homelab", &["gk.card_list", "gk.card_show", "gk.audit_query"], &[]);
    let r = e.service.call(&who, "gk.card_list", &args(json!({"limit": 5})), None).await.unwrap();
    assert_eq!(r.outcome, OUTCOME_OK, "{}", r.stderr);
    assert!(r.stdout.contains("t_0000abcd"));
    let rec = e.audit_lines().pop().unwrap();
    assert_eq!((rec["tool"].as_str(), rec["outcome"].as_str()), (Some("gk.card_list"), Some("ok")));
    assert_eq!(rec["command"], "card_list");
    assert!(!rec.to_string().contains("t_0000abcd"), "the result never goes into the audit log");

    let bad = e.service.call(&who, "gk.card_show", &args(json!({"id": "t_; rm -rf"})), None).await;
    assert!(matches!(bad, Err(CallError::Denied(_))));
    assert_eq!(e.audit_lines().pop().unwrap()["outcome"], "denied");

    // The audit log the previous calls wrote is what audit_query reads.
    let q = e.service.call(&who, "gk.audit_query", &args(json!({"since_minutes": 5})), None).await.unwrap();
    let v: Value = serde_json::from_str(&q.stdout).unwrap();
    let outcomes: Vec<&str> = v["calls"].as_array().unwrap().iter().map(|c| c["status"].as_str().unwrap()).collect();
    assert_eq!(outcomes, ["denied", "ok"]);
}

#[test]
fn a_write_category_is_refused_at_load() {
    let dir = tempfile::tempdir().unwrap();
    let tk = dir.path().join("toolkits.yaml");
    std::fs::write(&tk, gatekeeper::yaml::dump(&json!({"toolkits": {"gk": {
        "executor": "gkread", "allowed_gkread_operations": ["audit_query"]}},
        "audit": {"dir": dir.path().join("logs").to_str().unwrap()}}))).unwrap();
    let tier1 = gatekeeper::tier1::load_tier1(tk.to_str().unwrap()).unwrap();
    let tools = dir.path().join("tools.yaml");
    std::fs::write(&tools, gatekeeper::yaml::dump(&json!({"tools": [{
        "id": "gk.audit_query", "toolkit": "gk", "version": 1, "title": "t", "description": "d",
        "category": "write", "idempotent": true, "enabled": true, "gkread_operation": "audit_query",
        "parameters": {}, "required_scopes": [], "timeout_seconds": 10, "max_output_bytes": 1000}]}))).unwrap();
    let err = gatekeeper::catalog::load_catalog(tools.to_str().unwrap(), &tier1, true).unwrap_err();
    assert!(err.message.contains("must be 'read'"), "{}", err.message);
}
