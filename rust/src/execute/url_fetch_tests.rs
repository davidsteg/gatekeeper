//! 1.36.0: server-side `from_url` fetch. DNS is pinned with the fake
//! resolver and every connection lands on one loopback server
//! (`http::test_hooks`), which records what it would have reached -- the
//! addresses checked are the pinned ones, never 127.0.0.1 itself.

use std::sync::Arc;

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use super::*;
use crate::catalog::{parse_tool_spec, validate_against_tier1, ToolDef};
use crate::execute::http::test_hooks::{connects, install_dns, redirect_to};
use crate::execute::http::{run_with, HttpOptions};
use crate::execute::{ExecResult, OUTCOME_OK};
use crate::tier1::{load_tier1, Tier1};
use crate::validate::{build_http_request, resolve_parameters};

const LAN: &str = "10.10.200.90";
const FILE: &[u8] = b"\x00\x01binary\xff payload";

/// One request as the loopback server saw it.
#[derive(Debug, Clone)]
struct Hit {
    method: String,
    host: String,
    path: String,
    auth: Option<String>,
    body: Vec<u8>,
}

type Seen = Arc<parking_lot::Mutex<Vec<Hit>>>;

/// `/files/*` serves `FILE` (or a redirect / big body / gzip, by path),
/// anything POSTed answers like Gitea's `POST /contents`: the content
/// echoed back plus commit sha.
async fn server() -> Seen {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen: Seen = Arc::default();
    let seen2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let seen = seen2.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: hyper::Request<Incoming>| {
                    let seen = seen.clone();
                    async move {
                        let h = |n: &str| {
                            req.headers()
                                .get(n)
                                .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
                        };
                        let host = h("host").unwrap_or_default();
                        let auth = h("authorization");
                        let method = req.method().to_string();
                        let path = req
                            .uri()
                            .path_and_query()
                            .map(|p| p.to_string())
                            .unwrap_or_default();
                        let body = req.into_body().collect().await.unwrap().to_bytes().to_vec();
                        seen.lock().push(Hit {
                            method: method.clone(),
                            host,
                            path: path.clone(),
                            auth,
                            body: body.clone(),
                        });
                        let ok = |b: Vec<u8>| {
                            hyper::Response::builder()
                                .status(200)
                                .body(Full::new(Bytes::from(b)))
                                .unwrap()
                        };
                        let resp = if method == "POST" {
                            let sent: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                            let content = sent["files"][0]["content"].clone();
                            let answer = json!({
                                "files": [{"path": "big.bin", "size": 17, "content": content, "sha": "blobsha"}],
                                "commit": {"sha": "c0ffee", "message": "m"},
                            });
                            hyper::Response::builder()
                                .status(201)
                                .header("Content-Type", "application/json")
                                .body(Full::new(Bytes::from(serde_json::to_vec(&answer).unwrap())))
                                .unwrap()
                        } else if path.starts_with("/files/redirect-meta") {
                            hyper::Response::builder()
                                .status(302)
                                .header("Location", "http://169.254.169.254/latest/meta-data")
                                .body(Full::new(Bytes::new()))
                                .unwrap()
                        } else if path.starts_with("/files/redirect-out") {
                            hyper::Response::builder()
                                .status(302)
                                .header("Location", "https://evil.example.com/x")
                                .body(Full::new(Bytes::new()))
                                .unwrap()
                        } else if path.starts_with("/files/redirect-ok") {
                            hyper::Response::builder()
                                .status(302)
                                .header("Location", "/files/real.bin")
                                .body(Full::new(Bytes::new()))
                                .unwrap()
                        } else if path.starts_with("/files/big") {
                            ok(vec![b'x'; 4096])
                        } else if path.starts_with("/files/gzip") {
                            hyper::Response::builder()
                                .status(200)
                                .header("Content-Encoding", "gzip")
                                .body(Full::new(Bytes::from_static(b"zz")))
                                .unwrap()
                        } else if path.starts_with("/files/missing") {
                            hyper::Response::builder()
                                .status(404)
                                .body(Full::new(Bytes::new()))
                                .unwrap()
                        } else {
                            ok(FILE.to_vec())
                        };
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    redirect_to(addr);
    seen
}

fn sha_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

fn toolkit(extra: &str) -> (tempfile::TempDir, Tier1) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("toolkits.yaml");
    std::fs::write(
        &path,
        format!(
            "toolkits:\n  gitea:\n    executor: http\n    base_url: \"http://{LAN}:30008\"\n    allowed_methods: [\"GET\", \"POST\"]\n    allowed_path_prefixes: [\"/api/v1/repos/bridgemill/\"]\n    allowed_cidrs: [\"10.10.200.0/24\"]\n{extra}audit:\n  dir: {}\n",
            dir.path().join("logs").display()
        ),
    )
    .unwrap();
    let t = load_tier1(path.to_str().unwrap()).unwrap();
    (dir, t)
}

fn lan_toolkit() -> (tempfile::TempDir, Tier1) {
    toolkit("    fetch_allowed_cidrs: [\"10.10.200.0/24\"]\n    fetch_allowed_hosts: [\"files.example.org\"]\n    fetch_max_bytes: 1024\n")
}

// -- address rules --------------------------------------------------------

#[test]
fn forbidden_addresses_whatever_the_lists_say() {
    for a in [
        "127.0.0.1",
        "169.254.169.254",
        "169.254.0.1",
        "0.0.0.0",
        "0.1.2.3",
        "224.0.0.1",
        "255.255.255.255",
        "100.100.100.200",
        "192.0.0.192",
        "::1",
        "::",
        "fe80::1",
        "ff02::1",
        "fd00:ec2::254",
        "::ffff:169.254.169.254",
        "::ffff:127.0.0.1",
    ] {
        assert!(is_forbidden_address(a.parse().unwrap()), "{a}");
    }
    for a in ["10.10.200.90", "192.168.1.1", "8.8.8.8", "2606:4700::1111"] {
        assert!(!is_forbidden_address(a.parse().unwrap()), "{a}");
    }
}

#[tokio::test]
async fn url_shape_is_checked_before_anything_else() {
    let (_d, t) = lan_toolkit();
    let tk = t.toolkit("gitea").unwrap();
    for url in [
        "",
        "ftp://10.10.200.90/x",
        "file:///etc/passwd",
        "gopher://10.10.200.90/",
        "http://user:pw@10.10.200.90/x",
        "http://10.10.200.90/a b",
        "http://10.10.200.90/a\\b",
        "http:///x",
        "http://10.10.200.90:99999/x",
    ] {
        let err = fetch_url(url, None, 1024, tk).await.unwrap_err();
        assert!(
            matches!(err.reason, DenialReason::ParamInvalid),
            "{url}: {err:?}"
        );
    }
    let long = format!("http://{LAN}/{}", "a".repeat(MAX_FETCH_URL_LENGTH));
    assert!(fetch_url(&long, None, 1024, tk).await.is_err());
}

#[tokio::test]
async fn literal_targets_outside_the_fetch_cidrs_or_forbidden_never_connect() {
    let (_d, t) = lan_toolkit();
    let tk = t.toolkit("gitea").unwrap();
    server().await;
    let before = connects().len();
    for (url, reason) in [
        (
            "http://169.254.169.254/latest/meta-data",
            DenialReason::SsrfBlocked,
        ),
        ("http://127.0.0.1:8080/x", DenialReason::SsrfBlocked),
        ("http://[::1]/x", DenialReason::SsrfBlocked),
        ("http://[fd00:ec2::254]/x", DenialReason::SsrfBlocked),
        ("http://10.10.201.5/x", DenialReason::CidrNotAllowed),
        ("http://8.8.8.8/x", DenialReason::CidrNotAllowed),
    ] {
        let err = fetch_url(url, None, 1024, tk).await.unwrap_err();
        assert_eq!(err.reason, reason, "{url}: {err:?}");
    }
    assert_eq!(connects().len(), before, "nothing may connect");
}

#[tokio::test]
async fn hostnames_need_the_list_and_every_answer_is_checked() {
    let (_d, t) = lan_toolkit();
    let tk = t.toolkit("gitea").unwrap();
    server().await;
    install_dns(&[
        ("files.example.org", &[&["10.10.200.7", "169.254.169.254"]]),
        ("other.example.org", &[&["10.10.200.7"]]),
    ]);
    let before = connects().len();
    // Not on fetch_allowed_hosts: refused before any lookup.
    let err = fetch_url("http://other.example.org/files/a", None, 1024, tk)
        .await
        .unwrap_err();
    assert_eq!(err.reason, DenialReason::HostNotAllowed);
    // Rebinding: one answer is the metadata address -> the whole name is refused.
    let err = fetch_url("http://files.example.org/files/a", None, 1024, tk)
        .await
        .unwrap_err();
    assert_eq!(err.reason, DenialReason::SsrfBlocked);
    // A private answer outside fetch_allowed_cidrs.
    install_dns(&[("files.example.org", &[&["192.168.5.5"]])]);
    let err = fetch_url("http://files.example.org/files/a", None, 1024, tk)
        .await
        .unwrap_err();
    assert_eq!(err.reason, DenialReason::CidrNotAllowed);
    assert_eq!(connects().len(), before);
    // A clean answer connects to exactly the checked address.
    install_dns(&[("files.example.org", &[&["10.10.200.7"]])]);
    let (content, meta) = fetch_url("http://files.example.org/files/a", None, 1024, tk)
        .await
        .unwrap();
    assert_eq!(content, FILE);
    assert_eq!(meta.host, "files.example.org");
    assert_eq!(
        connects().last().unwrap().addr.ip().to_string(),
        "10.10.200.7"
    );
}

#[tokio::test]
async fn toolkit_without_fetch_lists_never_fetches() {
    let (_d, t) = toolkit("");
    let tk = t.toolkit("gitea").unwrap();
    assert!(!tk.allows_fetch());
    let err = fetch_url("http://10.10.200.5/files/a", None, 1024, tk)
        .await
        .unwrap_err();
    assert_eq!(err.reason, DenialReason::Tier1Violation);
}

// -- the fetch itself -----------------------------------------------------

#[tokio::test]
async fn fetch_streams_hashes_and_sends_no_credential() {
    let (_d, t) = lan_toolkit();
    let tk = t.toolkit("gitea").unwrap();
    let seen = server().await;
    let (content, meta) = fetch_url(
        "http://10.10.200.5:8080/files/a.bin?sig=SECRET",
        None,
        1024,
        tk,
    )
    .await
    .unwrap();
    assert_eq!(content, FILE);
    assert_eq!(
        meta,
        UrlFetchMeta {
            host: "10.10.200.5".into(),
            bytes: FILE.len() as u64,
            sha256: sha_hex(FILE)
        }
    );
    let hit = seen.lock().last().unwrap().clone();
    assert_eq!(hit.method, "GET");
    assert_eq!(hit.host, "10.10.200.5:8080");
    assert_eq!(hit.auth, None);
    assert_eq!(hit.path, "/files/a.bin?sig=SECRET");
}

#[tokio::test]
async fn sha256_is_checked_when_given() {
    let (_d, t) = lan_toolkit();
    let tk = t.toolkit("gitea").unwrap();
    server().await;
    let good = sha_hex(FILE);
    assert!(fetch_url(
        "http://10.10.200.5/files/a",
        Some(&good.to_uppercase()),
        1024,
        tk
    )
    .await
    .is_ok());
    let err = fetch_url(
        "http://10.10.200.5/files/a",
        Some(&"0".repeat(64)),
        1024,
        tk,
    )
    .await
    .unwrap_err();
    assert_eq!(err.reason, DenialReason::ParamInvalid);
    assert!(err.detail.contains("nothing was sent"), "{}", err.detail);
    let err = fetch_url("http://10.10.200.5/files/a", Some("abc"), 1024, tk)
        .await
        .unwrap_err();
    assert!(err.detail.contains("64 hex"), "{}", err.detail);
}

#[tokio::test]
async fn size_cap_and_encoding_and_status() {
    let (_d, t) = lan_toolkit();
    let tk = t.toolkit("gitea").unwrap();
    server().await;
    let err = fetch_url("http://10.10.200.5/files/big", None, 1024, tk)
        .await
        .unwrap_err();
    assert!(
        err.detail.contains("larger than fetch_max_bytes"),
        "{}",
        err.detail
    );
    let err = fetch_url("http://10.10.200.5/files/gzip", None, 1024, tk)
        .await
        .unwrap_err();
    assert!(err.detail.contains("Content-Encoding"), "{}", err.detail);
    let err = fetch_url("http://10.10.200.5/files/missing", None, 1024, tk)
        .await
        .unwrap_err();
    assert!(err.detail.contains("HTTP 404"), "{}", err.detail);
}

#[tokio::test]
async fn redirects_are_rechecked_per_hop() {
    let (_d, t) = lan_toolkit();
    let tk = t.toolkit("gitea").unwrap();
    server().await;
    let (content, _) = fetch_url("http://10.10.200.5/files/redirect-ok", None, 1024, tk)
        .await
        .unwrap();
    assert_eq!(content, FILE);
    let before = connects().len();
    let err = fetch_url("http://10.10.200.5/files/redirect-meta", None, 1024, tk)
        .await
        .unwrap_err();
    assert_eq!(err.reason, DenialReason::SsrfBlocked);
    assert_eq!(
        connects().len() - before,
        1,
        "the metadata hop never connects"
    );
    let err = fetch_url("http://10.10.200.5/files/redirect-out", None, 1024, tk)
        .await
        .unwrap_err();
    assert_eq!(err.reason, DenialReason::HostNotAllowed);
    assert!(!err.detail.contains("/x"), "no URL path in the denial");
}

// -- the gitea.file_fetch_feat tool, end to end ---------------------------

fn fetch_tool(t: &Tier1) -> ToolDef {
    let spec = json!({
        "id": "gitea.file_fetch_feat", "toolkit": "gitea", "version": 1,
        "title": "Fetch file into feat branch", "description": "d", "category": "write_external",
        "enabled": true, "idempotent": false, "method": "POST",
        "path": "/api/v1/repos/bridgemill/{repo}/contents",
        "body": {
            "branch": "{branch}",
            "message": "{commit_message}",
            "files": [{"operation": "upload", "path": "{path}",
                       "content": {"from_url": "{url}", "sha256": "{sha256}", "encoding": "base64"}}],
        },
        "response_fields": ["commit.sha", "files.0.path", "files.0.size", "files.0.content"],
        "parameters": {
            "repo": {"type": "enum", "values": ["optimarr", "argus", "castorcloud", "subsyncarr", "onyx", "3d-printer"], "required": true},
            "branch": {"type": "string", "pattern": "^feat/[A-Za-z0-9._/-]+$", "required": true},
            "path": {"type": "string", "pattern": "^(?!/)(?!.*(^|/)\\.\\.(/|$))[A-Za-z0-9._/-]{1,400}$", "required": true},
            "url": {"type": "string", "pattern": "^https?://[^\\s]{1,2040}$", "required": true},
            "commit_message": {"type": "string", "pattern": "^[^\\x00-\\x1f]{1,200}$", "required": true},
            "sha256": {"type": "string", "pattern": "^[0-9a-fA-F]{64}$"},
        },
        "timeout_seconds": 60, "max_output_bytes": 65536,
    });
    parse_tool_spec(&spec, t).unwrap()
}

async fn call(
    tool: &ToolDef,
    t: &Tier1,
    url: &str,
    sha: Option<&str>,
) -> Result<ExecResult, crate::errors::Denied> {
    let tk = t.toolkit("gitea").unwrap();
    let mut args = Map::new();
    for (k, v) in [
        ("repo", "onyx"),
        ("branch", "feat/initial-import"),
        ("path", "assets/model.bin"),
        ("url", url),
        ("commit_message", "import"),
    ] {
        args.insert(k.into(), Value::String(v.into()));
    }
    if let Some(s) = sha {
        args.insert("sha256".into(), Value::String(s.into()));
    }
    let values = resolve_parameters(tool, &args)?;
    let req = build_http_request(tool, &values, tk)?;
    let opts = HttpOptions {
        response_fields: tool.response_fields.clone(),
        mask_secrets: true,
        ..Default::default()
    };
    Ok(run_with(
        &req.method,
        &req.path,
        &req.query,
        req.body.as_ref(),
        None,
        tk,
        None,
        60.0,
        65536,
        false,
        None,
        &opts,
    )
    .await
    .unwrap())
}

#[tokio::test]
async fn file_fetch_feat_uploads_fetched_bytes_and_returns_only_named_fields() {
    use base64::Engine as _;
    let (_d, t) = lan_toolkit();
    let tool = fetch_tool(&t);
    validate_against_tier1(&tool, t.toolkit("gitea").unwrap()).unwrap();
    let seen = server().await;
    let r = call(
        &tool,
        &t,
        "http://10.10.200.5/files/model.bin",
        Some(&sha_hex(FILE)),
    )
    .await
    .unwrap();
    assert_eq!(r.outcome, OUTCOME_OK, "{}", r.stderr);

    let hits = seen.lock().clone();
    let post = hits.iter().find(|h| h.method == "POST").unwrap();
    assert_eq!(post.path, "/api/v1/repos/bridgemill/onyx/contents");
    let sent: Value = serde_json::from_slice(&post.body).unwrap();
    assert_eq!(sent["branch"], "feat/initial-import");
    assert_eq!(sent["files"][0]["operation"], "upload");
    assert_eq!(sent["files"][0]["path"], "assets/model.bin");
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(sent["files"][0]["content"].as_str().unwrap())
        .unwrap();
    assert_eq!(decoded, FILE);

    // Only the named scalar leaves come back -- the echoed content is a
    // leaf too, but the test tool names it to prove the size of what the
    // agent gets stays bounded; the real tool does not name it.
    let out: Value = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(out["commit.sha"], "c0ffee");
    assert_eq!(out["files.0.path"], "big.bin");
    assert_eq!(out["fetched"][0]["sha256"], sha_hex(FILE));
    assert_eq!(out["fetched"][0]["bytes"], FILE.len());
    assert!(out.get("commit").is_none());
    assert_eq!(r.body_urls.len(), 1);
    assert_eq!(r.body_urls[0].host, "10.10.200.5");
}

#[tokio::test]
async fn file_fetch_feat_wrong_sha_sends_nothing_to_gitea() {
    let (_d, t) = lan_toolkit();
    let tool = fetch_tool(&t);
    let seen = server().await;
    let r = call(
        &tool,
        &t,
        "http://10.10.200.5/files/model.bin",
        Some(&"a".repeat(64)),
    )
    .await
    .unwrap();
    assert_ne!(r.outcome, OUTCOME_OK);
    assert!(r.denial_reason.is_some());
    assert!(seen.lock().iter().all(|h| h.method != "POST"));
}

#[tokio::test]
async fn file_fetch_feat_parameter_rules() {
    let (_d, t) = lan_toolkit();
    let tool = fetch_tool(&t);
    let tk = t.toolkit("gitea").unwrap();
    let try_args = |over: &[(&str, &str)]| {
        let mut args = Map::new();
        for (k, v) in [
            ("repo", "onyx"),
            ("branch", "feat/x"),
            ("path", "a/b.bin"),
            ("url", "http://10.10.200.5/f"),
            ("commit_message", "m"),
        ] {
            args.insert(k.into(), Value::String(v.into()));
        }
        for (k, v) in over {
            args.insert(k.to_string(), Value::String(v.to_string()));
        }
        resolve_parameters(&tool, &args).and_then(|v| build_http_request(&tool, &v, tk))
    };
    assert!(try_args(&[]).is_ok());
    for bad in [
        ("branch", "main"),
        ("branch", "feature/x"),
        ("repo", "gatekeeper"),
        ("path", "/etc/passwd"),
        ("path", "../x"),
        ("path", "a/../../x"),
        ("path", "a/.."),
        ("sha256", "xyz"),
        ("commit_message", "a\nb"),
    ] {
        assert!(try_args(&[bad]).is_err(), "{bad:?}");
    }
    // A sha256 parameter left out means: no check (the marker carries "").
    let req = try_args(&[]).unwrap();
    assert_eq!(req.body.unwrap()["files"][0]["content"]["sha256"], "");
}

#[test]
fn from_url_load_time_rules() {
    let (_d, t) = lan_toolkit();
    let base = || {
        json!({
            "id": "gitea.x", "toolkit": "gitea", "version": 1, "title": "t", "description": "d",
            "category": "write_external", "enabled": true, "method": "POST", "path": "/api/v1/repos/bridgemill/x",
            "body": {"content": {"from_url": "{url}", "encoding": "base64"}},
            "parameters": {"url": {"type": "string", "pattern": "^https?://.{1,100}$", "required": true}},
        })
    };
    assert!(parse_tool_spec(&base(), &t).is_ok());
    let refused = |f: &dyn Fn(&mut Value)| {
        let mut s = base();
        f(&mut s);
        parse_tool_spec(&s, &t).unwrap_err().to_string()
    };
    assert!(refused(&|s| s["category"] = json!("read")).contains("cannot be 'read'"));
    assert!(refused(&|s| s["body"]["content"]["encoding"] = json!("raw")).contains("encoding"));
    assert!(refused(&|s| s["body"]["content"]["extra"] = json!(1)).contains("unknown fields"));
    assert!(
        refused(&|s| s["body"]["content"]["from_url"] = json!("http://{url}"))
            .contains("single placeholder")
    );
    assert!(
        refused(&|s| s["parameters"]["url"]["required"] = json!(false))
            .contains("must be required")
    );
    assert!(refused(&|s| s["response_fields"] = json!([])).contains("response_fields"));
    assert!(refused(&|s| s["response_fields"] = json!(["a..b"])).contains("response_fields"));
    // Tier 1: a toolkit without fetch lists cannot carry the tool.
    let (_d2, bare) = toolkit("");
    let err = parse_tool_spec(&base(), &bare).unwrap_err();
    assert!(err.to_string().contains("fetch_allowed"), "{err}");
}

#[test]
fn fetch_max_bytes_bounds() {
    let dir = tempfile::tempdir().unwrap();
    for (v, ok) in [("0", false), ("67108865", false), ("26214400", true)] {
        let path = dir.path().join(format!("tk{v}.yaml"));
        std::fs::write(&path, format!(
            "toolkits:\n  g:\n    executor: http\n    base_url: \"http://10.10.200.90:30008\"\n    allowed_methods: [\"GET\"]\n    allowed_path_prefixes: [\"/api/\"]\n    allowed_cidrs: [\"10.10.200.0/24\"]\n    fetch_allowed_cidrs: [\"10.10.200.0/24\"]\n    fetch_max_bytes: {v}\naudit:\n  dir: {}\n",
            dir.path().join("logs").display())).unwrap();
        assert_eq!(load_tier1(path.to_str().unwrap()).is_ok(), ok, "{v}");
    }
    let (_d, t) = toolkit("    fetch_allowed_cidrs: [\"10.10.200.0/24\"]\n");
    assert_eq!(
        t.toolkit("gitea").unwrap().fetch_max_bytes,
        crate::tier1::DEFAULT_FETCH_MAX_BYTES
    );
}
