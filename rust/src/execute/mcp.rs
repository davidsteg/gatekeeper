//! The `mcp` executor (1.34.0): calls one tool on an upstream MCP server
//! over streamable HTTP (MCP 2025-03-26 and later).
//!
//! The boundary, all of it Tier 1:
//!
//! * **One fixed endpoint.** The toolkit's `base_url` is the whole MCP
//!   endpoint (e.g. `http://freecad-mcp-wrapper:8000/mcp`). No tool and no
//!   agent supplies a URL. Its host is checked against `allowed_hosts`/
//!   `allowed_cidrs` at load time and its resolved address re-checked
//!   before every request, which then connects to exactly that address
//!   (FR-8.9, the same `resolve_and_check` the `http` executor uses).
//! * **A fixed tool allowlist.** Only `tools/call` is ever sent beyond the
//!   handshake, and only for a name in `allowed_mcp_tools`. A tool's
//!   `mcp_tool` is fixed per tool definition, never agent-suppliable;
//!   `tools/list`, resources, prompts and sampling are not reachable.
//! * **The credential as a header.** A `bearer` (or `api_key_header`/
//!   `basic`) credential from the store is injected by
//!   `http::credential_headers`, never put in a URL, never logged, and
//!   masked from the output like every other executor's.
//! * **Bounded.** One deadline for the whole exchange, every body capped at
//!   the tool's `max_output_bytes`, no redirect followed, no proxy.
//!
//! The reply is external, untrusted data (`external_untrusted`). A
//! timeout on a non-idempotent tool is `unknown`: the call may have run.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use indexmap::IndexMap;
use serde_json::{json, Map, Value};

use crate::credentials::{CredentialStore, ResolvedCredential};
use crate::errors::{ConfigError, DenialReason, Denied};
use crate::execute::http::{credential_headers, resolve_and_check};
use crate::execute::{elapsed_ms, ExecResult, Redact, OUTCOME_FAILED, OUTCOME_OK, OUTCOME_UNKNOWN};
use crate::pyfmt::repr_str;
use crate::pyjson;
use crate::tier1::Toolkit;

/// The protocol revision gatekeeper offers in `initialize`. A server may
/// answer with another one it supports; that one is sent back on every
/// later request as `MCP-Protocol-Version`.
pub const PROTOCOL_VERSION: &str = "2025-06-18";

/// The longest `Mcp-Session-Id` accepted from a server.
const MAX_SESSION_ID_LEN: usize = 256;

/// The cap for the handshake's own answers (the server's capabilities),
/// independent of the tool's output ceiling.
const HANDSHAKE_MAX_BYTES: usize = 256 * 1024;

/// Why one exchange stopped.
#[derive(Debug)]
pub(crate) enum Failure {
    /// Refused before connecting (host, address or CIDR check).
    Denied(Denied),
    /// The deadline passed.
    Timeout,
    /// Anything else, with the agent-facing text.
    Error(String),
}

/// `(scheme, host, port, path)` of the toolkit's MCP endpoint.
pub(crate) fn split_endpoint(base_url: &str) -> Option<(String, String, u16, String)> {
    let parsed = url::Url::parse(base_url).ok()?;
    let scheme = parsed.scheme().to_string();
    let host = match parsed.host()? {
        url::Host::Ipv6(addr) => addr.to_string(),
        url::Host::Ipv4(addr) => addr.to_string(),
        url::Host::Domain(d) => d.to_lowercase(),
    };
    let port = parsed.port_or_known_default()?;
    let path = if parsed.path().is_empty() { "/".to_string() } else { parsed.path().to_string() };
    Some((scheme, host, port, path))
}

/// A session id is visible ASCII only (spec: 0x21-0x7E), bounded.
fn check_session_id(id: &str) -> Result<String, Failure> {
    if id.is_empty() || id.len() > MAX_SESSION_ID_LEN || !id.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(Failure::Error("The MCP server sent an invalid Mcp-Session-Id.".into()));
    }
    Ok(id.to_string())
}

/// The `data:` payloads of every finished Server-Sent Event in `text` (an
/// event ends at a blank line), and how many bytes of `text` they used.
pub(crate) fn sse_events(text: &str) -> (Vec<String>, usize) {
    let mut events = Vec::new();
    let mut start = 0;
    loop {
        let rest = &text[start..];
        let (end, sep) = match (rest.find("\n\n"), rest.find("\r\n\r\n")) {
            (Some(a), Some(b)) if b < a => (b, 4),
            (Some(a), _) => (a, 2),
            (None, Some(b)) => (b, 4),
            (None, None) => break,
        };
        let data: Vec<&str> = rest[..end]
            .lines()
            .filter_map(|l| l.trim_end_matches('\r').strip_prefix("data:"))
            .map(|d| d.strip_prefix(' ').unwrap_or(d))
            .collect();
        if !data.is_empty() {
            events.push(data.join("\n"));
        }
        start += end + sep;
    }
    (events, start)
}

/// The JSON-RPC message among `messages` that answers `id`.
fn matching(messages: Vec<Value>, id: i64) -> Option<Value> {
    messages.into_iter().find(|m| m.get("id").and_then(Value::as_i64) == Some(id))
}

/// Renders a `tools/call` result: the text items of `content` one after
/// the other, anything else as compact JSON; `structuredContent` alone
/// when there is no content.
pub fn render_result(result: &Value) -> String {
    let unicode = pyjson::Opts::unicode();
    let mut parts: Vec<String> = Vec::new();
    if let Some(Value::Array(items)) = result.get("content") {
        for item in items {
            match (item.get("type").and_then(Value::as_str), item.get("text").and_then(Value::as_str)) {
                (Some("text"), Some(text)) => parts.push(text.to_string()),
                _ => parts.push(pyjson::dumps_with(item, &unicode)),
            }
        }
    }
    if parts.is_empty() {
        if let Some(structured) = result.get("structuredContent").filter(|v| !v.is_null()) {
            return pyjson::dumps_with(structured, &unicode);
        }
        return pyjson::dumps_with(result, &unicode);
    }
    parts.join("\n")
}

fn fmt_seconds(s: f64) -> String {
    if s.fract() == 0.0 {
        format!("{}", s as i64)
    } else {
        format!("{s}")
    }
}

/// One MCP session against the toolkit's single endpoint.
struct Session<'a> {
    toolkit: &'a Toolkit,
    deadline: Instant,
    scheme: String,
    host: String,
    port: u16,
    path: String,
    headers: Vec<(String, String)>,
    session_id: Option<String>,
    protocol_version: Option<String>,
    next_id: i64,
}

/// What one POST brought back: status, the matching message if it came as
/// an event stream, and the raw body.
type Answer = (u16, Option<Value>, Vec<u8>);

impl<'a> Session<'a> {
    fn new(toolkit: &'a Toolkit, credential: Option<&ResolvedCredential>, deadline: Instant) -> Option<Self> {
        let (scheme, host, port, path) = split_endpoint(toolkit.base_url.as_deref().unwrap_or(""))?;
        let default_port = if scheme == "https" { 443 } else { 80 };
        let host_header = match (host.contains(':'), port == default_port) {
            (true, true) => format!("[{host}]"),
            (true, false) => format!("[{host}]:{port}"),
            (false, true) => host.clone(),
            (false, false) => format!("{host}:{port}"),
        };
        let mut headers = vec![
            ("Host".to_string(), host_header),
            ("Accept".to_string(), "application/json, text/event-stream".to_string()),
        ];
        headers.extend(credential_headers(credential));
        Some(Session {
            toolkit,
            deadline,
            scheme,
            host,
            port,
            path,
            headers,
            session_id: None,
            protocol_version: None,
            next_id: 1,
        })
    }

    fn url(&self) -> String {
        let url_host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        format!("{}://{}:{}{}", self.scheme, url_host, self.port, self.path)
    }

    /// A client that can only reach the address just checked: pinned, no
    /// proxy, no redirects (FR-8.9).
    async fn client(&self, timeout: Option<Duration>) -> Result<reqwest::Client, Failure> {
        let resolved = resolve_and_check(&self.host, self.port, self.toolkit).await.map_err(Failure::Denied)?;
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .resolve(&self.host, SocketAddr::new(resolved.addr.ip(), self.port));
        if let Some(t) = timeout {
            builder = builder.timeout(t);
        }
        builder.build().map_err(|e| Failure::Error(format!("Could not build the HTTP client: {e}")))
    }

    fn with_headers(&self, mut req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        for (name, value) in &self.headers {
            req = req.header(name.as_str(), value.as_str());
        }
        if let Some(sid) = &self.session_id {
            req = req.header("Mcp-Session-Id", sid.as_str());
        }
        if let Some(version) = &self.protocol_version {
            req = req.header("MCP-Protocol-Version", version.as_str());
        }
        req
    }

    /// Sends one POST and reads its answer, capped at `cap` bytes. For an
    /// event stream it stops at the message answering `id`.
    async fn exchange(&mut self, method: &str, body: Vec<u8>, id: Option<i64>, cap: usize) -> Result<Answer, Failure> {
        let client = self.client(None).await?;
        let req = self.with_headers(client.post(self.url())).header("Content-Type", "application/json").body(body);
        let mut response = req.send().await.map_err(|e| Failure::Error(format!("{method} failed: {e}")))?;
        let status = response.status().as_u16();
        let header =
            |name: &str| response.headers().get(name).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
        let location = header("location").unwrap_or_default();
        let content_type = header("content-type").unwrap_or_default().to_ascii_lowercase();
        let session_id = header("mcp-session-id");
        if (300..400).contains(&status) {
            return Err(Failure::Error(format!(
                "{method} redirected ({status}) to {}; redirects are not followed.",
                repr_str(&location)
            )));
        }
        if status == 401 || status == 403 {
            return Err(Failure::Error(format!(
                "{method} was refused with {status}: the MCP server did not accept the toolkit's credential."
            )));
        }
        if let Some(sid) = session_id {
            self.session_id = Some(check_session_id(&sid)?);
        }
        let stream = content_type.starts_with("text/event-stream") && id.is_some();
        let mut raw: Vec<u8> = Vec::new();
        let mut scanned = 0usize;
        while let Some(chunk) =
            response.chunk().await.map_err(|e| Failure::Error(format!("{method} failed while reading: {e}")))?
        {
            if raw.len() + chunk.len() > cap {
                return Err(Failure::Error(format!(
                    "{method} answered with more than {cap} bytes; nothing was returned. \
                     Narrow the request or raise the tool's max_output_bytes."
                )));
            }
            raw.extend_from_slice(&chunk);
            if stream {
                let text = String::from_utf8_lossy(&raw[scanned..]).into_owned();
                let (events, used) = sse_events(&text);
                scanned += used;
                let parsed = events.iter().filter_map(|d| serde_json::from_str::<Value>(d).ok()).collect();
                if let Some(found) = matching(parsed, id.unwrap_or_default()) {
                    return Ok((status, Some(found), raw));
                }
            }
        }
        if stream {
            let text = String::from_utf8_lossy(&raw[scanned..]).into_owned() + "\n\n";
            let parsed = sse_events(&text).0.iter().filter_map(|d| serde_json::from_str::<Value>(d).ok()).collect();
            return Ok((status, matching(parsed, id.unwrap_or_default()), raw));
        }
        Ok((status, None, raw))
    }

    /// POSTs one JSON-RPC message. For a request returns the matching
    /// response; for a notification, `Value::Null`.
    async fn post(&mut self, method: &str, params: Option<Value>, request: bool, cap: usize) -> Result<Value, Failure> {
        let mut message = Map::new();
        message.insert("jsonrpc".into(), json!("2.0"));
        let id = request.then_some(self.next_id);
        if let Some(id) = id {
            message.insert("id".into(), json!(id));
            self.next_id += 1;
        }
        message.insert("method".into(), json!(method));
        if let Some(params) = params {
            message.insert("params".into(), params);
        }
        let body = serde_json::to_vec(&Value::Object(message)).expect("json");
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Failure::Timeout);
        }
        let (status, found, raw) = match tokio::time::timeout(left, self.exchange(method, body, id, cap)).await {
            Err(_) => return Err(Failure::Timeout),
            Ok(result) => result?,
        };
        if !(200..300).contains(&status) {
            let decoded = String::from_utf8_lossy(&raw);
            let detail: String = decoded.trim().chars().take(500).collect();
            let detail = if detail.is_empty() { "(empty body)".to_string() } else { detail };
            return Err(Failure::Error(format!("{method} returned {status}: {detail}")));
        }
        let Some(id) = id else { return Ok(Value::Null) };
        if let Some(found) = found {
            return Ok(found);
        }
        let value: Value = serde_json::from_slice(&raw)
            .map_err(|_| Failure::Error(format!("{method} returned a body that is not JSON-RPC.")))?;
        let candidates = match value {
            Value::Array(items) => items,
            other => vec![other],
        };
        matching(candidates, id).ok_or_else(|| Failure::Error(format!("{method} returned no answer to its request.")))
    }

    /// `initialize` + `notifications/initialized`.
    async fn initialize(&mut self) -> Result<(), Failure> {
        let params = json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "gatekeeper", "version": env!("CARGO_PKG_VERSION")},
        });
        let answer = self.post("initialize", Some(params), true, HANDSHAKE_MAX_BYTES).await?;
        if let Some(error) = answer.get("error").filter(|e| !e.is_null()) {
            return Err(Failure::Error(format!("initialize was refused: {}", pyjson::dumps(error))));
        }
        let version = answer
            .get("result")
            .and_then(|r| r.get("protocolVersion"))
            .and_then(Value::as_str)
            .unwrap_or(PROTOCOL_VERSION);
        if version.is_empty() || version.len() > 32 || !version.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(Failure::Error("initialize answered with an invalid protocolVersion.".into()));
        }
        self.protocol_version = Some(version.to_string());
        self.post("notifications/initialized", None, false, HANDSHAKE_MAX_BYTES).await?;
        Ok(())
    }

    /// Ends the session on the server, best effort and briefly.
    async fn close(&self) {
        if self.session_id.is_none() {
            return;
        }
        let Ok(client) = self.client(Some(Duration::from_secs(2))).await else { return };
        let _ = self.with_headers(client.delete(self.url())).send().await;
    }
}

/// One `tools/call` of `name` with `arguments` on the toolkit's server.
#[allow(clippy::too_many_arguments)]
pub async fn run_call(
    name: &str,
    arguments: &IndexMap<String, Value>,
    toolkit: &Toolkit,
    credentials: Option<&CredentialStore>,
    timeout_seconds: f64,
    max_output_bytes: i64,
    idempotent: bool,
    redact: Option<&Redact>,
) -> Result<ExecResult, ConfigError> {
    let started = Instant::now();
    let denied = |denial: Denied| ExecResult::denied(&denial, elapsed_ms(started));

    // Defensive re-check: `mcp_tool` is fixed per tool and was checked at
    // load time, so this only fails on a programming error.
    if !toolkit.allows_mcp_tool(name) {
        return Ok(denied(Denied::new(
            DenialReason::RpcMethodDenied,
            format!("MCP tool {} is not allowed for this toolkit.", repr_str(name)),
        )));
    }

    let mut credential: Option<ResolvedCredential> = None;
    if let Some(cred_name) = toolkit.credential.as_deref().filter(|n| !n.is_empty()) {
        let Some(store) = credentials else {
            return Ok(denied(Denied::new(
                DenialReason::CredentialUnavailable,
                "No credential store is configured, but this toolkit needs one.",
            )));
        };
        credential = store.resolve(cred_name)?;
        if credential.is_none() {
            return Ok(denied(Denied::new(
                DenialReason::CredentialUnavailable,
                format!("Credential {} is not configured yet.", repr_str(cred_name)),
            )));
        }
    }

    let deadline = started + Duration::from_secs_f64(timeout_seconds.max(0.0));
    let Some(mut session) = Session::new(toolkit, credential.as_ref(), deadline) else {
        return Ok(ExecResult::new(
            OUTCOME_FAILED,
            None,
            "",
            format!("The toolkit's base_url {} is not usable.", repr_str(toolkit.base_url.as_deref().unwrap_or(""))),
            false,
            elapsed_ms(started),
        ));
    };
    let cap = max_output_bytes.max(0) as usize;

    // A failure in the handshake never reached the tool (`sent` false).
    let outcome = match session.initialize().await {
        Err(failure) => Err((failure, false)),
        Ok(()) => {
            let args: Map<String, Value> = arguments.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            let params = json!({"name": name, "arguments": Value::Object(args)});
            session.post("tools/call", Some(params), true, cap).await.map_err(|f| (f, true))
        }
    };
    let duration = elapsed_ms(started);
    session.close().await;

    let answer = match outcome {
        Ok(answer) => answer,
        Err((Failure::Denied(denial), _)) => return Ok(ExecResult::denied(&denial, duration)),
        Err((Failure::Timeout, sent)) => {
            let unknown = sent && !idempotent;
            let text = if unknown {
                format!(
                    "Timeout of {}s exceeded. The outcome is UNKNOWN: the call may have reached the MCP server. \
                     Do not retry without checking the state first.",
                    fmt_seconds(timeout_seconds)
                )
            } else {
                format!("Timeout of {}s exceeded.", fmt_seconds(timeout_seconds))
            };
            let outcome = if unknown { OUTCOME_UNKNOWN } else { OUTCOME_FAILED };
            return Ok(ExecResult::new(outcome, None, "", text, false, duration).untrusted(true));
        }
        Err((Failure::Error(text), _)) => {
            let text = match redact {
                Some(r) => r(&text),
                None => text,
            };
            return Ok(ExecResult::new(OUTCOME_FAILED, None, "", text, false, duration).untrusted(true));
        }
    };

    let unicode = pyjson::Opts::unicode();
    let (outcome, exit_code, mut stdout, mut stderr) = match &answer {
        Value::Object(map) if map.get("error").is_some_and(|e| !e.is_null()) => {
            (OUTCOME_FAILED, Some(1), String::new(), pyjson::dumps_with(&map["error"], &unicode))
        }
        Value::Object(map) => {
            let result = map.get("result").cloned().unwrap_or(Value::Null);
            let text = render_result(&result);
            if result.get("isError").and_then(Value::as_bool) == Some(true) {
                (OUTCOME_FAILED, Some(1), String::new(), text)
            } else {
                (OUTCOME_OK, Some(0), text, String::new())
            }
        }
        _ => (OUTCOME_FAILED, None, String::new(), "Response was not a JSON-RPC object.".to_string()),
    };
    if let Some(redact) = redact {
        stdout = redact(&stdout);
        stderr = redact(&stderr);
    }
    let truncated = stdout.len() > cap;
    if truncated {
        let mut end = cap;
        while !stdout.is_char_boundary(end) {
            end -= 1;
        }
        stdout.truncate(end);
    }
    Ok(ExecResult::new(outcome, exit_code, stdout, stderr, truncated, duration).untrusted(true))
}

/// TCP reachability of the checked endpoint only, for /health/ready -- no
/// MCP request, so a probe never opens a session upstream.
pub async fn probe(toolkit: &Toolkit) -> bool {
    let Some((_, host, port, _)) = split_endpoint(toolkit.base_url.as_deref().unwrap_or("")) else {
        return false;
    };
    let Ok(resolved) = resolve_and_check(&host, port, toolkit).await else { return false };
    matches!(
        tokio::time::timeout(Duration::from_secs(5), tokio::net::TcpStream::connect(resolved.addr)).await,
        Ok(Ok(_))
    )
}

#[cfg(test)]
#[path = "mcp_tests.rs"]
mod tests;
