//! The `http` executor (port of `execute_http.py`; REQUIREMENTS.md §8,
//! FR-8.5 to FR-8.15).
//!
//! What the argv template is to the local executor, the URL template is
//! here. The one property everything below serves: the agent can never
//! determine the actual network target. Scheme and host come exclusively
//! from the toolkit (FR-8.5); a parameter fills exactly one path segment,
//! query value, or body field (FR-8.7); the resolved IP is checked against
//! the toolkit's CIDR allowlist immediately before connecting, closing the
//! DNS-rebinding gap a one-time hostname check would leave open (FR-8.9);
//! redirects are reported, never followed (FR-8.8) -- except the one hop a
//! GET tool's `follow_redirect` names (1.30.0, [`HttpOptions`]); the credential is
//! injected as a header by this module directly, never through a tool's
//! own query/body template (FR-8.14).
//!
//! A body field `{from_file: <path parameter>, encoding: base64}` sends a
//! file's content instead of a template ([`fill_body_files`], 1.21.0): a
//! regular file only, still under its `must_resolve_under` once opened,
//! no larger than the tool's `max_file_bytes` (checked before a byte is
//! read), never one whose name is on [`BODY_FILE_DENYLIST`]. The content
//! exists only in the bytes sent; the audit record gets path and size.
//!
//! A tool may declare `body: {raw_param: <name>}` to hand one parameter's
//! own JSON document to the target as the request body byte for byte
//! ([`raw_json_body`]) -- the body's *shape* is the only thing that
//! changes; target, method, path and headers stay where every other rule
//! above puts them.
//!
//! PORT NOTE: Python sent the request through `httpx`. The port speaks
//! HTTP/1.1 through `hyper`'s connection-level client over a TCP (and,
//! for `https`, rustls) stream that this module opens itself to the
//! *checked* IP: that is the only way to keep the request-target byte for
//! byte what httpx produced (httpx's own path quoting is reproduced in
//! [`request_path`]; `url::Url` would rewrite `\` and re-quote) while
//! connecting to the address that passed the CIDR check, with TLS still
//! verified against the real hostname (httpx's `sni_hostname`). What that
//! keeps from httpx: the same request headers (`Accept: */*`,
//! `Accept-Encoding: gzip, deflate`, `Connection: keep-alive`, the
//! `Content-Length: 0` httpx adds to a body-less POST/PUT/PATCH), gzip and
//! deflate response decoding, and httpx's default 5 s connect/read
//! timeouts, which bound a single read independently of the tool's own
//! `timeout_seconds`. What differs, deliberately: the `User-Agent` names
//! gatekeeper instead of `python-httpx`; header names go out title-cased
//! (`X-Api-Key`) because hyper cannot replay arbitrary casing; and the
//! process proxy environment (`HTTPS_PROXY`, which httpx honoured by
//! default) is ignored, because a proxy would turn "connect to the checked
//! IP" into "connect wherever the proxy decides" -- the FR-8.9 gap this
//! module exists to close.

use std::ffi::{CStr, CString};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use hyper_util::rt::TokioIo;
use indexmap::IndexMap;
use once_cell::sync::Lazy;
use serde_json::{Map, Value};

use super::{elapsed_ms, ExecResult, Redact, OUTCOME_FAILED, OUTCOME_OK, OUTCOME_UNKNOWN};
use crate::credentials::{format_header_value, CredentialStore, ResolvedCredential};
use crate::errors::{ConfigError, DenialReason, Denied};
use crate::pyfmt::repr_str;
use crate::pyjson;
use crate::tier1::{is_public_address, py_truthy, urlsplit, Toolkit};

/// FR-8.12: responses are capped not just in bytes but in list length --
/// a single "list all series" call must not smuggle thousands of fields
/// worth of untrusted text into the agent's context.
pub const MAX_JSON_ITEMS: i64 = 500;

/// How much of a body `output_tail_lines` reads at most (1.30.0): the
/// tail is taken from the first 20 MiB; a longer body is cut there and the
/// result marked truncated.
pub const TAIL_READ_CAP: usize = 20 << 20;

/// Per-call options of [`run_with`] beyond what [`run`] takes (1.30.0).
#[derive(Debug, Clone, Default)]
pub struct HttpOptions {
    /// The tool's `follow_redirect`: one hop, GET only, to one of its
    /// exact hosts (which `catalog` already checked against the toolkit's
    /// Tier 1 `redirect_allowed_hosts`). Sent without the credential; the
    /// Location URL itself never reaches the answer or the audit log.
    pub follow_redirect: Option<crate::validate::FollowRedirect>,
    /// The tool's `output_tail_lines`: only the body's last N lines.
    pub tail_lines: Option<usize>,
    /// The toolkit's `redact_secrets` (pre-1.30.0 behaviour for ordinary
    /// http stdout, unchanged here): mask secret-shaped values before
    /// `output_tail_lines` cuts the body down to its last N lines, so a
    /// PEM block whose `BEGIN` line would otherwise fall outside the tail
    /// window is still recognised whole (m1/M1, 140G). This does *not*
    /// run before `max_output_bytes`: in the non-tail path `read_capped`
    /// already applies that cap, and masking afterwards cannot restore a
    /// secret the cap split in two -- masking there is the same
    /// best-effort pass `service.rs` always ran, not a new guarantee.
    pub mask_secrets: bool,
    /// The tool's `response_fields` (1.36.0): a 2xx JSON answer is cut
    /// down to exactly these dotted paths, so an API that echoes the
    /// uploaded content back (Gitea's FilesResponse) never returns it to
    /// the agent. Anything that cannot be cut down is withheld, never
    /// passed through.
    pub response_fields: Option<Vec<String>>,
}

/// The redirect statuses `follow_redirect` acts on.
fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// httpx's default per-operation timeout (connect, read), which Python's
/// `httpx.AsyncClient(verify=True)` applied under the tool's own
/// `asyncio.wait_for`.
const HTTPX_DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// The request headers httpx adds to every request.
pub(super) const USER_AGENT: &str = concat!("gatekeeper/", env!("CARGO_PKG_VERSION"));

// -- Shared network helpers (also used by the truenas and ssh executors) --

/// `f"{timeout_seconds}s"` for a value Python held as `int` (service) or
/// `float` (tests): `5` -> `5`, `0.2` -> `0.2`.
pub(crate) fn fmt_seconds(seconds: f64) -> String {
    if seconds.fract() == 0.0 && seconds.abs() < 1e15 {
        format!("{}", seconds as i64)
    } else {
        crate::pyfmt::float_str(seconds)
    }
}

/// A `Duration` for a timeout in seconds; negative/NaN means "already
/// expired", as `asyncio.wait_for` treats a non-positive timeout.
pub(crate) fn seconds(timeout_seconds: f64) -> Duration {
    if timeout_seconds.is_finite() && timeout_seconds > 0.0 {
        Duration::from_secs_f64(timeout_seconds.min(1e9))
    } else {
        Duration::ZERO
    }
}

/// Python's `str(OSError(errno, strerror))`.
pub(crate) fn errno_str(code: i32) -> String {
    let msg = unsafe { CStr::from_ptr(libc::strerror(code)) }.to_string_lossy().into_owned();
    format!("[Errno {code}] {msg}")
}

/// One resolved address: the socket address to connect to and the text
/// Python's `getaddrinfo` returned as `info[4][0]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Resolved {
    pub addr: SocketAddr,
    pub raw: String,
}

/// `loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)` through the
/// system resolver, so the address list (and its order) is the one Python
/// saw. The error is `str(socket.gaierror)`, e.g. `[Errno -2] Name or
/// service not known`.
pub(crate) async fn getaddrinfo(host: &str, port: u16) -> Result<Vec<Resolved>, String> {
    #[cfg(test)]
    if let Some(answer) = test_hooks::fake_lookup(host, port) {
        return answer;
    }
    // Python encodes the host with the `idna` codec before the lookup.
    let host = if host.is_ascii() {
        host.to_string()
    } else {
        match url::Host::parse(host) {
            Ok(url::Host::Domain(d)) => d,
            Ok(other) => other.to_string(),
            Err(e) => return Err(format!("encoding with 'idna' codec failed ({e})")),
        }
    };
    tokio::task::spawn_blocking(move || getaddrinfo_blocking(&host, port))
        .await
        .unwrap_or_else(|e| Err(e.to_string()))
}

/// The blocking `socket.getaddrinfo(host, port, type=SOCK_STREAM)`, with
/// the host idna-encoded first as Python does.
pub(crate) fn getaddrinfo_sync(host: &str, port: u16) -> Result<Vec<Resolved>, String> {
    if host.is_ascii() {
        return getaddrinfo_blocking(host, port);
    }
    match url::Host::parse(host) {
        Ok(url::Host::Domain(d)) => getaddrinfo_blocking(&d, port),
        Ok(other) => getaddrinfo_blocking(&other.to_string(), port),
        Err(e) => Err(format!("encoding with 'idna' codec failed ({e})")),
    }
}

fn getaddrinfo_blocking(host: &str, port: u16) -> Result<Vec<Resolved>, String> {
    let c_host = CString::new(host).map_err(|_| "embedded null character".to_string())?;
    let c_port = CString::new(port.to_string()).expect("digits");
    let mut hints: libc::addrinfo = unsafe { std::mem::zeroed() };
    hints.ai_family = libc::AF_UNSPEC;
    hints.ai_socktype = libc::SOCK_STREAM;
    let mut res: *mut libc::addrinfo = std::ptr::null_mut();
    let rc = unsafe { libc::getaddrinfo(c_host.as_ptr(), c_port.as_ptr(), &hints, &mut res) };
    if rc != 0 {
        if rc == libc::EAI_SYSTEM {
            return Err(errno_str(std::io::Error::last_os_error().raw_os_error().unwrap_or(0)));
        }
        let msg = unsafe { CStr::from_ptr(libc::gai_strerror(rc)) }.to_string_lossy().into_owned();
        return Err(format!("[Errno {rc}] {msg}"));
    }
    let mut out = Vec::new();
    let mut cur = res;
    while !cur.is_null() {
        let info = unsafe { &*cur };
        if !info.ai_addr.is_null() {
            match info.ai_family {
                libc::AF_INET => {
                    let sa = unsafe { &*(info.ai_addr as *const libc::sockaddr_in) };
                    let ip = Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr));
                    let addr = SocketAddr::V4(SocketAddrV4::new(ip, u16::from_be(sa.sin_port)));
                    out.push(Resolved { addr, raw: ip.to_string() });
                }
                libc::AF_INET6 => {
                    let sa = unsafe { &*(info.ai_addr as *const libc::sockaddr_in6) };
                    let ip = Ipv6Addr::from(sa.sin6_addr.s6_addr);
                    let scope = sa.sin6_scope_id;
                    let mut raw = ip.to_string();
                    if scope != 0 {
                        // Python reports a scoped address as `fe80::1%eth0`.
                        let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
                        let name = unsafe { libc::if_indextoname(scope, buf.as_mut_ptr()) };
                        if name.is_null() {
                            raw.push_str(&format!("%{scope}"));
                        } else {
                            let name = unsafe { CStr::from_ptr(name) }.to_string_lossy();
                            raw.push_str(&format!("%{name}"));
                        }
                    }
                    let addr = SocketAddr::V6(SocketAddrV6::new(
                        ip,
                        u16::from_be(sa.sin6_port),
                        sa.sin6_flowinfo,
                        scope,
                    ));
                    out.push(Resolved { addr, raw });
                }
                _ => {}
            }
        }
        cur = info.ai_next;
    }
    unsafe { libc::freeaddrinfo(res) };
    Ok(out)
}

/// Python's repr of a socket address tuple: `('127.0.0.1', 1)` /
/// `('::1', 1, 0, 0)`.
pub(crate) fn sockaddr_repr(r: &Resolved) -> String {
    match r.addr {
        SocketAddr::V4(a) => format!("({}, {})", repr_str(&r.raw), a.port()),
        SocketAddr::V6(a) => format!(
            "({}, {}, {}, {})",
            repr_str(&r.raw),
            a.port(),
            a.flowinfo(),
            a.scope_id()
        ),
    }
}

/// `asyncio`'s `loop.create_connection(host, port)` -- the connect step
/// websockets and asyncssh use -- including its error text: a single
/// failure is `[Errno 111] Connect call failed ('127.0.0.1', 1)`, several
/// different ones `Multiple exceptions: ..., ...`.
pub(crate) async fn asyncio_connect(host: &str, port: u16) -> Result<tokio::net::TcpStream, String> {
    let infos = getaddrinfo(host, port).await?;
    if infos.is_empty() {
        return Err("getaddrinfo() returned empty list".to_string());
    }
    let mut errors: Vec<String> = Vec::new();
    for info in &infos {
        match tokio::net::TcpStream::connect(info.addr).await {
            Ok(stream) => return Ok(stream),
            Err(e) => {
                let code = e.raw_os_error().unwrap_or(0);
                errors.push(format!("[Errno {code}] Connect call failed {}", sockaddr_repr(info)));
            }
        }
    }
    if errors.len() == 1 || errors.iter().all(|e| e == &errors[0]) {
        return Err(errors.swap_remove(0));
    }
    Err(format!("Multiple exceptions: {}", errors.join(", ")))
}

/// The parts of `urllib.parse.SplitResult.hostname` / `.port`.
pub(crate) struct HostInfo {
    /// `hostname` (lower-cased, brackets stripped), `""` for `None`.
    pub hostname: String,
    /// The raw port text, `None` when absent/empty.
    pub port: Option<String>,
}

pub(crate) fn host_info(netloc: &str) -> HostInfo {
    let hostinfo = netloc.rsplit_once('@').map(|(_, h)| h).unwrap_or(netloc);
    let (hostname, port) = match hostinfo.split_once('[') {
        Some((_, bracketed)) => {
            let (hostname, rest) = bracketed.split_once(']').unwrap_or((bracketed, ""));
            let port = rest.split_once(':').map(|(_, p)| p).unwrap_or("");
            (hostname, port)
        }
        None => hostinfo.split_once(':').unwrap_or((hostinfo, "")),
    };
    let hostname = match hostname.split_once('%') {
        Some((h, zone)) => format!("{}%{zone}", h.to_lowercase()),
        None => hostname.to_lowercase(),
    };
    HostInfo { hostname, port: if port.is_empty() { None } else { Some(port.to_string()) } }
}

/// `SplitResult.port`: `Ok(None)` when absent, the Python `ValueError`
/// text when invalid.
pub(crate) fn parse_port(port: &Option<String>) -> Result<Option<u16>, String> {
    let Some(p) = port else { return Ok(None) };
    if !p.chars().all(|c| c.is_ascii_digit()) || p.is_empty() {
        return Err(format!("Port could not be cast to integer value as {}", repr_str(p)));
    }
    match p.trim_start_matches('0').parse::<u32>() {
        Ok(n) if n <= 65535 => Ok(Some(n as u16)),
        _ if p.trim_start_matches('0').is_empty() => Ok(Some(0)),
        _ => Err("Port out of range 0-65535".to_string()),
    }
}

// -- The executor proper ----------------------------------------------------

/// TCP-connect only, for /health/ready -- no HTTP request is issued.
///
/// A base_url containing an unresolved `{credential}` placeholder (the
/// Telegram case) is skipped as "not checkable this way" rather than
/// reported unreachable -- opening a probe connection would otherwise need
/// a real credential just to answer a liveness question.
pub async fn probe(toolkit: &Toolkit) -> bool {
    let base_url = toolkit.base_url.as_deref().expect("http toolkit without base_url");
    if base_url.contains("{credential}") {
        return true;
    }
    let parsed = urlsplit(base_url);
    let info = host_info(&parsed.netloc);
    // PORT NOTE: an unparseable port raised ValueError out of Python's
    // probe; here it is simply "not ready".
    let Ok(port) = parse_port(&info.port) else { return false };
    let port = default_port(port, &parsed.scheme);
    let Ok(resolved) = resolve_and_check(&info.hostname, port, toolkit).await else {
        return false;
    };
    matches!(
        tokio::time::timeout(Duration::from_secs(5), tokio::net::TcpStream::connect(resolved.addr)).await,
        Ok(Ok(_))
    )
}

/// `parsed.port or (443 if scheme == "https" else 80)` -- a literal `:0`
/// is falsy and gets the default too.
pub(crate) fn default_port(port: Option<u16>, scheme: &str) -> u16 {
    match port {
        Some(p) if p != 0 => p,
        _ => {
            if scheme == "https" {
                443
            } else {
                80
            }
        }
    }
}

/// Resolves a `{credential}` placeholder in `base_url` server-side only.
///
/// The one contained exception to "credentials are always a header"
/// (FR-8.10): a handful of services (Telegram's bot API) put the secret in
/// the URL path itself. The placeholder never appears in a tool definition
/// or a response -- only here, immediately before use.
pub fn substitute_base_url(base_url: &str, credential: Option<&ResolvedCredential>) -> Result<String, Denied> {
    if !base_url.contains("{credential}") {
        return Ok(base_url.to_string());
    }
    let Some(credential) = credential else {
        return Err(Denied::new(
            DenialReason::CredentialUnavailable,
            "This toolkit's base_url needs a credential that is not configured.",
        ));
    };
    if credential.kind != "url_path" {
        // FR-8.14's preference for a header over a URL exists precisely
        // because a URL ends up in the target's own access logs.
        return Err(Denied::new(
            DenialReason::CredentialUnavailable,
            format!(
                "This toolkit's base_url substitutes a credential into the URL path, but {} is kind {}, not 'url_path'. Only a 'url_path' credential may fill this placeholder.",
                repr_str(&credential.name),
                repr_str(&credential.kind)
            ),
        ));
    }
    Ok(base_url.replace("{credential}", &credential.value))
}

/// Resolves `host` once and checks it and every returned address against
/// the toolkit's target rules (FR-8.9). Returns the one address the caller
/// then connects to *as an IP literal* -- so no second lookup happens
/// between this check and the connect, and a rebinding DNS answer never
/// reaches a socket.
///
/// Fail-closed on every rule: if *any* resolved address fails, the call is
/// denied -- a multi-homed or round-robin DNS answer does not get to pick
/// the permissive address. In order (each with its own audit reason):
///
/// 1. `allowed_hosts` set and the hostname not in it -> `HostNotAllowed`,
///    before any DNS query is made for it.
/// 2. `allowed_hosts` set and an address is not public ->
///    `AddressNotPublic`. Not configurable: a hostname toolkit never
///    reaches a private, loopback, link-local or multicast address.
/// 3. `allowed_cidrs` set and an address outside it -> `CidrNotAllowed`.
///    A toolkit with only `allowed_cidrs` (every one before 1.10.0) gets
///    exactly this check and nothing else, as before.
///
/// Addresses are kept in resolver order, de-duplicated, so the address
/// connected to is the resolver's first answer.
pub(crate) async fn resolve_and_check(host: &str, port: u16, toolkit: &Toolkit) -> Result<Resolved, Denied> {
    if !toolkit.allows_host(host) {
        return Err(Denied::new(
            DenialReason::HostNotAllowed,
            format!("Host {} is not in this toolkit's allowed_hosts.", repr_str(host)),
        ));
    }
    let infos = getaddrinfo(host, port).await.map_err(|exc| {
        Denied::new(DenialReason::ExecutorUnavailable, format!("Could not resolve {}: {exc}", repr_str(host)))
    })?;
    if infos.is_empty() {
        return Err(Denied::new(
            DenialReason::ExecutorUnavailable,
            format!("Could not resolve {}", repr_str(host)),
        ));
    }
    let mut addresses: Vec<Resolved> = Vec::new();
    for info in infos {
        if !addresses.iter().any(|a| a.raw == info.raw) {
            addresses.push(info);
        }
    }
    for address in &addresses {
        // A scoped IPv6 answer (`fe80::1%eth0`) carries its zone; the
        // address itself is what is judged.
        let ip: IpAddr = address.addr.ip();
        if !toolkit.allowed_hosts.is_empty() && !is_public_address(ip) {
            return Err(Denied::new(
                DenialReason::AddressNotPublic,
                format!("{} resolves to {}, which is not a public address.", repr_str(host), address.raw),
            ));
        }
        if !toolkit.allowed_cidrs.is_empty() && !toolkit.in_allowed_cidrs(ip) {
            return Err(Denied::new(
                DenialReason::CidrNotAllowed,
                format!(
                    "{} resolves to {}, which is outside this toolkit's allowed_cidrs.",
                    repr_str(host),
                    address.raw
                ),
            ));
        }
    }
    // Any one of the checked addresses is equally allowed.
    Ok(addresses.swap_remove(0))
}

/// Truncates list/dict field counts recursively (FR-8.12).
pub fn cap_json(value: &Value, budget: &mut i64) -> Value {
    if *budget <= 0 {
        return if value.is_array() || value.is_object() {
            Value::String("...(truncated)...".into())
        } else {
            value.clone()
        };
    }
    match value {
        Value::Array(items) => {
            let mut kept = Vec::new();
            for item in items {
                if *budget <= 0 {
                    break;
                }
                kept.push(cap_json(item, budget));
                *budget -= 1;
            }
            Value::Array(kept)
        }
        Value::Object(map) => {
            let mut kept = Map::new();
            for (key, item) in map {
                if *budget <= 0 {
                    break;
                }
                let capped = cap_json(item, budget);
                kept.insert(key.clone(), capped);
                *budget -= 1;
            }
            Value::Object(kept)
        }
        other => other.clone(),
    }
}

/// The headers a credential contributes (`_credential_headers`).
pub fn credential_headers(credential: Option<&ResolvedCredential>) -> Vec<(String, String)> {
    let Some(credential) = credential else { return Vec::new() };
    match credential.kind.as_str() {
        "api_key_header" => match credential.header.as_deref() {
            Some(header) if !header.is_empty() => vec![(
                header.to_string(),
                format_header_value(credential.header_format.as_deref(), &credential.value),
            )],
            _ => Vec::new(),
        },
        "bearer" => vec![("Authorization".into(), format!("Bearer {}", credential.value))],
        "basic" => {
            // `value` is expected as "user:pass".
            use base64::Engine;
            let encoded = base64::engine::general_purpose::STANDARD.encode(credential.value.as_bytes());
            vec![("Authorization".into(), format!("Basic {encoded}"))]
        }
        _ => Vec::new(),
    }
}

/// FR-8.14's narrow, documented exception: a `url_query` credential is
/// injected as a query parameter by this module, exactly like a header
/// would be -- never through a tool's own `query_template`.
pub fn credential_query(credential: Option<&ResolvedCredential>) -> Vec<(String, String)> {
    match credential {
        Some(c) if c.kind == "url_query" => match c.header.as_deref() {
            Some(header) if !header.is_empty() => vec![(header.to_string(), c.value.clone())],
            _ => Vec::new(),
        },
        _ => Vec::new(),
    }
}

/// Resolves a tool's `body: {raw_param: <name>}` into a verbatim body.
///
/// Returns `(content, fallback_body)`: `content` is the bytes to send as
/// the request body, `fallback_body` what to send as a normal JSON object
/// instead when raw mode does not apply -- the referenced parameter being
/// absent falls back to the wrapper. The raw value *is* the body: it never
/// also appears as a field of a wrapper object. A string value must parse
/// as JSON (validation only -- the original bytes are sent); any other
/// value is serialized.
pub fn raw_json_body(raw_param: &str, body: Option<Value>) -> Result<(Option<Vec<u8>>, Option<Value>), Denied> {
    let value = match &body {
        Some(Value::Object(map)) if map.contains_key(raw_param) => map[raw_param].clone(),
        _ => return Ok((None, body)),
    };
    if let Value::String(text) = &value {
        if let Err(exc) = py_json_check(text) {
            return Err(Denied::new(
                DenialReason::ParamInvalid,
                format!(
                    "Parameter {} must contain valid JSON (it is sent as the request body verbatim), but parsing it failed: {exc}. Nothing was sent.",
                    repr_str(raw_param)
                ),
            ));
        }
        return Ok((Some(text.as_bytes().to_vec()), None));
    }
    Ok((Some(pyjson::dumps_with(&value, &pyjson::Opts::unicode()).into_bytes()), None))
}

/// Basenames a body file may never have, matched case-insensitively:
/// what a secret is usually called, whatever directory it sits in.
pub const BODY_FILE_DENYLIST: &[&str] = &["config.yaml", ".env", ".env.*", "*.key", "*.pem", "credentials*"];

/// The [`BODY_FILE_DENYLIST`] entry `path`'s basename matches.
fn denylisted(path: &str) -> Option<&'static str> {
    let name = crate::pathutil::basename(path).to_lowercase();
    BODY_FILE_DENYLIST.iter().copied().find(|pat| crate::fnmatch::fnmatchcase(&name, pat))
}

/// Reads one body file for [`fill_body_files`], or says why not.
///
/// `path` was resolved and checked against `root` when the call was
/// validated; everything is checked again on the opened file, because the
/// path can have changed since. Opened without following a final symlink
/// and without blocking (a FIFO would hang the call), then: a regular file
/// with no second hard link (a link made inside the root to a file
/// outside it resolves to the inside path), the kernel's own name for it
/// still under `root`, and its size within `max_bytes` *before* reading.
/// Messages name path and size only.
pub fn read_body_file(path: &str, root: &str, max_bytes: u64) -> Result<Vec<u8>, Denied> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let invalid = |detail: String| Denied::new(DenialReason::ParamInvalid, detail);
    let escape = || {
        Denied::new(DenialReason::PathEscape, format!("Body file {} resolves outside {}.", repr_str(path), repr_str(root)))
    };
    let deny_name = |p: &str, pat: &str| {
        invalid(format!(
            "Body file {} matches {} on the never-send list; such a file is not sent. Nothing was sent.",
            repr_str(p),
            repr_str(pat)
        ))
    };
    if let Some(pat) = denylisted(path) {
        return Err(deny_name(path, pat));
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => invalid(format!("Body file {} is a symbolic link; it is not followed. Nothing was sent.", repr_str(path))),
            _ => invalid(format!("Body file {} cannot be opened: {}. Nothing was sent.", repr_str(path), errno_str(e.raw_os_error().unwrap_or(0)))),
        })?;
    let meta = file.metadata().map_err(|e| invalid(format!("Body file {} cannot be read: {e}.", repr_str(path))))?;
    if !meta.file_type().is_file() {
        return Err(invalid(format!("Body file {} is not a regular file. Nothing was sent.", repr_str(path))));
    }
    if meta.nlink() > 1 {
        return Err(invalid(format!(
            "Body file {} has {} hard links; only a file with one is sent. Nothing was sent.",
            repr_str(path),
            meta.nlink()
        )));
    }
    let opened = std::fs::read_link(format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&file)))
        .map(|p| p.to_string_lossy().into_owned())
        .map_err(|_| escape())?;
    let real_root = crate::pathutil::realpath(root).map_err(|_| escape())?;
    if !crate::pathutil::is_under(&opened, &real_root) {
        return Err(escape());
    }
    if let Some(pat) = denylisted(&opened) {
        return Err(deny_name(&opened, pat));
    }
    let too_large = |size: u64| {
        invalid(format!(
            "Body file {} is {size} bytes, over this tool's limit of {max_bytes}. Nothing was read or sent.",
            repr_str(path)
        ))
    };
    if meta.len() > max_bytes {
        return Err(too_large(meta.len()));
    }
    // One byte past the limit tells a file that grew since the fstat.
    let mut content = Vec::with_capacity(meta.len() as usize);
    file.take(max_bytes + 1)
        .read_to_end(&mut content)
        .map_err(|e| invalid(format!("Body file {} cannot be read: {e}. Nothing was sent.", repr_str(path))))?;
    if content.len() as u64 > max_bytes {
        return Err(too_large(content.len() as u64));
    }
    Ok(content)
}

/// Replaces every body file field (`validate::build_http_request`'s
/// `{from_file, encoding, must_resolve_under, max_file_bytes}`) by the
/// file's content, base64-encoded, and every body git-object field
/// (`{from_git_object:{repo,commit,path}, encoding, max_file_bytes}`,
/// FR body-source 1.31.0) by the object's content, also base64-encoded,
/// read straight out of the repository's object database
/// ([`crate::execute::git_object::read_git_object`]). Returns the files
/// read as `(path, size)` and the git objects read as their
/// [`crate::execute::git_object::GitObjectMeta`], both for the audit
/// record only -- never their content. Runs before any connection, so a
/// refused file or object means nothing was sent.
pub async fn fill_body_files(body: &mut Value, toolkit: &Toolkit) -> Result<BodySources, Denied> {
    use base64::Engine as _;

    fn walk<'a>(
        v: &'a mut Value,
        toolkit: &'a Toolkit,
        out: &'a mut BodySources,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), Denied>> + Send + 'a>> {
        Box::pin(async move {
            match v {
                Value::Object(m) if m.contains_key("from_url") => {
                    // `from_url` (1.36.0): fetched here, under the toolkit's
                    // Tier 1 fetch rules -- never by the agent.
                    let text = |key: &str| {
                        m.get(key)
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string()
                    };
                    let (url, sha256) = (text("from_url"), text("sha256"));
                    if text("encoding") != "base64" || !toolkit.allows_fetch() {
                        return Err(Denied::new(
                            DenialReason::Tier1Violation,
                            "Body URL field without its limits.",
                        ));
                    }
                    let max = toolkit.fetch_max_bytes.max(0) as u64;
                    let sha = (!sha256.is_empty()).then_some(sha256.as_str());
                    let (content, meta) =
                        crate::execute::url_fetch::fetch_url(&url, sha, max, toolkit).await?;
                    out.urls.push(meta);
                    *v = Value::String(base64::engine::general_purpose::STANDARD.encode(&content));
                }
                Value::Object(m) if m.contains_key("from_file") => {
                    let text = |key: &str| m.get(key).and_then(Value::as_str).unwrap_or_default().to_string();
                    let (path, root) = (text("from_file"), text("must_resolve_under"));
                    let max = m.get("max_file_bytes").and_then(Value::as_u64).unwrap_or(0);
                    if text("encoding") != "base64" || root.is_empty() {
                        return Err(Denied::new(DenialReason::Tier1Violation, "Body file field without its limits."));
                    }
                    let content = read_body_file(&path, &root, max)?;
                    out.files.push((path, content.len() as u64));
                    *v = Value::String(base64::engine::general_purpose::STANDARD.encode(&content));
                }
                Value::Object(m) if m.contains_key("from_git_object") => {
                    let Some(Value::Object(spec)) = m.get("from_git_object") else {
                        return Err(Denied::new(
                            DenialReason::Tier1Violation,
                            "Body git-object field without its 'repo'/'commit'/'path' mapping.",
                        ));
                    };
                    let text = |key: &str| spec.get(key).and_then(Value::as_str).unwrap_or_default().to_string();
                    let (repo, commit, path) = (text("repo"), text("commit"), text("path"));
                    let max = m.get("max_file_bytes").and_then(Value::as_u64).unwrap_or(0);
                    let encoding = m.get("encoding").and_then(Value::as_str).unwrap_or_default().to_string();
                    if encoding != "base64" || repo.is_empty() || commit.is_empty() || path.is_empty() || max == 0 {
                        return Err(Denied::new(DenialReason::Tier1Violation, "Body git-object field without its limits."));
                    }
                    let (content, meta) = crate::execute::git_object::read_git_object(&repo, &commit, &path, max).await?;
                    out.objects.push(meta);
                    *v = Value::String(base64::engine::general_purpose::STANDARD.encode(&content));
                }
                Value::Object(m) => {
                    for x in m.values_mut() {
                        walk(x, toolkit, out).await?;
                    }
                }
                Value::Array(a) => {
                    for x in a.iter_mut() {
                        walk(x, toolkit, out).await?;
                    }
                }
                _ => {}
            }
            Ok(())
        })
    }
    let mut out = BodySources::default();
    walk(body, toolkit, &mut out).await?;
    Ok(out)
}

/// What [`fill_body_files`] put into a body, for the audit record only:
/// files `(path, size)`, git objects and fetched URLs (host, size,
/// sha256) -- never content.
#[derive(Debug, Default)]
pub struct BodySources {
    pub files: Vec<(String, u64)>,
    pub objects: Vec<crate::execute::git_object::GitObjectMeta>,
    pub urls: Vec<crate::execute::url_fetch::UrlFetchMeta>,
}

/// Bodies `verify.require_body` treats as "nothing there" -- what APIs
/// such as Tdarr's cruddb getById answer, with HTTP 200, for a missing
/// document.
const EMPTY_BODIES: &[&str] = &["", "null", "{}", "[]", "\"\""];

/// `verify.require_body: true` (1.27.0): a 2xx with an empty body is a
/// failure.
pub fn require_body(verify: ExecResult) -> ExecResult {
    if verify.outcome != OUTCOME_OK || !EMPTY_BODIES.contains(&verify.stdout.trim()) {
        return verify;
    }
    ExecResult { outcome: OUTCOME_FAILED.to_string(), stderr: "verify response body is empty (require_body).".into(), ..verify }
}

/// Folds a main request and its `verify` read-back into one result
/// (1.27.0).
///
/// stdout is a JSON object with both -- `main` and `verify`, each
/// `{outcome, status, body, error, truncated}` -- so the agent sees what
/// the target said to the action and what it says now. The outcome is
/// `ok` only if both are. A main request that did not succeed is passed
/// through with `verify: {"skipped": ...}` (its outcome, `unknown`
/// included, stands); a main that succeeded but whose verify did not is
/// `failed`, and stderr says so. A main refused by the executor itself
/// (SSRF block, missing credential) keeps its denial for the audit.
pub fn combine_verify(main: ExecResult, verify: Option<ExecResult>) -> ExecResult {
    fn part(r: &ExecResult) -> Value {
        serde_json::json!({
            "outcome": r.outcome, "status": r.exit_code, "body": r.stdout,
            "error": r.stderr, "truncated": r.truncated,
        })
    }
    let mut payload = serde_json::Map::new();
    payload.insert("main".into(), part(&main));
    let (outcome, stderr) = match &verify {
        None => {
            payload.insert("verify".into(), serde_json::json!({"skipped": "main request did not succeed"}));
            (main.outcome.clone(), main.stderr.clone())
        }
        Some(v) if v.outcome == OUTCOME_OK => {
            payload.insert("verify".into(), part(v));
            (OUTCOME_OK.to_string(), String::new())
        }
        Some(v) => {
            payload.insert("verify".into(), part(v));
            let status = |c: Option<i64>| c.map(|c| c.to_string()).unwrap_or_else(|| "None".into());
            let text = format!(
                "VERIFY FAILED: the main request succeeded (HTTP {}), but the verify request did not (HTTP {}). {}",
                status(main.exit_code),
                status(v.exit_code),
                v.stderr
            );
            (OUTCOME_FAILED.to_string(), text.trim_end().to_string())
        }
    };
    let truncated = main.truncated || verify.as_ref().is_some_and(|v| v.truncated);
    let duration_ms = main.duration_ms + verify.as_ref().map_or(0, |v| v.duration_ms);
    ExecResult {
        outcome,
        stdout: crate::pyjson::dumps_with(&Value::Object(payload), &crate::pyjson::Opts::unicode()),
        stderr,
        truncated,
        duration_ms,
        external_untrusted: true,
        ..main
    }
}

/// One `http` call. `credentials`/`toolkit.credential` rather than a
/// pre-resolved value: this module is one of the few places allowed to call
/// [`CredentialStore::resolve`].
///
/// `Err` only for what escaped Python's `run()` as an exception: a
/// credential store that cannot be read or decrypted, or a failed
/// `mark_suspect` write. Every denial and network failure is an `Ok`
/// result, so it stays inside the normal audit bookkeeping.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    method: &str,
    path: &str,
    query: &IndexMap<String, String>,
    body: Option<&Value>,
    raw_param: Option<&str>,
    toolkit: &Toolkit,
    credentials: Option<&CredentialStore>,
    timeout_seconds: f64,
    max_output_bytes: i64,
    idempotent: bool,
    redact: Option<&Redact>,
) -> Result<ExecResult, ConfigError> {
    run_with(
        method,
        path,
        query,
        body,
        raw_param,
        toolkit,
        credentials,
        timeout_seconds,
        max_output_bytes,
        idempotent,
        redact,
        &HttpOptions::default(),
    )
    .await
}

/// [`run`] with the 1.30.0 per-tool options: `follow_redirect`,
/// `output_tail_lines` and in-executor secret masking.
#[allow(clippy::too_many_arguments)]
pub async fn run_with(
    method: &str,
    path: &str,
    query: &IndexMap<String, String>,
    body: Option<&Value>,
    raw_param: Option<&str>,
    toolkit: &Toolkit,
    credentials: Option<&CredentialStore>,
    timeout_seconds: f64,
    max_output_bytes: i64,
    idempotent: bool,
    redact: Option<&Redact>,
    options: &HttpOptions,
) -> Result<ExecResult, ConfigError> {
    let base_url = toolkit.base_url.as_deref().expect("http toolkit without base_url");
    let started = Instant::now();

    // A rejection here (missing credential, SSRF block) is still a denial,
    // not a network failure -- reported as a result so it stays inside the
    // normal audit.call()/outcome bookkeeping.
    let denied = |denial: Denied| -> ExecResult { ExecResult::denied(&denial, elapsed_ms(started)) };

    let mut credential: Option<ResolvedCredential> = None;
    if let Some(name) = toolkit.credential.as_deref().filter(|n| !n.is_empty()) {
        let Some(store) = credentials else {
            return Ok(denied(Denied::new(
                DenialReason::CredentialUnavailable,
                "No credential store is configured, but this toolkit needs one.",
            )));
        };
        credential = store.resolve(name)?;
        if credential.is_none() {
            return Ok(denied(Denied::new(
                DenialReason::CredentialUnavailable,
                format!("Credential {} is not configured yet.", repr_str(name)),
            )));
        }
    }

    let base_url = match substitute_base_url(base_url, credential.as_ref()) {
        Ok(u) => u,
        Err(denial) => return Ok(denied(denial)),
    };
    let parsed = urlsplit(&base_url);
    let scheme = parsed.scheme.clone();
    let info = host_info(&parsed.netloc);
    let host = info.hostname.clone();
    let port = match parse_port(&info.port) {
        Ok(p) => default_port(p, &scheme),
        // PORT NOTE: Python's `parsed.port` raised ValueError out of run()
        // (an unaudited error); the port reports it as a failed call.
        Err(exc) => {
            return Ok(ExecResult::new(OUTCOME_FAILED, None, "", exc, false, elapsed_ms(started)))
        }
    };

    let resolved = match resolve_and_check(&host, port, toolkit).await {
        Ok(r) => r,
        Err(denial) => return Ok(denied(denial)),
    };

    let mut headers: Vec<(String, String)> =
        vec![("Host".into(), if port == 80 || port == 443 { host.clone() } else { format!("{host}:{port}") })];
    for (k, v) in credential_headers(credential.as_ref()) {
        set_header(&mut headers, k, v);
    }
    let mut query: IndexMap<String, String> = query.clone();
    for (k, v) in credential_query(credential.as_ref()) {
        query.insert(k, v);
    }

    // Connect to the *checked* IP directly rather than resolving a second
    // time -- that second lookup is exactly the rebinding window FR-8.9
    // closes. TLS stays bound to the real hostname.
    let target_path = match request_path(&format!("{}{path}", parsed.path)) {
        Ok(p) => p,
        Err(exc) => {
            return Ok(denied(Denied::new(
                DenialReason::ParamInvalid,
                format!("Resolved request path is not a valid URL component: {exc}"),
            )))
        }
    };

    // Raw JSON body mode. Resolved before any connection exists, so an
    // unparseable document is refused without one ever being opened.
    let mut body: Option<Value> = body.cloned();
    let mut raw_content: Option<Vec<u8>> = None;
    if let Some(raw_param) = raw_param {
        match raw_json_body(raw_param, body.take()) {
            Ok((content, fallback)) => {
                raw_content = content;
                body = fallback;
            }
            Err(denial) => return Ok(denied(denial)),
        }
    }
    if raw_content.is_some() {
        set_header(&mut headers, "Content-Type".into(), "application/json".into());
    }
    let mut body_files: Vec<(String, u64)> = Vec::new();
    let mut body_git_objects: Vec<crate::execute::git_object::GitObjectMeta> = Vec::new();
    let mut body_urls: Vec<crate::execute::url_fetch::UrlFetchMeta> = Vec::new();
    if let Some(b) = body.as_mut() {
        match fill_body_files(b, toolkit).await {
            Ok(sources) => {
                body_files = sources.files;
                body_git_objects = sources.objects;
                body_urls = sources.urls;
            }
            Err(denial) => return Ok(denied(denial)),
        }
    }

    let method = method.to_uppercase();
    let mut content: Option<Vec<u8>> = None;
    if let Some(raw) = raw_content {
        set_header(&mut headers, "Content-Length".into(), raw.len().to_string());
        content = Some(raw);
    } else if let Some(b) = body.as_ref().filter(|b| py_truthy(b)) {
        // httpx's `json=` encoding: compact separators, non-ASCII as is.
        let opts = pyjson::Opts { ensure_ascii: false, ..pyjson::Opts::compact() };
        let encoded = pyjson::dumps_with(b, &opts).into_bytes();
        set_header(&mut headers, "Content-Length".into(), encoded.len().to_string());
        set_header(&mut headers, "Content-Type".into(), "application/json".into());
        content = Some(encoded);
    }
    if content.is_none() && matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
        headers.insert(0, ("Content-Length".into(), "0".into()));
    }
    for (k, v) in [
        ("Accept", "*/*"),
        ("Accept-Encoding", "gzip, deflate"),
        ("Connection", "keep-alive"),
        ("User-Agent", USER_AGENT),
    ] {
        if !headers.iter().any(|(name, _)| name.eq_ignore_ascii_case(k)) {
            headers.push((k.into(), v.into()));
        }
    }
    let target = if query.is_empty() { target_path } else { format!("{target_path}?{}", urlencode(&query)) };

    let timeout_msg = |idempotent: bool| -> String {
        if idempotent {
            format!("Timeout of {}s exceeded.", fmt_seconds(timeout_seconds))
        } else {
            format!(
                "Timeout of {}s exceeded. The outcome is UNKNOWN: the request may have reached the target. Do not retry without checking the state first.",
                fmt_seconds(timeout_seconds)
            )
        }
    };
    let timeout_result = |started: Instant| -> ExecResult {
        ExecResult::new(
            if idempotent { OUTCOME_FAILED } else { OUTCOME_UNKNOWN },
            None,
            "",
            timeout_msg(idempotent),
            false,
            elapsed_ms(started),
        )
        .untrusted(true)
        .read_files(body_files.clone())
        .read_git_objects(body_git_objects.clone())
        .fetched_urls(body_urls.clone())
    };
    let failed_result = |exc: String, started: Instant| -> ExecResult {
        ExecResult::new(OUTCOME_FAILED, None, "", format!("Request failed: {exc}"), false, elapsed_ms(started))
            .untrusted(true)
            .read_files(body_files.clone())
            .read_git_objects(body_git_objects.clone())
            .fetched_urls(body_urls.clone())
    };

    let head_timeout = (!body_urls.is_empty()).then(|| seconds(timeout_seconds));
    let request =
        Prepared { scheme: scheme.clone(), host: host.clone(), addr: resolved.addr, method, target, headers, content, head_timeout };
    // PORT NOTE: one deadline for the headers *and* the body. httpx's own
    // timeouts are per read, so a target trickling a byte every few seconds
    // kept a call (and its scope's resource lock) for as long as it liked.
    let deadline = tokio::time::Instant::now() + seconds(timeout_seconds);
    let sent = tokio::time::timeout_at(deadline, send(&request)).await;
    let (status, response_headers, response_body) = match sent {
        Err(_) | Ok(Err(Failure::Timeout)) => return Ok(timeout_result(started)),
        Ok(Err(Failure::Http(exc))) => return Ok(failed_result(exc, started)),
        Ok(Ok(parts)) => parts,
    };
    // The status the credential was sent to: the only one that may mark it
    // suspect. A redirect target never sees the credential.
    let credential_status = status;

    // `follow_redirect` (1.30.0): one hop, GET only, checked like the first
    // target before any connection, without the credential.
    let mut redirect_note: Option<Value> = None;
    let mut hop_followed_host: Option<String> = None;
    let (status, response_headers, response_body) = match options.follow_redirect.as_ref() {
        Some(follow) if is_redirect(status) && request.method == "GET" => {
            drop(response_body);
            let hop = match redirect_hop(status, &response_headers, follow, toolkit).await {
                Ok(hop) => hop,
                Err(denial) => {
                    let mut r = denied(denial);
                    r.redirect = Some(serde_json::json!({"from_status": status, "followed": false}));
                    return Ok(r
                        .untrusted(true)
                        .read_files(body_files.clone())
                        .read_git_objects(body_git_objects.clone())
                        .fetched_urls(body_urls.clone()));
                }
            };
            let hop_host = hop.host.clone();
            match tokio::time::timeout_at(deadline, send(&hop)).await {
                Err(_) | Ok(Err(Failure::Timeout)) => return Ok(timeout_result(started)),
                Ok(Err(Failure::Http(exc))) => {
                    return Ok(failed_result(format!("redirect to {}: {exc}", repr_str(&hop_host)), started))
                }
                Ok(Ok((hop_status, hop_headers, hop_body))) => {
                    redirect_note = Some(serde_json::json!({
                        "from_status": status, "host": hop_host, "status": hop_status, "followed": true,
                    }));
                    hop_followed_host = Some(hop_host);
                    (hop_status, hop_headers, hop_body)
                }
            }
        }
        _ => (status, response_headers, response_body),
    };

    // m3 fix (140G): a non-2xx hop response never reaches the agent as a
    // body -- the hop target is reached only because it was pre-vetted for
    // SSRF, not because its error pages are safe to repeat (e.g. an Azure
    // 403 body can name the blob path and the expiry/permissions of the
    // signed URL that was followed). Only the status and host are kept.
    if let Some(hop_host) = hop_followed_host.as_ref() {
        if !(200..300).contains(&status) {
            drop(response_body);
            let mut result = ExecResult::new(
                OUTCOME_FAILED,
                Some(status as i64),
                "",
                format!("Redirect hop to {} answered {status}; body discarded.", repr_str(hop_host)),
                false,
                elapsed_ms(started),
            )
            .untrusted(true)
            .read_files(body_files.clone())
            .read_git_objects(body_git_objects.clone())
            .fetched_urls(body_urls.clone());
            result.redirect = redirect_note;
            return Ok(result);
        }
    }

    let max = max_output_bytes.max(0) as usize;
    let tail = options.tail_lines.filter(|_| (200..300).contains(&status));
    let picking = options
        .response_fields
        .as_ref()
        .filter(|_| (200..300).contains(&status));
    let reading = async {
        match (tail, picking) {
            (_, Some(_)) => {
                read_capped(response_body, &response_headers, RESPONSE_FIELDS_READ_CAP).await
            }
            (Some(_), None) => read_capped(response_body, &response_headers, TAIL_READ_CAP).await,
            (None, None) => read_capped(response_body, &response_headers, max).await,
        }
    };
    let (raw, mut truncated) = match tokio::time::timeout_at(deadline, reading).await {
        Ok(Ok(r)) => r,
        Err(_) | Ok(Err(Failure::Timeout)) => return Ok(timeout_result(started)),
        Ok(Err(Failure::Http(exc))) => return Ok(failed_result(exc, started)),
    };

    let content_type = header_text(&response_headers, "content-type");
    let mut stdout = String::from_utf8_lossy(&raw).into_owned();
    let mut tail_note = String::new();
    if let Some(paths) = picking {
        // `response_fields` (1.36.0): only the named leaves, or nothing.
        let picked = if truncated {
            None
        } else {
            serde_json::from_slice::<Value>(&raw)
                .ok()
                .map(|doc| pick_fields(&doc, paths))
        };
        truncated = false;
        // What gatekeeper fetched itself (`from_url`) is part of the answer
        // too: host, size and sha256 -- never the URL's path, never content.
        let picked = picked.map(|mut v| {
            if let (Value::Object(m), false) = (&mut v, body_urls.is_empty()) {
                let fetched: Vec<Value> = body_urls
                    .iter()
                    .map(|meta| serde_json::json!({"host": meta.host, "bytes": meta.bytes, "sha256": meta.sha256}))
                    .collect();
                m.insert("fetched".into(), Value::Array(fetched));
            }
            v
        });
        stdout = match picked {
            Some(v) => pyjson::dumps_with(&v, &pyjson::Opts::unicode()),
            None => {
                tail_note =
                    "The response could not be parsed as JSON within the read cap; it is withheld \
                             (response_fields)."
                        .to_string();
                String::new()
            }
        };
    } else if let Some(n) = tail {
        if truncated {
            tail_note = format!(
                "The response is larger than {} MiB; these are the last lines of its first {} MiB, not of the whole body.",
                TAIL_READ_CAP >> 20,
                TAIL_READ_CAP >> 20
            );
        }
        // M1 fix (140G): mask on the *full* capped text before cutting to
        // the last N lines, not after -- a PEM block whose BEGIN line sits
        // outside the tail window must still be recognised by the secret
        // regex, which needs the whole block to match.
        if options.mask_secrets {
            stdout = crate::secretmask::mask_secrets(&stdout);
        }
        stdout = last_lines(&stdout, n);
        let (kept, cut) = keep_last_bytes(&stdout, max);
        stdout = kept;
        truncated |= cut;
    } else if content_type.contains("json") && !truncated {
        // PORT NOTE: parsed with serde_json, so the few documents Python's
        // `json.loads` accepts and serde_json does not (NaN/Infinity
        // literals, lone surrogate escapes) fall back to the raw text, and
        // an integer beyond 64 bits is re-serialized as a float.
        if let Ok(parsed_json) = serde_json::from_str::<Value>(&stdout) {
            let mut budget = MAX_JSON_ITEMS;
            let capped = cap_json(&parsed_json, &mut budget);
            stdout = pyjson::dumps_with(&capped, &pyjson::Opts::unicode());
        }
    }

    if let (Some(credential), Some(store)) = (credential.as_ref(), credentials) {
        if credential_status == 401 || credential_status == 403 {
            store.mark_suspect(&credential.name, "auth_failed")?;
        }
    }

    let mut stderr = String::new();
    let outcome = if (300..400).contains(&status) {
        if options.follow_redirect.is_some() {
            // A tool that follows redirects talks to signed, short-lived
            // URLs: the Location is never repeated, only that there was one.
            stderr = match &redirect_note {
                Some(_) => format!("Redirect ({status}) after the one allowed hop, not followed (follow_redirect.max is 1)."),
                None => format!("Redirect ({status}), not followed."),
            };
        } else {
            // FR-8.8: reported as data, never chased. The Location header is
            // itself untrusted external data and is included as such.
            let location = header_text(&response_headers, "location");
            stderr = format!("Redirect ({status}) to {}, not followed.", repr_str(&location));
        }
        OUTCOME_FAILED
    } else if (200..300).contains(&status) {
        OUTCOME_OK
    } else {
        OUTCOME_FAILED
    };
    if !tail_note.is_empty() {
        stderr = if stderr.is_empty() { tail_note } else { format!("{stderr} {tail_note}") };
    }

    if options.mask_secrets && tail.is_none() {
        stdout = crate::secretmask::mask_secrets(&stdout);
    }
    if let Some(redact) = redact {
        stdout = redact(&stdout);
        stderr = redact(&stderr);
    }
    let mut result = ExecResult::new(outcome, Some(status as i64), stdout, stderr, truncated, elapsed_ms(started))
        .untrusted(true)
        .read_files(body_files)
        .read_git_objects(body_git_objects)
        .fetched_urls(body_urls);
    result.redirect = redirect_note;
    Ok(result)
}

/// How much of a 2xx body `response_fields` reads at most (1.36.0): an API
/// that echoes an uploaded file back as base64 (Gitea's FilesResponse for
/// a 25 MiB file is ~34 MiB) must still parse, to be cut down.
pub const RESPONSE_FIELDS_READ_CAP: usize = 64 << 20;

/// Picks the dotted `paths` (`commit.sha`, `files.0.size`) out of `doc`
/// into a flat object keyed by the path (1.36.0). A path that is not
/// there maps to `null`. Never more than the named leaves -- the point is
/// that nothing else of the answer reaches the agent.
pub fn pick_fields(doc: &Value, paths: &[String]) -> Value {
    let mut out = Map::new();
    for path in paths {
        let mut cur = Some(doc);
        for seg in path.split('.') {
            cur = match cur {
                Some(Value::Object(m)) => m.get(seg),
                Some(Value::Array(a)) => seg.parse::<usize>().ok().and_then(|i| a.get(i)),
                _ => None,
            };
        }
        let leaf = match cur {
            Some(v @ (Value::String(_) | Value::Number(_) | Value::Bool(_) | Value::Null)) => {
                v.clone()
            }
            // Only scalar leaves: a whole object could carry the content.
            Some(_) => Value::String("<not a scalar, withheld>".into()),
            None => Value::Null,
        };
        out.insert(path.clone(), leaf);
    }
    Value::Object(out)
}

/// The one hop of a tool's `follow_redirect` (1.30.0), checked before any
/// connection: the Location must be an absolute `https` URL on the default
/// port, without userinfo, whose host is a name (not an address) in the
/// tool's `follow_redirect.allowed_hosts` *and* the toolkit's Tier 1
/// `redirect_allowed_hosts`; it is then resolved once and every address
/// must be public ([`resolve_and_check`] with that one host as the list).
/// The request carries no credential header or query and no body.
///
/// Denials name the status and at most the host -- never the URL, which
/// for the targets this exists for (GitHub's job logs) is a signed,
/// short-lived capability.
async fn redirect_hop(
    status: u16,
    headers: &HeaderMap,
    follow: &crate::validate::FollowRedirect,
    toolkit: &Toolkit,
) -> Result<Prepared, Denied> {
    let refuse = |reason: DenialReason, why: &str| {
        Denied::new(reason, format!("Redirect ({status}) not followed: {why}"))
    };
    let location = header_text(headers, "location");
    let url = url::Url::parse(&location)
        .map_err(|_| refuse(DenialReason::SsrfBlocked, "the Location is not an absolute URL."))?;
    if url.scheme() != "https" {
        return Err(refuse(DenialReason::SsrfBlocked, "the Location is not an https URL."));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(refuse(DenialReason::SsrfBlocked, "the Location carries userinfo."));
    }
    if url.port().is_some() {
        return Err(refuse(DenialReason::SsrfBlocked, "the Location names a port; only the https default is followed."));
    }
    let host = match url.host() {
        Some(url::Host::Domain(d)) => crate::tier1::normalize_hostname(d),
        Some(_) => return Err(refuse(DenialReason::SsrfBlocked, "the Location's host is an IP address, not a name.")),
        None => return Err(refuse(DenialReason::SsrfBlocked, "the Location has no host.")),
    };
    if !follow.allowed_hosts.contains(&host) || !toolkit.redirect_allowed_hosts.contains(&host) {
        return Err(refuse(
            DenialReason::HostNotAllowed,
            &format!("host {} is not in this tool's follow_redirect.allowed_hosts.", repr_str(&host)),
        ));
    }
    // The same target rules as any request, with this one name as the
    // list: so the public-address floor always applies, and the answer is
    // resolved once and connected to as checked (no rebinding window).
    let mut hop_toolkit = toolkit.clone();
    hop_toolkit.allowed_hosts = vec![host.clone()];
    hop_toolkit.allowed_cidrs = Vec::new();
    let addr = resolve_and_check(&host, 443, &hop_toolkit).await?.addr;
    let target = url[url::Position::BeforePath..url::Position::AfterQuery].to_string();
    let target = if target.is_empty() { "/".to_string() } else { target };
    let headers: Vec<(String, String)> = vec![
        ("Host".into(), host.clone()),
        ("Accept".into(), "*/*".into()),
        ("Accept-Encoding".into(), "gzip, deflate".into()),
        ("Connection".into(), "keep-alive".into()),
        ("User-Agent".into(), USER_AGENT.into()),
    ];
    Ok(Prepared { scheme: "https".into(), host, addr, method: "GET".into(), target, headers, content: None, head_timeout: None })
}

/// The last `n` lines of `text`; a final line ending does not count as an
/// empty last line, and is kept.
pub fn last_lines(text: &str, n: usize) -> String {
    let body = text.strip_suffix('\n').unwrap_or(text);
    let ends_with_newline = body.len() != text.len();
    let mut start = 0;
    let mut seen = 0;
    for (idx, byte) in body.bytes().enumerate().rev() {
        if byte == b'\n' {
            seen += 1;
            if seen == n {
                start = idx + 1;
                break;
            }
        }
    }
    let mut out = body[start..].to_string();
    if ends_with_newline {
        out.push('\n');
    }
    out
}

/// `text` cut from the front to at most `max` bytes, on a character
/// boundary, and whether anything was cut. A tail keeps its end.
pub fn keep_last_bytes(text: &str, max: usize) -> (String, bool) {
    if text.len() <= max {
        return (text.to_string(), false);
    }
    let mut start = text.len() - max;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    (text[start..].to_string(), true)
}

/// `headers[name] = value` on an ordered, case-insensitive header list.
fn set_header(headers: &mut Vec<(String, String)>, name: String, value: String) {
    if let Some(slot) = headers.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(&name)) {
        slot.1 = value;
    } else {
        headers.push((name, value));
    }
}

/// httpx's `Headers.get`: several values joined with `", "`, decoded as
/// UTF-8 or else Latin-1.
fn header_text(headers: &HeaderMap, name: &str) -> String {
    let values: Vec<String> = headers
        .get_all(name)
        .iter()
        .map(|v| match std::str::from_utf8(v.as_bytes()) {
            Ok(s) => s.to_string(),
            Err(_) => v.as_bytes().iter().map(|&b| b as char).collect(),
        })
        .collect();
    values.join(", ")
}

// -- httpx's URL handling ---------------------------------------------------

const MAX_URL_LENGTH: usize = 65536;

/// httpx's `PATH_SAFE` plus the unreserved characters: everything in
/// 0x20..0x7F except space, `"`, `#`, `<`, `>`, `?`, `` ` ``, `{`, `}`.
fn path_safe(c: char) -> bool {
    (0x20..0x7f).contains(&(c as u32)) && !matches!(c, ' ' | '"' | '#' | '<' | '>' | '?' | '`' | '{' | '}')
}

/// The request-target httpx builds from `httpx.URL(path=...)`: the same
/// checks with the same messages (`httpx.InvalidURL`), RFC 3986 dot-segment
/// removal, and percent-encoding of everything outside `PATH_SAFE` while
/// keeping existing `%XX` escapes. An empty path becomes `/`.
pub fn request_path(path: &str) -> Result<String, String> {
    let chars: Vec<char> = path.chars().collect();
    if chars.len() > MAX_URL_LENGTH {
        return Err("URL component 'path' too long".into());
    }
    if let Some(idx) = chars.iter().position(|&c| (c as u32) < 0x20 || c as u32 == 0x7f) {
        return Err(format!(
            "Invalid non-printable ASCII character in URL path component, {} at position {idx}.",
            repr_str(&chars[idx].to_string())
        ));
    }
    if chars.iter().any(|&c| c == '?' || c == '#') {
        return Err("Invalid URL component 'path'".into());
    }
    if !path.is_empty() && !path.starts_with('/') {
        return Err("For absolute URLs, path must be empty or begin with '/'".into());
    }
    let normalized = normalize_path(path);
    let quoted = quote_keep_escapes(&normalized, path_safe);
    Ok(if quoted.is_empty() { "/".into() } else { quoted })
}

/// httpx's `normalize_path` (RFC 3986 §5.2.4).
fn normalize_path(path: &str) -> String {
    if !path.contains('.') {
        return path.to_string();
    }
    let components: Vec<&str> = path.split('/').collect();
    if !components.iter().any(|c| *c == "." || *c == "..") {
        return path.to_string();
    }
    let mut output: Vec<&str> = Vec::new();
    for component in components {
        if component == "." {
        } else if component == ".." {
            if !output.is_empty() && output != [""] {
                output.pop();
            }
        } else {
            output.push(component);
        }
    }
    output.join("/")
}

fn percent(c: char, out: &mut String) {
    let mut buf = [0u8; 4];
    for b in c.encode_utf8(&mut buf).bytes() {
        out.push_str(&format!("%{b:02X}"));
    }
}

/// httpx's `quote`: percent-encode, but leave valid `%XX` sequences alone.
fn quote_keep_escapes(s: &str, safe: fn(char) -> bool) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '%'
            && chars.get(i + 1).is_some_and(|h| h.is_ascii_hexdigit())
            && chars.get(i + 2).is_some_and(|h| h.is_ascii_hexdigit())
        {
            out.push(c);
            out.push(chars[i + 1]);
            out.push(chars[i + 2]);
            i += 3;
            continue;
        }
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~') || safe(c) {
            out.push(c);
        } else {
            percent(c, &mut out);
        }
        i += 1;
    }
    out
}

/// `urllib.parse.urlencode(items)` -- `quote_plus` on keys and values,
/// which is what httpx's `params=` produces.
pub fn urlencode(items: &IndexMap<String, String>) -> String {
    items
        .iter()
        .map(|(k, v)| format!("{}={}", quote_plus(k), quote_plus(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn quote_plus(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~') {
            out.push(c);
        } else if c == ' ' {
            out.push('+');
        } else {
            percent(c, &mut out);
        }
    }
    out
}

// -- Sending ------------------------------------------------------------

pub(super) struct Prepared {
    pub(super) scheme: String,
    pub(super) host: String,
    pub(super) addr: SocketAddr,
    pub(super) method: String,
    pub(super) target: String,
    pub(super) headers: Vec<(String, String)>,
    pub(super) content: Option<Vec<u8>>,
    /// How long to wait for the response head once the request is sent
    /// (1.36.0): `None` is httpx's 5 s. A body carrying fetched content
    /// (`from_url`) waits up to the call's own timeout, since the target
    /// (e.g. Gitea committing a large file) answers only once done.
    pub(super) head_timeout: Option<Duration>,
}

pub(super) enum Failure {
    Timeout,
    Http(String),
}

static TLS: Lazy<Arc<rustls::ClientConfig>> = Lazy::new(|| {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring supports the default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config)
});

trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Io for T {}

/// Connects (5 s, like httpx's connect timeout, TLS handshake included),
/// sends the request and waits for the response head (5 s read timeout).
pub(super) async fn send(req: &Prepared) -> Result<(u16, HeaderMap, Incoming), Failure> {
    // Tests that pin DNS to public addresses route the connection to a
    // loopback server instead, recording where it would have gone.
    #[cfg(test)]
    let redirected = test_hooks::redirect(req);
    #[cfg(not(test))]
    let redirected: Option<SocketAddr> = None;
    let connect = async {
        let tcp = tokio::net::TcpStream::connect(redirected.unwrap_or(req.addr))
            .await
            .map_err(|_| Failure::Http("All connection attempts failed".into()))?;
        let stream: Box<dyn Io> = if req.scheme == "https" && redirected.is_none() {
            let server_name = rustls::pki_types::ServerName::try_from(req.host.clone())
                .map_err(|e| Failure::Http(e.to_string()))?;
            let connector = tokio_rustls::TlsConnector::from(TLS.clone());
            let tls = connector.connect(server_name, tcp).await.map_err(|e| Failure::Http(e.to_string()))?;
            Box::new(tls)
        } else {
            Box::new(tcp)
        };
        Ok::<_, Failure>(stream)
    };
    let stream = match tokio::time::timeout(HTTPX_DEFAULT_TIMEOUT, connect).await {
        Err(_) => return Err(Failure::Timeout),
        Ok(r) => r?,
    };

    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .title_case_headers(true)
        .handshake::<_, Full<Bytes>>(TokioIo::new(stream))
        .await
        .map_err(|e| Failure::Http(hyper_error(&e)))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = hyper::Request::builder().method(req.method.as_str()).uri(req.target.as_str());
    for (name, value) in &req.headers {
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| Failure::Http(format!("Illegal header name {}", py_bytes_repr(name.as_bytes()))))?;
        let value = HeaderValue::from_bytes(value.as_bytes())
            .map_err(|_| Failure::Http(format!("Illegal header value {}", py_bytes_repr(value.as_bytes()))))?;
        builder = builder.header(name, value);
    }
    let body = Full::new(Bytes::from(req.content.clone().unwrap_or_default()));
    let request = builder.body(body).map_err(|e| Failure::Http(e.to_string()))?;
    let response = match tokio::time::timeout(req.head_timeout.unwrap_or(HTTPX_DEFAULT_TIMEOUT), sender.send_request(request)).await {
        Err(_) => return Err(Failure::Timeout),
        Ok(Err(e)) => return Err(Failure::Http(hyper_error(&e))),
        Ok(Ok(r)) => r,
    };
    let (parts, body) = response.into_parts();
    Ok((parts.status.as_u16(), parts.headers, body))
}

/// The text httpx gave the common transport failures.
pub(super) fn hyper_error(e: &hyper::Error) -> String {
    if e.is_incomplete_message() {
        "Server disconnected without sending a response.".into()
    } else {
        e.to_string()
    }
}

/// Python's `repr(bytes)` (what h11 puts in its header errors).
fn py_bytes_repr(b: &[u8]) -> String {
    let mut out = String::from("b'");
    for &c in b {
        match c {
            b'\\' => out.push_str("\\\\"),
            b'\'' => out.push_str("\\'"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(c as char),
            _ => out.push_str(&format!("\\x{c:02x}")),
        }
    }
    out.push('\'');
    out
}

/// One content decoder (httpx's `GZipDecoder`/`DeflateDecoder`).
enum Decoder {
    Gzip(flate2::Decompress),
    Deflate { inner: flate2::Decompress, first_attempt: bool },
}

impl Decoder {
    /// Decodes `data`, producing at most `cap` bytes; anything past that is
    /// dropped, so only call it where the caller truncates at `cap` anyway.
    fn decode(&mut self, data: &[u8], cap: usize) -> Result<Vec<u8>, String> {
        match self {
            Decoder::Gzip(d) => inflate(d, data, cap),
            Decoder::Deflate { inner, first_attempt } => {
                let was_first = *first_attempt;
                *first_attempt = false;
                match inflate(inner, data, cap) {
                    Ok(out) => Ok(out),
                    Err(_) if was_first => {
                        // httpx: retry as raw deflate (no zlib header).
                        *inner = flate2::Decompress::new(false);
                        inflate(inner, data, cap)
                    }
                    Err(e) => Err(e),
                }
            }
        }
    }
}

fn inflate(d: &mut flate2::Decompress, mut data: &[u8], cap: usize) -> Result<Vec<u8>, String> {
    let mut out: Vec<u8> = Vec::with_capacity((data.len() * 2 + 64).min(cap.saturating_add(1)));
    loop {
        // PORT NOTE: Python inflated each chunk whole before its cap check,
        // so a few KB of gzip could expand to gigabytes in memory.
        if out.len() > cap {
            return Ok(out);
        }
        if out.capacity() - out.len() < 4096 {
            out.reserve(out.capacity().max(4096).min(cap.saturating_add(4096)));
        }
        let before_in = d.total_in();
        let before_out = d.total_out();
        let status = d
            .decompress_vec(data, &mut out, flate2::FlushDecompress::None)
            .map_err(|e| format!("Error -3 while decompressing data: {}", e.message().unwrap_or("invalid data")))?;
        let consumed = (d.total_in() - before_in) as usize;
        data = &data[consumed..];
        let produced = d.total_out() - before_out;
        if status == flate2::Status::StreamEnd {
            return Ok(out);
        }
        if data.is_empty() && out.len() < out.capacity() {
            return Ok(out);
        }
        if consumed == 0 && produced == 0 && out.len() < out.capacity() {
            return Ok(out);
        }
    }
}

/// httpx's `_get_content_decoder`: one decoder per supported
/// `Content-Encoding` value (unknown ones are skipped), applied in reverse.
fn decoders_for(headers: &HeaderMap) -> Vec<Decoder> {
    let mut decoders = Vec::new();
    for value in headers.get_all("content-encoding") {
        let text = String::from_utf8_lossy(value.as_bytes()).into_owned();
        for part in text.split(',') {
            match part.trim().to_lowercase().as_str() {
                "gzip" => decoders.push(Decoder::Gzip(flate2::Decompress::new_gzip(15))),
                "deflate" => decoders.push(Decoder::Deflate { inner: flate2::Decompress::new(true), first_attempt: true }),
                _ => {}
            }
        }
    }
    decoders.reverse();
    decoders
}

/// PORT NOTE: httpx chains any number of codings. Only the last one in the
/// chain can be cut off at the output cap without corrupting the stream, and
/// every one in front of it could inflate without bound (`gzip, gzip` turned
/// under 1 KB into 512 MiB), so a response with more than one is refused.
const DOUBLE_ENCODING: &str = "Response uses more than one Content-Encoding, which is not supported";

/// Streams the (decoded) body, stopping at `max` bytes the way Python's
/// chunk loop did: the chunk that would cross the cap is cut and marks the
/// result truncated. Each read waits at most httpx's 5 s read timeout.
async fn read_capped(mut body: Incoming, headers: &HeaderMap, max: usize) -> Result<(Vec<u8>, bool), Failure> {
    let mut decoders = decoders_for(headers);
    if decoders.len() > 1 {
        return Err(Failure::Http(DOUBLE_ENCODING.to_string()));
    }
    let mut out: Vec<u8> = Vec::new();
    loop {
        let frame = match tokio::time::timeout(HTTPX_DEFAULT_TIMEOUT, body.frame()).await {
            Err(_) => return Err(Failure::Timeout),
            Ok(None) => break,
            Ok(Some(Err(e))) => return Err(Failure::Http(hyper_error(&e))),
            Ok(Some(Ok(frame))) => frame,
        };
        let Ok(data) = frame.into_data() else { continue };
        let mut chunk = data.to_vec();
        if let Some(decoder) = decoders.first_mut() {
            // One byte past the room left, so the cut below still marks the
            // result truncated.
            chunk = decoder.decode(&chunk, max - out.len() + 1).map_err(Failure::Http)?;
        }
        if chunk.is_empty() {
            continue;
        }
        if out.len() + chunk.len() > max {
            let room = max - out.len();
            out.extend_from_slice(&chunk[..room]);
            return Ok((out, true));
        }
        out.extend_from_slice(&chunk);
    }
    Ok((out, false))
}

// -- Python's json.loads error messages -------------------------------------

/// What Python's `json.loads(text)` would say about `text`: `Ok(())` when it
/// parses, else the `JSONDecodeError` text (`Expecting value: line 1
/// column 1 (char 0)`). Mirrors CPython's C scanner, including what it
/// accepts beyond RFC 8259 (`NaN`, `Infinity`, lone surrogate escapes).
pub fn py_json_check(text: &str) -> Result<(), String> {
    let s: Vec<char> = text.chars().collect();
    let fail = |msg: &str, pos: usize| -> String {
        let before = &s[..pos.min(s.len())];
        let lineno = before.iter().filter(|&&c| c == '\n').count() + 1;
        let colno = match before.iter().rposition(|&c| c == '\n') {
            Some(nl) => pos - nl,
            None => pos + 1,
        };
        format!("{msg}: line {lineno} column {colno} (char {pos})")
    };
    if s.first() == Some(&'\u{feff}') {
        return Err(fail("Unexpected UTF-8 BOM (decode using utf-8-sig)", 0));
    }
    let start = skip_ws(&s, 0);
    let mut scanner = Scanner { s: &s, depth: 0 };
    match scanner.scan_once(start) {
        Ok(end) => {
            let end = skip_ws(&s, end);
            if end != s.len() {
                return Err(fail("Extra data", end));
            }
            Ok(())
        }
        Err(ScanError::Stop(idx)) => Err(fail("Expecting value", idx)),
        Err(ScanError::Msg(msg, idx)) => Err(fail(msg, idx)),
        // PORT NOTE: Python raised RecursionError (not a ValueError) for a
        // document nested this deep; here it is refused as invalid JSON.
        Err(ScanError::Recursion) => Err("maximum recursion depth exceeded while decoding a JSON document".into()),
    }
}

fn skip_ws(s: &[char], mut idx: usize) -> usize {
    while idx < s.len() && matches!(s[idx], ' ' | '\t' | '\n' | '\r') {
        idx += 1;
    }
    idx
}

enum ScanError {
    Stop(usize),
    Msg(&'static str, usize),
    Recursion,
}

struct Scanner<'a> {
    s: &'a [char],
    depth: usize,
}

impl Scanner<'_> {
    fn at(&self, idx: usize) -> Option<char> {
        self.s.get(idx).copied()
    }

    fn starts(&self, idx: usize, word: &str) -> bool {
        let w: Vec<char> = word.chars().collect();
        self.s.len() >= idx + w.len() && self.s[idx..idx + w.len()] == w[..]
    }

    fn scan_once(&mut self, idx: usize) -> Result<usize, ScanError> {
        let Some(c) = self.at(idx) else { return Err(ScanError::Stop(idx)) };
        match c {
            '"' => self.scan_string(idx + 1),
            '{' => self.nested(|me| me.parse_object(idx + 1)),
            '[' => self.nested(|me| me.parse_array(idx + 1)),
            'n' if self.starts(idx, "null") => Ok(idx + 4),
            't' if self.starts(idx, "true") => Ok(idx + 4),
            'f' if self.starts(idx, "false") => Ok(idx + 5),
            'N' if self.starts(idx, "NaN") => Ok(idx + 3),
            'I' if self.starts(idx, "Infinity") => Ok(idx + 8),
            '-' if self.starts(idx, "-Infinity") => Ok(idx + 9),
            _ => self.match_number(idx),
        }
    }

    fn nested(&mut self, f: impl FnOnce(&mut Self) -> Result<usize, ScanError>) -> Result<usize, ScanError> {
        if self.depth >= 990 {
            return Err(ScanError::Recursion);
        }
        self.depth += 1;
        let r = f(self);
        self.depth -= 1;
        r
    }

    fn match_number(&self, start: usize) -> Result<usize, ScanError> {
        let digit = |i: usize| self.at(i).is_some_and(|c| c.is_ascii_digit());
        let mut idx = start;
        if self.at(idx) == Some('-') {
            idx += 1;
        }
        match self.at(idx) {
            Some('1'..='9') => {
                idx += 1;
                while digit(idx) {
                    idx += 1;
                }
            }
            Some('0') => idx += 1,
            _ => return Err(ScanError::Stop(start)),
        }
        if self.at(idx) == Some('.') && digit(idx + 1) {
            idx += 2;
            while digit(idx) {
                idx += 1;
            }
        }
        if matches!(self.at(idx), Some('e') | Some('E')) {
            let mut j = idx + 1;
            if matches!(self.at(j), Some('-') | Some('+')) {
                j += 1;
            }
            if digit(j) {
                while digit(j) {
                    j += 1;
                }
                idx = j;
            }
        }
        Ok(idx)
    }

    /// `scanstring`, starting just after the opening quote.
    fn scan_string(&self, mut end: usize) -> Result<usize, ScanError> {
        let begin = end - 1;
        let len = self.s.len();
        loop {
            let mut next = end;
            while next < len {
                let c = self.s[next];
                if c == '"' || c == '\\' {
                    break;
                }
                if (c as u32) <= 0x1f {
                    return Err(ScanError::Msg("Invalid control character at", next));
                }
                next += 1;
            }
            if next >= len {
                return Err(ScanError::Msg("Unterminated string starting at", begin));
            }
            if self.s[next] == '"' {
                return Ok(next + 1);
            }
            next += 1; // past the backslash
            if next == len {
                return Err(ScanError::Msg("Unterminated string starting at", begin));
            }
            let c = self.s[next];
            if c != 'u' {
                if !matches!(c, '"' | '\\' | '/' | 'b' | 'f' | 'n' | 'r' | 't') {
                    return Err(ScanError::Msg("Invalid \\escape", next - 1));
                }
                end = next + 1;
                continue;
            }
            let u = next;
            let Some(code) = self.hex4(u + 1) else {
                return Err(ScanError::Msg("Invalid \\uXXXX escape", u));
            };
            end = u + 5;
            if (0xd800..=0xdbff).contains(&code) && self.at(end) == Some('\\') && self.at(end + 1) == Some('u') {
                let Some(low) = self.hex4(end + 2) else {
                    return Err(ScanError::Msg("Invalid \\uXXXX escape", end + 1));
                };
                if (0xdc00..=0xdfff).contains(&low) {
                    end += 6;
                }
            }
        }
    }

    fn hex4(&self, at: usize) -> Option<u32> {
        if at + 4 > self.s.len() {
            return None;
        }
        let text: String = self.s[at..at + 4].iter().collect();
        if !text.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(&text, 16).ok()
    }

    fn parse_object(&mut self, start: usize) -> Result<usize, ScanError> {
        let len = self.s.len();
        let mut idx = skip_ws(self.s, start);
        if idx >= len || self.s[idx] != '}' {
            while idx < len {
                if self.s[idx] != '"' {
                    return Err(ScanError::Msg("Expecting property name enclosed in double quotes", idx));
                }
                idx = self.scan_string(idx + 1)?;
                idx = skip_ws(self.s, idx);
                if idx >= len || self.s[idx] != ':' {
                    return Err(ScanError::Msg("Expecting ':' delimiter", idx));
                }
                idx = skip_ws(self.s, idx + 1);
                idx = self.scan_once(idx)?;
                idx = skip_ws(self.s, idx);
                if idx < len && self.s[idx] == '}' {
                    break;
                }
                if idx >= len || self.s[idx] != ',' {
                    return Err(ScanError::Msg("Expecting ',' delimiter", idx));
                }
                let comma = idx;
                idx = skip_ws(self.s, idx + 1);
                if idx < len && self.s[idx] == '}' {
                    return Err(ScanError::Msg("Illegal trailing comma before end of object", comma));
                }
            }
            if idx >= len || self.s[idx] != '}' {
                return Err(ScanError::Msg("Expecting property name enclosed in double quotes", idx));
            }
        }
        Ok(idx + 1)
    }

    fn parse_array(&mut self, start: usize) -> Result<usize, ScanError> {
        let len = self.s.len();
        let mut idx = skip_ws(self.s, start);
        if idx >= len || self.s[idx] != ']' {
            while idx < len {
                idx = self.scan_once(idx)?;
                idx = skip_ws(self.s, idx);
                if idx < len && self.s[idx] == ']' {
                    break;
                }
                if idx >= len || self.s[idx] != ',' {
                    return Err(ScanError::Msg("Expecting ',' delimiter", idx));
                }
                let comma = idx;
                idx = skip_ws(self.s, idx + 1);
                if idx < len && self.s[idx] == ']' {
                    return Err(ScanError::Msg("Illegal trailing comma before end of array", comma));
                }
            }
            if idx >= len || self.s[idx] != ']' {
                return Err(ScanError::Msg("Expecting value", idx));
            }
        }
        Ok(idx + 1)
    }
}

#[cfg(test)]
#[path = "http_tests.rs"]
pub(crate) mod tests;

/// Test-only seams: a pinned resolver (Python's `FakeDNS`) and a connect
/// redirect (what httpx's `MockTransport` stood in for), both per thread,
/// so a `current_thread` test runtime sees only its own.
#[cfg(test)]
pub(crate) mod test_hooks {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::net::{IpAddr, SocketAddr};

    use super::{Prepared, Resolved};

    /// `answers[host]` is a list of answer sets; lookup N (counted over
    /// all hosts) gets set N, the last one repeating.
    #[derive(Default)]
    pub struct FakeDns {
        pub answers: HashMap<String, Vec<Vec<String>>>,
        pub calls: Vec<String>,
    }

    /// Where one request would have connected: the checked address, the
    /// TLS server name (`None` for plain http) and the scheme.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Connect {
        pub addr: SocketAddr,
        pub sni_hostname: Option<String>,
    }

    thread_local! {
        static DNS: RefCell<Option<FakeDns>> = const { RefCell::new(None) };
        static TO: RefCell<Option<SocketAddr>> = const { RefCell::new(None) };
        static CONNECTS: RefCell<Vec<Connect>> = const { RefCell::new(Vec::new()) };
    }

    /// Installs a fake resolver for this thread (replacing any earlier).
    pub fn install_dns(answers: &[(&str, &[&[&str]])]) {
        let fake = FakeDns {
            answers: answers
                .iter()
                .map(|(host, sets)| {
                    (host.to_string(), sets.iter().map(|s| s.iter().map(|a| a.to_string()).collect()).collect())
                })
                .collect(),
            calls: Vec::new(),
        };
        DNS.with(|d| *d.borrow_mut() = Some(fake));
    }

    /// The lookups made since the resolver was installed.
    pub fn dns_calls() -> Vec<String> {
        DNS.with(|d| d.borrow().as_ref().map(|f| f.calls.clone()).unwrap_or_default())
    }

    /// Sends every connection of this thread to `to` instead.
    pub fn redirect_to(to: SocketAddr) {
        TO.with(|t| *t.borrow_mut() = Some(to));
    }

    pub fn connects() -> Vec<Connect> {
        CONNECTS.with(|c| c.borrow().clone())
    }

    pub(super) fn fake_lookup(host: &str, port: u16) -> Option<Result<Vec<Resolved>, String>> {
        DNS.with(|d| {
            let mut d = d.borrow_mut();
            let fake = d.as_mut()?;
            fake.calls.push(host.to_string());
            let Some(sets) = fake.answers.get(host).filter(|s| !s.is_empty()) else {
                return Some(Err(format!("no such host {host}")));
            };
            let chosen = &sets[(fake.calls.len() - 1).min(sets.len() - 1)];
            Some(Ok(chosen
                .iter()
                .map(|raw| {
                    let ip: IpAddr = raw.split('%').next().unwrap().parse().expect("fake DNS answer");
                    Resolved { addr: SocketAddr::new(ip, port), raw: raw.clone() }
                })
                .collect()))
        })
    }

    pub(super) fn redirect(req: &Prepared) -> Option<SocketAddr> {
        let to = TO.with(|t| *t.borrow())?;
        let sni_hostname = (req.scheme == "https").then(|| req.host.clone());
        CONNECTS.with(|c| c.borrow_mut().push(Connect { addr: req.addr, sni_hostname }));
        Some(to)
    }
}

#[cfg(test)]
#[path = "allowed_hosts_tests.rs"]
mod allowed_hosts_tests;

#[cfg(test)]
#[path = "redirect_tail_tests.rs"]
mod redirect_tail_tests;
