//! Server-side fetch for an `http` body's `from_url` field (1.36.0).
//!
//! A tool such as `gitea.file_fetch_feat` uploads a file that is too large
//! to pass through the agent as base64: the agent names a URL, gatekeeper
//! fetches it here and puts the bytes into the request body itself
//! (`execute::http::fill_body_files`). The agent never sees the content,
//! and the audit record only names the host, the size and the sha256.
//!
//! The fetch is an SSRF surface, so every rule is enforced here, before a
//! connection exists, and again for every redirect hop:
//!
//! - `http`/`https` only, no userinfo, no control characters.
//! - The target comes from the toolkit's Tier 1 `fetch_allowed_cidrs` /
//!   `fetch_allowed_hosts` only. An address literal must be inside
//!   `fetch_allowed_cidrs`; a hostname must be in `fetch_allowed_hosts`,
//!   and every address it resolves to must be inside `fetch_allowed_cidrs`
//!   or public ([`is_public_address`]).
//! - Loopback, link-local (169.254.0.0/16 and with it every cloud metadata
//!   endpoint), unspecified, multicast and broadcast addresses, and the
//!   known metadata addresses outside link-local, are refused whatever the
//!   lists say ([`is_forbidden_address`]).
//! - DNS rebinding: the name is resolved once, every answer is checked,
//!   and the connection goes to that checked address -- never through a
//!   second lookup. TLS stays bound to the hostname.
//! - No credential: the request carries no `Authorization`, cookie or
//!   toolkit credential, only `Host`, `Accept`, `Accept-Encoding: identity`
//!   and `User-Agent`.
//! - Redirects: at most [`MAX_REDIRECTS`] hops, each to an `http(s)` target
//!   checked by the same rules (a hop to a host outside the lists is a
//!   denial, not a silent stop).
//! - Streaming read with a hard byte cap (`fetch_max_bytes`) and one
//!   deadline ([`FETCH_TIMEOUT`]) for the whole fetch, redirects included.
//! - Optional sha256: when the caller gives one, a mismatch is a denial
//!   and nothing is sent on.
//!
//! Denial texts name the host at most -- never the URL's path or query,
//! which can carry a signed capability.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use http_body_util::BodyExt;
use sha2::{Digest, Sha256};

use super::http::{
    default_port, getaddrinfo, host_info, hyper_error, parse_port, send, Failure, Prepared,
    USER_AGENT,
};
use crate::errors::{DenialReason, Denied};
use crate::pyfmt::repr_str;
use crate::tier1::{is_public_address, py_ip_address, urlsplit, Toolkit};

/// The whole fetch, redirects included, must finish within this.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(60);
/// How many redirect hops one fetch follows at most.
pub const MAX_REDIRECTS: usize = 3;
/// The longest URL a `from_url` field accepts.
pub const MAX_FETCH_URL_LENGTH: usize = 2048;
/// How long one body frame may take to arrive.
const FRAME_TIMEOUT: Duration = Duration::from_secs(30);

/// What the audit record keeps of one fetch: host, size and digest --
/// never the URL's path or query, never the content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlFetchMeta {
    pub host: String,
    pub bytes: u64,
    pub sha256: String,
}

fn denied(reason: DenialReason, detail: impl Into<String>) -> Denied {
    Denied::new(reason, detail)
}

/// Addresses no fetch may reach, whatever the toolkit lists: loopback,
/// link-local (which holds the 169.254.169.254 metadata endpoint),
/// unspecified, multicast, broadcast, `0.0.0.0/8`, and the metadata
/// endpoints that sit outside link-local (Alibaba `100.100.100.200`,
/// Oracle `192.0.0.192`, AWS IPv6 `fd00:ec2::254`). An IPv4-mapped IPv6
/// address is judged by its IPv4 address.
pub fn is_forbidden_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(a) => {
            let o = a.octets();
            a.is_loopback()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_multicast()
                || a.is_broadcast()
                || o[0] == 0
                || o == [100, 100, 100, 200]
                || o == [192, 0, 0, 192]
        }
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return is_forbidden_address(IpAddr::V4(v4));
            }
            let seg = a.segments();
            a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || (seg[0] & 0xffc0) == 0xfe80
                || a == "fd00:ec2::254"
                    .parse::<std::net::Ipv6Addr>()
                    .expect("static address")
        }
    }
}

/// The checked parts of one fetch target.
struct Target {
    scheme: String,
    host: String,
    port: u16,
    target: String,
}

/// Splits and shape-checks `url`. Never echoes the URL back.
fn parse_target(url: &str) -> Result<Target, Denied> {
    if url.is_empty() || url.len() > MAX_FETCH_URL_LENGTH {
        return Err(denied(
            DenialReason::ParamInvalid,
            format!("Fetch URL must be 1 to {MAX_FETCH_URL_LENGTH} characters."),
        ));
    }
    if url.chars().any(|c| c.is_control() || c == ' ' || c == '\\') {
        return Err(denied(
            DenialReason::ParamInvalid,
            "Fetch URL contains a control character, space or backslash.",
        ));
    }
    let parts = urlsplit(url);
    if parts.scheme != "http" && parts.scheme != "https" {
        return Err(denied(
            DenialReason::ParamInvalid,
            "Fetch URL must use http or https.",
        ));
    }
    if parts.netloc.is_empty() {
        return Err(denied(DenialReason::ParamInvalid, "Fetch URL has no host."));
    }
    if parts.netloc.contains('@') {
        return Err(denied(
            DenialReason::ParamInvalid,
            "Fetch URL must not carry credentials (user:password@host).",
        ));
    }
    let info = host_info(&parts.netloc);
    if info.hostname.is_empty() {
        return Err(denied(DenialReason::ParamInvalid, "Fetch URL has no host."));
    }
    let port = parse_port(&info.port)
        .map_err(|_| denied(DenialReason::ParamInvalid, "Fetch URL has an invalid port."))?;
    let port = default_port(port, &parts.scheme);
    let mut target = if parts.path.is_empty() {
        "/".to_string()
    } else {
        parts.path.clone()
    };
    if !target.starts_with('/') {
        return Err(denied(
            DenialReason::ParamInvalid,
            "Fetch URL path must be absolute.",
        ));
    }
    if !parts.query.is_empty() {
        target = format!("{target}?{}", parts.query);
    }
    Ok(Target {
        scheme: parts.scheme,
        host: info.hostname,
        port,
        target,
    })
}

/// The Tier 1 check for one target, done before any connection: returns
/// the one checked address to connect to (never resolved again).
async fn check_target(host: &str, port: u16, toolkit: &Toolkit) -> Result<SocketAddr, Denied> {
    if !toolkit.allows_fetch() {
        return Err(denied(
            DenialReason::Tier1Violation,
            "This toolkit allows no fetch (fetch_allowed_cidrs and fetch_allowed_hosts are empty).",
        ));
    }
    let literal = py_ip_address(host.trim_matches(|c| c == '[' || c == ']'));
    if let Some(ip) = literal {
        if is_forbidden_address(ip) {
            return Err(denied(
                DenialReason::SsrfBlocked,
                format!("Fetch target {ip} is a forbidden address."),
            ));
        }
        if !toolkit.in_fetch_cidrs(ip) {
            return Err(denied(
                DenialReason::CidrNotAllowed,
                format!("Fetch target {ip} is outside this toolkit's fetch_allowed_cidrs."),
            ));
        }
        return Ok(SocketAddr::new(ip, port));
    }
    if !toolkit.allows_fetch_host(host) {
        return Err(denied(
            DenialReason::HostNotAllowed,
            format!(
                "Fetch host {} is not in this toolkit's fetch_allowed_hosts.",
                repr_str(host)
            ),
        ));
    }
    let infos = getaddrinfo(host, port).await.map_err(|exc| {
        denied(
            DenialReason::ExecutorUnavailable,
            format!("Could not resolve {}: {exc}", repr_str(host)),
        )
    })?;
    let Some(first) = infos.first() else {
        return Err(denied(
            DenialReason::ExecutorUnavailable,
            format!("Could not resolve {}", repr_str(host)),
        ));
    };
    // Every answer is checked, not only the one used: a mixed answer is a
    // rebinding attempt in itself.
    for info in &infos {
        let ip = info.addr.ip();
        if is_forbidden_address(ip) {
            return Err(denied(
                DenialReason::SsrfBlocked,
                format!(
                    "{} resolves to {}, a forbidden address.",
                    repr_str(host),
                    info.raw
                ),
            ));
        }
        if !toolkit.in_fetch_cidrs(ip) && !is_public_address(ip) {
            return Err(denied(
                DenialReason::CidrNotAllowed,
                format!(
                    "{} resolves to {}, which is neither public nor inside fetch_allowed_cidrs.",
                    repr_str(host),
                    info.raw
                ),
            ));
        }
    }
    Ok(first.addr)
}

/// A redirect's `Location` as the next absolute URL: an absolute
/// `http(s)` URL as is, an absolute path against the current origin.
fn next_url(current: &Target, location: &str) -> Result<String, Denied> {
    if location.starts_with("http://") || location.starts_with("https://") {
        return Ok(location.to_string());
    }
    if location.starts_with('/') && !location.starts_with("//") {
        let host = if current.host.contains(':') {
            format!("[{}]", current.host)
        } else {
            current.host.clone()
        };
        return Ok(format!(
            "{}://{host}:{}{location}",
            current.scheme, current.port
        ));
    }
    Err(denied(
        DenialReason::SsrfBlocked,
        "Fetch redirect has a Location that is not an http(s) URL or absolute path.",
    ))
}

fn timeout_denial() -> Denied {
    denied(
        DenialReason::Timeout,
        format!("Fetch did not finish within {}s.", FETCH_TIMEOUT.as_secs()),
    )
}

/// Fetches `url` under the toolkit's fetch rules, at most `max_bytes`
/// bytes, and checks `expected_sha256` when one is given (64 hex
/// characters, either case). Returns the content and its audit metadata.
pub async fn fetch_url(
    url: &str,
    expected_sha256: Option<&str>,
    max_bytes: u64,
    toolkit: &Toolkit,
) -> Result<(Vec<u8>, UrlFetchMeta), Denied> {
    let expected = match expected_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(s) if s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()) => {
            Some(s.to_ascii_lowercase())
        }
        Some(_) => {
            return Err(denied(
                DenialReason::ParamInvalid,
                "sha256 must be 64 hex characters.",
            ))
        }
    };
    if max_bytes == 0 {
        return Err(denied(
            DenialReason::Tier1Violation,
            "Fetch without a size limit.",
        ));
    }
    let deadline = tokio::time::Instant::now() + FETCH_TIMEOUT;
    let mut current = parse_target(url)?;
    let mut hops = 0usize;
    let (headers, mut body) = loop {
        let addr = check_target(&current.host, current.port, toolkit).await?;
        let host_header = match (current.scheme.as_str(), current.port) {
            ("http", 80) | ("https", 443) => current.host.clone(),
            _ if current.host.contains(':') => format!("[{}]:{}", current.host, current.port),
            _ => format!("{}:{}", current.host, current.port),
        };
        let request = Prepared {
            scheme: current.scheme.clone(),
            host: current.host.clone(),
            addr,
            method: "GET".into(),
            target: current.target.clone(),
            headers: vec![
                ("Host".into(), host_header),
                ("Accept".into(), "*/*".into()),
                ("Accept-Encoding".into(), "identity".into()),
                ("Connection".into(), "close".into()),
                ("User-Agent".into(), USER_AGENT.into()),
            ],
            content: None,
            head_timeout: None,
        };
        let (status, headers, body) = match tokio::time::timeout_at(deadline, send(&request)).await
        {
            Err(_) | Ok(Err(Failure::Timeout)) => return Err(timeout_denial()),
            Ok(Err(Failure::Http(exc))) => {
                return Err(denied(
                    DenialReason::ExecutorUnavailable,
                    format!("Fetch from {} failed: {exc}", repr_str(&current.host)),
                ))
            }
            Ok(Ok(parts)) => parts,
        };
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            drop(body);
            hops += 1;
            if hops > MAX_REDIRECTS {
                return Err(denied(
                    DenialReason::SsrfBlocked,
                    format!("Fetch followed more than {MAX_REDIRECTS} redirects."),
                ));
            }
            let location = headers
                .get("location")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string();
            current = parse_target(&next_url(&current, &location)?)?;
            continue;
        }
        if !(200..300).contains(&status) {
            return Err(denied(
                DenialReason::ExecutorUnavailable,
                format!(
                    "Fetch from {} answered HTTP {status}.",
                    repr_str(&current.host)
                ),
            ));
        }
        break (headers, body);
    };
    if let Some(enc) = headers
        .get("content-encoding")
        .and_then(|v| v.to_str().ok())
    {
        if !enc.trim().is_empty() && !enc.trim().eq_ignore_ascii_case("identity") {
            return Err(denied(
                DenialReason::ParamInvalid,
                format!(
                    "Fetch from {} answered with Content-Encoding {}, not identity.",
                    repr_str(&current.host),
                    repr_str(enc)
                ),
            ));
        }
    }
    let too_large = || {
        denied(
            DenialReason::ParamInvalid,
            format!("Fetched content is larger than fetch_max_bytes ({max_bytes} bytes)."),
        )
    };
    if let Some(len) = headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
    {
        if len > max_bytes {
            return Err(too_large());
        }
    }
    let mut content: Vec<u8> = Vec::new();
    let mut hasher = Sha256::new();
    loop {
        let frame = match tokio::time::timeout_at(
            deadline,
            tokio::time::timeout(FRAME_TIMEOUT, body.frame()),
        )
        .await
        {
            Err(_) | Ok(Err(_)) => return Err(timeout_denial()),
            Ok(Ok(None)) => break,
            Ok(Ok(Some(Err(e)))) => {
                return Err(denied(
                    DenialReason::ExecutorUnavailable,
                    format!(
                        "Fetch from {} failed: {}",
                        repr_str(&current.host),
                        hyper_error(&e)
                    ),
                ))
            }
            Ok(Ok(Some(Ok(frame)))) => frame,
        };
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if content.len() as u64 + data.len() as u64 > max_bytes {
            return Err(too_large());
        }
        hasher.update(&data);
        content.extend_from_slice(&data);
    }
    let digest = hex::encode(hasher.finalize());
    if let Some(expected) = expected {
        if expected != digest {
            return Err(denied(
                DenialReason::ParamInvalid,
                format!("Fetched content has sha256 {digest}, not the expected {expected}; nothing was sent."),
            ));
        }
    }
    let meta = UrlFetchMeta {
        host: current.host.clone(),
        bytes: content.len() as u64,
        sha256: digest,
    };
    Ok((content, meta))
}

#[cfg(test)]
#[path = "url_fetch_tests.rs"]
mod tests;
