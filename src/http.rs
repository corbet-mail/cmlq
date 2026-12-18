// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright (C) 2026 Julian Corbet

//! The HTTP transport: one request with the 20 second timeout, redirects followed the way the
//! former Python program's `urllib` followed them, and a failure text in `urllib`'s wording for a
//! status (`HTTP Error 403: Forbidden`).
//!
//! TLS trust comes from the system (`SSL_CERT_FILE`, `SSL_CERT_DIR`, the system store), like
//! the former Python program; proxies from the usual environment variables.

use std::collections::HashMap;
use std::io::Read;
use std::time::Duration;

use crate::Failure;

const TIMEOUT: Duration = Duration::from_secs(20);
const MAX_REDIRECTIONS: usize = 10;
const MAX_REPEATS: usize = 4;
const MAX_BODY: u64 = 16 * 1024 * 1024;

fn agent() -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                .build(),
        )
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_connect(Some(TIMEOUT))
        .timeout_send_request(Some(TIMEOUT))
        .timeout_recv_response(Some(TIMEOUT))
        .timeout_recv_body(Some(TIMEOUT))
        .user_agent(concat!("cmlq-spool-watchdog/", env!("CARGO_PKG_VERSION")))
        .build();
    config.new_agent()
}

/// `urllib` refuses a URL it cannot route, and a request line that is not ASCII, before any
/// network use.
fn check_url(url: &str, method: &str) -> Result<(), Failure> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .ok_or_else(|| format!("unknown url type: '{url}'"))?;
    let target = rest.find(['/', '?']).map_or("/", |i| &rest[i..]);
    let line = format!("{method} {target} HTTP/1.1");
    match line.chars().enumerate().find(|(_, c)| !c.is_ascii()) {
        None => Ok(()),
        Some((pos, c)) => {
            let shown = match c as u32 {
                0..=0xff => format!("\\x{:02x}", c as u32),
                0x100..=0xffff => format!("\\u{:04x}", c as u32),
                _ => format!("\\U{:08x}", c as u32),
            };
            Err(format!(
                "'ascii' codec can't encode character '{shown}' in position {pos}: ordinal not in range(128)"
            ))
        }
    }
}

/// A request: `GET` without a body, or `POST` with one.
pub struct Request<'a> {
    pub url: &'a str,
    pub headers: &'a [(String, String)],
    /// `Some` makes it a `POST`.
    pub body: Option<&'a [u8]>,
}

/// Send a request; the body of a 2xx answer is the result, anything else a failure.
pub fn send(req: &Request) -> Result<Vec<u8>, Failure> {
    check_url(req.url, if req.body.is_some() { "POST" } else { "GET" })?;
    let agent = agent();
    let mut url = req.url.to_string();
    let mut post = req.body;
    let mut headers: Vec<(String, String)> = req.headers.to_vec();
    // how often each URL was a redirect target, as urllib counts them
    let mut visited: HashMap<String, usize> = HashMap::new();
    loop {
        let result = match post {
            Some(body) => {
                let mut r = agent.post(&url);
                for (k, v) in &headers {
                    r = r.header(k, v);
                }
                r.send(body)
            }
            None => {
                let mut r = agent.get(&url);
                for (k, v) in &headers {
                    r = r.header(k, v);
                }
                r.call()
            }
        };
        let mut resp = result.map_err(|e| format!("<urlopen error {e}>"))?;
        let code = resp.status().as_u16();
        if (200..300).contains(&code) {
            let mut out = Vec::new();
            resp.body_mut()
                .as_reader()
                .take(MAX_BODY)
                .read_to_end(&mut out)
                .map_err(|e| format!("<urlopen error {e}>"))?;
            return Ok(out);
        }
        let reason = resp.status().canonical_reason().unwrap_or("").to_string();
        let follows = matches!(
            (post.is_some(), code),
            (false, 301 | 302 | 303 | 307 | 308) | (true, 301..=303)
        );
        let location = resp
            .headers()
            .get("location")
            .or_else(|| resp.headers().get("uri"))
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let Some(location) = location.filter(|_| follows) else {
            return Err(format!("HTTP Error {code}: {reason}"));
        };
        let next = join(&url, location.split('#').next().unwrap_or(""));
        if !(next.starts_with("http://") || next.starts_with("https://")) {
            return Err(format!(
                "HTTP Error {code}: {reason}: redirection to url '{next}' is not allowed"
            ));
        }
        if visited.get(&next).copied().unwrap_or(0) >= MAX_REPEATS
            || visited.len() >= MAX_REDIRECTIONS
        {
            return Err(format!(
                "HTTP Error {code}: The HTTP server returned a redirect error that would lead to an infinite loop."
            ));
        }
        *visited.entry(next.clone()).or_insert(0) += 1;
        url = next;
        if post.is_some() {
            // a followed POST becomes a GET without a body
            post = None;
            headers.retain(|(k, _)| {
                !k.eq_ignore_ascii_case("content-length") && !k.eq_ignore_ascii_case("content-type")
            });
        }
    }
}

/// `urljoin(base, reference)` for the references a server sends in `Location`.
fn join(base: &str, reference: &str) -> String {
    if reference.contains("://") {
        return reference.to_string();
    }
    let scheme_end = base.find("://").map_or(0, |i| i + 3);
    let authority_end = base[scheme_end..]
        .find(['/', '?'])
        .map_or(base.len(), |i| scheme_end + i);
    if let Some(rest) = reference.strip_prefix("//") {
        return format!("{}//{rest}", &base[..scheme_end - 2]);
    }
    if reference.starts_with('/') {
        return format!("{}{reference}", &base[..authority_end]);
    }
    let path_part = base.split('?').next().unwrap_or(base);
    let dir_end = path_part[authority_end.min(path_part.len())..]
        .rfind('/')
        .map_or(authority_end, |i| authority_end + i + 1);
    let dir = if dir_end == authority_end && !path_part[authority_end..].starts_with('/') {
        format!("{}/", &base[..authority_end])
    } else {
        path_part[..dir_end].to_string()
    };
    format!("{dir}{reference}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_that_cannot_be_routed_fail_before_any_request() {
        let r = Request {
            url: "ftp://x/y",
            headers: &[],
            body: None,
        };
        assert_eq!(send(&r).unwrap_err(), "unknown url type: 'ftp://x/y'");
    }

    #[test]
    fn a_request_line_that_is_not_ascii_fails_in_the_words_of_urllib() {
        assert_eq!(
            check_url("https://h/\u{fc}", "POST").unwrap_err(),
            "'ascii' codec can't encode character '\\xfc' in position 6: ordinal not in range(128)"
        );
        assert!(check_url("https://h/a?b=c", "GET").is_ok());
    }

    #[test]
    fn join_resolves_references() {
        assert_eq!(join("https://a/b/c?x=1", "https://z/y"), "https://z/y");
        assert_eq!(join("https://a/b/c?x=1", "/d"), "https://a/d");
        assert_eq!(join("https://a/b/c?x=1", "d"), "https://a/b/d");
        assert_eq!(join("https://a/b/c", "//h/p"), "https://h/p");
        assert_eq!(join("https://a", "d"), "https://a/d");
        assert_eq!(join("https://a?q", "/d"), "https://a/d");
    }
}
