// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright (C) 2026 Julian Corbet

//! The read-only S3 side: the signed `ListObjectsV2` request (AWS Signature Version 4 for
//! Cloudflare R2: region `auto`, service `s3`) and the reading of its answer.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::Failure;

/// What a listing request needs to know.
pub struct Creds<'a> {
    pub account: &'a str,
    pub bucket: &'a str,
    pub key_id: &'a str,
    pub secret: &'a str,
}

/// A request ready to send.
#[derive(Debug, PartialEq, Eq)]
pub struct Signed {
    pub url: String,
    pub headers: Vec<(String, String)>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn hmac(key: &[u8], msg: &str) -> Vec<u8> {
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes a key of any length");
    m.update(msg.as_bytes());
    m.finalize().into_bytes().to_vec()
}

/// Percent-encoding with nothing safe but the unreserved characters (`quote(s, safe="")`).
pub fn quote(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Days since 1970-01-01 of a civil date (proleptic Gregorian).
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The civil date of a day count since 1970-01-01.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// `(YYYYMMDDTHHMMSSZ, YYYYMMDD)` of a Unix time.
fn amz_dates(unix: i64) -> (String, String) {
    let (y, mo, d) = civil_from_days(unix.div_euclid(86_400));
    let s = unix.rem_euclid(86_400);
    let day = format!("{y:04}{mo:02}{d:02}");
    (
        format!("{day}T{:02}{:02}{:02}Z", s / 3600, s / 60 % 60, s % 60),
        day,
    )
}

/// The signed `GET /<bucket>?list-type=2&max-keys=1000&prefix=<prefix>` request at `unix`
/// (whole seconds).
pub fn sign_list(c: &Creds, prefix: &str, unix: i64) -> Signed {
    let host = format!("{}.r2.cloudflarestorage.com", c.account);
    let (amz, day) = amz_dates(unix);
    let q = format!("list-type=2&max-keys=1000&prefix={}", quote(prefix));
    let empty = sha256_hex(b"");
    let canon = format!(
        "GET\n/{}\n{q}\nhost:{host}\nx-amz-content-sha256:{empty}\nx-amz-date:{amz}\n\nhost;x-amz-content-sha256;x-amz-date\n{empty}",
        c.bucket
    );
    let scope = format!("{day}/auto/s3/aws4_request");
    let sts = format!(
        "AWS4-HMAC-SHA256\n{amz}\n{scope}\n{}",
        sha256_hex(canon.as_bytes())
    );
    let k = hmac(
        &hmac(
            &hmac(&hmac(format!("AWS4{}", c.secret).as_bytes(), &day), "auto"),
            "s3",
        ),
        "aws4_request",
    );
    let sig = hex(&hmac(&k, &sts));
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}",
        c.key_id
    );
    Signed {
        url: format!("https://{host}/{}?{q}", c.bucket),
        headers: vec![
            ("x-amz-date".into(), amz),
            ("x-amz-content-sha256".into(), empty),
            ("Authorization".into(), auth),
        ],
    }
}

/// The Unix time of an ISO 8601 timestamp as the S3 listing writes it (`2026-01-01T00:00:00.000Z`;
/// also an explicit `+HH:MM` offset, or none, which counts as UTC).
pub fn parse_time(text: &str) -> Result<f64, Failure> {
    let bad = || format!("Invalid isoformat string: '{text}'");
    let t = text.replace('Z', "+00:00");
    let b = t.as_bytes();
    let num = |from: usize, len: usize| -> Option<i64> {
        let s = t.get(from..from + len)?;
        if s.bytes().all(|c| c.is_ascii_digit()) {
            s.parse().ok()
        } else {
            None
        }
    };
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return Err(bad());
    }
    let (y, mo, d) = (
        num(0, 4).ok_or_else(bad)?,
        num(5, 2).ok_or_else(bad)?,
        num(8, 2).ok_or_else(bad)?,
    );
    if !(1..=12).contains(&mo) || d < 1 || d > days_in_month(y, mo) || y < 1 {
        return Err(bad());
    }
    let (mut hh, mut mi, mut ss, mut micros) = (0, 0, 0, 0);
    let mut offset = 0;
    let mut i = 10;
    if i < b.len() {
        if b[i] != b'T' && b[i] != b' ' {
            return Err(bad());
        }
        i += 1;
        hh = num(i, 2).ok_or_else(bad)?;
        i += 2;
        if i < b.len() && b[i] == b':' {
            mi = num(i + 1, 2).ok_or_else(bad)?;
            i += 3;
            if i < b.len() && b[i] == b':' {
                ss = num(i + 1, 2).ok_or_else(bad)?;
                i += 3;
                if i < b.len() && (b[i] == b'.' || b[i] == b',') {
                    let start = i + 1;
                    let mut end = start;
                    while end < b.len() && b[end].is_ascii_digit() {
                        end += 1;
                    }
                    if end == start {
                        return Err(bad());
                    }
                    let mut digits: String = t[start..end].chars().take(6).collect();
                    while digits.len() < 6 {
                        digits.push('0');
                    }
                    micros = digits.parse().map_err(|_| bad())?;
                    i = end;
                }
            }
        }
        if hh > 23 || mi > 59 || ss > 59 {
            return Err(bad());
        }
        if i < b.len() {
            let sign = match b[i] {
                b'+' => 1,
                b'-' => -1,
                _ => return Err(bad()),
            };
            let oh = num(i + 1, 2).ok_or_else(bad)?;
            if b.get(i + 3) != Some(&b':') {
                return Err(bad());
            }
            let om = num(i + 4, 2).ok_or_else(bad)?;
            if oh > 23 || om > 59 || i + 6 != b.len() {
                return Err(bad());
            }
            offset = sign * (oh * 3600 + om * 60);
        }
    }
    let secs = days_from_civil(y, mo, d) * 86_400 + hh * 3600 + mi * 60 + ss - offset;
    Ok((secs * 1_000_000 + micros) as f64 / 1e6)
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        _ => 28,
    }
}

/// The first child element of `n` named `name` in the S3 namespace.
fn child<'a, 'i>(n: roxmltree::Node<'a, 'i>, name: &str) -> Option<roxmltree::Node<'a, 'i>> {
    n.children().find(|c| {
        c.is_element() && c.tag_name().name() == name && c.tag_name().namespace() == Some(S3_NS)
    })
}

const S3_NS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";

/// The `(key, modification time)` pairs of a `ListObjectsV2` answer (its `Contents` entries).
pub fn parse_listing(xml: &[u8]) -> Result<Vec<(String, f64)>, Failure> {
    let text = std::str::from_utf8(xml).map_err(|e| format!("not well-formed: {e}"))?;
    let doc = roxmltree::Document::parse(text).map_err(|e| format!("not well-formed: {e}"))?;
    let mut out = Vec::new();
    for c in doc.root_element().children().filter(|c| {
        c.is_element()
            && c.tag_name().name() == "Contents"
            && c.tag_name().namespace() == Some(S3_NS)
    }) {
        let none = || "'NoneType' object has no attribute 'text'".to_string();
        let modified = child(c, "LastModified").ok_or_else(none)?;
        let modified = modified
            .text()
            .ok_or_else(|| "'NoneType' object has no attribute 'replace'".to_string())?;
        let t = parse_time(modified)?;
        let key = child(c, "Key").ok_or_else(none)?.text().unwrap_or("");
        out.push((key.to_string(), t));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTING: &[u8] = br#"<?xml version="1.0"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Contents><Key>spool/a</Key><LastModified>2026-01-01T00:00:00.000Z</LastModified></Contents>
  <Contents><Key>spool/b</Key><LastModified>2026-01-01T00:10:00.000Z</LastModified></Contents>
</ListBucketResult>"#;

    fn creds() -> Creds<'static> {
        Creds {
            account: "acct",
            bucket: "example-spool",
            key_id: "kid",
            secret: "sec",
        }
    }

    #[test]
    fn listing_is_parsed_in_order() {
        let out = parse_listing(LISTING).unwrap();
        assert_eq!(
            out.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
            ["spool/a", "spool/b"]
        );
        assert_eq!(out[1].1 - out[0].1, 600.0);
        assert_eq!(out[0].1, 1_767_225_600.0);
    }

    #[test]
    fn listing_without_the_namespace_is_empty() {
        let out = parse_listing(
            b"<ListBucketResult><Contents><Key>x</Key></Contents></ListBucketResult>",
        );
        assert_eq!(out.unwrap(), vec![]);
    }

    #[test]
    fn listing_that_is_not_xml_fails() {
        assert!(parse_listing(b"<html").is_err());
    }

    #[test]
    fn contents_without_a_time_fails() {
        let xml = br#"<L xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Contents><Key>k</Key></Contents></L>"#;
        assert_eq!(
            parse_listing(xml).unwrap_err(),
            "'NoneType' object has no attribute 'text'"
        );
    }

    #[test]
    fn signed_request_has_the_listing_shape() {
        let s = sign_list(&creds(), "spool/", 1_800_000_000);
        assert_eq!(
            s.url,
            "https://acct.r2.cloudflarestorage.com/example-spool?list-type=2&max-keys=1000&prefix=spool%2F"
        );
        assert_eq!(
            s.headers[0],
            ("x-amz-date".into(), "20270115T080000Z".into())
        );
        assert_eq!(
            s.headers[1],
            (
                "x-amz-content-sha256".into(),
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into()
            )
        );
        let auth = &s.headers[2].1;
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=kid/20270115/auto/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="));
    }

    /// The signature the former Python program computed for the same inputs and clock
    /// (python3: freeze `datetime.datetime.now` at 1_800_000_000, call `list_objects("spool/")`).
    #[test]
    fn signature_equals_the_known_answer() {
        let s = sign_list(&creds(), "spool/", 1_800_000_000);
        assert_eq!(s.headers[2].1, KNOWN_AUTH);
    }

    const KNOWN_AUTH: &str = "AWS4-HMAC-SHA256 Credential=kid/20270115/auto/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=d1a553469d9a9bf68394b298c87d1311bfada7a70ab813713c5e2c3381bb3e9a";

    #[test]
    fn quote_keeps_only_unreserved() {
        assert_eq!(quote("a/b c~d.e-f_g"), "a%2Fb%20c~d.e-f_g");
        assert_eq!(quote("ä"), "%C3%A4");
    }

    #[test]
    fn times() {
        assert_eq!(parse_time("1970-01-01T00:00:00Z").unwrap(), 0.0);
        assert_eq!(parse_time("1970-01-01T01:00:00+01:00").unwrap(), 0.0);
        assert_eq!(parse_time("1970-01-01T00:00:00.5Z").unwrap(), 0.5);
        assert_eq!(parse_time("1970-01-02").unwrap(), 86_400.0);
        assert_eq!(parse_time("2024-02-29T12:00:00Z").unwrap(), 1_709_208_000.0);
        assert!(parse_time("2023-02-29T12:00:00Z").is_err());
        assert!(parse_time("yesterday").is_err());
    }

    #[test]
    fn dates_roundtrip() {
        for unix in [0, 86_399, 951_782_400, 1_800_000_000, 4_102_444_800] {
            let (_, day) = amz_dates(unix);
            let (y, m, d) = (
                day[0..4].parse().unwrap(),
                day[4..6].parse().unwrap(),
                day[6..8].parse().unwrap(),
            );
            assert_eq!(days_from_civil(y, m, d) * 86_400, unix - unix % 86_400);
        }
    }
}
