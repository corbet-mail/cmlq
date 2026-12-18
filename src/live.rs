// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright (C) 2026 Julian Corbet

//! The real backend: the environment, the clock, the R2 bucket and the ntfy topic.

use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::http::{self, Request};
use crate::s3::{self, Creds};
use crate::{Backend, Failure};

pub struct Live;

impl Live {
    pub fn new() -> Self {
        Live
    }
}

impl Default for Live {
    fn default() -> Self {
        Self::new()
    }
}

/// A variable that must be set (an empty value counts as set); the failure is the variable's
/// name in quotes, the text a missing key had in the former Python program.
fn var(name: &str) -> Result<String, Failure> {
    std::env::var(name).map_err(|_| format!("'{name}'"))
}

fn unix_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

impl Backend for Live {
    fn now(&self) -> f64 {
        unix_now()
    }

    fn list_objects(&self, prefix: &str) -> Result<Vec<(String, f64)>, Failure> {
        let account = var("R2_ACCOUNT")?;
        let key_id = var("R2_KEY_ID")?;
        let secret = var("R2_SECRET")?;
        let bucket = var("R2_BUCKET")?;
        let signed = s3::sign_list(
            &Creds {
                account: &account,
                bucket: &bucket,
                key_id: &key_id,
                secret: &secret,
            },
            prefix,
            unix_now().floor() as i64,
        );
        let body = http::send(&Request {
            url: &signed.url,
            headers: &signed.headers,
            body: None,
        })?;
        s3::parse_listing(&body)
    }

    fn alert(&self, text: &str) -> Result<(), Failure> {
        let url = var("ALERT_URL")?;
        let headers = [
            ("Title".to_string(), "Mail spool watchdog".to_string()),
            ("Priority".to_string(), "high".to_string()),
            ("Tags".to_string(), "warning".to_string()),
            (
                "Content-Type".to_string(),
                "application/x-www-form-urlencoded".to_string(),
            ),
        ];
        http::send(&Request {
            url: &url,
            headers: &headers,
            body: Some(text.as_bytes()),
        })
        .map(|_| ())
    }

    fn stdout(&mut self, line: &str) {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    }

    fn stderr(&mut self, line: &str) {
        let mut err = std::io::stderr().lock();
        let _ = writeln!(err, "{line}");
        let _ = err.flush();
    }
}
