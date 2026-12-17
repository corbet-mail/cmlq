// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright (C) 2026 Julian Corbet

//! `cmlq-spool-watchdog`: one pass of the mail spool watchdog, then exit. Settings come from
//! the environment (`R2_ACCOUNT`, `R2_BUCKET`, `R2_KEY_ID`, `R2_SECRET`, `ALERT_URL`).

use std::process::ExitCode;

fn main() -> ExitCode {
    let mut live = cmlq::live::Live::new();
    let code = cmlq::run(&mut live);
    ExitCode::from(code as u8)
}
