// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright (C) 2026 Julian Corbet

//! The mail spool watchdog: the second line for the inbound spooler.
//!
//! The Worker alarms itself, but a dead Worker, cron or R2 binding cannot report its own
//! death. One pass reads the spool bucket from outside with a bucket-scoped read-only S3
//! credential and alarms through ntfy when
//!   * the Worker cron stopped (`state/retry-cleanup-cursor` is rewritten by the Worker's cron, a
//!     30 minute backstop that runs more often only while mail waits; alarm after 75 minutes),
//!   * the oldest message in `spool/` is older than 20 minutes,
//!   * `failed/` holds anything (needs a human).
//!
//! A condition alarms on its first runs and then once an hour. It replaced the Python program
//! this family ran before (0.1.x) with the same command line, environment, output lines, exit
//! codes and requests; [`Backend`] is the seam that keeps the decision logic testable
//! without a network.

pub mod http;
pub mod live;
pub mod s3;

/// The Worker cron counts as stopped after this many seconds without a cursor rewrite: 75
/// minutes, 2.5 periods of its 30 minute backstop schedule.
pub const CRON_MAX_AGE: f64 = 75.0 * 60.0;
/// A message older than this many seconds in `spool/` is stuck.
pub const SPOOL_MAX_AGE: f64 = 20.0 * 60.0;
/// The scheduler runs the watchdog this often (the repeat logic assumes it).
pub const RUN_EVERY: i64 = 5 * 60;
/// A standing condition alarms again after this many seconds.
pub const REPEAT: i64 = 3600;

/// The object that the Worker cron rewrites on every run (every 30 minutes as a backstop, more often while mail waits).
pub const CURSOR_KEY: &str = "state/retry-cleanup-cursor";

/// The failure text of an operation, in the wording the former Python program printed where the
/// cause is the same (`'R2_BUCKET'`, `HTTP Error 403: Forbidden`).
pub type Failure = String;

/// Everything the decision logic touches outside itself.
pub trait Backend {
    /// Seconds since the Unix epoch.
    fn now(&self) -> f64;
    /// The objects under `prefix` with their modification time (Unix seconds).
    fn list_objects(&self, prefix: &str) -> Result<Vec<(String, f64)>, Failure>;
    /// Post one alarm text.
    fn alert(&self, text: &str) -> Result<(), Failure>;
    fn stdout(&mut self, line: &str);
    fn stderr(&mut self, line: &str);
}

/// Whether this run falls into the hourly repeat slot (one run in `REPEAT / RUN_EVERY`).
fn hourly_slot(now: f64) -> bool {
    (now as i64) / RUN_EVERY % (REPEAT / RUN_EVERY) == 0
}

/// Whole minutes in `seconds`, rounded down.
fn minutes(seconds: f64) -> i64 {
    (seconds / 60.0).floor() as i64
}

/// One pass: read the three prefixes, print the status line, alarm for each problem that is
/// due.
pub fn run_main(b: &mut dyn Backend) -> Result<(), Failure> {
    let now = b.now();
    // (text, seconds over the threshold)
    let mut problems: Vec<(String, f64)> = Vec::new();
    let cursor = b.list_objects(CURSOR_KEY)?;
    // A dict of the listing: the last entry of a key wins; a missing cursor counts as epoch 0.
    let cursor_time = cursor
        .iter()
        .rev()
        .find(|(k, _)| k == CURSOR_KEY)
        .map_or(0.0, |(_, t)| *t);
    let age = now - cursor_time;
    if age > CRON_MAX_AGE {
        problems.push((
            format!(
                "Worker cron has not run for {} min (state/retry-cleanup-cursor)",
                minutes(age)
            ),
            age - CRON_MAX_AGE,
        ));
    }
    let spool = b.list_objects("spool/")?;
    if let Some(oldest_time) = spool.iter().map(|(_, t)| *t).reduce(f64::min) {
        let oldest = now - oldest_time;
        if oldest > SPOOL_MAX_AGE {
            problems.push((
                format!(
                    "{} message(s) in spool/, oldest {} min",
                    spool.len(),
                    minutes(oldest)
                ),
                oldest - SPOOL_MAX_AGE,
            ));
        }
    }
    let failed = b.list_objects("failed/")?;
    if !failed.is_empty() {
        problems.push((
            format!(
                "{} message(s) parked in failed/ (needs a human)",
                failed.len()
            ),
            0.0,
        ));
    }
    b.stdout(&format!(
        "cursor_age={}s spool={} failed={}",
        age as i64,
        spool.len(),
        failed.len()
    ));
    for (text, over) in problems {
        // first runs after the threshold, then once an hour
        if over < RUN_EVERY as f64 || hourly_slot(now) {
            b.alert(&text)?;
            b.stdout(&format!("alerted: {text}"));
        }
    }
    Ok(())
}

/// The whole program: returns the exit code. A watchdog that cannot read the bucket is itself
/// the alarm: it prints the error, alarms in the hourly slot and exits 1.
pub fn run(b: &mut dyn Backend) -> i32 {
    match run_main(b) {
        Ok(()) => 0,
        Err(e) => {
            b.stderr(&format!("watchdog error: {e}"));
            if hourly_slot(b.now()) {
                // the alarm may fail as well; nothing more can be done then
                let _ = b.alert(&format!("watchdog cannot read the spool: {e}"));
            }
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    const NOW: f64 = 1_000_000.0;
    type Objects = HashMap<&'static str, Vec<(&'static str, f64)>>;

    /// A fake bucket and clock; records the alarms and the printed lines.
    struct Fake {
        now: f64,
        objects: Objects,
        read_error: Option<&'static str>,
        alert_error: Option<&'static str>,
        sent: RefCell<Vec<String>>,
        out: Vec<String>,
        err: Vec<String>,
    }

    impl Fake {
        fn new(objects: Objects, now: f64) -> Self {
            Fake {
                now,
                objects,
                read_error: None,
                alert_error: None,
                sent: RefCell::new(vec![]),
                out: vec![],
                err: vec![],
            }
        }
    }

    impl Backend for Fake {
        fn now(&self) -> f64 {
            self.now
        }
        fn list_objects(&self, prefix: &str) -> Result<Vec<(String, f64)>, Failure> {
            if let Some(e) = self.read_error {
                return Err(e.to_string());
            }
            Ok(self
                .objects
                .get(prefix)
                .map(|v| v.iter().map(|(k, t)| (k.to_string(), *t)).collect())
                .unwrap_or_default())
        }
        fn alert(&self, text: &str) -> Result<(), Failure> {
            self.sent.borrow_mut().push(text.to_string());
            match self.alert_error {
                Some(e) => Err(e.to_string()),
                None => Ok(()),
            }
        }
        fn stdout(&mut self, line: &str) {
            self.out.push(line.to_string());
        }
        fn stderr(&mut self, line: &str) {
            self.err.push(line.to_string());
        }
    }

    fn run_with(objects: Objects, now: f64) -> Vec<String> {
        let mut f = Fake::new(objects, now);
        run_main(&mut f).unwrap();
        f.sent.into_inner()
    }

    fn cursor_at(t: f64) -> Objects {
        HashMap::from([(CURSOR_KEY, vec![(CURSOR_KEY, t)])])
    }

    #[test]
    fn healthy_is_silent() {
        assert!(run_with(cursor_at(NOW - 60.0), NOW).is_empty());
    }

    #[test]
    fn healthy_prints_the_status_line() {
        let mut f = Fake::new(cursor_at(NOW - 60.0), NOW);
        run_main(&mut f).unwrap();
        assert_eq!(f.out, ["cursor_age=60s spool=0 failed=0"]);
    }

    #[test]
    fn missing_cursor_alarms() {
        // age is `now - 0`, far over the limit; "over" is huge so only the hourly slot alerts
        let slot = 3600 / 300;
        let now = (300 * slot * 5) as f64; // int(now) / 300 % 12 == 0
        let sent = run_with(HashMap::new(), now);
        assert_eq!(sent.len(), 1);
        assert!(sent[0].contains("Worker cron has not run"));
    }

    #[test]
    fn a_cursor_inside_the_backstop_period_is_silent() {
        // 74 minutes: the 30 minute cron may have missed one run and still be alive
        assert!(run_with(cursor_at(NOW - 74.0 * 60.0), NOW).is_empty());
        assert!(run_with(cursor_at(NOW - 29.0 * 60.0), NOW).is_empty());
    }

    #[test]
    fn a_cursor_past_75_minutes_alarms_on_the_first_run() {
        let sent = run_with(cursor_at(NOW - 76.0 * 60.0), NOW);
        assert_eq!(sent.len(), 1);
        assert!(sent[0].contains("Worker cron has not run for 76 min"));
    }

    #[test]
    fn old_spool_alarms_on_first_run_after_threshold() {
        let mut o = cursor_at(NOW - 60.0);
        o.insert(
            "spool/",
            vec![("spool/a", NOW - 21.0 * 60.0), ("spool/b", NOW - 5.0)],
        );
        let sent = run_with(o, NOW);
        assert_eq!(sent.len(), 1);
        assert!(sent[0].contains("2 message(s) in spool/, oldest 21 min"));
    }

    #[test]
    fn young_spool_is_silent() {
        let mut o = cursor_at(NOW - 60.0);
        o.insert("spool/", vec![("spool/a", NOW - 19.0 * 60.0)]);
        assert!(run_with(o, NOW).is_empty());
    }

    #[test]
    fn failed_always_over_zero_alarms() {
        let mut o = cursor_at(NOW - 60.0);
        o.insert("failed/", vec![("failed/x", NOW - 1.0)]);
        let sent = run_with(o, NOW);
        assert_eq!(sent.len(), 1);
        assert!(sent[0].contains("parked in failed/"));
    }

    #[test]
    fn long_standing_condition_repeats_only_hourly() {
        let at = |now: f64| {
            let mut o = cursor_at(now - 60.0);
            o.insert("spool/", vec![("spool/a", now - 3.0 * 3600.0)]);
            run_with(o, now)
        };
        let off_slot = (300 * 7 + 1) as f64; // slot 7 of 12
        assert!(at(off_slot).is_empty());
        let on_slot = (300 * 12 * 3) as f64;
        assert_eq!(at(on_slot).len(), 1);
    }

    #[test]
    fn alerts_are_printed_after_the_status_line() {
        let mut o = cursor_at(NOW - 60.0);
        o.insert("failed/", vec![("failed/x", NOW - 1.0)]);
        let mut f = Fake::new(o, NOW);
        run_main(&mut f).unwrap();
        assert_eq!(
            f.out,
            [
                "cursor_age=60s spool=0 failed=1",
                "alerted: 1 message(s) parked in failed/ (needs a human)"
            ]
        );
    }

    #[test]
    fn the_last_cursor_entry_wins_and_other_keys_are_ignored() {
        let o = HashMap::from([(
            CURSOR_KEY,
            vec![
                (CURSOR_KEY, NOW - 5000.0),
                ("state/retry-cleanup-cursor2", NOW),
                (CURSOR_KEY, NOW - 30.0),
            ],
        )]);
        let mut f = Fake::new(o, NOW);
        run_main(&mut f).unwrap();
        assert_eq!(f.out, ["cursor_age=30s spool=0 failed=0"]);
    }

    #[test]
    fn a_failed_read_exits_one_and_alarms_only_in_the_hourly_slot() {
        let mut off = Fake::new(HashMap::new(), (300 * 7 + 1) as f64);
        off.read_error = Some("HTTP Error 403: Forbidden");
        assert_eq!(run(&mut off), 1);
        assert_eq!(off.err, ["watchdog error: HTTP Error 403: Forbidden"]);
        assert!(off.out.is_empty());
        assert!(off.sent.borrow().is_empty());

        let mut on = Fake::new(HashMap::new(), (300 * 12 * 3) as f64);
        on.read_error = Some("'R2_BUCKET'");
        assert_eq!(run(&mut on), 1);
        assert_eq!(
            *on.sent.borrow(),
            ["watchdog cannot read the spool: 'R2_BUCKET'"]
        );
    }

    #[test]
    fn a_failing_alarm_ends_the_pass_with_exit_one() {
        let mut o = cursor_at(NOW - 60.0);
        o.insert("failed/", vec![("failed/x", NOW - 1.0)]);
        let mut f = Fake::new(o, NOW);
        f.alert_error = Some("HTTP Error 500: Internal Server Error");
        assert_eq!(run(&mut f), 1);
        // the status line stood, the failed alarm is not reported as sent
        assert_eq!(f.out, ["cursor_age=60s spool=0 failed=1"]);
        assert_eq!(
            f.err,
            ["watchdog error: HTTP Error 500: Internal Server Error"]
        );
        // off the hourly slot (now = 1_000_000: 3333 % 12 = 9) no second alarm is tried
        assert_eq!(f.sent.borrow().len(), 1);
    }

    #[test]
    fn a_clean_run_exits_zero() {
        let mut f = Fake::new(cursor_at(NOW - 60.0), NOW);
        assert_eq!(run(&mut f), 0);
        assert!(f.err.is_empty());
    }
}
