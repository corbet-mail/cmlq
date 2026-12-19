# cmlq

<!-- ccid:security:begin (rendered by ccid render; do not edit by hand) -->
**Security and dependencies:** watched by Renovate (with OSV vulnerability alerts); an update is merged only when its tests pass. See the [security policy](SECURITY.md).
<!-- ccid:security:end -->

The mail queue family. Today it holds one program, the spool watchdog: the second line for the inbound spooler.

The inbound path puts every message into an R2 spool bucket before delivery (a Cloudflare Worker, with a cron that retries and cleans). The Worker alarms itself, but a dead Worker, cron or R2 binding cannot report its own death. The watchdog reads the bucket from outside, with a bucket-scoped read-only S3 credential, and alarms through ntfy when

- the Worker cron stopped (`state/retry-cleanup-cursor` is rewritten by the Worker cron, a 30 minute backstop that runs more often only while mail waits; alarm after 75 minutes),
- the oldest message under `spool/` is older than 20 minutes,
- `failed/` holds anything (needs a human).

A condition alarms on its first runs after it crosses its threshold and then once an hour. If the bucket cannot be read, the watchdog prints the error, exits 1 and (in the hourly slot) alarms that it cannot read the spool.

The program does one pass and exits; run it from a scheduler every 5 minutes (the repeat logic assumes a 5 minute period).

## The program

`cmlq-spool-watchdog` takes no arguments and reads the environment below. It does, in this order:

1. list `state/retry-cleanup-cursor`, `spool/` and `failed/` (three signed `GET /<bucket>?list-type=2&max-keys=1000&prefix=...` requests to `<account>.r2.cloudflarestorage.com`, SigV4 region `auto`, 20 s timeout; no paging, so a listing counts at most 1000 objects);
2. print `cursor_age=<n>s spool=<n> failed=<n>` on standard output;
3. for each problem that is due, `POST` its text to `ALERT_URL` (headers `Title`, `Priority: high`, `Tags: warning`) and print `alerted: <text>`.

Exit code 0 after a complete pass. Any failure (a variable missing, an HTTP status other than 2xx, an answer that is not a listing, a failed alarm) prints `watchdog error: <reason>` on standard error, tries one `watchdog cannot read the spool: <reason>` alarm in the hourly slot, and exits 1.

TLS trust comes from the system store (`SSL_CERT_FILE`, `SSL_CERT_DIR`), proxies from `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY`. Redirects are followed (a `GET` on 301, 302, 303, 307 and 308, a `POST` on 301 to 303 as a `GET`, at most 10 hops). A timestamp without a zone counts as UTC (R2 always sends `Z`). The `User-Agent` is `cmlq-spool-watchdog/<version>`.

Until 0.1.x the watchdog was a Python program (`urllib`); 0.2.0 is its Rust replacement with the same command line, environment, output lines, exit codes and requests. Only the wording of an error (the text after the colon of a connection, TLS or XML failure, the reason phrase of an HTTP status) and the `User-Agent` differ.

## Build, test and release

    cargo build --release
    cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test

A release is made by pushing a version tag `vX.Y.Z` (equal to the version in `Cargo.toml`, on `main`): the release workflow builds the binary once and publishes `cmlq-spool-watchdog-x86_64-linux-gnu` and `SHA256SUMS` as the assets of the Forgejo release. The deployer `nixmail` takes that release by version and checksum and never compiles. `scripts/release.sh --build` rehearses the build without publishing.

## Environment

| Variable | Meaning |
|---|---|
| `R2_ACCOUNT` | Cloudflare account id (host is `<account>.r2.cloudflarestorage.com`) |
| `R2_BUCKET` | name of the spool bucket |
| `R2_KEY_ID`, `R2_SECRET` | read-only S3 credential for that bucket |
| `ALERT_URL` | ntfy topic URL the alarm is POSTed to |

The thresholds (75 min, 20 min, 5 min period, 1 h repeat) are constants at the top of `src/lib.rs` (`CRON_MAX_AGE`, `SPOOL_MAX_AGE`, `RUN_EVERY`, `REPEAT`).

## License

LGPL-3.0-or-later. See `COPYING.LESSER` (the LGPL) and `COPYING` (the GPL it builds on).
