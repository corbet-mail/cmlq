# cmlq

<!-- ccid:security:begin (rendered by ccid render; do not edit by hand) -->
**Security and dependencies:** watched by Renovate (with OSV vulnerability alerts); an update is merged only when its tests pass. See the [security policy](SECURITY.md).
<!-- ccid:security:end -->

The mail queue family. Today it holds one program, the spool watchdog: the second line for the inbound spooler.

The inbound path puts every message into an R2 spool bucket before delivery (a Cloudflare Worker, with a cron that retries and cleans). The Worker alarms itself, but a dead Worker, cron or R2 binding cannot report its own death. The watchdog reads the bucket from outside, with a bucket-scoped read-only S3 credential, and alarms through ntfy when

- the Worker cron stopped (`state/retry-cleanup-cursor` is rewritten every 2 minutes; alarm after 10 minutes),
- the oldest message under `spool/` is older than 20 minutes,
- `failed/` holds anything (needs a human).

A condition alarms on its first runs after it crosses its threshold and then once an hour. If the bucket cannot be read, the watchdog prints the error, exits 1 and (in the hourly slot) alarms that it cannot read the spool.

Two programs with the same behaviour exist side by side:

| Program | Where | State |
|---|---|---|
| Python (stdlib only) | `spool-watchdog/watchdog.py`, shipped as `bin/cmlq-spool-watchdog` by `packages.<system>.cmlq` | **the one that runs in production** |
| Rust | `src/` (crate `cmlq`, binary `cmlq-spool-watchdog`) | a port, proven equivalent, **not deployed**: the Python version stays until the swap, which is a separate, approved step |

Either one does one pass and exits; run it from a scheduler every 5 minutes (the repeat logic assumes a 5 minute period).

## The Rust program

`cmlq-spool-watchdog` takes no arguments and reads the environment below. It does what `watchdog.py` does, in the same order:

1. list `state/retry-cleanup-cursor`, `spool/` and `failed/` (three signed `GET /<bucket>?list-type=2&max-keys=1000&prefix=...` requests to `<account>.r2.cloudflarestorage.com`, SigV4 region `auto`, 20 s timeout; no paging, so a listing counts at most 1000 objects);
2. print `cursor_age=<n>s spool=<n> failed=<n>` on standard output;
3. for each problem that is due, `POST` its text to `ALERT_URL` (headers `Title`, `Priority: high`, `Tags: warning`) and print `alerted: <text>`.

Exit code 0 after a complete pass. Any failure (a variable missing, an HTTP status other than 2xx, an answer that is not a listing, a failed alarm) prints `watchdog error: <reason>` on standard error, tries one `watchdog cannot read the spool: <reason>` alarm in the hourly slot, and exits 1.

Differences from the Python program, all in the wording of an error and nothing else: connection and TLS failures read `<urlopen error ...>` with the reason of the Rust TLS stack, and a listing that is not XML reads `not well-formed: ...`; the reason phrase of an HTTP status is the standard one for its code (not the text of the server's status line); the `User-Agent` is `cmlq-spool-watchdog/<version>`. Redirects are followed as `urllib` followed them (a `GET` on 301, 302, 303, 307 and 308, a `POST` on 301 to 303 as a `GET`, at most 10 hops). TLS trust comes from the system store (`SSL_CERT_FILE`, `SSL_CERT_DIR`), proxies from `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY`, as for the Python program. A timestamp without a zone counts as UTC.

### Build and test the Rust program

    cargo build --release
    cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test

### Equivalence with the Python program

    python3 equivalence/run.py            # add --slow for the 20 s timeout case; --bin to choose the binary

The harness runs `watchdog.py` and the Rust binary on the same inputs against a local fake of the bucket and the ntfy topic (TLS behind a CONNECT proxy, with a test CA given through `SSL_CERT_FILE`, a frozen clock injected with `LD_PRELOAD`, so neither program is changed for the test) and compares exit code, standard output, the class of standard error and every request received, byte for byte including the signature, which the fake also verifies on its own. It needs `python3`, `openssl` and `gcc`. It goes away with the Python program at the swap.

## Environment

| Variable | Meaning |
|---|---|
| `R2_ACCOUNT` | Cloudflare account id (host is `<account>.r2.cloudflarestorage.com`) |
| `R2_BUCKET` | name of the spool bucket |
| `R2_KEY_ID`, `R2_SECRET` | read-only S3 credential for that bucket |
| `ALERT_URL` | ntfy topic URL the alarm is POSTed to |

The thresholds (10 min, 20 min, 5 min period, 1 h repeat) are constants at the top of the file (`CRON_MAX_AGE`, `SPOOL_MAX_AGE`, `RUN_EVERY`, `REPEAT`).

## Build and test (Nix, the Python program)

    nix build .#cmlq       # the Python program, until the swap
    nix flake check        # runs the offline unit tests of the Python program

Deployed through the deployer `nixmail` (package `cmlq`).

## License

LGPL-3.0-or-later. See `COPYING.LESSER` (the LGPL) and `COPYING` (the GPL it builds on).
