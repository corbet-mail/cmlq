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

The program is stdlib-only Python 3 (`spool-watchdog/watchdog.py`). It does one pass and exits; run it from a scheduler every 5 minutes (the repeat logic assumes a 5 minute period). It is shipped as `bin/cmlq-spool-watchdog` by `packages.<system>.cmlq`.

## Environment

| Variable | Meaning |
|---|---|
| `R2_ACCOUNT` | Cloudflare account id (host is `<account>.r2.cloudflarestorage.com`) |
| `R2_BUCKET` | name of the spool bucket |
| `R2_KEY_ID`, `R2_SECRET` | read-only S3 credential for that bucket |
| `ALERT_URL` | ntfy topic URL the alarm is POSTed to |

The thresholds (10 min, 20 min, 5 min period, 1 h repeat) are constants at the top of the file.

## Build and test

    nix build .#cmlq
    nix flake check        # runs the offline unit tests

Deployed through the deployer `nixmail` (package `cmlq`).

## License

LGPL-3.0-or-later. See `COPYING.LESSER` (the LGPL) and `COPYING` (the GPL it builds on).
