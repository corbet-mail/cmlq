#!/usr/bin/env python3
"""Second line for the inbound spooler: watches the inbound spool R2 bucket (named by R2_BUCKET) from outside the Worker.

The Worker alarms itself (backlog older than 15 min, parked mail), but a dead Worker, cron or R2 binding
cannot report its own death. This job reads the bucket from outside with a bucket-scoped, read-only S3
credential and alarms through ntfy when
  * the Worker cron stopped (state/retry-cleanup-cursor is rewritten every 2 minutes),
  * the oldest message in spool/ is older than 20 minutes,
  * failed/ holds anything (needs a human).
A condition alarms on its first runs and then once an hour. Env: R2_ACCOUNT, R2_BUCKET, R2_KEY_ID, R2_SECRET, ALERT_URL.
"""
import datetime, hashlib, hmac, os, sys, time, urllib.parse, urllib.request
import xml.etree.ElementTree as ET

CRON_MAX_AGE = 10 * 60
SPOOL_MAX_AGE = 20 * 60
RUN_EVERY = 5 * 60
REPEAT = 3600


def _sign(key, msg):
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def list_objects(prefix):
    account, key_id, secret = os.environ["R2_ACCOUNT"], os.environ["R2_KEY_ID"], os.environ["R2_SECRET"]
    bucket = os.environ["R2_BUCKET"]
    host = f"{account}.r2.cloudflarestorage.com"
    now = datetime.datetime.now(datetime.timezone.utc)
    amz, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    q = urllib.parse.urlencode(sorted({"list-type": "2", "prefix": prefix, "max-keys": "1000"}.items()), quote_via=urllib.parse.quote)
    empty = hashlib.sha256(b"").hexdigest()
    canon = f"GET\n/{bucket}\n{q}\nhost:{host}\nx-amz-content-sha256:{empty}\nx-amz-date:{amz}\n\nhost;x-amz-content-sha256;x-amz-date\n{empty}"
    scope = f"{day}/auto/s3/aws4_request"
    sts = f"AWS4-HMAC-SHA256\n{amz}\n{scope}\n{hashlib.sha256(canon.encode()).hexdigest()}"
    k = _sign(_sign(_sign(_sign(("AWS4" + secret).encode(), day), "auto"), "s3"), "aws4_request")
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    auth = f"AWS4-HMAC-SHA256 Credential={key_id}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}"
    req = urllib.request.Request(f"https://{host}/{bucket}?{q}", headers={"x-amz-date": amz, "x-amz-content-sha256": empty, "Authorization": auth})
    root = ET.fromstring(urllib.request.urlopen(req, timeout=20).read())
    ns = {"s": "http://s3.amazonaws.com/doc/2006-03-01/"}
    out = []
    for c in root.findall("s:Contents", ns):
        t = datetime.datetime.fromisoformat(c.find("s:LastModified", ns).text.replace("Z", "+00:00")).timestamp()
        out.append((c.find("s:Key", ns).text, t))
    return out


def alert(text):
    req = urllib.request.Request(os.environ["ALERT_URL"], data=text.encode(), headers={"Title": "Mail spool watchdog", "Priority": "high", "Tags": "warning"})
    urllib.request.urlopen(req, timeout=20).read()


def main():
    now = time.time()
    problems = []  # (text, age_over_threshold_seconds)
    cursor = dict(list_objects("state/retry-cleanup-cursor"))
    age = now - cursor.get("state/retry-cleanup-cursor", 0)
    if age > CRON_MAX_AGE:
        problems.append((f"Worker cron has not run for {int(age // 60)} min (state/retry-cleanup-cursor)", age - CRON_MAX_AGE))
    spool = list_objects("spool/")
    if spool:
        oldest = now - min(t for _, t in spool)
        if oldest > SPOOL_MAX_AGE:
            problems.append((f"{len(spool)} message(s) in spool/, oldest {int(oldest // 60)} min", oldest - SPOOL_MAX_AGE))
    failed = list_objects("failed/")
    if failed:
        problems.append((f"{len(failed)} message(s) parked in failed/ (needs a human)", 0))
    print(f"cursor_age={int(age)}s spool={len(spool)} failed={len(failed)}", flush=True)
    for text, over in problems:
        # first runs after the threshold, then once an hour
        if over < RUN_EVERY or int(now) // RUN_EVERY % (REPEAT // RUN_EVERY) == 0:
            alert(text)
            print("alerted:", text, flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # a watchdog that cannot read the bucket is itself the alarm
        print("watchdog error:", e, file=sys.stderr, flush=True)
        try:
            if int(time.time()) // RUN_EVERY % (REPEAT // RUN_EVERY) == 0:
                alert(f"watchdog cannot read the spool: {e}")
        except Exception:
            pass
        sys.exit(1)
