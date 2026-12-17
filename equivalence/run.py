#!/usr/bin/env python3
"""Equivalence harness: runs spool-watchdog/watchdog.py and the Rust program on the same inputs.

Each case fixes the environment, the wall clock (a frozen clock, see faketime.c) and what a local fake
endpoint answers. The fake endpoint plays the R2 bucket and the ntfy topic over TLS behind a CONNECT
proxy (HTTPS_PROXY), so both programs run unmodified: the real URLs, the real TLS verification (the
test CA is given through SSL_CERT_FILE), no seam in either program. For every case the harness compares

  * the exit code,
  * stdout, exactly,
  * stderr: exactly where the text is deterministic ('R2_BUCKET', HTTP Error 403: Forbidden), otherwise
    the class (empty / `watchdog error: ...`),
  * the requests the endpoint received: proxy target, method, path, query, body and the headers that
    carry meaning (x-amz-*, Authorization, Host, Title, Priority, Tags, Content-Type, Content-Length).
    The signature is also recomputed by the endpoint on its own and must verify.

The Python program is the reference: a case also states what it expects of it, so that two programs failing
the same way cannot pass for equal.

Temporary: it exists while both programs do and goes with the Python program at the swap.

Usage: run.py [--bin PATH] [--slow] [--json FILE] [CASE...]
"""
import argparse
import datetime
import hashlib
import hmac
import json
import os
import socket
import ssl
import subprocess
import sys
import threading
import urllib.parse
from xml.sax.saxutils import escape as xml_escape
from dataclasses import dataclass, field
from http import HTTPStatus
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
WORK = ROOT / "target" / "equivalence"
PYTHON_PROGRAM = ROOT / "spool-watchdog" / "watchdog.py"
CURSOR = "state/retry-cleanup-cursor"

ON_SLOT = 1_800_000_000.0  # int(now) // 300 % 12 == 0: the hourly slot
OFF_SLOT = ON_SLOT + 7 * 300 + 1  # slot 7 of 12
assert int(ON_SLOT) // 300 % 12 == 0 and int(OFF_SLOT) // 300 % 12 != 0

ENV = {
    "R2_ACCOUNT": "acct",
    "R2_BUCKET": "example-spool",
    "R2_KEY_ID": "kid",
    "R2_SECRET": "sec",
    "ALERT_URL": "https://alerts.invalid/topic",
}


# ---------------------------------------------------------------- the fake endpoint

def iso(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def listing_xml(objects, ns="http://s3.amazonaws.com/doc/2006-03-01/"):
    items = "".join(
        f"<Contents><Key>{xml_escape(k)}</Key><LastModified>{iso(t)}</LastModified>"
        f"<Size>1</Size></Contents>"
        for k, t in objects
    )
    xmlns = f' xmlns="{ns}"' if ns else ""
    return f'<?xml version="1.0" encoding="UTF-8"?><ListBucketResult{xmlns}><Name>b</Name>{items}</ListBucketResult>'.encode()


def verify_sigv4(req, secret, key_id):
    """Recompute the signature from what arrived; independent of both programs."""
    h = req["headers"]
    auth = h.get("authorization", "")
    try:
        cred = auth.split("Credential=")[1].split(",")[0]
        given = auth.split("Signature=")[1]
        signed = auth.split("SignedHeaders=")[1].split(",")[0]
    except IndexError:
        return False
    kid, day, region, service, term = cred.split("/")
    if kid != key_id or region != "auto" or service != "s3" or term != "aws4_request":
        return False
    amz = h.get("x-amz-date", "")
    if not amz.startswith(day):
        return False
    names = signed.split(";")
    hdrs = "".join(f"{n}:{h.get(n, '')}\n" for n in names)
    canon = f"GET\n{req['path']}\n{req['query']}\n{hdrs}\n{signed}\n{h.get('x-amz-content-sha256', '')}"
    sts = f"AWS4-HMAC-SHA256\n{amz}\n{day}/{region}/{service}/{term}\n{hashlib.sha256(canon.encode()).hexdigest()}"
    k = ("AWS4" + secret).encode()
    for part in (day, region, service, term):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    return hmac.new(k, sts.encode(), hashlib.sha256).hexdigest() == given


@dataclass
class Case:
    name: str
    now: float = OFF_SLOT
    env: dict = field(default_factory=lambda: dict(ENV))
    bucket: dict = field(default_factory=dict)  # prefix -> [(key, t)]; cursor entry via cursor_age
    cursor_age: float | None = 60.0  # None: no cursor object
    s3: dict = field(default_factory=dict)  # prefix -> (status, body[, headers]) override
    alert: object = (200, b"")  # (status, body[, headers]) or a callable (req, n) -> response
    expect_rc: int = 0
    expect_alerts: int | None = None  # POSTs that reached the alert endpoint (answered or not)
    exact_err: bool = True  # compare stderr text exactly
    slow: bool = False
    note: str = ""


class Endpoint:
    """CONNECT proxy + TLS server + scripted S3 and ntfy answers."""

    def __init__(self, ca_cert, leaf_cert, leaf_key):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(leaf_cert, leaf_key)
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self.case = None
        self.log = []
        self.alert_posts = 0
        self.lock = threading.Lock()
        threading.Thread(target=self._accept, daemon=True).start()

    def reset(self, case):
        with self.lock:
            self.case = case
            self.log = []
            self.alert_posts = 0

    def _accept(self):
        while True:
            conn, _ = self.sock.accept()
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    @staticmethod
    def _read_head(f):
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = f.recv(65536)
            if not chunk:
                return None, b""
            head += chunk
        head, _, rest = head.partition(b"\r\n\r\n")
        return head.decode("latin-1"), rest

    def _serve(self, conn):
        try:
            conn.settimeout(60)
            head, rest = self._read_head(conn)
            if head is None:
                return
            line = head.split("\r\n")[0]
            method, target, _ = line.split(" ", 2)
            if method == "CONNECT":
                host, _, port = target.rpartition(":")
                if host == "closed.invalid":
                    conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    self._record({"via": "https", "target": target, "method": "CONNECT", "refused": True})
                    return
                conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                if port == "80":
                    self._http(conn, "http", target)
                else:
                    self._http(self.ctx.wrap_socket(conn, server_side=True), "https", target)
            else:
                # plain proxied request (absolute URI): serve it from the head already read
                self._http(conn, "http", None, first=(head, rest))
        except (OSError, ssl.SSLError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _record(self, req):
        with self.lock:
            self.log.append(req)

    def _http(self, f, via, target, first=None):
        head, rest = first if first else self._read_head(f)
        if head is None:
            return
        lines = head.split("\r\n")
        method, path_q, _ = lines[0].split(" ", 2)
        headers = {}
        for ln in lines[1:]:
            k, _, v = ln.partition(":")
            headers[k.strip().lower()] = v.strip()
        if target is None:
            u = urllib.parse.urlsplit(path_q)
            target = f"{u.hostname}:{u.port or 80}"
            path_q = u.path + (("?" + u.query) if u.query else "")
        n = int(headers.get("content-length", "0"))
        body = rest
        while len(body) < n:
            chunk = f.recv(65536)
            if not chunk:
                break
            body += chunk
        path, _, query = path_q.partition("?")
        req = {"via": via, "target": target, "method": method, "path": path, "query": query, "headers": headers, "body": body}
        resp = self._answer(req)
        status, rbody = resp[0], resp[1]
        extra = resp[2] if len(resp) > 2 else {}
        if status == "hang":
            threading.Event().wait(40)
            return
        try:
            reason = HTTPStatus(status).phrase
        except ValueError:
            reason = "Unknown"
        out = f"HTTP/1.1 {status} {reason}\r\nContent-Length: {len(rbody)}\r\nConnection: close\r\n"
        for k, v in extra.items():
            out += f"{k}: {v}\r\n"
        f.sendall(out.encode() + b"\r\n" + rbody)

    def _answer(self, req):
        c = self.case
        host = req["target"].rpartition(":")[0]
        if host.endswith(".r2.cloudflarestorage.com"):
            if req["path"] == "/" + c.env.get("R2_BUCKET", ""):  # a request after a redirect is signed for another path
                req["sig_ok"] = verify_sigv4(req, c.env.get("R2_SECRET", ""), c.env.get("R2_KEY_ID", ""))
            self._record(req)
            q = urllib.parse.parse_qs(req["query"])
            prefix = q.get("prefix", [""])[0]
            if prefix in c.s3:
                return c.s3[prefix]
            objs = list(c.bucket.get(prefix, []))
            if prefix == CURSOR and c.cursor_age is not None:
                objs = [(CURSOR, c.now - c.cursor_age)] + objs
            return 200, listing_xml(objs)
        with self.lock:
            self.log.append(req)
            self.alert_posts += 1 if req["method"] == "POST" else 0
            n = len(self.log)
        if callable(c.alert):
            return c.alert(req, n)
        return c.alert


# ---------------------------------------------------------------- running a program

def program_env(case, endpoint, faketime):
    env = {k: v for k, v in case.env.items()}
    env["PATH"] = os.environ.get("PATH", "/usr/bin")
    env["HTTPS_PROXY"] = env["HTTP_PROXY"] = f"http://127.0.0.1:{endpoint.port}"
    env["SSL_CERT_FILE"] = str(WORK / "ca.pem")
    env["LD_PRELOAD"] = str(faketime)
    env["FAKE_NOW"] = repr(case.now)
    return env


def run_program(argv, case, endpoint, faketime):
    endpoint.reset(case)
    p = subprocess.run(argv, env=program_env(case, endpoint, faketime), capture_output=True, text=True, timeout=120, cwd=WORK)
    keep = ("x-amz-date", "x-amz-content-sha256", "authorization", "host", "title", "priority", "tags", "content-type", "content-length")
    reqs = []
    for r in endpoint.log:
        if r.get("refused"):
            reqs.append({"connect": r["target"], "refused": True})
            continue
        reqs.append({
            "via": r["via"], "target": r["target"], "method": r["method"], "path": r["path"], "query": r["query"],
            "headers": {k: v for k, v in r["headers"].items() if k in keep},
            "body": r["body"].decode("latin-1"),
            "sig_ok": r.get("sig_ok"),
        })
    return {"rc": p.returncode, "stdout": p.stdout, "stderr": p.stderr, "requests": reqs, "alert_posts": endpoint.alert_posts}


def stderr_class(s):
    if not s:
        return ""
    return "watchdog error: ..." if s.startswith("watchdog error: ") else "OTHER: " + s


def compare(case, py, rs):
    problems = []
    if py["rc"] != rs["rc"]:
        problems.append(f"exit code {py['rc']} vs {rs['rc']}")
    if py["stdout"] != rs["stdout"]:
        problems.append(f"stdout {py['stdout']!r} vs {rs['stdout']!r}")
    if case.exact_err:
        if py["stderr"] != rs["stderr"]:
            problems.append(f"stderr {py['stderr']!r} vs {rs['stderr']!r}")
    elif stderr_class(py["stderr"]) != stderr_class(rs["stderr"]):
        problems.append(f"stderr class {py['stderr']!r} vs {rs['stderr']!r}")
    if py["requests"] != rs["requests"]:
        problems.append(f"requests differ:\n    python {json.dumps(py['requests'])}\n    rust   {json.dumps(rs['requests'])}")
    # the reference must be what the case says (so that a shared failure cannot pass), and every
    # signed request must verify
    if py["rc"] != case.expect_rc:
        problems.append(f"reference exit code {py['rc']}, case expects {case.expect_rc}")
    if case.expect_alerts is not None and py["alert_posts"] != case.expect_alerts:
        problems.append(f"reference posted {py['alert_posts']} alert(s), case expects {case.expect_alerts}")
    for who, res in (("python", py), ("rust", rs)):
        for r in res["requests"]:
            if r.get("sig_ok") is False:
                problems.append(f"{who}: signature did not verify at the endpoint")
    return problems


# ---------------------------------------------------------------- the cases

def cases():
    C = Case
    old = lambda now, minutes: [("spool/a", now - minutes * 60), ("spool/b", now - 5)]

    def with_env(**kw):
        e = dict(ENV)
        for k, v in kw.items():
            if v is None:
                e.pop(k, None)
            else:
                e[k] = v
        return e

    out = []
    add = out.append
    # --- the cases of test_watchdog.py
    add(C("healthy_is_silent", expect_alerts=0))
    add(C("missing_cursor_alarms_in_hourly_slot", now=ON_SLOT, cursor_age=None, expect_alerts=1))
    add(C("missing_cursor_off_slot_is_silent", cursor_age=None, expect_alerts=0))
    add(C("old_spool_alarms_on_first_run_after_threshold", bucket={"spool/": old(OFF_SLOT, 21)}, expect_alerts=1))
    add(C("young_spool_is_silent", bucket={"spool/": [("spool/a", OFF_SLOT - 19 * 60)]}, expect_alerts=0))
    add(C("failed_always_over_zero_alarms", bucket={"failed/": [("failed/x", OFF_SLOT - 1)]}, expect_alerts=1))
    add(C("long_standing_off_slot_silent", cursor_age=60, bucket={"spool/": [("spool/a", OFF_SLOT - 3 * 3600)]}, expect_alerts=0))
    add(C("long_standing_on_slot_alarms", now=ON_SLOT, bucket={"spool/": [("spool/a", ON_SLOT - 3 * 3600)]}, expect_alerts=1))
    add(C("signed_request_and_parse", note="the requests are compared byte for byte, the signature is verified at the endpoint"))
    add(C("bucket_is_required_off_slot", env=with_env(R2_BUCKET=None), expect_rc=1, expect_alerts=0))
    add(C("bucket_is_required_on_slot_alarms", now=ON_SLOT, env=with_env(R2_BUCKET=None), expect_rc=1, expect_alerts=1))
    add(C("alert_posts_text_with_ntfy_headers", bucket={"failed/": [("failed/x", OFF_SLOT - 1)]}, expect_alerts=1))
    # --- edge cases: the empty spool and the old backlog
    add(C("empty_bucket_off_slot", cursor_age=None, bucket={}, expect_alerts=0))
    add(C("empty_spool_cursor_fresh_on_slot", now=ON_SLOT, expect_alerts=0))
    add(C("old_backlog_off_slot_silent", bucket={"spool/": old(OFF_SLOT, 600)}, expect_alerts=0))
    add(C("old_backlog_on_slot_alarms", now=ON_SLOT, bucket={"spool/": old(ON_SLOT, 600)}, expect_alerts=1))
    add(C("spool_exactly_at_threshold_is_silent", bucket={"spool/": [("spool/a", OFF_SLOT - 20 * 60)]}, expect_alerts=0))
    add(C("spool_one_second_over_alarms", bucket={"spool/": [("spool/a", OFF_SLOT - 20 * 60 - 1)]}, expect_alerts=1))
    add(C("spool_over_by_299_alarms_off_slot", bucket={"spool/": [("spool/a", OFF_SLOT - 20 * 60 - 299)]}, expect_alerts=1))
    add(C("spool_over_by_300_silent_off_slot", bucket={"spool/": [("spool/a", OFF_SLOT - 20 * 60 - 300)]}, expect_alerts=0))
    add(C("cursor_exactly_at_threshold_is_silent", cursor_age=600, expect_alerts=0))
    add(C("cursor_one_second_over_alarms", cursor_age=601, expect_alerts=1))
    add(C("cursor_over_by_299_alarms", cursor_age=899, expect_alerts=1))
    add(C("cursor_over_by_300_silent_off_slot", cursor_age=900, expect_alerts=0))
    add(C("cursor_in_the_future", cursor_age=-120, expect_alerts=0))
    add(C("three_problems_at_once", cursor_age=700, bucket={"spool/": old(OFF_SLOT, 22), "failed/": [("failed/x", OFF_SLOT - 9999), ("failed/y", OFF_SLOT)]}, expect_alerts=3))
    add(C("three_problems_on_slot", now=ON_SLOT, cursor_age=7200, bucket={"spool/": old(ON_SLOT, 300), "failed/": [("failed/x", ON_SLOT)]}, expect_alerts=3))
    add(C("other_keys_under_the_cursor_prefix", bucket={CURSOR: [(CURSOR + "-old", OFF_SLOT - 99999)]}, expect_alerts=0,
          note="a longer key under the same prefix is not the cursor"))
    add(C("duplicate_cursor_entries_last_wins", cursor_age=None, bucket={CURSOR: [(CURSOR, OFF_SLOT - 9000), (CURSOR, OFF_SLOT - 10)]}, expect_alerts=0))
    add(C("keys_with_special_characters", bucket={"spool/": [("spool/a&b <c>", OFF_SLOT - 21 * 60)], "failed/": [("failed/ü", OFF_SLOT)]}, expect_alerts=2))
    add(C("thousand_objects_in_spool", bucket={"spool/": [(f"spool/{i:04d}", OFF_SLOT - 60 - i) for i in range(1000)]}, expect_alerts=0))
    add(C("thousand_old_objects_in_spool", bucket={"spool/": [(f"spool/{i:04d}", OFF_SLOT - 1230 - i // 5) for i in range(1000)]}, expect_alerts=1))
    add(C("fractional_and_offset_times", s3={"spool/": (200, b'<L xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Contents><Key>a</Key><LastModified>'
          + iso(OFF_SLOT - 1300)[:-5].encode() + b'.987654+00:00</LastModified></Contents><Contents><Key>b</Key><LastModified>'
          + iso(OFF_SLOT - 100 + 7200)[:-5].encode() + b'-02:00</LastModified></Contents></L>')}, expect_alerts=1))
    add(C("listing_without_namespace_is_empty", s3={"spool/": (200, listing_xml([("spool/a", OFF_SLOT - 9999)], ns=""))}, expect_alerts=0))
    add(C("other_namespace_is_empty", s3={"spool/": (200, listing_xml([("spool/a", OFF_SLOT - 9999)], ns="urn:other"))}, expect_alerts=0))
    # --- error responses of the bucket
    for prefix in (CURSOR, "spool/", "failed/"):
        for status in (403, 404, 500, 503):
            add(C(f"s3_{status}_on_{prefix.split('/')[0]}", s3={prefix: (status, b"<Error/>")}, expect_rc=1, expect_alerts=0))
    add(C("s3_403_on_slot_alarms_cannot_read", now=ON_SLOT, s3={CURSOR: (403, b"<Error/>")}, expect_rc=1, expect_alerts=1))
    add(C("s3_500_on_third_request_on_slot", now=ON_SLOT, s3={"failed/": (500, b"")}, expect_rc=1, expect_alerts=1))
    add(C("s3_unusual_status_418", s3={CURSOR: (418, b"")}, expect_rc=1, expect_alerts=0, exact_err=False,
          note="the reason phrase is the canonical one of the code, not the text of the server's status line"))
    add(C("s3_204_empty_body", s3={CURSOR: (204, b"")}, expect_rc=1, exact_err=False, expect_alerts=0, note="empty answer is not XML"))
    add(C("s3_200_not_xml", s3={CURSOR: (200, b"<html>maintenance")}, expect_rc=1, exact_err=False, expect_alerts=0))
    add(C("s3_200_empty_body", s3={"spool/": (200, b"")}, expect_rc=1, exact_err=False, expect_alerts=0))
    add(C("s3_contents_without_lastmodified", s3={"spool/": (200, b'<L xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Contents><Key>k</Key></Contents></L>')},
          expect_rc=1, expect_alerts=0))
    add(C("s3_bad_timestamp", s3={"spool/": (200, b'<L xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Contents><Key>k</Key><LastModified>yesterday</LastModified></Contents></L>')},
          expect_rc=1, expect_alerts=0))
    add(C("s3_redirect_302_followed", s3={CURSOR: (302, b"", {"Location": "/moved?list-type=2"})}, expect_alerts=0,
          note="a followed GET keeps its headers; the signature then no longer verifies for the new path, which is the same for both programs"))
    add(C("s3_redirect_loop", s3={CURSOR: (302, b"", {"Location": "https://acct.r2.cloudflarestorage.com/example-spool?list-type=2&max-keys=1000&prefix=state%2Fretry-cleanup-cursor"})},
          expect_rc=1, exact_err=False, expect_alerts=0))
    # --- the alert endpoint
    failed = {"failed/": [("failed/x", OFF_SLOT - 1)]}
    for status in (400, 403, 404, 500, 502):
        add(C(f"alert_endpoint_{status}", bucket=failed, alert=(status, b"no"), expect_rc=1, expect_alerts=1))
    add(C("alert_endpoint_204", bucket=failed, alert=(204, b""), expect_alerts=1))
    add(C("alert_endpoint_202_with_body", bucket=failed, alert=(202, b"queued"), expect_alerts=1))
    add(C("alert_redirect_302_becomes_get", bucket=failed,
          alert=lambda req, n: (302, b"", {"Location": "/other"}) if n == 1 + 3 else (200, b"ok"), expect_alerts=1))
    add(C("alert_redirect_307_is_an_error", bucket=failed, alert=(307, b"", {"Location": "/other"}), expect_rc=1, expect_alerts=1))
    add(C("alert_redirect_308_is_an_error", bucket=failed, alert=(308, b"", {"Location": "/other"}), expect_rc=1, expect_alerts=1))
    add(C("alert_redirect_without_location", bucket=failed, alert=(302, b""), expect_rc=1, expect_alerts=1))
    add(C("alert_redirect_loop", bucket=failed, alert=(302, b"", {"Location": "/topic"}), expect_rc=1, exact_err=False, expect_alerts=1))
    add(C("alert_redirect_to_http_via_proxy", bucket=failed, alert=lambda req, n: (302, b"", {"Location": "http://alerts.invalid/plain"}) if req["via"] == "https" else (200, b"ok"),
          expect_alerts=1))
    add(C("alert_url_unreachable_proxy_refuses", bucket=failed, env=with_env(ALERT_URL="https://closed.invalid/topic"), expect_rc=1, exact_err=False, expect_alerts=0))
    add(C("alert_url_unreachable_on_slot_tries_again", now=ON_SLOT, cursor_age=None, env=with_env(ALERT_URL="https://closed.invalid/topic"), expect_rc=1, exact_err=False, expect_alerts=0))
    add(C("alert_url_not_a_url", bucket=failed, env=with_env(ALERT_URL="not a url"), expect_rc=1, exact_err=False, expect_alerts=0))
    add(C("alert_url_ftp", bucket=failed, env=with_env(ALERT_URL="ftp://alerts.invalid/x"), expect_rc=1, exact_err=False, expect_alerts=0))
    add(C("alert_url_empty", bucket=failed, env=with_env(ALERT_URL=""), expect_rc=1, exact_err=False, expect_alerts=0))
    add(C("alert_url_with_port_and_query", bucket=failed, env=with_env(ALERT_URL="https://alerts.invalid:8443/a/b?x=1&y=2"), expect_alerts=1))
    add(C("alert_url_non_ascii", bucket=failed, env=with_env(ALERT_URL="https://alerts.invalid/ü"), expect_rc=1, exact_err=False, expect_alerts=0,
          note="a non-ASCII URL is rejected by both before any request"))
    add(C("alert_endpoint_failure_does_not_stop_second_try_on_slot", now=ON_SLOT, cursor_age=7200, alert=(500, b"x"), expect_rc=1, expect_alerts=2,
          note="the failed alarm raises, the error handler tries once more in the slot"))
    # --- environment
    for name in ENV:
        add(C(f"env_missing_{name}", env=with_env(**{name: None}), bucket=failed, expect_rc=1, expect_alerts=0 if name != "ALERT_URL" else 0))
        add(C(f"env_missing_{name}_on_slot", now=ON_SLOT, env=with_env(**{name: None}), bucket=failed, expect_rc=1, expect_alerts=0 if name == "ALERT_URL" else 1))
    add(C("env_nothing_set", env={}, expect_rc=1, expect_alerts=0))
    add(C("env_nothing_set_on_slot", now=ON_SLOT, env={}, expect_rc=1, expect_alerts=0))
    add(C("env_empty_account", env=with_env(R2_ACCOUNT=""), expect_rc=1, exact_err=False, expect_alerts=0,
          note="the host `.r2.cloudflarestorage.com` is not served; both fail the same way"))
    add(C("env_empty_bucket", env=with_env(R2_BUCKET=""), expect_alerts=0))
    add(C("env_unusual_values", env=with_env(R2_ACCOUNT="a1b2", R2_BUCKET="my.bucket-1", R2_KEY_ID="K.ID+=", R2_SECRET="s/e+c=ret"), expect_alerts=0))
    # --- time
    add(C("hang_s3_timeout", slow=True, s3={CURSOR: ("hang", b"")}, expect_rc=1, exact_err=False, expect_alerts=0, note="no answer within the 20 s timeout"))
    return out


# ---------------------------------------------------------------- setup

def setup_pki():
    WORK.mkdir(parents=True, exist_ok=True)
    so = WORK / "faketime.so"
    subprocess.run(["gcc", "-shared", "-fPIC", "-O2", "-o", str(so), str(HERE / "faketime.c")], check=True)
    if not (WORK / "ca.pem").exists():
        env = {**os.environ, "LD_PRELOAD": str(so), "FAKE_NOW": "1000000000"}  # valid from 2001 on
        def ssl_(*args):
            subprocess.run(["openssl", *args], check=True, env=env, cwd=WORK, capture_output=True)
        ssl_("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", "ca.key", "-out", "ca.pem",
             "-subj", "/CN=equivalence test CA", "-days", "40000", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash")
        ssl_("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", "/CN=endpoint")
        (WORK / "leaf.ext").write_text("subjectAltName=DNS:*.r2.cloudflarestorage.com,DNS:alerts.invalid\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n")
        ssl_("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "leaf.pem", "-days", "39000", "-extfile", "leaf.ext")
    return so


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default=str(ROOT / "target" / "release" / "cmlq-spool-watchdog"))
    ap.add_argument("--slow", action="store_true", help="include the cases that wait for the 20 second timeout")
    ap.add_argument("--json", default=str(WORK / "results.json"))
    ap.add_argument("names", nargs="*")
    args = ap.parse_args()
    faketime = setup_pki()
    ep = Endpoint(WORK / "ca.pem", WORK / "leaf.pem", WORK / "leaf.key")
    chosen = [c for c in cases() if (not args.names or c.name in args.names) and (args.slow or not c.slow or c.name in args.names)]
    failures, results = 0, []
    for case in chosen:
        py = run_program([sys.executable, "-I", str(PYTHON_PROGRAM)], case, ep, faketime)
        rs = run_program([str(Path(args.bin).resolve())], case, ep, faketime)
        problems = compare(case, py, rs)
        results.append({"case": case.name, "ok": not problems, "problems": problems, "rc": py["rc"], "python": py, "rust": rs, "note": case.note})
        print(f"{'ok  ' if not problems else 'FAIL'} {case.name:60s} rc={py['rc']} reqs={len(py['requests'])} alerts={py['alert_posts']}")
        for p in problems:
            print("     ", p)
        failures += bool(problems)
    Path(args.json).write_text(json.dumps(results, indent=1))
    print(f"\n{len(chosen) - failures}/{len(chosen)} cases equivalent")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
