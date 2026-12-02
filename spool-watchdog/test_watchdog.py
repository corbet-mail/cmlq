import importlib.util
import io
import os
import sys
import unittest
import urllib.parse
from unittest import mock

spec = importlib.util.spec_from_file_location("watchdog", os.path.join(os.path.dirname(__file__), "watchdog.py"))
wd = importlib.util.module_from_spec(spec)
sys.dont_write_bytecode = True
spec.loader.exec_module(wd)

NOW = 1_000_000.0
ENV = {"R2_ACCOUNT": "acct", "R2_BUCKET": "example-spool", "R2_KEY_ID": "kid", "R2_SECRET": "sec", "ALERT_URL": "https://alerts.invalid/topic"}

LISTING = b"""<?xml version="1.0"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Contents><Key>spool/a</Key><LastModified>2026-01-01T00:00:00.000Z</LastModified></Contents>
  <Contents><Key>spool/b</Key><LastModified>2026-01-01T00:10:00.000Z</LastModified></Contents>
</ListBucketResult>"""


def run_main(objects, now=NOW):
    """Run main() with a fake bucket {prefix: [(key, mtime)]}; returns the alert texts."""
    sent = []
    with mock.patch.object(wd, "list_objects", lambda prefix: objects.get(prefix, [])), \
         mock.patch.object(wd, "alert", sent.append), \
         mock.patch.object(wd.time, "time", return_value=now), \
         mock.patch("sys.stdout", new_callable=io.StringIO):
        wd.main()
    return sent


class MainTests(unittest.TestCase):
    def test_healthy_is_silent(self):
        self.assertEqual(run_main({"state/retry-cleanup-cursor": [("state/retry-cleanup-cursor", NOW - 60)]}), [])

    def test_missing_cursor_alarms(self):
        # age is `now - 0`, far over the limit; "over" is huge so only the hourly slot alerts
        slot = 3600 // 300
        now = float(300 * slot * 5)  # int(now)//300 % 12 == 0
        sent = run_main({}, now=now)
        self.assertEqual(len(sent), 1)
        self.assertIn("Worker cron has not run", sent[0])

    def test_old_spool_alarms_on_first_run_after_threshold(self):
        objects = {
            "state/retry-cleanup-cursor": [("state/retry-cleanup-cursor", NOW - 60)],
            "spool/": [("spool/a", NOW - 21 * 60), ("spool/b", NOW - 5)],
        }
        sent = run_main(objects)
        self.assertEqual(len(sent), 1)
        self.assertIn("2 message(s) in spool/, oldest 21 min", sent[0])

    def test_young_spool_is_silent(self):
        objects = {
            "state/retry-cleanup-cursor": [("state/retry-cleanup-cursor", NOW - 60)],
            "spool/": [("spool/a", NOW - 19 * 60)],
        }
        self.assertEqual(run_main(objects), [])

    def test_failed_always_over_zero_alarms(self):
        objects = {
            "state/retry-cleanup-cursor": [("state/retry-cleanup-cursor", NOW - 60)],
            "failed/": [("failed/x", NOW - 1)],
        }
        sent = run_main(objects)
        self.assertEqual(len(sent), 1)
        self.assertIn("parked in failed/", sent[0])

    def test_long_standing_condition_repeats_only_hourly(self):
        objects = {
            "state/retry-cleanup-cursor": [("state/retry-cleanup-cursor", NOW - 60)],
            "spool/": [("spool/a", NOW - 3 * 3600)],
        }
        off_slot = float(300 * 7 + 1)  # slot 7 of 12
        objects["spool/"] = [("spool/a", off_slot - 3 * 3600)]
        objects["state/retry-cleanup-cursor"] = [("state/retry-cleanup-cursor", off_slot - 60)]
        self.assertEqual(run_main(objects, now=off_slot), [])
        on_slot = float(300 * 12 * 3)
        objects["spool/"] = [("spool/a", on_slot - 3 * 3600)]
        objects["state/retry-cleanup-cursor"] = [("state/retry-cleanup-cursor", on_slot - 60)]
        self.assertEqual(len(run_main(objects, now=on_slot)), 1)


class ListObjectsTests(unittest.TestCase):
    def test_signed_request_and_parse(self):
        seen = {}

        def fake_urlopen(req, timeout):
            seen["req"] = req
            return io.BytesIO(LISTING)

        with mock.patch.dict(os.environ, ENV), mock.patch.object(wd.urllib.request, "urlopen", fake_urlopen):
            out = wd.list_objects("spool/")
        self.assertEqual([k for k, _ in out], ["spool/a", "spool/b"])
        self.assertEqual(out[1][1] - out[0][1], 600)
        req = seen["req"]
        url = urllib.parse.urlparse(req.full_url)
        self.assertEqual(url.netloc, "acct.r2.cloudflarestorage.com")
        self.assertEqual(url.path, "/example-spool")
        self.assertEqual(urllib.parse.parse_qs(url.query), {"list-type": ["2"], "prefix": ["spool/"], "max-keys": ["1000"]})
        auth = req.get_header("Authorization")
        self.assertTrue(auth.startswith("AWS4-HMAC-SHA256 Credential=kid/"))
        self.assertIn("/auto/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=", auth)

    def test_bucket_is_required(self):
        env = {k: v for k, v in ENV.items() if k != "R2_BUCKET"}
        with mock.patch.dict(os.environ, env, clear=True):
            with self.assertRaises(KeyError):
                wd.list_objects("spool/")


class AlertTests(unittest.TestCase):
    def test_alert_posts_text_with_ntfy_headers(self):
        seen = {}
        with mock.patch.dict(os.environ, ENV), \
             mock.patch.object(wd.urllib.request, "urlopen", lambda req, timeout: seen.setdefault("r", req) and io.BytesIO(b"")):
            wd.alert("hello")
        self.assertEqual(seen["r"].data, b"hello")
        self.assertEqual(seen["r"].get_header("Priority"), "high")


if __name__ == "__main__":
    unittest.main()
