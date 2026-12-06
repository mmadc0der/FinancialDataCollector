import argparse
from datetime import date, datetime, timezone
import gzip
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit
import zipfile

from okx_history import __main__ as h

DAY = date(2026, 12, 4)
URL = "https://static.okx.com/cdn/example/BTC-USDC-trades.zip"
KEY = "eea/trades/BTC-USDC/2026-12-04/BTC-USDC-trades.zip"


class Bytes(io.BytesIO):
    def __init__(self, value, headers=None):
        super().__init__(value)
        self.headers = headers or {}


def zip_payload():
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("trades.csv", "id,price\n1,0.12\n")
    return b.getvalue()


def args(root, **kwargs):
    a = dict(root=root, region="eea", pairs=["BTC-USDC"], modules=[1], start=DAY,
             end=date(2026, 12, 5), max_total_gib=None, retries=1, min_free_gib=0,
             max_file_gib=1, timeout=30, recheck_days=14, rescan=False, rescan_after_days=30)
    a.update(kwargs)
    return argparse.Namespace(**a)


class HarvesterTests(unittest.TestCase):
    def test_module_calendars_and_allowlist(self):
        for module, expected_hour in [(1, 16), (4, 0), (5, 0), (6, 0)]:
            def fixture(url, timeout):
                q = parse_qs(urlsplit(url).query)
                begin, end = [int(q[k][0]) for k in ("begin", "end")]
                t = datetime.fromtimestamp(begin / 1000, timezone.utc)
                self.assertEqual(t.hour, expected_hour)
                self.assertEqual(end - begin, 86_399_999)
                rows = [{"dateTs": begin, "filename": "trades.zip", "url": URL, "sizeMB": "0.01"}]
                response = {"code": "0", "data": [{"details": [
                    {"instId": "BTC-USDC", "instType": "SPOT", "groupDetails": rows}
                ]}]}
                return Bytes(json.dumps(response).encode())
            rows = h.listing("eea", module, ["BTC-USDC"], DAY, opener=fixture)
            self.assertEqual(list(rows.values()), [(URL, 10486)])
            self.assertIn("2026-12-04", next(iter(rows)))

    def test_catalogue_rejects_bad_origin(self):
        raw = {"code": "0", "data": [{"details": [
            {"instId": "BTC-USDC", "instType": "SPOT", "groupDetails": [
                {"filename": "a.zip", "url": "https://static.okx.com.example/cdn/b"}
            ]}
        ]}]}
        with self.assertRaisesRegex(ValueError, "Unexpected archive URL"):
            h.listing("eea", 1, ["BTC-USDC"], DAY,
                      opener=lambda *_: Bytes(json.dumps(raw).encode()))

    def test_legacy_official_oss_url_requires_https(self):
        src = "http://qp-pri-hk.oss-cn-hongkong.aliyuncs.com/qp-storage/public_tbt/day/a.gz"
        self.assertEqual(h.archive_url(src, 6), src.replace("http:", "https:", 1))
        with self.assertRaises(ValueError):
            h.archive_url(src, 1)
        with self.assertRaises(ValueError):
            h.archive_url(src.replace("/public_tbt/", "/private/"), 6)

    def test_atomic_transfer_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            dest = Path(d) / "sub" / "data.zip"
            raw = zip_payload()
            op = lambda *_: Bytes(raw, {"Content-Length": str(len(raw))})
            n, sha = h.transfer(URL, dest, 1024, 30, opener=op)
            self.assertEqual(n, len(raw))
            self.assertEqual((n, sha), h.validate(dest, dest.name))
            with self.assertRaises(FileExistsError):
                h.transfer(URL, dest, 1024, 30, opener=op)
            self.assertEqual(list(dest.parent.iterdir()), [dest])

    def test_truncation_and_stream_budget_leave_no_artifact(self):
        for data, cap, length in [(zip_payload(), 10, None), (zip_payload()[:-5], 1024, None),
                                  (zip_payload(), 1024, 999), (gzip.compress(b"data")[:-2], 1024, None)]:
            with tempfile.TemporaryDirectory() as d:
                dest = Path(d) / ("x.gz" if data.startswith(b"\x1f") else "x.zip")
                headers = {"Content-Length": str(length)} if length else {}
                with self.assertRaises((ValueError, EOFError, zipfile.BadZipFile)):
                    h.transfer(URL, dest, cap, 30, opener=lambda *_: Bytes(data, headers))
                self.assertEqual(list(Path(d).iterdir()), [])

    def test_retry_after_and_forbidden(self):
        waits, calls = [], []
        def flaky():
            calls.append(1)
            if len(calls) == 1:
                raise HTTPError(URL, 429, "slow", {"Retry-After": "9"}, None)
            return "ok"
        self.assertEqual(h.retry(flaky, 2, sleep=waits.append), "ok")
        self.assertEqual(waits, [9])
        with self.assertRaises(HTTPError):
            h.retry(lambda: self.throw(HTTPError(URL, 403, "denied", {}, None)), 3, sleep=waits.append)
        self.assertEqual(waits, [9])

    @staticmethod
    def throw(e):
        raise e

    def test_empty_cached_recent_rechecked_errors_not_cached(self):
        with sqlite3.connect(":memory:") as db:
            db.executescript(h.SCHEMA)
            a = args(Path("/unused"))
            late = datetime(2026, 12, 25, tzinfo=timezone.utc)
            failed = h.discover(db, a, late, 10, fetch=lambda *_: self.throw(URLError("test")), sleep=lambda _: None)
            self.assertEqual(failed["catalogue_errors"], 1)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM scans").fetchone()[0], 0)
            res = h.discover(db, a, late, 11, fetch=lambda *_: {}, sleep=lambda _: None)
            self.assertEqual(res["empty"], 1)
            res = h.discover(db, a, late, 12, fetch=lambda *_: self.fail("cached"), sleep=lambda _: None)
            self.assertEqual(res["cached"], 1)
            res = h.discover(db, a, datetime(2026, 12, 6, tzinfo=timezone.utc), 13,
                             fetch=lambda *_: {KEY: (URL, 1)}, sleep=lambda _: None)
            self.assertEqual(res["queried"], 1)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM archives").fetchone()[0], 1)

    def test_budget_adoption_skip_and_repair_missing(self):
        with tempfile.TemporaryDirectory() as d, sqlite3.connect(":memory:") as db:
            root = Path(d)
            db.executescript(h.SCHEMA)
            db.execute("INSERT INTO archives(path,url,estimated) VALUES (?,?,?)", (KEY, URL, 1))
            a = args(root)
            res = h.download_pending(db, a, fetch=lambda *_: self.fail("no space"), free=lambda _: 0)
            self.assertEqual(res["budget_stops"], 1)
            dest = root / KEY
            dest.parent.mkdir(parents=True)
            dest.write_bytes(zip_payload())
            res = h.download_pending(db, a, fetch=lambda *_: self.fail("already present"), free=lambda _: 1000)
            self.assertEqual(res["adopted"], 1)
            res = h.download_pending(db, a, fetch=lambda *_: self.fail("already verified"), free=lambda _: 1000)
            self.assertEqual(res["downloaded"], 0)
            dest.unlink()
            def restore(url, dest, cap, timeout):
                return h.transfer(url, dest, cap, timeout, opener=lambda *_: Bytes(zip_payload()))
            res = h.download_pending(db, a, fetch=restore, free=lambda _: 1000)
            self.assertEqual(res["downloaded"], 1)
            self.assertTrue(dest.is_file())


if __name__ == "__main__":
    unittest.main()
