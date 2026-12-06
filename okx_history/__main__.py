"""Resumable historical OKX spot trades and order-book downloader."""
import argparse
from contextlib import closing
from datetime import date, datetime, time as midnight, timedelta, timezone
import gzip
import hashlib
from http.client import IncompleteRead
import json
import math
import os
from pathlib import Path
import re
import shutil
import sqlite3
import sys
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
import zipfile
import zlib

HOSTS = {"eea": "eea.okx.com", "global": "openapi.okx.com", "us": "us.okx.com"}
PAIRS = tuple(f"{base}-USDC" for base in ("BTC", "ETH", "SOL", "BNB", "XRP"))
MODULES = {1: "trades", 4: "book400", 5: "book5000", 6: "book50"}
DAY = timedelta(days=1)
UTC8 = timezone(timedelta(hours=8))
GIB = 1 << 30
READ = 1 << 20
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def open_okx(url, timeout):
    return build_opener(NoRedirect()).open(
        Request(url, headers={"Accept-Encoding": "identity", "User-Agent": "Mozilla/5.0"}),
        timeout=timeout,
    )


def zone(module):
    return UTC8 if module == 1 else timezone.utc


def archive_url(url, module):
    u = urlsplit(url)
    if not u.fragment and u.scheme == "https" and u.netloc == "static.okx.com" and u.path.startswith("/cdn/"):
        return url
    # The official legacy catalogue still emits HTTP for its OSS bucket.
    # Require HTTPS for the exact observed public_tbt archive host and prefix.
    if (module == 6 and not u.fragment and u.scheme in {"http", "https"}
            and u.netloc == "qp-pri-hk.oss-cn-hongkong.aliyuncs.com"
            and u.path.startswith("/qp-storage/public_tbt/")):
        return u._replace(scheme="https").geturl()
    raise ValueError("Unexpected archive URL in OKX catalogue")


def listing(region, module, pairs, day, *, opener=open_okx, timeout=30):
    """One day in the module's own calendar; never infer names or scan empty UTC days."""
    start = datetime.combine(day, midnight.min, zone(module))
    query = urlencode(dict(module=module, instType="SPOT", instIdList=",".join(pairs),
                           dateAggrType="daily", begin=int(start.timestamp() * 1000),
                           end=int((start + DAY).timestamp() * 1000) - 1))
    with opener(f"https://{HOSTS[region]}/api/v5/public/market-data-history?{query}", timeout) as r:
        raw = r.read(8 * READ + 1)
    if len(raw) > 8 * READ:
        raise ValueError("Catalogue response too large")
    obj = json.loads(raw)
    if obj["code"] != "0":
        error = f"OKX catalogue error {obj['code']}: {obj.get('msg', '')}"
        if obj["code"] == "50011":
            raise URLError(error)
        raise ValueError(error)
    rows = {}
    for group in obj["data"]:
        for item in group["details"]:
            pair = item["instId"]
            if pair not in pairs or item["instType"] != "SPOT":
                raise ValueError("Unexpected instrument in OKX catalogue")
            for row in item["groupDetails"]:
                filename, url = row["filename"], archive_url(row["url"], module)
                if not NAME.fullmatch(filename) or not filename.endswith((".zip", ".gz")):
                    raise ValueError("Unexpected archive filename")
                stamp = int(row["dateTs"] if "dateTs" in row else row["dataTs"])
                if datetime.fromtimestamp(stamp / 1000, zone(module)).date() != day:
                    raise ValueError("Catalogue returned a file outside the requested source day")
                mb = float(row["sizeMB"])
                if not math.isfinite(mb) or mb < 0:
                    raise ValueError("Invalid catalogue size")
                key = f"{region}/{MODULES[module]}/{pair}/{day}/{filename}"
                value = (url, round(mb * READ))
                if key in rows and rows[key] != value:
                    raise ValueError(f"Conflicting catalogue entries for {key}")
                rows[key] = value
    return rows


SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
  scope TEXT, day TEXT, checked INTEGER NOT NULL, files INTEGER NOT NULL,
  PRIMARY KEY(scope, day)
);
CREATE TABLE IF NOT EXISTS archives (
  path TEXT PRIMARY KEY, url TEXT NOT NULL, estimated INTEGER NOT NULL,
  bytes INTEGER, sha256 TEXT, error TEXT, checked INTEGER
);
"""


def validate(path, suffix):
    """Validate CRCs using bounded reads, without extracting anything to disk."""
    remaining = 128 * GIB

    def drain(src):
        nonlocal remaining
        while chunk := src.read(READ):
            remaining -= len(chunk)
            if remaining < 0:
                raise ValueError("Archive exceeds 128 GiB decoded safety limit")

    if suffix.endswith(".zip"):
        with zipfile.ZipFile(path) as z:
            files = [member for member in z.infolist() if not member.is_dir()]
            if not files or not any(f.file_size for f in files):
                raise ValueError("Empty ZIP payload")
            if sum(f.file_size for f in files) > remaining:
                raise ValueError("Archive exceeds 128 GiB decoded safety limit")
            for member in files:
                with z.open(member) as f:
                    drain(f)
    else:
        with gzip.open(path, "rb") as f:
            if not f.peek(1):
                raise ValueError("Empty gzip payload")
            drain(f)
    with path.open("rb") as f:
        return path.stat().st_size, hashlib.file_digest(f, "sha256").hexdigest()


def transfer(url, dest, cap, timeout, *, opener=open_okx):
    dest.parent.mkdir(parents=True, exist_ok=True)
    total = 0
    fd, name = tempfile.mkstemp(prefix=".okx-part-", dir=dest.parent)
    tmp = Path(name)
    try:
        deadline = time.monotonic() + timeout
        with os.fdopen(fd, "wb") as out, opener(url, min(30, timeout)) as src:
            length = src.headers.get("Content-Length")
            if length is not None and not 0 < int(length) <= cap:
                raise ValueError("Content-Length outside available byte budget")
            while chunk := src.read(min(READ, cap - total + 1)):
                total += len(chunk)
                if total > cap:
                    raise ValueError("Archive exceeds available byte budget")
                if time.monotonic() > deadline:
                    raise TimeoutError("Archive download deadline exceeded")
                out.write(chunk)
            if length is not None and total != int(length):
                raise ValueError("Incomplete HTTP body")
            out.flush()
            os.fsync(out.fileno())
        receipt = validate(tmp, dest.name)
        os.link(tmp, dest)  # Atomic, no overwrite, same filesystem.
        if os.name == "posix":
            fd = os.open(dest.parent, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        return receipt
    finally:
        tmp.unlink(missing_ok=True)


def retry(action, attempts, *, sleep=time.sleep):
    for i in range(attempts):
        try:
            return action()
        except (URLError, TimeoutError, IncompleteRead) as e:
            if isinstance(e, HTTPError) and e.code not in {408, 429, 500, 502, 503, 504}:
                raise
            if i + 1 == attempts:
                raise
            after = e.headers.get("Retry-After", "") if isinstance(e, HTTPError) else ""
            sleep(max(2 ** (i + 1), min(300, int(after)) if after.isdecimal() else 0))


def event(name, **values):
    print(json.dumps({"event": name, **values}), flush=True)


def discover(db, a, end_today, now, *, fetch=listing, sleep=time.sleep):
    counts = dict(queried=0, empty=0, partial=0, cached=0, catalogue_errors=0, changed=0)
    pairs = sorted(set(a.pairs))
    for module in dict.fromkeys(a.modules):
        day = max(a.start, date(2025, 11, 1)) if module == 5 else a.start
        today = end_today.astimezone(zone(module)).date()
        end = min(a.end, today) if a.end else today
        scope = f"{a.region}:{module}:{','.join(pairs)}"
        failures = 0
        while day < end:
            label = day.isoformat()
            prev = db.execute("SELECT checked FROM scans WHERE scope=? AND day=?", (scope, label)).fetchone()
            fresh = day >= today - timedelta(days=a.recheck_days)
            if not a.rescan and not fresh and prev and now - prev[0] < a.rescan_after_days * 86400:
                counts["cached"] += 1
                day += DAY
                continue
            try:
                rows = retry(lambda: fetch(a.region, module, pairs, day), a.retries, sleep=sleep)
            except (OSError, ValueError, KeyError) as exc:
                counts["catalogue_errors"] += 1
                failures += 1
                event("catalogue_error", module=module, day=label, error=str(exc))
                if failures >= 3:
                    break  # Do not hammer a persistently failing catalogue.
            else:
                failures = 0
                counts["queried"] += 1
                counts["empty"] += not rows
                seen = {key.split("/")[2] for key in rows}
                counts["partial"] += bool(rows) and len(seen) < len(pairs)
                with db:
                    for key, (url, size) in rows.items():
                        old = db.execute("SELECT url,estimated,bytes FROM archives WHERE path=?", (key,)).fetchone()
                        if old and old[2] is not None and (urlsplit(old[0]).path != urlsplit(url).path or size != old[1]):
                            counts["changed"] += 1
                            event("catalogue_changed", path=key, policy="kept existing verified archive")
                            continue
                        db.execute("""INSERT INTO archives(path,url,estimated) VALUES (?,?,?)
                                      ON CONFLICT(path) DO UPDATE SET url=excluded.url, estimated=excluded.estimated""",
                                   (key, url, size))
                    db.execute("INSERT OR REPLACE INTO scans VALUES (?,?,?,?)", (scope, label, now, len(rows)))
                if counts["queried"] % 50 == 0:
                    event("catalogue_progress", module=module, day=label, **counts)
            sleep(0.8)  # Stay comfortably below the documented 5 catalogue requests per 2 s.
            day += DAY
    return counts


def download_pending(db, a, *, fetch=transfer, free=lambda p: shutil.disk_usage(p).free):
    counts = dict(downloaded=0, adopted=0, errors=0, budget_stops=0, downloaded_bytes=0)
    used = db.execute("SELECT COALESCE(SUM(bytes),0) FROM archives").fetchone()[0]
    candidates = db.execute("SELECT path,url,bytes,estimated FROM archives ORDER BY path").fetchall()
    kinds = {MODULES[m] for m in a.modules}
    for key, url, recorded, estimate in candidates:
        region, kind, pair, day, _ = key.split("/")
        if (region != a.region or kind not in kinds or pair not in a.pairs
                or day < a.start.isoformat() or (a.end and day >= a.end.isoformat())):
            continue
        dest = a.root / key
        try:
            if recorded is not None:
                if dest.exists():
                    if dest.stat().st_size != recorded:
                        raise ValueError("Verified archive size changed; move the damaged file aside")
                    continue
                with db:
                    db.execute("UPDATE archives SET bytes=NULL,sha256=NULL,checked=NULL WHERE path=?", (key,))
                used -= recorded
            if dest.exists():  # Includes crash after atomic publish, before SQLite commit.
                size, sha = validate(dest, dest.name)
                counts["adopted"] += 1
            else:
                budget = free(dest.parent if dest.parent.exists() else a.root) - a.min_free_gib * GIB
                if a.max_total_gib is not None:
                    budget = min(budget, a.max_total_gib * GIB - used)
                cap = min(a.max_file_gib * GIB, budget)
                if budget < 1 or estimate > budget:
                    event("disk_budget_stop", path=key, estimated=estimate, available=max(0, budget))
                    counts["budget_stops"] += 1
                    break
                if estimate > cap:
                    raise ValueError("Catalogue size exceeds the per-file limit")
                size, sha = retry(lambda: fetch(url, dest, cap, a.timeout), a.retries)
                counts["downloaded"] += 1
                counts["downloaded_bytes"] += size
            used += size
            with db:
                db.execute("UPDATE archives SET bytes=?,sha256=?,checked=?,error=NULL WHERE path=?",
                           (size, sha, int(time.time()), key))
            event("archive_saved", path=key, bytes=size, sha256=sha)
        except (OSError, ValueError, EOFError, IncompleteRead, zipfile.BadZipFile, zlib.error) as exc:
            with db:
                db.execute("UPDATE archives SET error=? WHERE path=?", (str(exc), key))
            event("archive_error", path=key, error=str(exc))
            counts["errors"] += 1
    return counts


def remove_interrupted_transfers(root):
    # The caller holds the root's process lock. Only our reserved temp name
    # inside known archive layout is eligible, never a published archive.
    for region in HOSTS:
        for kind in MODULES.values():
            for pair in PAIRS:
                for p in (root / region / kind / pair).glob("????-??-??/.okx-part-????????"):
                    if p.is_file() and not p.is_symlink():
                        p.unlink()


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", type=Path, required=True, help="Local archive and SQLite directory")
    p.add_argument("--region", default="eea", choices=HOSTS)
    p.add_argument("--pairs", nargs="+", choices=PAIRS, default=PAIRS)
    p.add_argument("--modules", nargs="+", type=int, choices=MODULES, default=tuple(MODULES))
    p.add_argument("--start", type=date.fromisoformat, default=date(2021, 9, 1), help="Inclusive OKX source day")
    p.add_argument("--end", type=date.fromisoformat, help="Exclusive OKX source day; defaults to today")
    p.add_argument("--download", action="store_true", help="Otherwise inventory only, without archive payloads")
    p.add_argument("--follow-seconds", type=int, default=0, help="Repeat the rolling scan (minimum 60 seconds)")
    p.add_argument("--recheck-days", type=int, default=14)
    p.add_argument("--rescan-after-days", type=int, default=30)
    p.add_argument("--rescan", action="store_true", help="Ignore scan cache on first pass only")
    p.add_argument("--retries", type=int, default=3, help="Attempts for transient network failures")
    p.add_argument("--min-free-gib", type=int, default=20)
    p.add_argument("--max-total-gib", type=int, help="Ceiling for archives recorded under this root")
    p.add_argument("--max-file-gib", type=int, default=8)
    p.add_argument("--timeout", type=int, default=600, help="Per-file HTTP transfer deadline in seconds")
    a = p.parse_args(argv)
    if (a.end and a.end <= a.start or a.follow_seconds and (a.follow_seconds < 60 or a.end)
            or min(a.recheck_days, a.rescan_after_days, a.retries, a.max_file_gib, a.timeout) < 1
            or a.min_free_gib < 0 or a.max_total_gib is not None and a.max_total_gib < 1):
        p.error("Invalid date range, follow interval, or safety limits")
    a.root = a.root.resolve()
    try:
        a.root.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(a.root / ".harvester-lock.sqlite3", timeout=0)) as lock:
            lock.execute("BEGIN EXCLUSIVE")  # Released automatically on process exit.
            with closing(sqlite3.connect(a.root / "manifest.sqlite3")) as db:
                db.executescript(SCHEMA)
                if a.download:
                    remove_interrupted_transfers(a.root)
                while True:
                    now = datetime.now(timezone.utc)
                    result = discover(db, a, now, int(now.timestamp()))
                    if a.download:
                        result.update(download_pending(db, a))
                    n, estimate, downloaded = db.execute(
                        "SELECT COUNT(*),COALESCE(SUM(estimated),0),COALESCE(SUM(bytes),0) FROM archives"
                    ).fetchone()
                    event("summary", known_files=n, estimated_catalogue_bytes=estimate,
                          verified_bytes=downloaded, **result)
                    failed = any(result.get(x) for x in ("catalogue_errors", "errors", "budget_stops", "changed"))
                    if not a.follow_seconds:
                        return int(failed)
                    a.rescan = False
                    time.sleep(a.follow_seconds)
    except KeyboardInterrupt:
        return 130
    except (OSError, sqlite3.Error) as exc:
        print(f"OKX harvester: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
