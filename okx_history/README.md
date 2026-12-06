# OKX historical spot archive harvester

Download official OKX archives for BTC, ETH, SOL, BNB and XRP against USDC. By default this searches trades and every published price-level book format (legacy 50, 400 and 5,000 levels). It deliberately does **not** substitute USD/USDT instruments, request candles or collect live WebSockets. The archive is what OKX publishes, not proof of a gap-free historical record or individually identified resting orders.

Run from the repository root with Python 3.11+ and a local disk that supports hard links (e.g. ZFS or ext4). No pip dependencies, API keys, Redis or Postgres. Use a dedicated output directory outside the repo.

## Start with an inventory, then download

```sh
ROOT=/data/okx-history
python3 -m okx_history --root "$ROOT" --start 2026-12-01 --end 2026-12-05
python3 -m okx_history --root "$ROOT" --start 2026-12-01 --end 2026-12-05 \
  --download --min-free-gib 20 --max-total-gib 25
```

The dates above are an example, not suggested retention bounds. `--start` is inclusive; `--end` is exclusive. Dates are **OKX source days**, UTC+8 for trades and UTC for order books. Keep source stamps/labels separate if you later align those archives into UTC research bins.

## Backfill and keep following new archives

```sh
python3 -m okx_history --root "$ROOT" --download --follow-seconds 3600 \
  --min-free-gib 50 --max-total-gib 750
```

Without date flags the scan starts on September 1, 2021 (override `--start` to look earlier) and excludes each module's current source day. The 5,000-level module starts November 1, 2025 by OKX's documentation. Use `--modules 1 4` or `--pairs BTC-USDC ETH-USDC` to narrow the job. The 750 GiB flag is an example hard budget for new downloads, not an estimate of the archive size or a requirement. Set it for your pool; below the reserve/budget the harvester will not start or complete an oversized transfer, and leaves pending objects for later. `--max-file-gib` defaults to 8. This cap concerns archive bytes under this root, not ZFS snapshots, unrelated files, or backups. The downloader also checks actual free disk space.

- An inventory pass makes one small catalogue query per module/source day, then downloads. A first multi-year scan can take well over an hour even without file transfers. The rate is deliberately conservative; run under a supervisor if you want it to survive a terminal disconnect. Ctrl+C is safe; an interrupted file starts over, not from its last byte.
- SQLite (`manifest.sqlite3`) records successful scans, discovered sources, approximate catalogue sizes and exact downloaded sizes, locally computed SHA-256, and file errors. Reruns skip verified files, redownload missing verified files, and never overwrite a local archive. A changed size or catalogue revision is surfaced, not silently replaced. The SHA is a local receipt, not a signature from OKX.
- Empty and partial catalogue days are recorded as observations, not proof of missing trades. Failed requests are separate, never cached as empty; network retries are bounded, and three consecutive failures stop that module's scan for the cycle. JSON-line summaries report errors, cache hits, and bytes. A one-shot run exits nonzero on errors, detected catalogue revisions, or a full budget.
- Every follow pass checks the latest 14 source days again and rechecks older successful dates on a 30-day cache expiry; `--rescan` forces the first pass. OKX publishes on a delay and may backfill older days. Distinct instruments, archive depths and regions are not deduplicated against each other. `eea` is the default; set `--region global` or `us` explicitly only if appropriate to your deployment and source scope. Regions are kept separate; none is silently substituted.
- Files live at `ROOT/REGION/MODULE/PAIR/YYYY-MM-DD/PROVIDER-FILENAME`. The process lock prevents two writers using the same root. Only one file is streamed at once; no decoded market data is written to disk. ZIP/gzip payloads are CRC-checked before atomic publish. Keep the original compression. If a local file was altered, move it aside and rerun rather than overwriting it in place.
- OKX's unified USDC books may aggregate orders eligible for multiple settlement currencies. The instrument name is **not** proof that every historical fill settled in USDC.

Inspect progress without opening market-data files:

```sh
sqlite3 "$ROOT/manifest.sqlite3" \
  'SELECT COUNT(*) AS listed, COUNT(bytes) AS verified, SUM(bytes) AS disk_bytes FROM archives;'
```

Run the offline tests with `python3 -m unittest discover -s tests/okx_history -q`. See the [OKX catalogue reference](https://www.okx.com/docs-v5/en/#public-data-rest-api-get-historical-market-data) for publication delays, per-module time zones and rate limits.
