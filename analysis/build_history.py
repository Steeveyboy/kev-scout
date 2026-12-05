"""Build analysis/cache/epss_history.parquet from the raw EPSS snapshots.

Run once (from the repo root) before opening the notebooks:

    uv run --group analysis python analysis/build_history.py

Why: the 78 gzipped CSV snapshots are ~28.6M rows. Re-parsing them in every
notebook (and every exploratory run) is slow and memory-hungry. One sorted
Parquet file with typed columns is far smaller, and DuckDB can read just the
columns and date ranges a query needs.

Columns: score_date (date), model_version (text), cve_id (text),
epss (float), percentile (float).
DuckDB is capped at 2 GB and 2 threads so this is safe on a 16 GB machine.
"""

import gzip
from pathlib import Path

import duckdb

ROOT = Path(__file__).resolve().parent.parent
HISTORY = ROOT / "data" / "raw" / "epss" / "history"
OUT = Path(__file__).resolve().parent / "cache" / "epss_history.parquet"

files = sorted(HISTORY.glob("epss_scores-*.csv.gz"))
versions = []
for f in files:
    with gzip.open(f, "rt") as fh:
        first = fh.readline()  # "#model_version:v2026.06.15,score_date:2026-12-04T12:00:22Z"
    versions.append((f.name[12:22], first.split(",")[0].split(":")[1].strip()))

OUT.parent.mkdir(exist_ok=True)
con = duckdb.connect()
con.execute("SET memory_limit = '2GB'")
con.execute("SET threads = 2")
con.execute("SET preserve_insertion_order = false")
con.execute("CREATE TABLE versions (score_date DATE, model_version TEXT)")
con.executemany("INSERT INTO versions VALUES (?, ?)", versions)
con.execute(f"""
    COPY (
        SELECT CAST(regexp_extract(filename, '(\\d{{4}}-\\d{{2}}-\\d{{2}})', 1) AS DATE) AS score_date,
               v.model_version,
               cve AS cve_id,
               CAST(epss AS FLOAT) AS epss,
               CAST(percentile AS FLOAT) AS percentile
        FROM read_csv('{HISTORY}/epss_scores-*.csv.gz', skip=1, header=true, filename=true,
                      columns={{'cve': 'VARCHAR', 'epss': 'DOUBLE', 'percentile': 'DOUBLE'}})
        JOIN versions v ON v.score_date = CAST(regexp_extract(filename, '(\\d{{4}}-\\d{{2}}-\\d{{2}})', 1) AS DATE)
    ) TO '{OUT}' (FORMAT parquet, COMPRESSION zstd, ROW_GROUP_SIZE 500000)
""")
rows, days = con.execute(f"SELECT count(*), count(DISTINCT score_date) FROM '{OUT}'").fetchone()
print(f"wrote {OUT} — {rows:,} rows, {days} days, {OUT.stat().st_size / 1e6:.0f} MB")
