"""Time Hiram's upload cleanup transaction on a synthetic, disposable SQLite journal."""
from hashlib import sha256
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter_ns
import sqlite3

SOURCE = Path(__file__).resolve().parents[1] / "crates/runtime/src"
SCHEMA = (SOURCE / "schema.sql").read_text()
CLEANUP = (SOURCE / "collect.sql").read_text()


def measure(db):
    execute = db.execute
    execute("PRAGMA journal_mode=WAL")
    execute("PRAGMA synchronous=FULL")
    execute("PRAGMA busy_timeout=2000")
    execute("PRAGMA foreign_keys=ON")
    print("SQLite", sqlite3.sqlite_version, {key: execute("PRAGMA " + key).fetchone()[0]
          for key in ("journal_mode", "synchronous", "busy_timeout", "wal_autocheckpoint")})
    db.executescript(SCHEMA)
    execute("DROP INDEX pending_jobs")
    with db:
        execute("""WITH RECURSIVE history(n) AS (
                     SELECT 1 UNION ALL SELECT n+1 FROM history WHERE n<10000)
                   INSERT INTO jobs(key,snapshot,receipt)
                   SELECT 'job'||n,json_object('jobId',n,'state','succeeded',
                          'manifestSha256',printf('%064x',n),'labels',hex(zeroblob(80))),
                          zeroblob(640) FROM history""")
        execute("""INSERT INTO jobs(key,snapshot,project)
                   VALUES ('q',json_object('jobId','q','state','queued','manifestSha256','keep'),'legacy')""")
        execute("INSERT INTO job_inputs VALUES ('q','active')")
        execute("INSERT INTO uploads(kind,hash,data) VALUES('project','fresh',zeroblob(600))")
    aged = [('manifest', sha256(str(i).encode()).hexdigest()) for i in range(128)]
    aged += [('manifest', 'keep'), ('project', 'legacy'), ('project', 'active')]
    for variant in ("original", "pending_jobs"):
        if variant == "pending_jobs":
            db.executescript(SCHEMA)
        plan = [r[3] for r in execute("EXPLAIN QUERY PLAN " + CLEANUP)]
        elapsed = []
        for _ in range(21):
            with db:
                db.executemany("INSERT OR IGNORE INTO uploads VALUES(?,?,zeroblob(600),0)", aged)
            start = perf_counter_ns()
            with db:  # isolation_level=IMMEDIATE, including the commit
                deleted = execute(CLEANUP).rowcount
            elapsed.append((perf_counter_ns() - start) / 1e6)
            remaining = {r[0] for r in execute("SELECT hash FROM uploads")}
            if deleted != 128 or remaining != {'keep', 'fresh', 'legacy', 'active'}:
                raise RuntimeError("retention changed")
        samples = sorted(elapsed[1:])  # discard the warmup
        print(variant, plan)
        print(f"{len(samples)} transactions, median {median(samples):.3f} ms, p95 {samples[18]:.3f} ms")
    if execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
        raise RuntimeError("journal failed integrity check")


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        connection = sqlite3.connect(Path(tmp) / "journal.sqlite3", isolation_level="IMMEDIATE")
        try:
            measure(connection)
        finally:
            connection.close()
