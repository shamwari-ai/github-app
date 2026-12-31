#!/usr/bin/env python3
"""Exercise the exact deployed SQL at simulated time using standard SQLite."""
from pathlib import Path
import re
import sqlite3

source = (Path(__file__).resolve().parents[1] / "src/review_ledger.rs").read_text()

def query(name):
    return re.search(rf'pub const {name}: &str\s*=\s*"([^"]+)"', source).group(1)

def limit(name):
    return int(re.search(rf"pub const {name}: i64 = (\d+);", source).group(1))

HOUR = 3600000
DAY = 24 * HOUR
db = sqlite3.connect(":memory:")
db.execute(query("SCHEMA"))

def claim(repo, comment, now, created=None):
    cutoff = now - DAY
    db.execute(query("PRUNE"), (cutoff, cutoff))
    row = db.execute(query("ADMIT"), (
        str(repo), str(comment), now if created is None else created, now,
        now-HOUR, limit("INSTALL_HOURLY"), cutoff, limit("INSTALL_DAILY"),
        limit("REPO_HOURLY"), limit("REPO_DAILY"),
    )).fetchall()
    return len(row)

start = 2 * DAY
# Exact repository cap and large integer identifiers; no float aliasing.
big = 2**53
assert claim(big, big, start) == 1
assert claim(big, big, start) == 0
assert claim(big, big+1, start) == 1
assert claim(big, big+2, start) == 0
assert claim(big+1, big, start) == 1
# Real elapsed-time sliding windows, not calendar buckets.
for hour in range(1, 5):
    for repo in range(2):
        for comment in range(2):
            assert claim(repo, 100*hour+comment, start+hour*HOUR) == 1
    assert claim(45, hour, start+hour*HOUR) == 1
# 23 admissions today. The repository cap also rolls across hourly buckets.
assert claim(45, 101, start+5*HOUR) == 1
assert claim(46, 102, start+5*HOUR) == 1
assert claim(47, 103, start+5*HOUR) == 0
# Expiring old quota still cannot admit previously recorded fresh comment.
assert claim(big, big, start+DAY-1) == 0
assert claim(47, 104, start+DAY) == 1
# DB pruning requires both timestamp windows, even when an old comment was
# admitted just before freshness expired. Front door rejects stale comments.
late_created = start+DAY
late_admitted = late_created+HOUR
assert claim(100, 900, late_admitted, late_created) == 1
db.execute(query("PRUNE"), (late_created, late_created))
assert db.execute("SELECT count(*) FROM admissions WHERE repository_id='100'").fetchone()[0] == 1
db.execute(query("PRUNE"), (late_admitted, late_admitted))
assert db.execute("SELECT count(*) FROM admissions WHERE repository_id='100'").fetchone()[0] == 0
print("Exact SQL: immutable dedup, precision, rolling hour/day limits, and safe pruning passed.")
