#!/usr/bin/env python3
"""Delete raw telemetry records older than DAYS (default 90). Aggregate `points` are kept."""
import os, sqlite3, sys, time

DB = os.environ.get("USAGE_DB", "/opt/claude-usage/usage.db")
DAYS = int(os.environ.get("RETAIN_DAYS", "90"))

def prune(db, days=DAYS, now=None):
    cutoff = int((now or time.time()) - days * 86400)
    with db:
        return db.execute("DELETE FROM telemetry_records WHERE ts < ?", (cutoff,)).rowcount

if __name__ == "__main__":
    db = sqlite3.connect(DB, timeout=30)
    print(f"pruned {prune(db)} records older than {DAYS} days")
