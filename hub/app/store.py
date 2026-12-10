"""SQLite storage for hub events, plus backup files on disk."""
from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
import time
from pathlib import Path


class EventStore:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._lock = threading.Lock()
        with self._lock:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("""
                CREATE TABLE IF NOT EXISTS events (
                    hub_id     INTEGER PRIMARY KEY AUTOINCREMENT,
                    id         TEXT UNIQUE NOT NULL,
                    ts         TEXT NOT NULL,
                    origin     TEXT,
                    category   TEXT,
                    severity   TEXT,
                    source_ip  TEXT,
                    country    TEXT,
                    json       TEXT NOT NULL
                )""")
            self._db.execute("CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts)")
            self._db.commit()

    def add(self, event: dict) -> int | None:
        with self._lock:
            try:
                cur = self._db.execute(
                    "INSERT INTO events (id, ts, origin, category, severity, source_ip, country, json) VALUES (?,?,?,?,?,?,?,?)",
                    (event["id"], event.get("timestampUtc", ""), event.get("origin"), event.get("category"), event.get("severity"),
                     event.get("sourceIp"), event.get("countryCode"), json.dumps(event, separators=(",", ":"))))
                self._db.commit()
                return cur.lastrowid
            except sqlite3.IntegrityError:
                return None  # duplicate id

    def since(self, since_id: int, limit: int) -> list[dict]:
        limit = max(1, min(limit, 1000))
        with self._lock:
            if since_id <= 0:
                rows = self._db.execute(
                    "SELECT hub_id, json FROM (SELECT hub_id, json FROM events ORDER BY hub_id DESC LIMIT ?) ORDER BY hub_id ASC",
                    (limit,)).fetchall()
            else:
                rows = self._db.execute(
                    "SELECT hub_id, json FROM events WHERE hub_id > ? ORDER BY hub_id ASC LIMIT ?", (since_id, limit)).fetchall()
        out = []
        for hub_id, js in rows:
            e = json.loads(js)
            e["hubId"] = hub_id
            out.append(e)
        return out

    def count(self) -> int:
        with self._lock:
            return self._db.execute("SELECT COUNT(*) FROM events").fetchone()[0]

    def stats(self, since_iso: str) -> dict:
        with self._lock:
            def q(sql):
                return self._db.execute(sql, (since_iso,)).fetchall()
            return {
                "total": self._db.execute("SELECT COUNT(*) FROM events WHERE ts >= ?", (since_iso,)).fetchone()[0],
                "byCategory": dict(q("SELECT category, COUNT(*) FROM events WHERE ts >= ? GROUP BY category ORDER BY 2 DESC")),
                "byCountry": dict(q("SELECT COALESCE(country,'?'), COUNT(*) FROM events WHERE ts >= ? GROUP BY 1 ORDER BY 2 DESC LIMIT 15")),
                "topSources": dict(q("SELECT source_ip, COUNT(*) FROM events WHERE ts >= ? AND source_ip IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 15")),
                "byOrigin": dict(q("SELECT origin, COUNT(*) FROM events WHERE ts >= ? GROUP BY 1 ORDER BY 2 DESC")),
            }

    def prune(self, before_iso: str) -> int:
        with self._lock:
            n = self._db.execute("DELETE FROM events WHERE ts < ?", (before_iso,)).rowcount
            self._db.commit()
            return n


_SAFE = re.compile(r"[^A-Za-z0-9._-]+")


def safe_name(s: str, default: str = "unknown") -> str:
    s = _SAFE.sub("_", (s or "").strip())[:80].strip("._")
    return s or default


def prune_backups(root: Path, days: int) -> int:
    if days <= 0 or not root.exists():
        return 0
    cutoff = time.time() - days * 86400
    n = 0
    for f in root.rglob("*.zip"):
        if f.stat().st_mtime < cutoff:
            try:
                os.remove(f)
                n += 1
            except OSError:
                pass
    return n
