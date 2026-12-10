"""Data tier: SQLite (WAL) with packets, threats, events, settings and counters. One connection, one lock."""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS packets(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, src TEXT, dst TEXT, src_port INT,
  dst_port INT, proto TEXT, length INT, info TEXT, level TEXT, flow_id TEXT, direction TEXT, verdict TEXT, rule TEXT);
CREATE INDEX IF NOT EXISTS ix_packets_flow ON packets(flow_id);
CREATE TABLE IF NOT EXISTS threats(seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE, ts REAL, src TEXT, dst TEXT,
  type TEXT, label TEXT, confidence REAL, packets INT, status TEXT, action TEXT, layer TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, kind TEXT, ip TEXT, layer TEXT,
  rule TEXT, detail TEXT, enforced INT);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS counters(key TEXT PRIMARY KEY, value INTEGER);
"""
PKT_COLS = ("ts", "src", "dst", "src_port", "dst_port", "proto", "length", "info", "level", "flow_id",
            "direction", "verdict", "rule")
THREAT_COLS = ("id", "ts", "src", "dst", "type", "label", "confidence", "packets", "status", "action", "layer", "detail")


class Store:
    def __init__(self, path, keep_packets: int = 50_000):
        self.path = str(path)
        self.keep = keep_packets
        self._lock = threading.RLock()
        self._buf: list[tuple] = []
        self._inserted = 0
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        with self._lock:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=NORMAL")
            self.db.executescript(SCHEMA)
            self.db.commit()

    def close(self):
        self.flush()
        with self._lock:
            self.db.close()

    # ---------------------------------------------------------------- packets
    def add_packet(self, rec: dict):
        with self._lock:
            self._buf.append(tuple(rec.get(c) for c in PKT_COLS))

    def flush(self):
        with self._lock:
            if not self._buf:
                return
            buf, self._buf = self._buf, []
            self.db.executemany(f"INSERT INTO packets({','.join(PKT_COLS)}) VALUES({','.join('?' * len(PKT_COLS))})", buf)
            self._bump("total_packets", len(buf))
            self._bump("total_bytes", sum(r[6] or 0 for r in buf))
            self._inserted += len(buf)
            if self._inserted >= 2000:
                self._inserted = 0
                self.db.execute("DELETE FROM packets WHERE id < (SELECT MAX(id) FROM packets) - ?", (self.keep,))
            self.db.commit()

    def packets(self, since: int | None = None, limit: int = 500) -> list[dict]:
        """since=None -> the newest `limit` packets; otherwise the packets after `since`. Always oldest first."""
        self.flush()
        with self._lock:
            if since is None:
                rows = self.db.execute("SELECT * FROM packets ORDER BY id DESC LIMIT ?", (limit,)).fetchall()[::-1]
            else:
                rows = self.db.execute("SELECT * FROM packets WHERE id > ? ORDER BY id LIMIT ?", (since, limit)).fetchall()
        return [dict(r) for r in rows]

    def count_packets(self, flow_id: str) -> int:
        with self._lock:
            return self.db.execute("SELECT COUNT(*) FROM packets WHERE flow_id=?", (flow_id,)).fetchone()[0]

    def mark_flow_level(self, flow_id: str, level: str):
        with self._lock:
            self.db.execute("UPDATE packets SET level=? WHERE flow_id=?", (level, flow_id))
            self.db.commit()

    def clear_packets(self):
        with self._lock:
            self._buf = []
            self.db.execute("DELETE FROM packets")
            self.db.commit()

    def last_packet_id(self) -> int:
        with self._lock:
            return self.db.execute("SELECT COALESCE(MAX(id),0) FROM packets").fetchone()[0]

    # ---------------------------------------------------------------- threats
    def add_threat(self, t: dict) -> bool:
        with self._lock:
            cur = self.db.execute(f"INSERT OR IGNORE INTO threats({','.join(THREAT_COLS)}) "
                                  f"VALUES({','.join('?' * len(THREAT_COLS))})", tuple(t.get(c) for c in THREAT_COLS))
            if cur.rowcount:
                self._bump("total_threats", 1)
                self._bump(f"type:{t['type']}", 1)
            self.db.commit()
            return bool(cur.rowcount)

    def threats(self, since: int = 0, limit: int = 500) -> list[dict]:
        with self._lock:
            rows = self.db.execute("SELECT * FROM threats WHERE seq > ? ORDER BY seq LIMIT ?", (since, limit)).fetchall()
        return [dict(r) for r in rows]

    def get_threat(self, tid: str) -> dict | None:
        with self._lock:
            r = self.db.execute("SELECT * FROM threats WHERE id=?", (tid,)).fetchone()
        return dict(r) if r else None

    def set_threat_status(self, tid: str, status: str) -> bool:
        with self._lock:
            cur = self.db.execute("UPDATE threats SET status=? WHERE id=?", (status, tid))
            self.db.commit()
            return bool(cur.rowcount)

    def ips_by_status(self, status: str) -> list[str]:
        with self._lock:
            return [r[0] for r in self.db.execute("SELECT DISTINCT src FROM threats WHERE status=?", (status,))]

    def delete_threat(self, tid: str | None = None):
        with self._lock:
            if tid is None:
                self.db.execute("DELETE FROM threats")
            else:
                self.db.execute("DELETE FROM threats WHERE id=?", (tid,))
            self.db.commit()

    # ---------------------------------------------------------------- events, settings, counters
    def add_event(self, ev: dict):
        with self._lock:
            self.db.execute("INSERT INTO events(ts,kind,ip,layer,rule,detail,enforced) VALUES(?,?,?,?,?,?,?)",
                            (ev.get("ts"), ev.get("kind"), ev.get("ip"), ev.get("layer"), ev.get("rule"),
                             ev.get("detail"), int(bool(ev.get("enforced")))))
            self.db.commit()

    def events(self, since: int = 0, limit: int = 200) -> list[dict]:
        with self._lock:
            rows = self.db.execute("SELECT * FROM events WHERE seq > ? ORDER BY seq LIMIT ?", (since, limit)).fetchall()
        return [dict(r) for r in rows]

    def get_settings(self, defaults: dict) -> dict:
        with self._lock:
            saved = {r["key"]: json.loads(r["value"]) for r in self.db.execute("SELECT * FROM settings")}
        return {**defaults, **saved}

    def put_settings(self, values: dict):
        with self._lock:
            self.db.executemany("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                                [(k, json.dumps(v)) for k, v in values.items()])
            self.db.commit()

    def _bump(self, key: str, n: int):
        self.db.execute("INSERT INTO counters(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=value+excluded.value",
                        (key, n))

    def stats(self) -> dict:
        self.flush()
        with self._lock:
            c = {r["key"]: r["value"] for r in self.db.execute("SELECT * FROM counters")}
        return dict(total_packets=c.get("total_packets", 0), total_bytes=c.get("total_bytes", 0),
                    total_threats=c.get("total_threats", 0),
                    by_type={k[5:]: v for k, v in c.items() if k.startswith("type:")})

    def reset_counters(self):
        with self._lock:
            self.db.execute("DELETE FROM counters")
            self.db.commit()
