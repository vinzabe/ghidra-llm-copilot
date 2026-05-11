"""SQLite-backed cache for function -> LLM annotation.

Key = sha256(decomp + addr + model + prompt-version). Value = JSON
annotation produced by the LLM. We never re-prompt for an unchanged
function with the same prompt version.
"""
from __future__ import annotations
import hashlib
import json
import os
import sqlite3
import time
from typing import Optional


SCHEMA = """\
CREATE TABLE IF NOT EXISTS annotations(
  cache_key TEXT PRIMARY KEY,
  binary_path TEXT,
  addr TEXT,
  model TEXT,
  prompt_version INTEGER,
  payload TEXT,
  created_at REAL
);
CREATE INDEX IF NOT EXISTS idx_bin ON annotations(binary_path);
"""


class AnalysisCache:
    def __init__(self, path: str):
        self.path = path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self.conn = sqlite3.connect(path)
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    @staticmethod
    def make_key(decomp: str, addr: str, model: str, prompt_version: int) -> str:
        h = hashlib.sha256()
        h.update(decomp.encode("utf-8", errors="replace"))
        h.update(b"|")
        h.update(addr.encode())
        h.update(b"|")
        h.update(model.encode())
        h.update(b"|")
        h.update(str(prompt_version).encode())
        return h.hexdigest()

    def get(self, key: str) -> Optional[dict]:
        cur = self.conn.execute(
            "SELECT payload FROM annotations WHERE cache_key = ?", (key,))
        row = cur.fetchone()
        if not row:
            return None
        try:
            return json.loads(row[0])
        except Exception:
            return None

    def put(self, key: str, *, binary_path: str, addr: str, model: str,
            prompt_version: int, payload: dict) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO annotations(cache_key, binary_path, addr, "
            "model, prompt_version, payload, created_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (key, binary_path, addr, model, prompt_version,
             json.dumps(payload), time.time())
        )
        self.conn.commit()

    def stats(self) -> dict:
        cur = self.conn.execute("SELECT COUNT(*) FROM annotations")
        n = cur.fetchone()[0]
        return {"path": self.path, "entries": n}

    def close(self) -> None:
        self.conn.close()
