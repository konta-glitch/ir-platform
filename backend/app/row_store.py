"""
row_store.py — complete, searchable storage of every parsed row, for the
investigation agent.

Why it exists: the agent used to get the first 5,000 rows of each artifact.
An indicator in row 5,500 came back as "0 hits" with no hint that the rest was
never looked at — a false "nothing found", the worst error an IR tool can make.

All rows are kept now, in one small SQLite file per incident. Rows are stored
as JSON lines in zlib-compressed chunks (forensic JSON shrinks 10-20x), so even
a large collection stays manageable and a search never loads it all into RAM.

Both sources answer the same three questions — names(), rows(), scan() — and
scan() always returns the exact number of hits plus whether it saw everything.
"""
from __future__ import annotations

import ctypes
import gc
import json
import logging
import os
import re
import sqlite3
import zlib
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Iterator

from app.coverage import limits_of

logger = logging.getLogger(__name__)

CHUNK_ROWS = 500


def _dump(row: Any) -> str:
    return json.dumps(row, ensure_ascii=False, default=str)


def _needles(query: str) -> list[str]:
    """Spellings of the query as it can appear inside JSON text.

    JSON doubles backslashes, so a plain substring search for C:\\Users never
    matched a stored Windows path. A model may also send the path already
    doubled, and some rows hold a stringified copy of the record."""
    plain = {query, query.replace("\\\\", "\\")}
    out: set[str] = set()
    for q in plain:
        once = json.dumps(q, ensure_ascii=False)[1:-1]
        out.add(once.lower())
        out.add(json.dumps(once, ensure_ascii=False)[1:-1].lower())
    return [n for n in out if n]


def _snippet(line: str, needles: list[str], width: int = 300) -> str:
    """The part of the row around the match, not just its first characters."""
    if len(line) <= width:
        return line
    low = line.lower()
    pos = min((p for p in (low.find(n) for n in needles) if p >= 0), default=0)
    start = max(0, pos - width // 3)
    return ("…" if start else "") + line[start:start + width] + "…"


class RowSource:
    """Interface shared by both sources."""

    #: {artifact: reason} for artifacts known to be incomplete
    limits: dict[str, str] = {}

    def names(self) -> dict[str, int]:
        raise NotImplementedError

    def rows(self, artifact: str, start: int, count: int) -> list:
        raise NotImplementedError

    def _chunks(self) -> Iterator[tuple[str, int, list[str]]]:
        """Yield (artifact, index of first row, JSON lines)."""
        raise NotImplementedError

    def scan(self, query: str, max_results: int = 20) -> dict:
        """Search every row. The hit count is exact even when only
        `max_results` of them are returned."""
        needles = _needles(query)
        total, searched, hits = 0, 0, []
        per_artifact: Counter = Counter()
        for artifact, first, lines in self._chunks():
            searched += len(lines)
            if not any(n in "\n".join(lines).lower() for n in needles):
                continue
            for offset, line in enumerate(lines):
                low = line.lower()
                if not any(n in low for n in needles):
                    continue
                total += 1
                per_artifact[artifact] += 1
                if len(hits) < max_results:
                    hits.append({"artifact": artifact, "row_index": first + offset,
                                 "data": _snippet(line, needles)})
        return {"total_hits": total, "rows_searched": searched, "hits": hits,
                "per_artifact": dict(per_artifact), "complete": not self.limits}


def _limits_by_artifact(items: Iterable[dict]) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items:
        name = item.get("artifact", "?")
        out[name] = "; ".join(filter(None, [out.get(name), item.get("reason", "")]))
    return out


def _row_artifacts(data: dict) -> dict[str, list]:
    return {k: v for k, v in data.items() if not k.startswith("_") and isinstance(v, list)}


class MemoryRowSource(RowSource):
    """Rows held in memory: small data, tests, and incidents saved by older
    versions (whose blob was cut to 5,000 rows per artifact)."""

    def __init__(self, structured_data: dict):
        self._data = _row_artifacts(structured_data)
        self.limits = _limits_by_artifact(limits_of(structured_data))
        for name, cut in (structured_data.get("_agent_truncation") or {}).items():
            self.limits[name] = (f"only {cut.get('kept')} of {cut.get('total')} rows were "
                                 f"kept by an older version — re-run the analysis")

    def names(self) -> dict[str, int]:
        return {k: len(v) for k, v in self._data.items()}

    def rows(self, artifact: str, start: int, count: int) -> list:
        return self._data.get(artifact, [])[start:start + count]

    def _chunks(self):
        for artifact, rows in self._data.items():
            for first in range(0, len(rows), CHUNK_ROWS):
                yield artifact, first, [_dump(r) for r in rows[first:first + CHUNK_ROWS]]


class SqliteRowSource(RowSource):
    """Rows read from the per-incident file written by `write_store()`."""

    def __init__(self, path: Path):
        self.path = Path(path)
        with self._open() as con:
            self._names = dict(con.execute("SELECT artifact, rows FROM artifacts"))
            row = con.execute("SELECT value FROM meta WHERE key='limits'").fetchone()
        self.limits = json.loads(row[0]) if row else {}

    def _open(self):
        # A new read-only connection per call keeps this safe across threads.
        from contextlib import closing
        return closing(sqlite3.connect(f"{self.path.resolve().as_uri()}?mode=ro", uri=True))

    def names(self) -> dict[str, int]:
        return dict(self._names)

    @staticmethod
    def _lines(blob: bytes) -> list[str]:
        return zlib.decompress(blob).decode("utf-8").split("\n")

    def rows(self, artifact: str, start: int, count: int) -> list:
        out: list = []
        with self._open() as con:
            cur = con.execute(
                "SELECT first, body FROM chunks WHERE artifact=? AND first<? AND first+n>? "
                "ORDER BY first", (artifact, start + count, start))
            for first, body in cur:
                for offset, line in enumerate(self._lines(body)):
                    if start <= first + offset < start + count:
                        out.append(json.loads(line))
        return out

    def _chunks(self):
        with self._open() as con:
            for artifact, first, body in con.execute(
                    "SELECT artifact, first, body FROM chunks ORDER BY rowid"):
                yield artifact, first, self._lines(body)


def store_path(base_dir: str | Path, incident_id: str) -> Path:
    # Incident ids can come from the API caller, so never use one as a path.
    safe = re.sub(r"[^A-Za-z0-9_-]", "_", str(incident_id))[:80] or "incident"
    return Path(base_dir) / "agent_rows" / f"{safe}.sqlite"


def write_store(path: Path, structured_data: dict) -> Path:
    """Write all rows. The file appears only once it is complete."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.unlink(missing_ok=True)
    con = sqlite3.connect(tmp)
    try:
        con.executescript("""
            PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;
            CREATE TABLE artifacts (artifact TEXT PRIMARY KEY, rows INTEGER);
            CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
            CREATE TABLE chunks (artifact TEXT, first INTEGER, n INTEGER, body BLOB);
        """)
        for artifact, rows in _row_artifacts(structured_data).items():
            con.execute("INSERT INTO artifacts VALUES (?,?)", (artifact, len(rows)))
            for first in range(0, len(rows), CHUNK_ROWS):
                part = rows[first:first + CHUNK_ROWS]
                # "replace": broken UTF-16 in evidence must not lose the chunk.
                body = zlib.compress("\n".join(_dump(r) for r in part)
                                     .encode("utf-8", "replace"), 6)
                con.execute("INSERT INTO chunks VALUES (?,?,?,?)",
                            (artifact, first, len(part), body))
        con.execute("INSERT INTO meta VALUES ('limits', ?)",
                    (json.dumps(_limits_by_artifact(limits_of(structured_data))),))
        con.execute("CREATE INDEX idx_chunks ON chunks(artifact, first)")
        con.commit()
    finally:
        con.close()
    os.replace(tmp, path)
    logger.info(f"Agent rows stored: {path.name} ({path.stat().st_size / 1e6:.1f} MB)")
    return path


def keep_only_cited(structured_data: dict, findings: list[dict]) -> None:
    """Let go of all rows except those the findings point to, in place.

    The language model works for minutes to an hour and only needs the cited
    rows; a large collection held 3.5 GB of memory all that time. Lists keep
    their length, so row numbers stay valid; other rows become None."""
    cited: dict[str, set[int]] = {}
    for f in findings:
        ev = f.get("evidence") if isinstance(f.get("evidence"), dict) else {}
        places = [{"artifact": f.get("artifact"), "row_index": ev.get("row_index")},
                  *(ev.get("places") or []),
                  *((f.get("evidence_tier") or {}).get("corroborated_by") or [])]
        for place in places:
            if isinstance(place.get("row_index"), int):
                cited.setdefault(place.get("artifact"), set()).add(place["row_index"])
    rows: list = []
    for name, rows in _row_artifacts(structured_data).items():
        kept: list = [None] * len(rows)
        for i in cited.get(name, ()):
            if 0 <= i < len(rows):
                kept[i] = rows[i]
        structured_data[name] = kept
    del rows
    gc.collect()
    try:        # give it back to the system too (glibc only)
        ctypes.CDLL(None).malloc_trim(0)
    except (OSError, AttributeError):
        pass
