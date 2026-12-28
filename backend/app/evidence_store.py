"""
evidence_store.py — evidence integrity from intake to report.

An uploaded collection used to be analysed and deleted, with no hash taken, so
nobody could later show that a report rests on the file that was received. Now:

  - every upload is hashed while it is being written, in one pass;
  - every collection or image analysed from a folder is hashed before parsing;
  - the hash, size, time and source go into the incident, the audit log and the
    report;
  - uploads are kept read-only, under their own SHA-256 (EVIDENCE_RETAIN=true),
    so the analysis can be repeated and `verify()` can prove nothing changed.

The original is never modified. What is NOT claimed: a hash taken here proves
the file did not change since intake, not what happened to it before.
"""
from __future__ import annotations

import hashlib
import logging
import os
import re
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO, Callable

logger = logging.getLogger(__name__)

_BLOCK = 4 * 1024 * 1024


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def safe_filename(name: str | None, default: str = "upload.bin") -> str:
    """Only the last path component, without control characters. The name comes
    from the client, so "../../app/main.py" must not be able to pick a place."""
    base = re.split(r"[\\/]", str(name or ""))[-1]
    base = re.sub(r"[\x00-\x1f\x7f]", "", base).strip()
    return default if base in ("", ".", "..") else base[:200]


def _hash_stream(src: BinaryIO, dst: BinaryIO | None = None,
                 progress: Callable[[int], None] | None = None) -> dict:
    sha256, md5, size = hashlib.sha256(), hashlib.md5(usedforsecurity=False), 0
    while block := src.read(_BLOCK):
        sha256.update(block)
        md5.update(block)
        size += len(block)
        if dst is not None:
            dst.write(block)
        if progress:
            progress(size)
    return {"sha256": sha256.hexdigest(), "md5": md5.hexdigest(), "size_bytes": size}


def hash_file(path: str | Path, progress: Callable[[int], None] | None = None) -> dict:
    with open(path, "rb") as fh:
        return _hash_stream(fh, progress=progress)


def _image_segments(path: Path) -> list[Path]:
    """All parts of a split image: E01 E02 … EAA, or .001 .002 …"""
    ext = path.suffix.lower()
    if ext in (".e01", ".ex01"):
        rx = re.compile(r"^\.e(x)?([0-9]{2}|[a-z]{2})$", re.I)
    elif ext == ".001":
        rx = re.compile(r"^\.\d{3}$")
    else:
        return [path]
    return sorted((p for p in path.parent.iterdir()
                   if p.stem == path.stem and rx.match(p.suffix)),
                  key=lambda p: p.suffix.lower())


def _manifest_hash(files: list[dict]) -> str:
    """One hash over a set of files: sha256 of "sha256  relative/path" lines."""
    lines = "".join(f"{f['sha256']}  {f['path']}\n" for f in files)
    return hashlib.sha256(lines.encode("utf-8", "surrogateescape")).hexdigest()


def _hash_many(root: Path, paths: list[Path],
               progress: Callable[[int], None] | None = None) -> dict:
    files, done = [], 0
    for p in paths:
        base = done
        h = hash_file(p, (lambda n, b=base: progress(b + n)) if progress else None)
        done += h["size_bytes"]
        files.append({"path": p.relative_to(root).as_posix(), **h})
    return {"kind": "file_set", "file_count": len(files), "size_bytes": done,
            "sha256": _manifest_hash(files), "files": files}


def record_path(path: str | Path, source: str,
                progress: Callable[[int], None] | None = None) -> dict:
    """Integrity record for evidence that stays where it is."""
    path = Path(path)
    if path.is_dir():
        paths = sorted((p for p in path.rglob("*") if p.is_file() and not p.is_symlink()),
                       key=lambda p: p.relative_to(path).as_posix())
        body = _hash_many(path, paths, progress)
    else:
        segments = _image_segments(path)
        if len(segments) > 1:
            body = _hash_many(path.parent, segments, progress)
        else:
            body = {"kind": "file", **hash_file(path, progress)}
    return {"original_name": path.name, "source": source, "path": str(path),
            "received_at": _now(), "retained": True, **body}


class EvidenceStore:
    """Keeps uploads read-only, one folder per SHA-256."""

    def __init__(self, base_dir: str | Path, retain: bool = True):
        self.dir = Path(base_dir) / "evidence"
        self.incoming = Path(base_dir) / "uploads"
        self.retain = retain

    def receive(self, stream: BinaryIO, filename: str | None) -> tuple[Path, dict]:
        """Write and hash an upload. Returns (path to analyse, record)."""
        name = safe_filename(filename)
        # Own folder per upload: two uploads named the same must not mix.
        work = self.incoming / uuid.uuid4().hex
        work.mkdir(parents=True, exist_ok=True)
        path = work / name
        with open(path, "wb") as fh:
            digest = _hash_stream(stream, fh)
        record = {"kind": "file", "original_name": name, "source": "upload",
                  "received_at": _now(), **digest}
        if self.retain:
            home = self.dir / digest["sha256"]
            home.mkdir(parents=True, exist_ok=True)
            kept = home / name
            if not kept.exists():
                os.replace(path, kept)
                try:
                    kept.chmod(0o444)
                except OSError as e:
                    logger.warning(f"Could not make evidence read-only: {e}")
            shutil.rmtree(work, ignore_errors=True)
            path = kept
        record.update(path=str(path) if self.retain else "", retained=self.retain)
        return path, record

    def discard_working_copy(self, path: Path) -> None:
        """Remove the upload after analysis, unless it is kept as evidence."""
        if not self.retain:
            shutil.rmtree(path.parent, ignore_errors=True)


def verify(record: dict) -> dict:
    """Hash the evidence again and compare it with the intake record."""
    out = {"checked_at": _now(), "expected_sha256": record.get("sha256", "")}
    path = Path(record.get("path") or "")
    if not record.get("retained") or not record.get("path") or not path.exists():
        return {**out, "status": "missing",
                "detail": "The evidence is no longer stored here, so it cannot be verified."}
    if record.get("kind") == "file":
        actual = hash_file(path)["sha256"]
        changed = [] if actual == record.get("sha256") else [path.name]
    else:
        root = path if path.is_dir() else path.parent
        now, changed = [], []
        for f in record.get("files", []):
            p = root / f["path"]
            h = hash_file(p)["sha256"] if p.is_file() else ""
            now.append({"path": f["path"], "sha256": h})
            if h != f["sha256"]:
                changed.append(f["path"])
        actual = _manifest_hash(now)
        if path.is_dir():
            known = {f["path"] for f in record.get("files", [])}
            changed += [p.relative_to(path).as_posix() + " (new file)"
                        for p in path.rglob("*") if p.is_file()
                        and p.relative_to(path).as_posix() not in known]
    return {**out, "actual_sha256": actual,
            "status": "changed" if changed else "unchanged", "changed_files": changed[:50]}
