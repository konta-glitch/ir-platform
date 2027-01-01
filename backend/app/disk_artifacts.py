"""
disk_artifacts.py — traces that programs and people leave on disk, read from the
original files: Prefetch, Amcache, Shimcache, UserAssist, shellbags, shortcuts,
Jump Lists, SRUM, PCA, ETL, and browser history on every system.

One place for both ways in: a disk image, and the files in a collection
(disk/C/Windows/... from our collectors, uploads/auto/C%3A/... from Velociraptor).

Browser databases: only pages visited and files downloaded. Never passwords,
cookies or form data.
"""
from __future__ import annotations

import logging
import os
import re
import shutil
import sqlite3
import tempfile
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterator
from urllib.parse import unquote

from app.coverage import note_limit

logger = logging.getLogger(__name__)

MAX_ROWS = 200_000              # per artifact
MAX_ETL_ROWS = 20_000           # per file
MAX_FILE_BYTES = 2_000_000_000

_RECENT = r"appdata/roaming/microsoft/windows/recent/"
_WINDOWS_FILES = re.compile(
    r"windows/(?:prefetch/[^/]+\.pf|appcompat/programs/amcache\.hve(?:\.log[12])?|appcompat/pca/[^/]+\.txt|"
    r"system32/config/(?:system|software)(?:\.log[12])?|system32/sru/srudb\.dat|.+\.etl)"
    rf"|users/[^/]+/(?:ntuser\.dat(?:\.log[12])?|appdata/local/microsoft/windows/usrclass\.dat(?:\.log[12])?|.+\.lnk|"
    rf"{_RECENT}(?:automatic|custom)destinations/[^/]+)|programdata/.+\.(?:lnk|etl)", re.I)
# The drive, then a folder every Windows has.
_ON_DRIVE = re.compile(r"(?:^|/)[a-z]:?/((?:windows|users|programdata)/.+)$", re.I)
_OLD_HIVE = re.compile(r"(?:^|/)registry/(system|software)$", re.I)      # collector before December 2026

_BROWSERS = [("google/chrome", "Chrome"), ("google-chrome", "Chrome"), ("microsoft/edge", "Edge"), ("microsoft-edge", "Edge"),
             ("microsoft edge", "Edge"), ("bravesoftware", "Brave"), ("opera", "Opera"), ("vivaldi", "Vivaldi"), ("chromium", "Chromium"),
             ("arc/user data", "Arc"), ("firefox", "Firefox"), ("librewolf", "LibreWolf"), ("/safari/", "Safari")]
_BROWSER_FILE = re.compile(r"/(?:history|places\.sqlite|history\.db)$", re.I)


def browser_of(path: str) -> str:
    """Name of the browser this database belongs to, or ""."""
    low = path.replace("\\", "/").lower()
    return next((n for part, n in _BROWSERS if part in low), "") if _BROWSER_FILE.search(low) else ""


def _user_of(path: str) -> str:
    m = re.search(r"(?:^|/)(?:users|home)/([^/]+)/", path.replace("\\", "/"), re.I)
    return m.group(1) if m else ("root" if "/root/" in path.replace("\\", "/") else "")


def _text(value: Any) -> str:
    if value is None:
        return ""
    return value.isoformat() if isinstance(value, datetime) else str(value)


# ── Browsers ──────────────────────────────────────────────────────────────

_EPOCHS = {"chromium": (datetime(1601, 1, 1, tzinfo=timezone.utc), 1e6), "firefox": (datetime(1970, 1, 1, tzinfo=timezone.utc), 1e6),
           "safari": (datetime(2001, 1, 1, tzinfo=timezone.utc), 1)}


def _browser_time(value, kind: str) -> str:
    start, unit = _EPOCHS[kind]
    try:
        return (start + timedelta(seconds=float(value) / unit)).isoformat(timespec="seconds") if value else ""
    except (OverflowError, ValueError, TypeError):
        return ""


_VISITS = {
    "chromium": "SELECT v.visit_time, u.url, u.title, u.visit_count FROM visits v JOIN urls u ON u.id = v.url ORDER BY v.visit_time DESC",
    "firefox": "SELECT v.visit_date, p.url, p.title, p.visit_count FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id ORDER BY v.visit_date DESC",
    "safari": "SELECT v.visit_time, i.url, v.title, i.visit_count FROM history_visits v JOIN history_items i ON i.id = v.history_item ORDER BY v.visit_time DESC",
}
_DOWNLOADS = {
    "chromium": "SELECT d.start_time, (SELECT c.url FROM downloads_url_chains c WHERE c.id = d.id ORDER BY c.chain_index DESC LIMIT 1), "
                "d.target_path, d.total_bytes, d.referrer FROM downloads d ORDER BY d.start_time DESC",
    "firefox": "SELECT a.dateAdded, p.url, a.content, NULL, '' FROM moz_annos a JOIN moz_places p ON p.id = a.place_id "
               "JOIN moz_anno_attributes n ON n.id = a.anno_attribute_id WHERE n.name = 'downloads/destinationFileURI' ORDER BY a.dateAdded DESC",
}


def read_browser(file: Path, original: str) -> tuple[list[dict], list[dict]]:
    """(pages, downloads) of one history database, newest first. `file` must be
    our own copy: SQLite also applies the -wal file next to it."""
    kind = {"places.sqlite": "firefox", "history.db": "safari"}.get(original.replace("\\", "/").rsplit("/", 1)[-1].lower(), "chromium")
    who = {"user": _user_of(original), "browser": browser_of(original)}
    with closing(sqlite3.connect(file)) as con:
        con.text_factory = lambda b: b.decode("utf-8", "replace")
        pages = [{**who, "timestamp": _browser_time(t, kind), "url": str(url or "")[:2000], "title": str(title or "")[:300], "visit_count": n}
                 for t, url, title, n in con.execute(_VISITS[kind] + f" LIMIT {MAX_ROWS}")]
        downloads = []
        if kind in _DOWNLOADS:
            for t, url, target, size, referrer in con.execute(_DOWNLOADS[kind]):
                path = str(target or "")
                if path.startswith("file:///"):
                    path = unquote(path[8:] if re.match(r"file:///[a-z]:", path, re.I) else path[7:])
                if re.match(r"[A-Za-z]:/", path):
                    path = path.replace("/", "\\")
                downloads.append({**who, "timestamp": _browser_time(t, kind), "url": str(url or "")[:2000], "path": path,
                                  "size": size, "referrer": str(referrer or "")[:500]})
    return pages, downloads


# ── Windows, from an opened dissect target ────────────────────────────────

def _prefetch(target) -> Iterator[dict]:
    for r in target.prefetch(compact=True):
        name = _text(r.filename)
        loaded = [str(f) for f in r.linkedfiles or []]
        earlier = [_text(t) for t in r.previousruns or [] if t]
        yield {
            "name": name, "path": next((f for f in loaded if f.upper().endswith("\\" + name.upper())), ""),
            # The counter is not read right for every Windows version; the times are.
            "run_count": max(r.runcount or 0, len(earlier) + bool(r.ts)), "last_run": _text(r.ts),
            "previous_runs": ", ".join(earlier),
            # The rest are the usual system libraries.
            "loaded_from_user_folders": [f for f in loaded if re.search(r"\\(?:USERS|TEMP|PROGRAMDATA|PERFLOGS)\\.*\.(?:DLL|EXE|OCX)$", f, re.I)][:20],
            "prefetch_file": _text(r.prefetch),
        }


def _amcache(target) -> Iterator[dict]:
    for r in target.amcache.application_files():
        yield {"path": _text(r.path), "name": _text(r.name), "sha1": _text(r.digest.sha1 if r.digest else ""), "publisher": _text(r.publisher),
               "product": _text(r.product_name), "version": _text(r.version), "first_seen": _text(r.mtime_regf), "link_date": _text(r.link_date)}
    for r in target.amcache.files():            # Windows 7 and 8
        yield {"path": _text(r.path), "name": _text(r.path).rsplit("\\", 1)[-1], "sha1": _text(r.digest.sha1 if r.digest else ""),
               "publisher": _text(r.company_name), "product": _text(r.product_name), "version": "", "first_seen": _text(r.mtime_regf),
               "link_date": _text(r.link_timestamp)}


def _amcache_drivers(target) -> Iterator[dict]:
    for r in target.amcache.drivers():
        yield {"name": _text(r.driver_name), "publisher": _text(r.driver_company), "service": _text(r.service),
               "signed": _text(r.driver_signed), "version": _text(r.driver_version), "last_write": _text(r.last_write_time)}


def _pca(target) -> Iterator[dict]:
    for r in target.amcache.applaunches():
        yield {"path": _text(r.path), "last_run": _text(r.ts)}


def _shimcache(target) -> Iterator[dict]:
    for r in target.shimcache():
        yield {"path": _text(r.path), "last_modified": _text(r.last_modified), "index": r.index}


def _userassist(target) -> Iterator[dict]:
    for r in target.userassist():
        yield {"user": _text(getattr(r, "username", "")), "path": _text(r.path), "run_count": r.number_of_executions or 0,
               "last_executed": _text(r.ts), "focus_time": r.application_focus_duration}


def _shellbags(target) -> Iterator[dict]:
    for r in target.shellbags():
        yield {"user": _text(getattr(r, "username", "")), "path": _text(r.path), "last_accessed": _text(r.ts_atime), "last_modified": _text(r.ts_mtime),
               "creation": _text(r.ts_btime), "key_modified": _text(r.regf_mtime)}


def _shortcut(r) -> dict:
    target = _text(r.lnk_full_path) or _text(r.local_base_path)
    if r.lnk_net_name and not re.match(r"[a-z]:", target, re.I):
        target = f"{_text(r.lnk_net_name)}\\{_text(r.common_path_suffix)}"
    return {"target": target or _text(r.lnk_relativepath), "args": _text(r.lnk_arguments), "working_folder": _text(r.lnk_workdir),
            "from_computer": _text(r.machine_id), "drive_or_share": _text(r.lnk_net_name) or _text(r.lnk_device_name),
            "target_modified": _text(r.target_mtime), "target_created": _text(r.target_ctime)}


def _files(target, folders: tuple[str, ...], suffix: str):
    for folder in folders:
        root = target.fs.path("sysvol").joinpath(folder)
        if root.exists():
            yield from root.rglob("*" + suffix)


def _lnk(target) -> Iterator[dict]:
    from dissect.shellitem.lnk import Lnk
    from dissect.target.plugins.os.windows.lnk import parse_lnk_file
    failed = 0
    for path in _files(target, ("users", "programdata"), ".lnk"):
        try:
            r = parse_lnk_file(target, Lnk(path.open()), path)
        except Exception:
            failed += 1
            continue
        if r:
            yield {"path": str(path), "user": _user_of(str(path)), "modified": _text(r.lnk_mtime), **_shortcut(r)}
    if failed:
        raise ValueError(f"{failed} shortcut files could not be read")


def _jump_lists(target) -> Iterator[dict]:
    from dissect.target.plugins.os.windows import jumplist
    from dissect.target.plugins.os.windows.lnk import parse_lnk_file
    failed = 0
    for suffix, reader in ((".automaticDestinations-ms", jumplist.AutomaticDestinationFile),
                           (".customDestinations-ms", jumplist.CustomDestinationFile)):
        for path in _files(target, ("users",), suffix):
            try:
                entries = reader(path.open(), path.name)
                for lnk in entries:
                    if r := parse_lnk_file(target, lnk, path):
                        yield {"user": _user_of(str(path)), "application": _text(entries.name) or _text(entries.id),
                               "modified": _text(r.lnk_mtime), **_shortcut(r), "path": str(path)}
            except Exception:
                failed += path.stat().st_size > 2048        # smaller: an empty list
    if failed:
        raise ValueError(f"{failed} Jump List files could not be read")


def _srum(records, fields: dict[str, str]) -> list[dict]:
    """SRUM has a row per program and hour; the sum per program says more."""
    total: dict[tuple, dict] = {}
    for r in records:
        if not r.app:
            continue
        ts = _text(r.ts)
        row = total.setdefault((str(r.app), _text(r.user)), {
            "path": str(r.app), "user": _text(r.user), "first_seen": ts, "last_seen": ts, "hours": 0, **dict.fromkeys(fields, 0)})
        row["first_seen"], row["last_seen"] = min(row["first_seen"], ts), max(row["last_seen"], ts)
        row["hours"] += 1
        for name, field in fields.items():
            row[name] += getattr(r, field) or 0
    return list(total.values())


def _srum_network(target) -> list[dict]:
    return sorted(_srum(target.sru.network_data(), {"bytes_sent": "bytes_sent", "bytes_received": "bytes_recvd"}),
                  key=lambda r: -r["bytes_sent"])


def _srum_programs(target) -> list[dict]:
    return _srum(target.sru.application(), {"bytes_read": "foreground_bytes_read", "bytes_written": "foreground_bytes_written"})


def _etl(target) -> Iterator[dict]:
    from dissect.etl.etl import ETL
    problems = []
    for path in _files(target, ("windows", "programdata"), ".etl"):
        n = 0
        try:
            for buffer in ETL(path.open()).buffers():
                for record in buffer:
                    event = record.event
                    if n >= MAX_ETL_ROWS:
                        break
                    values = event.event_values()
                    n += 1
                    yield {"file": str(path), "timestamp": _text(event.ts()), "provider": _text(event.provider_name() or event.provider_id()),
                           "type": _text(event.symbol()), "detail": " ".join(f"{k}={v}" for k, v in values.items())[:1000]}
                if n >= MAX_ETL_ROWS:
                    problems.append(f"{path.name}: only the first {MAX_ETL_ROWS} records")
                    break
        except Exception as e:
            problems.append(f"{path.name}: {type(e).__name__} after {n} records")
    if problems:
        raise ValueError("; ".join(problems[:5]))


READERS: dict[str, Callable] = {
    "prefetch": _prefetch, "amcache": _amcache, "amcache_drivers": _amcache_drivers, "pca_launches": _pca,
    "shimcache": _shimcache, "userassist": _userassist, "shellbags": _shellbags, "lnk": _lnk, "jump_lists": _jump_lists,
    "srum_network": _srum_network, "srum_programs": _srum_programs, "etl_records": _etl,
}


def read_windows(target, name: str, notes: dict, limit: int = MAX_ROWS) -> list[dict]:
    """All rows of one artifact. What was read before a problem is kept, and the
    problem goes into `notes`. A file that is not there is no problem."""
    from dissect.target.exceptions import PluginError
    rows: list[dict] = []
    try:
        for row in READERS[name](target):
            if len(rows) >= limit:
                note_limit(notes, name, f"stopped at the limit of {limit:,} rows", kept=limit)
                break
            rows.append(row)
    except PluginError:                     # "no such files on this computer"
        pass
    except Exception as e:
        logger.warning(f"{name}: {e}")
        note_limit(notes, name, f"reading stopped early: {type(e).__name__}: {e}")
    return rows


def browsers_of_image(target, notes: dict) -> dict[str, list]:
    """Browser databases of a disk image, copied out because SQLite needs a file."""
    found: dict[str, list] = {}
    with tempfile.TemporaryDirectory() as tmp:
        for root in ("sysvol/users", "/home", "/root", "/Users"):
            folder = target.fs.path(root)
            if not folder.exists():
                continue
            for base, _, names in os.walk(folder, onerror=None):
                for n in names:
                    if n.lower() not in ("history", "places.sqlite", "history.db"):
                        continue
                    original = f"{base}/{n}"
                    if not browser_of(original):
                        continue
                    copy = Path(tmp) / "db"
                    for suffix in ("", "-wal"):
                        source, to = target.fs.path(original + suffix), Path(f"{copy}{suffix}")
                        to.unlink(missing_ok=True)
                        if source.exists():
                            with source.open("rb") as i, to.open("wb") as o:
                                shutil.copyfileobj(i, o)
                    _add_browser(found, notes, copy, original)
    return found


def _add_browser(data: dict, notes: dict, file: Path, original: str) -> None:
    try:
        pages, downloads = read_browser(file, original)
    except Exception as e:
        note_limit(notes, "browser_history", f"{original} could not be read: {e}")
        return
    if len(pages) >= MAX_ROWS:
        note_limit(notes, "browser_history", f"{original}: only the newest {MAX_ROWS:,} pages")
    data.setdefault("browser_history", []).extend(pages)
    data.setdefault("browser_downloads", []).extend(downloads)


# ── Files inside a collection ─────────────────────────────────────────────

def read_collection(zf, names: list[str], data: dict) -> None:
    """Find the files above in the archive and add what they say to `data`."""
    windows: dict[str, str] = {}            # place on the Windows disk, lower case → name in the archive
    browsers: dict[str, str] = {}           # original path → name in the archive
    for name in names:
        path = unquote(name).replace("\\", "/")
        if name.endswith("/") or ".." in path.split("/"):
            continue
        on_drive, old = _ON_DRIVE.search(path), _OLD_HIVE.search(path)
        if browser_of(path) or browser_of(path.removesuffix("-wal")):
            browsers[path] = name
        elif on_drive and _WINDOWS_FILES.fullmatch(on_drive.group(1)):
            windows.setdefault(on_drive.group(1).lower(), name)
        elif old:
            windows.setdefault(f"windows/system32/config/{old.group(1).lower()}", name)
    if not windows and not browsers:
        return

    times = {str(r.get("path") or "").replace("\\", "/").lower(): r for r in data.get("copied_artifacts") or [] if isinstance(r, dict)}
    with tempfile.TemporaryDirectory() as tmp:
        def copy(name: str, to: Path) -> bool:
            size = zf.getinfo(name).file_size
            if size > MAX_FILE_BYTES:
                note_limit(data, name, f"not read: {size / 1e9:.1f} GB")
                return False
            to.parent.mkdir(parents=True, exist_ok=True)
            try:
                with zf.open(name) as i, to.open("wb") as o:
                    shutil.copyfileobj(i, o, 1 << 20)
                return True
            except Exception as e:
                note_limit(data, name, f"could not be read: {e}")
                return False

        for n, (path, name) in enumerate(browsers.items()):
            if path.endswith("-wal"):
                continue
            file = Path(tmp) / f"browser{n}" / "db"
            if copy(name, file):
                if f"{path}-wal" in browsers:
                    copy(browsers[f"{path}-wal"], Path(f"{file}-wal"))
                _add_browser(data, data, file, path)

        disk = Path(tmp) / "disk"
        for place, name in windows.items():
            if copy(name, disk / place):
                # The time a shortcut was last changed is when it was last used.
                try:
                    when = datetime.fromisoformat(str(times[f"c:/{place}"]["modified"]).replace("Z", "+00:00")).timestamp()
                    os.utime(disk / place, (when, when))
                except (KeyError, ValueError, OSError):
                    pass
        if windows:
            _read_windows_files(disk, windows, data)


def _read_windows_files(disk: Path, windows: dict[str, str], data: dict) -> None:
    from dissect.target import Target
    from dissect.target.filesystems.dir import DirectoryFilesystem
    (disk / "windows" / "system32").mkdir(parents=True, exist_ok=True)      # how a Windows disk is recognised
    try:
        target = Target()
        target.filesystems.add(DirectoryFilesystem(disk, case_sensitive=False))
        target.apply()
    except Exception as e:
        note_limit(data, "disk artifacts", f"could not be opened: {type(e).__name__}: {e}")
        return
    # Names were put in lower case to join "AppCompat" and "appcompat"; back to the original.
    original = {p: "C:\\" + _ON_DRIVE.search("/" + unquote(n).replace("\\", "/")).group(1).replace("/", "\\")
                for p, n in windows.items() if _ON_DRIVE.search("/" + unquote(n).replace("\\", "/"))}
    for name in READERS:
        # Velociraptor may have sent the same thing already parsed.
        if any(name in k.lower() and rows for k, rows in data.items() if not k.startswith("_")):
            continue
        rows = read_windows(target, name, data)
        for row in rows:
            for field in ("path", "file"):
                place = str(row.get(field) or "").replace("\\", "/").removeprefix("/").removeprefix("sysvol/").lower()
                if place in original:
                    row[field] = original[place]
                    if "user" in row and _user_of(original[place]):
                        row["user"] = _user_of(original[place])
        if rows:
            data[name] = rows
            logger.info(f"  {name}: {len(rows)} rows")
    read = sum(1 for p in windows if p.endswith(".pf"))
    if read > len(data.get("prefetch") or []):
        note_limit(data, "prefetch", f"{read - len(data.get('prefetch') or [])} of {read} files could not be read")
