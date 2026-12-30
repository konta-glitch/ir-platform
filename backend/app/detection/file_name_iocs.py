"""
detection/file_name_iocs.py — file names and paths known from earlier attacks.

The list is filename-iocs.txt of Neo23x0/signature-base (Florian Roth and
others, Detection Rule License 1.1), fetched next to the YARA rules. Without it
this detector does nothing. Each line is  REGEX;SCORE[;REGEX OF FALSE ALARMS]
and the comment above a group says which attack it comes from.

A name is a lead, not proof: anyone can give a file any name. So a match is at
most "medium"; other findings on the same file raise it.

Trying thousands of expressions on every path takes minutes. YARA looks for all
of them at once, and only its hits are checked with the exact expression.
"""
from __future__ import annotations

import logging
import os
import re
import warnings
from functools import lru_cache

logger = logging.getLogger(__name__)

MIN_SCORE = 60          # below it the list itself says "often harmless"
MEDIUM_SCORE = 75
MAX_LENGTH = 400        # longer texts are scripts, not paths
_BLOCK = 20_000         # paths looked at in one go


def _path() -> str:
    return os.path.join(os.environ.get("YARA_RULES_DIR", "/app/yara_rules"), "iocs", "filename-iocs.txt")


def _parse(lines) -> list[tuple]:
    """(expression, score, false alarms, group, text of the expression)."""
    out, group, fresh = [], "", True
    for line in lines:
        line = line.strip()
        if line.startswith("#"):
            text = line.lstrip("# ").rstrip("-= ")
            if text and (fresh or not group):
                group = text
            fresh = False
            continue
        if not line:
            fresh = True
            continue
        fresh = True
        parts = line.split(";")
        try:
            score = int(parts[1])
            if score < MIN_SCORE:
                continue
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                out.append((re.compile(parts[0]), score,
                            re.compile(parts[2]) if len(parts) > 2 and parts[2] else None, group, parts[0]))
        except (IndexError, ValueError, re.error):
            logger.debug(f"File name indicator skipped: {line[:80]}")
    return out


def _quick(rules: list[tuple]):
    """All expressions as one YARA rule; (compiled, numbers YARA cannot take)."""
    import yara

    def text(i: int) -> str:
        body, flags = rules[i][4], ""
        if body.startswith("(?i)"):
            body, flags = body[4:], " nocase"
        # Paths are joined with line breaks, so "$" and "^" mean something else here.
        body = re.sub(r"(?<!\\)\$$", "", body).removeprefix("^")
        body = re.sub(r"(?<!\\)/", r"\\/", body)
        return f"$r{i} = /{body}/{flags}"

    def build(numbers):
        return yara.compile(source="rule names { strings:\n" + "\n".join(map(text, numbers)) + "\ncondition: any of them }")
    good, slow = [], []
    for i in range(len(rules)):
        if re.search(r"(?<![\\\[])[$^](?!$)", rules[i][4].removeprefix("(?i)").removeprefix("^")):
            slow.append(i)                      # an anchor in the middle
            continue
        try:
            build([i])
            good.append(i)
        except yara.Error:
            slow.append(i)
    return (build(good) if good else None), slow


@lru_cache(maxsize=2)
def _load(path: str, changed: float) -> tuple:
    with open(path, encoding="utf-8", errors="ignore") as fh:
        rules = _parse(fh)
    try:
        quick, slow = _quick(rules)
    except Exception as e:
        logger.warning(f"File name indicators are off: {e}")
        return [], None, []
    logger.info(f"File name indicators: {len(rules)} loaded, {len(slow)} checked one by one")
    return rules, quick, slow


def _hits(rules, quick, slow, paths: list[str]):
    """(path, rule) for every real match."""
    raw = [p.encode("utf-8", "replace") for p in paths]
    starts, position = [], 0
    for r in raw:
        starts.append(position)
        position += len(r) + 1
    seen = set()
    from bisect import bisect_right
    for match in (quick.match(data=b"\n".join(raw)) if quick else ()):
        for string in match.strings:
            number = int(string.identifier[2:])
            for instance in string.instances:
                seen.add((bisect_right(starts, instance.offset) - 1, number))
    seen.update((i, n) for n in slow for i in range(len(paths)))
    for i, n in sorted(seen):
        expression, _, harmless, _, _ = rules[n]
        if expression.search(paths[i]) and not (harmless and harmless.search(paths[i])):
            yield paths[i], rules[n]


def _is_path(value) -> bool:
    return (isinstance(value, str) and 4 < len(value) <= MAX_LENGTH and "\n" not in value
            and ("\\" in value or value[0] == "/"))


def detect_file_name_iocs(engine, key: str, rows: list[dict]) -> None:
    path = _path()
    try:
        rules, quick, slow = _load(path, os.path.getmtime(path))
    except OSError:
        return
    if not rules:
        return
    first: dict[str, int] = {}
    for idx, row in enumerate(rows):
        if isinstance(row, dict):
            for value in row.values():
                if _is_path(value):
                    first.setdefault(value.strip('"').rstrip("\\/"), idx)
    paths = list(first)
    for start in range(0, len(paths), _BLOCK):
        for found, (_, score, _, group, text) in _hits(rules, quick, slow, paths[start:start + _BLOCK]):
            name = re.split(r"[\\/]", found)[-1]
            engine._add_finding(
                "known_file_name", "medium" if score >= MEDIUM_SCORE else "low",
                f"File name known from earlier attacks: {name[:80]}",
                f"'{found}' fits the list signature-base" + (f" ({group[:150]})" if group else "")
                + ". A name alone proves nothing; check the signature and the hash of the file.",
                key, {"row_index": first[found], "path": found, "name": name, "indicator": text[:200],
                      "rule_author": "Neo23x0/signature-base (Florian Roth), DRL 1.1"},
                score=score - 15, mitre="T1588.002")
