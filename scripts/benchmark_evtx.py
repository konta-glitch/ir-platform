#!/usr/bin/env python3
"""How much of a folder of event logs does the detection recognise?

  docker compose exec -T backend python /app/scripts/benchmark_evtx.py /app/collections/<folder>
  ... --clean     the logs are from normal computers: list the false alarms

Runs detection, Sigma, correlation and evidence tiers on each .evtx by itself,
without the language model. If a folder or file name has a technique (T1003.001),
it also counts how often that technique was named.

A finding in an attack log is not proof that the attack was understood, and
public Sigma rules were partly written from the same public samples. Use the
numbers to compare two versions, not as an accuracy to quote.
"""
import argparse
import asyncio
import json
import logging
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

for candidate in (Path(__file__).resolve().parent.parent / "backend", Path("/app")):
    if (candidate / "app" / "sigma_engine.py").exists():
        sys.path.insert(0, str(candidate))
        break

SERIOUS = ("critical", "high", "medium")


async def findings_of(path: Path, sigma) -> tuple[int, list[dict]]:
    from app.collector import CollectorManager
    from app.confidence_tiers import assign_tiers
    from app.correlation_engine import CorrelationEngine
    from app.detection_engine import DetectionEngine
    from app.services import PipelineService
    data = (await CollectorManager().process_upload(str(path)))["data"]
    rows = sum(len(v) for k, v in data.items() if isinstance(v, list) and not k.startswith("_"))
    if not rows:
        return 0, [{"unreadable": True}] if "could not be read" in str(data.get("error")) else []
    result = (await PipelineService(DetectionEngine(), sigma, CorrelationEngine()).run(data))["detection_result"]
    assign_tiers(result["findings"], data)
    for f in result["findings"]:
        events = data.get(f.get("artifact")) or []
        index = f.get("evidence", {}).get("row_index")
        if isinstance(index, int) and index < len(events):
            f["_event"] = events[index]
    return rows, result["findings"]


def _what(finding: dict) -> str:
    """What set the finding off. A Sigma description only explains the rule."""
    if not finding["title"].startswith("Sigma: "):
        return finding.get("description", "")
    event = finding.get("_event", {})
    wanted = ("event_id", "Image", "CommandLine", "ParentImage", "SourceImage", "TargetImage", "GrantedAccess",
              "ImageLoaded", "TargetObject", "Details", "TargetFilename", "PipeName", "ServiceName", "ImagePath",
              "TargetUserName", "ScriptBlockText", "Data")
    return "; ".join(f"{k}={str(event[k])[:90]}" for k in wanted if event.get(k))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("folder", type=Path)
    parser.add_argument("--clean", action="store_true", help="normal computers: everything found is a false alarm")
    parser.add_argument("--rules", default=None, help="Sigma rules folder (default: the platform's)")
    parser.add_argument("--json", type=Path, help="also write every result to this file")
    args = parser.parse_args()
    logging.disable(logging.CRITICAL)
    from app.sigma_engine import SigmaEngine
    sigma = SigmaEngine(args.rules) if args.rules else SigmaEngine()
    print(f"Sigma rules: {sigma.load_rules()}")
    files = sorted(p for p in args.folder.rglob("*") if p.suffix.lower() == ".evtx")
    if not files:
        print(f"No .evtx files in {args.folder}", file=sys.stderr)
        return 1

    groups, titles, results, examples = defaultdict(lambda: [0, 0]), Counter(), [], {}
    labelled = named = empty = broken = events = 0
    for n, path in enumerate(files, 1):
        rows, found = asyncio.run(findings_of(path, sigma))
        events += rows
        if not rows:
            broken += bool(found)
            empty += not found
            found = []
        name = path.relative_to(args.folder)
        # Authors often clear the log just before they record an attack. That is
        # their preparation, not the attack, unless the sample is about it.
        about_clearing = args.clean or re.search(r"clear|1102|_104|T1070", str(name), re.I)
        serious = [f for f in found if f["severity"] in SERIOUS
                   and (about_clearing or not re.search(r"log (?:was )?cleared", f["title"], re.I))]
        group = groups[name.parts[0] if len(name.parts) > 1 else "(top)"]
        group[0] += 1
        group[1] += bool(serious)
        for f in serious:
            titles[f["severity"], f["title"]] += f.get("occurrences", 1) if args.clean else 1
            examples.setdefault((f["severity"], f["title"]), f"{name.name}: " + _what(f))
        label = re.search(r"T\d{4}", str(name))
        if label:
            labelled += 1
            named += any(str(f.get("mitre") or "").startswith(label.group()) for f in found)
        results.append({"file": str(name), "events": rows, "findings": [
            {k: f.get(k) for k in ("severity", "tier", "mitre", "title")} for f in found]})
        print(f"\r{n}/{len(files)}", end="", file=sys.stderr)
    print(file=sys.stderr)

    hit = sum(v[1] for v in groups.values())
    print(f"Files: {len(files)}, events: {events:,}, empty logs: {empty}, unreadable: {broken}")
    print(f"Files with a medium, high or critical finding: {hit} ({hit / len(files):.0%})")
    if labelled and not args.clean:
        print(f"Named technique found: {named} of {labelled} ({named / labelled:.0%})")
    print()
    for group, (total, found) in sorted(groups.items()):
        print(f"  {group:45} {found}/{total}")
    print("\nFalse alarms to look at first:" if args.clean else "\nMost frequent findings:")
    for (severity, title), count in titles.most_common(60 if args.clean else 25):
        print(f"  {count:6}  {severity:8}  {title}")
        if args.clean:      # what set it off, to tell a bad rule from odd software
            print(f"                    {' '.join(examples[severity, title].split())[:260]}")
    if args.json:
        args.json.write_text(json.dumps(results, indent=1, ensure_ascii=False), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
