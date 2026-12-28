#!/usr/bin/env python3
"""Score the detection engine on a collection with known answers.

  docker compose exec backend python /app/scripts/accuracy.py \\
      /app/collections/case.zip /app/collections/case.truth.json [--min-recall 0.9]

Runs detection, Sigma, correlation and evidence tiers — no language model, so
the result is repeatable and takes no GPU time. Prints a Markdown report; with
--min-recall it exits with 1 when recall is lower, for use in CI.
Ground-truth format: see backend/app/accuracy.py and docs/ACCURACY.md.
"""
import argparse
import asyncio
import json
import sys
from pathlib import Path

for candidate in (Path(__file__).resolve().parent.parent / "backend", Path("/app")):
    if (candidate / "app" / "accuracy.py").exists():
        sys.path.insert(0, str(candidate))
        break

from app.accuracy import compare, to_markdown, validate  # noqa: E402
from app.collector import CollectorManager  # noqa: E402
from app.confidence_tiers import assign_tiers  # noqa: E402
from app.correlation_engine import CorrelationEngine  # noqa: E402
from app.coverage import limits_text  # noqa: E402
from app.detection_engine import DetectionEngine  # noqa: E402
from app.services import PipelineService  # noqa: E402
from app.sigma_engine import SigmaEngine  # noqa: E402


async def detect(collection: str) -> dict:
    manager = CollectorManager()
    load = manager.process_upload_dir if Path(collection).is_dir() else manager.process_upload
    data = (await load(collection))["data"]
    if "error" in data:
        sys.exit(f"Could not read {collection}: {data['error']}")
    sigma = SigmaEngine()
    print(f"Sigma rules loaded: {sigma.load_rules()}", file=sys.stderr)
    result = (await PipelineService(DetectionEngine(), sigma, CorrelationEngine())
              .run(data))["detection_result"]
    assign_tiers(result["findings"], data)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("collection", help="ZIP, file or folder to analyse")
    parser.add_argument("ground_truth", help="JSON file with the known answers")
    parser.add_argument("--json", action="store_true", help="print JSON instead of Markdown")
    parser.add_argument("--min-recall", type=float, default=None)
    args = parser.parse_args()

    truth = json.loads(Path(args.ground_truth).read_text(encoding="utf-8"))
    try:
        validate(truth)   # before the slow part
    except ValueError as e:
        sys.exit(f"Ground truth is not valid: {e}")
    detection = asyncio.run(detect(args.collection))
    result = compare(detection["findings"], truth)
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(to_markdown(result))
        gaps = limits_text(detection.get("coverage", {}))
        if gaps:
            print("## Data that was not fully examined\n\n" + gaps)
    if args.min_recall is not None and result["recall"] < args.min_recall:
        sys.exit(1)


if __name__ == "__main__":
    main()
