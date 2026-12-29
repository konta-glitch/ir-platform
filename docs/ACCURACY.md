# Measuring accuracy

A change to a rule can silently lose detections. Run this against a collection
whose answers you know, before and after the change.

```bash
docker compose exec backend python /app/scripts/accuracy.py \
    /app/collections/case.zip /app/collections/case.truth.json
```

It runs detection, Sigma, correlation and evidence tiers, without the language
model, so two runs on the same data give the same result.

## Ground truth

See `docs/ground-truth.example.json`. Each expected item says how to recognise
it: `mitre`, `category`, `title`, `evidence`. Every key given must match, and
within one key any listed value is enough. Prefer `evidence` values that exist
only in this case, such as a file name or address.

- Write the ground truth **before** looking at the tool's output.
- Set `exhaustive` to `true` only if the file lists everything there is to find.
  Precision is computed only then.
- Put normal activity of the environment (deployment tools, RMM) under
  `known_benign` to see false alarms.

## Many small logs at once

```bash
docker compose exec -T backend python /app/scripts/benchmark_evtx.py /app/collections/<folder>
docker compose exec -T backend python /app/scripts/benchmark_evtx.py /app/collections/<folder> --clean
```

The first counts how many attack logs give a finding. The second is for logs of
normal computers, where every finding is a false alarm. Run both: a change that
finds more attacks usually also raises more false alarms.

## Public data

| Source | What it is | Answers |
|---|---|---|
| EVTX-ATTACK-SAMPLES (sbousseaden, GitHub) | 278 attack logs | folder = tactic |
| EVTX-to-MITRE-Attack (mdecrevoisier, GitHub) | 293 attack logs | folder = technique |
| evtx-baseline (NextronSystems, GitHub releases) | logs of normal Windows | everything is a false alarm |
| Stolen Szechuan Sauce (dfirmadness.com) | domain controller and Windows 10, E01 | published |
| Data Leakage Case (NIST CFReDS) | Windows 7, insider, E01 | published PDF |

Do not tune a rule to one of these files. Keep one source aside and look at it
only to check the result.
Keep evidence out of the repository; `collections/` is git-ignored.
