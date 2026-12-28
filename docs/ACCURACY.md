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

Public cases with published answers: NIST CFReDS (Data Leakage, Hacking Case).
EVTX-ATTACK-SAMPLES has no answer key, but its folder names give the tactic.
Keep evidence out of the repository; `collections/` is git-ignored.
