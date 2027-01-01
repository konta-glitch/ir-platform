# IR Platform

Local-first incident response platform with AI-assisted analysis (local LLM
+ optional Claude escalation), Sigma + YARA detection, and an interactive
investigation agent.

> **Local-first by design.** The local LLM always sees real data. PII is
> redacted *only* at the cloud boundary (if/when something is escalated to
> Claude) and de-anonymized immediately on return.

## Repository layout

```
backend/            FastAPI service — analysis pipeline & engines
frontend/           React + Vite UI
collectors/         Standalone collection scripts for Windows, Linux and macOS
sigma_rules/        Sigma rules (built-in committed; curated sets fetched)
scripts/            Setup, install, diagnostic & build helpers
docs/               Setup guide, validation playbook
```

### Backend internals

```
backend/app/
├── main.py                 # FastAPI routes (thin — delegates to orchestrator)
├── orchestrator.py         # Pipeline coordinator (thin — delegates to services)
├── services.py             # Domain services: Incident, Pipeline, Escalation, Agent
├── models.py               # Pydantic models
│
├── detection/              # Modular forensic detection engine
│   ├── base.py             #   DetectionEngine core + routing table
│   ├── processes.py        #   process / service / scheduled-task detection
│   ├── network.py          #   network connections (ports, beaconing)
│   ├── dns_dga.py          #   DNS / DGA / tunneling
│   ├── eventlogs.py        #   Windows Event Log detection
│   ├── auth_patterns.py    #   authentication pattern analysis
│   ├── defender.py         #   Windows Defender (EVTX + MPLog)
│   ├── persistence.py      #   registry persistence + LNK
│   ├── execution_evidence.py  # Prefetch / Amcache / Shimcache / UserAssist
│   ├── file_anomalies.py   #   file metadata anomalies
│   ├── sysmon.py           #   Sysmon-specific detection
│   ├── textlogs.py         #   text/syslog detection
│   ├── yara_findings.py    #   YARA match interpretation
│   ├── behavior_correlation.py # cross-finding attack chains
│   ├── risk_scoring.py     #   process/entity risk aggregation
│   ├── clustering.py       #   group findings into one entity
│   └── generic.py          #   fallback for unrecognized artifacts
│
├── confidence_tiers.py     # How well each finding is proven (CONFIRMED … SUSPECTED)
├── adversarial_review.py   # Second LLM pass that tries to refute serious findings
├── investigation_chain.py  # Evidence → finding → review → conclusion, as a graph
├── html_chain.py           # That graph, drawn in the HTML report
├── export_scripts.py       # Full text of the scripts run on a host: python -m app.export_scripts <id>
├── finding_gates.py        # Checks in code on what the LLM claims
├── forensic_knowledge.py   # What each artifact proves (sheets in knowledge/)
├── evidence_store.py       # Hashing, read-only storage, verification of evidence
├── coverage.py             # What was and was not examined
├── row_store.py            # All parsed rows, searchable by the agent
├── accuracy.py             # Scoring against known answers (docs/ACCURACY.md)
├── vendor/                 # Third-party modules from TRUDI (MIT)
├── sigma_engine.py         # Sigma rule evaluation
├── yara_scanner.py         # YARA compilation + scanning
├── correlation_engine.py   # Timeline, process trees, frequency analysis
├── local_analyzer.py       # Local LLM (LM Studio) analysis
├── lm_client.py            # LLM transport client
├── cloud_escalator.py      # Claude API escalation for knowledge gaps
├── anonymizer.py           # PII redaction before any cloud call
├── investigation_agent.py  # LLM agent that queries artifacts interactively
├── image_analyzer.py       # Disk/memory image handling
├── collector.py            # Server-side collection coordination
├── database.py             # SQLite persistence
├── report_generator.py     # Markdown / structured report output
├── progress.py             # Pipeline progress tracking
├── structured_logging.py   # JSON structured logs
└── config.py               # Settings
```

## Quick start

```bash
cp .env.example .env
# edit .env: set ANTHROPIC_API_KEY if you want cloud escalation

docker compose up --build
```

- Backend:  `http://localhost:8000`
- Frontend: `http://localhost:5173`

### Detection rules

Both rulesets **auto-update in the background on container start** — Sigma
(Hayabusa) and YARA (YARA-Forge) alike. The update is best-effort: it never
blocks startup, and the platform works immediately on first boot from the
committed starter sets (`backend/yara_rules/starter_rules.yar` and
`sigma_rules/builtin_rules.yml`). Refresh cadence and the YARA package size
are configurable via env vars — see `.env.example`.

Large rulesets are **not committed**; the container fetches them itself. To
pull them manually (e.g. for local non-Docker dev, or to force a refresh):

```bash
./scripts/install-yara-rules.sh core        # ~5,100 curated YARA-Forge rules
./scripts/install-sigma-rules.sh hayabusa   # curated, low-FP Sigma rules
docker compose restart backend              # recompile rulesets
```

To force an update on next container start without waiting for the 24h
interval, set `YARA_FORCE_UPDATE=true` / `SIGMA_FORCE_UPDATE=true` in `.env`.

After `git pull`, restart the backend to run the new code (add `--build` with
`docker compose up -d` if dependencies or the frontend changed):

```bash
docker compose restart backend
```

## Collecting from a computer

Download the script on the **Collector** tab (or take it from `collectors/`), run
it on the examined computer and upload the archive it writes to the current folder.

| System | Command | Needs |
|---|---|---|
| Windows | `powershell -ExecutionPolicy Bypass -File ir_collect.ps1` (as Administrator) | PowerShell 5.1 |
| Linux | `sudo sh ir_collect.sh` | `sh`, `awk`, `tar` |
| macOS | `sudo sh ir_collect.sh`, with Full Disk Access for Terminal | nothing more |

| Windows | Linux, macOS | |
|---|---|---|
| `-Quick` | `--quick` | only the live state and persistence |
| `-CollectFiles` | `--collect-files` | also copies suspicious files, for YARA |
| `-Loki DIR` | `--loki DIR` | also scans all files and process memory with Loki-RS |
| `-AuditTrail` | `--audit-trail` | also lists every file on the disk |
| `-PrintConfig` | `--print-config` | only shows what would be collected |

What is covered: processes with their libraries (Windows) or open files, network,
shared folders, firewall rules, autostart, accounts, event logs and journal,
Prefetch, Amcache, Shimcache, UserAssist, shellbags, shortcuts, Jump Lists, SRUM,
ETL, browser history and downloads, names inside archives, and that mail,
calendars and SSH keys exist.

[Loki-RS](https://github.com/Neo23x0/Loki-RS) scans on the examined computer, where
the memory of its programs is. `./scripts/get-loki.sh windows-x86_64` puts it with
current rules in `tools/loki/`; take that folder along. On macOS it can scan files
but hardly any memory, and a full disk can take an hour or more.

Not collected: password hashes, saved passwords, cookies, private keys and the
content of mail. The archive does hold command history, visited pages, logins and
file names: get authorisation first. On Windows, files that the system keeps locked
are read from a temporary shadow copy, which is deleted afterwards; `-NoShadowCopy`
prevents that, and then Amcache and SRUM are missing.

What a script could not read is listed in the report under Data Coverage. CI runs
both scripts on real Windows, Linux and macOS machines and reads the results.

## Development

Set `IR_RELOAD=true` in `.env` to have the container pick up every code change
by itself. This stops an analysis that is running.

```bash
# Backend
cd backend
python -m venv venv && source venv/bin/activate   # venv\Scripts\activate on Windows
pip install -r requirements.txt
uvicorn app.main:app --reload

# Frontend
cd frontend
npm install && npm run dev
```

Diagnostics: `./scripts/diagnose.sh` (general) and
`./scripts/diagnose-sigma.sh` (rule loading). Build check: `./scripts/verify-build.sh`.

## Design principles

- **Thin orchestrator** — `orchestrator.py` only sequences calls; all logic
  lives in `services.py` and the engine modules.
- **One place for parsing** — `collector.py` turns every file of a collection
  into rows under an artifact key; detection only ever sees those rows.
- **Routing-table detection** — each detector is one file exposing
  `detect_*(engine, key, rows)`, wired in via a single `register_route(...)`
  call. `base.py`'s dispatch loop never changes as detectors are added.
- **Cloud-boundary anonymization only** — see the note at the top. If the local
  LLM cannot finish the anonymization, nothing is sent.
- **Severity is not proof** — severity says how bad it would be; the evidence
  tier says how well it is proven, counted from independent kinds of evidence.
- **The model proposes, code disposes** — ids, IOCs and verdicts from the LLM are
  checked before they are shown. A prompt is never the only safeguard.
- **No silent gaps** — a parser that skips or shortens anything calls
  `note_limit()`, and the report says so.

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add a detector, a parser,
or an API route.
