# CLAUDE.md — SentinelAI

Context for AI assistants working in this repository.

**Read PROGRESS.md at the start of every session and update it at every commit.**

## Project

**SentinelAI — Autonomous AI-Powered Security Operations Center (SOC).** A
research-oriented platform for AI-assisted cybersecurity investigation,
built in phases.

| Phase | Scope | Status |
|-------|-------|--------|
| 1 — Data foundation | Load CSV/JSON/JSONL, validate, normalize to a canonical schema, data-quality report | **Done** |
| 2 — Study foundation | Deterministic metrics, AIT-ADS alert schema and loader, alert-source variants, case units and case-level scoring | **Done**: metrics, M2 loader, M3 variants + frozen split, M4 cases + case scoring + dev ceilings, M4b noise controls + baselines + claim kinds, M4b decisions (nearest-time noise fallback, event_label headline, k = 5/10/matched, frozen detector order, pilot truncation side by side) |
| 2b — CICIDS2017 detection baselines | Feature matrices, leakage-safe splits, baseline classifier | **Optional, off the critical path** (only after the pilot, if the user asks) |
| 3 — SentinelAI pipeline | The original plan (user decision 2026-11-07): ingest -> normalize -> detection layer -> correlation -> ATT&CK RAG -> multi-agent investigation -> evidence verification -> report -> human approval -> demo UI; the paper measures the detector-conditioned study on top of it | **In progress**, milestone by milestone (roadmap below) |

### Roadmap (phase 3)

The M7-M12 milestones are now delivered inside waves (pace rule below):
M7 RAG and M8 multi-agent + verifier -> Wave C; M9 correlation -> Wave B3;
M10 reports + approval and M11 UI -> Wave D; M12 held-out + statistics -> Wave E.
Held-out scenarios stay untouched until Wave E.

**Pace (user decision 2026-11-07, replaces "build only the next milestone"):
build wave by wave; inside a wave, each sub-milestone is its own tested,
committed unit; stop only at a gate or a blocker.** Waves map the 5-stage
SentinelAI architecture: A = platform foundation (ingestion, storage, API),
B = detection and analysis (Sigma, ML, ATT&CK/IOC, triage/correlation),
C = multi-agent investigation (RAG, LangGraph, verifier, matched-budget
pilot; **GATE: stop and report the pilot numbers**), D = outputs and
operations (reports, approvals, UI, copilot, feedback, metrics), E = held-out
runs and statistics (**only after the user says go**). Kafka, vector
databases, PostgreSQL, OpenSearch and MinIO are now authorized, each behind
an interface with an in-process fallback. Every other rule stands: tests
first, pytest + mypy clean, CLAUDE.md updated in the same commit as code,
real numbers only, dev scenarios only until Wave E, held-out guard stays,
secrets only from the environment, no paid APIs. Cut order if time runs
short (first to last): Copilot chat, Jira, compliance extras, Grafana
dashboards, OpenSearch, Kafka. Never cut: the study pipeline, the
multi-agent comparison, the verifier, statistics.

| Wave / unit | Status |
|-------------|--------|
| M5 | **Done** (FakeClient only; no real model run yet) |
| M6 | Case selection options **done** (`run-agent --select reachable`, `--case-id`). 2-case smoke test + gated mini-pilot **blocked: no local model** (Ollama + `qwen2.5:7b-instruct` approved, download paused: slow internet) |
| A | **Done, merged** (PR #3): replay collector, stream (in-memory / Kafka), enrichment, batched consumer, SQLite / PostgreSQL storage with migrations, separate truth area, FTS5 / OpenSearch, local / MinIO objects, FastAPI + JWT + RBAC + audit, Prometheus metrics, docker-compose `lite`/`full` |
| B1 | **Done**: ATT&CK KB from local STIX + deterministic alert mapping (Wazuh native ids, then `RULE_TABLE`), IOC store + matcher, OTX/MISP/VirusTotal disabled stubs with a labelled synthetic sample |
| B2 | **Done**: Sigma engine over alert evidence lines (`app/detection/sigma_engine.py`; 90/256 rules compile, the rest skipped by counted reason), `Detector.SIGMA` as a platform detector (not a study variable), single label door `app/detection/labels.py`, frozen-sections hash test |
| B3 | **Done**: `app/detection/triage.py` (label-free): existing dedup kept, entities host/src-IP, union-find grouping with gap 300 s (inclusive), first-match severity table H1-L1, incidents via `put_incident` with timeline; CLI `triage`, API `POST /incidents/build` (RBAC `incident.build`, audited); descriptive dev check (labels.csv phase overlap) in `triage_report.py` only. **Fix 2026-11-10:** span cap `max_span_seconds` (default 3600 s; `--no-span-cap` for the old behaviour) cuts long chains into segments with `chain_id` + `segment`; optional per-entity-kind gaps |
| B4 | **Done**: ML detection baselines on AIT-ADS dev scenarios (`app/detection/features.py` label-free, 12 pinned features; `ml_baselines.py`: IsolationForest contamination=auto + HistGradientBoosting, seed = variants.seed; **fixes 2026-11-10:** cross-scenario both ways is the primary split, leave-one-phase-out per scenario replaces the 60/40 time split, permutation importances (HistGB, cross splits), ablation feature set `no_detector_rule_id`; labels only via `dev_labels`). CLI `ml-baselines`. XGBoost installed but unused. CICIDS2017 not available |
| C1 | **Done**: ATT&CK RAG: `app/rag/` (chunks, offline bge-small via fastembed, SQLite vector table / pgvector, retriever), `search_attack` tool (`agent/rag_tool.py`), frozen relevance set `experiments/rag/attack_relevance_set.json` (25 queries, committed before the first run). Measured recall@1/3/5 = 0.28 / 0.48 / 0.56 (dense). **Fix 2026-11-10:** BM25 (`rag/lexical.py`) + `mode` dense/lexical/hybrid (alpha 0.5 fixed a priori); hybrid measured 0.48 / 0.68 / 0.68 on the same set (small, already tried against) |
| C2 | **Done**: evidence verifier (`agent/verifier.py`: drops and counts unsupported citations/claims), multi-agent tools + shared memory (`agent/multi_tools.py`: repository memory table + vector memory), LangGraph supervisor with six agents (`agent/graph.py`), same per-case budgets as M5 with a hard stop; FakeClient tests for every edge, budgets, failure paths, leaks |
| C3 | **Done (code)**: matched-budget runner (`agent/matched.py`: single vs graph, same cases, same budgets, same verifier, scored before and after the verifier next to the same baselines), CLI `rag-index`, `rag-eval`, `pilot-estimate`, `run-matched`, `run-pilot` (`app/cli_wave_c.py`). **2026-11-10:** pilot config in study.json (`pilot.variants` = wazuh, suricata, aminer, fused, oracle, noise-wazuh; `select` reachable; `retrieval` hybrid; spread first): 12 runs, 168 cases x 2 arms = 336 case runs, token bound 13,440,000; resumable runs (`--resume`, `run-pilot` always). **Dev pilot run 2026-11-12/13 (12/12); gate 2026-11-13 = FAIL** (`results/PILOT_GATE.md`: stop rule tripped in 2 graph cells; graph repair message defect reported, not fixed). **Fixes 1-2 2026-11-13** (user's go): graph repair message per node (`graph.repair_message`), graph brief asks only report_generation for a final answer, output cap 20 ids / 10 claims in both final-answer prompts (m5-v3, wave-c-v2); dev pilot re-run (2026-11-13: FAIL in one cell, rm wazuh single 3/14, claim `kind` = field name). **Fix 3 2026-11-15** (user's go): one line under the single prompt's final-answer form, `KIND_RULE` (m5-v4); graph prompts unchanged (wave-c-v2, `PROMPTS_SHA256` pinned in `test_prompt_fix_3_kind_line_in_the_single_prompt_only`). m5-v4 never piloted. **C1 2026-11-15** (user's option a): single agent gets the graph's `search_attack` (`CaseToolkit(attack=)`, same `AttackSearchTool`), prompt **m5-v5** (m5-v4 text kept as `SYSTEM_PROMPT_M5_V4`, sha256 pinned); shared notes stay graph-only; `manifest.tool_access`; methodology section "Investigation arms and tool access". `pilot-preflight` (`study/preflight.py`). Dev re-pilot on m5-v5 pending (Windows + Ollama), then re-gate with `--prompt-version m5-v5`. No freeze, no held-out until a PASS |
| D | **Offline parts done (2026-11-10)**: `app/outputs/` reports (JSON body, CSV, PDF via reportlab; timeline, citations, ATT&CK techniques, playbook recommendations), approval workflow + gated simulated executor (`action.execute`, four-eyes, once only, migration 0002), feedback API + `feedback-report` (no retraining), `POST /copilot/ask` (M5 tools + verifier), Grafana dashboard JSON, `docs/security-notes.md`, Jira disabled stub. **React console built 2026-11-10** (user's go before the pilot gate): `frontend/` (React 19 + TypeScript + Vite 8, plain CSS tokens, no UI kit), screens Incidents, Alerts, Approvals, Reports, Ask, Audit, Sign in; design authority `frontend/DESIGN.md`; API additions `GET /scenarios` and verifier detail in copilot answers. Findings/Ask verified only in the model-offline state. **Console v2 2026-11-12** (`phase3/wave-d-ui-v2`): own SVG chart module (`frontend/src/lib/scale.ts`, `graph.ts`, `charts/`), sign-in with pipeline schematic, Overview (status row, alerts over time, queue, ATT&CK heat strip, top entities, detector comparison, kill chain, filtered table), Entity, incident summary strip + ATT&CK lanes + entity graph, Alerts facets / saved filters / CSV, report preview + d2 PDF charts, Approvals rules + trail, Audit chart, Executive, Study (results files only; empty until a real run), Settings, Users, notifications, global search; backend `app/api/console.py` + `app/outputs/analytics.py` + `graph_layout.py`, migration 0003 |
| E-UI (explainable console) | **Done 2026-11-13** (`phase3/wave-e-explainable-ui`, user's go; pilot untouched): glossary (`frontend/src/content/glossary.ts`, 41 terms) + `<Term>` tooltips, About page (Professor demo mode landing), 6-stop tour, help chat (`/copilot/ask` `mode: "explain"`, glossary fallback offline), Overview in two layers, deterministic "What happened", folded alert repeats (`GET /alerts/runs`), distinct incident labels (`main_host` / `main_ip`), graph labels without overlap (console + PDF), data vs created dates, Study explained and split pilot / final / ad hoc. DESIGN.md section 12 |
| F-UI (motion console) | **Done 2026-11-13** (`phase3/wave-f-motion-ui`, user's go; pilot untouched): mission-control layer + motion system (`frontend/src/motion.css`, `components/motion.tsx`, `lib/motion.ts`), About as a scroll story (animated pipeline, live counters, sticky stepper, interactive study diagram, verifier demo on a labelled SAMPLE, tilt cards), Overview counters / chart draw-in / glowing look-first cards, floating help chat (`HelpChat.tsx`, `lib/chat.ts`, bottom sheet on phones) with `GET /copilot/status` (probe, no generation). DESIGN.md section 13 |
| G-UI (palette) | **Done 2026-11-13** (`phase3/wave-g-palette`, user's go; pilot untouched): blue palette replaced by "warm graphite + phosphor lime" in `frontend/src/tokens.css` (lime only for logo, active nav, primary button, focus, chat button, links); severity red / amber / warm slate, `--verified` teal-green, detector hues copper / rose / sea green spread over lightness; warm grain replaces the blue grid; glows only on High and the chat button; PDF detector colours follow the light tokens. Tests: `lib/palette.test.ts` (CVD OKLab distances, no raw colour outside tokens.css, no blue hue in it). DESIGN.md section 14 |
| H-UI (premium console) | **Done 2026-11-15** (`phase3/wave-h-premium`, user's go; pilot untouched): restraint pass over the whole console. Grain, glass, glow, pulse, shimmer, tilt, count-up and gradients removed; lime accent replaced by ink (neutral); Geist + Geist Mono (`@fontsource-variable`, self-hosted); stylesheets split into `base`, `system`, `shell`, `dash`, `work`, `about`; base components `PageHeader`, `Page`, `Section`, `Tabs`, `Kpi`, `DefGrid`, `Disclosure` on every screen; grouped collapsible rail (`lib/nav.ts`), Ctrl+K command palette, About as a product page (`components/about/`, `lib/flow.ts`), phone-width columns (`components/narrow.ts`). Tests: `lib/guard.test.ts` (banned effects, non-token sizes / radii / durations), `nav`, `flow`. DESIGN.md rewritten (sections 1-12) |
| Demo | **Ready 2026-11-15** (`phase3/demo-ready`): `DEMO.md` (start commands, accounts, 7-minute path); cold start walked end to end (chat online, PDF export, Study pilot labels). Study shows one prompt revision per study part (`prompt_revision` from the API, latest by default, like `study-stats`) |
| I-XAI (explain agent decisions) | **Done 2026-12-10** (`phase3/wave-i-xai`, user's go; pilot untouched): `app/study/case_explain.py` + `GET /study/runs/{id}/cases[/{n}/explain]`; Study page "Explain a case" (`frontend/src/components/CaseExplain.tsx`): per arm the agents that ran, every step in order (route, tool call + result excerpt, note, final, bad reply, repair), findings, claims kept / dropped with the verifier's reason, a deterministic summary sentence. Read from run files only, no model; no case kind / phase / per-case score. Ran over all 336 pilot case runs without error |
| About architecture | **Done 2026-12-10** (on `phase3/wave-j-live`, user's request): About section "System architecture", an n8n-style node canvas of every real part (`frontend/src/components/about/ArchitectureFlow.tsx`, data `content/architecture.ts`, geometry `lib/arch.ts` tested), one run on first view (no loop, per the style guard), Replay, tile inspector with module paths. DESIGN.md section 7 |
| J (live ingestion) | **In progress 2026-12-10** (`phase3/wave-j-live`, user's go; pilot untouched): Wazuh agent on a consenting teammate's laptop -> Wazuh manager 4.14.11 in WSL Ubuntu -> `app/platform/live.py` (`WazuhTailCollector` tails `alerts.json`, same AIT-ADS Wazuh mapping, scenario `live`) -> store -> triage rebuild. CLI `live-ingest`. Live alerts have no ground truth: platform demo, never study data. Console: Live tag + source text (`frontend/src/lib/live.ts`), `/scenarios` re-read every 10 s, Overview / Executive reload themselves, work screens show "+N new · Refresh". Live triage groups by Wazuh agent name (`TriageConfig(agent_entity=True)`; first rebuild 789 -> 4 incidents). **Where we stand (2026-12-10 evening):** code done and committed (backend 544 tests, frontend 84, mypy / tsc / build clean); this laptop's side done (manager, enrolment password, firewall, `live-ingest` into `data/processed/ui-dev`, checked with real manager alerts); the teammate's agent `teammate-laptop` is **enrolled and Active** (alerts stored, grouped into incidents by agent name). **User decision 2026-12-10: keep WSL mirrored networking for now**, although it is the leading suspect for a blue screen and for blocked localhost ports (gotchas); the fallback is NAT mode + `netsh portproxy` for 1514/1515 (admin). Not pushed, no PR yet |
| C2 (product investigations) | **Done 2026-11-15**: `agent/investigation.py`, `api/investigations.py`, migration 0004, Incidents tab "Investigate" (`components/Investigation.tsx`, `lib/investigation.ts`); single agent or graph on a stored incident, steps / verifier / ATT&CK retrieved persisted and shown; copilot stays the one-question single agent below it. Checked in the browser against the real API with a scripted stub model (plumbing only) |
| C4/C5 (detection) | **Done (code) 2026-11-15**: Sigma per-rule coverage funnel (`detection/sigma_coverage.py`: compiled -> applicable -> evaluated -> matched, skipped with reason; per-rule usefulness by event_label in the `sigma` CLI); ML model comparison in `ml-baselines` (`COMPARISON_MODELS` + logistic regression / random forest, accuracy, FPR, PR-AUC, ROC-AUC, timing, `no_host_counts` ablation); operational bundle `ml-train` / `ml-score` (`detection/ml_model.py`, sha256-checked joblib, migration 0005 `ml_scores`, `GET /incidents/{id}/ml`, incident header line; never changes severity). Real-data numbers pending (Windows) |
| C6 (correlation) | **Done 2026-11-15**: `triage.correlation` adds `detail.correlation` to every incident (links the union-find used, by entity kind; shared indicators; source IPs; max link gap vs limit; cross-detector links; strength strong / moderate / weak / single alert as a rule, not a probability; segment note). Grouping and incident ids unchanged. Console: "Why these alerts are together" in the incident header (incidents built earlier say "rebuild") |
| M6/M7 (RAG eval, security) | **Done 2026-11-15**: `rag-eval` adds per-query outcome (`hit@k`, `related_only`, `miss`, `expected_not_in_kb`), MRR, latency; RAG-vs-no-RAG = `run-matched --no-retrieval` (both arms) as exploratory dev material (methodology). `auth.LoginLimiter` (5 failures / 300 s per username -> 429, audited); `tests/test_security.py` (login limit, SQL-injection strings, injected log text) |
| M10 (end to end) | **Done 2026-11-15**: `tests/test_e2e_workflow.py` runs ingest -> store -> Sigma -> ML train/score -> triage (API) -> graph investigation (API, scripted FakeClient) -> report with the investigation -> four-eyes approval -> simulated execution -> audit on the synthetic sample, checking ids at each stage; a failed investigation cannot feed a report (409). `POST /reports` takes `investigation_id` (re-verified; same incident only); console button "Write report with this investigation" |
| E | The user's go came 2026-11-12 (see F) |
| F (final runs) | **Tooling done 2026-11-12** (branch `phase3/final-runs`): `study/stats.py` (paired bootstrap, Holm; family in `experiments/config/statistics.json`), `study/freeze.py` (`protocol-freeze`, `--allow-held-out` only with a matching freeze, logged), `study/final_runs.py` (plan `experiments/config/final_study.json`: phases i spread r1, ii spread r2-3, iii earliest r1; per-scenario checkpoints), `study/paper_assets.py` (`export-paper-assets` -> `results/`); the user's go of 2026-11-12 covers pilot, freeze and held-out. Model: `sentinel-qwen2.5-7b-32k` (qwen2.5:7b-instruct + num_ctx 32768) on Ollama 0.40.15; smoke test done, single prompt m5-v2 (revision 1) |

**Where we stopped (2026-11-09) and what comes next:** see the last section of
`docs/session-notes.md` ("Final report, 2026-11-09"). In short: Waves B2-B4 and
the Wave C code are done offline; resume the paused downloads (Ollama + model,
npm, Docker images) when the internet allows; then run the M6 smoke test, the
matched-budget Wave C pilot, and stop at the gate. The B4 60/40 split question is
resolved (replaced by leave-one-phase-out, 2026-11-10).

Nested rules: `backend/CLAUDE.md`, `infra/CLAUDE.md`, `frontend/CLAUDE.md` (with
`frontend/DESIGN.md` as the design authority). This file is the index.

## Commands

Run from `backend/` with the repo's `.venv` (Windows; Git Bash paths shown):

```bash
cd backend
../.venv/Scripts/python.exe -m pytest          # all tests (synthetic data, no network)
../.venv/Scripts/python.exe -m mypy            # strict mode over app/
../.venv/Scripts/python.exe -m app.main ingest ../data/samples/synthetic_cicids2017_format.csv \
    --mapping cicids2017 --dataset-name synthetic-cicids2017-format

# AIT-ADS: one scenario -> data/processed/<scenario>.{alerts,alerts.rejected,ground_truth}.jsonl
#          + <scenario>.alerts.quality.json  (real files: see "AIT-ADS" below)
../.venv/Scripts/python.exe -m app.main ingest-alerts --data-dir ../data/raw/ait_ads --scenario russellmitchell
# synthetic sample (needs explicit label paths and a synthetic dataset name)
S=../data/samples/synthetic_ait_ads
../.venv/Scripts/python.exe -m app.main ingest-alerts --data-dir $S --scenario synthetic \
    --labels $S/synthetic_labels.csv --event-labels $S/synthetic_alerts.txt \
    --dataset-name synthetic-ait-ads-format --no-output

# M3: variants + dev triage table (DEV scenarios only; reads
# data/processed/<scenario>.{alerts,ground_truth}.jsonl written by ingest-alerts,
# writes data/processed/variants/<scenario>/). Random controls come from study.json.
../.venv/Scripts/python.exe -m app.main variants --scenario russellmitchell
# M4/M4b: cases + per-variant coverage ceilings + deterministic baselines (DEV only;
# also reads ../data/raw/ait_ads/labels.csv, writes data/processed/cases/<scenario>/)
../.venv/Scripts/python.exe -m app.main cases --scenario russellmitchell
# M5: single tool-using agent on dev cases (attack/benign interleaved; writes
# data/processed/runs/<run_id>/). --dry-run prints the token/cost bound and calls nothing.
../.venv/Scripts/python.exe -m app.main run-agent --scenario russellmitchell --variant fused --limit 2 --dry-run
# real model: set SENTINEL_LLM_BASE_URL + SENTINEL_LLM_MODEL (and the key in
# SENTINEL_LLM_API_KEY for a hosted API) -- only with the user's explicit approval
# scripted demo without a model: --fake-responses replies.json (JSON list of reply strings)
# M6 selection: --select reachable (attack cases on alert-reachable phases + their benign
# matches) or --case-id <id> (repeatable)

# Wave A platform: replay a DEV scenario into the stores (SQLite fallback in data/platform/,
# or PostgreSQL / OpenSearch / Kafka via SENTINEL_DB_URL / SENTINEL_SEARCH_URL / SENTINEL_KAFKA)
../.venv/Scripts/python.exe -m app.main platform-ingest --scenario russellmitchell
# B2: Sigma rules over alert evidence lines (DEV only; writes data/processed/sigma/), then the
# dev detection baseline with labels from the platform truth area (needs platform-ingest first)
../.venv/Scripts/python.exe -m app.main sigma --scenario russellmitchell
# B3: incidents from the stored alerts (needs platform-ingest; --include-sigma adds the sigma file)
../.venv/Scripts/python.exe -m app.main triage --scenario russellmitchell --gap-seconds 300
# B4: ML detection baselines (dev scenarios; labels from the truth area; writes data/processed/ml/)
../.venv/Scripts/python.exe -m app.main ml-baselines --scenarios russellmitchell shaw
# C4: operational ML bundle (labels via the truth area; saved under data/models/ml/<version>), then scores on stored alerts
../.venv/Scripts/python.exe -m app.main ml-train --scenarios russellmitchell shaw
../.venv/Scripts/python.exe -m app.main ml-score --scenario russellmitchell
# Wave C: ATT&CK index (local bge-small, offline) + recall on the frozen relevance set
../.venv/Scripts/python.exe -m app.main rag-index
../.venv/Scripts/python.exe -m app.main rag-eval
# matched-budget pilot: bound only (no model), then the real run once a model is configured
../.venv/Scripts/python.exe -m app.main pilot-estimate --select reachable
../.venv/Scripts/python.exe -m app.main run-matched --scenario russellmitchell --variant fused --select reachable --limit 2 --dry-run
# cheap checks before the pilot (prompt versions, dev-only plan, inputs, ATT&CK index, model listed);
# --smoke sends ONE request and parses the reply
../.venv/Scripts/python.exe -m app.main pilot-preflight --smoke
# the whole pilot from study.json (spread first, resumable, progress in data/processed/runs/pilot-progress.jsonl)
../.venv/Scripts/python.exe -m app.main run-pilot --truncations spread --dry-run
# final study: freeze the protocol (model configured), then the held-out plan (resumable)
../.venv/Scripts/python.exe -m app.main protocol-freeze --model-digest <digest>
../.venv/Scripts/python.exe -m app.main run-final --allow-held-out --dry-run
../.venv/Scripts/python.exe -m app.main run-final --allow-held-out --confirm --phases i
../.venv/Scripts/python.exe -m app.main export-paper-assets     # results/ from run files
# both take --prompt-version (default: latest revision present; 'all' mixes, with a warning)
../.venv/Scripts/python.exe -m app.main study-stats --part pilot --prompt-version m5-v3
# Wave J: tail a live Wazuh manager's alerts into scenario `live` (Ctrl+C to stop; --once for one read)
../.venv/Scripts/python.exe -m app.main live-ingest --alerts-file '\\wsl.localhost\Ubuntu\var\ossec\logs\alerts\alerts.json'
# passwords and secrets only from the environment, never as arguments
../.venv/Scripts/python.exe -m app.main create-user --username alice --role analyst   # needs SENTINEL_NEW_USER_PASSWORD
../.venv/Scripts/python.exe -m app.main serve      # API on 127.0.0.1:8000; needs SENTINEL_JWT_SECRET
```

Console (from `frontend/`, needs the API running): `npm install`, `npm run dev`
(127.0.0.1:5173, proxies `/api` to 127.0.0.1:8000), `npm test`, `npm run typecheck`,
`npm run build`. See `frontend/CLAUDE.md`.

Infra (optional): copy `.env.example` to `.env`, fill it, then
`docker compose --profile lite up -d` (PostgreSQL + pgvector) or `--profile full`.
See `infra/CLAUDE.md`.

`tests/test_ait_ads_real.py` runs on the real russellmitchell files when
`data/raw/ait_ads/` holds them and skips otherwise (~8 s).

Setup: `python -m venv .venv` then `pip install -r backend/requirements-dev.txt`.
Test and mypy configuration lives in `backend/pyproject.toml` (`pythonpath = ["."]`,
so imports are `from app...`). There is no linter configured.

## Layout

```
backend/app/
  main.py                 CLI: `ingest PATH`, `ingest-alerts --data-dir D --scenario S`,
                          `variants --scenario S`, `cases --scenario S`, `run-agent --scenario S
                          --variant V [--limit N] [--dry-run] [--confirm] [--truncation R]
                          [--fake-responses F]` (all three dev only); print_score_header/row
  pipeline.py             load → normalize → quality report; writes outputs
  alert_pipeline.py       AIT-ADS scenario: Wazuh then AMiner lines → Alert + GroundTruth + report;
                          AitAdsInputs.from_layout, iter_alert_file(path, selection)
  schemas/event.py        canonical SecurityEvent (Pydantic v2)
  schemas/alert.py        Alert, AlertEvidence, GroundTruth, AlertSelection (default exclusions)
  ingestion/alert_normalizer.py raw detector record → Alert | Rejection (AlertMapping-driven)
  ingestion/ground_truth.py AttackTimeline (labels.csv), alerts_csv reader, positional EventLabelLinker
  services/alert_quality.py streaming AlertQualityAccumulator (per detector, duplicates, coverage)
  ingestion/records.py    RawRecord, IngestionError, file checks
  ingestion/csv_loader.py streaming CSV (header cleaning, row-shape errors)
  ingestion/json_loader.py JSON array / {"records": [...]} / JSON Lines
  ingestion/mappings.py   DatasetMapping registry: cicids2017, generic; AIT-ADS AlertMappings
                          (wazuh, suricata, aminer), routing, file layout, CSV conventions
  ingestion/normalizer.py mapping + parsing → SecurityEvent | Rejection
  services/data_quality.py streaming DataQualityAccumulator
  evaluation/metrics.py   judge-free metrics: triage P/R/F1/FNR, attack-step coverage, unsupported-claim
                          rate; Claim(record_id, field, value, kind) with kinds field_value (default)
                          and quote, .event_id alias, Claim.about_alert, Claim.quote; unsupported_claims
  evaluation/case_scoring.py score_case (coverage by time/event_label, citation precision,
                          unsupported claims, load), flatten_record, alert_claim_index, alert_quote_index
  study/config.py         StudyConfig from experiments/config/study.json; ScenarioSplit.require_dev
  study/variants.py       AlertPool (offset index), build_variants, experiment_variants, variant_manifest,
                          triage_by_truth, write_variant, dev_triage_report (dev only)
  study/cases.py          Case, build_cases (attack + matched benign windows), case_alerts (cap:
                          spread|earliest), noise_case_alerts, variant_case_views, reachable_phases,
                          dev_case_report (dev only; ceilings + baselines), summarize_scores,
                          baseline_summaries (any case subset)
  study/baselines.py      deterministic non-LLM citers (BASELINE_NAMES), baseline_rows (@k rows),
                          matched_k, baseline_claims
  agent/config.py         ModelConfig (endpoint; env overrides), AgentConfig (budgets), load_agent_settings,
                          api_key (environment only)
  agent/client.py         OpenAICompatibleClient (stdlib urllib, injectable transport, bounded retries),
                          FakeClient (scripted), ChatResult, estimate_tokens
  agent/tools.py          CaseToolkit: list_alerts, get_alert, search_alerts, get_raw_log; opaque ids,
                          offsets, mask_times; never sees labels
  agent/protocol.py       SYSTEM_PROMPT (PROMPT_VERSION), strict JSON reply parsing (ToolCall, FinalAnswer)
  agent/agent.py          investigate(): bounded loop -> CaseRun (status, tokens, transcript, claims)
  agent/runner.py         prepare_run (dev only), select_cases (interleaved | reachable | case ids),
                          estimate_run, config_hash, run_agent (run log + scores next to baselines)
  storage/                db.py (SQLite | PostgreSQL, templated migrations), repository.py (Repository,
                          AlertReader for agent tools, TruthStore), search.py, objects.py,
                          migrations/{core,truth}/NNNN_*.sql
  platform/               stream.py, collectors.py (dataset replay, dev only), enrichment.py,
                          consumer.py, bootstrap.py (open_stores, ingest_scenario), live.py
                          (WazuhTailCollector, ingest_once, CLI live-ingest; scenario `live`)
  api/                    auth.py (roles, PERMISSIONS, JWT, bcrypt), app.py (routes), server.py
  ops/metrics.py          Prometheus metrics (API + agent cost)
  intel/attack.py         AttackKB.from_stix, Technique, map_alert (native: Wazuh rule.mitre.id,
                          Sigma attack.tNNNN tags), RULE_TABLE
  intel/ioc.py            Indicator, IocStore.match_alert, disabled feed adapters (FEEDS)
  detection/sigma_engine.py  log-line parsers (apache_access/error, auditd, syslog), load_rules
                          (RuleSet: compiled + skipped by reason), SigmaEngine.run -> sigma Alerts
  detection/sigma_report.py  run_sigma_scenario (no labels), sigma_dev_baseline (labels)
  detection/labels.py     dev_labels(TruthStore, scenario, config): the ONE label door of the
                          detection layer (require_dev; truth area only)
  detection/triage.py     TriageConfig (gap_seconds, selection, max_span_seconds, entity_gap_seconds),
                          entities, group_alerts (union-find), split_by_span,
                          level_class, SEVERITY_TABLE + severity(), build_incidents, build_and_store
  detection/triage_report.py  phase_overlap: descriptive dev check (the only B3 label reader)
  detection/features.py   FEATURE_NAMES (pinned), raw_features(alerts, iocs) (no labels; trailing
                          per-host counts, strictly past), FeatureEncoder (train-only vocab, -1 unknown)
  detection/ml_baselines.py  FEATURE_SETS (all, no_detector_rule_id), feature_rows, fit_and_score
                          (importances), lopo_folds, lopo_scores, run_ml_baselines
  detection/sigma_coverage.py  rule_coverage: per-rule funnel (compiled/applicable/evaluated/matched/skipped)
  detection/ml_model.py   ModelBundle, save_bundle / load_bundle (sha256 before unpickling), score_alerts
  rag/chunks.py           attack_chunks(kb): id + name + tactics + description (+ detection if any)
  rag/embedding.py        FastEmbedEmbedder (bge-small, local_files_only, offline env), EmbeddingUnavailable
  rag/vector_store.py     VectorStore: SqliteVectorStore (data/platform/vectors.db) | PgVectorStore
                          (SENTINEL_DB_URL); open_vector_store
  rag/lexical.py          tokenize, Bm25Index (k1 1.5, b 0.75)
  rag/retriever.py        AttackRetriever(mode dense|lexical|hybrid, kb, alpha).index / .search (distinct
                          techniques), MODES, DEFAULT_ALPHA, load_relevance_set, evaluate
  agent/rag_tool.py       AttackSearchTool (`search_attack`): KB excerpts only, never echoes the query
  agent/verifier.py       verify_answer(cited, claims, alerts) -> VerifiedAnswer (kept + dropped, reasons)
  agent/multi_tools.py    CaseMemory (memory table + vector memory, opaque session id), MultiAgentToolkit
  agent/graph.py          AGENTS, AGENT_TOOLS, GRAPH_EDGES, PROMPTS (GRAPH_PROMPT_VERSION), run_graph
                          -> GraphRun (trace, notes, budget_hit, verification, raw vs verified output)
  agent/matched.py        estimate_matched (dry-run bound + method), matched_hash (+ retrieval mode),
                          resume_run_id, run_matched (both arms, run log, resume via per-case checkpoints)
  cli_wave_c.py           rag-index, rag-eval (all modes), pilot-estimate, run-matched, run-pilot
  cli_final.py            protocol-freeze, final-plan, run-final (--allow-held-out), study-stats,
                          export-paper-assets
  study/preflight.py      preflight (Check list: prompts, tool access, dev-only, inputs, retrieval, model listed),
                          schema_smoke (one request, strict parse); CLI pilot-preflight
  study/stats.py          paired_bootstrap (stratified, seeded), holm, effect_sizes, compare_family
  study/freeze.py         FROZEN_CODE, compute_freeze / verify_freeze, authorize_held_out -> HeldOutPermit
  study/final_runs.py     load_final_plan, plan_runs, run_final (per-scenario checkpoints), case_rows
  study/paper_assets.py   summarize, export_paper_assets (CSV, LaTeX, SVG, provenance, README)
  study/case_explain.py   list_cases, explain_case: one matched case per arm from the run files (steps,
                          notes, claims kept/dropped + verifier reason, summary); no case labels
  study/revisions.py      run_revision (manifest prompt_versions -> "<single>+<graph>"), choose_revision,
                          select_rows: analysis-only prompt-revision filter for stats and export
  agent/investigation.py  run_investigation (single | graph on an incident; layered result, steps, verifier)
  api/investigations.py   investigation routes (202 start, poll, list; MODEL_LOCK, 409 one per incident)
  agent/copilot.py        CopilotToolkit (CaseToolkit + analyst question in the brief), ask() -> verified answer
  outputs/playbooks.py    PLAYBOOK rows (technique prefix -> actions), STATE_CHANGING, recommend()
  outputs/reports.py      build_report (label-free, deterministic, MAX_ROWS 500), render_csv, render_pdf
  outputs/approvals.py    ApprovalService.request / decide / execute (simulated), ApprovalError
  outputs/feedback_report.py  feedback_report(repo): counts, disputed targets; CLI feedback-report
  outputs/jira.py         JiraAdapter (disabled stub, SYNTHETIC sample payload)
  outputs/analytics.py    console aggregates (label-free): Fact, AlertIndex (filter, facets, bins, ATT&CK
                          matrix, entities, detector comparison), kill_chain, queue_summary, incident_analysis,
                          executive_summary, entity_view, report_charts
  outputs/graph_layout.py deterministic force layout shared with frontend/src/lib/graph.ts (fixture-checked)
  api/explain.py          explain mode of /copilot/ask: build_messages (glossary + screen + incident facts),
                          MAX_OUTPUT_TOKENS 300, MODEL_LOCK (one request at a time)
  api/console.py          console v2 routes (overview, alerts query/facets/export, incident analysis and
                          node alerts, entities, search, executive, study results, users admin)
                          (registered by main.py)
backend/tests/            pytest, one file per module + test_pipeline.py (end to end)
frontend/                 analyst console: DESIGN.md (design authority), CLAUDE.md, src/ (tokens.css, base/system/shell/dash/work/about.css,
                          icons.tsx, api.ts, hooks.ts, lib/ tested helpers, components/, screens/), scripts/shots.mjs
data/samples/             committed SYNTHETIC samples (see its README)
data/raw/, data/processed/ git-ignored: local datasets and pipeline outputs
data/samples/synthetic_ait_ads/ SYNTHETIC files in the AIT-ADS shapes (scenario "synthetic")
data/samples/synthetic_attack_stix.json SYNTHETIC 3-technique ATT&CK bundle for tests
data/raw/mitre/, data/raw/sigma/repo/ approved local ATT&CK bundle and SigmaHQ rules (git-ignored)
data/models/fastembed/    local bge-small-en-v1.5 ONNX embedding model (git-ignored)
data/platform/            SQLite fallback stores core.db, truth.db, search.db, objects/ (git-ignored)
docker-compose.yml, infra/ lite/full profiles, Postgres role init, Prometheus config, Grafana
                          provisioning + dashboards/sentinel.json (metrics of app/ops/metrics.py)
.env.example              names of every secret; the real .env is git-ignored
docs/                     architecture.md, research-methodology.md, session-notes.md
experiments/config/study.json  frozen split; variant seed, shuffled/noise references; cases; baselines (k list, frozen order); pilot (scenarios, truncations); model (endpoint, null = none); agent (budgets)
```

## Design rules (keep these)

- **Two error levels.** File-level problems raise `IngestionError` (CLI exit 1).
  Record-level problems become a `Rejection`: counted, reported, written to
  `<stem>.rejected.jsonl`. Never drop records silently.
- **Reject, don't coerce.** Invalid timestamps, IPs, ports, protocols,
  severities, source types or feature values reject the record. All errors in
  a record are collected; the first is its primary category.
- **Never invent values.** Missing tokens (`""`, `NaN`, `null`, `N/A`) become
  `None`. No imputation. Only `raw_event` is required in the schema.
- **Keep layers separate:** `raw_event` (original) / canonical fields /
  `label` (ground truth — never a feature; schema rejects a feature named
  `label`) / `features` (candidate model inputs). Canonical columns (IPs,
  ports, timestamp, protocol) are not copied into `features`.
- **Timestamps** are aware UTC. Naive values are rejected unless the mapping
  sets `naive_timezone`; using it records `metadata.timestamp_timezone_assumed`.
  `cicids2017` assumes UTC-03:00 (ADT) — an assumption, overridable with
  `--assume-timezone`.
- **Dataset knowledge belongs in `mappings.py`**, not in loaders or the
  normalizer. Aliases are written in normalized form (lower case, spaces/
  underscores collapsed — see `normalize_column_name`).
- **Streaming:** CSV and JSONL are read row by row; outputs are written
  incrementally. Don't load whole files (no pandas in Phase 1).
- **Dependencies:** the study code paths (ingest, variants, cases, scoring, M5 agent) still need only `pydantic`; the platform (Wave A+) adds FastAPI, PyJWT, bcrypt, psycopg, prometheus-client and optional infra clients, all in `backend/requirements.txt`. Optional infra clients are imported lazily.

## AIT-ADS alerts (M2/M3 policies, decided by the user)

- **Detectors.** Suricata alerts live inside `<scenario>_wazuh.json`:
  `location == /var/log/suricata/eve.json` → `suricata` (signature-based);
  `location == /var/log/suricata/fast.log` **with** an eve.json twin →
  `wazuh` record flagged `duplicate_of_suricata=True`; fast.log **without**
  a twin → `suricata` alert flagged `fast_log_unmatched=True` (kept, not
  excluded; rule_id = `data.id`, no rule_name/severity). Twins are found by
  a first pass over the Wazuh file (`SuricataTwinIndex`, greedy in file
  order). Every other Wazuh record → `wazuh` (rule-based).
  `<scenario>_aminer.json` → `aminer` (anomaly-based); its
  `MatchValueAverageChangeDetector` alerts are ordinary `kind="event"`.
  The detector→type map is `DETECTOR_TYPES` in `schemas/alert.py`.
- **Default exclusions, never drops.** Everything is written to
  `alerts.jsonl`; `AlertSelection` excludes at selection time.
  `DEFAULT_EVALUATION_SELECTION` drops `training_mode` and
  `duplicate_of_suricata`; `INVESTIGATION_SELECTION` also drops
  `kind="aggregate"` (AMiner `CountData`/`FrequencyData`). Variants (M3) must
  go through `AlertSelection`, and including excluded alerts is an explicit
  option.
- **IDs.** Wazuh/Suricata `alert_id` = the record's own `id`. AMiner has none:
  `alert_id = "aminer-" + sha256(scenario, file, line, canonical JSON)[:32]`
  with `alert_id_derived=True`. `event_ids` stays empty: the alerts carry no
  log-event IDs, and IDs are never invented. AIT-LDSv2 is **not** used
  (user decision): the verifier (M8) checks claims against fields of the alert
  record and the raw log lines in its evidence.
- **Evidence** = what the alert carries: `source_alert_id`, `log_lines`
  (`full_log` / AMiner `RawLogData`; empty for aggregates, whose raw line
  only closed the window and stays in `raw_alert`), `log_paths`,
  `log_timestamps`. `severity` is detector-native (Wazuh `rule.level`,
  Suricata `alert.severity`, AMiner none); never rescaled.
- **Ground truth** is `GroundTruth` in `<scenario>.ground_truth.jsonl`,
  joined by `alert_id`; `Alert` has no label or feature fields.
  `time_label` from `labels.csv`, half-open `[start, end)`, sorted
  explicitly (rows are not in time order), overlap → `IngestionError`;
  outside every interval = `"false_positive"` (the dataset's term).
  `event_label` from alerts_csv, linked **by position** (Wazuh lines then
  AMiner lines) and verified per row on (floor seconds, name, ip); the
  first mismatch stops linking for the scenario (`link_status`). The CSV's
  `-` → `event_label=None` with `event_label_available=True`.
- **Clock.** Wazuh `@timestamp` (ISO, Z), AMiner `DetectionTimestamp[-1]`
  and labels.csv (epoch s) are all treated as UTC. This is checked, not just
  assumed, for russellmitchell and shaw: all 10 attack intervals fall
  inside the alert time range and labels.csv-derived `time_label` equals the
  authors' alerts_csv `time_label` for 100% of alerts. Other scenarios: the
  quality report's `attack_intervals_within_alert_range` shows it per run.

## Study design (M3/M4/M4b policies)

- **Frozen split** (`experiments/config/study.json`, frozen 2026-10-31):
  dev = russellmitchell, shaw; held-out = fox, harrison, santos, wardbeck,
  wheeler, wilson. Any dev-only function (scores, ceilings, tuning,
  debugging) must call `config.split.require_dev(scenario)` first;
  `test_study_config.py` fails if a held-out scenario gets through
  `dev_triage_report` or `dev_case_report`. Never edit the split.
- **Truth:** `event_label` is primary for alert-level triage (attack = any
  event label, benign = `-`); `time_label` is the sensitivity analysis.
  Every output keeps both and every variant is reported under both. For
  cases (decision 2026-11-07, reversing M4): the **headline is event_label
  coverage on the alert-reachable phases**, time coverage is the
  sensitivity analysis (noise can reach time coverage, not event-label
  coverage). Reports and CLI tables print the headline column first.
- **Suricata labelling limitation** (methodology doc): Suricata event labels
  come from AIT-NDS netflow matching, so almost none carry one. Report
  Suricata under both labels with the caveat; its base rate is accepted.
- **Variants** are subsets of the pool = investigation-eligible alerts:
  `wazuh`, `suricata`, `aminer`, `fused` (= whole pool), `oracle` (attack
  event_label); **noise controls** `noise-<det>` (the random control:
  event_label-benign alerts count-matched to `<det>`; in cases rebuilt per
  case, same window first (seeded), shortfall filled with the event-benign
  pool alerts **nearest in time** outside the window (deterministic; ties
  by time, source line), split recorded as
  `from_window`/`from_fallback`/`shortfall` plus
  `fallback_max_distance_seconds`); **shuffled-pool rows**
  `shuffled-<det>` (the old M3 random controls, kept for comparison).
  `shuffled-fused` (= pool) is written **only as a manifest** with
  `degenerate: true`, `experiment_variant: false`; never use it as a
  variant. `experiment_variants(pool, config)` is the one entry point.
  Seed purpose strings are fixed (`"random"` for shuffled, so its draws equal
  M3's; `"noise"`, `"noise-case"`); changing them changes every draw.
- **Study unit = case** (`app/study/cases.py`); the M3 20-alert study sample
  is retired. Attack case per labels.csv phase; matched benign windows of
  equal length, seeded, inside the observation range, outside attack
  intervals (+padding), mutually disjoint; unfit ones listed `unavailable`;
  no time-of-day matching, but every case records its UTC time of day.
  Case alerts: `[window_start, window_end)`, time-ordered, cap
  `max_alerts`=100 by `spread` (evenly spaced time ranks; `earliest` is an
  option). Every truncation is recorded per case and variant (rule,
  dropped, dropped attack-labelled by both labels).
- **Case scoring** (`app/evaluation/case_scoring.py`, no LLM): coverage by
  time / by event_label via `attack_step_coverage` with alert ids, reported
  over all phases and over the **alert-reachable** phases (some detector
  has an event-labelled alert inside the phase; unreachable ones listed);
  citation precision (event_label; time = inside the phase), cited ids
  outside the case count as wrong; unsupported claims via
  `Claim(record_id=alert_id, ...)`: kind `field_value` (flattened record,
  exact after strip) or `quote` (exact case-sensitive substring of a raw
  log line, >= 8 chars, no normalization); load = alerts after cap.
  Ceilings (cite every alert) are **ceilings, not agent results**.
  Time coverage can be reached by noise; event-label coverage cannot.
- **Baselines** (`app/study/baselines.py`): cite-all, cite-none,
  cite-top-k-wazuh-level, cite-top-k-detector-order (aminer, wazuh,
  suricata: dev-derived, documented, **frozen 2026-11-07**:
  `baselines.detector_order_frozen`, `FROZEN_DETECTOR_ORDER`, pinned by
  `test_detector_order_is_frozen`; never change it), cite-aminer-only.
  Every k in `baselines.top_k` ([5, 10]) is a row `<name>@k<k>`; agent
  runs add `<name>@k<k>-matched` (k = agent's mean citations per case,
  `matched_k`). Claims copied from the record (unsupported rate 0 by
  construction). They are the reference points an LLM agent must beat:
  **baselines, not agent results**. `summarize_scores` (cases.py) builds
  the row for baselines and agent runs alike.
- **Pilot** runs on dev scenarios only (`pilot.scenarios` must be a subset
  of `split.dev`) and reports both truncation rules (`pilot.truncation`:
  spread, earliest); held-out scenarios stay untouched until M12.
- **Determinism:** seeds derive via SHA-256 from (base seed, purpose,
  scenario, variant); populations are time-ordered with (source_file,
  source_line) tiebreak.
- **Manifests**: `<scenario>.variant.<name>.manifest.json` (rule, seeds,
  counts, by-detector counts, attack share by both labels, selection,
  sha256 of the alerts file; variant alert files are byte-identical lines
  of `alerts.jsonl`); `<scenario>.cases.json` (case windows, benign
  sampling log, per-variant alert ids and truncation);
  `<scenario>.case_ceilings.json`.
- Detector-level triage numbers and case ceilings are **dev-scenario
  numbers** and are labelled so wherever printed or written.

## Investigation agent (M5 policies)

- **Model endpoint.** One OpenAI-compatible chat-completions client
  (`agent/client.py`, stdlib `urllib`) covers Ollama, llama.cpp, vLLM and
  hosted APIs. Settings: `model` in `study.json` (committed with
  `base_url`/`model` = null: **no endpoint configured**), overridable by
  `SENTINEL_LLM_BASE_URL` / `SENTINEL_LLM_MODEL`. Temperature 0 by default.
  **API keys only from the environment** (`model.api_key_env`, default
  `SENTINEL_LLM_API_KEY`); the loader rejects an `api_key` in the config; keys
  never go into manifests, errors or `repr`. Retries: at most
  `model.max_retries` (<= 3), only for timeouts/connection errors/429/5xx.
  Never download models or call a paid API without the user's explicit
  approval for that run.
- **Tests never touch the network**: they use `FakeClient` (scripted replies,
  callables of the messages, or exceptions) or an injected transport.
- **Tool layer** (`agent/tools.py`): `CaseToolkit` is built from the case's
  `Alert` records and the window start only (never ground truth, labels,
  case id, phase, kind or variant). Alert ids are opaque (`al-` + salted
  sha256; salt = run config hash + case index); real ids inside records are
  replaced; times are offsets in seconds from the window start; every other
  absolute date/time in text is masked as `<TIME>` (`mask_times`; masking
  keeps unmasked substrings exact, so quote claims still verify). Selection
  flags, scenario, dataset name and source file/line are dropped. Leak tests
  (`tests/test_agent_tools.py`) scan every tool output, synthetic and real
  dev, for labels, phases, variants, case ids, real ids and dates; keep
  them passing when changing the view.
- **Protocol** (`agent/protocol.py`): one JSON object per reply (`call_tool`
  or `final`), strict parse (no fences, no extra keys); final = verdict
  attack|benign + findings with cited alert ids and claims (`field_value`,
  `quote`). Plain JSON, not native function calling, so any endpoint works.
  Changing `SYSTEM_PROMPT` changes the config hash; bump `PROMPT_VERSION`.
- **Bounded loop** (`agent/agent.py`): `agent.max_tool_calls` per case (one
  "answer now" notice, then `tool_budget_exceeded`); `agent.max_tokens_per_case`
  checked *before* each request (prompt at 3 chars/token + `max_tokens`);
  at most **one repair retry** per case; a second bad reply is
  `status=failed, parse_status=unparseable`: a logged failure with no
  verdict and no citations, never a silent success. Unknown cited ids become
  `unknown:<id>` (wrong citations).
- **Runs** (`agent/runner.py`, CLI `run-agent`): dev scenarios only
  (`require_dev` before any file is read); cases attack/benign interleaved in
  case order, first `--limit`; run log in git-ignored
  `data/processed/runs/<run_id>/` (manifest, per-case transcripts with the
  id map, scores). Agent and baselines are scored on the **same cases** with
  `summarize_scores` (k = 5, 10, matched). `--dry-run` prints the token
  bound (cases x `max_tokens_per_case`) and cost bound and calls nothing;
  a bound above `agent.run_token_budget` needs `--confirm`.
- Agent numbers on dev scenarios are **dev pilot material**, labelled
  `DEV-SCENARIO AGENT RUN`; runs made with `FakeClient` are plumbing checks,
  never agent results.

## Research integrity

- Never fabricate dataset statistics, model performance or test results;
  report actual command output.
- Synthetic data must be named `synthetic_*`, labelled as synthetic, and
  never presented as real traffic or results. Pass `--dataset-name` when
  running the CICIDS2017 mapping on synthetic files.
- Don't download datasets automatically or commit large/raw datasets,
  secrets or credentials.
- Class imbalance is reported, not corrected, in Phase 1. Splitting and
  balancing are Phase 2 decisions (training split only).
- See `docs/research-methodology.md`.

## Gotchas

- Original CICIDS2017 CSVs contain cp1252 bytes (e.g. the dash in
  `Web Attack – Brute Force`): use `--encoding cp1252`.
- CICIDS2017 headers have leading spaces and a repeated `Fwd Header Length`
  (renamed `Fwd Header Length.1`); `Flow ID` is not unique, so `event_id` is
  derived as `<file>:<line>`.
- The Windows console may print non-ASCII labels as `?`; the output files
  are correct UTF-8.
- End-to-end tests in `tests/test_pipeline.py` assert exact counts for the
  sample files. If you change a sample, update those tests and
  `data/samples/README.md`.
- A future API must not accept arbitrary filesystem paths; resolve inputs
  inside an allow-listed data directory.
- AIT-ADS layout in `data/raw/ait_ads/`: `<scenario>_{wazuh,aminer}.json`
  (from Zenodo `ait_ads.zip`), `labels.csv` (Zenodo), and
  `alerts_csv/alerts_csv/<scenario>_alerts.txt` (unpacked from GitHub
  `ait-aecid/alert-data-set` `alerts_csv/alerts_csv.zip`, commit `5459b57`).
  Missing alerts_csv → event labels `not_provided`, not an error.
- alerts_csv's `name` column is unquoted and can contain commas: parse with
  `iter_event_label_rows` (splits from both ends), never with `csv`.
- Shaw has 16 fast.log records with no eve.json twin (TLS decoder SIDs
  2230003/2230010, 2022-01-26 12:13:36); they are Suricata alerts with
  `fast_log_unmatched=True` (russellmitchell: 0).
- After changing ingest logic, re-run `ingest-alerts` for the dev
  scenarios before `variants`: the pool is read from `data/processed/`.
- Suricata `event_label`s were produced by the dataset authors from AIT-NDS
  netflow matching, and very few Suricata alerts carry one (dev: 44/9,186
  and 0/16,708); see docs/session-notes.md before interpreting Suricata
  results.
- Agent run logs (`data/processed/runs/`) hold full transcripts and grow
  with every run; they are git-ignored. `--fake-responses` runs land there
  too (model id `fake`).
- On russellmitchell the first attack case in time order is
  `network_scans`, an unreachable phase, so `--limit 2` there pairs an
  unreachable attack case with a benign one.
- Case manifests can be large-ish (ids for up to 100 alerts x variants x
  cases); they live in git-ignored `data/processed/cases/`.
- The earliest-100 cap drops thousands of attack-labelled alerts in the
  dirb/wpscan cases (dev); ceilings after the cap equal those before it on
  the dev scenarios, but check `coverage_ceiling_before_cap` whenever the cap
  or padding changes. With `spread`, shaw's fused `cracking` case loses all 3
  of its event-labelled alerts (547 in window), so its fused event ceiling
  is 6/10 after the cap vs 7/10 before.
- AMiner `training_mode` and `aggregate` overlap (a record can be both), so
  eligible counts are not simple subtractions.
- `test_alert_pipeline.py` asserts exact counts for `data/samples/synthetic_ait_ads/`;
  update it and `data/samples/README.md` if you change those files.
- Wazuh alerts carry native ATT&CK ids in `rule.mitre.id` (dev: T1078 on the
  dovecot authentication_success alerts dominates); Suricata and AMiner carry
  none. Map only native ids and `RULE_TABLE` rows; never guess.
- pySigma 2.0.2 parses all 256 approved rules (rules/linux, rules/web) with 0
  errors, but ships no in-process backend: `sigma_engine.py` evaluates
  `parsed_condition[i].parse()` itself. 166 rules are skipped by reason
  (process_creation 123, proxy 29, file_event 8, network_connection 5,
  nginx 1): their fields are not in these logs. Never add a field mapping
  that the log line does not carry; the mapping table is the module docstring.
- Sigma sees only lines another detector already alerted on (no AIT-LDSv2):
  its dev numbers are a re-detection rate over the pool, labelled
  "dev detection baseline", never a detector comparison.
- Matched runs score each arm twice, before and after the verifier (`single`, `single+verifier`,
  `graph`, `graph+verifier`); which is the headline is the user's call. Matched-run numbers on
  dev scenarios are pilot material; FakeClient runs are plumbing checks, never results.
  Verifier reporting (user decision 2026-11-10): report both rows for every arm; the headline is
  after the verifier, and the before-verifier unsupported-claim rate is the hallucination measure.
- Resumable runs live in `runs/matched-<config hash[:16]>/`; `cases/<n>.checkpoint.json` holds the
  arm summaries and score inputs, `scores.json` marks completion. Anything that changes the config
  hash (study.json bytes, prompts, budgets, model ids, retrieval mode, cases) starts a new directory.
  One writer per run directory.
- Single-agent ATT&CK search (m5-v5): `CaseToolkit(..., attack=AttackSearchTool(retriever))`; without a
  retriever `search_attack` answers "ATT&CK retrieval is not available" (same as the graph). `TOOL_NAMES`
  stays the four case tools (the graph routes them); `CaseToolkit.tool_names` adds `search_attack`.
  `--no-retrieval` turns ATT&CK off for both arms. Keep `SINGLE_PROMPTS` growing; never edit an old text.
- Tests must never touch the repo's `data/platform/` (the real study stores on Windows): pass
  `--data-dir tmp_path/...` to CLI commands in tests. A session fixture in `tests/conftest.py` fails the run
  if any test creates or changes a file there (found 2026-11-15: `run-pilot` test wrote graph memory there).
- Graph repairs use `graph.repair_message(error, actions)`, which lists only the node's own reply forms (route / call_tool + note / call_tool + final); never reuse the single agent's `REPAIR_MESSAGE` there (pilot 2026-11-13: it sent note agents to `final`). `CaseToolkit.brief(final=False)` is the graph workers' and supervisor's brief.
- Multi-agent graph budgets are the M5 numbers (`agent` section of study.json) over the whole
  graph: tokens checked before every request, tool calls across agents, one repair per case.
  `GraphSettings` (turn tool calls, supervisor steps) only paces inside the budget. Changing a
  graph prompt changes `PROMPTS_SHA256`; bump `GRAPH_PROMPT_VERSION`. Graph modules are in
  `TOOL_PATH_MODULES` (no truth access); the leak test scans prompts, tool outputs and memory writes.
- The local ATT&CK bundle (v20.1) has no `x_mitre_detection` text: chunks hold name, tactics and
  description. The relevance set is frozen (sha256 pinned in tests/test_rag.py); a new set is a new
  versioned file, never an edit. Retrieval numbers are measured, never estimated.
- Hybrid/lexical search must work when BM25 matches nothing (`search_attack` queries can be
  free text with no KB token): pinned by `test_hybrid_query_without_lexical_match_and_chunk_ids`.
- bge-small loads only from `data/models/fastembed` with `local_files_only=True`; a missing cache
  raises `EmbeddingUnavailable` (never a download). Unit tests use the `HashEmbedder` test double.
- ML features never include labels, phase, scenario, alert id, raw timestamps or source
  file/line (`test_exact_feature_list_and_no_forbidden_feature`). Window counts look only at
  strictly earlier timestamps. Encoders are fitted on the training split only; IsolationForest
  uses `contamination="auto"` so the base rate is never an input. Numbers are labelled
  "detection baselines, dev scenarios, not paper results". mypy ignores missing sklearn stubs only.
- Correlation strength (C6) is a deterministic label: `strong` = one source IP on every alert, `weak` = tied only by a
  host while 2+ source IPs appear (possibly unrelated activity on one host), `moderate` otherwise. Users and processes
  are not entities: the AIT-ADS alerts rarely carry users and never processes; never derive them from text.
- The largest dev incidents are dense single-source bursts, not long chains: russellmitchell
  11,208 alerts in 222 s (one attacker IP, web host 10.143.2.4, Wazuh 31101 + AMiner),
  shaw 6,003 in 96 s. The span cap (3600 s) cannot split them and no count cap is applied
  (a cut by count is arbitrary); summarise them at the report/UI layer.
- ML bundle (C4): trained on everything it is given, so scores on its training scenarios are in-sample
  (`in_sample` per row, shown in the console). HistGB scores are uncalibrated and never called a probability;
  IsolationForest flags are anomalies, not attacks. `INFLUENCES_SEVERITY = False`: triage severity ignores ML.
  `load_bundle` refuses a joblib file whose sha256 differs from its metadata. Evaluation stays in `ml-baselines`.
- Leave-one-phase-out tests only alerts inside the held-out phase (alerts outside every
  phase only train), so its pooled scores say nothing about quiet-period false positives.
- Wave D: nothing executes without an approved approval row; the executor is simulated (no
  connectors). Only `STATE_CHANGING` playbook actions can be requested; the requester cannot decide;
  a decision needs a reason; execution happens once (`executed_utc`). Executives are read-only.
  Reports and copilot answers are platform outputs, never study results, and hold no labels
  (`LABEL_WORDS` scan in tests/test_wave_d.py). Feedback never retrains anything.
- The help chat (console) reaches the model only through `POST /copilot/ask` `mode: "explain"` with the
  same client and model id as the copilot (`SENTINEL_LLM_MODEL`, e.g. `sentinel-qwen2.5-7b-32k`, so
  Ollama does not reload during a pilot); one request at a time, <= 300 output tokens. Its tests use
  FakeClient; never load-test it against the real model while a pilot runs.
- Console v2 aggregates come from one in-memory `AlertIndex` per scenario (`app/api/console.py`), rebuilt
  when the stored count changes: first request 2.5 s (russellmitchell) / 4.4 s (shaw), then cached. Its
  routes are registered before `/alerts/{alert_id}` and `/incidents/{incident_id}`; keep that order.
- IOC share is `None` ("not measured"), not 0, while no local indicator list is loaded
  (`services.extras["iocs"]`). The Study page shows only `scores.json` of matched runs whose model ids
  are not `fake`; it is empty until a real pilot run exists.
- PDF colours (`DETECTOR_PRINT` in `backend/app/outputs/reports.py`) mirror the light-theme detector tokens in
  `frontend/src/tokens.css`; change both together. `frontend/src/lib/palette.test.ts` fails on any raw colour
  outside tokens.css and on any blue / indigo / purple hue inside it.
- The graph layout exists twice (Python for the PDF, TypeScript for the console). Change both and
  regenerate `frontend/src/lib/graph.fixture.json` from the Python module; both test suites compare it.
- UI work never writes to `data/platform/`: serve a copy (`SENTINEL_DATA_DIR=../data/processed/ui-dev`)
  with test accounts from the git-ignored `.env.ui-dev`. `GET /incidents` returns full timelines
  (7.8 MB russellmitchell, 11.5 MB shaw); the console filters by scenario and keeps it in memory.
- Triage severity is a first-match table (`SEVERITY_TABLE`, rows H1-H3, M1-M3, L1), each row
  tested. Level classes are triage-only (Wazuh >= 12 high, 7-11 medium; Suricata 1 high, 2
  medium; Sigma critical/high, medium); `Alert.severity` is never rescaled. A rebuild deletes the
  scenario's incidents except those a report refers to. Report the gap with every incident number.
- Held-out scenarios are reachable only through a `HeldOutPermit` (`prepare_run(..., permit=)`),
  which `authorize_held_out` issues only when every hash in `experiments/freeze/protocol-freeze.json`
  matches (study.json, statistics.json, final_study.json, relevance set, prompts, `FROZEN_CODE`,
  model id, seeds); each attempt is logged. Editing a frozen file after the freeze breaks the
  permit: that is intended (re-run affected runs and note it). Analysis code is not frozen.
  `repeat` is in the matched config hash only when set, so pilot run ids did not change.
- Matched `scores.json` carries `per_case` (every score row per case) and `study_part`;
  `export-paper-assets` reads only `pilot` and `held-out` parts, never typed-in numbers.
- Re-pilots write new run directories with the same case keys. `study-stats` and
  `export-paper-assets` therefore analyse one prompt revision (`study/revisions.py`, from each run's
  `manifest.json` `prompt_versions`): `--prompt-version` takes `<single>+<graph>` or one part
  (`m5-v3`); default the latest present (numeric `-vN` order); `all` keeps every run. Any mix
  prints a WARNING to stderr; provenance.json records `prompt_revision` and the revisions present.
  Selection only: `case_rows`, scores and run files are untouched.
- Study code iterates `AIT_ADS_DETECTORS`, never `Detector`: `Detector.SIGMA`
  exists for the platform, and a study variant `sigma` appears only if
  `variants.extra_detectors` lists it (it does not). `test_frozen_sections_are_unchanged`
  pins a sha256 of `split` + the frozen detector order in study.json.
- A Wazuh manager's own `alerts.json` has `timestamp` (`+0000` offset), not `@timestamp` (Filebeat adds
  that on the indexer path, which is where the AIT-ADS file came from); `live.py` copies it over. Live
  data comes only from devices whose owners agreed in writing; it never enters the study split or truth area.
- WSL stops Ubuntu when no process uses it, and the Wazuh manager stops with it (2026-12-10: agents
  could not connect). Keep a `wsl -d Ubuntu --exec sleep infinity` running while agents report. Test
  ports from another device: this laptop reaching its own LAN IP (192.168.1.3) failed while 127.0.0.1 worked.
  The Wazuh API (55000) is bound to 127.0.0.1 in `api.yaml`, since mirrored mode would expose it to the Wi-Fi.
- **WSL mirrored networking (`~/.wslconfig` `networkingMode=mirrored`) is suspect.** 2026-12-10, minutes
  after enabling it the laptop blue-screened (bugcheck 0x9F DRIVER_POWER_STATE_FAILURE, param1 0x4;
  dump `C:\WINDOWS\Minidump\121026-31968-01.dmp`, driver not identified: no debugger, dump needs admin).
  Afterwards Windows refused some fixed ports with WinError 10048 on every address (8002, 9222; earlier
  8000 / 5173 / 18000) while no Windows or Linux process held them, nothing answered and no exclusion
  range listed them. Ruled out: the Wazuh manager (stopped, ports stayed blocked) and a plain
  bind/close leak (400 fresh ports bound twice, 0 failures). `wsl --shutdown` cleared it every time.
  Probe scripts (bind test per port) were in the session scratchpad, not the repo. Start dev servers
  before WSL if mirrored mode is still on.
- The CICIDS2017 MachineLearningCSV URL returns an HTML registration page,
  not the zip: check the content type of any dataset download.
- The internet here can be slow (~100 kB/s): run downloads in the background
  and use `git -c http.postBuffer=524288000 push` for large pushes.
- Heredocs with quotes can fail in this Git Bash; write multi-line scripts to
  a scratch file with the Write tool and run that instead.

## Conventions

Python 3.11+, type hints everywhere (mypy strict passes), PEP 8 naming,
`from __future__ import annotations`, module docstrings that explain the
"why". Tests are deterministic and use `tmp_path` for files.

## Build loop (standing rule: how we work)

Nested loops. Do not skip a level.

1. **Outer loop, per wave unit** (one sub-milestone = one small, testable
   slice, committed on the wave's `phase3/wave-<x>` branch): plan -> inner
   loop until done -> update this file -> commit -> report. At the end of a
   wave (or of a work day): session notes, push, open a PR to `main` and
   merge it (user decision 2026-11-07).
2. **Inner loop, per component:** write the test first -> implement ->
   `pytest` -> `mypy` -> fix -> repeat until both are clean. Never report a
   component done on a red run; report real command output.
3. **Innermost loop, per failure:** read the actual error, change one thing,
   re-run. After 3 failed attempts on the same error, stop and ask.
4. **Close of every milestone:** update CLAUDE.md (status table, layout,
   gotchas, any new rule) in the same commit as the code. If code and this
   file disagree, the code wins and this file gets fixed.
5. **No Claude attribution** in commit messages or PRs (no
   `Co-Authored-By: Claude` trailer, no "Generated with Claude Code" line;
   user decision 2026-11-07). Never force-push.
6. **When the user asks for a CLAUDE.md prompt:** give a copy-pasteable prompt
   that regenerates/updates this file from the current repo state, and keep
   this file updated on every change thereafter.

Rules for the study code: metrics are computed from event IDs and field
values only (no LLM judge); real datasets go into `data/raw/` and are only
downloaded by an assistant when the user authorizes that specific file (list
name and size first, verify the published checksum); format knowledge about a
real dataset is never guessed, only encoded after inspecting actual files.
