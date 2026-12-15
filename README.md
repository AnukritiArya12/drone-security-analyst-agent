# Drone Security Analyst Agent

A clean, deterministic **LangGraph-based Agentic AI** prototype for the FlytBase Hiring Assignment.
It processes **simulated textual video-frame descriptions** paired with drone telemetry, classifies entity behaviour (`NORMAL`, `UNKNOWN`, `UNUSUAL`, `SUSPICIOUS`), raises rule-based security and drone safety alerts, persists patrol history in SQLite, verifies alert evidence references, and answers evidence-grounded follow-up questions—100% offline with zero mandatory API keys.

## Six-Node LangGraph Workflow (`src/pipeline.py`)

```text
START
  ├── (qa_only=True) ──────────────────────────────────────▶ summary_and_qa ─▶ END
  └── (patrol run) ─▶ frame_analysis
                         ─▶ context_analysis
                         ─▶ security_alert_detection
                         ─▶ frame_indexing
                               ├── (alerts > 0) ─▶ evidence_verification ─▶ summary_and_qa ─▶ END
                               └── (no alerts)  ──────────────────────────▶ summary_and_qa ─▶ END
```

1. **`frame_analysis`** (`src/analyzer.py`) — Clause-level extraction of vehicles, people, packages, animals, activities, license plates/IDs, and entity-specific authorization.
2. **`context_analysis`** (`src/analyzer.py`, `src/behaviour.py`) — Cross-frame tracking, historical patrol lookups, midnight-safe observation span, separate-visit counting, and behaviour classification (`NORMAL`, `UNKNOWN`, `UNUSUAL`, `SUSPICIOUS`).
3. **`security_alert_detection`** (`src/rules.py`) — Evaluates security and drone safety rules using behaviour context and skill thresholds, deduplicating repeated-vehicle and prolonged-presence alerts.
4. **`frame_indexing`** (`src/indexer.py`) — Persists patrols, frames, and deduplicated detections in SQLite with foreign-key enforcement and indexes.
5. **`evidence_verification`** (`src/pipeline.py`) — Conditional node that checks each alert's `patrol_id`, `frame_id`, `timestamp`, and `evidence` against SQLite. Sets `verified=True` (`Evidence Reference Verified`) or preserves mismatched alerts with `verified=False` and a failure reason.
6. **`summary_and_qa`** (`src/qa_engine.py`) — Generates a one-sentence summary and answers follow-up questions grounded in SQLite records.

## Skill System (`skills/`)
- `skills/behaviour_intelligence.md` — The decision policy: signal catalogue, risk-score points (`points_*`), class cut-offs (`unusual_min_score`, `suspicious_min_score`), zone vocabulary, plus `prolonged_dwell_minutes`, `repeat_visit_threshold`, `visit_separation_minutes`, `night_start_hour`, `night_end_hour`. Edit a value and the next patrol classifies differently, with no code change.
- `skills/drone_safety.md` — Configures `low_battery_threshold_pct`.
- `src/behaviour.py` (`load_skill_policy()`, `load_zone_policy()`) parses these numbers and zone word lists deterministically at runtime with safe fallbacks.

## Folder Structure

```text
Drone_Security_Agent/
├── app.py                # Streamlit dashboard (with cached patrol state)
├── requirements.txt      # streamlit, langgraph
├── FEATURE_SPEC.md       # Feature specification
├── REPORT.md             # Assignment report
├── skills/
│   ├── behaviour_intelligence.md
│   └── drone_safety.md
├── src/
│   ├── models.py         # Typed dataclasses
│   ├── simulator.py      # Built-in 24h patrol & intrusion scenarios
│   ├── analyzer.py       # Clause-level entity/activity/auth extraction
│   ├── behaviour.py      # Behaviour intelligence & skill policy loader
│   ├── rules.py          # Security & drone safety rules
│   ├── indexer.py        # Persistent patrol-aware SQLite index
│   ├── qa_engine.py      # Grounded summary & follow-up Q&A
│   └── pipeline.py       # 6-node LangGraph StateGraph agent
└── tests/
    └── test_agent.py     # Unit & integration tests (unittest)
```

## Setup & Run (Windows PowerShell)

```powershell
cd D:\Drone_Security_Agent
.\.venv\Scripts\Activate.ps1
python -m streamlit run app.py
```

## Run Tests

```powershell
python -m unittest discover -s tests -v
```

## Optional OpenAI Integration
The application works 100% offline without any API key. If `OPENAI_API_KEY` is set in the environment, `src/qa_engine.py` sends **only** the already-retrieved SQLite/report facts for the user's question to `gpt-4o-mini` to generate an explanation alongside the evidence-backed facts.