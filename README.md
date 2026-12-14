# Drone Security Analyst Agent

A clean, beginner-friendly **LangGraph-based Agentic AI** prototype for the FlytBase Hiring Assignment.
It processes simulated drone telemetry and video frame descriptions, tracks cross-frame context, raises verified security/safety alerts, indexes every frame in SQLite, and answers follow-up questions—100% offline with zero mandatory API keys.

## LangGraph Workflow (`src/pipeline.py`)

```text
START
  ├── (follow-up Q&A) ────────────────────────────────────▶ summary_and_qa ─▶ END
  └── (patrol run) ─▶ frame_analysis
                         ─▶ context_analysis
                         ─▶ security_alert_detection
                         ─▶ frame_indexing
                               ├── (alerts > 0) ─▶ evidence_verification ─▶ summary_and_qa ─▶ END
                               └── (no alerts)  ──────────────────────────▶ summary_and_qa ─▶ END
```

1. **`frame_analysis`** (`src/analyzer.py`) — Extracts objects and per-clause activities from simulated text descriptions.
2. **`context_analysis`** (`src/analyzer.py`) — Builds cross-frame counts and distinguishes confirmed plate/ID repeats from unconfirmed similar descriptions.
3. **`security_alert_detection`** (`src/rules.py`) — Evaluates security & safety rules, attaching `frame_id` and supporting `evidence`.
4. **`frame_indexing`** (`src/indexer.py`) — Stores frames and detections in SQLite for object, zone, and time-range queries (including overnight ranges).
5. **`evidence_verification`** (`src/pipeline.py`) — Conditional node that matches each alert's `frame_id`, `timestamp`, and `evidence` description against the indexed SQLite frame. Sets `verified=True` when all three match, and preserves mismatched alerts with `verified=False`.
6. **`summary_and_qa`** (`src/qa_engine.py`) — Generates a one-sentence summary and answers follow-up questions.

## Folder Structure

```text
Drone_Security_Agent/
├── app.py                # Streamlit dashboard (with cached patrol state)
├── requirements.txt      # streamlit, langgraph
├── FEATURE_SPEC.md       # Short feature specification
├── REPORT.md             # Assignment report
├── src/
│   ├── models.py         # Typed dataclasses (Telemetry, VideoFrame, Detection, SecurityAlert)
│   ├── simulator.py      # Built-in 24h patrol & intrusion scenarios
│   ├── analyzer.py       # Object/activity extraction + cross-frame context
│   ├── rules.py          # Security & drone safety rules with evidence
│   ├── indexer.py        # SQLite frame-by-frame index
│   ├── qa_engine.py      # One-sentence summary + follow-up Q&A
│   └── pipeline.py       # 6-node LangGraph StateGraph agent
└── tests/
    └── test_agent.py     # Unit & integration tests (unittest)
```

## Quick Start (Local)

```powershell
cd D:\Drone_Security_Agent
.\.venv\Scripts\Activate.ps1
python -m streamlit run app.py
```

## Run Tests

```powershell
python -m unittest discover -s tests -v
```
