---
name: drone-agent-workflow
description: End-to-end 6-node LangGraph workflow, input validation, conditional routing, and orchestration for the Drone Security Analyst Agent.
---

# Skill: Drone Security Analyst Agent — End-to-End Workflow

## 1. Purpose & Responsibilities
This skill documents the end-to-end orchestration of the **Drone Security Analyst Agent** implemented in `src/pipeline.py` (`DroneSecurityAgent`). It coordinates frame analysis, cross-frame behaviour intelligence, security/safety alerting, persistent SQLite indexing, evidence-reference verification, and follow-up Q&A inside a single 6-node **LangGraph** `StateGraph`.

## 2. Code Relationship & Execution Mode
- **Primary Module:** `src/pipeline.py` (`DroneSecurityAgent`, `AgentState`)
- **Supporting Modules:** `src/models.py`, `src/analyzer.py`, `src/behaviour.py`, `src/rules.py`, `src/indexer.py`, `src/qa_engine.py`
- **Execution Mode:**
  - **Deterministic Code:** Graph routing, input validation, node execution, SQLite persistence, and evidence verification are 100% deterministic Python.
  - **Configurable Skill Policies:** Numeric thresholds are loaded from `skills/behaviour_intelligence.md` and `skills/drone_safety.md` by `load_skill_policy()` (`src/behaviour.py`).
  - **Optional LLM Reasoning:** Only `summary_and_qa` (`src/qa_engine.py`) optionally calls OpenAI `gpt-4o-mini` if `OPENAI_API_KEY` is set, solely to summarize already-retrieved SQLite/report facts.
  - **Documentation vs Execution:** This file (`skills/agent_workflow.md`) is operational documentation; it is listed by `list_loaded_skills()` in the dashboard but its prose is not dynamically executed by an LLM.

## 3. Input Fields & Validation
`DroneSecurityAgent.process_patrol(frames, scenario_name="Custom Patrol", patrol_id=None)` accepts:
- `frames: List[VideoFrame]` where each `VideoFrame` contains:
  - `frame_id: int` (must be unique within the patrol)
  - `description: str` (simulated textual camera observation)
  - `telemetry: Telemetry(timestamp, zone, altitude_m, battery_pct, drone_state)`
- `scenario_name: str` — label stored in SQLite `patrols` table and `PatrolReport`.
- `patrol_id: Optional[str]` — if `None`, `self.indexer.get_next_patrol_id()` generates `patrol-<max+1>` from SQLite to prevent collisions across restarts.

**Input Validation (before graph execution):**
- Duplicate `frame_id` within `frames` → raises `ValueError`.
- Invalid `HH:MM` timestamp (`not is_valid_timestamp(...)`) → raises `ValueError`.
- Empty `frames == []` → valid edge case; produces `frames_processed=0` and `"No frames were processed during this patrol."`.

## 4. Step-by-Step LangGraph Execution & Routing

```text
START
  ├── (qa_only=True) ──────────────────────────────────────▶ summary_and_qa ─▶ END
  └── (qa_only=False) ─▶ frame_analysis
                           ─▶ context_analysis
                           ─▶ security_alert_detection
                           ─▶ frame_indexing
                                 ├── (len(alerts) > 0) ─▶ evidence_verification ─▶ summary_and_qa ─▶ END
                                 └── (len(alerts) == 0) ─────────────────────────▶ summary_and_qa ─▶ END
```

1. **Node 1 — `frame_analysis` (`_node_frame_analysis`):** Runs `self.analyzer.analyze(frame)` over all frames to produce `detections: List[Detection]`.
2. **Node 2 — `context_analysis` (`_node_context_analysis`):** Computes `entity_counts`, `entity_timeline`, and `context_notes` via `self.analyzer.build_context()`, queries prior confirmed patrols via `self.indexer.get_historical_confirmed_counts(exclude_patrol_id=patrol_id)`, and classifies entities via `assess_behaviours()`.
3. **Node 3 — `security_alert_detection` (`_node_security_alert_detection`):** Evaluates `evaluate_rules()` per frame using `behaviours_by_key`, `entity_timeline`, `alerted_repeat_keys`, and `alerted_parking_keys`.
4. **Node 4 — `frame_indexing` (`_node_frame_indexing`):** Registers `patrol_id` in SQLite (`register_patrol`), indexes each frame and its detections (`index_frame`), and persists alerts (`index_alerts`). Does not wipe previous patrols.
5. **Node 5 — `evidence_verification` (`_node_evidence_verification`, conditional):** Runs only if `alerts` is non-empty. Verifies `frame_id`, `patrol_id`, `timestamp`, and `description in alert.evidence` against SQLite, updating `verified` and `verification_reason`, then persists updated alerts via `index_alerts()`.
6. **Node 6 — `summary_and_qa` (`_node_summary_and_qa`):** Builds `PatrolReport`, generates one-sentence `summary`, caches `self.last_report`, and answers `question` (if provided). Also directly reachable via `agent.ask(question)` (`qa_only=True`).

## 5. Expected Output Structure
`PatrolReport` (`src/models.py`):
- `scenario_name`, `frames_processed`, `patrol_id`
- `detections: List[Detection]`, `alerts: List[SecurityAlert]`
- `summary: str`, `context_notes: List[str]`, `behaviour_assessments: List[BehaviourAssessment]`
- `execution_trace: List[str]` (e.g. `["frame_analysis", "context_analysis", "security_alert_detection", "frame_indexing", "evidence_verification", "summary_and_qa"]`)

## 6. Concrete Input → Decision → Output Example
- **Input:** `VideoFrame(1, "Person loitering at main gate", Telemetry("00:01", "main gate", 10.0, 95, "patrolling"))`
- **Decision:** `frame_analysis` extracts `Person` (`loitering`) → `context_analysis` classifies `SUSPICIOUS` → `security_alert_detection` raises `HIGH` `Loitering Detection` → `frame_indexing` stores in SQLite → `_route_after_indexing` routes to `evidence_verification` (`verified=True`) → `summary_and_qa` generates summary.
- **Output:** `PatrolReport` with `len(alerts) == 1`, `alerts[0].verified == True`, and `execution_trace` containing all 6 nodes.

## 7. Constraints & Limitations
- Processes simulated textual descriptions rather than real video frames or computer-vision inference.
- `DroneSecurityAgent(db_path=":memory:")` keeps SQLite in memory for the session; pass a file path for cross-restart persistence.
