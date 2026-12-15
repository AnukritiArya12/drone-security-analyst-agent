# FlytBase Hiring Assignment Report: Drone Security Analyst Agent

## 1. Approach & Design
The system is built as a single **6-node LangGraph `StateGraph`** (`src/pipeline.py`) with conditional routing:

```mermaid
flowchart LR
    S["START"] -->|qa_only=True| QA["6. summary_and_qa"]
    S -->|patrol run| FA["1. frame_analysis"]
    FA --> CA["2. context_analysis"]
    CA --> SA["3. security_alert_detection"]
    SA --> FI["4. frame_indexing (SQLite)"]
    FI -->|alerts > 0| EV["5. evidence_verification"]
    FI -->|alerts == 0| QA
    EV --> QA
    QA --> E["END"]
```

- **Clause-level perception (`src/analyzer.py`):** Splits each simulated frame into independent clauses so activities, license plates/IDs, and entity-specific authorization (`authorized` vs `unauthorized`) never bleed across entities.
- **Cross-frame behaviour intelligence (`src/behaviour.py`):** Separates raw frame sightings from distinct visits (`visit_separation_minutes=30`), handles midnight rollover (`23:50 -> 00:10 = 20m`), and classifies entities into `NORMAL`, `UNKNOWN`, `UNUSUAL`, or `SUSPICIOUS` using a transparent risk score (critical signals force `SUSPICIOUS`; weak signals add configurable points) defined in `skills/*.md`.
- **Rule-based alerting (`src/rules.py`):** Evaluates 7 deterministic security and drone safety rules, deduplicating repeated-vehicle and prolonged-presence alerts per patrol.
- **Persistent SQLite index (`src/indexer.py`):** Stores `patrols`, `frames`, `detections`, and `alerts` with `PRAGMA foreign_keys = ON` and safe `ON CONFLICT DO UPDATE` upserts so multi-patrol history is preserved across runs.
- **Evidence verification (`src/pipeline.py`):** Verifies that each alert's `patrol_id`, `frame_id`, `timestamp`, and `evidence` match the indexed SQLite frame (`Evidence Reference Verified`), while preserving mismatched alerts with `verified=False`.

## 2. Assumptions (Dataset & Model Choices)
- **Dataset choice:** Per the assignment option to *"Simulate video frames with text descriptions and telemetry"*, I created 3 deterministic 24-hour patrol scenarios in `src/simulator.py` (`Full 24h Property Patrol`, `Midnight Intrusion & Loitering`, `Repeated Vehicle & Delivery Check`) plus live custom-frame injection in the Streamlit sidebar.
- **Model choice:** Instead of running heavy Vision-Language Models (CLIP/BLIP/YOLO) or mandatory paid LLM calls on every frame, the core pipeline uses **deterministic Python + regex + SQLite** with **optional `gpt-4o-mini`** in `src/qa_engine.py` (used only when `OPENAI_API_KEY` is provided to explain already-retrieved SQLite facts). This guarantees zero-latency alerting and 100% offline reliability on the deployed link.

## 3. Tool Choices & Configurations
- **LangGraph (`StateGraph`) over multi-agent frameworks:** Keeps state transitions explicit, auditable via `execution_trace`, and supports conditional routing (skipping `evidence_verification` when 0 alerts occur, and jumping directly to `summary_and_qa` for follow-up Q&A).
- **SQLite over vector databases:** Zero-setup relational persistence with foreign-key integrity, overnight time-range queries (`22:00`–`03:00`), and multi-patrol history without external infrastructure.
- **Streamlit (`app.py`):** Enables an interactive dashboard with cached patrol state (preventing unnecessary LangGraph reruns on UI interactions), live custom-frame injection, index filtering, and Q&A.
- **Markdown `skills/` (`skills/*.md`):** Human-readable decision policy that is also live configuration. `behaviour_intelligence.md` defines a signal catalogue with risk points (`points_*`), class cut-offs (`unusual_min_score`, `suspicious_min_score`), zone vocabulary and time thresholds, parsed at runtime by `load_skill_policy()` / `load_zone_policy()`. A test edits the skill file and proves classification and alert severity change accordingly.

## 4. Testing
Tested with **20 automated `unittest` cases** (`tests/test_agent.py`, all 20 passing offline) plus Streamlit `AppTest` verification:
- **Dynamic & emergency scenarios:** Midnight loitering (`00:01` at `main gate`), perimeter fence climbing, restricted warehouse entry, and drone low-battery Return-to-Dock (`patrolling` vs `docked`/`returning`/`idle`).
- **False-positive & edge cases:** `unauthorized` vs `authorized` in the same frame, unplated similar vehicles (`unconfirmed`), midnight-rollover span (`23:50 -> 00:10`), SQLite `ON CONFLICT` upserts, legacy schema migration, duplicate `frame_id` / invalid timestamp rejection, and unverified alert preservation (`verified=False`).

## 5. Results (Sample Outputs)
- **Event Log:** `"Blue Ford F150 spotted at garage, 12:00."`
- **Verified Alert:** `[HIGH] Loitering Detection (Frame #1 | 00:01 @ main gate | Evidence Reference Verified): Person loitering at main gate, 00:01. Action: Activate spotlight, record clip, and notify property owner.`
- **Behaviour Classification:** `White Delivery Van` → `NORMAL`; `Silver Honda Civic` → `UNKNOWN`; `Blue Ford F150` (unplated, seen twice) → `UNUSUAL`; `Person` (loitering at `00:01`) → `SUSPICIOUS`.
- **One-Sentence Summary:** `"Across 7 frames in patrol-1, the drone detected Person, White Delivery Van, Package, Blue Ford F150, Animal and raised 4 alert(s) (2 high-severity) requiring attention."`

## 6. AI Tool Usage
- Used AI coding assistance iteratively: started with a sequential prototype, then directed AI to refactor into a 6-node LangGraph `StateGraph`, isolate entity/activity extraction per clause, fix midnight-rollover dwell math, replace `INSERT OR REPLACE` with `ON CONFLICT DO UPDATE` in SQLite, and add regression tests for every bug found.
- Reviewed every generated module, caught and fixed edge cases (such as `"idling"` falsely matching an `"id"` regex and `INSERT OR REPLACE` cascade-deleting child detections), and verified all behaviour with `unittest` and manual Streamlit runs.

## 7. New Tools Learned
- **LangGraph (`StateGraph`, conditional edges, shared `TypedDict` state):** Learned how to structure deterministic workflows as graph nodes with conditional routing and separate `qa_only` entry paths.
- **SQLite foreign-key integrity & migrations:** Learned why `INSERT OR REPLACE` triggers `ON DELETE CASCADE` on child rows and how `ON CONFLICT DO UPDATE` prevents silent data loss.

## 8. Limitations & Next Steps
- **Current limitation:** Processes simulated textual descriptions rather than real RTSP video streams or computer-vision inference.
- **Next steps with more time:** Swap `FrameAnalyzer` with a Vision-Language Model (e.g., Qwen2-VL or YOLO + CLIP) on RTSP keyframes, stream live FlytBase MAVLink/MQTT telemetry, and pair PostgreSQL with `pgvector` for semantic visual search across months of patrols.