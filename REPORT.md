# FlytBase Hiring Assignment Report: Drone Security Analyst Agent

## 1. Architecture & Data Flow
The system uses a single **6-node LangGraph `StateGraph`** (`src/pipeline.py`) with conditional routing:
1. **`frame_analysis` (`src/analyzer.py`):** Splits simulated textual frame descriptions into clauses so each entity receives its own activity, optional plate/ID, and entity-specific authorization (`authorized` vs `unauthorized`).
2. **`context_analysis` (`src/analyzer.py`, `src/behaviour.py`):** Aggregates cross-frame sightings, queries prior confirmed patrols from SQLite, calculates midnight-safe observation spans and separate visits (`visit_separation_minutes`), and classifies entities into `NORMAL`, `UNKNOWN`, `UNUSUAL`, or `SUSPICIOUS`.
3. **`security_alert_detection` (`src/rules.py`):** Evaluates security and drone safety rules using behaviour context and thresholds loaded from `skills/*.md`.
4. **`frame_indexing` (`src/indexer.py`):** Persists patrols (`patrols`), frames (`frames`), and deduplicated detections (`detections`) in SQLite with `PRAGMA foreign_keys = ON` and indexes.
5. **`evidence_verification` (`src/pipeline.py`):** Conditional node (runs when `alerts > 0`) verifying that each alert's `patrol_id`, `frame_id`, `timestamp`, and `evidence` match the indexed SQLite frame. Preserves unverified alerts with `verified=False` and a clear reason.
6. **`summary_and_qa` (`src/qa_engine.py`):** Generates a one-sentence patrol summary and handles follow-up Q&A (also directly reachable from `START` via `qa_only=True`).

## 2. Behaviour Classification & False-Positive Prevention
- **Entity-scoped authorization:** `authorized` is bound per clause and explicitly rejects `unauthorized` / `not authorized`.
- **Visits vs. Sightings:** Consecutive frames within `visit_separation_minutes` (default `30`) count as one continuous visit rather than separate visits.
- **Midnight rollover:** Observation span across `23:50` → `00:10` is computed as `20` minutes.
- **Conservative escalation:** First-time visitors remain `UNKNOWN`; nighttime arrival alone is `UNUSUAL`, never automatically `SUSPICIOUS`.

## 3. Evidence Verification Limitations
`evidence_verification` confirms **reference integrity** (`Evidence Reference Verified` — that the cited frame, timestamp, and description exist in SQLite). It does **not** independently confirm that a physical security threat occurred.

## 4. Testing Methodology
Verified with 12 deterministic tests in `tests/test_agent.py` covering clause isolation, entity-specific authorization, behaviour classes, midnight rollover, persistent multi-patrol SQLite history, skill threshold changes, drone safety states, evidence verification mismatches, and grounded Q&A.

## 5. Limitations & Future Improvements
- **Simulated input:** The prototype processes simulated textual frame descriptions and telemetry rather than live RTSP video or computer-vision models.
- **Production path:** Swap `FrameAnalyzer` with a Vision-Language Model (e.g. Qwen2-VL / YOLO+CLIP), stream live FlytBase telemetry over MQTT/Kafka, and pair SQLite/PostgreSQL with vector embeddings (`pgvector`).
