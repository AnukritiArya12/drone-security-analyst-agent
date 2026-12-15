---
name: sqlite-indexing-and-qa
description: Persistent multi-patrol SQLite indexing, legacy migration, evidence-reference verification, and evidence-grounded follow-up Q&A routing.
---

# Skill: Persistent SQLite Indexing, Evidence Verification & Grounded Q&A

## 1. Purpose & Responsibilities
This skill documents persistent multi-patrol SQLite storage (`src/indexer.py`), alert evidence-reference verification (`src/pipeline.py` Node 5), and grounded Q&A retrieval (`src/qa_engine.py`, Node 6).

## 2. Code Relationship & Execution Mode
- **Primary Modules:** `src/indexer.py` (`FrameIndexer`, `is_valid_timestamp`), `src/pipeline.py` (`_node_frame_indexing`, `_node_evidence_verification`, `_node_summary_and_qa`), `src/qa_engine.py` (`generate_one_sentence_summary`, `answer_question`).
- **Execution Mode:**
  - **Deterministic Code:** All SQLite schema management, migrations, upserts, time validation, evidence verification, and fact retrieval (`_retrieve_grounded_facts`) are 100% deterministic Python/SQLite.
  - **Optional LLM Reasoning:** If `OPENAI_API_KEY` is set, `_try_openai_answer()` sends **only** the already-retrieved `retrieved_facts` string to `gpt-4o-mini` (`temperature=0.1`) and outputs `Evidence-backed facts` followed by `Generated explanation`. Without an API key, deterministic facts are returned directly.

## 3. SQLite Schema & Integrity (`src/indexer.py`)
`PRAGMA foreign_keys = ON` is enabled on connection initialization.
- **`patrols`:** `patrol_id` (PK), `scenario_name`, `created_at`. `get_next_patrol_id()` scans existing `patrol-<N>` IDs to prevent collisions across restarts.
- **`frames`:** Composite PK `(patrol_id, frame_id)`, `timestamp`, `zone`, `altitude_m`, `battery_pct`, `description`, `objects_csv`, `alert_count`, `FOREIGN KEY (patrol_id) REFERENCES patrols(patrol_id) ON DELETE CASCADE`.
- **`detections`:** `patrol_id`, `frame_id`, `timestamp`, `zone`, `object_type`, `label`, `identifier`, `authorized`, `activity`, `log_message`, `FOREIGN KEY (patrol_id, frame_id) REFERENCES frames(patrol_id, frame_id) ON DELETE CASCADE`.
- **`alerts`:** `patrol_id`, `frame_id`, `timestamp`, `zone`, `severity`, `rule_name`, `message`, `recommendation`, `evidence`, `verified`, `verification_reason`, `FOREIGN KEY (patrol_id) REFERENCES patrols(patrol_id) ON DELETE CASCADE` (references `patrols` rather than `frames` so unverified alerts with invalid `frame_id`s are still persisted).
- **Safe Upserts & Deduplication:** `register_patrol()` and `index_frame()` use `INSERT ... ON CONFLICT DO UPDATE` (never `INSERT OR REPLACE`). `index_frame()` deletes prior `detections` for `(patrol_id, frame_id)` before inserting; `index_alerts()` replaces `alerts` for `patrol_id`.
- **Legacy Migration:** `_migrate_legacy_frames_if_needed()` migrates older single-patrol `frames` and `detections` tables into `legacy-patrol` without data loss.

## 4. Search & Time Validation
- `is_valid_timestamp()` enforces `^([01]\d|2[0-3]):[0-5]\d$`. Invalid `start_time` or `end_time` filters safely return `[]`.
- Overnight ranges (`start_time > end_time`, e.g., `22:00`–`03:00`) query `(timestamp >= ? OR timestamp <= ?)`.
- Keyword search strips stopwords (`show`, `all`, `events`, `patrol`, `patrols`, `previous`, `past`, `history`, etc.) and joins remaining terms with `AND`.

## 5. Evidence Reference Verification (`_node_evidence_verification`)
For each alert, retrieves `self.indexer.get_frame_by_id(alert.frame_id, patrol_id=target_patrol)`:
- Missing frame → `verified = False` (`"Evidence Reference Unverified: Frame #<id> not found..."`)
- Timestamp mismatch → `verified = False` (`"Evidence Reference Unverified: timestamp mismatch..."`)
- Empty evidence or description mismatch → `verified = False` (`"Evidence Reference Unverified: alert evidence does not match..."`)
- All match → `verified = True` (`"Evidence Reference Verified: matches <patrol_id> Frame #<id> (<timestamp>); does not independently confirm threat."`)

All alerts (verified and unverified) are preserved and persisted.

## 6. Grounded Q&A Routing (`src/qa_engine.py`)
- **Scope:** `patrol_id = None` (all patrols) if question mentions `history`, `previous`, `prior`, `all patrols`, or `past patrols`; otherwise `report.patrol_id`.
- **Deterministic Retrieval Order:** (1) Two `HH:MM` timestamps → `query_by_time()`; (2) `battery` → min/max & per-frame levels; (3) Known zone → `search(zone=...)`; (4) `last seen` / `when was` → `search(keyword=...)` sorted by `(timestamp, patrol_id, frame_id)` taking `matches[-1]`; (5) `alert`/`warning`/`danger`/`midnight` → `indexer.get_alerts()`; (6) `behaviour`/`suspicious`/`unusual`/`normal`/`unknown` → `report.behaviour_assessments`; (7) `history`/`timeline`/`visited`/`patrols` → `indexer.get_entity_history()`; (8) `vehicle`/`object`/`repeat`/`summary`; (9) Keyword fallback `indexer.search()`; (10) `"Insufficient indexed evidence..."`.

## 7. Concrete Input → Decision → Output Example
- **Input:** `"Were there any alerts in previous patrols?"` after `patrol-old` (midnight loitering) and `patrol-new` (0 alerts).
- **Decision:** `previous patrols` sets `scope_patrol_id = None` → `indexer.get_alerts(patrol_id=None)` retrieves `patrol-old`'s persisted alert from SQLite.
- **Output:** `"- [HIGH] [patrol-old] Frame #1 (00:01 @ main gate): Person loitering at main gate, 00:01. [Evidence Reference Verified: ...]"`
