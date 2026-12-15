---
name: frame-indexing
description: LangGraph Node 4 skill defining persistent multi-patrol SQLite indexing, ON CONFLICT upserts, foreign-key integrity, legacy migration, and time/object/zone queries.
---

# Skill: Persistent Frame-by-Frame SQLite Indexing (LangGraph Node 4)

## 1. Purpose & Responsibilities
This skill instructs Node 4 (`_node_frame_indexing` in `src/pipeline.py` -> `FrameIndexer` in `src/indexer.py`) on how to store patrols, frames, detections, and alerts in SQLite without overwriting historical patrols or duplicating detections.

## 2. Code Relationship & Execution Mode
- **Primary Module:** `src/indexer.py` (`FrameIndexer`, `is_valid_timestamp`)
- **Execution Mode:** 100% deterministic Python + SQLite (`PRAGMA foreign_keys = ON`).

## 3. SQLite Schema & Integrity
- **`patrols`:** `patrol_id` (PK), `scenario_name`, `created_at`. `get_next_patrol_id()` prevents ID collisions across restarts.
- **`frames`:** Composite PK `(patrol_id, frame_id)`, `timestamp`, `zone`, `altitude_m`, `battery_pct`, `description`, `objects_csv`, `alert_count`, `FOREIGN KEY (patrol_id) REFERENCES patrols(patrol_id) ON DELETE CASCADE`.
- **`detections`:** `patrol_id`, `frame_id`, `timestamp`, `zone`, `object_type`, `label`, `identifier`, `authorized`, `activity`, `log_message`, `FOREIGN KEY (patrol_id, frame_id) REFERENCES frames(patrol_id, frame_id) ON DELETE CASCADE`.
- **`alerts`:** `patrol_id`, `frame_id`, `timestamp`, `zone`, `severity`, `rule_name`, `message`, `recommendation`, `evidence`, `verified`, `verification_reason`, `FOREIGN KEY (patrol_id) REFERENCES patrols(patrol_id) ON DELETE CASCADE`.
- **Safe Upserts:** Uses `INSERT ... ON CONFLICT DO UPDATE` (never `INSERT OR REPLACE`, preventing cascade deletes). `index_frame()` clears prior `detections` for `(patrol_id, frame_id)` before inserting.
- **Legacy Migration:** `_migrate_legacy_frames_if_needed()` migrates older single-patrol `frames` and `detections` into `legacy-patrol`.

## 4. Time Validation & Search
- `is_valid_timestamp()` enforces `^([01]\d|2[0-3]):[0-5]\d$`. Invalid time filters return `[]`.
- Overnight ranges (`start_time > end_time`, e.g. `22:00`–`03:00`) query `(timestamp >= ? OR timestamp <= ?)`.
- Multi-term keyword search strips stopwords (`show`, `all`, `events`, `patrol`, `patrols`, etc.) and joins terms with `AND`.
