---
name: evidence-verification
description: Conditional LangGraph Node 5 skill that retrieves indexed frames from SQLite, verifies alert frame_id, timestamp, and description, and preserves unverified alerts with reasons.
---

# Skill: Evidence Reference Verification (LangGraph Node 5)

## 1. Purpose & Responsibilities
This skill defines how Node 5 (`_node_evidence_verification` in `src/pipeline.py`)
grounds every raised `SecurityAlert` against the persisted SQLite frame record
before the final `PatrolReport` is returned.

## 2. Code Relationship & Execution Mode
- **Primary Module:** `src/pipeline.py` (`_node_evidence_verification`, `_route_after_indexing`)
- **Supporting Module:** `src/indexer.py` (`get_frame_by_id`, `index_alerts`)
- **Execution Mode:** 100% deterministic Python + SQLite lookup. Runs conditionally only when `len(alerts) > 0`.

## 3. Step-by-Step Verification Logic
For every `alert` in `state["alerts"]`:
1. Resolve `target_patrol = alert.patrol_id or patrol_id`.
2. Query SQLite: `indexed_frame = self.indexer.get_frame_by_id(alert.frame_id, patrol_id=target_patrol)`.
3. Check 3 conditions in order:
   - **Frame exists:** If `indexed_frame is None` → `verified = False`, reason = `"Evidence Reference Unverified: Frame #<id> not found in <patrol>."`
   - **Timestamp matches:** If `indexed_frame["timestamp"] != alert.timestamp` → `verified = False`, reason = `"Evidence Reference Unverified: timestamp mismatch..."`
   - **Description matches evidence:** If `not alert.evidence.strip()` or `indexed_frame["description"] not in alert.evidence` → `verified = False`, reason = `"Evidence Reference Unverified: alert evidence does not match indexed frame description."`
   - **All 3 pass:** `verified = True`, reason = `"Evidence Reference Verified: matches <patrol> Frame #<id> (<timestamp>); does not independently confirm threat."`
4. **Preserve all alerts:** Both verified and unverified alerts are kept and persisted via `self.indexer.index_alerts(patrol_id, checked_alerts)`.

## 4. Important Limitation
`Evidence Reference Verified` confirms **data integrity** (the cited frame, timestamp, and text exist in SQLite). It does **not** independently confirm that a physical threat occurred.
