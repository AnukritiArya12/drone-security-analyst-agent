---
name: summary-and-qa
description: LangGraph Node 6 skill defining one-sentence patrol summary generation, SQLite-grounded follow-up Q&A routing, and optional OpenAI fact-summarization.
---

# Skill: Patrol Summary & Grounded Follow-Up Q&A (LangGraph Node 6)

## 1. Purpose & Responsibilities
This skill instructs Node 6 (`_node_summary_and_qa` in `src/pipeline.py` -> `src/qa_engine.py`) on how to generate a one-sentence summary of the patrol and answer follow-up questions strictly from indexed SQLite records and `PatrolReport` data.

## 2. Code Relationship & Execution Mode
- **Primary Module:** `src/qa_engine.py` (`generate_one_sentence_summary`, `answer_question`, `_retrieve_grounded_facts`)
- **Execution Mode:**
  - **Deterministic Code:** Summary generation and all SQLite/report fact retrieval are 100% deterministic and work offline.
  - **Optional LLM (`OPENAI_API_KEY`):** `_try_openai_answer()` sends **only** the already-retrieved `retrieved_facts` string to `gpt-4o-mini` (`temperature=0.1`) and outputs `Evidence-backed facts` followed by `Generated explanation`.

## 3. Grounded Q&A Routing
- **Patrol Scope:** Uses `patrol_id = None` (all patrols) when the question mentions `history`, `previous`, `prior`, `all patrols`, or `past patrols`; otherwise scopes to `report.patrol_id`.
- **Retrieval Order:**
  1. Two `HH:MM` timestamps → `indexer.query_by_time()`
  2. `battery` → min/max & per-frame `battery_pct`
  3. Known zone → `indexer.search(zone=...)`
  4. `last seen` / `when was` → `indexer.search(keyword=...)` sorted by `(timestamp, patrol_id, frame_id)`, returning `matches[-1]`
  5. `alert` / `warning` / `danger` / `midnight` → `indexer.get_alerts(patrol_id=..., night_only=...)`
  6. `behaviour` / `suspicious` / `unusual` / `normal` / `unknown` → `report.behaviour_assessments`
  7. `history` / `timeline` / `visited` / `patrols` → `indexer.get_entity_history()`
  8. `vehicle` / `object` / `repeat` / `summary`
  9. Keyword fallback → `indexer.search()`
  10. No match → `"Insufficient indexed evidence..."` (never invents facts).
