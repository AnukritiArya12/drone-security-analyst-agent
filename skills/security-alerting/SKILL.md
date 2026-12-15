---
name: security-alerting
description: LangGraph Node 3 skill defining how security rules (loitering, perimeter breach, night idling, restricted zone, repeated vehicles, prolonged presence) raise deduplicated alerts with evidence.
---

# Skill: Security Alert Detection (LangGraph Node 3)

## 1. Purpose & Responsibilities
This skill instructs Node 3 (`_node_security_alert_detection` in `src/pipeline.py` -> `evaluate_rules()` in `src/rules.py`) on how to evaluate each frame's detections and cross-frame behaviour context to raise deduplicated `SecurityAlert` objects with supporting frame evidence.

## 2. Code Relationship & Execution Mode
- **Primary Module:** `src/rules.py` (`evaluate_rules`)
- **Consumed Policies:** `night_start_hour`, `night_end_hour`, `repeat_visit_threshold`, `prolonged_dwell_minutes`, and the zone vocabulary lists (`loitering_sensitive_zones`, `restricted_zones`) from `skills/behaviour_intelligence.md` (defined there once; edit them there), and `low_battery_threshold_pct` from `skills/drone_safety.md`.
- **Same signals as classification:** Rules 1-4 use the same critical-signal definitions as `behaviour_intelligence.md` section 5, so an alert and an entity's `SUSPICIOUS` class never disagree about what counts as loitering or restricted entry.
- **Execution Mode:** 100% deterministic Python.

## 3. Security Rules (Rules 1–6)
1. **Loitering Detection:** `person` + `loitering` + `not det.authorized` → `HIGH` (night, or zone contains a `loitering_sensitive_zones` word such as `gate`/`restricted`) else `MEDIUM`.
2. **Perimeter Breach:** `person` + `climbing` → `HIGH` (always fires regardless of authorization).
3. **Suspicious Night Vehicle:** `vehicle` + `idling` + `is_night` + `not det.authorized` → `HIGH`.
4. **Restricted Zone Entry:** zone contains a `restricted_zones` word + (`person` or `vehicle`) + `not det.authorized` → `HIGH`.
5. **Repeated Vehicle Pattern:** `vehicle` + `visit_count >= repeat_visit_threshold` + `not det.authorized` + `not is_delivery` → `MEDIUM` (deduplicated once per vehicle key per patrol via `alerted_repeat_keys`).
6. **Prolonged Vehicle Presence:** `vehicle` + `dwell_minutes >= prolonged_dwell_minutes` + `not det.authorized` + `not is_delivery` + `activity in ("parked", "idling", "spotted")` → `MEDIUM` (deduplicated once per vehicle key per patrol via `alerted_parking_keys`).

*(Hardware Rule 7 — `Drone Low Battery Safety` — is defined in `skills/drone_safety.md`.)*

## 4. Evidence Attachment
Every alert attaches `evidence = "Frame #<id> (<timestamp>, <zone>, alt=<alt>m, bat=<pct>%): \"<description>\""` and `patrol_id` for Node 5 (`evidence_verification`).