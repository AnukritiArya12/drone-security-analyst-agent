---
name: behaviour-intelligence
description: Configurable behaviour classification (NORMAL, UNKNOWN, UNUSUAL, SUSPICIOUS), midnight-rollover observation span, separate-visit counting, and security alert rules.
---

# Skill: Behaviour Intelligence & Threat Triage

## 1. Purpose & Responsibilities
This skill defines how `src/behaviour.py` (`assess_behaviours`) classifies tracked entities into `NORMAL`, `UNKNOWN`, `UNUSUAL`, or `SUSPICIOUS` and how `src/rules.py` (`evaluate_rules`) converts detections and behaviour context into deduplicated security alerts.

## 2. Code Relationship & Execution Mode
- **Consuming Modules:** `src/behaviour.py` (`load_skill_policy`, `assess_behaviours`) and `src/rules.py` (`evaluate_rules`).
- **Execution Mode:**
  - **Configurable Numeric Policy:** `load_skill_policy()` scans `skills/*.md` for `` `<key>`: <int> ``. Only positive integers (`val > 0`) override defaults; missing or invalid values fall back to `_DEFAULT_POLICY`.
  - **Deterministic Code:** All classification logic, midnight-rollover math, visit separation, and rule evaluation are deterministic Python.
  - **Documentation vs Execution:** The prose rules below describe the exact Python logic in `src/behaviour.py` and `src/rules.py`; no LLM parses this Markdown at runtime.

## 3. Configurable Policy Parameters
- `prolonged_dwell_minutes`: 120
- `repeat_visit_threshold`: 2
- `visit_separation_minutes`: 30
- `night_start_hour`: 22
- `night_end_hour`: 5

*(Default fallbacks in `src/behaviour.py`: `120`, `2`, `30`, `22`, `5`.)*

## 4. Input Fields & Step-by-Step Processing Logic
`assess_behaviours(detections, historical_counts=None)` groups `detections` by `build_entity_key(label, identifier, object_type, frame_id)`:
1. **Chronological Sorting & Midnight Rollover (`_compute_visits_and_span`):**
   - Sorts detections by `frame_id`, converts valid `HH:MM` timestamps to minutes since midnight, and unwraps midnight rollover **only** when transitioning from late night (`>= 20:00`, i.e. `1200` min) to early morning (`< 06:00`, i.e. `360` min), adding `1440` minutes.
   - Computes `dwell_minutes` = **estimated observation span** (`last - first` minutes). Never claims uninterrupted physical presence.
   - Counts `visit_count` starting at `1`, incrementing only when `curr - prev > visit_separation_minutes`.
2. **Historical Context:**
   - Queries `prior_visits = historical_counts.get(key, 0)` **only** when `identity_confidence == "confirmed"` (an explicit `identifier` such as a license plate exists).

## 5. Classification Criteria (`_assess_single_entity`)
- **SUSPICIOUS:** Triggered if ANY suspicious indicator occurs (`climbing`, `loitering` at night/gate/restricted zone, unauthorized entry in `"restricted"` zone, vehicle `idling` at night when not authorized) OR if `>= 2` independent unusual categories occur where `"night_arrival"` is paired with `"prolonged_presence"` or `"repeated_visits"`.
- **NORMAL:** Triggered if `is_authorized` (and no suspicious indicators), OR expected delivery (`object_type == "package"`, `"delivery"` in label, or `activity == "dropped off"` without suspicious indicators), OR `prior_visits >= 2` with zero suspicious/unusual indicators.
- **UNUSUAL:** Triggered if any unusual indicator exists (`day_loitering`, `night_arrival` without delivery/auth, `prolonged_presence >= prolonged_dwell_minutes` for non-delivery/non-auth vehicles, or `visit_count >= repeat_visit_threshold` for non-delivery/non-auth vehicles).
- **UNKNOWN:** Default for first-time sightings with zero concerning indicators. Never marks a first-time visitor or nighttime arrival alone as `SUSPICIOUS`.

## 6. Security Alert Rules & Severities (`src/rules.py`)
1. **Loitering Detection:** `person` + `loitering` + `not authorized` → `HIGH` (night/gate/restricted) or `MEDIUM` (daytime non-gate).
2. **Perimeter Breach:** `person` + `climbing` → `HIGH`.
3. **Suspicious Night Vehicle:** `vehicle` + `idling` + `is_night` + `not authorized` → `HIGH`.
4. **Restricted Zone Entry:** `"restricted"` in zone + (`person` or `vehicle`) + `not authorized` → `HIGH`.
5. **Repeated Vehicle Pattern:** `vehicle` + `visit_count >= repeat_visit_threshold` + `not authorized` + `not delivery` → `MEDIUM` (deduplicated once per vehicle key per patrol via `alerted_repeat_keys`).
6. **Prolonged Vehicle Presence:** `vehicle` + `dwell_minutes >= prolonged_dwell_minutes` + `not authorized` + `not delivery` + `activity in ("parked", "idling", "spotted")` → `MEDIUM` (deduplicated once per vehicle key per patrol via `alerted_parking_keys`).

## 7. Expected Output Structure
`BehaviourAssessment(entity_key, label, object_type, classification, visit_count, dwell_minutes, timeline, reasons, sighting_count, identity_confidence)`

## 8. Edge Cases & Limitations
- Invalid timestamps are skipped during span/visit calculations and do not trigger prolonged-presence alerts.
- Two sightings of an unplated vehicle stay `identity_confidence = "unconfirmed"` and are worded as `"Possible repeated vehicle sightings (unconfirmed without plate/ID)"`.
- Note: `Perimeter Breach` (`climbing`) fires regardless of `authorized` flag, as fence climbing is always treated as a breach.

## 9. Concrete Input → Decision → Output Examples
- **Example 1 (Midnight Rollover):** `Blue Ford F150 plate F150-9` at `23:50`, `00:00`, `00:10` → `sighting_count=3`, `visit_count=1` (within `30m`), `dwell_minutes=20` → `UNUSUAL` (`night_arrival`), no repeat or prolonged-presence alert.
- **Example 2 (First-Time Daytime Visitor):** `Silver Honda Civic spotted at driveway` at `11:00` → `UNKNOWN`, 0 alerts.
- **Example 3 (Delivery):** `White delivery van parked at front porch, driver dropped off package` at `09:30` → `NORMAL`, 0 alerts.
