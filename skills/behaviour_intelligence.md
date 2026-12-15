---
name: behaviour-intelligence
description: Risk-score behaviour classification (NORMAL, UNKNOWN, UNUSUAL, SUSPICIOUS) with a signal catalogue, configurable points/thresholds/zones, midnight-safe visit counting, and the alert rules built on it.
---

# Skill: Behaviour Intelligence & Threat Triage

## 1. Purpose & Responsibilities
This skill is the **decision policy** of the agent. It defines (a) what the agent treats as a *signal* about an entity, (b) how many risk points each signal is worth, and (c) which score maps to `NORMAL`, `UNKNOWN`, `UNUSUAL` or `SUSPICIOUS`. `src/behaviour.py` (`assess_behaviours`) applies it to every tracked entity, and `src/rules.py` (`evaluate_rules`) turns the result into deduplicated alerts.

Design goal: **a single weak clue never raises a security incident; only strong behaviour, or several weak clues together, does.** This keeps false alerts low for the property owner.

## 2. Code Relationship & Execution Mode
- **Consuming modules:** `src/behaviour.py` (`load_skill_policy`, `load_zone_policy`, `assess_behaviours`) and `src/rules.py` (`evaluate_rules`).
- **This file is live configuration, not just documentation.** At runtime the code reads every `` `key`: value `` line in section 3 (integers via `load_skill_policy()`, comma-separated zone words via `load_zone_policy()`). Edit a value here and the next patrol uses it; no code change needed.
- Invalid, missing or non-positive values fall back to the defaults in `src/behaviour.py`.
- The prose, tables and examples are human documentation and are not parsed. No LLM reads this file; all classification is deterministic Python.
- Each key must be defined **exactly once** across `skills/*.md` (if duplicated, the file read last wins).

## 3. Configurable Policy (live values)

**Time and visit thresholds**
- `prolonged_dwell_minutes`: 120
- `repeat_visit_threshold`: 2
- `visit_separation_minutes`: 30
- `night_start_hour`: 22
- `night_end_hour`: 5

**Risk points of each scored signal**
- `points_day_loitering`: 2
- `points_night_arrival`: 3
- `points_prolonged_presence`: 2
- `points_repeated_visits`: 2

**Score cut-offs**
- `unusual_min_score`: 2
- `suspicious_min_score`: 5

**Zone vocabulary (comma-separated words matched inside the zone name)**
- `loitering_sensitive_zones`: gate, restricted
- `restricted_zones`: restricted

## 4. How the Agent Detects and Classifies (end-to-end chain)
1. **Perception (`entity_extraction`):** the frame text is split into clauses; each clause yields `object_type` (vehicle / person / package / animal), `label`, `activity` (loitering, climbing, idling, dropped off, entered, parked, walking, spotted), optional plate/ID, and an `authorized` flag that applies **only to the entity in that clause**.
2. **Tracking:** detections are grouped by `build_entity_key(label, identifier, object_type, frame_id)`. A vehicle with a plate is a *confirmed* identity; a vehicle without one is *unconfirmed*; a generic `Person` is scoped to its own frame and never merged with other people.
3. **Time model (`_compute_visits_and_span`):** frames are ordered by `frame_id`, times are unwrapped across midnight (only a jump from `>= 20:00` to `< 06:00` adds 24 h), `dwell_minutes` = last minus first sighting (an **estimated observation span**, never proof of uninterrupted presence), and `visit_count` increases only when two sightings are more than `visit_separation_minutes` apart.
4. **Signals:** every detection is tested against the signal catalogue (section 5). Matches are collected with a human-readable reason.
5. **Score:** `risk_score` = sum of the points of the distinct scored signals found. If any **critical** signal fired, the score is raised to at least `suspicious_min_score`.
6. **Class:** the decision order in section 6 maps the score and context to a class. The dashboard and Q&A show the class, the reasons and the `risk_score`.

## 5. Signal Catalogue

### Critical signals (strong on their own; force `SUSPICIOUS`)
| Signal | Fires when | Why it is safe from false positives |
|---|---|---|
| Climbing | activity is `climbing` | Fence/wall climbing is never routine. Fires even if the clause says authorized. |
| Loitering at night or at a sensitive zone | activity is `loitering` AND (night hour OR zone contains a `loitering_sensitive_zones` word) | Plain walking is not loitering. Daytime loitering elsewhere is only a scored signal. |
| Unauthorized entry in restricted zone | zone contains a `restricted_zones` word AND object is person/vehicle AND entity not marked authorized | Authorization is read from the entity's own clause; "unauthorized"/"not authorized" never counts as authorized. |
| Night vehicle idling | vehicle AND activity `idling` AND night hour AND not authorized | Parked/spotted at night is not idling. |

### Scored signals (weak individually; add points)
| Signal | Fires when | Guards (never fires for) | Points key |
|---|---|---|---|
| `day_loitering` | `loitering` outside night and outside sensitive zones | - | `points_day_loitering` |
| `night_arrival` | detection in night hours and not covered by night idling | authorized entities, deliveries | `points_night_arrival` |
| `prolonged_presence` | vehicle, `dwell_minutes >= prolonged_dwell_minutes`, activity in parked/idling/spotted | authorized, deliveries | `points_prolonged_presence` |
| `repeated_visits` | vehicle, `visit_count >= repeat_visit_threshold` | authorized, deliveries | `points_repeated_visits` |

### Normalising context (can only lower suspicion, never hide a critical signal)
- **Authorized:** the entity's own clause says `authorized`.
- **Expected delivery:** package, label contains "delivery", or activity `dropped off`.
- **Established visitor:** the *same confirmed plate/ID* appeared in `>= 2` prior patrols and this patrol has no signals. An unplated vehicle can never become "established".

## 6. Classification Decision Order (first match wins)
1. `risk_score >= suspicious_min_score` → **SUSPICIOUS**
2. entity is authorized → **NORMAL**
3. `risk_score >= unusual_min_score` → **UNUSUAL**
4. a normalising reason exists (delivery / established visitor) → **NORMAL**
5. otherwise → **UNKNOWN**

| Class | Meaning for the owner | Typical response |
|---|---|---|
| `SUSPICIOUS` | Behaviour consistent with intrusion or surveillance; evidence is strong or several weak clues stack up. | Immediate alert, spotlight/record, notify owner. |
| `UNUSUAL` | Out of pattern but explainable (night visitor, long stay, repeat visits). Not an incident by itself. | Logged, reviewed in the morning summary; a MEDIUM alert may be raised for vehicle patterns. |
| `UNKNOWN` | First sighting, no concerning indicator. The agent does not know the entity, but nothing is wrong. | Logged only; watch if it returns. |
| `NORMAL` | Expected: authorized, delivery, or a long-established harmless visitor. | Logged only. |

With the defaults: one scored signal (2 or 3 points) is `UNUSUAL`; `night_arrival` + any other scored signal reaches 5 → `SUSPICIOUS`; `prolonged_presence` + `repeated_visits` (2 + 2 = 4) stays `UNUSUAL`.

## 7. Security Alert Rules & Severities (`src/rules.py`)
1. **Loitering Detection:** person + `loitering` + not authorized → `HIGH` (night or sensitive zone) else `MEDIUM`.
2. **Perimeter Breach:** person + `climbing` → `HIGH`.
3. **Suspicious Night Vehicle:** vehicle + `idling` + night + not authorized → `HIGH`.
4. **Restricted Zone Entry:** restricted zone + person/vehicle + not authorized → `HIGH`.
5. **Repeated Vehicle Pattern:** vehicle + `visit_count >= repeat_visit_threshold` + not authorized + not delivery → `MEDIUM` (once per vehicle key per patrol).
6. **Prolonged Vehicle Presence:** vehicle + `dwell_minutes >= prolonged_dwell_minutes` + not authorized + not delivery + activity parked/idling/spotted → `MEDIUM` (once per vehicle key per patrol).

## 8. Worked Examples (verified against the code)
| # | Input | Signals | Score | Class |
|---|---|---|---|---|
| 1 | `Person loitering at main gate`, 00:01, main gate | critical loitering (night + gate) | 5 | SUSPICIOUS |
| 2 | `Silver Honda Civic spotted at driveway`, 11:00 | none | 0 | UNKNOWN |
| 3 | `Green Subaru SUV spotted at driveway`, 23:15 | night_arrival | 3 | UNUSUAL |
| 4 | `Black Toyota Camry plate CAM-111 parked at garage`, 08:00 and 11:30 | prolonged_presence (210 min) + repeated_visits (2 visits) | 4 | UNUSUAL |
| 5 | Same Camry at 23:00 and 02:30 (midnight rollover, 210 min) | night_arrival + prolonged_presence + repeated_visits | 7 | SUSPICIOUS |
| 6 | `White delivery van parked at front porch, driver dropped off package`, 09:30 | none (delivery) | 0 | NORMAL |
| 7 | `Red Toyota Camry plate TOY-77 spotted at driveway`, 3rd patrol with the same plate | none (established visitor) | 0 | NORMAL |
| 8 | `Black sedan idling outside main gate`, 00:15 | critical night idling | 5 | SUSPICIOUS |
| 9 | `Authorized person walking in restricted warehouse`, 14:00 | none (authorized) | 0 | NORMAL |
| 10 | `Person loitering near the backyard shed`, 14:00 | day_loitering | 2 | UNUSUAL |
| 11 | Unplated `Blue Ford F150` at 08:15, 12:00, 16:40 | prolonged_presence (505 min) + repeated_visits (3, unconfirmed) | 4 | UNUSUAL |
| 12 | Blue Ford F150 plate F150-9 at 23:50, 00:00, 00:10 | night_arrival only (span 20 min, 1 visit) | 3 | UNUSUAL |

## 9. How to Tune or Extend This Skill
- **Stricter owner (more alerts):** lower `suspicious_min_score` to `4` → example 4 (Camry, 4 points) becomes SUSPICIOUS. Lower `repeat_visit_threshold` to flag returning vehicles sooner.
- **Fewer alerts:** raise `prolonged_dwell_minutes` (e.g. long contractor visits) or raise `unusual_min_score` so one weak signal stays `UNKNOWN`.
- **Different property layout:** append a zone word (for example `warehouse`) to the `loitering_sensitive_zones` list in section 3, so loitering there becomes critical.
- **Change how important a clue is:** edit its `points_*` value, never the code.
- **Adding a brand-new signal** needs one detection test in `src/behaviour.py`, one `points_<signal>` key in section 3, and one row in the catalogue above. Keep the three in sync.

## 10. Edge Cases & Limitations
- Invalid timestamps are skipped in span/visit maths and never trigger prolonged-presence.
- Two sightings of an unplated vehicle stay `unconfirmed` and are worded "Possible repeated vehicle sightings (unconfirmed without plate/ID)".
- `dwell_minutes` is an estimate between first and last sighting, not proof the vehicle stayed the whole time.
- Fence climbing always counts as a breach, even if the clause says authorized.
- The agent reasons over text descriptions; real deployments replace the text with a vision model's output without changing this policy.