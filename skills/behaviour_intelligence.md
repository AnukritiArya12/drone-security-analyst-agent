# Skill: Behaviour Intelligence & Threat Triage

This skill defines the deterministic policy parameters and classification
guidelines used by `src/behaviour.py` and `src/rules.py`. Numeric thresholds
below are parsed from this file at runtime; safe defaults apply if a value is
missing or invalid.

## Policy Parameters
- `prolonged_dwell_minutes`: 120
- `repeat_visit_threshold`: 2
- `visit_separation_minutes`: 30
- `night_start_hour`: 22
- `night_end_hour`: 5

## Classification Rules
1. **NORMAL:** Expected daytime deliveries (`delivery van`, `package`, `dropped off`), explicitly `authorized` entities (entity-scoped, never `unauthorized`), or established harmless visitors with prior historical patrols and zero risk indicators.
2. **UNKNOWN:** First-time visitors or unconfirmed vehicles/people with no concerning indicators. Never mark a first-time visitor as `SUSPICIOUS` by default.
3. **UNUSUAL:** Unexpected nighttime arrival without suspicious indicators, repeated unconfirmed sightings/visits (`>= repeat_visit_threshold`), or prolonged estimated observation span (`>= prolonged_dwell_minutes`).
4. **SUSPICIOUS:** Loitering near sensitive areas/gates, fence climbing, nighttime vehicle idling, unauthorized restricted-zone entry, or multiple independent correlated concerning indicators.
