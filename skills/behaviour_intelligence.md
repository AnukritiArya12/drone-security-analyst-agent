# Skill: Behaviour Intelligence & Threat Triage

This skill teaches the Drone Security Analyst Agent how to classify entity
behaviour without generating false positives.

## Policy Parameters
- `prolonged_dwell_minutes`: 120
- `repeat_visit_threshold`: 2
- `night_start_hour`: 22
- `night_end_hour`: 5

## Classification Rules
1. **NORMAL:** Expected daytime deliveries (`delivery van`, `package`, `dropped off`), explicitly `authorized` entities, or consistent historical visitors with zero risk indicators.
2. **UNKNOWN:** First-time visitors with no concerning indicators. Never mark a first-time visitor as `SUSPICIOUS` by default.
3. **UNUSUAL:** Nighttime arrival without suspicious indicators, repeated unconfirmed vehicle visits (`>= repeat_visit_threshold`), or prolonged vehicle parking (`>= prolonged_dwell_minutes`).
4. **SUSPICIOUS:** Loitering near sensitive areas/gates, fence climbing, nighttime vehicle idling, unauthorized restricted-zone entry, or multiple correlated concerning indicators.
