# Skill: Drone Safety & Return-to-Dock (RTD)

This skill defines the deterministic drone hardware safety policy used by
`src/rules.py`. Numeric thresholds below are parsed from this file at runtime;
safe defaults apply if a value is missing or invalid.

## Policy Parameters
- `low_battery_threshold_pct`: 20

## Safety Rules
- Raise a `LOW` severity `Drone Low Battery Safety` alert when `battery_pct <= low_battery_threshold_pct` AND `drone_state` is actively patrolling.
- Do NOT raise this alert when `drone_state` is `docked` or already `returning`.
