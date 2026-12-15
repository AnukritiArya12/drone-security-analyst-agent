---
name: drone-safety-rtd
description: Configurable drone hardware safety policy for raising LOW severity Return-to-Dock (RTD) alerts when battery drops at or below threshold while actively patrolling.
---

# Skill: Drone Safety & Return-to-Dock (RTD)

## 1. Purpose & Responsibilities
This skill defines the hardware safety rule in `src/rules.py` (`evaluate_rules`) that monitors drone battery levels during active patrol and recommends a Return-to-Dock (RTD) action before battery depletion.

## 2. Code Relationship & Execution Mode
- **Consuming Modules:** `src/behaviour.py` (`load_skill_policy`) reads the numeric threshold; `src/rules.py` (`evaluate_rules`, Rule 7) enforces the condition.
- **Execution Mode:**
  - **Configurable Numeric Policy:** `low_battery_threshold_pct` is parsed from this file at runtime. Editing this value immediately changes when Rule 7 fires.
  - **Deterministic Code:** State checking (`drone_state == "patrolling"`) and alert construction are deterministic Python.

## 3. Policy Parameters
- `low_battery_threshold_pct`: 20

*(Default fallback in `src/behaviour.py`: `20`; non-positive or unparseable values fall back to `20`.)*

## 4. Input Fields & Decision Conditions
Inspected from `frame.telemetry`:
- `battery_pct: int` (0–100)
- `drone_state: str` (normalized via `.strip().lower()`)
- `zone: str`, `timestamp: str`, `altitude_m: float`

**Rule 7 Condition:**
Raise `Drone Low Battery Safety` (`severity = "LOW"`) **if and only if**:
1. `frame.telemetry.battery_pct <= policy["low_battery_threshold_pct"]`, **AND**
2. `frame.telemetry.drone_state.strip().lower() == "patrolling"`.

## 5. Edge Cases & Suppress Rules
- `drone_state == "docked"` → **No alert** (drone is already docked/charging).
- `drone_state == "returning"` → **No alert** (RTD is already in progress).
- `drone_state == "idle"` or `"charging"` → **No alert**.
- Exact boundary (`battery_pct == 20` with `drone_state == "patrolling"`) → **Triggers alert** (`<=`).

## 6. Expected Output Structure
`SecurityAlert`:
- `severity`: `"LOW"`
- `rule_name`: `"Drone Low Battery Safety"`
- `message`: `"Drone battery at <pct>% near <zone>, <timestamp>."`
- `recommendation`: `"Trigger Return-to-Dock (RTD) and hand off to backup unit if active."`
- `evidence`: `"Frame #<id> (<timestamp>, <zone>, alt=<alt>m, bat=<pct>%): \"<description>\""`

## 7. Concrete Input → Decision → Output Example
- **Input:** `Telemetry("14:00", "driveway", 15.0, 20, "patrolling")` → **Decision:** `20 <= 20` and `patrolling` → **Output:** `LOW` `Drone Low Battery Safety` alert.
- **Input:** `Telemetry("22:45", "restricted warehouse", 15.0, 18, "returning")` → **Decision:** `returning != patrolling` → **Output:** 0 battery alerts.
