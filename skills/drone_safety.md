# Skill: Drone Safety & Return-to-Dock (RTD)

This skill teaches the Drone Security Analyst Agent when to raise a drone
hardware safety alert.

## Policy Parameters
- `low_battery_threshold_pct`: 20

## Safety Rules
- Raise a `LOW` severity `Drone Low Battery Safety` alert when `battery_pct <= low_battery_threshold_pct` and `drone_state` is actively patrolling (skip if `docked` or already `returning`).
