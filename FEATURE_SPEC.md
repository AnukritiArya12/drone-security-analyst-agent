# Feature Spec: Drone Security Analyst Agent

## Value to the Property Owner
A docked security drone patrols a fixed property daily, producing video and telemetry. The **Drone Security Analyst Agent** automates patrol review by:
- **Logging context:** Converting simulated textual frame descriptions and telemetry into structured entity/activity logs.
- **Reducing false alerts:** Classifying entities into `NORMAL`, `UNKNOWN`, `UNUSUAL`, and `SUSPICIOUS` using dwell-time, separate-visit counting, and entity-specific authorization.
- **Enabling instant search & Q&A:** Persisting patrol history in SQLite so owners can filter by time, zone, object, or patrol and ask grounded follow-up questions.

## Key Requirements
1. **Telemetry & Simulated Frame Ingestion:** Pair simulated textual frame descriptions with drone telemetry (`timestamp`, `zone`, `altitude_m`, `battery_pct`, `drone_state`).
2. **Rule-Based & Behaviour-Aware Alerting:** Raise immediate security alerts (loitering, perimeter breach, night idling, restricted zone, repeated/prolonged vehicles) and drone safety alerts (low battery while actively patrolling), with evidence-reference verification.
3. **Persistent SQLite Index, Dashboard & Q&A:** Store multi-patrol records in SQLite and surface alerts, behaviour assessments, searchable frames, and grounded Q&A through a Streamlit dashboard.
