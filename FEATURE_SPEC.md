# Feature Spec: Drone Security Analyst Agent

## Value to the Property Owner
A docked security drone patrols a fixed property daily, generating continuous video and telemetry. Instead of requiring a human to scrub through hours of footage, the **Drone Security Analyst Agent** acts as an automated 24/7 analyst:
- **Zero-delay threat detection:** Raises immediate alerts with recommended actions when suspicious activity (e.g., midnight loitering, fence climbing, restricted zone entry) occurs.
- **Cross-frame memory:** Tracks recurring entities across the whole day (e.g., *"Blue Ford F150 spotted 2 times today"*), surfacing patterns a single-frame detector would miss.
- **Instant search & Q&A:** Indexes every frame in SQLite so owners can query `"show all truck events"` or ask `"What objects were in the video?"` in seconds.

## Key Requirements
1. **Multimodal Ingestion & Context Logging:** Process paired drone telemetry (`timestamp`, `zone`, `altitude_m`, `battery_pct`) and video frame descriptions, extracting structured objects, activities, and human-readable logs (e.g., `"Blue Ford F150 spotted at garage, 12:00."`).
2. **Rule-Based & Context-Aware Alerting:** Evaluate deterministic security rules (nighttime loitering, perimeter breach, restricted zone entry, repeated vehicle sightings) and drone safety rules (low battery return-to-dock) with severity levels and actionable recommendations.
3. **Frame-by-Frame Index & Interactive Dashboard:** Persist every frame and detection in SQLite for time-range, zone, and object queries, surfaced through a clean Streamlit dashboard with one-sentence patrol summaries and follow-up Q&A.
