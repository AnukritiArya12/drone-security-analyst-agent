# FlytBase Hiring Assignment Report: Drone Security Analyst Agent

## 1. Approach & Architecture
The system is designed as a clean, 4-stage pipeline so each responsibility is isolated, testable, and easy to swap in production:

```mermaid
flowchart LR
    A["Simulated Telemetry + Video Frames\n(src/simulator.py)"] --> B["Frame Analyzer & Context Memory\n(src/analyzer.py)"]
    B --> C["Security & Safety Rule Engine\n(src/rules.py)"]
    B --> D["SQLite Frame-by-Frame Index\n(src/indexer.py)"]
    C --> D
    D --> E["Summary & Follow-up Q&A\n(src/qa_engine.py)"]
    E --> F["Streamlit Dashboard\n(app.py)"]
```

### Why This Design?
- **Separation of perception and policy:** `FrameAnalyzer` extracts structured entities (`vehicle`, `person`, `package`, `animal`) and activities (`loitering`, `climbing`, `entered`, `spotted`), while `rules.py` holds security policies independently.
- **Cross-frame context:** `FrameAnalyzer` maintains an in-memory entity counter and timeline across the patrol, enabling rules like *"Blue Ford F150 spotted 2 times today"* without external state stores.
- **Zero-dependency reliability:** Works 100% offline with deterministic extraction and SQLite indexing, while optionally supporting `OPENAI_API_KEY` in `qa_engine.py` for natural-language Q&A.

## 2. Assumptions & Tool Choices
- **Simulated frames as text + telemetry:** As recommended, video frames are represented as rich text descriptions paired with `Telemetry(timestamp, zone, altitude_m, battery_pct, drone_state)`.
- **SQLite over heavy vector DBs for v1:** SQLite (`:memory:` or file-backed) provides zero-setup, ACID-compliant frame-by-frame indexing with fast `LIKE` and time-range queries (`00:00`–`23:59`).
- **Streamlit for the dashboard:** Enables rapid, clean presentation of KPIs, color-coded alerts, filterable index tables, live custom-frame injection, and interactive Q&A in a single Python app.

## 3. Testing & Results
All core behaviors are verified in `tests/test_agent.py` using Python's built-in `unittest`:
- `test_truck_logged_correctly`: Confirms `"Blue Ford F150 spotted at garage, 12:00."`
- `test_alert_raised_at_midnight`: Confirms HIGH alert `"Person loitering at main gate, 00:01."`
- `test_repeated_vehicle_context_and_alert`: Confirms cross-frame entity tracking flags repeated vehicle visits.
- `test_frame_index_queries`: Confirms natural queries (`"show all truck events"`) and time-range queries (`00:00`–`03:00`).
- `test_low_battery_safety_alert`: Confirms drone safety alert at `<= 20%` battery.
- `test_summary_and_followup_qa`: Confirms one-sentence summary and follow-up Q&A (`"What objects were in the video?"`).

## 4. Scalability & Next Steps
- **Real Video & Edge VLM:** Swap `FrameAnalyzer` with a Vision-Language Model (e.g., Qwen2-VL or YOLO + CLIP) consuming RTSP keyframes, keeping `rules.py`, `indexer.py`, and `app.py` unchanged.
- **Streaming Architecture:** Replace the batch loop in `DroneSecurityAgent.process_patrol()` with an MQTT/Kafka consumer ingesting live FlytBase drone telemetry.
- **Semantic + SQL Hybrid Index:** Add `sqlite-vec` or `pgvector` embeddings alongside structured SQLite columns for visual similarity search across months of patrols.
