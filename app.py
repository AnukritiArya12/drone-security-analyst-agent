"""Streamlit Dashboard for the Drone Security Analyst Agent.

Run locally:
    streamlit run app.py
"""

from pathlib import Path

import streamlit as st

from src.agent.behaviour import NODE_SKILL_MAP, list_loaded_skills, load_skill_metadata, load_skill_policy
from src.agent.pipeline import DroneSecurityAgent
from src.core.models import Telemetry, VideoFrame
from src.core.simulator import get_scenarios
from src.storage.indexer import is_valid_timestamp

_DB_PATH = str(Path(__file__).resolve().parent / "patrols.db")

st.set_page_config(
    page_title="Drone Security Analyst Agent",
    page_icon="🛸",
    layout="wide",
)


def _init_state() -> None:
    """Initialize agent and cached patrol state in Streamlit session state."""
    if "agent" not in st.session_state:
        st.session_state.agent = DroneSecurityAgent(db_path=_DB_PATH)
    if "custom_frames" not in st.session_state:
        st.session_state.custom_frames = []
    if "qa_history" not in st.session_state:
        st.session_state.qa_history = []
    if "patrol_signature" not in st.session_state:
        st.session_state.patrol_signature = None
    if "cached_report" not in st.session_state:
        st.session_state.cached_report = None
    if "last_scenario" not in st.session_state:
        st.session_state.last_scenario = None


def _build_signature(scenario_name: str, frames: list[VideoFrame]) -> tuple:
    """Create a lightweight hashable key to detect when patrol inputs actually change."""
    return (
        scenario_name,
        tuple(
            (
                f.frame_id,
                f.description,
                f.telemetry.timestamp,
                f.telemetry.zone,
                f.telemetry.altitude_m,
                f.telemetry.battery_pct,
                f.telemetry.drone_state,
            )
            for f in frames
        ),
    )


def main() -> None:
    _init_state()
    scenarios = get_scenarios()

    st.title("🛸 Drone Security Analyst Agent")
    st.caption(
        "Docked-drone telemetry & video analyst: logs objects with context, "
        "raises rule-based alerts, indexes every frame in SQLite, and answers follow-up questions."
    )

    # --- Sidebar: Scenario Selection & Custom Frame Injection ---
    with st.sidebar:
        st.header("1. Patrol Simulation")
        selected_name = st.selectbox("Choose a scenario", list(scenarios.keys()))
        if st.session_state.last_scenario != selected_name:
            st.session_state.last_scenario = selected_name
            st.session_state.custom_frames = []
            st.session_state.qa_history = []

        base_frames = list(scenarios[selected_name])

        col_r1, col_r2 = st.columns(2)
        if col_r1.button("Reset Custom Frames", width="stretch"):
            st.session_state.custom_frames = []
            st.session_state.qa_history = []
            st.session_state.patrol_signature = None
        if col_r2.button("Clear History", width="stretch"):
            st.session_state.agent.indexer.clear()
            st.session_state.custom_frames = []
            st.session_state.qa_history = []
            st.session_state.patrol_signature = None
            st.session_state.cached_report = None

        st.divider()
        st.header("2. Inject Custom Frame")
        with st.form("add_frame_form", clear_on_submit=True):
            c_time = st.text_input("Time (HH:MM)", value="23:30")
            c_zone = st.selectbox(
                "Zone",
                ["main gate", "garage", "driveway", "front porch", "backyard", "restricted warehouse"],
            )
            c_alt = st.number_input("Altitude (m)", min_value=0.0, max_value=120.0, value=12.0)
            c_bat = st.slider("Battery (%)", min_value=5, max_value=100, value=75)
            c_desc = st.text_input(
                "Frame Description",
                placeholder="e.g. Blue Ford F150 spotted near garage",
            )
            submitted = st.form_submit_button("Add Frame to Patrol", width="stretch")
            if submitted:
                if not is_valid_timestamp(c_time):
                    st.sidebar.error("Enter a valid 24-hour time (HH:MM, e.g. 23:30).")
                elif c_desc.strip():
                    existing_frames = base_frames + st.session_state.custom_frames
                    next_id = max((f.frame_id for f in existing_frames), default=0) + 1
                    st.session_state.custom_frames.append(
                        VideoFrame(
                            frame_id=next_id,
                            description=c_desc.strip(),
                            telemetry=Telemetry(c_time.strip(), c_zone, float(c_alt), int(c_bat)),
                        )
                    )

    # Combine preset frames + custom frames; only re-run LangGraph when inputs change.
    frames = base_frames + st.session_state.custom_frames
    agent: DroneSecurityAgent = st.session_state.agent
    signature = _build_signature(selected_name, frames)
    if st.session_state.patrol_signature != signature or st.session_state.cached_report is None:
        st.session_state.cached_report = agent.process_patrol(frames, scenario_name=selected_name)
        st.session_state.patrol_signature = signature
    report = st.session_state.cached_report

    # --- Top Summary & KPIs ---
    st.info(f"**Patrol Summary (`{report.patrol_id}`):** {report.summary}")

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Frames Processed", report.frames_processed)
    col2.metric("Objects Logged", len(report.detections))
    col3.metric("Total Alerts", len(report.alerts))
    high_count = sum(1 for a in report.alerts if a.severity == "HIGH")
    col4.metric("High-Severity Alerts", high_count)

    # --- Main Dashboard Tabs ---
    tab_alerts, tab_logs, tab_index, tab_qa, tab_arch = st.tabs(
        [
            "🚨 Alerts & Actions",
            "📋 Event Logs & Context",
            "🔍 Frame-by-Frame Index",
            "💬 Follow-up Q&A",
            "🏗️ Architecture & Scale",
        ]
    )

    with tab_alerts:
        _render_alerts_tab(report)

    with tab_logs:
        _render_logs_tab(report)

    with tab_index:
        _render_index_tab(agent, report.patrol_id)

    with tab_qa:
        _render_qa_tab(agent)

    with tab_arch:
        _render_architecture_tab(report)


def _render_alerts_tab(report) -> None:
    st.subheader("Security & Safety Alerts")
    if not report.alerts:
        st.success("No security or safety alerts were triggered during this patrol.")
        return

    for alert in report.alerts:
        badge = {"HIGH": "🔴 HIGH", "MEDIUM": "🟠 MEDIUM", "LOW": "🟡 LOW"}.get(
            alert.severity, alert.severity
        )
        verified_tag = "🔗 Evidence Reference Verified" if alert.verified else "⚠️ Evidence Reference Unverified"
        with st.container(border=True):
            st.markdown(
                f"**{badge} — {alert.rule_name}** "
                f"(`{alert.patrol_id}` | `Frame #{alert.frame_id}` | `{alert.timestamp}` @ `{alert.zone}` | {verified_tag})"
            )
            st.write(alert.message)
            if alert.evidence:
                st.caption(f"Evidence: {alert.evidence}")
            if alert.verification_reason:
                st.caption(alert.verification_reason)
            st.caption(f"Recommended action: {alert.recommendation}")


def _render_logs_tab(report) -> None:
    col_left, col_right = st.columns([3, 2])
    with col_left:
        st.subheader("Structured Event Logs")
        if not report.detections:
            st.write("No objects detected.")
        else:
            log_rows = [
                {
                    "Frame": d.frame_id,
                    "Time": d.timestamp,
                    "Zone": d.zone,
                    "Object": d.label,
                    "Activity": d.activity,
                    "Log": d.log_message,
                }
                for d in report.detections
            ]
            _render_markdown_table(log_rows)

    with col_right:
        st.subheader("Behaviour Intelligence & Timelines")
        if report.behaviour_assessments:
            for b in report.behaviour_assessments:
                badge = {
                    "SUSPICIOUS": "🔴 SUSPICIOUS",
                    "UNUSUAL": "🟠 UNUSUAL",
                    "UNKNOWN": "🔵 UNKNOWN",
                    "NORMAL": "🟢 NORMAL",
                }.get(b.classification, b.classification)
                with st.container(border=True):
                    st.markdown(
                        f"**{b.label}** — {badge} "
                        f"(`visits={b.visit_count}`, `sightings={b.sighting_count}`, "
                        f"`est. span={b.dwell_minutes}m`, `id={b.identity_confidence}`, `risk={b.risk_score}`)"
                    )
                    st.caption("Reasons: " + "; ".join(b.reasons))
                    st.caption("Timeline: " + " → ".join(b.timeline))
        else:
            st.write("No entities classified yet.")

        st.subheader("Cross-Frame Context Notes")
        if report.context_notes:
            for note in report.context_notes:
                st.warning(note)
        else:
            st.write("No repeated entity patterns detected yet.")


def _render_index_tab(agent: DroneSecurityAgent, current_patrol_id: str) -> None:
    st.subheader("Query the Frame-by-Frame SQLite Index")
    c1, c2, c3, c4, c5 = st.columns([3, 2, 1, 1, 2])
    keyword = c1.text_input(
        "Search by object or query",
        placeholder="e.g. truck, Ford F150, person, or 'show all truck events'",
    )
    zone_filter = c2.selectbox(
        "Filter by zone",
        ["All Zones", "main gate", "garage", "driveway", "front porch", "backyard", "restricted warehouse"],
    )
    start_time = c3.text_input("From (HH:MM)", value="00:00")
    end_time = c4.text_input("To (HH:MM)", value="23:59")
    scope = c5.selectbox("Patrol Scope", ["Current Patrol", "All Historical Patrols"])
    alerts_only = st.checkbox("Show only frames with alerts")

    if (start_time.strip() and not is_valid_timestamp(start_time)) or (
        end_time.strip() and not is_valid_timestamp(end_time)
    ):
        st.error("Invalid time filter. Please use 24-hour HH:MM format (e.g. 00:00 to 23:59).")
        return

    results = agent.indexer.search(
        keyword=keyword,
        zone=zone_filter,
        start_time=start_time.strip() or None,
        end_time=end_time.strip() or None,
        alerts_only=alerts_only,
        patrol_id=current_patrol_id if scope == "Current Patrol" else None,
    )

    st.caption(f"Showing {len(results)} matching frame(s)")
    if results:
        idx_rows = [
            {
                "Patrol": r["patrol_id"],
                "Frame": r["frame_id"],
                "Time": r["timestamp"],
                "Zone": r["zone"],
                "Alt (m)": r["altitude_m"],
                "Battery (%)": r["battery_pct"],
                "Objects": r["objects_csv"],
                "Alerts": r["alert_count"],
                "Description": r["description"],
            }
            for r in results
        ]
        _render_markdown_table(idx_rows)


def _render_markdown_table(rows: list[dict]) -> None:
    """Render a list of dicts as a clean Markdown table without needing pandas/pyarrow."""
    if not rows:
        return
    headers = list(rows[0].keys())
    header_line = "| " + " | ".join(headers) + " |"
    sep_line = "| " + " | ".join("---" for _ in headers) + " |"
    body_lines = [
        "| " + " | ".join(str(row[h]).replace("|", "\\|") for h in headers) + " |"
        for row in rows
    ]
    st.markdown("\n".join([header_line, sep_line, *body_lines]))


def _render_qa_tab(agent: DroneSecurityAgent) -> None:
    st.subheader("Ask Follow-Up Questions")
    quick_cols = st.columns(4)
    quick_questions = [
        "What objects were in the video?",
        "Were there any midnight alerts?",
        "Were any vehicles seen more than once?",
        "Which activities were suspicious or unusual?",
    ]
    for idx, q_text in enumerate(quick_questions):
        if quick_cols[idx].button(q_text, width="stretch"):
            ans = agent.ask(q_text)
            st.session_state.qa_history.append((q_text, ans))

    user_q = st.text_input("Or ask your own question:", placeholder="e.g. Show all Ford F150 events")
    if st.button("Ask Agent") and user_q.strip():
        ans = agent.ask(user_q.strip())
        st.session_state.qa_history.append((user_q.strip(), ans))

    for q_text, ans in reversed(st.session_state.qa_history):
        with st.container(border=True):
            st.markdown(f"**Q:** {q_text}")
            st.markdown(ans)


def _render_architecture_tab(report) -> None:
    st.subheader("LangGraph Agent Workflow & Production Scalability")
    if report.execution_trace:
        st.success("Last LangGraph execution trace: `" + " -> ".join(report.execution_trace) + "`")

    skills = list_loaded_skills()
    if skills:
        policy = load_skill_policy()
        skill_meta = load_skill_metadata()
        st.info(
            f"**Active Agent Skills (`skills/`):** {', '.join(skills)} | "
            f"Thresholds: `dwell={policy['prolonged_dwell_minutes']}m`, "
            f"`visit_sep={policy['visit_separation_minutes']}m`, "
            f"`repeats={policy['repeat_visit_threshold']}`, "
            f"`low_battery={policy['low_battery_threshold_pct']}%`, "
            f"`unusual>={policy['unusual_min_score']}pts`, "
            f"`suspicious>={policy['suspicious_min_score']}pts`"
        )
        node_rows = [
            {
                "LangGraph Node": node,
                "Assigned Skill(s)": ", ".join(skill_names),
                "Skill File(s)": ", ".join(
                    skill_meta.get(s, {}).get("file", s) for s in skill_names
                ),
            }
            for node, skill_names in NODE_SKILL_MAP.items()
        ]
        _render_markdown_table(node_rows)
    st.markdown(
        """
        **1. 6-Node LangGraph Agent (`src/pipeline.py`):**
        - **`frame_analysis` (`analyzer.py`):** Extracts structured detections (`vehicle`, `person`, `package`, `animal`) from simulated text descriptions.
        - **`context_analysis` (`analyzer.py`):** Builds cross-frame counts and distinguishes confirmed plate/ID repeats from unconfirmed similar descriptions.
        - **`security_alert_detection` (`rules.py`):** Evaluates security & safety rules with frame references and supporting evidence.
        - **`frame_indexing` (`indexer.py`):** Stores every frame and detection in SQLite for time, zone, and object queries.
        - **`evidence_verification` (conditional):** Runs when alerts exist to verify every alert maps to an indexed frame and has evidence.
        - **`summary_and_qa` (`qa_engine.py`):** Generates the one-sentence summary and answers follow-up questions.

        **2. How This Scales to Production:**
        - **Edge/VLM Swap:** Replace `FrameAnalyzer`'s simulated text parser with a Vision-Language Model (e.g., Qwen2-VL / GPT-4o / CLIP+YOLO) without changing `rules.py`, `indexer.py`, or `app.py`.
        - **Streaming:** Replace the batch input in `DroneSecurityAgent.process_patrol()` with a Kafka/MQTT consumer reading live FlytBase telemetry + RTSP keyframes.
        - **Vector + SQLite Hybrid:** Add `sqlite-vec` or `pgvector` alongside SQLite/PostgreSQL for semantic visual search across months of patrols.
        """
    )


if __name__ == "__main__":
    main()