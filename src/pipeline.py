"""LangGraph-based Drone Security Analyst Agent.

Converts the sequential pipeline into one simple, readable LangGraph StateGraph
with 6 nodes and conditional routing:

    START
      ├── (qa_only=True) ──────────────────────────────────▶ summary_and_qa ─▶ END
      └── (patrol run) ─▶ frame_analysis
                             ─▶ context_analysis
                             ─▶ security_alert_detection
                             ─▶ frame_indexing
                                   ├── (alerts > 0) ─▶ evidence_verification ─▶ summary_and_qa ─▶ END
                                   └── (no alerts)  ──────────────────────────▶ summary_and_qa ─▶ END
"""

from collections import Counter
from typing import Dict, List, Optional, TypedDict

from langgraph.graph import END, START, StateGraph

from src.analyzer import FrameAnalyzer
from src.behaviour import assess_behaviours
from src.indexer import FrameIndexer
from src.models import BehaviourAssessment, Detection, PatrolReport, SecurityAlert, VideoFrame
from src.qa_engine import answer_question, generate_one_sentence_summary
from src.rules import evaluate_rules


class AgentState(TypedDict, total=False):
    """Shared state passed between LangGraph nodes."""

    scenario_name: str
    frames: List[VideoFrame]
    detections: List[Detection]
    entity_counts: Counter[str]
    entity_timeline: Dict[str, List[str]]
    context_notes: List[str]
    behaviour_assessments: List[BehaviourAssessment]
    alerts: List[SecurityAlert]
    report: Optional[PatrolReport]
    question: Optional[str]
    answer: str
    qa_only: bool
    execution_trace: List[str]


class DroneSecurityAgent:
    """Single LangGraph agent orchestrating analysis, alerting, indexing, and Q&A."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self.analyzer = FrameAnalyzer()
        self.indexer = FrameIndexer(db_path=db_path)
        self.last_report: Optional[PatrolReport] = None
        self.graph = self._build_graph()

    def _build_graph(self):
        """Build and compile the 6-node LangGraph StateGraph."""
        builder = StateGraph(AgentState)

        builder.add_node("frame_analysis", self._node_frame_analysis)
        builder.add_node("context_analysis", self._node_context_analysis)
        builder.add_node("security_alert_detection", self._node_security_alert_detection)
        builder.add_node("frame_indexing", self._node_frame_indexing)
        builder.add_node("evidence_verification", self._node_evidence_verification)
        builder.add_node("summary_and_qa", self._node_summary_and_qa)

        builder.add_conditional_edges(
            START,
            self._route_start,
            {
                "frame_analysis": "frame_analysis",
                "summary_and_qa": "summary_and_qa",
            },
        )
        builder.add_edge("frame_analysis", "context_analysis")
        builder.add_edge("context_analysis", "security_alert_detection")
        builder.add_edge("security_alert_detection", "frame_indexing")
        builder.add_conditional_edges(
            "frame_indexing",
            self._route_after_indexing,
            {
                "evidence_verification": "evidence_verification",
                "summary_and_qa": "summary_and_qa",
            },
        )
        builder.add_edge("evidence_verification", "summary_and_qa")
        builder.add_edge("summary_and_qa", END)

        return builder.compile()

    # --- Conditional Routers ---

    @staticmethod
    def _route_start(state: AgentState) -> str:
        """Route to Q&A directly when answering a follow-up question."""
        return "summary_and_qa" if state.get("qa_only") else "frame_analysis"

    @staticmethod
    def _route_after_indexing(state: AgentState) -> str:
        """Verify evidence only when alerts were raised; otherwise jump to summary."""
        return "evidence_verification" if state.get("alerts") else "summary_and_qa"

    # --- LangGraph Nodes ---

    def _node_frame_analysis(self, state: AgentState) -> AgentState:
        """Node 1: Extract objects and activities from each simulated frame."""
        detections: List[Detection] = []
        for frame in state.get("frames", []):
            detections.extend(self.analyzer.analyze(frame))
        trace = [*state.get("execution_trace", []), "frame_analysis"]
        return {"detections": detections, "execution_trace": trace}

    def _node_context_analysis(self, state: AgentState) -> AgentState:
        """Node 2: Build cross-frame counts, timelines, and behaviour intelligence assessments."""
        detections = state.get("detections", [])
        counts, timeline, notes = self.analyzer.build_context(detections)
        assessments = assess_behaviours(detections)
        trace = [*state.get("execution_trace", []), "context_analysis"]
        return {
            "entity_counts": counts,
            "entity_timeline": timeline,
            "context_notes": notes,
            "behaviour_assessments": assessments,
            "execution_trace": trace,
        }

    def _node_security_alert_detection(self, state: AgentState) -> AgentState:
        """Node 3: Evaluate security and safety rules using frames and cross-frame context."""
        detections = state.get("detections", [])
        counts = state.get("entity_counts", Counter())
        timeline = state.get("entity_timeline", {})
        behaviours_by_key = {b.entity_key: b for b in state.get("behaviour_assessments", [])}
        alerted_repeat_keys: set[str] = set()
        alerted_parking_keys: set[str] = set()
        alerts: List[SecurityAlert] = []

        for frame in state.get("frames", []):
            frame_detections = [d for d in detections if d.frame_id == frame.frame_id]
            alerts.extend(
                evaluate_rules(
                    frame,
                    frame_detections,
                    counts,
                    entity_timeline=timeline,
                    alerted_repeat_keys=alerted_repeat_keys,
                    behaviours_by_key=behaviours_by_key,
                    alerted_parking_keys=alerted_parking_keys,
                )
            )

        trace = [*state.get("execution_trace", []), "security_alert_detection"]
        return {"alerts": alerts, "execution_trace": trace}

    def _node_frame_indexing(self, state: AgentState) -> AgentState:
        """Node 4: Persist frames, detections, and alert counts into SQLite."""
        self.indexer.clear()
        detections = state.get("detections", [])
        alerts = state.get("alerts", [])

        for frame in state.get("frames", []):
            frame_dets = [d for d in detections if d.frame_id == frame.frame_id]
            frame_alerts = [a for a in alerts if a.frame_id == frame.frame_id]
            self.indexer.index_frame(frame, frame_dets, frame_alerts)

        trace = [*state.get("execution_trace", []), "frame_indexing"]
        return {"execution_trace": trace}

    def _node_evidence_verification(self, state: AgentState) -> AgentState:
        """Node 5: Verify alert frame_id, timestamp, and evidence against SQLite; preserve all alerts."""
        checked_alerts: List[SecurityAlert] = []
        for alert in state.get("alerts", []):
            indexed_frame = self.indexer.get_frame_by_id(alert.frame_id)
            if indexed_frame is not None:
                timestamp_matches = indexed_frame["timestamp"] == alert.timestamp
                evidence_matches = (
                    bool(alert.evidence.strip())
                    and indexed_frame["description"] in alert.evidence
                )
                alert.verified = timestamp_matches and evidence_matches
            else:
                alert.verified = False
            checked_alerts.append(alert)

        trace = [*state.get("execution_trace", []), "evidence_verification"]
        return {"alerts": checked_alerts, "execution_trace": trace}

    def _node_summary_and_qa(self, state: AgentState) -> AgentState:
        """Node 6: Generate one-sentence patrol summary and answer any follow-up question."""
        trace = [*state.get("execution_trace", []), "summary_and_qa"]

        if state.get("qa_only") and self.last_report is not None:
            report = self.last_report
        else:
            report = PatrolReport(
                scenario_name=state.get("scenario_name", "Custom Patrol"),
                frames_processed=len(state.get("frames", [])),
                detections=state.get("detections", []),
                alerts=state.get("alerts", []),
                context_notes=state.get("context_notes", []),
                behaviour_assessments=state.get("behaviour_assessments", []),
                execution_trace=trace,
            )
            report.summary = generate_one_sentence_summary(report)
            self.last_report = report

        question = (state.get("question") or "").strip()
        answer = answer_question(question, report, self.indexer) if question else ""
        return {"report": report, "answer": answer, "execution_trace": trace}

    # --- Public API ---

    def process_patrol(
        self,
        frames: List[VideoFrame],
        scenario_name: str = "Custom Patrol",
    ) -> PatrolReport:
        """Run the LangGraph patrol workflow over an ordered list of VideoFrames."""
        result = self.graph.invoke(
            {
                "scenario_name": scenario_name,
                "frames": frames,
                "qa_only": False,
                "execution_trace": [],
            }
        )
        return result["report"]

    def ask(self, question: str) -> str:
        """Answer a follow-up question via the LangGraph summary_and_qa node."""
        if self.last_report is None:
            return "Run a patrol first before asking follow-up questions."
        result = self.graph.invoke(
            {
                "qa_only": True,
                "question": question,
                "execution_trace": [],
            }
        )
        return result["answer"]
