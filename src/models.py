"""Data models for the Drone Security Analyst Agent.

Every stage of the LangGraph workflow passes around these simple, typed
structures so the data flow is easy to read, debug, and explain.
"""

from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class Telemetry:
    """Snapshot of the drone's state at a given timestamp."""

    timestamp: str        # 24-hour time, e.g. "00:01" or "12:00"
    zone: str             # Property zone, e.g. "main gate", "garage", "backyard"
    altitude_m: float     # Altitude in meters (0.0 when docked)
    battery_pct: int      # Remaining battery percentage (0-100)
    drone_state: str = "patrolling"  # e.g. "docked", "patrolling", "returning"


@dataclass
class VideoFrame:
    """Simulated video frame paired with its drone telemetry."""

    frame_id: int
    description: str      # Text description of what the camera sees
    telemetry: Telemetry


@dataclass
class Detection:
    """Structured object/event extracted from a single video frame."""

    frame_id: int
    timestamp: str
    zone: str
    object_type: str      # e.g. "vehicle", "person", "package", "animal"
    label: str            # Specific label, e.g. "Blue Ford F150", "Person"
    activity: str         # e.g. "spotted", "entered", "loitering", "parked"
    log_message: str      # Human-readable log, e.g. "Blue Ford F150 spotted at garage, 12:00."
    raw_description: str  # Original frame text for full-text search
    identifier: Optional[str] = None  # Optional license plate or unique ID if observed


@dataclass
class SecurityAlert:
    """Alert raised when a detection or telemetry state matches a rule."""

    frame_id: int
    timestamp: str
    zone: str
    severity: str         # "HIGH", "MEDIUM", or "LOW"
    rule_name: str        # Which rule triggered this alert
    message: str          # e.g. "Person loitering at main gate, 00:01."
    recommendation: str   # Actionable next step for the property owner
    evidence: str = ""    # Supporting frame description & telemetry reference
    verified: bool = False  # Set True by the Evidence Verification node


@dataclass
class BehaviourAssessment:
    """Behaviour intelligence classification for a tracked entity."""

    entity_key: str
    label: str
    object_type: str
    classification: str   # "NORMAL", "UNKNOWN", "UNUSUAL", or "SUSPICIOUS"
    visit_count: int
    dwell_minutes: int
    timeline: List[str] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)


@dataclass
class PatrolReport:
    """Complete output of running the LangGraph agent over a sequence of frames."""

    scenario_name: str
    frames_processed: int
    detections: List[Detection] = field(default_factory=list)
    alerts: List[SecurityAlert] = field(default_factory=list)
    summary: str = ""
    context_notes: List[str] = field(default_factory=list)
    behaviour_assessments: List[BehaviourAssessment] = field(default_factory=list)
    execution_trace: List[str] = field(default_factory=list)
