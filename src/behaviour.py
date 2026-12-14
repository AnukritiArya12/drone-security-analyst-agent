"""Behaviour Intelligence Skills for the Drone Security Analyst Agent.

Classifies tracked entities into four explainable categories:
- NORMAL: Expected deliveries, authorized entities, or routine daytime sightings.
- UNKNOWN: First-time visitors with insufficient history and no risk indicators.
- UNUSUAL: Unexpected night arrival, repeated visits, or prolonged parking/dwell time.
- SUSPICIOUS: Loitering, fence climbing, restricted-zone entry, night idling, or
  multiple correlated concerning indicators.

Design principle: Never classify a first-time visitor or nighttime activity as
automatically SUSPICIOUS without supporting behavioural indicators.
"""

from typing import Dict, List, Optional

from src.analyzer import build_entity_key
from src.models import BehaviourAssessment, Detection

_PROLONGED_DWELL_MINUTES = 120


def assess_behaviours(
    detections: List[Detection],
    historical_counts: Optional[Dict[str, int]] = None,
) -> List[BehaviourAssessment]:
    """Evaluate behaviour classifications for every unique entity in the patrol."""
    grouped: Dict[str, List[Detection]] = {}
    for det in detections:
        key = build_entity_key(det.label, det.identifier)
        grouped.setdefault(key, []).append(det)

    assessments: List[BehaviourAssessment] = []
    for key, entity_dets in grouped.items():
        assessments.append(_assess_single_entity(key, entity_dets, historical_counts or {}))
    return assessments


def _assess_single_entity(
    key: str,
    dets: List[Detection],
    historical_counts: Dict[str, int],
) -> BehaviourAssessment:
    """Classify one entity using its detections, dwell time, and historical visits."""
    first = dets[0]
    visit_count = len(dets)
    prior_visits = historical_counts.get(key, 0)
    dwell_minutes = _estimate_dwell_minutes(dets)
    timeline = [f"Frame {d.frame_id} ({d.zone} @ {d.timestamp}: {d.activity})" for d in dets]

    suspicious_reasons: List[str] = []
    unusual_reasons: List[str] = []
    normal_reasons: List[str] = []

    is_authorized = any("authorized" in d.raw_description.lower() for d in dets)
    is_delivery = first.object_type == "package" or any(
        "delivery" in d.label.lower() or "dropped off" == d.activity for d in dets
    )

    for d in dets:
        zone_lower = d.zone.lower()
        is_night = _is_night(d.timestamp)

        if d.activity == "climbing":
            suspicious_reasons.append(f"climbing at {d.zone} ({d.timestamp})")
        if d.activity == "loitering":
            if is_night or "gate" in zone_lower or "restricted" in zone_lower:
                suspicious_reasons.append(f"loitering near {d.zone} ({d.timestamp})")
            else:
                unusual_reasons.append(f"daytime loitering at {d.zone} ({d.timestamp})")
        if "restricted" in zone_lower and d.object_type in ("person", "vehicle") and not is_authorized:
            suspicious_reasons.append(f"unauthorized entry in {d.zone} ({d.timestamp})")
        if d.object_type == "vehicle" and d.activity == "idling" and is_night:
            suspicious_reasons.append(f"nighttime idling at {d.zone} ({d.timestamp})")
        elif is_night and not is_authorized and not suspicious_reasons:
            unusual_reasons.append(f"nighttime arrival at {d.zone} ({d.timestamp})")

    if first.object_type == "vehicle" and dwell_minutes >= _PROLONGED_DWELL_MINUTES:
        if any(d.activity in ("parked", "idling", "spotted") for d in dets):
            unusual_reasons.append(f"prolonged presence/parking (~{dwell_minutes} min across frames)")

    if first.object_type == "vehicle" and visit_count >= 2 and not is_authorized:
        unusual_reasons.append(f"repeated sightings ({visit_count} times in patrol)")

    if is_authorized:
        normal_reasons.append("marked as authorized")
    elif is_delivery and not suspicious_reasons:
        normal_reasons.append("expected daytime delivery activity")
    elif prior_visits >= 2 and not suspicious_reasons and not unusual_reasons:
        normal_reasons.append(f"consistent with {prior_visits} prior historical visit(s)")

    # Classification priority: SUSPICIOUS > NORMAL (if explicitly authorized) > UNUSUAL > NORMAL > UNKNOWN.
    if suspicious_reasons or len(unusual_reasons) >= 2 and any(
        d.activity in ("loitering", "idling") or _is_night(d.timestamp) for d in dets
    ):
        classification = "SUSPICIOUS"
        reasons = suspicious_reasons + unusual_reasons
    elif is_authorized and not suspicious_reasons:
        classification = "NORMAL"
        reasons = normal_reasons
    elif unusual_reasons:
        classification = "UNUSUAL"
        reasons = unusual_reasons
    elif normal_reasons:
        classification = "NORMAL"
        reasons = normal_reasons
    else:
        classification = "UNKNOWN"
        reasons = ["first-time sighting with no concerning indicators"]

    display_label = f"{first.label} ({first.identifier})" if first.identifier else first.label
    return BehaviourAssessment(
        entity_key=key,
        label=display_label,
        object_type=first.object_type,
        classification=classification,
        visit_count=visit_count,
        dwell_minutes=dwell_minutes,
        timeline=timeline,
        reasons=reasons,
    )


def _estimate_dwell_minutes(dets: List[Detection]) -> int:
    """Estimate span in minutes between first and last sighting of an entity."""
    if len(dets) < 2:
        return 0
    minutes = [_to_minutes(d.timestamp) for d in dets]
    return max(0, max(minutes) - min(minutes))


def _to_minutes(timestamp: str) -> int:
    """Convert 'HH:MM' to minutes since midnight."""
    try:
        hh, mm = timestamp.split(":")
        return int(hh) * 60 + int(mm)
    except (ValueError, IndexError):
        return 0


def _is_night(timestamp: str) -> bool:
    """Return True for hours 22:00 through 04:59."""
    try:
        hour = int(timestamp.split(":")[0])
        return hour >= 22 or hour < 5
    except (ValueError, IndexError):
        return False
