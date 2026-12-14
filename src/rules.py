"""Security and safety alert rules engine.

Every alert includes a frame reference (`frame_id`) and supporting `evidence`
so the Evidence Verification node and dashboard can trace why it fired.
"""

from typing import Counter, Dict, List, Optional, Set

from src.analyzer import build_entity_key
from src.behaviour import load_skill_policy
from src.models import BehaviourAssessment, Detection, SecurityAlert, VideoFrame


def evaluate_rules(
    frame: VideoFrame,
    detections: List[Detection],
    entity_counts: Counter[str],
    entity_timeline: Optional[Dict[str, List[str]]] = None,
    alerted_repeat_keys: Optional[Set[str]] = None,
    behaviours_by_key: Optional[Dict[str, BehaviourAssessment]] = None,
    alerted_parking_keys: Optional[Set[str]] = None,
) -> List[SecurityAlert]:
    """Run all security and safety rules against a single frame."""
    alerts: List[SecurityAlert] = []
    policy = load_skill_policy()
    hour = _parse_hour(frame.telemetry.timestamp)
    is_night = hour >= policy["night_start_hour"] or hour < policy["night_end_hour"]
    zone_lower = frame.telemetry.zone.lower()
    base_evidence = (
        f"Frame #{frame.frame_id} ({frame.telemetry.timestamp}, {frame.telemetry.zone}, "
        f"alt={frame.telemetry.altitude_m}m, bat={frame.telemetry.battery_pct}%): "
        f"\"{frame.description}\""
    )

    for det in detections:
        key = build_entity_key(det.label, det.identifier)
        behaviour = (behaviours_by_key or {}).get(key)
        is_authorized = "authorized" in frame.description.lower() or (
            behaviour is not None
            and behaviour.classification == "NORMAL"
            and any("authorized" in r for r in behaviour.reasons)
        )

        # Rule 1: Person loitering (HIGH at night or at an entry gate).
        if det.object_type == "person" and det.activity == "loitering":
            severity = "HIGH" if (is_night or "gate" in zone_lower) else "MEDIUM"
            alerts.append(
                SecurityAlert(
                    frame_id=frame.frame_id,
                    timestamp=frame.telemetry.timestamp,
                    zone=frame.telemetry.zone,
                    severity=severity,
                    rule_name="Loitering Detection",
                    message=f"Person loitering at {frame.telemetry.zone}, {frame.telemetry.timestamp}.",
                    recommendation="Activate spotlight, record clip, and notify property owner.",
                    evidence=base_evidence,
                )
            )

        # Rule 2: Perimeter breach / climbing fence.
        if det.object_type == "person" and det.activity == "climbing":
            alerts.append(
                SecurityAlert(
                    frame_id=frame.frame_id,
                    timestamp=frame.telemetry.timestamp,
                    zone=frame.telemetry.zone,
                    severity="HIGH",
                    rule_name="Perimeter Breach",
                    message=f"Person climbing at {frame.telemetry.zone}, {frame.telemetry.timestamp}.",
                    recommendation="Dispatch security response immediately and lock entry points.",
                    evidence=base_evidence,
                )
            )

        # Rule 3: Nighttime vehicle idling near gate or property.
        if det.object_type == "vehicle" and det.activity == "idling" and is_night and not is_authorized:
            alerts.append(
                SecurityAlert(
                    frame_id=frame.frame_id,
                    timestamp=frame.telemetry.timestamp,
                    zone=frame.telemetry.zone,
                    severity="HIGH",
                    rule_name="Suspicious Night Vehicle",
                    message=f"{det.label} idling at {frame.telemetry.zone}, {frame.telemetry.timestamp}.",
                    recommendation="Zoom optical camera to capture license plate and monitor.",
                    evidence=base_evidence,
                )
            )

        # Rule 4: Restricted zone activity (skipped for explicitly authorized entities).
        if "restricted" in zone_lower and det.object_type in ("person", "vehicle") and not is_authorized:
            alerts.append(
                SecurityAlert(
                    frame_id=frame.frame_id,
                    timestamp=frame.telemetry.timestamp,
                    zone=frame.telemetry.zone,
                    severity="HIGH",
                    rule_name="Restricted Zone Entry",
                    message=f"{det.label} detected in {frame.telemetry.zone}, {frame.telemetry.timestamp}.",
                    recommendation="Verify authorization and maintain drone hover over target.",
                    evidence=base_evidence,
                )
            )

        # Rule 5: Consolidated repeated vehicle sighting (at most one alert per vehicle key).
        count = entity_counts.get(key, 0)
        already_alerted = alerted_repeat_keys is not None and key in alerted_repeat_keys
        if (
            det.object_type == "vehicle"
            and count >= policy["repeat_visit_threshold"]
            and not is_authorized
            and not already_alerted
        ):
            if alerted_repeat_keys is not None:
                alerted_repeat_keys.add(key)

            sightings = ", ".join((entity_timeline or {}).get(key, []))
            sightings_note = f" [{sightings}]" if sightings else ""
            if det.identifier:
                msg = (
                    f"{det.label} (ID: {det.identifier}) confirmed {count} times today"
                    f"{sightings_note}."
                )
            else:
                msg = (
                    f"Possible repeat vehicle: {det.label} matched {count} times"
                    f"{sightings_note} (unconfirmed without plate/ID)."
                )
            alerts.append(
                SecurityAlert(
                    frame_id=frame.frame_id,
                    timestamp=frame.telemetry.timestamp,
                    zone=frame.telemetry.zone,
                    severity="MEDIUM",
                    rule_name="Repeated Vehicle Pattern",
                    message=msg,
                    recommendation="Verify license plate and check if vehicle belongs to a scheduled visitor.",
                    evidence=base_evidence,
                )
            )

        # Rule 6: Prolonged parking / dwell-time (>= 120 min) for unauthorized vehicles.
        already_park_alerted = alerted_parking_keys is not None and key in alerted_parking_keys
        if (
            det.object_type == "vehicle"
            and behaviour is not None
            and behaviour.dwell_minutes >= policy["prolonged_dwell_minutes"]
            and not is_authorized
            and not already_park_alerted
            and det.activity in ("parked", "idling", "spotted")
        ):
            if alerted_parking_keys is not None:
                alerted_parking_keys.add(key)
            alerts.append(
                SecurityAlert(
                    frame_id=frame.frame_id,
                    timestamp=frame.telemetry.timestamp,
                    zone=frame.telemetry.zone,
                    severity="MEDIUM",
                    rule_name="Prolonged Vehicle Presence",
                    message=(
                        f"{det.label} remained on property for ~{behaviour.dwell_minutes} min "
                        f"({behaviour.classification})."
                    ),
                    recommendation="Confirm if vehicle is authorized for extended parking.",
                    evidence=base_evidence,
                )
            )

    # Rule 7: Drone safety rule — low battery while actively patrolling (skip if docked or already returning).
    if (
        frame.telemetry.battery_pct <= policy["low_battery_threshold_pct"]
        and frame.telemetry.drone_state not in ("docked", "returning")
    ):
        alerts.append(
            SecurityAlert(
                frame_id=frame.frame_id,
                timestamp=frame.telemetry.timestamp,
                zone=frame.telemetry.zone,
                severity="LOW",
                rule_name="Drone Low Battery Safety",
                message=(
                    f"Drone battery at {frame.telemetry.battery_pct}% near "
                    f"{frame.telemetry.zone}, {frame.telemetry.timestamp}."
                ),
                recommendation="Trigger Return-to-Dock (RTD) and hand off to backup unit if active.",
                evidence=base_evidence,
            )
        )

    return alerts


def _parse_hour(timestamp: str) -> int:
    """Extract the 24-hour integer hour from 'HH:MM'."""
    try:
        return int(timestamp.split(":")[0])
    except (ValueError, IndexError):
        return 12
