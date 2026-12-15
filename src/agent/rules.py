"""Security and safety alert rules engine.

Evaluates frame detections, entity-specific authorization, zone sensitivity,
behaviour assessments, and configurable skill thresholds to raise deduplicated
alerts with supporting frame evidence.
"""

from typing import Counter, Dict, List, Optional, Set

from src.agent.analyzer import build_entity_key
from src.agent.behaviour import load_skill_policy, load_zone_policy
from src.core.models import BehaviourAssessment, Detection, SecurityAlert, VideoFrame


def evaluate_rules(
    frame: VideoFrame,
    detections: List[Detection],
    entity_counts: Counter[str],
    entity_timeline: Optional[Dict[str, List[str]]] = None,
    alerted_repeat_keys: Optional[Set[str]] = None,
    behaviours_by_key: Optional[Dict[str, BehaviourAssessment]] = None,
    alerted_parking_keys: Optional[Set[str]] = None,
    patrol_id: str = "patrol-1",
) -> List[SecurityAlert]:
    """Run all security and safety rules against a single frame."""
    alerts: List[SecurityAlert] = []
    policy = load_skill_policy()
    zone_policy = load_zone_policy()
    hour = _parse_hour(frame.telemetry.timestamp)
    is_night = (
        hour >= policy["night_start_hour"] or hour < policy["night_end_hour"]
        if hour is not None
        else False
    )
    zone_lower = frame.telemetry.zone.lower()
    in_sensitive_zone = any(k in zone_lower for k in zone_policy["loitering_sensitive_zones"])
    in_restricted_zone = any(k in zone_lower for k in zone_policy["restricted_zones"])
    base_evidence = (
        f"Frame #{frame.frame_id} ({frame.telemetry.timestamp}, {frame.telemetry.zone}, "
        f"alt={frame.telemetry.altitude_m}m, bat={frame.telemetry.battery_pct}%): "
        f"\"{frame.description}\""
    )

    for det in detections:
        key = build_entity_key(
            det.label,
            det.identifier,
            object_type=det.object_type,
            frame_id=det.frame_id,
        )
        behaviour = (behaviours_by_key or {}).get(key)
        is_authorized = det.authorized
        is_delivery = det.object_type == "package" or (
            "delivery" in det.label.lower() or det.activity == "dropped off"
        )

        # Rule 1: Person loitering (HIGH at night or at an entry gate/restricted zone).
        if det.object_type == "person" and det.activity == "loitering" and not is_authorized:
            severity = "HIGH" if (is_night or in_sensitive_zone) else "MEDIUM"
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
                    patrol_id=patrol_id,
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
                    patrol_id=patrol_id,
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
                    patrol_id=patrol_id,
                )
            )

        # Rule 4: Restricted zone activity (skipped for explicitly authorized entity).
        if in_restricted_zone and det.object_type in ("person", "vehicle") and not is_authorized:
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
                    patrol_id=patrol_id,
                )
            )

        # Rule 5: Consolidated repeated vehicle visits (uses separate visits, skips deliveries & authorized).
        visit_count = behaviour.visit_count if behaviour is not None else entity_counts.get(key, 0)
        already_alerted = alerted_repeat_keys is not None and key in alerted_repeat_keys
        if (
            det.object_type == "vehicle"
            and visit_count >= policy["repeat_visit_threshold"]
            and not is_authorized
            and not is_delivery
            and not already_alerted
        ):
            if alerted_repeat_keys is not None:
                alerted_repeat_keys.add(key)

            sightings = ", ".join((entity_timeline or {}).get(key, []))
            sightings_note = f" [{sightings}]" if sightings else ""
            if det.identifier:
                msg = (
                    f"{det.label} (ID: {det.identifier}) confirmed in {visit_count} separate visits"
                    f"{sightings_note}."
                )
            else:
                msg = (
                    f"Possible repeated vehicle sightings: {det.label} observed {visit_count} times"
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
                    patrol_id=patrol_id,
                )
            )

        # Rule 6: Prolonged vehicle observation span (>= prolonged_dwell_minutes).
        already_park_alerted = alerted_parking_keys is not None and key in alerted_parking_keys
        if (
            det.object_type == "vehicle"
            and behaviour is not None
            and behaviour.dwell_minutes >= policy["prolonged_dwell_minutes"]
            and not is_authorized
            and not is_delivery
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
                        f"{det.label} estimated observation span ~{behaviour.dwell_minutes} min "
                        f"({behaviour.classification})."
                    ),
                    recommendation="Confirm if vehicle is authorized for extended parking.",
                    evidence=base_evidence,
                    patrol_id=patrol_id,
                )
            )

    # Rule 7: Drone safety rule — low battery ONLY while actively patrolling.
    if (
        frame.telemetry.battery_pct <= policy["low_battery_threshold_pct"]
        and frame.telemetry.drone_state.strip().lower() == "patrolling"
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
                patrol_id=patrol_id,
            )
        )

    return alerts


def _parse_hour(timestamp: str) -> Optional[int]:
    """Extract the 24-hour integer hour from valid 'HH:MM', or None."""
    try:
        hh, mm = timestamp.strip().split(":")
        h, m = int(hh), int(mm)
        if 0 <= h <= 23 and 0 <= m <= 59:
            return h
    except (ValueError, IndexError):
        pass
    return None