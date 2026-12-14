"""Behaviour Intelligence Skills for the Drone Security Analyst Agent.

Loads configurable policy parameters from skills/*.md (with safe defaults) and
classifies tracked entities into NORMAL, UNKNOWN, UNUSUAL, or SUSPICIOUS.

Key design principles:
- Entity-specific authorization (never frame-wide, never matches 'unauthorized').
- Distinguishes raw frame sightings from continuous presence and separate visits.
- Handles midnight rollover safely in dwell-time estimation (e.g. 23:50 -> 00:10 = 20m).
- Never marks a first-time visitor or nighttime presence alone as SUSPICIOUS.
"""

import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from src.analyzer import build_entity_key
from src.models import BehaviourAssessment, Detection

_SKILLS_DIR = Path(__file__).resolve().parent.parent / "skills"
_DEFAULT_POLICY: Dict[str, int] = {
    "prolonged_dwell_minutes": 120,
    "repeat_visit_threshold": 2,
    "visit_separation_minutes": 30,
    "night_start_hour": 22,
    "night_end_hour": 5,
    "low_battery_threshold_pct": 20,
}
_TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


def load_skill_policy() -> Dict[str, int]:
    """Read numeric policy thresholds from skills/*.md with safe defaults."""
    policy = dict(_DEFAULT_POLICY)
    if not _SKILLS_DIR.exists():
        return policy

    for md_file in _SKILLS_DIR.glob("*.md"):
        try:
            text = md_file.read_text(encoding="utf-8")
        except OSError:
            continue
        for key, default_val in _DEFAULT_POLICY.items():
            match = re.search(rf"`{key}`\s*:\s*(-?\d+)", text)
            if match:
                val = int(match.group(1))
                policy[key] = val if val > 0 else default_val
    return policy


def list_loaded_skills() -> List[str]:
    """Return names of active skill files in skills/."""
    if not _SKILLS_DIR.exists():
        return []
    return sorted(p.name for p in _SKILLS_DIR.glob("*.md"))


def assess_behaviours(
    detections: List[Detection],
    historical_counts: Optional[Dict[str, int]] = None,
) -> List[BehaviourAssessment]:
    """Evaluate behaviour classifications for every tracked entity in the patrol."""
    policy = load_skill_policy()
    grouped: Dict[str, List[Detection]] = {}
    for det in detections:
        key = build_entity_key(
            det.label,
            det.identifier,
            object_type=det.object_type,
            frame_id=det.frame_id,
        )
        grouped.setdefault(key, []).append(det)

    assessments: List[BehaviourAssessment] = []
    for key, entity_dets in grouped.items():
        assessments.append(
            _assess_single_entity(key, entity_dets, historical_counts or {}, policy)
        )
    return assessments


def _assess_single_entity(
    key: str,
    dets: List[Detection],
    historical_counts: Dict[str, int],
    policy: Dict[str, int],
) -> BehaviourAssessment:
    """Classify one entity using sightings, separate visits, dwell span, and history."""
    first = dets[0]
    sighting_count = len(dets)
    identity_confidence = "confirmed" if first.identifier else "unconfirmed"
    ordered_dets, visit_count, dwell_minutes = _compute_visits_and_span(
        dets,
        visit_separation=policy["visit_separation_minutes"],
    )
    prior_visits = historical_counts.get(key, 0) if identity_confidence == "confirmed" else 0
    timeline = [f"Frame {d.frame_id} ({d.zone} @ {d.timestamp}: {d.activity})" for d in ordered_dets]

    suspicious_reasons: List[str] = []
    unusual_indicators: Dict[str, str] = {}
    normal_reasons: List[str] = []

    is_authorized = any(d.authorized for d in dets)
    is_delivery = first.object_type == "package" or any(
        "delivery" in d.label.lower() or d.activity == "dropped off" for d in dets
    )

    for d in dets:
        zone_lower = d.zone.lower()
        is_night = _is_night(d.timestamp, policy)

        if d.activity == "climbing":
            suspicious_reasons.append(f"climbing at {d.zone} ({d.timestamp})")
        if d.activity == "loitering":
            if is_night or "gate" in zone_lower or "restricted" in zone_lower:
                suspicious_reasons.append(f"loitering near {d.zone} ({d.timestamp})")
            else:
                unusual_indicators.setdefault(
                    "day_loitering", f"daytime loitering at {d.zone} ({d.timestamp})"
                )
        if "restricted" in zone_lower and d.object_type in ("person", "vehicle") and not is_authorized:
            suspicious_reasons.append(f"unauthorized entry in {d.zone} ({d.timestamp})")
        if d.object_type == "vehicle" and d.activity == "idling" and is_night and not is_authorized:
            suspicious_reasons.append(f"nighttime idling at {d.zone} ({d.timestamp})")
        elif is_night and not is_authorized and not is_delivery:
            unusual_indicators.setdefault(
                "night_arrival", f"nighttime arrival at {d.zone} ({d.timestamp})"
            )

    if (
        first.object_type == "vehicle"
        and dwell_minutes >= policy["prolonged_dwell_minutes"]
        and not is_authorized
        and not is_delivery
        and any(d.activity in ("parked", "idling", "spotted") for d in dets)
    ):
        unusual_indicators["prolonged_presence"] = (
            f"prolonged estimated observation span (~{dwell_minutes} min)"
        )

    if (
        first.object_type == "vehicle"
        and visit_count >= policy["repeat_visit_threshold"]
        and not is_authorized
        and not is_delivery
    ):
        noun = "separate visits" if identity_confidence == "confirmed" else "repeated sightings"
        unusual_indicators["repeated_visits"] = f"{noun} ({visit_count} across patrol)"

    if is_authorized:
        normal_reasons.append("entity explicitly marked authorized")
    elif is_delivery and not suspicious_reasons:
        normal_reasons.append("expected delivery activity")
    elif prior_visits >= 2 and not suspicious_reasons and not unusual_indicators:
        normal_reasons.append(f"established harmless visitor ({prior_visits} prior patrols)")

    unusual_reasons = list(unusual_indicators.values())

    # Require actual suspicious behaviour or >= 2 independent unusual categories (not just repeated weak signals).
    if suspicious_reasons or (len(unusual_indicators) >= 2 and "night_arrival" in unusual_indicators and (
        "prolonged_presence" in unusual_indicators or "repeated_visits" in unusual_indicators
    )):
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
        sighting_count=sighting_count,
        identity_confidence=identity_confidence,
    )


def _compute_visits_and_span(
    dets: List[Detection],
    visit_separation: int,
) -> Tuple[List[Detection], int, int]:
    """Sort detections chronologically, count separate visits, and estimate observation span."""
    if not dets:
        return [], 0, 0

    # Sort by frame_id first to establish observation sequence, then unwrap midnight rollover.
    by_frame = sorted(dets, key=lambda d: d.frame_id)
    timed: List[Tuple[int, Detection]] = []
    untimed: List[Detection] = []
    day_offset = 0
    prev_unwrapped: Optional[int] = None

    for d in by_frame:
        mins = _to_minutes(d.timestamp)
        if mins is None:
            untimed.append(d)
            continue
        candidate = mins + day_offset
        # Only treat as midnight rollover when transitioning from late night (>=20:00) to early morning (<06:00).
        if prev_unwrapped is not None and (prev_unwrapped % 1440) >= 1200 and mins < 360:
            day_offset += 1440
            candidate = mins + day_offset
        prev_unwrapped = candidate
        timed.append((candidate, d))

    timed.sort(key=lambda item: (item[0], item[1].frame_id))
    ordered_dets = [d for _, d in timed] + untimed

    if not timed:
        return ordered_dets, len(ordered_dets), 0

    unwrapped = [m for m, _ in timed]
    span = max(0, unwrapped[-1] - unwrapped[0])

    # Separate visits only when consecutive sightings are > visit_separation minutes apart.
    visits = 1
    for prev, curr in zip(unwrapped, unwrapped[1:]):
        if curr - prev > visit_separation:
            visits += 1

    return ordered_dets, visits, span


def _to_minutes(timestamp: str) -> Optional[int]:
    """Convert valid 'HH:MM' to minutes since midnight; return None if invalid."""
    if not _TIME_RE.match(timestamp.strip()):
        return None
    hh, mm = timestamp.strip().split(":")
    return int(hh) * 60 + int(mm)


def _is_night(timestamp: str, policy: Dict[str, int]) -> bool:
    """Return True for hours between night_start_hour and night_end_hour."""
    mins = _to_minutes(timestamp)
    if mins is None:
        return False
    hour = mins // 60
    return hour >= policy["night_start_hour"] or hour < policy["night_end_hour"]
