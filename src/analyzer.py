"""Frame and telemetry analyzer.

Parses simulated video frame descriptions into structured Detection objects
and builds cross-frame context while avoiding false certainty when two
vehicles share a color/model without a license plate or unique ID.
"""

import re
from collections import Counter
from typing import Dict, List, Optional, Tuple

from src.models import Detection, VideoFrame

_COLORS = (
    "blue", "red", "white", "black", "silver", "grey", "gray", "green", "yellow"
)
_MAKES = (
    "ford", "toyota", "honda", "chevrolet", "chevy", "nissan", "hyundai",
    "kia", "bmw", "mercedes", "audi", "tesla", "gmc", "ram", "jeep",
    "subaru", "volvo", "volkswagen", "delivery",
)
_MODELS_OR_TYPES = (
    "f-?150", "camry", "corolla", "civic", "accord", "model\\s*3", "model\\s*y",
    "silverado", "mustang", "explorer", "truck", "van", "sedan", "suv",
    "car", "motorcycle", "vehicle",
)
_ACTIVITIES = (
    "loitering", "climbing", "idling", "dropped off", "entered", "parked", "walking", "spotted"
)


class FrameAnalyzer:
    """Extracts structured detections and summarizes cross-frame context."""

    def __init__(self) -> None:
        self.entity_counts: Counter[str] = Counter()
        self.entity_timeline: Dict[str, List[str]] = {}
        self.confirmed_repeats: set[str] = set()

    def reset(self) -> None:
        """Clear accumulated cross-frame context for a fresh patrol run."""
        self.entity_counts.clear()
        self.entity_timeline.clear()
        self.confirmed_repeats.clear()

    def analyze(self, frame: VideoFrame) -> List[Detection]:
        """Analyze one VideoFrame into structured Detection objects."""
        text = frame.description.strip()
        if not text:
            return []

        lower = text.lower()
        timestamp = frame.telemetry.timestamp
        zone = frame.telemetry.zone
        identifier = _extract_identifier(text)
        entities = self._extract_entities(lower)

        detections: List[Detection] = []
        for object_type, label, trigger_word in entities:
            activity = _extract_entity_activity(lower, trigger_word)
            det_id = identifier if object_type == "vehicle" else None
            display_label = f"{label} ({det_id})" if det_id else label
            log_message = f"{display_label} {activity} at {zone}, {timestamp}."

            detections.append(
                Detection(
                    frame_id=frame.frame_id,
                    timestamp=timestamp,
                    zone=zone,
                    object_type=object_type,
                    label=label,
                    activity=activity,
                    log_message=log_message,
                    raw_description=text,
                    identifier=det_id,
                )
            )

        return detections

    def build_context(self, detections: List[Detection]) -> Tuple[Counter[str], Dict[str, List[str]], List[str]]:
        """Compute cross-frame counts, timelines, and human-readable notes."""
        self.reset()

        for det in detections:
            # Key by unique identifier when available; otherwise by normalized label.
            key = build_entity_key(det.label, det.identifier)
            if det.identifier:
                self.confirmed_repeats.add(key)
            self.entity_counts[key] += 1
            self.entity_timeline.setdefault(key, []).append(
                f"Frame {det.frame_id} ({det.zone} @ {det.timestamp})"
            )

        notes: List[str] = []
        for key, count in self.entity_counts.items():
            if count < 2:
                continue
            places = ", ".join(self.entity_timeline[key])
            display_name = key.replace("|", " [ID: ") + ("]" if "|" in key else "")
            if key in self.confirmed_repeats:
                notes.append(
                    f"Confirmed repeat sighting: '{display_name}' appeared {count} times ({places})."
                )
            else:
                notes.append(
                    f"Possible repeat sighting (same description, unconfirmed without plate/ID): "
                    f"'{display_name}' appeared {count} times ({places})."
                )

        return Counter(self.entity_counts), dict(self.entity_timeline), notes

    @staticmethod
    def _extract_entities(lower_text: str) -> List[Tuple[str, str, str]]:
        """Identify (object_type, display_label, trigger_word) tuples in text."""
        found: List[Tuple[str, str, str]] = []

        vehicle_label, vehicle_trigger = _match_vehicle_label(lower_text)
        if vehicle_label:
            found.append(("vehicle", vehicle_label, vehicle_trigger))

        person_match = re.search(r"\b(person|intruder|driver|someone|man|woman)\b", lower_text)
        if person_match:
            found.append(("person", "Person", person_match.group(1)))

        package_match = re.search(r"\b(package|parcel|box)\b", lower_text)
        if package_match:
            found.append(("package", "Package", package_match.group(1)))

        animal_match = re.search(r"\b(dog|cat|animal|deer)\b", lower_text)
        if animal_match:
            found.append(("animal", "Animal", animal_match.group(1)))

        return found


def build_entity_key(label: str, identifier: Optional[str] = None) -> str:
    """Return a normalized key shared by analyzer and rules for entity counting."""
    norm_label = " ".join(label.lower().split())
    if identifier and identifier.strip():
        return f"{norm_label}|{identifier.strip().lower()}"
    return norm_label


def _extract_identifier(text: str) -> Optional[str]:
    """Extract an optional license plate or ID token such as 'plate ABC-123' or 'ID #42'."""
    match = re.search(r"\b(?:plate|tag|id)\s*#?\s*([A-Za-z0-9-]+)\b", text, re.IGNORECASE)
    return match.group(1).upper() if match else None


def _extract_entity_activity(lower_text: str, trigger_word: str) -> str:
    """Pick the closest activity verb to the entity's trigger word."""
    # Split on commas/conjunctions so 'van parked..., driver dropped off package' stays accurate.
    clauses = re.split(r"[,;]+|\band\b", lower_text)
    for clause in clauses:
        if re.search(rf"\b{re.escape(trigger_word)}\b", clause):
            for act in _ACTIVITIES:
                if re.search(rf"\b{re.escape(act)}\b", clause):
                    return act

    for act in _ACTIVITIES:
        if re.search(rf"\b{re.escape(act)}\b", lower_text):
            return act
    return "spotted"


def _match_vehicle_label(lower_text: str) -> Tuple[str, str]:
    """Extract '[Color] [Make] [Model/Type]' like 'Red Toyota Sedan' or 'Blue Ford F150'."""
    color_pattern = "|".join(_COLORS)
    make_pattern = "|".join(_MAKES)
    type_pattern = "|".join(_MODELS_OR_TYPES)

    # Match optional color + optional make + optional model/type (at least one make+model or type).
    pattern = (
        rf"\b(?:(?P<color>{color_pattern})\s+)?"
        rf"(?:(?P<make>{make_pattern})\s+)?"
        rf"(?P<model>{type_pattern})"
        rf"(?:\s+(?P<extra>truck|van|sedan|suv|car))?\b"
    )
    match = re.search(pattern, lower_text)
    if not match:
        return "", ""

    parts: List[str] = []
    if match.group("color"):
        parts.append(match.group("color").capitalize())
    if match.group("make"):
        parts.append(match.group("make").capitalize())

    model = re.sub(r"\s+", " ", match.group("model")).strip()
    parts.append(model.upper() if model.startswith("f") and "150" in model else model.title())

    # Preserve 'Ford F150' cleanly even when 'truck' follows ('Blue Ford F150 truck').
    trigger = match.group("model")
    return " ".join(parts), trigger
