"""Frame and telemetry analyzer.

Parses simulated video frame descriptions into structured Detection objects
using clause-level scoping so activities, identifiers, and authorization are
bound to the exact entity they describe.
"""

import re
from collections import Counter
from typing import Dict, List, Optional, Tuple

from src.core.models import Detection, VideoFrame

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
    """Extracts structured detections and builds conservative cross-frame context."""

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
        """Analyze one VideoFrame using clause-level entity/activity/auth extraction."""
        text = frame.description.strip()
        if not text:
            return []

        timestamp = frame.telemetry.timestamp
        zone = frame.telemetry.zone
        clauses = _split_clauses(text)

        detections: List[Detection] = []
        for clause in clauses:
            lower_clause = clause.lower()
            clause_id = _extract_identifier(clause)
            clause_authorized = _is_clause_authorized(lower_clause)
            entities = self._extract_entities(lower_clause)

            for object_type, label, trigger_word in entities:
                activity = _extract_clause_activity(lower_clause, trigger_word)
                # Bind plate/ID to the vehicle or tagged person in this specific clause only.
                det_id = clause_id if object_type in ("vehicle", "person") else None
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
                        authorized=clause_authorized if object_type in ("person", "vehicle") else False,
                    )
                )

        return detections

    def build_context(
        self,
        detections: List[Detection],
    ) -> Tuple[Counter[str], Dict[str, List[str]], List[str]]:
        """Compute cross-frame counts, timelines, and conservative context notes."""
        self.reset()

        for det in detections:
            key = build_entity_key(
                det.label,
                det.identifier,
                object_type=det.object_type,
                frame_id=det.frame_id,
            )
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
                    f"Confirmed repeated sightings: '{display_name}' appeared {count} times ({places})."
                )
            else:
                notes.append(
                    f"Possible repeated sightings (similar description, unconfirmed without plate/ID): "
                    f"'{display_name}' appeared {count} times ({places})."
                )

        return Counter(self.entity_counts), dict(self.entity_timeline), notes

    @staticmethod
    def _extract_entities(lower_text: str) -> List[Tuple[str, str, str]]:
        """Identify (object_type, display_label, trigger_word) tuples in a clause."""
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


def build_entity_key(
    label: str,
    identifier: Optional[str] = None,
    object_type: str = "",
    frame_id: Optional[int] = None,
) -> str:
    """Return a normalized key shared by analyzer, behaviour, and rules.

    Generic 'Person' detections without an identifier are scoped per frame so
    two different unnamed people are never falsely merged as one individual.
    """
    norm_label = " ".join(label.lower().split())
    if identifier and identifier.strip():
        return f"{norm_label}|{identifier.strip().lower()}"
    if object_type == "person" and frame_id is not None:
        return f"{norm_label}#frame-{frame_id}"
    return norm_label


def _split_clauses(text: str) -> List[str]:
    """Split frame description into independent entity clauses."""
    parts = re.split(r"[,;]+|\bwhile\b|\band\b", text, flags=re.IGNORECASE)
    return [p.strip() for p in parts if p and p.strip()]


def _is_clause_authorized(lower_clause: str) -> bool:
    """Match explicit 'authorized' without matching 'unauthorized' or 'not authorized'."""
    if re.search(r"\b(?:unauthorized|not\s+authorized)\b", lower_clause):
        return False
    return bool(re.search(r"(?<!un)\bauthorized\b", lower_clause))


def _extract_identifier(clause: str) -> Optional[str]:
    """Extract an optional license plate or ID token such as 'plate ABC-123' or 'ID #42'."""
    match = re.search(r"\b(?:plate|tag|id)(?:\s+#?|\s*#\s*)([A-Za-z0-9-]+)\b", clause, re.IGNORECASE)
    return match.group(1).upper() if match else None


def _extract_clause_activity(lower_clause: str, trigger_word: str) -> str:
    """Extract the activity verb from the entity's own clause (no cross-clause bleed)."""
    for act in _ACTIVITIES:
        if re.search(rf"\b{re.escape(act)}\b", lower_clause):
            return act
    return "spotted"


def _match_vehicle_label(lower_text: str) -> Tuple[str, str]:
    """Extract '[Color] [Make] [Model/Type]' like 'Red Toyota Sedan' or 'Blue Ford'."""
    color_pattern = "|".join(_COLORS)
    make_pattern = "|".join(_MAKES)
    type_pattern = "|".join(_MODELS_OR_TYPES)

    pattern = (
        rf"\b(?:(?P<color>{color_pattern})\s+)?"
        rf"(?:(?P<make>{make_pattern})(?:\s+(?P<model>{type_pattern}))?|(?P<model_only>{type_pattern}))"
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

    raw_model = match.group("model") or match.group("model_only")
    if raw_model:
        model = re.sub(r"\s+", " ", raw_model).strip()
        parts.append(model.upper() if model.startswith("f") and "150" in model else model.title())
        trigger = raw_model
    else:
        trigger = match.group("make") or ""

    return " ".join(parts), trigger
