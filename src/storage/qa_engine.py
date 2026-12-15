"""Summary and evidence-grounded follow-up Q&A engine.

Generates a concise one-sentence patrol summary and answers follow-up
questions using actual SQLite-indexed frames, detections, alerts, and
behaviour assessments. Works 100% offline; optionally formats retrieved
evidence using OpenAI if OPENAI_API_KEY is set.
"""

import os
import re
from typing import List, Optional

from src.agent.behaviour import load_skill_policy
from src.core.models import PatrolReport
from src.storage.indexer import FrameIndexer, is_valid_timestamp

_KNOWN_ZONES = (
    "main gate", "garage", "driveway", "front porch", "backyard", "restricted warehouse"
)


def generate_one_sentence_summary(report: PatrolReport) -> str:
    """Create a clear one-sentence summary of the entire patrol."""
    if report.frames_processed == 0:
        return "No frames were processed during this patrol."

    unique_objects = _unique_labels(report)
    objects_str = ", ".join(unique_objects) if unique_objects else "no notable objects"
    alert_count = len(report.alerts)

    if alert_count == 0:
        return (
            f"The drone processed {report.frames_processed} frames in {report.patrol_id}, "
            f"logging {objects_str} with zero security alerts."
        )

    high_alerts = sum(1 for a in report.alerts if a.severity == "HIGH")
    return (
        f"Across {report.frames_processed} frames in {report.patrol_id}, the drone detected {objects_str} "
        f"and raised {alert_count} alert(s) ({high_alerts} high-severity) requiring attention."
    )


def answer_question(question: str, report: PatrolReport, indexer: FrameIndexer) -> str:
    """Answer a user's follow-up question grounded in indexed patrol evidence."""
    q = question.strip().lower()
    if not q:
        return "Please enter a question about the patrol."

    include_all_patrols = any(
        w in q for w in ("history", "previous", "prior", "all patrols", "past patrols")
    )
    scope_patrol_id: Optional[str] = None if include_all_patrols else report.patrol_id

    facts = _retrieve_grounded_facts(q, question, report, indexer, scope_patrol_id)

    api_key = os.getenv("OPENAI_API_KEY")
    if api_key:
        llm_answer = _try_openai_answer(question, facts, api_key)
        if llm_answer:
            return f"**Evidence-backed facts:**\n{facts}\n\n**Generated explanation:**\n{llm_answer}"

    return facts


def _retrieve_grounded_facts(
    q: str,
    raw_question: str,
    report: PatrolReport,
    indexer: FrameIndexer,
    patrol_id: Optional[str],
) -> str:
    """Retrieve deterministic, evidence-backed answers from SQLite and report data."""
    # 1. Explicit time-range query (e.g. "What happened between 22:00 and 03:00?").
    times = re.findall(r"\b\d{2}:\d{2}\b", q)
    if len(times) >= 2 and is_valid_timestamp(times[0]) and is_valid_timestamp(times[1]):
        rows = indexer.query_by_time(times[0], times[1], patrol_id=patrol_id)
        if not rows:
            return f"No indexed frames were found between {times[0]} and {times[1]}."
        lines = [
            f"- [{r['patrol_id']}] Frame #{r['frame_id']} ({r['timestamp']} @ {r['zone']}): {r['description']}"
            for r in rows
        ]
        return f"Frames between {times[0]} and {times[1]}:\n" + "\n".join(lines)

    # 2. Drone battery level query.
    if "battery" in q:
        frames = indexer.search(patrol_id=patrol_id)
        if not frames:
            return "No telemetry frames are indexed for this patrol."
        levels = [f"Frame #{f['frame_id']} ({f['timestamp']}): {f['battery_pct']}%" for f in frames]
        min_bat = min(f["battery_pct"] for f in frames)
        max_bat = max(f["battery_pct"] for f in frames)
        return f"Drone battery ranged from {min_bat}% to {max_bat}%.\n" + "\n".join(f"- {l}" for l in levels)

    # 3. Zone-specific query (e.g. "What happened near the main gate?").
    matched_zone = next((z for z in _KNOWN_ZONES if z in q), None)
    if matched_zone and "alert" not in q:
        rows = indexer.search(zone=matched_zone, patrol_id=patrol_id)
        if not rows:
            return f"No indexed events were recorded near '{matched_zone}'."
        lines = [
            f"- [{r['patrol_id']}] Frame #{r['frame_id']} ({r['timestamp']}): {r['description']}"
            for r in rows
        ]
        return f"Indexed events near {matched_zone}:\n" + "\n".join(lines)

    # 4. Last-seen query (e.g. "When was the truck last seen?") — chronologically latest match.
    if "last seen" in q or "when was" in q:
        matches = indexer.search(keyword=raw_question, patrol_id=patrol_id)
        if not matches:
            return f"Could not find indexed sightings matching '{raw_question}'."
        matches.sort(key=lambda r: (r["timestamp"], r["patrol_id"], r["frame_id"]))
        last = matches[-1]
        return (
            f"Last seen in [{last['patrol_id']}] Frame #{last['frame_id']} at "
            f"{last['timestamp']} near {last['zone']}: \"{last['description']}\""
        )

    # 5. Alerts query — retrieve actual persisted alerts from SQLite (current or all patrols).
    if any(w in q for w in ("alert", "warning", "danger", "midnight")):
        night_only = "midnight" in q or "night" in q
        db_alerts = indexer.get_alerts(patrol_id=patrol_id, night_only=night_only)
        if not db_alerts:
            if night_only:
                return "No nighttime or midnight alerts were raised in the queried patrol scope."
            return "No security or safety alerts were raised in the queried patrol scope."
        lines = [
            f"- [{a['severity']}] [{a['patrol_id']}] Frame #{a['frame_id']} "
            f"({a['timestamp']} @ {a['zone']}): {a['message']} "
            f"[{a['verification_reason'] or ('Evidence Reference Verified' if a['verified'] else 'Unverified')}]"
            for a in db_alerts
        ]
        return "Alerts raised:\n" + "\n".join(lines)

    # 6. Behaviour intelligence query.
    if any(w in q for w in ("behaviour", "behavior", "suspicious", "unusual", "normal", "unknown")):
        if not report.behaviour_assessments:
            return "No entity behaviour assessments are available for this patrol."
        lines = [
            f"- **{b.label}** -> `{b.classification}` ({'; '.join(b.reasons)}; "
            f"risk={b.risk_score}, visits={b.visit_count}, sightings={b.sighting_count}, span={b.dwell_minutes}m)"
            for b in report.behaviour_assessments
        ]
        return "Behaviour classifications:\n" + "\n".join(lines)

    # 7. Historical / timeline query.
    if any(w in q for w in ("history", "timeline", "visited", "patrols")):
        history = indexer.get_entity_history(patrol_id=patrol_id)
        if not history:
            return "No entity records found in the SQLite index."
        lines = [
            f"- [{h['patrol_id']}] Frame #{h['frame_id']} ({h['timestamp']} @ {h['zone']}): {h['log_message']}"
            for h in history
        ]
        return "Indexed entity history:\n" + "\n".join(lines)

    # 8. Vehicle-specific or general object queries.
    if any(w in q for w in ("vehicle", "vehicles", "car", "truck")):
        vehicles = [d for d in report.detections if d.object_type == "vehicle"]
        if not vehicles:
            return "No vehicles were detected in this patrol."
        lines = [f"- Frame #{d.frame_id} ({d.timestamp} @ {d.zone}): {d.log_message}" for d in vehicles]
        return "Vehicles detected:\n" + "\n".join(lines)

    if any(w in q for w in ("object", "what did", "what was", "seen", "detected")):
        labels = _unique_labels(report)
        if not labels:
            return "No objects were detected in this patrol."
        details = "; ".join(f"Frame #{d.frame_id}: {d.log_message}" for d in report.detections)
        return f"Detected objects: {', '.join(labels)}.\n\nLogs: {details}"

    if any(w in q for w in ("repeat", "twice", "how many times", "more than once", "pattern")):
        if not report.context_notes:
            return "No repeated entity patterns were observed across frames."
        return "Cross-frame context:\n" + "\n".join(f"- {n}" for n in report.context_notes)

    if any(w in q for w in ("summary", "overview", "recap")):
        return report.summary

    # 9. Fallback: search SQLite index by keywords.
    matches = indexer.search(keyword=raw_question, patrol_id=patrol_id)
    if matches:
        lines = [
            f"- [{m['patrol_id']}] Frame #{m['frame_id']} ({m['timestamp']} @ {m['zone']}): {m['description']}"
            for m in matches
        ]
        return f"Found {len(matches)} matching frame(s) in the index:\n" + "\n".join(lines)

    return (
        f"Insufficient indexed evidence to answer '{raw_question}'. "
        f"Try asking about objects, vehicles, alerts, behaviour, battery, a zone, or a time range."
    )


def _is_night_timestamp(timestamp: str) -> bool:
    """Return True for HH:MM timestamps inside the skill-configured night hours."""
    if not is_valid_timestamp(timestamp):
        return False
    policy = load_skill_policy()
    hour = int(timestamp.split(":")[0])
    return hour >= policy["night_start_hour"] or hour < policy["night_end_hour"]


def _unique_labels(report: PatrolReport) -> List[str]:
    """Preserve insertion order while deduplicating detected object labels."""
    seen = set()
    result: List[str] = []
    for det in report.detections:
        if det.label not in seen:
            seen.add(det.label)
            result.append(det.label)
    return result


def _try_openai_answer(question: str, retrieved_facts: str, api_key: str) -> str:
    """Optionally summarize retrieved facts via OpenAI; never sends unretrieved data."""
    try:
        from openai import OpenAI  # type: ignore

        client = OpenAI(api_key=api_key)
        resp = client.chat.completions.create(
            model="gpt-4o-mini",
            messages=[
                {
                    "role": "system",
                    "content": (
                        "You are a concise Drone Security Analyst. Summarize ONLY the "
                        "retrieved patrol facts provided below without inventing any details."
                    ),
                },
                {
                    "role": "user",
                    "content": f"Retrieved facts:\n{retrieved_facts}\n\nQuestion: {question}",
                },
            ],
            temperature=0.1,
            max_tokens=180,
        )
        return resp.choices[0].message.content or ""
    except Exception:
        return ""