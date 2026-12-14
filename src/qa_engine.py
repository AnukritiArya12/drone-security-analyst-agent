"""Summary and follow-up Q&A engine.

Generates a concise one-sentence patrol summary and answers follow-up
questions (e.g. "What objects were in the video?", "Were there any alerts?")
using the indexed frames, detections, alerts, and cross-frame context.

Works 100% deterministically offline, and optionally enhances answers with
an LLM if an OPENAI_API_KEY is set in the environment.
"""

import os
from typing import List

from src.indexer import FrameIndexer
from src.models import PatrolReport


def generate_one_sentence_summary(report: PatrolReport) -> str:
    """Create a clear one-sentence summary of the entire patrol."""
    if report.frames_processed == 0:
        return "No frames were processed during this patrol."

    unique_objects = _unique_labels(report)
    objects_str = ", ".join(unique_objects) if unique_objects else "no notable objects"
    alert_count = len(report.alerts)

    if alert_count == 0:
        return (
            f"The drone processed {report.frames_processed} frames, "
            f"logging {objects_str} with zero security alerts."
        )

    high_alerts = sum(1 for a in report.alerts if a.severity == "HIGH")
    return (
        f"Across {report.frames_processed} frames, the drone detected {objects_str} "
        f"and raised {alert_count} alert(s) ({high_alerts} high-severity) requiring attention."
    )


def answer_question(question: str, report: PatrolReport, indexer: FrameIndexer) -> str:
    """Answer a user's follow-up question about the patrol."""
    q = question.strip().lower()
    if not q:
        return "Please enter a question about the patrol."

    # Optional LLM path if the user provides an OpenAI API key.
    api_key = os.getenv("OPENAI_API_KEY")
    if api_key:
        llm_answer = _try_openai_answer(question, report, api_key)
        if llm_answer:
            return llm_answer

    # Deterministic structured Q&A (always works, zero API key needed).
    if any(word in q for word in ("object", "what did", "what was", "seen", "detected")):
        labels = _unique_labels(report)
        if not labels:
            return "No objects were detected in this patrol."
        details = "; ".join(d.log_message for d in report.detections)
        return f"Detected objects: {', '.join(labels)}.\n\nLogs: {details}"

    if any(word in q for word in ("alert", "warning", "danger", "midnight", "security")):
        if not report.alerts:
            return "No security or safety alerts were raised during this patrol."

        relevant = report.alerts
        if "midnight" in q or "night" in q:
            relevant = [a for a in report.alerts if _is_night_timestamp(a.timestamp)]
            if not relevant:
                return "No nighttime or midnight alerts were raised during this patrol."

        lines = [
            f"- [{a.severity}] Frame #{a.frame_id} ({a.timestamp}): {a.message} (Action: {a.recommendation})"
            for a in relevant
        ]
        return "Alerts raised:\n" + "\n".join(lines)

    if any(word in q for word in ("summary", "overview", "recap")):
        return report.summary

    if any(word in q for word in ("behaviour", "behavior", "suspicious", "unusual", "normal", "unknown")):
        if not report.behaviour_assessments:
            return "No entity behaviour assessments are available for this patrol."
        lines = [
            f"- **{b.label}** -> `{b.classification}` ({'; '.join(b.reasons)}; visits={b.visit_count}, dwell={b.dwell_minutes}m)"
            for b in report.behaviour_assessments
        ]
        return "Behaviour classifications:\n" + "\n".join(lines)

    if any(word in q for word in ("history", "timeline", "visited")):
        history = indexer.get_entity_history()
        if not history:
            return "No historical entity records found in the SQLite index."
        lines = [
            f"- Frame #{h['frame_id']} ({h['timestamp']} @ {h['zone']}): {h['log_message']}"
            for h in history
        ]
        return "Indexed entity history:\n" + "\n".join(lines)

    if any(word in q for word in ("repeat", "twice", "how many times", "pattern", "context", "more than once")):
        if not report.context_notes:
            return "No repeated object patterns were observed across frames."
        return "Cross-frame context:\n" + "\n".join(f"- {n}" for n in report.context_notes)

    # Fallback: search the frame-by-frame SQLite index for keywords from the question.
    matches = indexer.search(keyword=question)
    if matches:
        lines = [
            f"- Frame {m['frame_id']} ({m['timestamp']} @ {m['zone']}): {m['description']}"
            for m in matches
        ]
        return f"Found {len(matches)} matching frame(s) in the index:\n" + "\n".join(lines)

    return (
        f"I couldn't find a direct match for '{question}'. "
        f"Try asking about objects, alerts, repeated sightings, or a specific item like 'truck'."
    )


def _is_night_timestamp(timestamp: str) -> bool:
    """Return True for HH:MM timestamps between 22:00 and 04:59."""
    try:
        hour = int(timestamp.split(":")[0])
        return hour >= 22 or hour < 5
    except (ValueError, IndexError):
        return False


def _unique_labels(report: PatrolReport) -> List[str]:
    """Preserve insertion order while deduplicating detected object labels."""
    seen = set()
    result: List[str] = []
    for det in report.detections:
        if det.label not in seen:
            seen.add(det.label)
            result.append(det.label)
    return result


def _try_openai_answer(question: str, report: PatrolReport, api_key: str) -> str:
    """Optionally call OpenAI if installed and configured; return '' on failure."""
    try:
        from openai import OpenAI  # type: ignore

        context_lines = [
            f"Summary: {report.summary}",
            "Logs: " + " | ".join(d.log_message for d in report.detections),
            "Alerts: " + " | ".join(f"[{a.severity}] {a.message}" for a in report.alerts),
            "Context: " + " | ".join(report.context_notes),
        ]
        client = OpenAI(api_key=api_key)
        resp = client.chat.completions.create(
            model="gpt-4o-mini",
            messages=[
                {
                    "role": "system",
                    "content": "You are a concise Drone Security Analyst. Answer using only the patrol data provided.",
                },
                {
                    "role": "user",
                    "content": "\n".join(context_lines) + f"\n\nQuestion: {question}",
                },
            ],
            temperature=0.2,
            max_tokens=200,
        )
        return resp.choices[0].message.content or ""
    except Exception:
        return ""
