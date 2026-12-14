"""Frame-by-frame SQLite indexer.

Stores every processed video frame and its detections in a lightweight SQLite
database so frames can be queried by object/keyword, time range, or zone.
"""

import re
import sqlite3
from typing import Any, Dict, List, Optional

from src.models import Detection, SecurityAlert, VideoFrame

_TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


def is_valid_timestamp(timestamp: str) -> bool:
    """Return True if timestamp matches 24-hour 'HH:MM' format."""
    return bool(_TIME_RE.match(timestamp.strip()))


class FrameIndexer:
    """SQLite-backed frame-by-frame index for fast security queries."""

    def __init__(self, db_path: str = ":memory:") -> None:
        # check_same_thread=False allows Streamlit reruns to query safely.
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._create_tables()

    def _create_tables(self) -> None:
        """Initialize the frames and detections tables."""
        with self.conn:
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS frames (
                    frame_id INTEGER PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    zone TEXT NOT NULL,
                    altitude_m REAL NOT NULL,
                    battery_pct INTEGER NOT NULL,
                    description TEXT NOT NULL,
                    objects_csv TEXT NOT NULL,
                    alert_count INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS detections (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    frame_id INTEGER NOT NULL,
                    timestamp TEXT NOT NULL,
                    zone TEXT NOT NULL,
                    object_type TEXT NOT NULL,
                    label TEXT NOT NULL,
                    activity TEXT NOT NULL,
                    log_message TEXT NOT NULL,
                    FOREIGN KEY (frame_id) REFERENCES frames(frame_id)
                )
                """
            )

    def clear(self) -> None:
        """Reset all indexed records before a new patrol run."""
        with self.conn:
            self.conn.execute("DELETE FROM detections")
            self.conn.execute("DELETE FROM frames")

    def index_frame(
        self,
        frame: VideoFrame,
        detections: List[Detection],
        alerts: List[SecurityAlert],
    ) -> None:
        """Insert or update a single frame and its detections without duplicates."""
        objects_csv = ", ".join(d.label for d in detections) if detections else "None"
        with self.conn:
            self.conn.execute(
                """
                INSERT OR REPLACE INTO frames
                (frame_id, timestamp, zone, altitude_m, battery_pct, description, objects_csv, alert_count)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    frame.frame_id,
                    frame.telemetry.timestamp,
                    frame.telemetry.zone,
                    frame.telemetry.altitude_m,
                    frame.telemetry.battery_pct,
                    frame.description,
                    objects_csv,
                    len(alerts),
                ),
            )
            # Prevent duplicate detection rows when re-indexing an existing frame_id.
            self.conn.execute("DELETE FROM detections WHERE frame_id = ?", (frame.frame_id,))
            for det in detections:
                self.conn.execute(
                    """
                    INSERT INTO detections
                    (frame_id, timestamp, zone, object_type, label, activity, log_message)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        det.frame_id,
                        det.timestamp,
                        det.zone,
                        det.object_type,
                        det.label,
                        det.activity,
                        det.log_message,
                    ),
                )

    def query_by_object(self, keyword: str) -> List[Dict[str, Any]]:
        """Return frames matching an object/keyword (e.g. 'truck', 'Ford F150', 'person')."""
        pattern = f"%{keyword.strip()}%"
        rows = self.conn.execute(
            """
            SELECT * FROM frames
            WHERE LOWER(description) LIKE LOWER(?)
               OR LOWER(objects_csv) LIKE LOWER(?)
            ORDER BY timestamp ASC, frame_id ASC
            """,
            (pattern, pattern),
        ).fetchall()
        return [dict(r) for r in rows]

    def query_by_time(self, start_time: str, end_time: str) -> List[Dict[str, Any]]:
        """Return frames whose HH:MM timestamp falls within [start_time, end_time]."""
        if not (is_valid_timestamp(start_time) and is_valid_timestamp(end_time)):
            return []
        if start_time <= end_time:
            sql = """
                SELECT * FROM frames
                WHERE timestamp >= ? AND timestamp <= ?
                ORDER BY timestamp ASC, frame_id ASC
            """
        else:
            # Handle overnight ranges like 22:00 -> 03:00.
            sql = """
                SELECT * FROM frames
                WHERE timestamp >= ? OR timestamp <= ?
                ORDER BY timestamp ASC, frame_id ASC
            """
        rows = self.conn.execute(sql, (start_time, end_time)).fetchall()
        return [dict(r) for r in rows]

    def get_frame_by_id(self, frame_id: int) -> Optional[Dict[str, Any]]:
        """Return a single indexed frame by its frame_id, or None."""
        row = self.conn.execute(
            "SELECT * FROM frames WHERE frame_id = ?",
            (frame_id,),
        ).fetchone()
        return dict(row) if row else None

    def search(
        self,
        keyword: Optional[str] = None,
        zone: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        alerts_only: bool = False,
    ) -> List[Dict[str, Any]]:
        """Flexible combined search across the frame index."""
        clauses: List[str] = []
        params: List[Any] = []

        if keyword and keyword.strip():
            # Support natural queries like "show all truck events" -> extract meaningful terms.
            terms = _extract_search_terms(keyword)
            if terms:
                term_clauses = []
                for term in terms:
                    pat = f"%{term}%"
                    term_clauses.append(
                        "(LOWER(description) LIKE LOWER(?) OR LOWER(objects_csv) LIKE LOWER(?))"
                    )
                    params.extend([pat, pat])
                clauses.append("(" + " AND ".join(term_clauses) + ")")

        if zone and zone != "All Zones":
            clauses.append("LOWER(zone) = LOWER(?)")
            params.append(zone)

        if start_time and end_time and start_time > end_time:
            clauses.append("(timestamp >= ? OR timestamp <= ?)")
            params.extend([start_time, end_time])
        else:
            if start_time:
                clauses.append("timestamp >= ?")
                params.append(start_time)
            if end_time:
                clauses.append("timestamp <= ?")
                params.append(end_time)

        if alerts_only:
            clauses.append("alert_count > 0")

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM frames {where_sql} ORDER BY timestamp ASC, frame_id ASC"
        rows = self.conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def get_entity_history(self, keyword: Optional[str] = None) -> List[Dict[str, Any]]:
        """Return historical detection records from SQLite, optionally filtered by entity label."""
        if keyword and keyword.strip():
            pat = f"%{keyword.strip()}%"
            rows = self.conn.execute(
                """
                SELECT * FROM detections
                WHERE LOWER(label) LIKE LOWER(?) OR LOWER(log_message) LIKE LOWER(?)
                ORDER BY timestamp ASC, frame_id ASC
                """,
                (pat, pat),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM detections ORDER BY timestamp ASC, frame_id ASC"
            ).fetchall()
        return [dict(r) for r in rows]

    def get_all_frames(self) -> List[Dict[str, Any]]:
        """Return every indexed frame ordered by timestamp."""
        return self.search()


_STOPWORDS = {
    "show", "all", "events", "event", "frames", "frame", "find", "me",
    "get", "list", "the", "a", "an", "with", "for", "at", "in", "by",
    "on", "to", "of", "is", "was", "were", "any", "there", "what", "did",
}


def _extract_search_terms(raw_query: str) -> List[str]:
    """Turn 'show all truck events' into ['truck'] while keeping direct keywords intact."""
    words = [w.strip(".,?!\"'") for w in raw_query.lower().split()]
    meaningful = [w for w in words if w and w not in _STOPWORDS]
    return meaningful if meaningful else [raw_query.strip()]
