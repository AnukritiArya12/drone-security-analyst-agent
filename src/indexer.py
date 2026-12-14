"""Persistent patrol-aware frame-by-frame SQLite indexer.

Stores patrols, frames, and detections with foreign-key enforcement and indexes
so historical patrols are preserved across runs and can be queried by patrol,
object/keyword, zone, alert status, or time range (including overnight wraps).
"""

import re
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.models import Detection, SecurityAlert, VideoFrame

_TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


def is_valid_timestamp(timestamp: str) -> bool:
    """Return True if timestamp matches strict 24-hour 'HH:MM' format."""
    return bool(_TIME_RE.match(timestamp.strip()))


class FrameIndexer:
    """SQLite-backed patrol-aware frame-by-frame index."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self._init_schema()

    def _init_schema(self) -> None:
        """Create or safely migrate tables and indexes."""
        with self.conn:
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS patrols (
                    patrol_id TEXT PRIMARY KEY,
                    scenario_name TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            self._migrate_legacy_frames_if_needed()
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS frames (
                    patrol_id TEXT NOT NULL DEFAULT 'patrol-1',
                    frame_id INTEGER NOT NULL,
                    timestamp TEXT NOT NULL,
                    zone TEXT NOT NULL,
                    altitude_m REAL NOT NULL,
                    battery_pct INTEGER NOT NULL,
                    description TEXT NOT NULL,
                    objects_csv TEXT NOT NULL,
                    alert_count INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (patrol_id, frame_id),
                    FOREIGN KEY (patrol_id) REFERENCES patrols(patrol_id) ON DELETE CASCADE
                )
                """
            )
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS detections (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    patrol_id TEXT NOT NULL DEFAULT 'patrol-1',
                    frame_id INTEGER NOT NULL,
                    timestamp TEXT NOT NULL,
                    zone TEXT NOT NULL,
                    object_type TEXT NOT NULL,
                    label TEXT NOT NULL,
                    identifier TEXT,
                    authorized INTEGER NOT NULL DEFAULT 0,
                    activity TEXT NOT NULL,
                    log_message TEXT NOT NULL,
                    FOREIGN KEY (patrol_id, frame_id)
                        REFERENCES frames(patrol_id, frame_id) ON DELETE CASCADE
                )
                """
            )
            self.conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_frames_patrol_time ON frames(patrol_id, timestamp)"
            )
            self.conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_frames_zone ON frames(zone)"
            )
            self.conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_detections_patrol_frame ON detections(patrol_id, frame_id)"
            )
            self.conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_detections_label ON detections(label)"
            )

    def _migrate_legacy_frames_if_needed(self) -> None:
        """Safely migrate an older single-patrol schema without losing existing rows."""
        existing = self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='frames'"
        ).fetchone()
        if not existing:
            return
        cols = {
            row["name"]
            for row in self.conn.execute("PRAGMA table_info(frames)").fetchall()
        }
        if "patrol_id" in cols:
            return

        now = datetime.now(timezone.utc).isoformat()
        self.conn.execute(
            "INSERT OR IGNORE INTO patrols (patrol_id, scenario_name, created_at) VALUES (?, ?, ?)",
            ("legacy-patrol", "Legacy Patrol", now),
        )
        self.conn.execute("ALTER TABLE frames RENAME TO frames_legacy")
        self.conn.execute(
            """
            CREATE TABLE frames (
                patrol_id TEXT NOT NULL DEFAULT 'patrol-1',
                frame_id INTEGER NOT NULL,
                timestamp TEXT NOT NULL,
                zone TEXT NOT NULL,
                altitude_m REAL NOT NULL,
                battery_pct INTEGER NOT NULL,
                description TEXT NOT NULL,
                objects_csv TEXT NOT NULL,
                alert_count INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (patrol_id, frame_id),
                FOREIGN KEY (patrol_id) REFERENCES patrols(patrol_id) ON DELETE CASCADE
            )
            """
        )
        self.conn.execute(
            """
            INSERT INTO frames (patrol_id, frame_id, timestamp, zone, altitude_m, battery_pct, description, objects_csv, alert_count)
            SELECT 'legacy-patrol', frame_id, timestamp, zone, altitude_m, battery_pct, description, objects_csv, alert_count
            FROM frames_legacy
            """
        )
        self.conn.execute("DROP TABLE frames_legacy")
        det_exists = self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='detections'"
        ).fetchone()
        if det_exists:
            self.conn.execute("DROP TABLE detections")

    def register_patrol(self, patrol_id: str, scenario_name: str) -> None:
        """Register or update a patrol session record."""
        now = datetime.now(timezone.utc).isoformat()
        with self.conn:
            self.conn.execute(
                """
                INSERT OR REPLACE INTO patrols (patrol_id, scenario_name, created_at)
                VALUES (?, ?, ?)
                """,
                (patrol_id, scenario_name, now),
            )

    def list_patrols(self) -> List[Dict[str, Any]]:
        """Return all recorded patrols ordered chronologically."""
        rows = self.conn.execute(
            "SELECT * FROM patrols ORDER BY created_at ASC, patrol_id ASC"
        ).fetchall()
        return [dict(r) for r in rows]

    def clear(self) -> None:
        """Reset all indexed records (used only when explicitly resetting the DB)."""
        with self.conn:
            self.conn.execute("DELETE FROM detections")
            self.conn.execute("DELETE FROM frames")
            self.conn.execute("DELETE FROM patrols")

    def index_frame(
        self,
        frame: VideoFrame,
        detections: List[Detection],
        alerts: List[SecurityAlert],
        patrol_id: str = "patrol-1",
    ) -> None:
        """Insert or update a frame and its detections within patrol_id without duplicates."""
        objects_csv = ", ".join(d.label for d in detections) if detections else "None"
        with self.conn:
            self.conn.execute(
                """
                INSERT OR IGNORE INTO patrols (patrol_id, scenario_name, created_at)
                VALUES (?, ?, ?)
                """,
                (patrol_id, "Patrol", datetime.now(timezone.utc).isoformat()),
            )
            self.conn.execute(
                """
                INSERT OR REPLACE INTO frames
                (patrol_id, frame_id, timestamp, zone, altitude_m, battery_pct, description, objects_csv, alert_count)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    patrol_id,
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
            # Prevent duplicate detection rows when re-indexing an existing (patrol_id, frame_id).
            self.conn.execute(
                "DELETE FROM detections WHERE patrol_id = ? AND frame_id = ?",
                (patrol_id, frame.frame_id),
            )
            for det in detections:
                self.conn.execute(
                    """
                    INSERT INTO detections
                    (patrol_id, frame_id, timestamp, zone, object_type, label, identifier, authorized, activity, log_message)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        patrol_id,
                        det.frame_id,
                        det.timestamp,
                        det.zone,
                        det.object_type,
                        det.label,
                        det.identifier,
                        1 if det.authorized else 0,
                        det.activity,
                        det.log_message,
                    ),
                )

    def get_frame_by_id(
        self,
        frame_id: int,
        patrol_id: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Return an indexed frame by frame_id (scoped to patrol_id when provided)."""
        if patrol_id:
            row = self.conn.execute(
                "SELECT * FROM frames WHERE patrol_id = ? AND frame_id = ?",
                (patrol_id, frame_id),
            ).fetchone()
        else:
            row = self.conn.execute(
                "SELECT * FROM frames WHERE frame_id = ? ORDER BY rowid DESC LIMIT 1",
                (frame_id,),
            ).fetchone()
        return dict(row) if row else None

    def query_by_object(
        self,
        keyword: str,
        patrol_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Return frames matching an object/keyword."""
        return self.search(keyword=keyword, patrol_id=patrol_id)

    def query_by_time(
        self,
        start_time: str,
        end_time: str,
        patrol_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Return frames whose HH:MM timestamp falls within [start_time, end_time]."""
        if not (is_valid_timestamp(start_time) and is_valid_timestamp(end_time)):
            return []
        return self.search(start_time=start_time, end_time=end_time, patrol_id=patrol_id)

    def search(
        self,
        keyword: Optional[str] = None,
        zone: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        alerts_only: bool = False,
        patrol_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Flexible combined search across the frame index (patrol-scoped or all patrols)."""
        if start_time and not is_valid_timestamp(start_time):
            return []
        if end_time and not is_valid_timestamp(end_time):
            return []

        clauses: List[str] = []
        params: List[Any] = []

        if patrol_id:
            clauses.append("patrol_id = ?")
            params.append(patrol_id)

        if keyword and keyword.strip():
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
        sql = f"SELECT * FROM frames {where_sql} ORDER BY patrol_id ASC, timestamp ASC, frame_id ASC"
        rows = self.conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def get_entity_history(
        self,
        keyword: Optional[str] = None,
        patrol_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Return detection history from SQLite, optionally filtered by keyword or patrol."""
        clauses: List[str] = []
        params: List[Any] = []
        if patrol_id:
            clauses.append("patrol_id = ?")
            params.append(patrol_id)
        if keyword and keyword.strip():
            pat = f"%{keyword.strip()}%"
            clauses.append("(LOWER(label) LIKE LOWER(?) OR LOWER(log_message) LIKE LOWER(?))")
            params.extend([pat, pat])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM detections {where_sql} ORDER BY patrol_id ASC, timestamp ASC, frame_id ASC"
        rows = self.conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def get_historical_confirmed_counts(self, exclude_patrol_id: Optional[str] = None) -> Dict[str, int]:
        """Count distinct prior patrols where each confirmed identifier appeared."""
        if exclude_patrol_id:
            rows = self.conn.execute(
                """
                SELECT LOWER(label) || '|' || LOWER(identifier) AS entity_key,
                       COUNT(DISTINCT patrol_id) AS patrol_cnt
                FROM detections
                WHERE identifier IS NOT NULL AND identifier != '' AND patrol_id != ?
                GROUP BY entity_key
                """,
                (exclude_patrol_id,),
            ).fetchall()
        else:
            rows = self.conn.execute(
                """
                SELECT LOWER(label) || '|' || LOWER(identifier) AS entity_key,
                       COUNT(DISTINCT patrol_id) AS patrol_cnt
                FROM detections
                WHERE identifier IS NOT NULL AND identifier != ''
                GROUP BY entity_key
                """
            ).fetchall()
        return {row["entity_key"]: int(row["patrol_cnt"]) for row in rows}

    def get_all_frames(self, patrol_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Return indexed frames ordered by patrol and timestamp."""
        return self.search(patrol_id=patrol_id)


_STOPWORDS = {
    "show", "all", "events", "event", "frames", "frame", "find", "me",
    "get", "list", "the", "a", "an", "with", "for", "at", "in", "by",
    "on", "to", "of", "is", "was", "were", "any", "there", "what", "did",
    "when", "last", "seen", "happened", "near",
}


def _extract_search_terms(raw_query: str) -> List[str]:
    """Turn 'show all truck events' into ['truck'] while keeping direct keywords intact."""
    words = [w.strip(".,?!\"'") for w in raw_query.lower().split()]
    meaningful = [w for w in words if w and w not in _STOPWORDS]
    return meaningful if meaningful else [raw_query.strip()]
