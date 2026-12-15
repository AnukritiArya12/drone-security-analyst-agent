"""Comprehensive unit and integration tests for the Drone Security Analyst Agent."""

import tempfile
import unittest
from pathlib import Path

from src.agent.behaviour import NODE_SKILL_MAP, load_skill_metadata, load_skill_policy
from src.agent.pipeline import DroneSecurityAgent
from src.core.models import SecurityAlert, Telemetry, VideoFrame
from src.core.simulator import get_scenarios


class TestDroneSecurityAgent(unittest.TestCase):
    def setUp(self) -> None:
        self.agent = DroneSecurityAgent()

    # --- Core Assignment & LangGraph Tests ---

    def test_truck_logged_correctly_and_no_alert_routing(self) -> None:
        """Verify vehicle logging and conditional skip of evidence_verification when 0 alerts."""
        frames = [
            VideoFrame(1, "Blue Ford F150 spotted near garage", Telemetry("12:00", "garage", 14.0, 85))
        ]
        report = self.agent.process_patrol(frames, scenario_name="Truck Test")
        self.assertEqual(len(report.detections), 1)
        self.assertEqual(report.detections[0].log_message, "Blue Ford F150 spotted at garage, 12:00.")
        self.assertNotIn("evidence_verification", report.execution_trace)

    def test_alert_raised_at_midnight_with_evidence(self) -> None:
        """Verify midnight loitering raises a HIGH alert with verified evidence reference."""
        frames = [
            VideoFrame(1, "Person loitering at main gate", Telemetry("00:01", "main gate", 10.0, 95))
        ]
        report = self.agent.process_patrol(frames, scenario_name="Midnight Test")
        self.assertEqual(len(report.alerts), 1)
        alert = report.alerts[0]
        self.assertEqual(alert.severity, "HIGH")
        self.assertTrue(alert.verified)
        self.assertIn("Evidence Reference Verified", alert.verification_reason)
        self.assertIn("evidence_verification", report.execution_trace)

    # --- Analyzer & Clause-Level Extraction Tests ---

    def test_multi_entity_clause_activity_and_identifier_isolation(self) -> None:
        """Verify each entity gets its own clause's activity and plate/ID without bleeding."""
        frames = [
            VideoFrame(
                1,
                "A blue Ford parked near the garage, while a person was climbing the fence",
                Telemetry("11:00", "garage", 12.0, 90),
            ),
            VideoFrame(
                2,
                "Red Toyota plate ABC-123 parked at driveway, while white van spotted at gate",
                Telemetry("11:15", "driveway", 12.0, 88),
            ),
            VideoFrame(3, "   ", Telemetry("11:20", "driveway", 12.0, 87)),
        ]
        report = self.agent.process_patrol(frames)
        f1 = {d.object_type: d for d in report.detections if d.frame_id == 1}
        self.assertEqual(f1["vehicle"].activity, "parked")
        self.assertEqual(f1["person"].activity, "climbing")

        f2_vehicles = [d for d in report.detections if d.frame_id == 2 and d.object_type == "vehicle"]
        self.assertEqual(len(f2_vehicles), 2)
        self.assertEqual(f2_vehicles[0].identifier, "ABC-123")
        self.assertIsNone(f2_vehicles[1].identifier)

        # Empty description produces 0 detections.
        self.assertEqual([d for d in report.detections if d.frame_id == 3], [])

    def test_authorization_is_entity_specific_and_ignores_unauthorized(self) -> None:
        """Verify 'unauthorized' is never treated as 'authorized' and auth doesn't bleed."""
        frames = [
            VideoFrame(
                1,
                "Authorized person walking in restricted warehouse, while unauthorized person loitering",
                Telemetry("23:10", "restricted warehouse", 12.0, 90),
            )
        ]
        report = self.agent.process_patrol(frames)
        persons = [d for d in report.detections if d.object_type == "person"]
        self.assertEqual(len(persons), 2)
        self.assertTrue(persons[0].authorized)
        self.assertFalse(persons[1].authorized)
        # Only the unauthorized person should trigger Restricted Zone Entry + Loitering.
        self.assertEqual(len(report.alerts), 2)

    # --- Behaviour Intelligence Tests ---

    def test_behaviour_classifications_and_false_positive_prevention(self) -> None:
        """Verify NORMAL, UNKNOWN, UNUSUAL, SUSPICIOUS and false-positive prevention."""
        frames = [
            VideoFrame(1, "White delivery van parked at front porch, driver dropped off package", Telemetry("09:30", "front porch", 10.0, 95)),
            VideoFrame(2, "Silver Honda Civic spotted at driveway", Telemetry("11:00", "driveway", 12.0, 92)),
            VideoFrame(3, "Green Subaru SUV spotted at driveway", Telemetry("23:15", "driveway", 12.0, 90)),
            VideoFrame(4, "Black Toyota Camry plate CAM-111 parked at garage", Telemetry("08:00", "garage", 12.0, 88)),
            VideoFrame(5, "Black Toyota Camry plate CAM-111 parked at garage", Telemetry("11:30", "garage", 12.0, 85)),
            VideoFrame(6, "Black sedan idling outside main gate", Telemetry("00:15", "main gate", 12.0, 80)),
        ]
        report = self.agent.process_patrol(frames)
        by_label = {b.label: b for b in report.behaviour_assessments}

        self.assertEqual(by_label["White Delivery Van"].classification, "NORMAL")
        self.assertEqual(by_label["Silver Honda Civic"].classification, "UNKNOWN")
        # First-time nighttime visitor without suspicious behaviour -> UNUSUAL, never SUSPICIOUS.
        self.assertEqual(by_label["Green Subaru Suv"].classification, "UNUSUAL")
        self.assertEqual(by_label["Black Toyota Camry (CAM-111)"].classification, "UNUSUAL")
        self.assertEqual(by_label["Black Toyota Camry (CAM-111)"].dwell_minutes, 210)
        self.assertEqual(by_label["Black Sedan"].classification, "SUSPICIOUS")
        self.assertTrue(any(a.rule_name == "Prolonged Vehicle Presence" for a in report.alerts))

    def test_continuous_presence_vs_separate_visits_and_midnight_rollover(self) -> None:
        """Verify consecutive frames within 30m are 1 visit, and 23:50->00:10 span is 20m."""
        frames = [
            VideoFrame(1, "Blue Ford F150 plate F150-9 spotted at driveway", Telemetry("23:50", "driveway", 12.0, 90)),
            VideoFrame(2, "Blue Ford F150 plate F150-9 parked at driveway", Telemetry("00:00", "driveway", 12.0, 89)),
            VideoFrame(3, "Blue Ford F150 plate F150-9 parked at driveway", Telemetry("00:10", "driveway", 12.0, 88)),
        ]
        report = self.agent.process_patrol(frames)
        b = report.behaviour_assessments[0]
        self.assertEqual(b.sighting_count, 3)
        self.assertEqual(b.visit_count, 1)
        self.assertEqual(b.dwell_minutes, 20)
        # Should NOT falsely trigger Repeated Vehicle Pattern or Prolonged Vehicle Presence.
        self.assertFalse(any(a.rule_name == "Repeated Vehicle Pattern" for a in report.alerts))
        self.assertFalse(any(a.rule_name == "Prolonged Vehicle Presence" for a in report.alerts))

    def test_generic_people_not_merged_and_similar_vehicles_not_confirmed(self) -> None:
        """Verify unnamed Person detections stay per-frame and unplated vehicles stay unconfirmed."""
        frames = [
            VideoFrame(1, "Person walking at driveway", Telemetry("10:00", "driveway", 12.0, 90)),
            VideoFrame(2, "Person walking at backyard", Telemetry("14:00", "backyard", 12.0, 85)),
            VideoFrame(3, "Blue Ford F150 spotted at garage", Telemetry("12:00", "garage", 12.0, 82)),
            VideoFrame(4, "Blue Ford F150 entered at main gate", Telemetry("15:30", "main gate", 12.0, 80)),
        ]
        report = self.agent.process_patrol(frames)
        person_assessments = [b for b in report.behaviour_assessments if b.object_type == "person"]
        self.assertEqual(len(person_assessments), 2)
        vehicle_assessment = next(b for b in report.behaviour_assessments if b.object_type == "vehicle")
        self.assertEqual(vehicle_assessment.identity_confidence, "unconfirmed")

    # --- Skill-Driven Risk Score Tests (skills/behaviour_intelligence.md is live policy) ---

    def test_risk_scores_match_documented_examples(self) -> None:
        """Verify the scores/classes documented in skills/behaviour_intelligence.md section 8."""
        def assess(frames):
            return DroneSecurityAgent().process_patrol(frames).behaviour_assessments[0]

        night_gate = assess([VideoFrame(1, "Person loitering at main gate", Telemetry("00:01", "main gate", 10.0, 95))])
        self.assertEqual((night_gate.classification, night_gate.risk_score), ("SUSPICIOUS", 5))

        night_visitor = assess([VideoFrame(1, "Green Subaru SUV spotted at driveway", Telemetry("23:15", "driveway", 12.0, 90))])
        self.assertEqual((night_visitor.classification, night_visitor.risk_score), ("UNUSUAL", 3))

        day_loiter = assess([VideoFrame(1, "Person loitering near the backyard shed", Telemetry("14:00", "backyard", 12.0, 80))])
        self.assertEqual((day_loiter.classification, day_loiter.risk_score), ("UNUSUAL", 2))

        day_camry = assess([
            VideoFrame(1, "Black Toyota Camry plate CAM-111 parked at garage", Telemetry("08:00", "garage", 12.0, 88)),
            VideoFrame(2, "Black Toyota Camry plate CAM-111 parked at garage", Telemetry("11:30", "garage", 12.0, 85)),
        ])
        self.assertEqual((day_camry.classification, day_camry.risk_score), ("UNUSUAL", 4))

        # Weak signals stack: night_arrival + prolonged_presence + repeated_visits -> SUSPICIOUS.
        night_camry = assess([
            VideoFrame(1, "Black Toyota Camry plate CAM-111 parked at garage", Telemetry("23:00", "garage", 12.0, 88)),
            VideoFrame(2, "Black Toyota Camry plate CAM-111 parked at garage", Telemetry("02:30", "garage", 12.0, 85)),
        ])
        self.assertEqual((night_camry.classification, night_camry.risk_score), ("SUSPICIOUS", 7))

        authorized = assess([VideoFrame(1, "Authorized person walking in restricted warehouse", Telemetry("14:00", "restricted warehouse", 12.0, 80))])
        self.assertEqual((authorized.classification, authorized.risk_score), ("NORMAL", 0))

    def test_editing_behaviour_skill_changes_classification_and_alerts(self) -> None:
        """Verify score cut-offs and zone vocabulary are really read from the skill file."""
        skill_path = Path(__file__).resolve().parent.parent / "skills" / "behaviour-intelligence" / "SKILL.md"
        original = skill_path.read_text(encoding="utf-8")
        camry_frames = [
            VideoFrame(1, "Black Toyota Camry plate CAM-111 parked at garage", Telemetry("08:00", "garage", 12.0, 88)),
            VideoFrame(2, "Black Toyota Camry plate CAM-111 parked at garage", Telemetry("11:30", "garage", 12.0, 85)),
        ]
        garage_loiter = [VideoFrame(1, "Person loitering near the car", Telemetry("14:00", "garage", 12.0, 80))]

        self.assertEqual(DroneSecurityAgent().process_patrol(camry_frames).behaviour_assessments[0].classification, "UNUSUAL")
        self.assertEqual(DroneSecurityAgent().process_patrol(garage_loiter).alerts[0].severity, "MEDIUM")
        try:
            edited = original.replace("`suspicious_min_score`: 5", "`suspicious_min_score`: 4")
            edited = edited.replace(
                "`loitering_sensitive_zones`: gate, restricted",
                "`loitering_sensitive_zones`: gate, restricted, garage",
            )
            skill_path.write_text(edited, encoding="utf-8")
            self.assertEqual(load_skill_policy()["suspicious_min_score"], 4)
            self.assertEqual(
                DroneSecurityAgent().process_patrol(camry_frames).behaviour_assessments[0].classification,
                "SUSPICIOUS",
            )
            rep = DroneSecurityAgent().process_patrol(garage_loiter)
            self.assertEqual(rep.alerts[0].severity, "HIGH")
            self.assertEqual(rep.behaviour_assessments[0].classification, "SUSPICIOUS")
        finally:
            skill_path.write_text(original, encoding="utf-8")


    def test_midnight_qa_follows_skill_night_hours(self) -> None:
        """Verify 'midnight' Q&A uses night_start_hour/night_end_hour from the skill file."""
        skill_path = Path(__file__).resolve().parent.parent / "skills" / "behaviour-intelligence" / "SKILL.md"
        original = skill_path.read_text(encoding="utf-8")
        agent = DroneSecurityAgent()
        agent.process_patrol([VideoFrame(1, "Person loitering at main gate", Telemetry("05:30", "main gate", 10.0, 95))])
        # 05:30 is outside the default night window (22-05), so the loitering alert is not a night alert.
        self.assertIn("No nighttime or midnight alerts", agent.ask("Were there any midnight alerts?"))
        try:
            skill_path.write_text(original.replace("`night_end_hour`: 5", "`night_end_hour`: 6"), encoding="utf-8")
            self.assertIn("05:30", agent.ask("Were there any midnight alerts?"))
        finally:
            skill_path.write_text(original, encoding="utf-8")

    # --- Persistent SQLite & Historical Patrol Tests ---

    def test_historical_patrol_preservation_and_established_visitor(self) -> None:
        """Verify multiple patrols are preserved and prior harmless visits make entity NORMAL."""
        f_day = [VideoFrame(1, "Red Toyota Camry plate TOY-77 spotted at driveway", Telemetry("10:00", "driveway", 12.0, 90))]
        self.agent.process_patrol(f_day, scenario_name="Day 1", patrol_id="patrol-day1")
        self.agent.process_patrol(f_day, scenario_name="Day 2", patrol_id="patrol-day2")
        report_day3 = self.agent.process_patrol(f_day, scenario_name="Day 3", patrol_id="patrol-day3")

        self.assertEqual(len(self.agent.indexer.list_patrols()), 3)
        self.assertEqual(report_day3.behaviour_assessments[0].classification, "NORMAL")
        self.assertEqual(len(self.agent.indexer.search(patrol_id="patrol-day1")), 1)
        self.assertEqual(len(self.agent.indexer.search(patrol_id=None)), 3)

    def test_sqlite_deduplication_overnight_and_invalid_time(self) -> None:
        """Verify duplicate indexing prevention, overnight queries, and invalid timestamps."""
        scenarios = get_scenarios()
        report = self.agent.process_patrol(scenarios["Full 24h Property Patrol (Recommended)"])
        first_frame = scenarios["Full 24h Property Patrol (Recommended)"][0]
        self.agent.indexer.index_frame(first_frame, [d for d in report.detections if d.frame_id == 1], [], patrol_id=report.patrol_id)

        self.assertEqual(len(self.agent.indexer.get_entity_history(patrol_id=report.patrol_id)), len(report.detections))
        self.assertEqual(len(self.agent.indexer.query_by_time("22:00", "03:00", patrol_id=report.patrol_id)), 3)
        self.assertEqual(self.agent.indexer.query_by_time("25:99", "26:00"), [])

    # --- Drone Safety & Skill Threshold Tests ---

    def test_drone_safety_states_and_skill_threshold_change(self) -> None:
        """Verify battery <= threshold while patrolling alerts, docked/returning skips, and skill edits apply."""
        self.assertEqual(
            len(self.agent.process_patrol([VideoFrame(1, "Clear", Telemetry("14:00", "driveway", 15.0, 20, "patrolling"))]).alerts),
            1,
        )
        self.assertEqual(
            len(self.agent.process_patrol([VideoFrame(1, "Clear", Telemetry("14:00", "driveway", 15.0, 15, "returning"))]).alerts),
            0,
        )
        self.assertEqual(
            len(self.agent.process_patrol([VideoFrame(1, "Clear", Telemetry("14:00", "driveway", 0.0, 10, "docked"))]).alerts),
            0,
        )

        # Temporarily change skills/drone_safety.md threshold from 20 -> 30 and verify rule adapts.
        skill_path = Path(__file__).resolve().parent.parent / "skills" / "drone-safety-rtd" / "SKILL.md"
        original = skill_path.read_text(encoding="utf-8")
        try:
            skill_path.write_text(original.replace("`low_battery_threshold_pct`: 20", "`low_battery_threshold_pct`: 30"), encoding="utf-8")
            self.assertEqual(load_skill_policy()["low_battery_threshold_pct"], 30)
            rep = self.agent.process_patrol([VideoFrame(1, "Clear", Telemetry("14:00", "driveway", 15.0, 25, "patrolling"))])
            self.assertTrue(any(a.rule_name == "Drone Low Battery Safety" for a in rep.alerts))
        finally:
            skill_path.write_text(original, encoding="utf-8")

    # --- Evidence Verification & Q&A Tests ---

    def test_evidence_verification_preserves_unverified_alerts(self) -> None:
        """Verify missing frame, timestamp mismatch, and wrong evidence preserve verified=False."""
        self.agent.process_patrol([
            VideoFrame(1, "Person loitering at main gate", Telemetry("00:01", "main gate", 10.0, 95))
        ], patrol_id="patrol-ev")
        alerts = [
            SecurityAlert(999, "00:01", "main gate", "HIGH", "R", "Ghost", "C", evidence="X", patrol_id="patrol-ev"),
            SecurityAlert(1, "01:00", "main gate", "HIGH", "R", "Bad time", "C", evidence="Person loitering at main gate", patrol_id="patrol-ev"),
            SecurityAlert(1, "00:01", "main gate", "HIGH", "R", "Bad desc", "C", evidence="Wrong text", patrol_id="patrol-ev"),
        ]
        res = self.agent._node_evidence_verification({"patrol_id": "patrol-ev", "alerts": alerts, "execution_trace": []})
        self.assertEqual(len(res["alerts"]), 3)
        self.assertTrue(all(not a.verified for a in res["alerts"]))

    def test_grounded_qa_time_zone_battery_and_insufficient_evidence(self) -> None:
        """Verify Q&A handles time range, zone, battery, last-seen, and missing evidence honestly."""
        scenarios = get_scenarios()
        self.agent.process_patrol(scenarios["Full 24h Property Patrol (Recommended)"])

        self.assertIn("22:45", self.agent.ask("What happened between 22:00 and 03:00?"))
        self.assertIn("Frame #1", self.agent.ask("What happened near the main gate?"))
        self.assertIn("18%", self.agent.ask("What was the drone battery level during the patrol?"))
        self.assertIn("15:30", self.agent.ask("When was the truck last seen?"))
        self.assertIn("Insufficient indexed evidence", self.agent.ask("Did a helicopter land?"))

    # --- Final Targeted Regression Tests ---

    def test_sqlite_upsert_preserves_history_and_legacy_migration(self) -> None:
        """Verify ON CONFLICT DO UPDATE avoids cascade deletes and legacy detections migrate."""
        import sqlite3
        from src.storage.indexer import FrameIndexer

        self.agent.process_patrol(
            [VideoFrame(1, "Blue Ford F150 spotted at garage", Telemetry("12:00", "garage", 12.0, 90))],
            scenario_name="Initial",
            patrol_id="patrol-keep",
        )
        # Re-registering same patrol_id must NOT cascade-delete its frames/detections.
        self.agent.indexer.register_patrol("patrol-keep", "Updated Name")
        self.assertEqual(len(self.agent.indexer.search(patrol_id="patrol-keep")), 1)
        self.assertEqual(len(self.agent.indexer.get_entity_history(patrol_id="patrol-keep")), 1)

        # Legacy DB without patrol_id should migrate both frames and detections safely.
        with tempfile.TemporaryDirectory() as tmpdir:
            legacy_db = str(Path(tmpdir) / "legacy.db")
            conn = sqlite3.connect(legacy_db)
            conn.execute(
                "CREATE TABLE frames (frame_id INTEGER PRIMARY KEY, timestamp TEXT, zone TEXT, altitude_m REAL, battery_pct INTEGER, description TEXT, objects_csv TEXT, alert_count INTEGER)"
            )
            conn.execute(
                "CREATE TABLE detections (id INTEGER PRIMARY KEY AUTOINCREMENT, frame_id INTEGER, timestamp TEXT, zone TEXT, object_type TEXT, label TEXT, activity TEXT, log_message TEXT)"
            )
            conn.execute(
                "INSERT INTO frames VALUES (1, '12:00', 'garage', 12.0, 90, 'Blue Ford F150', 'Blue Ford F150', 0)"
            )
            conn.execute(
                "INSERT INTO detections (frame_id, timestamp, zone, object_type, label, activity, log_message) VALUES (1, '12:00', 'garage', 'vehicle', 'Blue Ford F150', 'spotted', 'Blue Ford F150 spotted at garage, 12:00.')"
            )
            conn.commit()
            conn.close()

            migrated = FrameIndexer(db_path=legacy_db)
            self.assertEqual(len(migrated.search(patrol_id="legacy-patrol")), 1)
            self.assertEqual(len(migrated.get_entity_history(patrol_id="legacy-patrol")), 1)
            migrated.conn.close()

    def test_drone_battery_only_alerts_when_patrolling(self) -> None:
        """Verify idle/docked/returning states never trigger low-battery alerts."""
        for state in ("docked", "returning", "idle", "charging"):
            rep = self.agent.process_patrol(
                [VideoFrame(1, "Clear", Telemetry("14:00", "driveway", 0.0, 10, state))]
            )
            self.assertEqual(rep.alerts, [], f"Expected no alerts for state={state}")

    def test_chronological_sorting_for_out_of_order_observations(self) -> None:
        """Verify out-of-order timestamps are sorted chronologically before span/visit calc."""
        frames = [
            VideoFrame(1, "Red Toyota Camry plate TOY-1 spotted at garage", Telemetry("15:30", "garage", 12.0, 85)),
            VideoFrame(2, "Red Toyota Camry plate TOY-1 spotted at main gate", Telemetry("09:00", "main gate", 12.0, 90)),
        ]
        report = self.agent.process_patrol(frames)
        b = report.behaviour_assessments[0]
        self.assertEqual(b.visit_count, 2)
        self.assertEqual(b.dwell_minutes, 390)
        self.assertTrue(b.timeline[0].startswith("Frame 2 (main gate @ 09:00"))

    def test_historical_alerts_and_chronological_last_seen_qa(self) -> None:
        """Verify all-patrol alert queries hit SQLite and last-seen returns latest timestamp."""
        self.agent.process_patrol(
            [
                VideoFrame(1, "Person loitering at main gate", Telemetry("00:01", "main gate", 10.0, 95)),
                VideoFrame(2, "Blue Ford F150 truck spotted at main gate", Telemetry("09:00", "main gate", 12.0, 92)),
            ],
            patrol_id="patrol-old",
        )
        self.agent.process_patrol(
            [
                VideoFrame(1, "Blue Ford F150 truck spotted at garage", Telemetry("16:00", "garage", 12.0, 90)),
            ],
            patrol_id="patrol-new",
        )
        self.assertIn("No security or safety alerts", self.agent.ask("Were there any alerts?"))
        hist_alerts = self.agent.ask("Were there any alerts in previous patrols?")
        self.assertIn("patrol-old", hist_alerts)
        self.assertIn("00:01", hist_alerts)
        self.assertIn("16:00", self.agent.ask("When was the truck last seen in all patrols?"))

    def test_persistent_patrol_id_no_collision_and_input_validation(self) -> None:
        """Verify patrol IDs do not collide across restarts and invalid inputs raise ValueError."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_file = str(Path(tmpdir) / "persistent.db")
            agent1 = DroneSecurityAgent(db_path=db_file)
            r1 = agent1.process_patrol([VideoFrame(1, "Empty driveway", Telemetry("10:00", "driveway", 12.0, 90))])
            agent1.indexer.conn.close()

            agent2 = DroneSecurityAgent(db_path=db_file)
            r2 = agent2.process_patrol([VideoFrame(1, "Empty driveway", Telemetry("11:00", "driveway", 12.0, 88))])
            self.assertEqual(r1.patrol_id, "patrol-1")
            self.assertEqual(r2.patrol_id, "patrol-2")
            self.assertEqual(len(agent2.indexer.list_patrols()), 2)

            with self.assertRaises(ValueError):
                agent2.process_patrol([
                    VideoFrame(1, "Frame A", Telemetry("10:00", "garage", 12.0, 90)),
                    VideoFrame(1, "Frame B", Telemetry("10:05", "garage", 12.0, 89)),
                ])
            with self.assertRaises(ValueError):
                agent2.process_patrol([VideoFrame(1, "Bad time", Telemetry("25:99", "garage", 12.0, 90))])
            agent2.indexer.conn.close()

    def test_all_langgraph_nodes_mapped_to_loaded_skills(self) -> None:
        """Verify every LangGraph node maps to an existing skill with YAML metadata."""
        meta = load_skill_metadata()
        self.assertGreaterEqual(len(meta), 6)
        for node, skill_names in NODE_SKILL_MAP.items():
            for skill_name in skill_names:
                self.assertIn(skill_name, meta, f"Missing skill '{skill_name}' for node '{node}'")
                self.assertTrue(meta[skill_name]["description"])


if __name__ == "__main__":
    unittest.main()