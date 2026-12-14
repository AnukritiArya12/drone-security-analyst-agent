"""Comprehensive unit and integration tests for the Drone Security Analyst Agent."""

import tempfile
import unittest
from pathlib import Path

from src.behaviour import load_skill_policy
from src.models import SecurityAlert, Telemetry, VideoFrame
from src.pipeline import DroneSecurityAgent
from src.simulator import get_scenarios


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
        skill_path = Path(__file__).resolve().parent.parent / "skills" / "drone_safety.md"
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


if __name__ == "__main__":
    unittest.main()
