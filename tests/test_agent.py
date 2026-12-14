"""Unit and integration tests for the LangGraph Drone Security Analyst Agent."""

import unittest

from src.models import Telemetry, VideoFrame
from src.pipeline import DroneSecurityAgent
from src.simulator import get_scenarios


class TestDroneSecurityAgent(unittest.TestCase):
    def setUp(self) -> None:
        self.agent = DroneSecurityAgent()

    def test_truck_logged_correctly(self) -> None:
        """Verify that a vehicle sighting produces the expected structured log."""
        frames = [
            VideoFrame(
                frame_id=1,
                description="Blue Ford F150 spotted near garage",
                telemetry=Telemetry("12:00", "garage", 14.0, 85),
            )
        ]
        report = self.agent.process_patrol(frames, scenario_name="Truck Test")
        self.assertEqual(len(report.detections), 1)
        self.assertEqual(
            report.detections[0].log_message,
            "Blue Ford F150 spotted at garage, 12:00.",
        )
        # No alerts -> conditional routing should skip evidence_verification.
        self.assertNotIn("evidence_verification", report.execution_trace)

    def test_alert_raised_at_midnight_with_evidence(self) -> None:
        """Verify midnight loitering raises a verified HIGH alert with evidence."""
        frames = [
            VideoFrame(
                frame_id=1,
                description="Person loitering at main gate",
                telemetry=Telemetry("00:01", "main gate", 10.0, 95),
            )
        ]
        report = self.agent.process_patrol(frames, scenario_name="Midnight Test")
        self.assertEqual(len(report.alerts), 1)
        alert = report.alerts[0]
        self.assertEqual(alert.severity, "HIGH")
        self.assertEqual(alert.frame_id, 1)
        self.assertTrue(alert.verified)
        self.assertIn("Frame #1", alert.evidence)
        self.assertEqual(alert.message, "Person loitering at main gate, 00:01.")
        self.assertIn("evidence_verification", report.execution_trace)

    def test_repeated_vehicle_distinguishes_confirmed_vs_unconfirmed(self) -> None:
        """Avoid falsely claiming two similar vehicles without plates are the exact same vehicle."""
        unconfirmed_frames = [
            VideoFrame(1, "Blue Ford F150 truck spotted at garage", Telemetry("09:00", "garage", 12.0, 90)),
            VideoFrame(2, "Blue Ford F150 truck entered at main gate", Telemetry("15:30", "main gate", 12.0, 80)),
        ]
        report = self.agent.process_patrol(unconfirmed_frames)
        self.assertTrue(any("unconfirmed without plate/ID" in n for n in report.context_notes))
        self.assertTrue(any("Possible repeat vehicle" in a.message for a in report.alerts))

        # Two different plates should NOT be merged as the same vehicle.
        distinct_plates = [
            VideoFrame(1, "Blue Ford F150 plate ABC-123 spotted at garage", Telemetry("09:00", "garage", 12.0, 90)),
            VideoFrame(2, "Blue Ford F150 plate XYZ-999 spotted at main gate", Telemetry("15:30", "main gate", 12.0, 80)),
        ]
        report_distinct = self.agent.process_patrol(distinct_plates)
        self.assertEqual(report_distinct.context_notes, [])

        # Same plate twice SHOULD be a confirmed repeat, and produce only 1 consolidated alert.
        same_plate = [
            VideoFrame(1, "Blue Ford F150 plate ABC-123 spotted at garage", Telemetry("09:00", "garage", 12.0, 90)),
            VideoFrame(2, "Blue Ford F150 plate ABC-123 entered at main gate", Telemetry("15:30", "main gate", 12.0, 80)),
            VideoFrame(3, "Blue Ford F150 plate ABC-123 parked at garage", Telemetry("18:00", "garage", 10.0, 75)),
        ]
        report_confirmed = self.agent.process_patrol(same_plate)
        self.assertTrue(any("Confirmed repeat sighting" in n for n in report_confirmed.context_notes))
        repeat_alerts = [a for a in report_confirmed.alerts if a.rule_name == "Repeated Vehicle Pattern"]
        self.assertEqual(len(repeat_alerts), 1)
        self.assertIn("confirmed 3 times", repeat_alerts[0].message)

    def test_vehicle_extraction_preserves_make_model_color(self) -> None:
        """Verify vehicle regex preserves color, make, and model/type."""
        frames = [
            VideoFrame(1, "Red Toyota sedan parked in driveway", Telemetry("10:00", "driveway", 12.0, 90)),
            VideoFrame(2, "Blue Ford F150 truck spotted at garage", Telemetry("12:00", "garage", 12.0, 85)),
            VideoFrame(3, "White delivery van parked at front porch", Telemetry("14:00", "front porch", 10.0, 80)),
        ]
        report = self.agent.process_patrol(frames)
        labels = [d.label for d in report.detections]
        self.assertEqual(labels, ["Red Toyota Sedan", "Blue Ford F150", "White Delivery Van"])

    def test_evidence_verification_preserves_unverified_alerts(self) -> None:
        """Verify missing frame, timestamp mismatch, and wrong evidence preserve verified=False."""
        from src.models import SecurityAlert

        self.agent.process_patrol([
            VideoFrame(1, "Person loitering at main gate", Telemetry("00:01", "main gate", 10.0, 95))
        ])
        missing_frame_alert = SecurityAlert(
            frame_id=999,
            timestamp="00:01",
            zone="main gate",
            severity="HIGH",
            rule_name="Test Rule",
            message="Ghost alert",
            recommendation="Check",
            evidence="Nonexistent frame",
        )
        timestamp_mismatch_alert = SecurityAlert(
            frame_id=1,
            timestamp="01:00",
            zone="main gate",
            severity="HIGH",
            rule_name="Test Rule",
            message="Timestamp mismatch alert",
            recommendation="Check",
            evidence="Frame #1 (01:00, main gate): \"Person loitering at main gate\"",
        )
        wrong_evidence_alert = SecurityAlert(
            frame_id=1,
            timestamp="00:01",
            zone="main gate",
            severity="HIGH",
            rule_name="Test Rule",
            message="Wrong evidence alert",
            recommendation="Check",
            evidence="Completely different frame description",
        )
        result = self.agent._node_evidence_verification(
            {
                "alerts": [missing_frame_alert, timestamp_mismatch_alert, wrong_evidence_alert],
                "execution_trace": [],
            }
        )
        self.assertEqual(len(result["alerts"]), 3)
        self.assertTrue(all(not alert.verified for alert in result["alerts"]))

    def test_multi_entity_activity_extraction(self) -> None:
        """Verify van gets 'parked' while driver/package get 'dropped off'."""
        frames = [
            VideoFrame(
                frame_id=1,
                description="White delivery van parked at front porch, driver dropped off package",
                telemetry=Telemetry("09:30", "front porch", 10.0, 98),
            )
        ]
        report = self.agent.process_patrol(frames)
        by_type = {d.object_type: d.activity for d in report.detections}
        self.assertEqual(by_type["vehicle"], "parked")
        self.assertEqual(by_type["package"], "dropped off")

    def test_frame_index_queries_and_overnight_wrap(self) -> None:
        """Verify SQLite index queries by object, multi-term AND, and overnight time range."""
        scenarios = get_scenarios()
        self.agent.process_patrol(scenarios["Full 24h Property Patrol (Recommended)"])

        truck_frames = self.agent.indexer.search(keyword="show all truck events")
        self.assertEqual(len(truck_frames), 2)

        # Overnight wrap: 22:00 -> 03:00 should match 22:45, 00:01, and 02:15 (3 frames).
        overnight_frames = self.agent.indexer.query_by_time("22:00", "03:00")
        self.assertEqual(len(overnight_frames), 3)

    def test_low_battery_safety_alert(self) -> None:
        """Verify drone safety rule triggers when battery drops to <= 20%."""
        frames = [
            VideoFrame(
                frame_id=1,
                description="Empty driveway, all clear",
                telemetry=Telemetry("14:00", "driveway", 15.0, 18, "patrolling"),
            )
        ]
        report = self.agent.process_patrol(frames)
        self.assertTrue(any(a.rule_name == "Drone Low Battery Safety" for a in report.alerts))

    def test_summary_and_followup_qa(self) -> None:
        """Verify one-sentence summary and midnight-filtered Q&A work via LangGraph."""
        scenarios = get_scenarios()
        report = self.agent.process_patrol(scenarios["Full 24h Property Patrol (Recommended)"])
        self.assertTrue(len(report.summary) > 10)

        obj_answer = self.agent.ask("What objects were in the video?")
        self.assertIn("Blue Ford F150", obj_answer)
        self.assertIn("Person", obj_answer)

        midnight_answer = self.agent.ask("Were there any midnight alerts?")
        self.assertIn("00:01", midnight_answer)
        self.assertNotIn("15:30", midnight_answer)

        behaviour_answer = self.agent.ask("Which activities were suspicious or unusual?")
        self.assertIn("SUSPICIOUS", behaviour_answer)

        history_answer = self.agent.ask("Show entity history")
        self.assertIn("Frame #4", history_answer)

    def test_behaviour_classifications_and_false_positive_prevention(self) -> None:
        """Verify NORMAL, UNKNOWN, UNUSUAL, SUSPICIOUS and false-positive prevention."""
        frames = [
            VideoFrame(1, "White delivery van parked at front porch, driver dropped off package", Telemetry("09:30", "front porch", 10.0, 95)),
            VideoFrame(2, "Silver Honda Civic spotted at driveway", Telemetry("11:00", "driveway", 12.0, 92)),
            VideoFrame(3, "Authorized person walking in restricted warehouse", Telemetry("23:15", "restricted warehouse", 12.0, 90)),
            VideoFrame(4, "Black Toyota Camry plate CAM-111 parked at garage", Telemetry("08:00", "garage", 12.0, 88)),
            VideoFrame(5, "Black Toyota Camry plate CAM-111 parked at garage", Telemetry("11:30", "garage", 12.0, 85)),
            VideoFrame(6, "Person climbing fence at backyard", Telemetry("00:10", "backyard", 12.0, 80)),
        ]
        report = self.agent.process_patrol(frames)
        by_label = {b.label: b for b in report.behaviour_assessments}

        self.assertEqual(by_label["White Delivery Van"].classification, "NORMAL")
        self.assertEqual(by_label["Silver Honda Civic"].classification, "UNKNOWN")
        self.assertEqual(by_label["Black Toyota Camry (CAM-111)"].classification, "UNUSUAL")
        self.assertEqual(by_label["Black Toyota Camry (CAM-111)"].dwell_minutes, 210)
        self.assertTrue(any(a.rule_name == "Prolonged Vehicle Presence" for a in report.alerts))

        # Authorized person in restricted warehouse must NOT raise Restricted Zone Entry alert.
        self.assertFalse(any(a.rule_name == "Restricted Zone Entry" for a in report.alerts))
        self.assertTrue(any(a.rule_name == "Perimeter Breach" for a in report.alerts))

    def test_low_battery_returning_skips_alert_and_empty_patrol(self) -> None:
        """Verify returning drone skips RTD alert and empty patrol works cleanly."""
        returning_report = self.agent.process_patrol([
            VideoFrame(1, "Empty driveway", Telemetry("22:45", "driveway", 15.0, 18, "returning"))
        ])
        self.assertEqual(returning_report.alerts, [])

        empty_report = self.agent.process_patrol([])
        self.assertEqual(empty_report.frames_processed, 0)
        self.assertIn("No frames", empty_report.summary)

    def test_sqlite_no_duplicate_detections_and_timestamp_validation(self) -> None:
        """Verify re-indexing same frame_id prevents duplicate rows and invalid times return []."""
        frame = VideoFrame(1, "Blue Ford F150 spotted at garage", Telemetry("12:00", "garage", 12.0, 90))
        self.agent.process_patrol([frame])
        # Re-index same frame_id manually.
        self.agent.indexer.index_frame(frame, self.agent.last_report.detections, [])
        history = self.agent.indexer.get_entity_history("Ford F150")
        self.assertEqual(len(history), 1)
        self.assertEqual(self.agent.indexer.query_by_time("25:99", "26:00"), [])


if __name__ == "__main__":
    unittest.main()
