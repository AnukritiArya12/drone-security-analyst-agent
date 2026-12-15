"""Simulated drone telemetry and video frame scenarios.

In a real deployment, frames come from a Vision-Language Model (VLM) or
object detector, and telemetry comes from the drone's MAVLink/FlytBase SDK.
Here we simulate realistic 24-hour property patrol scenarios so the agent
can be tested deterministically and interactively.
"""

from typing import Dict, List

from src.core.models import Telemetry, VideoFrame


def get_scenarios() -> Dict[str, List[VideoFrame]]:
    """Return preset patrol scenarios for testing and demonstration."""
    return {
        "Full 24h Property Patrol (Recommended)": _full_day_patrol(),
        "Midnight Intrusion & Loitering": _midnight_intrusion(),
        "Repeated Vehicle & Delivery Check": _repeated_vehicle_check(),
    }


def _full_day_patrol() -> List[VideoFrame]:
    """A 24-hour patrol combining normal daytime activity and nighttime alerts."""
    return [
        VideoFrame(
            frame_id=1,
            description="Person loitering near the main gate looking at the lock",
            telemetry=Telemetry("00:01", "main gate", 12.0, 94, "patrolling"),
        ),
        VideoFrame(
            frame_id=2,
            description="Empty driveway, motion sensor clear, street lights on",
            telemetry=Telemetry("02:15", "driveway", 15.0, 88, "patrolling"),
        ),
        VideoFrame(
            frame_id=3,
            description="White delivery van parked at front porch, driver dropped off package",
            telemetry=Telemetry("09:30", "front porch", 10.0, 98, "patrolling"),
        ),
        VideoFrame(
            frame_id=4,
            description="Blue Ford F150 truck spotted near the garage",
            telemetry=Telemetry("12:00", "garage", 14.0, 85, "patrolling"),
        ),
        VideoFrame(
            frame_id=5,
            description="Stray dog walking across the backyard lawn",
            telemetry=Telemetry("14:10", "backyard", 18.0, 76, "patrolling"),
        ),
        VideoFrame(
            frame_id=6,
            description="Blue Ford F150 truck entered through the main gate again",
            telemetry=Telemetry("15:30", "main gate", 12.0, 62, "patrolling"),
        ),
        VideoFrame(
            frame_id=7,
            description="Person walking near restricted warehouse perimeter",
            telemetry=Telemetry("22:45", "restricted warehouse", 15.0, 18, "returning"),
        ),
    ]


def _midnight_intrusion() -> List[VideoFrame]:
    """Focused nighttime scenario for testing security alert rules."""
    return [
        VideoFrame(
            frame_id=1,
            description="Person loitering at main gate",
            telemetry=Telemetry("00:01", "main gate", 10.0, 95, "patrolling"),
        ),
        VideoFrame(
            frame_id=2,
            description="Person climbing over backyard fence",
            telemetry=Telemetry("00:04", "backyard", 12.0, 92, "patrolling"),
        ),
        VideoFrame(
            frame_id=3,
            description="Black sedan idling outside main gate with headlights off",
            telemetry=Telemetry("00:08", "main gate", 14.0, 89, "patrolling"),
        ),
    ]


def _repeated_vehicle_check() -> List[VideoFrame]:
    """Daytime scenario testing cross-frame entity tracking."""
    return [
        VideoFrame(
            frame_id=1,
            description="Blue Ford F150 truck spotted at garage",
            telemetry=Telemetry("08:15", "garage", 12.0, 96, "patrolling"),
        ),
        VideoFrame(
            frame_id=2,
            description="Red Toyota sedan parked in driveway",
            telemetry=Telemetry("10:00", "driveway", 15.0, 90, "patrolling"),
        ),
        VideoFrame(
            frame_id=3,
            description="Blue Ford F150 truck spotted at main gate",
            telemetry=Telemetry("12:00", "main gate", 12.0, 82, "patrolling"),
        ),
        VideoFrame(
            frame_id=4,
            description="Blue Ford F150 truck parked near garage",
            telemetry=Telemetry("16:40", "garage", 10.0, 71, "patrolling"),
        ),
    ]
