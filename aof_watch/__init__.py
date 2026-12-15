"""AOF Watch — detect agentic offensive framework activity in HTTP telemetry and notify a human.

Phase 1 is notify-only: nothing in this package ever blocks traffic.
"""

__version__ = "0.1.0"
ALERT_SCHEMA = "aofw.alert/v1"

__all__ = ["__version__", "ALERT_SCHEMA"]
