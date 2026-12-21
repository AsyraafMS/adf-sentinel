"""ADF Sentinel — detect agentic offensive framework activity in HTTP telemetry and notify a human.

Phase 1 is notify-only: nothing in this package ever blocks traffic.
"""

__version__ = "1.1.0"
ALERT_SCHEMA = "adfs.alert/v1"

__all__ = ["__version__", "ALERT_SCHEMA"]
