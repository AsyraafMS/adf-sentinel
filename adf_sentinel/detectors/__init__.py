"""Detectors. Importing this package registers every built-in detector."""

from adf_sentinel.detectors import (  # noqa: F401
    auth,
    automation,
    campaign,
    cve,
    distributed,
    fingerprint,
    health,
    patterns,
    recon,
    signature,
)
from adf_sentinel.detectors.base import ORDER, REGISTRY, Detector, build_detectors, register

__all__ = ["ORDER", "REGISTRY", "Detector", "build_detectors", "register"]
