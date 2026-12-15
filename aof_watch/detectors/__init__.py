"""Detectors. Importing this package registers every built-in detector."""

from aof_watch.detectors import auth, campaign, cve, fingerprint, health, patterns, recon, signature  # noqa: F401
from aof_watch.detectors.base import ORDER, REGISTRY, Detector, build_detectors, register

__all__ = ["ORDER", "REGISTRY", "Detector", "build_detectors", "register"]
