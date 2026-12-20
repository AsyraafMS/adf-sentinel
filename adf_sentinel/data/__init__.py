"""Bundled data tables (TOML) shipped with the package."""

from __future__ import annotations

import os
import tomllib
from typing import Any

DATA_DIR = os.path.dirname(os.path.abspath(__file__))


def load(name: str) -> dict[str, Any]:
    """Load ``adf_sentinel/data/<name>`` (a TOML file) and return the parsed document."""
    if os.sep in name or name.startswith("."):
        raise ValueError(f"invalid data file name {name!r}")
    with open(os.path.join(DATA_DIR, name), "rb") as fh:
        return tomllib.load(fh)
