"""Scenario corpus runner and per-class precision/recall metrics for ``adf_sentinel eval``.

Supports two corpus layouts inside ``--scenarios DIR``:

1. Directory scenarios: ``DIR/<name>/input.jsonl`` + ``DIR/<name>/expected.json``
   (plus an optional ``DIR/<name>/config.toml``).
2. Single-file JSON scenarios: ``DIR/<name>.json`` containing ``input`` (list of log
   objects or JSON lines) plus ``expected`` / ``forbidden`` / optional ``config``.
"""

from __future__ import annotations

import json
import os
from collections import Counter
from dataclasses import dataclass
from typing import Any

from adf_sentinel.config import Config, config_from_dict, load_config
from adf_sentinel.evaluation.replay import replay_lines
from adf_sentinel.model import sev_rank


def find_default_scenarios_dir() -> str:
    """Locate ``tests/scenarios`` relative to CWD or the package's repository root."""
    cwd_cand = os.path.abspath(os.path.join("tests", "scenarios"))
    if os.path.isdir(cwd_cand):
        return cwd_cand
    pkg_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    repo_cand = os.path.join(pkg_root, "tests", "scenarios")
    return repo_cand


@dataclass
class Scenario:
    name: str
    description: str
    lines: list[str]
    expected: list[dict[str, Any]]
    forbidden: list[dict[str, Any]]
    allowed_extra: set[str]
    max_alerts: int | None
    cfg: Config


def _merge_config_dict(overrides: dict[str, Any] | None) -> Config:
    raw: dict[str, Any] = {
        "asset": [{"name": "app", "ip": "10.0.0.10", "ports": [80, 443, 8088]}],
        "access_log": [{"name": "ingress", "path": "input.jsonl", "format": "nginx-json", "asset": "app"}],
        "policy": {"kill_switch_file": ""},
    }
    if overrides:
        for k, v in overrides.items():
            if isinstance(v, dict) and isinstance(raw.get(k), dict):
                merged = dict(raw[k])
                merged.update(v)
                raw[k] = merged
            else:
                raw[k] = v
        # Ensure eval is never affected by a leftover ./KILL file unless explicitly set.
        if "kill_switch_file" not in (overrides.get("policy") or {}):
            raw.setdefault("policy", {})["kill_switch_file"] = ""
    return config_from_dict(raw)


def _normalise_spec_list(items: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in items or []:
        if isinstance(item, str):
            out.append({"category": item})
        elif isinstance(item, dict) and item.get("category"):
            out.append(dict(item))
    return out


def _load_dir_scenario(name: str, path: str) -> Scenario:
    expected_path = os.path.join(path, "expected.json")
    input_path = os.path.join(path, "input.jsonl")
    cfg_path = os.path.join(path, "config.toml")
    with open(expected_path, "r", encoding="utf-8") as fh:
        meta = json.load(fh)
    with open(input_path, "r", encoding="utf-8") as fh:
        lines = [ln.rstrip("\r\n") for ln in fh if ln.strip()]
    if os.path.exists(cfg_path):
        cfg = load_config(cfg_path)
    else:
        cfg = _merge_config_dict(meta.get("config"))
    return Scenario(
        name=str(meta.get("name") or name),
        description=str(meta.get("description") or ""),
        lines=lines,
        expected=_normalise_spec_list(meta.get("expected")),
        forbidden=_normalise_spec_list(meta.get("forbidden")),
        allowed_extra={str(c) for c in meta.get("allowed_extra", [])},
        max_alerts=meta.get("max_alerts"),
        cfg=cfg,
    )


def _load_json_scenario(name: str, path: str) -> Scenario:
    with open(path, "r", encoding="utf-8") as fh:
        meta = json.load(fh)
    raw_in = meta.get("input", [])
    lines: list[str] = []
    for item in raw_in:
        if isinstance(item, str):
            lines.append(item)
        elif isinstance(item, dict):
            lines.append(json.dumps(item))
    cfg = _merge_config_dict(meta.get("config"))
    return Scenario(
        name=str(meta.get("name") or name),
        description=str(meta.get("description") or ""),
        lines=lines,
        expected=_normalise_spec_list(meta.get("expected")),
        forbidden=_normalise_spec_list(meta.get("forbidden")),
        allowed_extra={str(c) for c in meta.get("allowed_extra", [])},
        max_alerts=meta.get("max_alerts"),
        cfg=cfg,
    )


def load_scenarios(scenarios_dir: str) -> list[Scenario]:
    """Load all scenarios in *scenarios_dir*, sorted by name."""
    if not os.path.isdir(scenarios_dir):
        raise FileNotFoundError(f"scenarios directory not found: {scenarios_dir}")
    out: list[Scenario] = []
    for entry in sorted(os.listdir(scenarios_dir)):
        full = os.path.join(scenarios_dir, entry)
        if os.path.isdir(full):
            if os.path.exists(os.path.join(full, "input.jsonl")) and os.path.exists(
                os.path.join(full, "expected.json")
            ):
                out.append(_load_dir_scenario(entry, full))
        elif entry.endswith(".json") and not entry.startswith("."):
            out.append(_load_json_scenario(entry[:-5], full))
    return out


def _matches_spec(alert: dict[str, Any], spec: dict[str, Any]) -> bool:
    if alert.get("category") != spec.get("category"):
        return False
    if "severity" in spec and alert.get("severity") != spec["severity"]:
        return False
    if "min_severity" in spec and sev_rank(str(alert.get("severity", "info"))) < sev_rank(
        str(spec["min_severity"])
    ):
        return False
    if "features" in spec and isinstance(spec["features"], dict):
        feats = alert.get("features") if isinstance(alert.get("features"), dict) else {}
        for fk, fv in spec["features"].items():
            if feats.get(fk) != fv:
                return False
    return True


def _ratio(num: int, den: int) -> float | None:
    return round(num / den, 4) if den > 0 else None


def _f1(p: float | None, r: float | None) -> float | None:
    if p is None or r is None:
        return None
    if p + r == 0:
        return 0.0
    return round(2 * p * r / (p + r), 4)


def evaluate_scenarios(scenarios_dir: str | None = None) -> dict[str, Any]:
    """Run all scenarios in *scenarios_dir* and return expectations + per-class metrics."""
    sdir = scenarios_dir if scenarios_dir is not None else find_default_scenarios_dir()
    scenarios = load_scenarios(sdir)

    tp: Counter[str] = Counter()
    fp: Counter[str] = Counter()
    fn: Counter[str] = Counter()
    all_classes: set[str] = set()
    results: list[dict[str, Any]] = []

    for sc in scenarios:
        res = replay_lines(sc.cfg, sc.lines, notify=False, files=[sc.name])
        alerts = res.alerts
        failures: list[str] = []

        expected_cats = {spec["category"] for spec in sc.expected}
        emitted_cats = {str(a.get("category", "")) for a in alerts}
        all_classes.update(expected_cats)
        all_classes.update(emitted_cats)

        # Group expected specs by category so per-class TP/FN is exact.
        specs_by_cat: dict[str, list[dict[str, Any]]] = {}
        for spec in sc.expected:
            specs_by_cat.setdefault(spec["category"], []).append(spec)

        for cat, specs in sorted(specs_by_cat.items()):
            cat_ok = True
            for spec in specs:
                if not any(_matches_spec(a, spec) for a in alerts):
                    cat_ok = False
                    sev_desc = (
                        f"severity={spec['severity']}" if "severity" in spec
                        else f"min_severity={spec['min_severity']}" if "min_severity" in spec
                        else "any severity"
                    )
                    failures.append(f"missing expected alert: category={cat} ({sev_desc})")
            if cat_ok:
                tp[cat] += 1
            else:
                fn[cat] += 1

        # Check forbidden categories and unexpected emissions.
        for fspec in sc.forbidden:
            fcat = fspec["category"]
            if any(_matches_spec(a, fspec) for a in alerts):
                failures.append(f"forbidden alert emitted: category={fcat}")

        for cat in sorted(emitted_cats):
            if cat not in expected_cats and cat not in sc.allowed_extra:
                fp[cat] += 1
                if not sc.expected and not sc.forbidden:
                    failures.append(f"unexpected alert in benign scenario: category={cat}")

        if sc.max_alerts is not None and len(alerts) > int(sc.max_alerts):
            failures.append(f"too many alerts: got {len(alerts)}, max {sc.max_alerts}")

        results.append({
            "name": sc.name,
            "description": sc.description,
            "passed": not failures,
            "events": res.events,
            "findings": res.findings,
            "alerts": len(alerts),
            "emitted": [
                {"category": a.get("category"), "severity": a.get("severity"), "type": a.get("type")}
                for a in alerts
            ],
            "failures": failures,
        })

    per_class: dict[str, dict[str, Any]] = {}
    for cls in sorted(all_classes):
        c_tp, c_fp, c_fn = tp[cls], fp[cls], fn[cls]
        prec = _ratio(c_tp, c_tp + c_fp)
        rec = _ratio(c_tp, c_tp + c_fn)
        per_class[cls] = {
            "tp": c_tp, "fp": c_fp, "fn": c_fn,
            "precision": prec, "recall": rec, "f1": _f1(prec, rec),
        }

    tot_tp, tot_fp, tot_fn = sum(tp.values()), sum(fp.values()), sum(fn.values())
    o_prec = _ratio(tot_tp, tot_tp + tot_fp)
    o_rec = _ratio(tot_tp, tot_tp + tot_fn)
    passed = sum(1 for r in results if r["passed"])
    failed = len(results) - passed

    return {
        "ok": len(results) > 0 and failed == 0,
        "scenarios_dir": sdir,
        "scenarios_total": len(results),
        "scenarios_passed": passed,
        "scenarios_failed": failed,
        "overall": {
            "tp": tot_tp, "fp": tot_fp, "fn": tot_fn,
            "precision": o_prec, "recall": o_rec, "f1": _f1(o_prec, o_rec),
        },
        "per_class": per_class,
        "scenarios": results,
    }
