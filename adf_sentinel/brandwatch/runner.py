"""Brandwatch scan orchestration: state diffing, policy, outbox, and summary."""

from __future__ import annotations

import json
import math
import os
from dataclasses import dataclass, field
from typing import Any, Sequence, TextIO

from adf_sentinel.brandwatch.candidates import (
    generate_candidates_for_domains,
    is_valid_domain,
    normalize_domain,
)
from adf_sentinel.brandwatch.enrich import (
    EnrichmentResult,
    Transport,
    baseline as fetch_baseline,
    enrich_candidate,
)
from adf_sentinel.brandwatch.scoring import ScoreResult, score_candidate
from adf_sentinel.config import Config, resolve_brandwatch_state_path
from adf_sentinel.model import Finding, TimeParseError, iso, parse_ts, sanitise_tree, sev_rank
from adf_sentinel.notify.channels import HttpPoster, Outbox, build_channels
from adf_sentinel.policy import DecisionLog, Policy
from adf_sentinel.redact import redact

STATE_VERSION = 1
DEFAULT_RESCAN_DAYS = 7.0
SECONDS_PER_DAY = 86400.0


class BrandwatchError(ValueError):
    """Raised on invalid brandwatch scan configuration or CLI arguments."""


@dataclass
class BrandwatchResult:
    """Outcome of a single brandwatch scan run."""

    domains: list[str]
    candidates: int
    resolved: int
    scored: int
    unchanged: int
    errors: int
    suppressed: int = 0
    state_path: str = ""
    alerts: list[dict[str, Any]] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        return {
            "domains": list(self.domains),
            "candidates": self.candidates,
            "resolved": self.resolved,
            "scored": self.scored,
            "alerts": len(self.alerts),
            "unchanged": self.unchanged,
            "errors": self.errors,
        }


def _empty_state() -> dict[str, Any]:
    return {"version": STATE_VERSION, "seen": {}, "baseline": {}}


def load_state(path: str) -> dict[str, Any]:
    """Load the brandwatch JSON state file; degrade cleanly if missing or malformed."""
    if not path or not os.path.isfile(path):
        return _empty_state()
    try:
        with open(path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError):
        return _empty_state()
    if not isinstance(doc, dict):
        return _empty_state()
    seen = doc.get("seen") if isinstance(doc.get("seen"), dict) else {}
    base = doc.get("baseline") if isinstance(doc.get("baseline"), dict) else {}
    return {
        "version": STATE_VERSION,
        "seen": {str(k): dict(v) for k, v in seen.items() if isinstance(v, dict)},
        "baseline": {str(k): dict(v) for k, v in base.items() if isinstance(v, dict)},
    }


def save_state(path: str, state: dict[str, Any]) -> None:
    """Atomically persist the brandwatch state JSON file."""
    if not path:
        return
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    payload = sanitise_tree({
        "version": STATE_VERSION,
        "seen": state.get("seen", {}),
        "baseline": state.get("baseline", {}),
    })
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.replace(tmp, path)
    except OSError:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass
        raise


def _should_alert(
    prev: dict[str, Any] | None,
    severity: str,
    now_ts: float,
    rescan_days: float,
) -> bool:
    if prev is None:
        return True
    prev_sev = str(prev.get("severity") or "info")
    if sev_rank(severity) > sev_rank(prev_sev):
        return True
    if rescan_days <= 0.0:
        return True
    raw_last = prev.get("last_utc")
    if not isinstance(raw_last, str) or not raw_last.strip():
        return True
    try:
        last_ts = parse_ts(raw_last)
    except TimeParseError:
        return True
    return (now_ts - last_ts) >= rescan_days * SECONDS_PER_DAY


def _baseline_fresh(entry: dict[str, Any] | None, now_ts: float, rescan_days: float) -> bool:
    if not isinstance(entry, dict) or rescan_days <= 0.0:
        return False
    raw_ts = entry.get("fetched_utc")
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        return False
    try:
        fetched_ts = parse_ts(raw_ts)
    except TimeParseError:
        return False
    return 0.0 <= (now_ts - fetched_ts) < rescan_days * SECONDS_PER_DAY


def _build_finding(
    brand: str,
    candidate: str,
    reasons: list[str],
    enr: EnrichmentResult,
    score_res: ScoreResult,
    now_ts: float,
) -> Finding:
    http_info = enr.http if isinstance(enr.http, dict) else {}
    tls_info = enr.tls if isinstance(enr.tls, dict) else {}
    rdap_info = enr.rdap if isinstance(enr.rdap, dict) else {}

    page_title = redact(str(http_info.get("title") or ""))
    favicon_sha256 = http_info.get("favicon_sha256")
    password_form = bool(http_info.get("password_form"))
    rdap_age_days = rdap_info.get("age_days")
    raw_san = tls_info.get("san") if isinstance(tls_info.get("san"), list) else []
    tls_san = [redact(str(s)) for s in raw_san[:20]]

    signals_out: dict[str, Any] = dict(score_res.signals)
    if enr.ssrf_blocked:
        signals_out["ssrf_blocked"] = True
    if enr.errors:
        signals_out["error"] = redact("; ".join(enr.errors))

    sig_summary = ", ".join(f"{k} (+{v:.2f})" for k, v in score_res.signals.items())
    msg_parts = [f"reasons: {', '.join(reasons)}"]
    if sig_summary:
        msg_parts.append(f"signals: {sig_summary}")
    if enr.ssrf_blocked:
        msg_parts.append("ssrf_blocked")
    if enr.errors:
        msg_parts.append(f"error: {'; '.join(enr.errors)}")

    evidence_item = {
        "domain": candidate,
        "reasons": list(reasons),
        "resolved_ips": list(enr.resolved_ips),
        "title": page_title,
        "favicon_sha256": favicon_sha256,
        "password_form": password_form,
        "rdap_age_days": rdap_age_days,
        "tls_san": tls_san,
        "score": score_res.score,
    }
    features = {
        "score": score_res.score,
        "reasons": list(reasons),
        "signals": signals_out,
        "candidate_of": brand,
    }
    recommended = [
        f"Manually inspect {candidate} in an isolated browser or sandbox to confirm brand impersonation (do not enter credentials).",
        f"Preserve DNS, RDAP, TLS certificate, and page evidence, and check CT logs for related lookalikes of {brand}.",
        "If confirmed malicious, report the domain to the registrar abuse contact, hosting provider, and safe-browsing blocklists.",
        "Monitor authentication and access logs for credential abuse or referrals linked to the lookalike domain.",
    ]
    src_ip = enr.resolved_ips[0] if enr.resolved_ips else ""
    return Finding(
        category="brand-impersonation",
        severity=score_res.severity,
        title=f"Lookalike domain {candidate} looks like {brand} (score {score_res.score:.2f})",
        basis="inferred",
        key=f"brand|{candidate}",
        ts=now_ts,
        first_ts=now_ts,
        count=1,
        asset=brand,
        src=src_ip,
        entity=candidate,
        detections=[{"rule": "adfs:brandwatch", "msg": "; ".join(msg_parts), "count": 1}],
        evidence=[evidence_item],
        features=features,
        recommended=recommended,
    )


def _resolve_domains(cfg: Config, domains_override: Sequence[str] | None) -> list[str]:
    raw_list = list(domains_override) if domains_override is not None else list(cfg.brandwatch["domains"])
    out: list[str] = []
    seen: set[str] = set()
    for raw in raw_list:
        dom = normalize_domain(str(raw))
        if not is_valid_domain(dom):
            raise BrandwatchError(f"invalid domain {raw!r}: expected lowercase hostname with 2+ DNS labels")
        if dom not in seen:
            seen.add(dom)
            out.append(dom)
    if not out:
        raise BrandwatchError(
            "no brandwatch domains configured; set [brandwatch].domains in config or pass --domains"
        )
    return out


def run_brandwatch(
    cfg: Config,
    *,
    domains: Sequence[str] | None = None,
    max_candidates: int | None = None,
    notify: bool = True,
    rescan_days: float = DEFAULT_RESCAN_DAYS,
    timeout_s: float | None = None,
    transport: Transport | None = None,
    policy: Policy | None = None,
    decision_log: DecisionLog | None = None,
    poster: HttpPoster | None = None,
    stdout_stream: TextIO | None = None,
    progress_stream: TextIO | None = None,
) -> BrandwatchResult:
    """Execute one brandwatch scan over configured (or overridden) protected domains."""
    scan_domains = _resolve_domains(cfg, domains)

    eff_max = cfg.brandwatch["max_candidates"] if max_candidates is None else int(max_candidates)
    if not 1 <= eff_max <= 5000:
        raise BrandwatchError("max_candidates must be in 1..5000")

    eff_timeout = float(cfg.brandwatch["timeout_s"] if timeout_s is None else timeout_s)
    if not math.isfinite(eff_timeout) or eff_timeout <= 0:
        raise BrandwatchError("timeout_s must be > 0")

    eff_rescan = float(rescan_days)
    if not math.isfinite(eff_rescan) or eff_rescan < 0:
        raise BrandwatchError("rescan_days must be >= 0")

    http_max_bytes = int(cfg.brandwatch["http_max_bytes"])
    state_path = resolve_brandwatch_state_path(cfg.brandwatch["state_file"], cfg.state_dir)
    t = transport if transport is not None else Transport()
    now_ts = float(t.now())

    state = load_state(state_path)
    candidates = generate_candidates_for_domains(
        scan_domains,
        keywords=cfg.brandwatch["keywords"],
        tlds=cfg.brandwatch["tlds"],
        max_candidates=eff_max,
    )

    if progress_stream is not None:
        progress_stream.write(
            f"[brandwatch] scanning {len(scan_domains)} domain(s), {len(candidates)} candidate(s)...\n"
        )
        progress_stream.flush()

    # Fetch/refresh cached baselines for each protected brand domain.
    baselines: dict[str, dict[str, Any]] = {}
    errors = 0
    for brand in scan_domains:
        cached = state["baseline"].get(brand)
        if _baseline_fresh(cached, now_ts, eff_rescan):
            baselines[brand] = cached
        else:
            try:
                b = fetch_baseline(brand, transport=t, timeout_s=eff_timeout, max_bytes=http_max_bytes)
            except Exception:  # noqa: BLE001 - baseline errors never abort scan
                errors += 1
                b = {"favicon_sha256": None, "title": "", "fetched_utc": iso(now_ts)}
            baselines[brand] = b
            state["baseline"][brand] = b

    eff_policy = policy if policy is not None else Policy(cfg)
    if decision_log is not None:
        eff_log = decision_log
    elif notify:
        os.makedirs(cfg.state_dir, exist_ok=True)
        eff_log = DecisionLog(os.path.join(cfg.state_dir, "decisions.jsonl"))
    else:
        eff_log = DecisionLog(None)

    outbox: Outbox | None = None
    if notify:
        channels = build_channels(cfg.notify, poster=poster, stdout_stream=stdout_stream)
        outbox = Outbox(channels, eff_log)

    resolved_count = 0
    scored_count = 0
    unchanged_count = 0
    suppressed_count = 0
    emitted_alerts: list[dict[str, Any]] = []

    try:
        for brand, cand, reasons in candidates[:eff_max]:
            enr = enrich_candidate(cand, transport=t, timeout_s=eff_timeout, max_bytes=http_max_bytes)
            if enr.errors:
                errors += len(enr.errors)
            if not enr.resolves:
                continue

            resolved_count += 1
            http_info = enr.http if isinstance(enr.http, dict) else {}
            tls_info = enr.tls if isinstance(enr.tls, dict) else {}
            rdap_info = enr.rdap if isinstance(enr.rdap, dict) else {}

            score_res = score_candidate(
                brand,
                resolves=enr.resolves,
                reasons=reasons,
                rdap_age_days=rdap_info.get("age_days"),
                title=http_info.get("title"),
                favicon_sha256=http_info.get("favicon_sha256"),
                password_form=bool(http_info.get("password_form")),
                password_inputs=int(http_info.get("password_inputs") or 0),
                tls_subject=tls_info.get("subject"),
                tls_san=tls_info.get("san"),
                baseline=baselines.get(brand),
            )
            scored_count += 1

            prev = state["seen"].get(cand)
            if not _should_alert(prev, score_res.severity, now_ts, eff_rescan):
                unchanged_count += 1
                continue

            finding = _build_finding(brand, cand, reasons, enr, score_res, now_ts)
            decision = eff_policy.decide(finding, created_ts=now_ts)
            eff_log.write(decision.record())

            if decision.action == "notify" and decision.alert is not None:
                emitted_alerts.append(decision.alert)
                if outbox is not None:
                    outbox.submit(decision.alert)
            else:
                suppressed_count += 1

            if decision.reason != "hourly rate cap":
                first_utc = (
                    str(prev.get("first_utc"))
                    if isinstance(prev, dict) and isinstance(prev.get("first_utc"), str) and prev.get("first_utc")
                    else iso(now_ts)
                )
                state["seen"][cand] = {
                    "score": score_res.score,
                    "severity": score_res.severity,
                    "first_utc": first_utc,
                    "last_utc": iso(now_ts),
                    "reasons": list(reasons),
                }
    finally:
        if outbox is not None:
            outbox.close()

    try:
        save_state(state_path, state)
    except OSError:
        errors += 1

    if progress_stream is not None:
        progress_stream.write(
            f"[brandwatch] done: resolved={resolved_count} alerts={len(emitted_alerts)} "
            f"unchanged={unchanged_count} errors={errors}\n"
        )
        progress_stream.flush()

    return BrandwatchResult(
        domains=scan_domains,
        candidates=len(candidates),
        resolved=resolved_count,
        scored=scored_count,
        unchanged=unchanged_count,
        errors=errors,
        suppressed=suppressed_count,
        state_path=state_path,
        alerts=emitted_alerts,
    )
