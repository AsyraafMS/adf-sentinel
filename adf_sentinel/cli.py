"""Command-line interface for ADF Sentinel (``python3 -m adf_sentinel``)."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from typing import Any, Sequence

from adf_sentinel import __version__
from adf_sentinel.brandwatch.runner import BrandwatchError, DEFAULT_RESCAN_DAYS, run_brandwatch
from adf_sentinel.config import ENGINE_DEFAULTS, Config, ConfigError, load_config, summary as config_summary
from adf_sentinel.dashboard.server import run_server
from adf_sentinel.detectors.cve import CveRuleError, load_cve_rules
from adf_sentinel.engine import run_live
from adf_sentinel.evaluation.metrics import evaluate_scenarios
from adf_sentinel.evaluation.replay import replay_files
from adf_sentinel.evaluation.score import score_window
from adf_sentinel.kev import DEFAULT_KEV_URL, KevError, load_kev_cache, resolve_kev_path, sync_kev
from adf_sentinel.model import Finding, build_alert
from adf_sentinel.notify.channels import Outbox, build_channels
from adf_sentinel.policy import DecisionLog, Policy


def _print_json(obj: Any, stream: Any = None) -> None:
    out = sys.stdout if stream is None else stream
    out.write(json.dumps(obj, indent=2, sort_keys=True) + "\n")
    out.flush()


def _load_or_exit(path: str) -> Config | None:
    try:
        return load_config(path)
    except ConfigError as exc:
        _print_json({"ok": False, "config": path, "errors": exc.errors}, stream=sys.stdout)
        return None


def _cmd_check_config(args: argparse.Namespace) -> int:
    cfg = _load_or_exit(args.config)
    if cfg is None:
        return 2
    _print_json(config_summary(cfg))
    return 0


def _synthetic_alert(cfg: Config) -> dict[str, Any]:
    now = time.time()
    asset_name = cfg.assets[0].name if cfg.assets else "test-asset"
    policy = Policy(cfg)
    finding = Finding(
        category="test-notify",
        severity="high",
        title="ADF Sentinel synthetic test notification",
        basis="measured",
        key=f"test-notify|{asset_name}",
        ts=now,
        first_ts=now,
        count=1,
        asset=asset_name,
        src="198.51.100.1",
        entity="198.51.100.1",
        detections=[{"rule": "adfs:test-notify", "msg": "synthetic connectivity check", "count": 1}],
        evidence=[{"ts": "", "method": "GET", "path": "/.well-known/adfs-test", "status": 200, "ua": "adf-sentinel-test"}],
        features={"synthetic": True},
        recommended=["No action required; this is a connectivity test from adf_sentinel test-notify."],
    )
    return build_alert(
        finding,
        alert_type="new",
        first_ts=now,
        count=1,
        created_ts=now,
        asset_info=cfg.asset_info(asset_name),
        reason="manual test-notify",
        outbound=policy.outbound(),
        suppressed_before=0,
    )


def _cmd_test_notify(args: argparse.Namespace) -> int:
    cfg = _load_or_exit(args.config)
    if cfg is None:
        return 2
    if args.channel and not any(c.name == args.channel for c in cfg.notify):
        _print_json({"ok": False, "error": f"unknown channel {args.channel!r}"})
        return 2
    os.makedirs(cfg.state_dir, exist_ok=True)
    decision_log = DecisionLog(os.path.join(cfg.state_dir, "decisions.jsonl"))
    alert = _synthetic_alert(cfg)
    channels = build_channels(cfg.notify)
    with Outbox(channels, decision_log, workers=1) as outbox:
        results = outbox.send_sync(alert, channel_name=args.channel, bypass_filters=True)
    if not results:
        _print_json({"ok": False, "alert_id": alert["id"], "error": "no enabled channels matched", "results": []})
        return 1
    ok = all(r["ok"] for r in results)
    _print_json({"ok": ok, "alert_id": alert["id"], "outbound": alert["policy"]["outbound"], "results": results})
    return 0 if ok else 1


def _cmd_run(args: argparse.Namespace) -> int:
    cfg = _load_or_exit(args.config)
    if cfg is None:
        return 2
    status = run_live(cfg, resume=args.resume, once=args.once)
    if args.once:
        _print_json(status)
    return 0


def _cmd_replay(args: argparse.Namespace) -> int:
    cfg = _load_or_exit(args.config)
    if cfg is None:
        return 2
    for path in args.files:
        if not os.path.exists(path):
            _print_json({"ok": False, "error": f"input file not found: {path}"}, stream=sys.stderr)
            return 1
    res = replay_files(cfg, list(args.files), notify=not args.no_notify)
    if args.no_notify:
        for alert in res.alerts:
            sys.stdout.write(json.dumps(alert, sort_keys=True) + "\n")
        sys.stdout.flush()
        _print_json(res.summary(), stream=sys.stderr)
    else:
        _print_json(res.summary(), stream=sys.stdout)
    return 0


def _cmd_score(args: argparse.Namespace) -> int:
    cfg = _load_or_exit(args.config)
    if cfg is None:
        return 2
    try:
        report = score_window(cfg, args.since, args.until, alerts_path=args.alerts)
    except ValueError as exc:
        _print_json({"ok": False, "error": str(exc)}, stream=sys.stderr)
        return 2
    _print_json(report)
    return 0


def _cmd_eval(args: argparse.Namespace) -> int:
    try:
        report = evaluate_scenarios(args.scenarios)
    except FileNotFoundError as exc:
        _print_json({"ok": False, "error": str(exc)})
        return 1
    _print_json(report)
    return 0 if report["ok"] else 1


def _cmd_dashboard(args: argparse.Namespace) -> int:
    cfg = _load_or_exit(args.config)
    if cfg is None:
        return 2
    if not 0 <= args.port <= 65535:
        _print_json({"ok": False, "error": "port must be in 0..65535"}, stream=sys.stderr)
        return 2
    try:
        return run_server(cfg, host=args.host, port=args.port, extra_alerts=args.alerts)
    except OSError as exc:
        _print_json({"ok": False, "error": f"cannot bind {args.host}:{args.port}: {exc}"}, stream=sys.stderr)
        return 1


def _cmd_kev_sync(args: argparse.Namespace) -> int:
    out_path = args.out
    if not out_path:
        if args.config:
            cfg = _load_or_exit(args.config)
            if cfg is None:
                return 2
            out_path = resolve_kev_path(cfg.detect.get("cve_kev_path", ""), cfg.state_dir)
        else:
            out_path = os.path.join(ENGINE_DEFAULTS["state_dir"], "kev.json")
    try:
        cache = sync_kev(out_path, url=args.url)
    except KevError as exc:
        _print_json({"ok": False, "error": str(exc)}, stream=sys.stderr)
        return 1
    _print_json({
        "ok": True,
        "out": os.path.abspath(out_path),
        "url": args.url,
        "fetched_utc": cache["fetched_utc"],
        "count": cache["count"],
    })
    return 0


def _cmd_cve_list(args: argparse.Namespace) -> int:
    if args.config:
        cfg = _load_or_exit(args.config)
        if cfg is None:
            return 2
        rules = (
            list(cfg.cve_rules)
            if cfg.cve_rules is not None
            else load_cve_rules(cfg.detect.get("cve_rules_dir", ""))
        )
        kev_path = resolve_kev_path(cfg.detect.get("cve_kev_path", ""), cfg.state_dir)
    else:
        try:
            rules = load_cve_rules()
        except CveRuleError as exc:
            _print_json({"ok": False, "errors": exc.errors}, stream=sys.stderr)
            return 2
        kev_path = resolve_kev_path("", ENGINE_DEFAULTS["state_dir"])

    kev = load_kev_cache(kev_path)
    rule_ids_upper = {r.id.upper() for r in rules}
    rows = [
        {
            "id": r.id,
            "name": r.name,
            "published": r.published,
            "stacks": list(r.stacks),
            "methods": list(r.methods),
            "kev": r.effective_kev(kev),
            "severity": r.effective_severity(kev),
            "source": r.source,
            "success": r.success.to_dict() if r.success is not None else None,
        }
        for r in rules
    ]
    _print_json({
        "ok": True,
        "kev_loaded": kev.loaded,
        "kev_count": kev.count,
        "kev_path": kev.path,
        "kev_covered_count": len(kev.ids & rule_ids_upper) if kev.loaded else 0,
        "kev_not_covered_count": len(kev.ids - rule_ids_upper) if kev.loaded else 0,
        "rules_count": len(rows),
        "rules": rows,
    })
    return 0


def _cmd_allowlist_list(args: argparse.Namespace) -> int:
    cfg = _load_or_exit(args.config)
    if cfg is None:
        return 2
    now = time.time()
    entries = [{**e.to_summary_dict(now), "matches": 0} for e in cfg.allowlist]
    _print_json({
        "ok": True,
        "config": cfg.source_path,
        "allowlist_enabled": bool(cfg.engine.get("allowlist_enabled", True)),
        "count": len(entries),
        "entries": entries,
    })
    return 0


def _cmd_brandwatch(args: argparse.Namespace) -> int:
    cfg = _load_or_exit(args.config)
    if cfg is None:
        return 2
    domains_override: list[str] | None = None
    if args.domains is not None:
        domains_override = [d.strip() for d in args.domains.split(",") if d.strip()]
    progress = None if (args.json or args.no_notify) else sys.stderr
    try:
        res = run_brandwatch(
            cfg,
            domains=domains_override,
            max_candidates=args.max_candidates,
            notify=not args.no_notify,
            rescan_days=args.rescan_days,
            timeout_s=args.timeout_s,
            progress_stream=progress,
        )
    except BrandwatchError as exc:
        _print_json({"ok": False, "error": str(exc)}, stream=sys.stderr)
        return 2
    if args.no_notify:
        for alert in res.alerts:
            sys.stdout.write(json.dumps(alert, sort_keys=True) + "\n")
        sys.stdout.flush()
        _print_json(res.summary(), stream=sys.stderr)
    else:
        _print_json(res.summary(), stream=sys.stdout)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="adf_sentinel",
        description="ADF Sentinel: detect agentic offensive framework activity in HTTP telemetry and notify a human.",
    )
    parser.add_argument("--version", action="version", version=f"adf-sentinel {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="Follow configured log files, detect activity, and notify.")
    p_run.add_argument("-c", "--config", required=True, help="Path to TOML configuration file.")
    p_run.add_argument("--resume", action="store_true", help="Resume offsets and state from checkpoint.json.")
    p_run.add_argument("--once", action="store_true", help="Drain available log lines once and exit.")
    p_run.set_defaults(func=_cmd_run)

    p_check = sub.add_parser("check-config", help="Validate configuration and print resolved JSON summary.")
    p_check.add_argument("-c", "--config", required=True, help="Path to TOML configuration file.")
    p_check.set_defaults(func=_cmd_check_config)

    p_test = sub.add_parser("test-notify", help="Send a synthetic alert through enabled notification channels.")
    p_test.add_argument("-c", "--config", required=True, help="Path to TOML configuration file.")
    p_test.add_argument("--channel", default=None, help="Target a single named notification channel.")
    p_test.set_defaults(func=_cmd_test_notify)

    p_replay = sub.add_parser("replay", help="Replay saved access log or Suricata eve.json file(s) in event time.")
    p_replay.add_argument("-c", "--config", required=True, help="Path to TOML configuration file.")
    p_replay.add_argument("files", nargs="+", metavar="FILE", help="Log file(s) to replay (.json, .jsonl, .log, .gz).")
    p_replay.add_argument("--no-notify", action="store_true",
                          help="Write emitted alerts as JSONL to stdout instead of delivering to channels.")
    p_replay.set_defaults(func=_cmd_replay)

    p_score = sub.add_parser("score", help="Report time-to-detect and alert mix for a UTC time window.")
    p_score.add_argument("-c", "--config", required=True, help="Path to TOML configuration file.")
    p_score.add_argument("--since", required=True, help="Window start timestamp (ISO 8601 UTC).")
    p_score.add_argument("--until", required=True, help="Window end timestamp (ISO 8601 UTC).")
    p_score.add_argument("--alerts", default=None, help="Path to alerts JSONL file (defaults to configured file channel).")
    p_score.set_defaults(func=_cmd_score)

    p_eval = sub.add_parser("eval", help="Run the labelled scenario corpus and report per-class precision/recall.")
    p_eval.add_argument("--scenarios", default=None, help="Path to scenarios directory (default: tests/scenarios).")
    p_eval.set_defaults(func=_cmd_eval)

    p_dash = sub.add_parser("dashboard", help="Serve a read-only web dashboard of alert trends over local output files.")
    p_dash.add_argument("-c", "--config", required=True, help="Path to TOML configuration file.")
    p_dash.add_argument("--host", default="127.0.0.1",
                        help="Bind address (default: 127.0.0.1; prints a warning if non-loopback).")
    p_dash.add_argument("--port", type=int, default=8787,
                        help="Bind port (default: 8787; 0 picks a free port).")
    p_dash.add_argument("--alerts", action="extend", nargs="+", default=[], metavar="PATH",
                        help="Extra alert JSONL file(s) to include alongside configured file channels (repeatable).")
    p_dash.set_defaults(func=_cmd_dashboard)

    p_kev = sub.add_parser("kev", help="Manage the offline CISA KEV cache.")
    kev_sub = p_kev.add_subparsers(dest="kev_command", required=True)
    p_kev_sync = kev_sub.add_parser("sync", help="Fetch CISA's KEV JSON feed into the local cache.")
    p_kev_sync.add_argument("-c", "--config", default=None,
                            help="Optional TOML config (defaults --out to state_dir/kev.json).")
    p_kev_sync.add_argument("--out", default=None,
                            help="Output path for kev.json (default: state_dir/kev.json).")
    p_kev_sync.add_argument("--url", default=DEFAULT_KEV_URL,
                            help="HTTPS URL of the KEV JSON feed (default: CISA KEV catalog).")
    p_kev_sync.set_defaults(func=_cmd_kev_sync)

    p_cve = sub.add_parser("cve", help="Inspect loaded CVE fast-path rules and KEV coverage.")
    cve_sub = p_cve.add_subparsers(dest="cve_command", required=True)
    p_cve_list = cve_sub.add_parser("list", help="Print loaded CVE rules and KEV cache status as JSON.")
    p_cve_list.add_argument("-c", "--config", default=None,
                            help="Optional path to TOML configuration file.")
    p_cve_list.set_defaults(func=_cmd_cve_list)

    p_al = sub.add_parser("allowlist", help="Inspect configured allowlist / suppression entries.")
    al_sub = p_al.add_subparsers(dest="allowlist_command", required=True)
    p_al_list = al_sub.add_parser("list", help="Print configured allowlist entries as JSON.")
    p_al_list.add_argument("-c", "--config", required=True, help="Path to TOML configuration file.")
    p_al_list.set_defaults(func=_cmd_allowlist_list)

    p_bw = sub.add_parser("brandwatch", help="Scan for lookalike/phishing domains impersonating protected brands.")
    p_bw.add_argument("-c", "--config", required=True, help="Path to TOML configuration file.")
    p_bw.add_argument("--domains", default=None,
                      help="Comma-separated protected brand domains (overrides [brandwatch].domains).")
    p_bw.add_argument("--max-candidates", type=int, default=None,
                      help="Maximum generated candidates to check (1..5000; overrides config).")
    p_bw.add_argument("--no-notify", action="store_true",
                      help="Write emitted alerts as JSONL to stdout instead of delivering to channels.")
    p_bw.add_argument("--json", action="store_true",
                      help="Machine-only JSON output (suppress progress lines).")
    p_bw.add_argument("--rescan-days", type=float, default=DEFAULT_RESCAN_DAYS,
                      help=f"Days before re-alerting unchanged lookalikes (default: {int(DEFAULT_RESCAN_DAYS)}; 0 forces rescan).")
    p_bw.add_argument("--timeout-s", type=float, default=None,
                      help="Per-network-operation timeout in seconds (overrides config).")
    p_bw.set_defaults(func=_cmd_brandwatch)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
