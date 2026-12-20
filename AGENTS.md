# AGENTS.md — Contributor & Coding-Agent Conventions

This repository contains **ADF Sentinel**, a standard-library-only Python 3.11+ security detector. Coding agents and human contributors must follow these rules.

## Hard engineering constraints

1. **Standard library only**: Python ≥ 3.11 stdlib (`tomllib`, `json`, `re`, `hashlib`, `hmac`, `urllib.request`, `threading`, `queue`, `dataclasses`, `datetime`, `ipaddress`, `gzip`, `argparse`, `unittest`). Do **not** add third-party packages or `requirements.txt` / `pyproject.toml` runtime dependencies.
2. **Forbidden primitives**: never use `subprocess`, `eval`, `exec`, `os.system`, or dynamic `importlib` loading. No outbound network I/O outside `adf_sentinel/notify/channels.py`, with two explicit on-demand CLI exceptions: `adf_sentinel kev sync` in `adf_sentinel/kev.py` and `adf_sentinel brandwatch` in `adf_sentinel/brandwatch/enrich.py` (streaming log detectors never touch the network); local read-only HTTP serving is confined to `adf_sentinel/dashboard/server.py`.
3. **Notify-only (Phase 1)**: `policy.allowed_actions` is strictly intersected with `{"notify"}`. Never emit or execute blocking actions.
4. **Never crash on untrusted input**: malformed JSON, truncated lines, hostile Unicode, oversized lines, or invalid timestamps must be counted and skipped — never fatal.
5. **Event time, not wall clock**: detectors must derive every window, cooldown, and feature from event timestamps (`ev.ts`), so `replay` stays deterministic.
6. **Redact and sanitise before output**: every attacker-controlled string in alerts passes through `adf_sentinel.redact.redact()` and `adf_sentinel.model.sanitise_tree()`.

## Code style & structure

- Use `from __future__ import annotations`, clear type hints, and concise module/class docstrings.
- Keep modules focused and **under 700 lines**.
- All configuration defaults live centrally in `adf_sentinel/config.py` (`*_DEFAULTS` dicts). Never scatter fallback defaults across detectors or channels.
- The read-only trends dashboard (`adf_sentinel/dashboard/`: `data.py`, `server.py`, `page.py`, `static/app.js`) binds loopback by default, enforces a strict `script-src 'self'` CSP, and must render all server-derived strings with `textContent` (never `innerHTML`).
- Time-boxed allowlist suppression lives in `adf_sentinel/allowlist.py` (`[[allowlist]]` + `[engine] allowlist_enabled`) and runs in `Engine._handle_finding` before `Policy`, auditing matches to `decisions.jsonl` as `allowlisted: <name>` without consuming policy rate caps or dedupe groups.
- Do **not** commit directly to `main`; always work on a feature branch (e.g. `feat/...`, `fix/...`).
- Do **not** edit `LICENSE` without explicit maintainer approval.

## How to extend ADF Sentinel

### Adding a detector
Built-in detectors (in `ORDER`, `adf_sentinel/detectors/base.py`): `tool-fingerprint`, `signature`, `patterns`, `cve`, `recon`, `distributed`, `automation`, `auth-abuse`, `campaign`, `sensor-health`. (`distributed` and `automation` are independent evasion-resistant signals and must not feed `campaign`.)

1. Create `adf_sentinel/detectors/<name>.py` subclassing `Detector` (`adf_sentinel/detectors/base.py`) and decorate it with `@register`.
2. Use bounded state (`EntityStore` and `Cooldown` from `adf_sentinel/state.py`), implement `prune(now)`, `snapshot()`, and `restore(snap)`.
3. Import the module in `adf_sentinel/detectors/__init__.py` and insert its name into `ORDER` in `adf_sentinel/detectors/base.py` (and add any new category to `CATEGORIES` in `adf_sentinel/model.py` and `RECOMMENDED` in `adf_sentinel/detectors/base.py`).
4. Add unit tests (below-threshold, threshold, and negative controls) in `tests/test_detectors.py` (or a dedicated `tests/test_<feature>.py`) and, where appropriate, a labelled scenario in `tests/scenarios/`.

### Adding URI patterns, CVE fast-path rules & campaign notes
- `Event` (`adf_sentinel/model.py`) carries optional `body: str = ""` (raw logged request body clipped to 4096 chars) and `headers: dict[str, str]` (normalised `{lowercased-name: first value}`, up to 64 headers × 1024 chars) populated by `adf_sentinel/ingest/parsers.py` (`nginx-json` / `envoy-json` presets default to `request_body` and `headers`; custom `fields` also accept both). These fields are detector-only (never copied raw into alert evidence or checkpoints): `patterns` and `campaign` consume `ev.body` via `match_patterns(ev.path, ev.query, ev.body)`, and `cve` consumes both `ev.body` (`body_regex`) and `ev.headers` (`header_regex`).
- New URI/body attack patterns go in `adf_sentinel/data/uri_patterns.toml` (classes: `traversal`, `sensitive-file`, `sqli`, `cmd-injection`, `xss`, `ssti-jndi`, `null-byte`), shared by `adf_sentinel/detectors/patterns.py` (`match_patterns`) and `adf_sentinel/detectors/campaign.py`.
- Bundled hot-CVE rules live in `adf_sentinel/data/cve_rules.toml` (`[[cve]]` entries with required `id`, `name`, at least one of `pattern` / `body_regex` / `header_regex`, and optional `published`, `stacks`, `severity`, `kev`, `source`, `methods`, `success = { statuses = [...], min_bytes = ..., window_s = ... }`); site-specific additions or same-`id` overrides drop into `[detect] cve_rules_dir` as `*.toml` files and are validated at config load. Scope rules to stacks via `stacks` and `[[asset]].tags`, keep all CVE/KEV unit tests strictly offline (inject `fetcher(url) -> bytes`), and never invent exploit strings when a CVE lacks a reliable access-log URI shape.
- The `campaign` detector's firing decision is **stages-gated**: both multi-tool and single-tool variants require `len(stages) >= campaign_min_stages`, `think_time_pauses >= 0.5`, and `confidence >= campaign_min_confidence` (stages: `enum` — requiring `>= campaign_stage_enum_paths` distinct paths and `>= campaign_enum_4xx_ratio` 4xx responses — `auth`, `probe:<class>`, `probe:cve`, `probe:signature`, `impact`; confidence parts: `episodes`, `attack_episodes`, `tool_diversity`, `think_time_pauses`, `exploit_success`, `stages`, `adaptation`). Do not weaken these gates to pass a fixture.
- Metronomic-pause rejection in `campaign`: when `>= 3` inter-episode gaps have `pause_cv < campaign_metronome_cv` (default `0.15`), `think_time_pauses` is multiplied by `campaign_metronome_penalty` (default `0.25`), stored penalised in `confidence_parts`, and exposed via `features.pause_cv` and `features.pauses_metronomic`.

### Adding a config key
1. Add the key and its default value to the relevant `*_DEFAULTS` dict in `adf_sentinel/config.py`.
2. Add range/type validation in `config_from_dict()` (`_section` automatically rejects unknown keys and enforces types from the default).
3. Update `examples/adf-sentinel.toml`, `README.md`, and `tests/test_config.py`.

### Adding a notification channel
1. Add the type name to `NOTIFY_TYPES` (and `LOCAL_CHANNEL_TYPES` if it should keep delivering when the kill switch is active) in `adf_sentinel/config.py`, plus any config validation.
2. Subclass `Channel` in `adf_sentinel/notify/channels.py` and wire it into `build_channels()`.
3. Enforce HTTPS-only and no-redirect (`_NoRedirect`) for any network channel, raise `DeliveryError` on failure so `Outbox` retries with backoff, and add unit tests in `tests/test_notify.py`.

### Brand / phishing-domain watch (`adf_sentinel/brandwatch/`)
- Split into four focused stdlib-only modules: `candidates.py` (pure, deterministic lookalike generator with DNS label validation and round-robin capping across algorithm buckets), `enrich.py` (DNS, RDAP via `rdap.org`, verified TLS, HTML/favicon parsing behind injectable `Transport` with `ipaddress.is_global` SSRF guards on every HTTP, redirect, favicon, and TLS hop), `scoring.py` (documented additive weight table clamped to `0..1`, `>= 0.60` `high`, `>= 0.35` `medium`, else `low`), and `runner.py` (state diffing in `brandwatch.json`, baseline caching, `brand-impersonation` findings routed through `Policy` and `Outbox`).
- Keep all brandwatch tests strictly offline by injecting fake `Transport` functions (`tests/test_brandwatch.py`); never open real sockets in unit tests.
- Never allow HTTP, redirect, favicon, or TLS probes to target non-global IPs (`is_public_ip`), and always redact/sanitise page titles, TLS SANs, and error strings before emitting alerts.

## Verification commands

Run all of these before finishing any change:

```bash
python3 -m compileall -q adf_sentinel tests
python3 -m unittest discover -s tests -t . -v
python3 -m adf_sentinel eval
python3 -m adf_sentinel replay -c examples/adf-sentinel.toml examples/nginx-access.log --no-notify
python3 -m adf_sentinel --help
```

Every unit test must pass and `adf_sentinel eval` must exit `0` with no regressions on the scenario corpus.
