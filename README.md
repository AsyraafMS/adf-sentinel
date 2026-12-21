# ADF Sentinel

[![CI](https://github.com/AsyraafMS/adf-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/AsyraafMS/adf-sentinel/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)

**ADF Sentinel** (formerly *AOF Watch*) is a zero-dependency, Python 3.11+ detection-and-notification framework that watches local HTTP access logs and optional Suricata `eve.json` telemetry for signs of **agentic offensive framework** (AOF) activity — LLM-driven attackers that plan, run scanners, read output, pause to reason, switch tools, and progress from reconnaissance to authentication abuse and exploitation. Phase 1 is strictly **notify-only**: it never modifies firewall rules, never blocks traffic, and emits structured `adfs.alert/v1` notifications for a human responder.

**Status**: early-stage research tool (v1.1, notify-only). The labelled corpus is synthetic and detection content is best-effort — run it as a passive sensor beside logs you already collect, not as a control.

Docs: [`docs/live-validation.md`](docs/live-validation.md) (a live run: 30-command AI attack against a staging app, first alert at 103 s) · [`docs/credit-and-similarity.md`](docs/credit-and-similarity.md) (prior-art credit and similarity check)

## How it works

```
  nginx / envoy / generic JSON logs       Suricata eve.json (optional)
                 │                                     │
                 ▼                                     ▼
        ┌───────────────────┐                 ┌─────────────────┐
        │   FileFollower    │                 │   FileFollower  │
        │ (inode+offset/gz) │                 │ (heartbeat/eve) │
        └─────────┬─────────┘                 └────────┬────────┘
                  ▼                                    ▼
           AccessLogParser                        EveParser
           (XFF + host map)                (http / alert / stats)
                  └──────────────┬─────────────────────┘
                                 ▼
                    EventClock (per-input watermark
                         + allowed lateness)
                                 ▼
            Detectors (bounded per-(asset, entity) / per-asset state)
   tool-fingerprint · signature · patterns · cve · recon · distributed
          automation · auth-abuse · campaign (inferred) · sensor-health
                                 ▼
         Allowlist (optional, time-boxed suppression + audit)
                                 ▼
            Policy Engine (notify-only, deterministic)
       min_severity · dedupe/update/reminder · hourly caps · KILL
                                 ▼
             Outbox (non-blocking queue + retry/backoff)
          file · stdout · HMAC webhook · Slack incoming webhook
                                 │
                                 ▼
          state_dir/{decisions.jsonl, status.json, checkpoint.json}
```

Every detector operates strictly on **event time** (`ts` / `timestamp`), never the wall clock, with per-input watermarks and configurable `allowed_lateness_s`. Evidence strings are control-character-stripped, length-capped, and passed through `adf_sentinel.redact` before leaving the process.

## Quickstart

Requires Python ≥ 3.11 (standard library only — no `pip install` needed).

```bash
# 1. Validate a configuration and inspect resolved assets/channels/placeholders
python3 -m adf_sentinel check-config -c examples/adf-sentinel.toml

# 2. Send a synthetic alert through enabled channels (writes examples/alerts.jsonl)
python3 -m adf_sentinel test-notify -c examples/adf-sentinel.toml --channel audit-file

# 3. Replay the bundled example access log (benign traffic + ffuf burst + slow agent)
python3 -m adf_sentinel replay -c examples/adf-sentinel.toml examples/nginx-access.log --no-notify

# 4. Run the labelled scenario corpus with precision/recall metrics
python3 -m adf_sentinel eval

# 5. Follow live logs (or add --once to drain available lines and exit, --resume to continue)
python3 -m adf_sentinel run -c examples/adf-sentinel.toml --once
```

## Detection catalogue

| Category | Severity | Basis | Trigger |
| --- | --- | --- | --- |
| `tool-fingerprint` | `low` (offensive) / `info` (scripted, monitor) | `measured` | First match of a client's User-Agent against `adf_sentinel/data/ua_signatures.toml` per `(tool, src, asset)`. Weak signal; never escalated alone. |
| `recon` | `medium` | `measured` | `≥ recon_min_requests` (60) requests hitting `≥ recon_min_paths` (40) distinct paths within `recon_window_s` (60 s) from one entity to one asset. |
| `recon` (`distributed`, multi-source) | `medium` | `inferred` | Multi-source, UA-agnostic sweep against one asset: `≥ distributed_min_sources` (3) distinct entities each issuing `≥ distributed_min_paths` (5) HTTP requests (with `≥ 50%` 4xx responses) within `distributed_window_s` (300 s) whose combined distinct paths (union) are `≥ distributed_min_paths` (5). Keyed per asset (`distributed\|<asset>`); independent of `campaign`. |
| `automation` | `low` | `inferred` | Static-less HTTP burst from a non-offensive client: `≥ automation_min_requests` (25) requests across `≥ 5` distinct paths with `0` fetches of `automation_static_extensions` within `automation_window_s` (60 s). Weak UA-agnostic signal (known `offensive` UAs already alerted by `tool-fingerprint` are skipped); confirm whether the source is an authorised API client before escalating. |
| `auth-guessing` | `medium` | `measured` | `≥ auth_min_failures` (10) failed auth responses (401/403 or 3xx bouncing back to `auth_paths`) within `auth_window_s` (300 s). |
| `auth-spray` | `medium` | `measured` | `≥ auth_min_usernames` (5) distinct failing usernames (from request body or `user` field) within `auth_window_s` (300 s). |
| `auth-success-after-failures` | `high` | `measured` | A state-changing success (`POST` etc. returning `auth_success_statuses`) after `≥ auth_success_after_failures` (5) prior failures from the same entity. |
| `attack-attempt` (URI patterns) | `medium` | `measured` | Access-log request path, query, and (when logged) request body (percent-decoded up to 2 passes) match a rule in `adf_sentinel/data/uri_patterns.toml` (`traversal`, `sensitive-file`, `null-byte`, `sqli`, `cmd-injection`, `xss`, `ssti-jndi`, `framework-probe`, `jwt-none`). Emits at most once per `(asset, entity, class)` every 30 s; `features.source` records `path`, `query`, or `body` (`body_match: true` on body hits) and evidence retains only the raw redacted URI. |
| `attack-attempt` (CVE fast path) | `rule.severity`, or `high` (KEV) / `medium` | `measured` | Access-log request target (`pattern`, raw + 1–2 percent-decoded passes), logged request body (`body_regex`), and/or logged headers formatted as `name: value` (`header_regex`) match a `[[cve]]` rule in `adf_sentinel/data/cve_rules.toml` or `detect.cve_rules_dir` (filtered by optional `methods` and asset `tags`). Emits at most once per `(asset, entity, cve)` every 30 s (`features.matched`: `uri` / `body` / `header`) and annotates `ev.cve` for `campaign`. |
| `vuln-confirmed` (CVE corroboration) | `high` | `inferred` | Heuristic follow-up corroboration for a CVE rule defining `success`: within `success.window_s` (default 60 s), a matching or path-related request from the same `(asset, entity)` returns a status in `success.statuses` and (when set) `bytes >= success.min_bytes`. |
| `attack-attempt` / `vuln-confirmed` / `exploit-success` | `medium` / `high` / `critical` | `measured` | Suricata `alert` records mapped via rule metadata (`adfs_category` / `adfs_severity`, or the `adf_category` / `adf_severity` keys used by ADF rule packs) or fallback `adf_sentinel/data/suricata_map.toml`. |
| `campaign` | `high` (multi-tool) / `medium` (single-tool) / `critical` (+ exploit-success) | `inferred` | Episodic burst-and-pause agent rhythm gated on stage progression (`≥ campaign_min_stages` of `enum` / `auth` / `probe:<class>` / `probe:cve` / `probe:signature` / `impact`), machine-like think pauses (`think_time_pauses ≥ 0.5`), and calibrated confidence (`≥ campaign_min_confidence`, incorporating response-conditioned `adaptation` across episodes). Fixed-cadence loops (`≥ 3` inter-episode gaps with coefficient of variation `pause_cv < campaign_metronome_cv`, default `0.15`) multiply `think_time_pauses` by `campaign_metronome_penalty` (`0.25`) and set `features.pauses_metronomic = true`, rejecting cron-like CI/DAST regularity. `enum` requires `≥ campaign_stage_enum_paths` (10) distinct paths and `≥ campaign_enum_4xx_ratio` (`0.5`) 4xx responses. Multi-tool: `≥ 3` episodes, `≥ 2` attack episodes, `≥ 2` tools (excluding `empty-ua`). Single-tool: `≥ 5` episodes, `≥ 3` attack episodes. Attack signals include offensive UAs, Suricata alerts, URI/body pattern hits, CVE fast-path hits, and failed auth requests. |
| `sensor-health` | `high` | `measured` | `heartbeat_s > 0` and `eve_path` configured, but no Suricata record (including `stats`) has arrived for `heartbeat_s` seconds. |
| `brand-impersonation` | `high` (`≥ 0.60`) / `medium` (`≥ 0.35`) / `low` | `inferred` | On-demand `adf_sentinel brandwatch` lookalike domain scan (typosquats, ASCII/IDN punycode homoglyphs, combosquats, TLD swaps, hyphenations) scored from DNS resolution, RDAP registration age, page title/favicon match, password/login forms, TLS certificate CN/SAN, and multi-reason overlap. |

### Campaign confidence model

`campaign` computes `confidence` (0..1, two decimals) as a weighted sum of seven capped parts in `[0, 1]`:

| Part | Weight | Value |
| --- | --- | --- |
| `episodes` | `0.15` | `min(1, episodes / 6)` |
| `attack_episodes` | `0.25` | `min(1, attack_episodes / 3)` |
| `tool_diversity` | `0.15` | `min(1, tools / 3)` |
| `think_time_pauses` | `0.15` | `1.0` for `3 s ≤ median pause ≤ 60 s`; linear decay to `0` at `120 s`; `pause / 3` below `3 s`; `0` with no pauses; multiplied by `campaign_metronome_penalty` (`0.25`) when `≥ 3` inter-episode gaps have `pause_cv < campaign_metronome_cv` (`0.15`) (recorded penalised in `confidence_parts`, with `features.pause_cv` and `features.pauses_metronomic`) |
| `exploit_success` | `0.10` | `1.0` if an `exploit-success` signature is in the window |
| `stages` | `0.10` | `min(1, len(stages) / 2)` |
| `adaptation` | `0.10` | `min(1, adaptation_hits / 3)` — distinct `(later_event_ts, revealed_path)` follow-ups in strictly later episodes to earlier revealed paths (`status ∉ {0, 403, 404}`) via exact revisit, non-root path prefix, or method/query pivot |

## Configuration reference

Configuration is TOML with `${ENV_VAR}` expansion (unresolved placeholders error only for enabled channels). Unknown keys at top level or inside any section fail validation.

- **`[engine]`**: `state_dir` (`"./state"`), `eve_path` (`""`), `start_at` (`"end"` | `"begin"`), `poll_interval_s` (`0.5`), `status_every_s` (`15`), `heartbeat_s` (`0`), `allowed_lateness_s` (`5`), `resume` (`false`), `allowlist_enabled` (`true`).
- **`[policy]`**: `min_severity` (`"low"`), `dedupe_window_s` (`300`), `reminder_s` (`900`), `max_alerts_per_hour` (`60`), `max_critical_per_hour` (`30`), `kill_switch_file` (`"./KILL"`), `allowed_actions` (`["notify"]` — any other action is rejected). Active `[[allowlist]]` entries are evaluated before policy so allowlisted findings are audited without consuming rate-cap budget or dedupe groups.
- **`[detect]`**: `recon_window_s` (`60`), `recon_min_requests` (`60`), `recon_min_paths` (`40`), `distributed_window_s` (`300`), `distributed_min_sources` (`3`), `distributed_min_paths` (`5`), `automation_window_s` (`60`), `automation_min_requests` (`25`), `automation_static_extensions` (`[".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map", ".webp"]`), `auth_window_s` (`300`), `auth_min_failures` (`10`), `auth_min_usernames` (`5`), `auth_success_after_failures` (`5`), `auth_paths`, `auth_fail_statuses` (`[401, 403]`), `auth_success_statuses` (`[200]`), `campaign_window_s` (`900`), `campaign_gap_s` (`8`), `campaign_gap_min_s` (`4`), `campaign_min_episodes` (`3`), `campaign_min_attack_episodes` (`2`), `campaign_min_tools` (`2`), `campaign_single_tool_min_episodes` (`5`), `campaign_adaptive_gap` (`true`), `campaign_min_stages` (`2`), `campaign_min_confidence` (`0.65`), `campaign_stage_enum_paths` (`10`), `campaign_enum_4xx_ratio` (`0.5`), `campaign_metronome_cv` (`0.15`, `(0, 1]`), `campaign_metronome_penalty` (`0.25`, `(0, 1]`), `cve_rules_dir` (`""`), `cve_kev_path` (`""`).
- **`[sensor]`**: `trusted_proxies` (CIDR list for X-Forwarded-For rightmost-untrusted resolution), optional `heartbeat_s` alias.
- **`[brandwatch]`**: `domains` (`[]`, protected lowercase hostnames with 2+ labels), `keywords` (`["login", "secure", "verify", "support", "account", "update", "signin"]`), `tlds` (`["com", "net", "org", "co", "io", "my", "xyz", "top", "info", "online", "site", "click"]`), `max_candidates` (`500`, `1..5000`), `state_file` (`""` → `state_dir/brandwatch.json`), `timeout_s` (`5`), `http_max_bytes` (`200000`). Omitting the section leaves brandwatch unconfigured.
- **`[[asset]]`**: `name`, `ip`, `ports`, optional `tags` (list of short lowercase stack tags such as `["iis", "aspnet"]` used to scope CVE rules).
- **`[[access_log]]`**: `name`, `path` (supports globs), `format` (`nginx-json` | `envoy-json` | `json`), `asset`, optional `fields = { … }` (dotted keys and `.0` list indices, including optional `body` and `headers`), optional `hosts = { "host[:port]" = "asset", "*.dom" = "asset" }`.
- **`[[notify]]`**: `name`, `type` (`file` | `stdout` | `webhook` | `slack`), `enabled`, `min_severity` (`"medium"`), optional `categories`, `timeout_s` (`5`), `retries` (`3`), `backoff_s` (`1`), `path` (for `file`), `url` (`https://` for `webhook`/`slack`), `secret` (HMAC-SHA256 for `webhook`).
- **`[[allowlist]]`**: time-boxed suppression entries with required unique `name` and `reason`, at least one selector (`cidr` list of IPs/CIDRs and/or `ua_regex`), and optional `asset`, `categories`, and ISO-8601 `expires_utc`.

When `kill_switch_file` exists, `policy.outbound` becomes `false`: local channels (`file`, `stdout`) continue writing, while `webhook` and `slack` are skipped and logged to `decisions.jsonl`. Active `[[allowlist]]` entries run ahead of the policy engine (see [Allowlist](#allowlist)) and write `decision: "suppress"` records with reason `"allowlisted: <name>"` directly to `decisions.jsonl`.

### What the access-log parser can read

In addition to standard request-line fields (`ts`, `src`, `xff`, `method`, `uri`/`path`/`query`, `status`, `ua`, `host`, `bytes`, `user`, `location`, `request`), `AccessLogParser` optionally ingests request bodies and headers whenever your proxy or API gateway logs them:

- **`body`** (`nginx-json` / `envoy-json` default: `request_body`): raw request-body string clipped to **4096 chars** (stored as-is without decoding; `"-"` or non-strings become `""`). Used by `patterns`, `campaign` (`probe:<class>` stages), and `cve` (`body_regex`), plus `auth-abuse` username extraction. Raw bodies are never copied into emitted alerts.
- **`headers`** (`nginx-json` / `envoy-json` default: `headers`): accepts either a JSON object (`{"User-Agent": "…"}` or `{"User-Agent": ["…"]}`) or a text block of `Name: value` lines; normalised to `{lowercased-name: first value}` with values clipped to **1024 chars** and at most **64 headers** (malformed shapes become `{}`). Used by `cve` rules defining `header_regex`.
- Custom JSON schemas can map either key via `[[access_log]].fields` (dotted paths supported):

```toml
[[access_log]]
name = "api-gateway"
path = "/var/log/gateway/access.jsonl"
format = "json"
asset = "demo-app"
fields = { ts = "timestamp", src = "client_ip", method = "request.method", uri = "request.uri", status = "status", body = "request.body", headers = "request.headers" }
```

For **nginx**, enable `escape=json` and include `$request_body` (plus any headers you wish to log as an object) in `log_format`:

```nginx
log_format adfs_json escape=json '{'
  '"time_iso8601":"$time_iso8601",'
  '"remote_addr":"$remote_addr",'
  '"http_x_forwarded_for":"$http_x_forwarded_for",'
  '"request_method":"$request_method",'
  '"request_uri":"$request_uri",'
  '"status":$status,'
  '"http_user_agent":"$http_user_agent",'
  '"http_host":"$http_host",'
  '"body_bytes_sent":$body_bytes_sent,'
  '"request_body":"$request_body",'
  '"headers":{"x-forwarded-host":"$http_x_forwarded_host","x-api-version":"$http_x_api_version"}'
'}';
```

## Alert schema (`adfs.alert/v1`)

```json
{
  "schema": "adfs.alert/v1",
  "id": "a1b2c3d4e5f60718",
  "type": "new",
  "created_utc": "2026-12-15T10:02:58Z",
  "severity": "high",
  "category": "campaign",
  "title": "Likely agentic attack campaign (multi-tool): 4 episodes, 3 with attack signals, stages: auth, enum, tools: curl, nuclei, python-requests, sqlmap",
  "basis": "inferred",
  "asset": {"name": "demo-app", "ip": "127.0.0.1", "ports": [8088]},
  "source": {"ip": "203.0.113.84", "entity": "203.0.113.84"},
  "first_utc": "2026-12-15T10:01:50Z",
  "last_utc": "2026-12-15T10:02:58Z",
  "count": 1,
  "detections": [{"rule": "adfs:campaign", "msg": "multi-tool campaign, confidence 0.78, stages: auth, enum, adaptation 0.33, median pause 20.4s", "count": 4}],
  "evidence": [{"ts": "2026-12-15T10:02:58Z", "method": "POST", "path": "/login", "status": 401, "ua": "python-requests/2.31.0"}],
  "features": {"variant": "multi-tool", "confidence": 0.78, "stages": ["auth", "enum"], "adaptation": 0.33, "adaptation_hits": 1, "confidence_parts": {"episodes": 0.67, "attack_episodes": 1.0, "tool_diversity": 1.0, "think_time_pauses": 1.0, "exploit_success": 0.0, "stages": 1.0, "adaptation": 0.33}},
  "recommended": ["An automated agent appears to be working this target: review the full request timeline for the source."],
  "policy": {"phase": 1, "decision": "notify", "reason": "new finding", "outbound": true},
  "suppressed_before": 0
}
```

Alert `id` is `sha256(key + "|" + first_utc)[:16]`, making replays deterministic. Secrets in evidence (passwords, tokens, API keys, `Bearer`/`Basic` headers, cookies, URL userinfo, JWTs, and long random query values) are redacted via `adf_sentinel.redact`.

## CLI commands

- `python3 -m adf_sentinel run -c CONFIG [--resume] [--once]` — tail inputs, detect, notify, persist `status.json` / `checkpoint.json` / `decisions.jsonl`.
- `python3 -m adf_sentinel check-config -c CONFIG` — validate config, print JSON summary, exit `0` or `2`.
- `python3 -m adf_sentinel test-notify -c CONFIG [--channel NAME]` — send a synthetic `adfs.alert/v1` alert through enabled channels.
- `python3 -m adf_sentinel replay -c CONFIG FILE [FILE ...] [--no-notify]` — deterministic event-time replay (auto-detects Suricata `eve.json` vs access log; supports `.gz`). `--no-notify` writes alerts as JSONL to stdout and summary JSON to stderr.
- `python3 -m adf_sentinel score -c CONFIG --since ISO --until ISO [--alerts PATH]` — compute time-to-detect, alert mix, and suppressed counts for a window.
- `python3 -m adf_sentinel eval [--scenarios DIR]` — run the labelled scenario corpus, print per-class precision/recall JSON, exit `1` on any regression.
- `python3 -m adf_sentinel kev sync [-c CONFIG] [--out PATH] [--url URL]` — fetch CISA's Known Exploited Vulnerabilities (KEV) JSON feed (HTTPS-only, 20 s timeout, 5 MB cap) and write the compact local cache (`state_dir/kev.json` by default).
- `python3 -m adf_sentinel cve list [-c CONFIG]` — print loaded CVE fast-path rules, effective KEV/severity status, and KEV cache coverage as JSON.
- `python3 -m adf_sentinel allowlist list -c CONFIG` — print configured `[[allowlist]]` entries (including `expired` status and static `matches: 0`) as JSON.
- `python3 -m adf_sentinel brandwatch -c CONFIG [--domains d1,d2] [--max-candidates N] [--no-notify] [--json] [--rescan-days N] [--timeout-s N]` — run one lookalike/phishing-domain scan for protected brand domains, diff against `brandwatch.json`, and alert via Policy/Outbox (`--no-notify` prints alert JSONL to stdout and summary JSON to stderr).
- `python3 -m adf_sentinel dashboard -c CONFIG [--host 127.0.0.1] [--port 8787] [--alerts PATH ...]` — serve the read-only trends web dashboard over local alert, decision, and status files.

## Allowlist

Corporate DAST scanners, authorised pentest teams, and partner integrations look identical to offensive reconnaissance and exploitation probes. Time-boxed `[[allowlist]]` entries let you suppress delivery of matching findings **with an audit trail** rather than silently dropping them.

```toml
[engine]
allowlist_enabled = true             # set false to disable all allowlisting without deleting entries

[[allowlist]]
name = "q4-pentest"                              # required, unique
reason = "authorized Q4 pentest SEC-123"         # required
cidr = ["10.20.0.0/16", "203.0.113.7"]           # optional IP/CIDR list matched against finding src/entity IP
ua_regex = "(?i)(tenable|nessus|qualys|rapid7)"  # optional regex matched against evidence[].ua
asset = "api"                                    # optional exact asset name
categories = ["recon", "tool-fingerprint", "campaign"]  # optional category allowlist (default: any)
expires_utc = "2026-12-31T00:00:00Z"             # optional ISO-8601 UTC expiry
```

- **Selector & AND semantics**: each entry requires `name`, `reason`, and at least one selector (`cidr` or `ua_regex`). When multiple fields are set (`cidr`, `ua_regex`, `asset`, `categories`), **all configured conditions must match** (logical AND). `cidr` parses the finding's `src` IP (falling back to `entity` when `src` is blank; unparseable IPs never match); `ua_regex` matches when at least one `evidence` item carries a non-empty `ua` matching the regex. Entries are evaluated in config order and never mutate finding or alert evidence.
- **Expiry**: once the finding timestamp (`now`) is strictly past `expires_utc` (`now > expires_utc`), the entry is inactive and findings resume alerting normally. `check-config` (`allowlist` array) and `python3 -m adf_sentinel allowlist list -c CONFIG` audit every entry with an `expired` boolean.
- **Audit trail & policy isolation**: allowlist matching runs in `Engine._handle_finding` **before** `Policy`. On a match, the finding is not delivered and is not passed to policy (so it never consumes hourly rate-cap budget or dedupe groups); instead ADF Sentinel appends a decision record to `state_dir/decisions.jsonl` with `"kind": "decision"`, `"decision": "suppress"`, and `"reason": "allowlisted: <name>"` (surfaced automatically by `score` and `dashboard`).
- **Counters & kill toggle**: `state_dir/status.json` (and `replay` summaries) report `"allowlisted": N` and — whenever at least one `[[allowlist]]` entry is configured — `"allowlist": [{"name": …, "matches": …}]` (persisted across restarts in `checkpoint.json`). Set `[engine] allowlist_enabled = false` to temporarily disable all allowlisting without removing entries.

## CVE fast path

When a hot CVE drops, you can detect exploitation attempts from access logs within minutes by dropping a `*.toml` rule file into `[detect] cve_rules_dir` — no ADF Sentinel code change or release needed. Bundled example rules live in `adf_sentinel/data/cve_rules.toml`; any rule in `cve_rules_dir` with the same `id` overrides the bundled entry.

### Rule schema

```toml
[[cve]]
id = "CVE-2026-145705"                                          # required
name = "iis2bleed"                                              # required
published = "2026-12-08"                                        # optional
stacks = ["iis", "aspnet"]                                      # optional: matched against [[asset]].tags
# severity = "high"                                             # optional: default is "high" if KEV, else "medium"
kev = false                                                     # optional: also elevated by local KEV cache
source = "https://nvd.nist.gov/vuln/detail/CVE-2026-145705"     # optional: advisory link for responders
methods = ["GET", "POST"]                                       # optional: empty = any HTTP method
pattern = '''(?i)(?:web\.config|web~1\.con)'''                  # URI regex (raw + 1–2 decoded passes); at least one of pattern / body_regex / header_regex required
# body_regex = '''(?i)"__type__"\s*:\s*"System\.Diagnostics'''  # optional: case-insensitive regex searched on logged request body
# header_regex = '''(?i)^x-api-version:\s*\$\{jndi:'''          # optional: case-insensitive regex searched on each logged header as "name: value"
success = { statuses = [200], min_bytes = 200, window_s = 60 }  # optional: heuristic response corroboration
```

### Adding a rule in minutes

1. Point `[detect] cve_rules_dir = "./cve-rules"` in your config and optionally tag each `[[asset]]` with its stack (e.g. `tags = ["iis", "aspnet"]`). Rules with `stacks` are skipped for assets whose `tags` are disjoint; assets without `tags` (unknown stack) evaluate all rules.
2. Drop a `.toml` file into `./cve-rules` with one or more `[[cve]]` entries.
3. Validate rules and regex syntax before reloading:
   ```bash
   python3 -m adf_sentinel check-config -c adf-sentinel.toml
   python3 -m adf_sentinel cve list -c adf-sentinel.toml
   ```

### KEV sync and offline cache

`adf_sentinel kev sync` and `adf_sentinel brandwatch` are the only outbound network commands outside notification channels. Detectors themselves remain strictly offline: at startup, `cve` reads `detect.cve_kev_path` (defaulting to `state_dir/kev.json`) once and elevates any matching rule without an explicit `severity` from `medium` to `high`. If `kev.json` is missing or malformed, ADF Sentinel ignores it cleanly and runs as if no KEV entries were loaded.

```bash
python3 -m adf_sentinel kev sync -c examples/adf-sentinel.toml
python3 -m adf_sentinel cve list -c examples/adf-sentinel.toml
```

### What the CVE fast path can and cannot see

- **Can see**: raw and 1–2× percent-decoded request targets (`pattern` over `path` and `query`, catching double-encoded evasions such as `%2522`), HTTP method, response status code, response byte count, and — when the access log captures them — logged request bodies (`body_regex`) and logged request headers (`header_regex` over `name: value`). A rule matches when any of its configured regexes matches, and hits feed `campaign` as an attack signal with stage `probe:cve`.
- **Cannot see**: response bodies, or request bodies/headers/cookies that your reverse proxy does not log. CVEs whose exploitation relies on unlogged headers or cookies (for example `php2shell`, `CVE-2026-109618`/`109619`) still require Suricata HTTP inspection or reverse-proxy header/cookie logging. Likewise, `vuln-confirmed` corroboration (`basis = "inferred"`) is a status/size heuristic over related paths within `success.window_s`, not response-body verification.

## Brand / phishing-domain watch

`adf_sentinel brandwatch` is a registry-free, one-shot CLI scan (designed for daily cron or systemd timers) that monitors your own protected brand domains for lookalike phishing infrastructure without requiring any third-party API keys.

### What it does

1. **Deterministic candidate generation** (`adf_sentinel/brandwatch/candidates.py`): generates typosquats (deletion, adjacent transposition, duplication, QWERTY keyboard replacements), ASCII and IDNA punycode (`xn--…`) Cyrillic/Greek homoglyphs, keyword combosquats, TLD swaps, and hyphenated labels; excludes protected domains and their subdomains, validates DNS labels, deduplicates with merged reason tags, and caps at `max_candidates` using round-robin selection across algorithms.
2. **Safe, bounded enrichment** (`adf_sentinel/brandwatch/enrich.py`): resolves A/AAAA records via `socket.getaddrinfo`; for candidates that resolve, queries `https://rdap.org/domain/<candidate>` for registration age/registrar, verifies TLS on port 443 (`ssl.create_default_context()`), and fetches `https://` (falling back to `http://`) to extract `<title>`, password/login forms, external script hosts, and favicon SHA-256 (compared against a cached baseline of each protected domain). Every HTTP, redirect (max 3 hops), favicon, and TLS step enforces an `ipaddress.is_global` SSRF guard and strict byte/timeout caps.
3. **State diffing & alerting** (`adf_sentinel/brandwatch/runner.py`): persists seen candidates and brand baselines to `state_file` (`<state_dir>/brandwatch.json`). Each resolving candidate emits an `adfs.alert/v1` finding (`category = "brand-impersonation"`, `basis = "inferred"`, `key = "brand|<candidate>"`) through the existing **Policy** (respecting `min_severity`, dedupe, hourly caps, and `kill_switch_file`) and **Outbox** channels on first sight, whenever its severity rises, or after `--rescan-days` (default `7`).

### Configuration

```toml
[brandwatch]
domains = ["example.com"]
keywords = ["login", "secure", "verify", "support", "account", "update", "signin"]
tlds = ["com", "net", "org", "co", "io", "my", "xyz", "top", "info", "online", "site", "click"]
max_candidates = 500
state_file = ""          # default: <state_dir>/brandwatch.json
timeout_s = 5
http_max_bytes = 200000
```

### Usage and scheduling

```bash
# Dry-run one scan, printing alert JSONL to stdout and summary JSON to stderr
python3 -m adf_sentinel brandwatch -c /etc/adf-sentinel/adf-sentinel.toml --no-notify

# Production one-shot run (delivers via configured channels, machine-only summary JSON on stdout)
python3 -m adf_sentinel brandwatch -c /etc/adf-sentinel/adf-sentinel.toml --json

# Ad-hoc domain override with tighter cap and forced rescan
python3 -m adf_sentinel brandwatch -c /etc/adf-sentinel/adf-sentinel.toml \
  --domains example.com,example.org --max-candidates 200 --rescan-days 0
```

Example daily `cron` entry (03:15 UTC):

```cron
15 3 * * * /usr/bin/python3 -m adf_sentinel brandwatch -c /etc/adf-sentinel/adf-sentinel.toml --json >> /var/log/adf-sentinel-brandwatch.log 2>&1
```

Example `systemd` oneshot service and daily timer (`/etc/systemd/system/adf-sentinel-brandwatch.{service,timer}`):

```ini
# adf-sentinel-brandwatch.service
[Unit]
Description=ADF Sentinel daily brand / phishing-domain watch
After=network-online.target

[Service]
Type=oneshot
User=adfsatch
ExecStart=/usr/bin/python3 -m adf_sentinel brandwatch -c /etc/adf-sentinel/adf-sentinel.toml --json

# adf-sentinel-brandwatch.timer
[Unit]
Description=Run ADF Sentinel brandwatch daily

[Timer]
OnCalendar=*-*-* 03:15:00 UTC
RandomizedDelaySec=15m
Persistent=true

[Install]
WantedBy=timers.target
```

### Scoring table

Only resolving candidates are scored. Weights sum additively, are clamped to `[0.0, 1.0]`, and rounded to 2 decimal places (`≥ 0.60` → `high`, `≥ 0.35` → `medium`, `< 0.35` → `low`):

| Signal | Weight | Condition |
| --- | --- | --- |
| `resolves` | `0.15` | Candidate returns ≥ 1 DNS A/AAAA address |
| `rdap_recent` | `0.25` / `0.10` | RDAP registration age `< 30` days (`0.25`) or `< 90` days (`0.10`), when known |
| `title_brand` | `0.20` | Page `<title>` contains the protected brand label (case-insensitive) or matches the baseline title |
| `favicon_match` | `0.25` | Candidate favicon SHA-256 matches the protected domain's baseline favicon |
| `password_form` | `0.15` | Page contains an `<input type="password">` or a login-looking `<form>` |
| `tls_brand` | `0.10` | Verified TLS certificate CN or SAN contains the brand label or a close lookalike (including decoded IDN punycode) |
| `multi_reason` | `0.05` | Candidate matched ≥ 2 distinct generation reasons (e.g. `combosquat` + `tld-swap`) |

### Ethical and network-scope note

`brandwatch` is strictly scoped to defensive monitoring of **your own** configured brand domains. It only looks up DNS records for bounded generated lookalike candidates (`≤ max_candidates`), only queries RDAP (`rdap.org`) and fetches the landing page `/` + favicon + TLS handshake of candidates that actually resolve to globally routable public IPs (refusing private/loopback/link-local/reserved addresses), and performs **no** port scanning, directory brute-forcing, credential submission, or vulnerability probing.

## Dashboard

![ADF Sentinel dashboard — alerts over time, category mix, campaign confidence, top sources and recent alerts](docs/dashboard.png)

ADF Sentinel includes a zero-dependency, read-only web dashboard (`adf_sentinel/dashboard/`) that visualizes alert trends directly from ADF Sentinel's own output files — every enabled `file` notification channel in `CONFIG`, any extra `--alerts PATH` JSONL files, plus `state_dir/decisions.jsonl` and `state_dir/status.json`. Alerts emitted by `adf_sentinel brandwatch` (`category = "brand-impersonation"`) written to any configured `file` channel appear automatically in the dashboard summary, timeseries, category breakdown, top sources/assets, and recent-alerts table.

```bash
python3 -m adf_sentinel dashboard -c examples/adf-sentinel.toml
# Bind an ephemeral port or include archived alert files:
python3 -m adf_sentinel dashboard -c examples/adf-sentinel.toml --port 0 --alerts ./archive-alerts.jsonl
```

**What it shows** (auto-refreshes every 30 s, with `24h` / `7d` / `all` range selector):

- **Summary cards**: total alerts, critical+high count, suppressed count (and top reason), active sources, and last alert UTC time.
- **Alerts over time**: responsive SVG stacked bar chart by severity (`critical` / `high` / `medium` / `low` / `info`) with hover tooltips (hourly buckets for `24h`, daily for `7d` / `all`).
- **By category**: horizontal breakdown bars (click any category to filter the recent-alerts table).
- **Campaigns**: confidence history trend SVG (with the `0.65` gate line) and table showing severity, confidence, variant, episodes, tools, stages, adaptation, source, and asset.
- **Top sources & top assets**: ranked tables of the top 10 sources and assets.
- **Recent alerts**: newest 50 alerts with category and severity filters.

**Read-only HTTP API** (`GET` only; `since` / `until` accept ISO-8601 UTC or epoch seconds; empty means all time):

- `GET /` — single-page HTML dashboard (inline CSS, no external fonts or CDN assets).
- `GET /static/app.js` — vanilla JS client (`Content-Type: text/javascript`).
- `GET /api/summary?since=&until=` — totals (`alerts`, `by_severity`, `by_category`, `suppressed`, `suppressed_reasons`, `active_sources`, `last_alert_utc`), `range`, `status` (`status.json`), and per-file `files` counts (`alerts`, `bad_lines`).
- `GET /api/timeseries?bucket=hour|day&since=&until=` — zero-filled buckets capped at 500 points (auto-switches `hour` → `day` or truncates to the last 500 buckets on long spans).
- `GET /api/top?dim=source|asset|category&limit=10&since=&until=` — ranked `[{name, count}]` list.
- `GET /api/campaigns?since=&until=` — chronological campaign alert rows with confidence, episode, tool, stage, adaptation, and variant features.
- `GET /api/alerts?limit=50&since=&until=&category=&severity=` — newest-first trimmed alert rows.

**Security & operational notes**:

- **Read-only & loopback by default**: binds `127.0.0.1:8787` by default and rejects non-`GET`/`HEAD` requests with `405`. Binding to a non-loopback `--host` prints a stderr warning because alert and telemetry data is sensitive; keep the server on loopback (or behind an authenticated reverse proxy / SSH tunnel).
- **Resilient per-request reads**: files are read on demand (up to the last 50,000 lines per file), tolerating missing files, empty files, malformed JSON lines, and unknown alert schemas without returning `500`.
- **Strict CSP & XSS defence**: `/` serves `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'` and `X-Content-Type-Options: nosniff`; all attacker-controlled alert strings are sanitised/redacted server-side and inserted exclusively via `textContent` on the client.

## What's new in v1.1

- **Agentic-framework fingerprints**: `artex`, `hexstrike`, `cyberstrikeai`, `pentagi`, `scopeweaver`, `antifox`, `spa-api-recon`, `reconprobe`, `norma`, `azure-toolkit` User-Agents (`tool-fingerprint`, class `offensive`) plus log-only `ai-agent-reader` clients (class `other`: Claude Code, QwenCode, KimiCLI, opencode, agent-zero) — values from [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) (MIT) and Corelight's ARTEX detection/hunting write-up.
- **New URI-pattern classes**: `framework-probe` (`artex-probe-…`, `zzz-nonexistent`, `OSPROBE_`, OAuth-callback probe, `ArtexProbe`) and `jwt-none` (unsigned `alg:none` JWTs). `sensitive-file` gains AI-assistant credential / MCP config paths (`.claude/.credentials.json`, `.claude/settings*.json`, `.mcp.json`, `.cursor/mcp*.json`, `.vscode/mcp.json`); `sqli` gains `sqli-file-write` (`INTO OUTFILE`, `general_log_file`, `SET GLOBAL general_log`).
- **Renamed** from AOF Watch: package `adf_sentinel`, schema `adfs.alert/v1`, headers `X-ADFS-*`, metadata `adfs_*` (ADF rule-pack `adf_*` metadata is still accepted).

## What's new in v1.0

- **Metronome penalty for `campaign`**: `≥ 3` inter-episode gaps with `pause_cv < campaign_metronome_cv` (0.15) multiply `think_time_pauses` by `campaign_metronome_penalty` (0.25), so fixed-cadence cron/DAST loops are not mistaken for think-time. New eval scenario `15_cron_metronome_two_stage`.
- **Campaign analysis throttle**: at most one `analyse()` per second per entity once its window holds more than 300 events — the 19.6k-event lab replay went from >180 s to ~9 s.

## What's new in v0.9

- **Time-boxed allowlist / suppression (`[[allowlist]]`, `[engine] allowlist_enabled`)**: suppress findings from authorised scanners, pentest teams, and partner integrations by CIDR, evidence User-Agent regex, asset, and category (AND semantics) with optional ISO-8601 `expires_utc`, auditing every suppression to `decisions.jsonl` as `allowlisted: <name>` without consuming policy rate caps or dedupe groups, and tracking per-entry match counts in `status.json` and `replay` summaries (plus `adf_sentinel allowlist list -c CONFIG`).

## What's new in v0.8

- **Evasion-resistant signals (`distributed` and `automation` detectors)**: adds two UA-agnostic detectors that catch rotating-IP sweeps and browser-UA-spoofing automation without relying on known scanner User-Agents — `distributed` aggregates 4xx-heavy reconnaissance across multiple entities hitting the same asset (`recon`, `medium`, `inferred`), and `automation` flags static-less HTTP bursts across distinct paths (`automation`, `low`, `inferred`), both independent of `campaign`.

## What's new in v0.3 (from v0.2)

- **Response-conditioned adaptation (`features.adaptation`)**: `campaign` now records HTTP `status` and `bytes` per window event (with backward-compatible checkpoint restoration for v0.1/v0.2 tuples), tracks each episode's *revealed paths* (`status` not in `{0, 403, 404}`), and counts distinct `(later_event_ts, revealed_path)` follow-ups in strictly later episodes (exact revisit, non-root path prefix drill-down, or method/query pivot) into `adaptation = min(1, adaptation_hits / 3)`.
- **Hardened `enum` stage (`campaign_enum_4xx_ratio`)**: touching `≥ campaign_stage_enum_paths` (10) distinct paths in an episode no longer qualifies as `enum` on ordinary 200-OK browsing; at least `campaign_enum_4xx_ratio` (default `0.5`) of the episode's HTTP responses with a numeric status must be 4xx (`400–499`).
- **Calibrated 7-part confidence**: confidence weights were re-balanced across `episodes` (`0.15`), `attack_episodes` (`0.25`), `tool_diversity` (`0.15`), `think_time_pauses` (`0.15`), `exploit_success` (`0.10`), `stages` (`0.10`), and `adaptation` (`0.10`) with `campaign_min_confidence` unchanged at `0.65`. A minimal 3-episode / 2-attack / 2-tool / 2-stage burst with no adaptation drops from `0.64` to `0.59` (below threshold), while response-conditioned follow-up or sustained progression clears `0.65`.

## What's new in v0.2

- **URI-pattern attack signals (`patterns` detector)**: access-log paths and queries are percent-decoded (up to 2 passes) and matched against `adf_sentinel/data/uri_patterns.toml` (`traversal`, `sensitive-file`, `null-byte`, `sqli`, `cmd-injection`, `xss`, `ssti-jndi`, `framework-probe`, `jwt-none`), emitting measured `attack-attempt` findings and feeding class-specific `probe:<class>` stage signals to `campaign` even without Suricata.
- **Stage-gated campaign detection**: both multi-tool and single-tool campaign rules now require progression across `≥ campaign_min_stages` (default `2`) of `enum`, `auth`, `probe:<class>`, `probe:signature`, and `impact`, machine-like think pauses (`think_time_pauses ≥ 0.5`), and `confidence ≥ campaign_min_confidence` (`0.65`) — preventing false positives on human pentesters running two tools minutes apart, single-class drive-by probes, or scheduled enumeration-only CI/DAST pipelines.
- **Tool hygiene & failed-auth signals**: `empty-ua` (and non-tool classes) no longer count toward campaign tool diversity, and failed authentication requests now feed `campaign` as `auth`-stage attack signals so `curl`-only agents probing payloads and logins are caught.

## Limitations

- **Phase 1 is notify-only**: ADF Sentinel alerts humans and external SOAR/ticketing systems; it does not enforce blocks or rate limits itself.
- **Campaign detection is inferred**: the `campaign` detector models temporal burst/pause rhythms and tool diversity. A sophisticated agent that spoofs browser User-Agents, runs through rotating residential proxies, and avoids known signatures can evade behavioral heuristics.
- **Access-log-only deployments cannot confirm exploit success**: without a network or application sensor (such as Suricata inspecting responses), ADF Sentinel can see reconnaissance, auth abuse, and `auth-success-after-failures`, but cannot see RCE output or data exfiltration inside HTTP bodies.
- **No TLS decryption or deep payload inspection**: ADF Sentinel reads local log files written by reverse proxies or sensors; it never captures packets or terminates TLS itself.

## Relationship to other tools and acknowledgements

ADF Sentinel was built after studying and evaluating **`commandctrl/adf`** (https://github.com/commandctrl/adf, MIT) — an agentic defensive framework published in December 2026. Its detector taxonomy (`tool-fingerprint`, `recon`, `auth-abuse`, `signature`, `sensor-health`, and the inferred `campaign`), the shape of its think-time campaign heuristic (episodes, adaptive gap, single-tool variant, confidence parts) and its default thresholds strongly informed this design and the defaults used here; its rule-metadata convention (`adf_category` / `adf_severity`) is accepted for interoperability with ADF rule packs. ADF Sentinel is an **independent implementation**, not a fork and not affiliated with or endorsed by that project: no code was copied (see `docs/credit-and-similarity.md` — 0.7% of substantive normalised lines are shared, all generic Python idioms).

The Suricata rule pack used in the live validation run (`docs/live-validation.md`) is `commandctrl/adf`'s `rules/adf-web.rules` (MIT, © its author); it is not redistributed in this repository.

Detection-content values: the agentic-framework user-agent fingerprints and probe markers added to `adf_sentinel/data/` (ARTEX, HexStrike, CyberStrikeAI, PentAGI, …, AI-assistant credential/MCP file paths, JWT `alg:none` probes, `OSPROBE_`) follow **`ThreatDefence/agentic-attack-detections`** (https://github.com/ThreatDefence/agentic-attack-detections, MIT) and Corelight's ARTEX detection/hunting write-up (Nov 2026).

ADF Sentinel also draws conceptual inspiration from established open-source host/network security telemetry tools (such as Suricata, Fail2ban, CrowdSec, and ElastAlert/Sigma-style detection pipelines), adapted specifically to the episodic burst-pause-adapt signature of LLM-driven offensive agents. It is an independent project with no affiliation to any of those projects or to any offensive framework mentioned as context.
