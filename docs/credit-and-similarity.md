# Credit and similarity check — `commandctrl/adf`

ADF Sentinel was built after studying and evaluating **`commandctrl/adf`**
(<https://github.com/commandctrl/adf>, MIT) — an agentic defensive framework published in
December 2026. This note records what was borrowed (design) and verifies what was not (code).

## Design credit

The following ideas and defaults in ADF Sentinel come straight from reading the ADF repo:

- the detector taxonomy: `tool-fingerprint`, `recon`, `auth-abuse`, `signature`, `sensor-health`,
  and the *inferred* `campaign` category (plus `attack-attempt` / `vuln-confirmed` /
  `exploit-success` as measured categories);
- the shape of the think-time **campaign heuristic**: episodes separated by LLM pauses, an
  adaptive episode gap, a single-tool variant, and the confidence parts (`episodes`,
  `attack_episodes`, `tool_diversity`, `think_time_pauses`, `exploit_success`);
- the default thresholds (recon 60 requests / 40 paths / 60 s; auth abuse 10 failures /
  5 usernames / 5 failures before success over 300 s; campaign 900 s window, 8 s gap, 4 s
  minimum, 3 episodes, 2 attack episodes, 2 tools);
- the rule-metadata convention (`adf_category` / `adf_severity`) — mirrored as
  `adfs_category` / `adfs_severity` and still accepted for interoperability with ADF rule packs;
- the policy defaults (dedupe 300 s / reminder 900 s / hourly caps 60 + 30 critical / kill
  switch file / `notify`-only phase 1 / `new`-`update`-`reminder` alert types).

The Suricata rule pack used in the live validation run (`docs/live-validation.md`) is ADF's
`rules/adf-web.rules` (MIT, © its author), loaded into the lab sensor as-is. It is not
redistributed in this repository.

## Code similarity check

`tools/similarity_check.py` compares ADF Sentinel's `adf_sentinel/` package with the whole ADF repo
(`adf/`, `tools/`, `tests/` — 23 files) by normalised non-comment lines and by
`difflib.SequenceMatcher` ratios per file pair. Reproduce with:

```bash
python3 tools/similarity_check.py --ours adf_sentinel --theirs /path/to/commandctrl/adf
```

Result (against ADF commit `f979489`, release 0.4.1):

| Metric | Value |
|---|---|
| our normalised lines (44 files) | 9,102 |
| their normalised lines (23 files) | 5,362 |
| **shared substantive lines (≥ 20 chars)** | **39 — 0.74 % of ours** |
| best file-pair ratio (difflib, normalised text) | 0.495 — both `__init__.py` (3-line docstring files) |
| next best | 0.229 (`__main__.py` vs their `__init__.py`), 0.124 (`redact.py`), then ≤ 0.053 |

The 39 shared lines are generic Python idioms and interface vocabulary, not algorithms:
`from __future__ import annotations`, `from collections import deque`, `if __name__ ==
"__main__":`, `except (TypeError, ValueError):`, `isinstance(cur, dict)` — plus names that
came with the design vocabulary (`class ConfigError(Exception)`, `class FileChannel(Channel)`,
`class StdoutChannel(Channel)`, `class _NoRedirect(urllib.request.HTTPRedirectHandler)`,
`"notify" | "suppress"`, `"new finding"`) and the Envoy access-log field names (a published
log format).

**Conclusion:** ADF Sentinel is an independent implementation — no file, function or block was
copied from `commandctrl/adf`; the similarity is at the level of the shared design vocabulary
credited above.
