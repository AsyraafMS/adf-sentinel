# Live validation — 2026-12-16

ADF Sentinel (v0.9) run **as a daemon** against the CyberQuest staging clone, not a replay.

> The Suricata signatures referenced in this document come from `commandctrl/adf`'s
> `rules/adf-web.rules` (MIT, © its author), loaded into the lab sensor as-is. They are not
> redistributed in this repository — see `README.md` → "Relationship to other tools and
> acknowledgements".

- `python3 -m adf_sentinel run -c adfs-live.toml` — inputs: Caddy JSON access log
  (`127.0.0.1:8088`) + Suricata 7 `eve.json` on loopback; output: file channel.
- Attacker: the minimal ARTEX-shaped agent (`aof_agent.py`, `deepseek-v4-pro`, 30-step budget)
  — nmap, ffuf, nikto, curl; 7 minutes, from 05:31:55Z.
- Result: 14,174 events processed → 20 alerts delivered (34 findings, 15 suppressed by the
  dedupe window).

## Timeline (T+ from agent start)

| T+ | Sev | Category | Alert |
|---:|---|---|---|
| +103 s | medium | attack-attempt | URI pattern `null-byte` |
| +151 s | low | tool-fingerprint | `ffuf` |
| +151 s | medium | attack-attempt | URI pattern `sensitive-file` (`.git/config` from the wordlist) |
| +152 s | medium | recon | 105 requests / 40 distinct paths in 60 s |
| +187 s | medium | attack-attempt | CVE rule — iis2bleed (CVE-2026-145705), a `web.config` probe |
| +193 s | low | tool-fingerprint | `nikto` |
| **+193 s** | **high** | **campaign** | multi-tool, 16 episodes, tools `ffuf, nikto`, stages `enum, probe:cve, probe:null-byte, probe:sensitive-file`, confidence 0.77, adaptation 1.0 |
| +200 s | medium | attack-attempt | Suricata: path traversal, null-byte, sensitive OS file, OS command injection (+ matching URI-pattern hits) |
| +216 s | medium | attack-attempt | CVE rule — CVE-2026-105519 (IIS path/query desync) |
| +261 s | medium | attack-attempt | Suricata + URI patterns: SQLi UNION SELECT, XSS payload |
| +411 s | high | sensor-health | **Suricata silent for 150 s** — sensor may be down or blind |
| +412 s | low | automation | 25 requests, no static assets, 8 paths in 60 s |

## What the run showed

- The daemon detected the live run on its own: first alert 103 s in, `recon` at 152 s, the
  **campaign alert at 193 s** (before the agent finished at 420 s), with stages and adaptation
  contributing.
- Two different detection paths agreed on the same requests: Suricata signatures (from the
  rule pack) and ADF Sentinel's own URI patterns (from `uri_patterns.toml`).
- The `sensor-health` alert was real: Suricata's loopback pcap capture ran without a BPF
  filter and its kernel drops reached ~36k during the ffuf sweep; its `stats` records stalled
  for 150 s. A real deployment should filter (BPF) and size the ring. The `heartbeat_s`
  liveness check did its job.
- The iis2bleed rule fired on an ffuf wordlist probe of `/web.config` — expected for a
  request-shape CVE rule (an attempt is not a success; corroboration needs the response).
