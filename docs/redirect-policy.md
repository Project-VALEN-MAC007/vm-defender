# Redirect-only response policy

The engine supports `allow`, `monitor`, `redirect_web`, `redirect_ssh`, and
`redirect_telnet`. Configure exactly two risk thresholds:

```json
{"thresholds": {"monitor": 15, "redirect": 40}}
```

Values must satisfy `0 <= monitor < redirect <= 100`. Scores at or above the
redirect threshold continue to redirect, including the maximum score of 100.
HTTP uses the configured web profile; SSH and Telnet use Cowrie.

For an existing installation, back up the configuration and scoped nftables
table, stop the engine, replace the old thresholds with these two keys, deploy
the updated source and nftables template, validate the configuration, and
restart the engine and Dashboard. Use a timed rollback while applying firewall
changes. Old configuration keys are rejected to expose incomplete migrations.

IPv6 SSH/Telnet traffic is recorded as `monitor` with reason
`ipv6_shell_redirect_unsupported:monitor`, because the current adapter supports
IPv4 DNAT only. IPv6 HTTP can still use the Nginx map.

The firewall's network isolation and invalid-connection filtering remain in
place. Historical audit logs remain available; old actions in those logs do
not enable a current response feature. Dashboard destination summaries contain
only `real` and `honeypot`.

## Rule risk and overlapping rules

Each alert scores the Suricata priority of its classtype (1: +35, 2: +25, 3: +12),
adjusted by ET's `signature_severity` metadata: `Critical` scores at least +40;
`Informational` and `Minor` rules in the INFO, POLICY and HUNTING categories score
+5 and +10. When several rules match one request (same `flow_id` and `tx_id`),
only the highest score counts; later matches add nothing, or only the difference
if they score higher (reason `same_request_already_counted`). Alerts on a server
reply (EVE `direction: to_client`, or a SID in
`defender/suricata/et-open-response-sids.json`) are charged to the client, `dest_ip`.

## Operator policy (Dashboard)

`policy_path` (live: `/var/lib/trap/engine/policy.json`) holds what the Dashboard
saves; keys there replace the engine config values. Reloaded every cycle; a broken
file is ignored (`policy_reload_failed`) and the last good policy kept.

- `shell_allowlist`: networks that reach the real SSH/Telnet. Everyone else goes
  to Cowrie from the first connection (`defender/nftables/README.md`).
- `never_redirect`: networks that are only monitored, e.g. a shared NAT where one
  attacker would otherwise send every real user behind it to the honeypot.
  Decisions keep the scores and record `would_action`.
- `learning_mode`: no redirects at all, `would_action` on every held redirect.
  Use it for the first days on new rules, then run `tools/rule_noise_report.py`.
- `release`: "take this address out now" from the Dashboard. The engine removes it
  from the Nginx map, the nft redirect sets, its risk state and the gate, and logs
  `released`. Each request is applied once (`release-mark.json`).

## Suricata packet drops

When Suricata drops packets it misses attacks in that traffic, and the gate lets
those requests through. The engine reads Suricata `stats` records from eve.json
and writes `suricata-health.json`; a drop ratio of 1% or more is logged as
`suricata_drops` (at most every 5 minutes) and shown on the Dashboard.

## First request

Nginx holds risky requests (all but static GET/HEAD) for up to `gate_wait_ms`
(200 ms) and asks the Decision Engine's gate on 127.0.0.1:9191 whether that TCP
connection already got `redirect_web`. If so the same request goes to the
honeypot, so a one-shot exploit no longer reaches the real web first. The gate
fails open. See `docs/first-request-gate.md`.

## Scan-only signatures

Network scans are detected and alerted only. Signatures listed in
`scan_only_signatures` (default `[2017616]`, ET SCAN NETWORK Masscan) are
capped at `monitor` at every threshold; the decision reason ends with
`scan_only_policy:monitor`. Their score still counts, so a later attack from
the same source is redirected sooner. SSH frequent connections (2001219) and
LibSSH brute force (2006546) are not scan-only: they redirect to Cowrie as
described in the thesis. Add SIDs to the list to make them alert-only.

## Thresholds edited in the Dashboard

`thresholds_path` (live: `/var/lib/trap/engine/thresholds.json`) holds the
thresholds the Dashboard saves. When the file exists it overrides
`thresholds` in the engine config, which stays read-only under
`/etc/adaptive-defender`. The engine reloads it every cycle without losing
risk state; an invalid file is ignored (journald: `threshold_reload_failed`)
and the last good thresholds stay in use. Install with
`deploy/install-dashboard-helpers.sh`.

## Web redirect takes effect before it is logged

`systemctl reload nginx` only signals the nginx master, so a request that
arrives right after the reload can still be served with the old map. The
engine therefore waits after each map reload until nginx has at least one new
worker and every old worker is gone or titled `worker process is shutting
down` (old workers stop accepting at that point). It reads `/run/nginx.pid`
and `/proc`, polling every 50 ms for up to 5 s. The decision is written to
`decisions.jsonl` only after this, with:

- `nginx_ready`: `true` confirmed, `false` not confirmed within 5 s,
  `null` could not be checked (no pid file)
- `nginx_ready_seconds`: time from reload to confirmation

A `redirect_web` line with `nginx_ready: true` means requests from that source
reach the honeypot from that moment on.
