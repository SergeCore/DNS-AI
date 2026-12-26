# Monitoring engineering audit — 2026-12-26 (UTC+3 presentation)

Baseline: main 20dc55c50a6c649839d036b7b57adeecf4890cc0; generated
bf38a45d8dc0ca0486841db56c23c9a5ab2162ac. Production run 51880350642
completed at 04:57 UTC+3. The last three complete calendar days (23–25 Dec)
had four scheduled runs each, versus nine cron slots; the daily reputation
runs were delayed around seven hours. GitHub lists actual starts, not the
historical triggering cron, so matching older slots is explicitly inferred.
Empty elapsed windows are not proof of a specific discarded event.

The 25 Dec daily reputation attempt reported 18 VirusTotal requests, 17
confirmed IPs and zero errors; the following cycle had one request, zero
confirmed IPs and zero errors. The compiled source requires analysis freshness
within seven days for its checked-IP set; an old/future analysis date can
explain the discrepancy. No individual response is retained, so the exact
cause for that IP is not established. Provider credential health run
51094724914 had three PASS responses on 22 Dec, not proof of a later full audit.

Changes:
- Time-proportional charts, interrupted lines for missing samples, separate
  planned/queued/started/completed workflow timing, actual and unmatched runs.
- Encrypted per-IP/per-provider success ledger, current/active/historical
  threat counts, explicit unconfirmed requests, freshness and errors.
- Full attempts are distinct from full successes; partial runs retain the
  previous complete snapshot. The ledger starts at rollout; do not infer
  individual historical success dates. Timestamps are observation-cycle times,
  not provider response times where the compiled output lacks those.
- Previous published client IPs prioritized within retained audits; daily
  attempt recovered on a regular cycle after 24h if the daily cron did not run.
  RIPEstat report-only coverage supplement bounded to 32 IP including engine
  observations, up to 2 HTTP calls per IP, 100s selection deadline, stop on 429.
- The DNS engine, positive qualification policy, client feed formats and
  encrypted-state continuity remain unchanged. No old Core pipeline activation.

Quota: VirusTotal public 4/min and 500/day, compiled client sleeps 16s;
AbuseIPDB free 1000/day; ThreatFox community fair use; RIPEstat API fair use.
For current 18 registered IPs, 9 full scans would be 162 IP lookups per source
per day (conservative, typical cycles only check new addresses).
Account-wide consumption and other key clients are unknown; this is not
proof of remaining quota. No additional paid service.

Baseline generated feed: 308 identical Hosts/AdGuard pairs, 172 domains and
6 unique IPs, content revision 5ce98c9d336cfff9. The 90 latest historical rows are preserved, plus 12 earlier authentic rows
recovered from the 26 generated-branch snapshots (102 distinct timestamps).
The dated recovery JSON records each source commit; merge is idempotent and newer
public evidence wins on overlap. History is bounded at 2000, and a deliberate archive
migration is required before that threshold or publication size limit.
No generated branch changes are made by this source patch itself.

Acceptance: run the preflight suite and a no-publish production run before
claiming compiled-provider runtime acceptance. A source change is not evidence
a generated publication happened; verify actual workflow and feed revision.

Public references:
- https://github.com/SergeCore/DNS-AI/actions/runs/51880350642
- https://github.com/SergeCore/DNS-AI/actions/runs/51094724914
- https://docs.virustotal.com/reference/public-vs-premium-api
- https://www.abuseipdb.com/pricing
- https://threatfox.abuse.ch/api
- https://stat.ripe.net/docs/data-api/ripestat-data-api
