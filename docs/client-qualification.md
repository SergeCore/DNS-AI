# Client qualification and publication

The retained engine inventory is **not** a working client feed. The public
AdGuard and hosts URLs are the exact intersection of the retained mappings
and positive qualification evidence. Current evidence: 308 distinct pairs,
172 domains, four TLS checks on SergePc on 22–23 December 2026. Other pairs
remain outside both client lists; 289 of 597 failed all four checks and 41
domains had no confirmed alternative. The checks do not constitute an
application-level test or confirmed Belarus/Russia routes.

Every production cycle applies the same admission policy, validates the
resulting feeds against that policy, and publishes them atomically using the
existing URLs and unchanged manifest format. The full engine inventory and
historical state are retained encrypted, with a separate continuity binding.
The dashboard gives the candidate, working and excluded counts separately.

The positive qualification policy is conservative: new/previously failing
entries remain excluded until compatible positive evidence is incorporated.
GitHub-runner availability is not interchangeable with local/regional evidence.
The local qualification snapshot is dated; delayed requalification is shown
as stale, never as a recent observation. Automatic promotion on a reliable
regional route remains a separate acceptance requirement.

Dashboard contract: published and excluded mappings are counts, not a success
percentage. Service coverage has separate candidate and admitted counts; unknown
historical breakdowns are shown as missing. Native engine observations remain
separate. The history chart records the actual engine TLS sample and its success
and failure totals per cycle; legacy projection rows retain their publication
count and are migrated from misleading quarantine/checked values. The security
panels distinguish current provider access, historical registry evidence and
unknown results. The cycle block displays the actual stage-start and prepared
UTC timestamps in UTC+3 and links to the Actions run; latest generated
is only updated after successful atomic publication. Provider full-retained
sweeps run daily, while ordinary cycles may have no new IPs to query.

The observatory preserves the last completed provider result when a later cycle
performs no queries; timestamps refer to the measurement cycle, not individual
request times. It reports exact set additions/removals versus the previous client
publication, previous versus current TLS samples (different sampled cohorts may
not be directly comparable), and separate current audit coverage history.
A dated historical candidate breakdown may be shown until a new full breakdown
is produced; it must not be presented as the current candidate count.

The production workflow also performs a bounded TLS-only audit, prioritizing up
to 400 previously admitted candidates (308 at the time of this change) before
a rotating sample of up to 24 excluded engine-retained candidates. It uses
normal hostname/certificate verification, no HTTP requests or credentials, one
connection at a time per IP, 8 workers and a ten-minute global deadline. Counts
include attempted, successful, failed and deferred; no per-pair telemetry is
published. Previously admitted regional mappings are not revoked by an isolated
GitHub Runner failure. New client additions require both the existing positive
policy and a fresh successful Runner TLS handshake; excluded candidates are
never promoted on runner evidence alone. The engine's encrypted state and
regular decision logic remain untouched. Provider limits remain independent.
