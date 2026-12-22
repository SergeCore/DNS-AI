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
