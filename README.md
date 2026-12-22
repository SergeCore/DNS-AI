# DNS-AI by SergeCore

DNS aggregation, validation and automated rule distribution for hosts and AdGuard-compatible clients.

## Status and subscriptions

The public GitHub Actions runtime runs the existing compiled DNS lifecycle, independently validates its public output, and publishes versioned lists and aggregate monitoring to the `generated` branch. The engine's original source and raw lifecycle history remain private; the runtime bundle and evolving state are encrypted.

- [AdGuard subscription](https://raw.githubusercontent.com/SergeCore/DNS-AI/generated/lists/adguard.txt)
- [Hosts subscription](https://raw.githubusercontent.com/SergeCore/DNS-AI/generated/lists/hosts)
- [Live observatory](https://github.com/SergeCore/DNS-AI/tree/generated)
- [Latest aggregate metrics](https://github.com/SergeCore/DNS-AI/blob/generated/monitoring/latest.json)
- [Publication integrity manifest](https://github.com/SergeCore/DNS-AI/blob/generated/publication.json)
- [DNS lifecycle runs](https://github.com/SergeCore/DNS-AI/actions/workflows/production.yml)

The lifecycle is scheduled every three hours, one hour after the upstream cadence, with an additional full retained-IP reputation sweep at 05:15 UTC. GitHub-hosted scheduling may be delayed. Unverified results are not silently admitted; if a cycle cannot pass its integrity gates, the previous public snapshot remains available. Regional availability in Belarus and Russia still requires a trusted local measurement node.

Upstream source: [RussiaFancyLists](https://github.com/Noktomezo/RussiaFancyLists).

## Verification and history

- [Public runtime preflight](https://github.com/SergeCore/DNS-AI/actions/workflows/preflight.yml)
- [Compiled shadow acceptance](https://github.com/SergeCore/DNS-AI/actions/runs/51141495056)
- [Lifecycle dry-run acceptance](https://github.com/SergeCore/DNS-AI/actions/runs/51142955905)
- [First validated publication](https://github.com/SergeCore/DNS-AI/actions/runs/51144403803)
- [Restored-state publication](https://github.com/SergeCore/DNS-AI/actions/runs/51146078423)
- [Provider credential health](https://github.com/SergeCore/DNS-AI/actions/workflows/provider-health.yml)
- [Encrypted engine distribution](https://github.com/SergeCore/DNS-AI/tree/engine-distribution)
- [Historical observatory preview, 3 December 2026](https://github.com/SergeCore/DNS-AI/tree/integration/dashboard-preview) (not the current status)

Public release files are allowlisted and checked for semantic consistency, artifact hashes and encrypted-state integrity. The publication job independently revalidates the download and verifies the new branch after pushing. The next cycle must restore the preceding published state; initial bootstrap is explicitly permitted only when no prior publication exists.
