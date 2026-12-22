# DNS-AI by SergeCore

DNS aggregation, validation and automated rule distribution for hosts and AdGuard-compatible clients.

## Status

Migration in progress. This repository does not yet publish production DNS lists. Existing subscriptions remain unchanged during verification.

The public repository will provide versioned rule files, release integrity information, and a public status dashboard after validation. The original source repository remains private.

Upstream source: [RussiaFancyLists](https://github.com/Noktomezo/RussiaFancyLists).

## Observatory preview

[Open the historical dashboard preview](https://github.com/SergeCore/DNS-AI/tree/integration/dashboard-preview) — original charts and aggregate history from the last preserved snapshot (3 December 2026). This is not a current production publication.

[Provider health check](https://github.com/SergeCore/DNS-AI/actions/runs/51094724914) · [Compiled shadow workflow](https://github.com/SergeCore/DNS-AI/actions/workflows/compiled-shadow.yml)

The encrypted compiled engine and historical seed have been uploaded and successfully decrypted by the public runner. The first two live shadow runs failed within the compiled decision stage. A hardened diagnostic shadow is underway. No production schedule or validated public feed has been enabled. A public release must pass an explicit allowlist, semantic feed/aggregate checks and ciphertext integrity verification before upload; restored state must match the preceding public snapshot. The existing subscriptions remain unchanged.

[Encrypted distribution](https://github.com/SergeCore/DNS-AI/tree/engine-distribution) · [First shadow run](https://github.com/SergeCore/DNS-AI/actions/runs/51104941734) · [Diagnostic shadow](https://github.com/SergeCore/DNS-AI/actions/runs/51106528639) · [Gated lifecycle workflow](https://github.com/SergeCore/DNS-AI/actions/workflows/production.yml)

The public workflow and publication adapter are visible; the engine's original source and raw lifecycle history are not. Regional availability remains unverified without a trusted measurement node.
