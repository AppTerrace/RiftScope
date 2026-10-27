"""Phase 8: the AI layer — propose-only agents with a human approval gate.

Every agent assembles its input as DATA (never instructions), redacts secrets and
PII before any model sees it, asks a model (or a built-in deterministic proposer)
for a structured suggestion, and writes an AiProposal for a human to approve or
reject. The AI never acts on its own and never sends scan traffic — approval flows
through the same gated, deterministic mutations the rest of RiftScope uses.

Providers are swappable so an air-gapped install can run a self-hosted model, use
the built-in offline proposer, or disable AI entirely.
"""
