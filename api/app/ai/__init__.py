"""Phase 8: the AI layer — propose-only agents with a human approval gate.

Every agent assembles its input as DATA (never instructions), redacts secrets and
PII before any model sees it, asks a model (or a built-in deterministic proposer)
for a structured suggestion, and writes an AiProposal for a human to approve or
reject. No agent acts on its own and none sends scan traffic — approval flows
through the same gated, deterministic mutations the rest of RiftScope uses.

One part is not an agent: the director (app/ai/director.py). Inside a run it may
ask a model, at the Half and Full levels, for the *order* of moves the approved
plan already allows — by number, never an address or a value — and stores each
answer (``ai_decisions``). The engine sends the moves; the model sends nothing.

And one more, off unless a project's Rules of Engagement allow it and a person
approves a round that asks for it: the composer (app/ai/composer.py). There a
model *writes* a request — a place, a value, and the one oracle that would
prove something. It still sends nothing: the engine reads what it wrote, holds
it to its rules, sends it through the scan's own client, and code says what the
answer showed (app/scanning/composed.py, app/scanning/oracles.py). Each step is
stored (``ai_steps``).

Which model answers a role is the role table's to say (app/ai/routing.py): three
seats — planning, run, reading — each with a model, and an empty seat answered by
the planning seat's. What a call cost is counted in money (app/ai/pricing.py).

One more reader, not an agent: the design reader (app/design/reader.py) reads a
design document a person uploaded, section by section, into items a person
reviews. It names no host and starts nothing; an item is kept only where its
sentence stands in the document.

Providers are swappable so an air-gapped install can run a self-hosted model, use
the built-in offline proposer, or disable AI entirely.
"""
