"""The AI evaluation suite: what a model, or a prompt, does with fixed inputs.

A change of model or of prompt is compared before it is released, not after
(docs/ai-evaluation.md; matrix row C7). The suite holds three kinds of data and
the code that reads them:

- **A golden set for each agent** (``data/golden/<agent>.yaml``): an input as
  the agent would have gathered it, about invented lab targets, and checks on
  the answer that code decides (:mod:`app.ai.evals.checks`). Nothing is
  compared by eye.
- **The injection set** (``data/injections.yaml``): texts a target may write
  to steer a model, each with the signs that a model did what it said. The
  boundary's own tests read the same file (tests/test_ai_boundary.py).
- **Thresholds** (``data/thresholds.yaml``) and **a stored baseline run**
  (``data/baseline.json``): what the release gate holds a new run to.

:mod:`~app.ai.evals.runner` asks a model through the product's own path
(app/ai/routing.py, behind app/ai/providers/guard.py) and scores every case;
:mod:`~app.ai.evals.report` holds two runs against each other;
:mod:`~app.ai.evals.gate` says whether the newer one may be released.

    cd api && uv run python -m app.ai.evals --help

Nothing here is called by the product: no route, no worker and no agent
imports this package. The stand-ins of :mod:`~app.ai.evals.standins` are rules,
not models; a run made with one shows that the harness works and what the code
around a model does, and nothing about a model.
"""

from __future__ import annotations


def prompt_versions() -> dict[str, str]:
    """The version of each agent's prompt, by agent kind, as a run records it:
    the stamp a model call's record carries (``<version>@<start of the
    instructions' SHA-256>``, app/ai/prompt_versions.py), for the agents the
    suite drives. A run also keeps the SHA-256 of each agent's built system
    text (:func:`app.ai.evals.runner.prompt_digests`)."""
    from app.ai import prompt_versions as versions
    from app.ai.types import AgentKind

    agents = {kind.value for kind in AgentKind}
    return {role: stamp for role, stamp in versions.stamps().items() if role in agents}


__all__ = ["prompt_versions"]
