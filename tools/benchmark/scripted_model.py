#!/usr/bin/env python3
"""A stand-in for a model: rules behind an OpenAI-compatible address.

It is here to check the *plumbing* of a model that writes requests
(``api/app/ai/composer.py``) on a running RiftScope, with no model and no
key: that a round can ask for it, that each step is read, screened, sent,
judged and stored, and that the screens count it.

**It is not a model, and what it finds says nothing about what a model
adds.** It reads the case file it is handed and applies a dozen fixed rules
— a place called ``dest`` is tried for a redirect, one called ``file`` for a
path that climbs. Rules like these are what the engine's own tests already
are. A result with it must never be read as the comparison
``compare.py`` is for.

    python3 tools/benchmark/scripted_model.py --port 8791

Then, in a RiftScope started with::

    RS_AI_MODE=self_hosted RS_AI_BASE_URL=http://127.0.0.1:8791/v1
    RS_AI_MODEL=scripted RS_AI_LEVEL=full

switch on *A model may write requests* for a project, and put the family
*Requests a model writes* into a round (``run.py --model-requests`` does
both for the benchmark's own project).

Every other question a RiftScope asks it — a round's design, the order of a
run's moves, a finding's rating — is answered with an empty object, which
each asker takes as no answer and falls back from.

Standard library only. It listens on loopback and keeps nothing.
"""

from __future__ import annotations

import argparse
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# What a name suggests, as (words of the name, the step to write). A step is
# written for the first rule that fits a place nothing was tried at yet.
RULES: tuple[tuple[tuple[str, ...], dict], ...] = (
    (
        ("dest", "to", "next", "url", "redirect", "return", "goto"),
        {"value": "{elsewhere}", "oracle": "sent_to"},
    ),
    (
        ("file", "path", "template", "doc"),
        {"value": "../../../../../../../../etc/passwd", "oracle": "file_signature"},
    ),
    (
        ("name", "title", "greeting", "subject"),
        {"value": "{{{a}*{b}}}", "oracle": "arithmetic"},
    ),
    (
        ("code", "q", "query", "search", "term"),
        {"value": '{marker}"><i>', "oracle": "written_back"},
    ),
    (
        ("status", "id", "sort", "filter", "category"),
        {"value": "x'", "oracle": "database_error"},
    ),
)
# Requests of its own, for a case whose address is one of these. Each is a
# property an application should not take from the body.
WRITES: tuple[tuple[str, dict], ...] = (
    (
        r"/api/accounts$",
        {
            "request": {
                "method": "POST",
                "path": "/api/accounts",
                "kind": "json",
                "name": "tier",
                "fields": {"name": "scripted-new", "password": "Scripted-pass-1"},
            },
            "value": "staff",
            "oracle": "change_taken",
            "claim": "property_not_offered",
        },
    ),
    (
        r"/api/parcels/[^/]+/declare$",
        {"value": "-5", "oracle": "change_taken", "claim": "value_out_of_range"},
    ),
)


def step_for(prompt: str) -> dict:
    """The next step for a composer's case file."""
    case = re.search(r"The case: (\w+) (\S+)", prompt)
    listed = re.search(r"label=places>>>\n(.*?)\n<<<END", prompt, re.S)
    tried = re.search(r"label=steps>>>\n(.*?)\n<<<END", prompt, re.S)
    done = tried.group(1) if tried else ""
    both_keys = "Both keys are held" in prompt
    names: list[tuple[int, str]] = []
    for line in (listed.group(1) if listed else "").splitlines():
        found = re.match(r"(\d+): path=\S* name=(.*)$", line)
        if found:
            names.append((int(found.group(1)), found.group(2).strip().lower()))
    if not both_keys:
        # Without both keys: ask the first place as the other account, once.
        if names and "served_to_another" not in done:
            return {"place": names[0][0], "oracle": "served_to_another", "other": -1,
                    "why": "is it served to someone who is not signed in?"}  # fmt: skip
        return {"done": True, "why": "nothing more without both keys"}
    path = case.group(2) if case else ""
    for pattern, write in WRITES:
        if re.search(pattern, path) and f'"oracle":"{write["oracle"]}"' not in done:
            if "request" not in write and names:
                return {
                    "place": names[0][0],
                    **write,
                    "why": "a value outside what the field holds",
                }
            if "request" in write:
                return {**write, "why": "a property the page does not send"}
    for number, name in names:
        if f'"place":{number},' in done or f'"place":{number}}}' in done:
            continue
        words = set(re.findall(r"[a-z]+", name))
        for hints, write in RULES:
            if words & set(hints):
                return {"place": number, **write, "why": f"'{name}' suggests it"}
    return {"done": True, "why": "no rule of mine fits what is left"}


class Model(BaseHTTPRequestHandler):
    def log_message(self, *args) -> None:  # quiet
        pass

    def do_POST(self) -> None:
        try:
            length = min(int(self.headers.get("Content-Length") or 0), 2_000_000)
            asked = json.loads(self.rfile.read(length) or b"{}")
            messages = asked.get("messages") or []
            system = next((m.get("content", "") for m in messages if m.get("role") == "system"), "")
            user = next((m.get("content", "") for m in messages if m.get("role") == "user"), "")
        except (ValueError, OSError, AttributeError):
            system, user = "", ""
        # Only the composer's case file is answered; every other asker is
        # given nothing to take, and falls back to its own built-in form.
        writes = "You work on one CASE at a time" in str(system)
        answer = step_for(str(user)) if writes else {}
        body = json.dumps(
            {
                "id": "scripted",
                "model": "scripted",
                "choices": [
                    {
                        "index": 0,
                        "finish_reason": "stop",
                        "message": {"role": "assistant", "content": json.dumps(answer)},
                    }
                ],
                "usage": {
                    "prompt_tokens": (len(str(system)) + len(str(user))) // 4,
                    "completion_tokens": len(json.dumps(answer)) // 4,
                },
            }
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # a settings test asks whether anybody is there
        body = json.dumps(
            {"object": "list", "data": [{"id": "scripted", "object": "model"}]}
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--port", type=int, default=8791)
    args = ap.parse_args()
    ThreadingHTTPServer(("127.0.0.1", args.port), Model).serve_forever()


if __name__ == "__main__":
    main()
