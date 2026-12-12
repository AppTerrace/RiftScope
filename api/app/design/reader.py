"""Reading a design document, section by section.

**Who reads.** The reading seat's model (app/ai/routing.py) where one is
configured, licensed, allowed by the AI level and the month's cap — and
where the document may go to it. A design document is the customer's: it is
read by a model *outside the installation* (a hosted one, or a self-hosted
one at a public address) only where the project says so
(``projects.allow_design_to_model``, off by default). A model inside the
network may read it either way. Everywhere else the **built-in reader**
answers, and the document says why.

**One call a section, and nothing kept between calls.** Each call is handed
the same fixed rules (so a provider may keep them) and one section, fenced
as data, masked by the AI layer's redaction and the project's own
credentials. The answer is a list of items (app/design/items.py) held to a
schema where the provider can, and then checked by code: an item whose
sentence is not in the section is dropped and counted.

**What a model can do here**: say what a section says. It names no host,
starts nothing, approves nothing. What it writes is a list a person reviews.

**The built-in reader** calls no model. It lists the sentences that hold a
rule word — must, only, never, at most, between — under the kind the word
suggests, for a person to turn into rules. It is coarse on purpose: a
sentence it lists is a sentence of the document, and nothing else.

**The job.** A document is read in the background (queued at upload, and
again when a person asks): by the API's own threads where it runs the scans
itself, by the worker otherwise. A section that was read is stored at once,
so a job that is interrupted goes on where it stopped.
"""

from __future__ import annotations

import logging
import re
import secrets
import threading
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session, undefer

from app.ai import levels, prompts, routing
from app.ai.boundary import NO_PROJECT, Boundary
from app.ai.boundary import of as boundary_of
from app.ai.providers import (
    MODEL_MODES,
    AiConfigError,
    ProviderError,
    current_mode,
    model_provider,
    public_address_of,
)
from app.ai.providers.base import AiMode
from app.design import items as design_items
from app.design import sections as design_sections
from app.models import DesignDocument, DesignItem, DesignSection, Project

log = logging.getLogger("riftscope.design.reader")

NONE, QUEUED, READING, READ, FAILED = "none", "queued", "reading", "read", "failed"
PENDING, CARRIED = "pending", "carried"
MODEL, BUILT_IN = "model", "built-in"

# Sections asked of a model at once, and documents read at once.
PARALLEL = 4
MAX_DOCUMENTS = 2
MAX_OUTPUT_TOKENS = 3000
# Sentences the built-in reader lists for one section.
MAX_BUILT_IN = 25

RULES = """\
You are a component of RiftScope, a tool for AUTHORIZED penetration testing. The owner \
of an application has given its testers the application's design document. You are \
handed ONE SECTION of it. Your one task is to write down what that section says the \
application does and must hold to, so that a person can review it and a tester can \
check it. You do not test anything, you name no host, and nothing you write is acted \
on before a person has approved it.

Write an ITEM for each thing the section states. An item is one of these kinds:
- function: something the application does ("customers track a parcel"). Give its \
"method" and "path" only where the section writes them.
- role: a kind of user ("Desk staff"). Put its name in "role".
- permission: who may or may not do something. "role" is who; "function" is what, in \
the section's words; "rule" is "only" (nobody but that role may), "allow" or "deny".
- ownership: whose an object is ("a customer sees only their own parcels"). "role" is \
the owner; "function" is the object or what is done with it; "rule" is "own".
- input_rule: what a field may hold, or who may set it. "field" is its name; "rule" is \
one of min, max, length_min, length_max, one_of, format, required, set_only_by; \
"value" is the bound, the values separated by commas, or the role.
- flow: steps in an order. "rule" is "before" or "once"; "value" is the step that \
must come first, where there is one.
- limit: how often, how many, how long. "rule" is at_most, once or expires; "value" \
is the number with its unit.
- integration: what the application calls or takes in from outside (a webhook, an \
upload, an import by address, an e-mail). "rule" is calls_out, upload, import, email \
or callback.
- technology: what it is built with ("sessions are JWT"). Put it in "value".

For EVERY item:
- "statement" is the thing in one plain sentence of your own.
- "quote" is the sentence of the section it comes from, COPIED WORD FOR WORD. Code \
looks your quote up in the section; an item whose quote is not there is thrown away. \
Do not shorten it with dots, do not correct it, do not join two sentences.
- A part that the section does not give is the empty string "". Never guess an \
address, a field's name or a number.

Write only what the section states. A heading, an example, a history of changes, a \
table of contents is not an item. A section that states nothing has no items: \
{"items": []} is a good answer. Do not write what would be wise for an application \
to do; write what this one is said to do.

{data_rule}

Respond with ONLY one JSON object of this shape. No prose, no markdown:
{"items": [{"kind": "...", "statement": "...", "quote": "...", "role": "", \
"method": "", "path": "", "function": "", "field": "", "rule": "", "value": ""}]}""".replace(
    "{data_rule}", prompts.DATA_RULE
)


@dataclass(frozen=True)
class Who:
    """Who reads a document, and — where a model is configured and the
    built-in reader answers all the same — why."""

    by: str
    note: str = ""
    # Whether what is read leaves the installation.
    leaves: bool = False
    # What a call to the model may carry and where it may go
    # (app/ai/boundary.py). Not part of who reads: two answers that differ
    # only here are the same answer.
    bound: Boundary = field(default=NO_PROJECT, compare=False)


def leaves_installation(settings: Any) -> bool:
    """Whether a call of the reading seat goes outside the installation: to
    a hosted model, or to a self-hosted one at a public address."""
    at = routing.route(settings, routing.DESIGN_READER).settings
    try:
        mode = current_mode(at)
    except AiConfigError:
        return False
    if mode == AiMode.HOSTED:
        return True
    return mode == AiMode.SELF_HOSTED and bool(public_address_of(at.ai_base_url or ""))


def who_reads(db: Session, project_id: uuid.UUID) -> Who:
    """Who would read a design document of this project now."""
    from app import entitlements
    from app.ai import service

    settings = service.settings_for(db)
    try:
        mode = current_mode(settings)
    except AiConfigError as e:
        return Who(BUILT_IN, f"the AI layer is misconfigured ({str(e)[:160]})")
    if mode not in MODEL_MODES:
        return Who(BUILT_IN)
    if not entitlements.current(db).has(entitlements.Feature.AI_MODELS):
        return Who(BUILT_IN, "the license does not include model-backed work")
    level = service.level_for(db, settings, project_id)
    if level == levels.AiLevel.NONE:
        return Who(BUILT_IN, "the AI level is No AI")
    month = service.month_spend(db, settings, project_id)
    if month["reached"]:
        return Who(BUILT_IN, service.cap_says(month))
    leaves = leaves_installation(settings)
    project = db.get(Project, project_id)
    if leaves and not bool(getattr(project, "allow_design_to_model", False)):
        return Who(
            BUILT_IN,
            "the project does not let a design document be read by a model outside the "
            "installation",
            leaves=True,
        )
    # A section a model inside the installation declines goes to one outside
    # only where the project lets its design documents leave (ADR 0015).
    allowed = bool(getattr(project, "allow_design_to_model", False))
    return Who(MODEL, leaves=leaves, bound=boundary_of(db, project_id, may_leave=allowed))


# ── one section ──────────────────────────────────────────────────────────────


@dataclass
class Outcome:
    """What reading one section gave."""

    items: list[design_items.Item] = field(default_factory=list)
    by: str = BUILT_IN
    mode: str = ""
    model: str = ""
    seat: str = ""
    usage: dict[str, int] = field(default_factory=dict)
    dropped: int = 0
    fell_back: str = ""


def prompt_for(filename: str, title: str, page: int, text: str) -> tuple[str, str, int]:
    """(system, user, how much of the system text never changes) for one
    section. The section — the document's name and the section's title with
    it, which the customer wrote too — is fenced as data."""
    nonce = secrets.token_hex(6)
    system, fixed = prompts.split_system(RULES, nonce)
    where = f"{title}" + (f" (page {page})" if page else "")
    user = "\n\n".join(
        [
            prompts.fence(nonce, "document", filename[:200]),
            prompts.fence(nonce, "section-title", where[:400]),
            prompts.fence(nonce, "section", text),
        ]
    )
    return system, user, fixed


def ask_model(
    settings: Any,
    filename: str,
    title: str,
    page: int,
    text: str,
    bound: Boundary = NO_PROJECT,
) -> Outcome:
    """One section, read by the reading seat's model. ``text`` is the section
    as the model may see it (masked). Raises ProviderError."""
    system, user, fixed = prompt_for(filename, title, page, text)
    asked = routing.ask(
        settings,
        routing.DESIGN_READER,
        lambda at: model_provider(at),  # this module's, as a test may replace it
        system,
        user,
        boundary=bound,
        max_tokens=MAX_OUTPUT_TOKENS,
        schema=design_items.ANSWER_SCHEMA,
        fixed=fixed,
    )
    cleaned = design_items.clean(asked.gen.data, text)
    return Outcome(
        items=cleaned.items,
        by=MODEL,
        mode=str(getattr(asked.gen.mode, "value", asked.gen.mode)),
        model=asked.gen.model or asked.route.model,
        seat=asked.route.seat.value,
        usage=asked.usage(),
        dropped=cleaned.dropped,
    )


_SENTENCE = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9\"'(\[])|\n{2,}|\n(?=\s*[-*•|])")
_ENDPOINT = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE)\s+(/[^\s|,;)\"'`<>]*)")

# A word that marks a rule, by the kind of rule it most often marks. The
# first that matches a sentence decides; a sentence with none is not listed.
_SIGNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        design_items.OWNERSHIP,
        "own",
        re.compile(r"\b(their own|his own|her own|its own|belongs? to|owner of)\b", re.I),
    ),
    (
        design_items.INPUT_RULE,
        "",
        re.compile(
            r"\b(at least|at most|no more than|no less than|between \S+ and|maximum|minimum|"
            r"greater than|less than|or more|or less|or fewer|must be|must contain|"
            r"must not contain|characters long|"
            r"digits|mandatory|is required|are required|format)\b",
            re.I,
        ),
    ),
    (
        design_items.LIMIT,
        "",
        re.compile(
            r"\b(once|only one|per (day|hour|minute|user|account|order)|attempts?|locked?|"
            r"expires?|valid for|rate limit|times)\b",
            re.I,
        ),
    ),
    (
        design_items.PERMISSION,
        "",
        re.compile(
            r"\b(only|must not|may not|cannot|can not|not allowed|not permitted|restricted to|"
            r"authori[sz]ed|permission|is allowed to|are allowed to|may (view|see|edit|create|"
            r"delete|change|open|approve)|can (view|see|edit|create|delete|change|open|approve))\b",
            re.I,
        ),
    ),
    (
        design_items.INTEGRATION,
        "",
        re.compile(
            r"\b(webhook|callback|uploads?|imports?|e-?mail|sms|third[- ]party|"
            r"external (service|system|api)|api key|sso|oauth|payment gateway)\b",
            re.I,
        ),
    ),
    (
        design_items.FLOW,
        "",
        re.compile(r"\b(before|after|then|first|until|once .* (is|has)|step \d)\b", re.I),
    ),
)


_VERB = (
    r"(?:may|can|must|open|opens|see|sees|read|reads|view|views|access|accesses|change|"
    r"changes|edit|edits|create|creates|delete|deletes|approve|approves|set|sets|are|is|have|has)"
)
# "Only desk staff open …": who alone may.
_ONLY_ROLE = re.compile(rf"^Only (?:the |an? )?([A-Za-z][A-Za-z \-]{{1,40}}?) {_VERB}\b")
# "A customer sees only their own …": whose it is.
_OWN_ROLE = re.compile(
    rf"^(?:An? |The |Each |Every )?([A-Za-z][A-Za-z \-]{{1,40}}?) {_VERB}\b.*"
    r"\b(?:their|his|her|its) own\b",
    re.I,
)
_ONLY_OWNER = re.compile(r"\bonly (?:its|the|their) owner\b", re.I)


def _named(kind: str, sentence: str) -> dict[str, str]:
    """What a sentence plainly says of who a rule is about: the role in
    "Only X may …" and "An X sees only their own …". Nothing is guessed: a
    sentence written another way names nobody."""
    if kind == design_items.PERMISSION:
        only = _ONLY_ROLE.match(sentence)
        if only:
            return {"role": only.group(1).strip(), "rule": "only"}
    if kind == design_items.OWNERSHIP:
        own = _OWN_ROLE.match(sentence)
        if own:
            return {"role": own.group(1).strip(), "rule": "own"}
    return {}


def built_in(text: str) -> list[design_items.Item]:
    """The built-in reader: the sentences of a section that hold a rule
    word, each under the kind the word suggests, with the sentence itself as
    statement and quote; and the addresses the section writes out. For a
    person to turn into rules. No model."""
    out: list[design_items.Item] = []
    seen: set[str] = set()
    for raw in _SENTENCE.split(text):
        sentence = re.sub(r"\s+", " ", raw).strip(" -*•|\t")
        if not 15 <= len(sentence) <= design_items.MAX_QUOTE:
            continue
        key = design_sections.normalized(sentence)
        if key in seen:
            continue
        endpoint = _ENDPOINT.search(sentence)
        kind, rule = "", ""
        if _ONLY_OWNER.search(sentence):
            kind, rule = design_items.OWNERSHIP, "own"
        for candidate, its_rule, sign in _SIGNS if not kind else ():
            if sign.search(sentence):
                kind, rule = candidate, its_rule
                break
        if not kind and endpoint:
            kind = design_items.FUNCTION
        if not kind:
            continue
        seen.add(key)
        parts: dict[str, str] = {"rule": rule} if rule else {}
        parts.update(_named(kind, sentence))
        if endpoint:
            parts.update(method=endpoint.group(1), path=endpoint.group(2))
        out.append(
            design_items.Item(
                kind,
                sentence[: design_items.MAX_STATEMENT],
                sentence,
                design_items.clean_attributes(kind, parts),
            )
        )
        if len(out) >= MAX_BUILT_IN:
            break
    return out


def read_section(
    who: Who, settings: Any, filename: str, title: str, page: int, text: str
) -> Outcome:
    """One section, by whoever reads. A model that does not answer hands the
    section to the built-in reader, and the outcome says why."""
    if who.by == MODEL:
        try:
            return ask_model(settings, filename, title, page, text, who.bound)
        except ProviderError as e:
            fell_back = f"the model did not answer ({type(e).__name__})"
        except Exception as e:  # a reader that breaks reads with the built-in one
            log.exception("the design reader's model call failed")
            fell_back = f"the model could not be asked ({type(e).__name__})"
        return Outcome(items=built_in(text), by=BUILT_IN, fell_back=fell_back)
    return Outcome(items=built_in(text), by=BUILT_IN)


# ── a document ───────────────────────────────────────────────────────────────

SessionFactory = Callable[[], Session]


def next_number(db: Session, target_id: uuid.UUID) -> int:
    highest = db.scalar(
        select(func.max(DesignItem.number)).where(DesignItem.target_id == target_id)
    )
    return int(highest or 0) + 1


def store(db: Session, document: DesignDocument, section: DesignSection, got: Outcome) -> int:
    """Store what reading one section gave: its items (pending, for a person
    to review) and how it was read. Returns how many items were kept."""
    number = next_number(db, document.target_id)
    for offset, item in enumerate(got.items):
        db.add(
            DesignItem(
                project_id=document.project_id,
                target_id=document.target_id,
                document_id=document.id,
                section_id=section.id,
                number=number + offset,
                kind=item.kind,
                statement=item.statement,
                quote=item.quote,
                section_title=section.title,
                page=section.page,
                attributes=dict(item.attributes),
                links={},
                status=design_items.PENDING,
                source=design_items.BY_MODEL if got.by == MODEL else design_items.BY_BUILT_IN,
            )
        )
    section.state = READ
    section.by = got.by
    section.mode, section.model, section.seat = got.mode[:32], got.model[:120], got.seat[:16]
    section.usage = dict(got.usage)
    section.kept, section.dropped = len(got.items), got.dropped
    section.fell_back = got.fell_back[:300]
    section.read_at = datetime.now(UTC)
    return len(got.items)


def read_document(sm: SessionFactory, document_id: uuid.UUID) -> str:
    """Read every section of a document that has not been read, a few at a
    time, storing each as it is read. Returns the document's state. Never
    raises: a document that cannot be read says so on its row."""
    from app.ai import service
    from app.ai.redaction import credential_scrubber, redact
    from app.design import linking

    try:
        with sm() as db:
            document = db.get(DesignDocument, document_id)
            if document is None:
                return FAILED
            of_project = document.project_id
            who = who_reads(db, of_project)
            settings = service.settings_for(db)
            scrubber = credential_scrubber(db, document.project_id)
            # The rules the boundary applies on the way out, applied here
            # too: what a model quotes is checked against what it was shown.
            redact_pii = bool(getattr(settings, "ai_redact_pii", True)) or who.leaves
            filename = document.filename
            todo = [
                s.id
                for s in db.scalars(
                    select(DesignSection)
                    .where(
                        DesignSection.document_id == document.id,
                        DesignSection.state == PENDING,
                    )
                    .order_by(DesignSection.position)
                )
            ]
            _say(document, who)
            db.commit()

        def masked(text: str) -> str:
            return scrubber(redact(text, redact_pii=redact_pii).text)

        for start in range(0, len(todo), PARALLEL):
            batch = todo[start : start + PARALLEL]
            with sm() as db:
                rows = list(
                    db.scalars(
                        select(DesignSection)
                        .where(DesignSection.id.in_(batch))
                        .options(undefer(DesignSection.text))
                    )
                )
                shown = {s.id: (s.title, s.page, masked(s.text)) for s in rows}
                if who.by == MODEL and start:
                    # The month's cap may have been reached by what was read
                    # so far: the rest is the built-in reader's.
                    month = service.month_spend(db, settings, of_project)
                    if month["reached"]:
                        who = Who(BUILT_IN, service.cap_says(month), leaves=who.leaves)
                        document = db.get(DesignDocument, document_id)
                        if document is not None:
                            _say(document, who)
                            db.commit()
            with ThreadPoolExecutor(max_workers=PARALLEL) as pool:
                futures = {
                    section_id: pool.submit(
                        read_section, who, settings, filename, *shown[section_id]
                    )
                    for section_id in batch
                    if section_id in shown
                }
                results = {section_id: f.result() for section_id, f in futures.items()}
            with sm() as db:
                document = db.get(DesignDocument, document_id)
                if document is None:
                    return FAILED
                for section_id in batch:
                    section = db.get(DesignSection, section_id)
                    if section is None or section_id not in results or section.state != PENDING:
                        continue
                    store(db, document, section, results[section_id])
                    db.flush()
                db.commit()
        with sm() as db:
            document = db.get(DesignDocument, document_id)
            if document is None:
                return FAILED
            linking.link_target(db, document.target_id)
            document.read_state, document.read_owner = READ, ""
            document.read_at = datetime.now(UTC)
            db.commit()
        return READ
    except Exception:
        log.exception("reading design document %s failed", document_id)
        try:
            with sm() as db:
                document = db.get(DesignDocument, document_id)
                if document is not None:
                    document.read_state, document.read_owner = FAILED, ""
                    document.note = "Reading stopped on an error; it can be started again"
                    db.commit()
        except Exception:
            log.exception("could not mark design document %s as failed", document_id)
        return FAILED


def _say(document: DesignDocument, who: Who) -> None:
    """Who reads the document and, where the built-in reader answers though
    a model is configured, why."""
    document.reader = who.by
    document.reader_note = (who.note if who.by == BUILT_IN else "")[:400]


# ── the queue ────────────────────────────────────────────────────────────────

_ACTIVE: set[uuid.UUID] = set()
_THREADS: set[threading.Thread] = set()
_LOCK = threading.Lock()
_stopping = threading.Event()


def queue(document: DesignDocument) -> bool:
    """Ask for a document to be read: every section that was not. Returns
    whether there is anything to read. The caller commits."""
    pending = any(s.state == PENDING for s in document.sections)
    document.read_state = QUEUED if pending else (READ if document.sections else NONE)
    document.read_owner = ""
    return pending


def _thread(sm: SessionFactory, document_id: uuid.UUID, owner: str) -> None:
    try:
        read_document(sm, document_id)
    finally:
        with _LOCK:
            _ACTIVE.discard(document_id)
            _THREADS.discard(threading.current_thread())
        if not _stopping.is_set():
            try:
                dispatch(sm, owner)
            except Exception:
                log.exception("could not start the next design reading")


def dispatch(sm: SessionFactory, owner: str) -> list[uuid.UUID]:
    """Claim queued documents up to this executor's limit and read them.
    Called when one is queued, when one ends, and on every executor poll."""
    started: list[uuid.UUID] = []
    if _stopping.is_set():
        return started
    with _LOCK:
        free = MAX_DOCUMENTS - len(_ACTIVE)
        if free <= 0:
            return started
        with sm() as db:
            rows = list(
                db.scalars(
                    select(DesignDocument)
                    .where(DesignDocument.read_state == QUEUED)
                    .order_by(DesignDocument.created_at.asc())
                    .limit(free)
                    .with_for_update(skip_locked=True, of=DesignDocument)
                )
            )
            for document in rows:
                document.read_state, document.read_owner = READING, owner
                started.append(document.id)
            db.commit()
        for document_id in started:
            _ACTIVE.add(document_id)
            thread = threading.Thread(
                target=_thread,
                args=(sm, document_id, owner),
                daemon=True,
                name=f"design-read-{document_id}",
            )
            _THREADS.add(thread)
            thread.start()
    return started


def recover(db: Session, owner: str) -> int:
    """At an executor's start: the documents it was reading when it last
    stopped are queued again. A section that was read stays read. The caller
    commits."""
    rows = list(
        db.scalars(
            select(DesignDocument).where(
                DesignDocument.read_state == READING, DesignDocument.read_owner == owner
            )
        )
    )
    for document in rows:
        document.read_state, document.read_owner = QUEUED, ""
    return len(rows)


def shutdown() -> None:
    """Start no more readings (a running one ends with its process; what it
    stored stays, and it is queued again at the next start)."""
    _stopping.set()


def wait_idle(timeout: float = 30.0) -> None:
    """Wait for the readings this process started (a test's, mostly)."""
    for thread in list(_THREADS):
        thread.join(timeout)
