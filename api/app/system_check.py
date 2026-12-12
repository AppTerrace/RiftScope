"""The system check: is this installation able to do what it is asked to?

A scan that cannot start its browser, or an engine that is not in the image,
used to be found out inside a scan's result. This looks first, and says each
thing in a line an administrator can act on: the database, the process that
runs scans, the scan's browser (and whether it runs with its sandbox), the
engines, the callback listener, mail, updates, the address and the disk.

A check is ``ok``, a ``warning`` (it works, and something about it should be
known), a ``problem`` (something that was set up does not work) or ``off`` (an
optional part nobody configured). Nothing here sends anything to a target.

Where scans run in a worker, what the worker found of *its* host is what
counts: it looks once when it starts (:func:`executor_environment`) and
reports it with its heartbeat. The API process looks at its own host when
asked: it runs the scans itself when there is no worker, and "Test login"
starts a browser there either way.
"""

from __future__ import annotations

import logging
import os
import shutil
import tempfile
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.config import get_settings

log = logging.getLogger("riftscope.system_check")

OK, WARNING, PROBLEM, OFF = "ok", "warning", "problem", "off"

# Free space under which uploads, decompiled apps and reports are at risk.
LOW_DISK_BYTES = 2 * 1024**3

SANDBOX_FIX = (
    "Run the container with the Docker profile deploy/seccomp-chromium.json "
    '(security_opt: "seccomp=./deploy/seccomp-chromium.json"), which allows the '
    "user namespaces Chromium's sandbox needs."
)


@dataclass
class Check:
    key: str
    label: str
    state: str
    # What was found, in a sentence.
    says: str
    # What to do about it ("" where nothing is to be done).
    fix: str = ""
    # Which process this is about, where it is about one ("" otherwise).
    where: str = ""


def _engines() -> dict[str, bool]:
    from app.apk import decompile
    from app.enums import ScanEngine
    from app.scanning.engines import ENGINES, zap_available

    tools = decompile.tools()
    return {
        "nuclei": ENGINES[ScanEngine.NUCLEI].is_available(),
        "zap": zap_available(),
        "jadx": tools["jadx"].available,
        "apktool": tools["apktool"].available,
    }


def denied_facts() -> dict[str, Any]:
    """What ``RS_SCAN_DENIED_NETWORKS`` comes to in this process."""
    from app.scanning import policy

    raw = get_settings().scan_denied_networks
    return {
        "setting": raw.strip() or "none",
        "networks": [str(n) for n in policy.denied_networks(raw)],
    }


def hold_facts() -> dict[str, Any]:
    """Whether an engine started by this process is held to the scope proxy
    by the kernel (app/scanning/engine_hold.py). Tries it once: a fraction of
    a second, on this machine's loopback interface only."""
    from app.scanning import engine_hold

    return dict(engine_hold.facts())


def egress_warnings() -> list[str]:
    """What an operator should read in the log when a process that scans
    starts: each setting that takes one of a scan's own holds away, with
    what it takes. Empty where the defaults stand."""
    out: list[str] = []
    denied = denied_facts()
    if not denied["networks"]:
        out.append(
            "RS_SCAN_DENIED_NETWORKS is empty or none: no address is denied to every "
            "project, so a project whose Rules of Engagement allow private addresses can "
            "be pointed at this installation's own services. Right for a lab on this "
            "machine only; the default (auto) denies the installation's own addresses."
        )
    proxy = proxy_facts()
    if proxy["schemes"] and proxy["allowed"]:
        named = ", ".join(f"{s.upper()}_PROXY" for s in proxy["schemes"])
        out.append(
            f"RS_SCAN_ALLOW_ENV_PROXY=true with {named} set: scans go through that proxy. "
            "It looks every name up for itself, so a scan's connection is not held to the "
            "address the scan vetted: the checks of private and denied addresses "
            "(RS_SCAN_DENIED_NETWORKS included) are made on this process's own lookup and "
            "bind nothing the proxy then connects to. Prefer NO_PROXY for the targets."
        )
    hold = hold_facts()
    if hold["mode"] == "off":
        out.append(
            "RS_ENGINE_HOLD=off: Nuclei and ZAP are told to send everything through the "
            "scope proxy and are not made to. The default (auto) starts them in a network "
            "whose only way out is that proxy, where the host allows it."
        )
    elif not hold["works"]:
        out.append(
            "This host does not allow the engine hold ("
            + str(hold["why"])
            + "): Nuclei and ZAP "
            + (
                "do not run (RS_ENGINE_HOLD=required). "
                if hold["mode"] == "required"
                else "are told to send everything through the scope proxy and are not made to. "
            )
            + _hold_fix()
        )
    return out


def _hold_fix() -> str:
    from app.scanning import engine_hold

    return engine_hold.HOW_TO_ALLOW


def proxy_facts() -> dict[str, Any]:
    """An outbound proxy named in this process's environment, and whether a
    scan may go through it: a scan cannot hold its connections to the address
    it vetted through one."""
    from app.scanning import transport

    return {
        "schemes": transport.env_proxies(),
        "allowed": bool(get_settings().scan_allow_env_proxy),
    }


def key_facts() -> dict[str, Any]:
    """Which keys this process holds, by purpose: identifiers only."""
    from app import keys

    return {"session": bool(keys.scanner_holds_session_key())}


def database_facts() -> dict[str, Any]:
    """What the database account of this process could do to the accounts
    (app/dbroles.py): a scanner's should be able to do nothing."""
    from app import dbroles
    from app.db import get_sessionmaker

    try:
        with get_sessionmaker()() as db:
            role = str(db.execute(text("SELECT current_user")).scalar_one())
            return {"role": role, "accounts": dbroles.reach(db)["accounts"]}
    except Exception:
        log.exception("could not look at the database account's rights")
        return {}


def executor_environment() -> dict[str, Any]:
    """What a scan would find of the host this process runs on. Starts and
    stops Chromium once (a few seconds)."""
    from app.scanning import render

    return {
        "browser": render.probe(),
        "engines": _engines(),
        "proxy": proxy_facts(),
        "denied": denied_facts(),
        "hold": hold_facts(),
        "keys": key_facts(),
        "database": database_facts(),
        "checked_at": datetime.now(UTC).isoformat(timespec="seconds"),
    }


# ── the checks ───────────────────────────────────────────────────────────────


def _database(db: Session) -> Check:
    try:
        from alembic.config import Config
        from alembic.script import ScriptDirectory

        import app as package

        root = os.path.dirname(os.path.dirname(package.__file__))
        config = Config(os.path.join(root, "alembic.ini"))
        config.set_main_option("script_location", os.path.join(root, "alembic"))
        head = ScriptDirectory.from_config(config).get_current_head()
        at = db.scalar(text("SELECT version_num FROM alembic_version"))
    except Exception as e:
        log.warning("the database's revision could not be read: %s", e)
        return Check(
            "database", "Database", WARNING, "The database answers; its revision could not be read."
        )
    if at == head:
        return Check(
            "database", "Database", OK, f"Reachable, and at this version's revision ({at})."
        )
    return Check(
        "database",
        "Database",
        PROBLEM,
        f"The database is at revision {at}; this version expects {head}.",
        "Restart the api container: it applies the migrations when it starts.",
    )


def _executor(db: Session) -> tuple[Check, list[Any]]:
    from app.scanning import dispatch, monitor

    external = dispatch.is_external()
    snap = monitor.snapshot(
        db, external=external, timeout=get_settings().scan_executor_timeout_seconds
    )
    alive = [
        e for e in monitor.executors(db, get_settings().scan_executor_timeout_seconds) if not e.gone
    ]
    danger = [a for a in snap["alerts"] if a.get("level") == "danger"]
    if danger:
        return (
            Check(
                "executor",
                "Scan executor",
                PROBLEM,
                str(danger[0].get("message") or "Nothing is running the scans."),
                "Start the worker service (python -m app.worker), or set RS_SCAN_WORKER=embedded "
                "to have the API run scans itself."
                if external
                else "Restart the api container.",
            ),
            alive,
        )
    if external:
        names = ", ".join(e.owner for e in alive if e.kind == "worker") or "none reporting yet"
        return (
            Check(
                "executor",
                "Scan executor",
                OK if any(e.kind == "worker" for e in alive) else WARNING,
                f"Scans run in a separate worker ({names}); restarting the API does not end them.",
                ""
                if any(e.kind == "worker" for e in alive)
                else "Start the worker service: approved scans wait in the queue until "
                "one reports.",
            ),
            alive,
        )
    return (
        Check(
            "executor",
            "Scan executor",
            WARNING,
            "Scans run inside the API process: restarting or redeploying the API ends "
            "the scans that are running.",
            "Run the worker service and set RS_SCAN_WORKER=external (deploy/README.md, "
            '"Running scans in a separate worker").',
        ),
        alive,
    )


def _denied(found: dict[str, Any] | None, where: str, key: str) -> Check:
    """The addresses no scan of this process reaches, whatever a project's
    switches say."""
    label = "Addresses no scan may reach"
    networks = [str(n) for n in (found or {}).get("networks") or []]
    setting = str((found or {}).get("setting") or "none")
    if not networks:
        return Check(
            key,
            label,
            WARNING,
            "None (RS_SCAN_DENIED_NETWORKS is empty or none): a project whose Rules of "
            "Engagement allow private addresses can be pointed at this installation's own "
            "services.",
            "Right for a lab whose targets run on this machine. Anywhere else, remove the "
            "setting (the default, auto, denies the installation's own addresses) or list "
            "the networks.",
            where=where,
        )
    shown = ", ".join(networks[:8]) + (
        f" and {len(networks) - 8} more" if len(networks) > 8 else ""
    )
    return Check(
        key,
        label,
        OK,
        f"{shown} (RS_SCAN_DENIED_NETWORKS={setting}). No project can allow them.",
        where=where,
    )


def _hold(found: dict[str, Any] | None, where: str, key: str) -> Check:
    """Whether Nuclei and ZAP are held to the scope proxy below themselves."""
    label = "Engines held to the scope proxy"
    mode = str((found or {}).get("mode") or "auto")
    told = "Nuclei and ZAP are told to send everything through the scope proxy and are not made to"
    if mode == "off":
        return Check(
            key,
            label,
            WARNING,
            f"Off (RS_ENGINE_HOLD=off): {told}.",
            "Remove the setting: the default (auto) starts them in a network whose only "
            "way out is the scope proxy, where the host allows it.",
            where=where,
        )
    if (found or {}).get("works"):
        return Check(
            key,
            label,
            OK,
            "Nuclei and ZAP are started in a network of their own, whose only way out is "
            f"the scope proxy (RS_ENGINE_HOLD={mode}).",
            where=where,
        )
    why = str((found or {}).get("why") or "the host refused")
    if mode == "required":
        return Check(
            key,
            label,
            PROBLEM,
            f"This host does not allow it ({why}), and RS_ENGINE_HOLD=required: Nuclei "
            "and ZAP do not run.",
            _hold_fix(),
            where=where,
        )
    return Check(
        key,
        label,
        WARNING,
        f"This host does not allow it ({why}): {told}.",
        _hold_fix(),
        where=where,
    )


def _proxy(found: dict[str, Any] | None, where: str, key: str) -> Check:
    """Whether the process that scans has an outbound proxy in its
    environment, and what a scan does about it."""
    label = "Scan connections"
    schemes = [str(s) for s in (found or {}).get("schemes") or []]
    if not schemes:
        return Check(
            key,
            label,
            OK,
            "No outbound proxy is set for this process: a scan connects to the address it vetted.",
            where=where,
        )
    named = ", ".join(f"{s.upper()}_PROXY" for s in schemes)
    if (found or {}).get("allowed"):
        return Check(
            key,
            label,
            WARNING,
            f"An outbound proxy is set ({named}) and scans may go through it "
            "(RS_SCAN_ALLOW_ENV_PROXY=true): the proxy looks a target's name up for itself, "
            "so a scan's connection is not held to the address that was vetted.",
            "Unset the proxy for the process that scans, or add the targets to NO_PROXY.",
            where=where,
        )
    return Check(
        key,
        label,
        PROBLEM,
        f"An outbound proxy is set ({named}). A scan of a target the proxy would carry is "
        "refused: through it the scan could not hold its connections to the address it vetted.",
        "Unset the proxy for the process that scans, or add the targets to NO_PROXY. To scan "
        "through the proxy knowingly, set RS_SCAN_ALLOW_ENV_PROXY=true.",
        where=where,
    )


def _browser(found: dict[str, Any] | None, where: str, key: str) -> Check:
    label = "Scan browser"
    if not found:
        return Check(
            key,
            label,
            WARNING,
            "This worker has not said yet whether its browser starts.",
            "It looks when it starts: check again in a minute, or restart a worker "
            "that runs an older version.",
            where,
        )
    version = f"Chromium {found.get('version')}" if found.get("version") else "Chromium"
    if not found.get("started"):
        return Check(
            key,
            label,
            PROBLEM,
            f"The browser does not start: {found.get('why') or 'no reason was given'}. "
            "Pages are not rendered, forms a script sends are not tested and a "
            "browser sign-in fails.",
            SANDBOX_FIX
            if "sandbox" in str(found.get("why", "")).lower()
            else "Rebuild the image with network access: Node, Playwright and Chromium "
            "come with it.",
            where,
        )
    if found.get("sandboxed"):
        return Check(key, label, OK, f"{version} starts, with its sandbox.", "", where)
    asked = found.get("mode") == "off"
    return Check(
        key,
        label,
        WARNING,
        f"{version} starts, without its sandbox"
        + (" (RS_RENDER_SANDBOX=off)." if asked else ": this host does not allow it.")
        + " A target's pages then run in a browser that is not walled off from the "
        "scanner's container.",
        SANDBOX_FIX + (" Then set RS_RENDER_SANDBOX=auto." if asked else ""),
        where,
    )


def _nuclei(db: Session, has_binary: bool) -> Check:
    from app.scanning import nuclei

    try:
        found = nuclei.availability(db)
    except Exception as e:
        log.warning("Nuclei's templates could not be looked at: %s", e)
        return Check("nuclei", "Nuclei", WARNING, "Its templates could not be looked at.")
    if not has_binary:
        return Check(
            "nuclei",
            "Nuclei",
            WARNING,
            "Nuclei is not in this image: plans cannot include it.",
            "Rebuild the image with network access (it is downloaded at build time), "
            "or use a released image.",
        )
    if not found.get("templates"):
        return Check(
            "nuclei",
            "Nuclei",
            WARNING,
            "Nuclei is installed and has no templates: plans cannot include it.",
            "Upload a template archive under Admin → Scan configuration, or install a "
            "content bundle under Admin → Licensing.",
        )
    count = found.get("count")
    source = {"mounted": "a mounted directory", "uploaded": "an upload"}.get(
        str(found.get("source")), "the vendor's content"
    )
    return Check(
        "nuclei",
        "Nuclei",
        OK,
        f"Installed, with {count:,} templates from {source}."
        if isinstance(count, int)
        else f"Installed, with templates from {source}.",
    )


def _tool(key: str, label: str, present: bool, without: str) -> Check:
    if present:
        return Check(key, label, OK, "Installed.")
    return Check(
        key,
        label,
        WARNING,
        f"Not in this image: {without}",
        "Rebuild the image with network access (it is downloaded at build time), "
        "or use a released image.",
    )


def _mobsf() -> Check:
    from app.apk import mobsf

    if not mobsf.configured():
        return Check(
            "mobsf",
            "MobSF",
            OFF,
            "Not configured: the deep analysis of an uploaded app is skipped.",
            "Set RS_MOBSF_URL and RS_MOBSF_API_KEY to use it.",
        )
    try:
        settings = get_settings()
        with mobsf.MobsfClient(settings.mobsf_url, settings.mobsf_api_key) as client:
            client.ping()
    except mobsf.MobsfError as e:
        return Check(
            "mobsf",
            "MobSF",
            PROBLEM,
            f"{e}.",
            "Check that the mobsf service is running and that both sides have the same "
            "RS_MOBSF_API_KEY.",
        )
    except Exception as e:
        return Check("mobsf", "MobSF", PROBLEM, f"MobSF could not be asked ({type(e).__name__}).")
    return Check("mobsf", "MobSF", OK, "Reachable, and it accepts the key.")


def _callback(db: Session) -> Check:
    from app.oast import store, tokens

    if not tokens.public_url():
        return Check(
            "callback",
            "Callback listener",
            OFF,
            "Not configured: out-of-band checks (a target that fetches what it is handed) "
            "are not planned.",
            "Set RS_OAST_PUBLIC_URL and start the callback service to use them.",
        )
    if store.listening(db):
        zone = tokens.dns_zone()
        if zone and not store.answering_dns(db):
            # Requests are heard; lookups are not, and probes say so by
            # carrying the listener's own address.
            return Check(
                "callback",
                "Callback listener",
                WARNING,
                f"The listener reports, and it does not answer DNS for {zone}: callbacks by "
                "DNS are off.",
                "Give the callback service RS_OAST_DNS_ZONE and RS_OAST_DNS_ANSWER, and a "
                "port it may listen on (RS_OAST_DNS_PORT).",
            )
        said = f" It answers DNS for {zone}." if zone else ""
        return Check(
            "callback", "Callback listener", OK, f"Configured, and the listener reports.{said}"
        )
    return Check(
        "callback",
        "Callback listener",
        PROBLEM,
        "An address is configured and no listener has reported lately.",
        "Start the callback service (docker compose --profile callback up -d).",
    )


def _mail() -> Check:
    s = get_settings()
    if not s.smtp_host:
        return Check(
            "mail",
            "Email",
            OFF,
            "Not configured: notifications are not sent by email.",
            "Set RS_SMTP_HOST (and RS_SMTP_PORT, RS_SMTP_USER, RS_SMTP_PASSWORD, RS_SMTP_FROM).",
        )
    return Check(
        "mail",
        "Email",
        OK,
        f"Configured ({s.smtp_host}:{s.smtp_port}). Send a test from Admin → Notifications.",
    )


def _updates() -> Check:
    from app.offline import online

    s = get_settings()
    if s.air_gapped:
        return Check(
            "updates",
            "Updates",
            OFF,
            "Air-gapped: licenses and content are installed from files.",
        )
    if not online.base_url(s):
        return Check(
            "updates",
            "Updates",
            OFF,
            "No Update Server is configured: licenses and content are installed from files.",
            "Set RS_UPDATE_SERVER_URL to check for updates from Admin → Licensing.",
        )
    if problem := online.problem(s):
        return Check("updates", "Updates", PROBLEM, f"{problem}.")
    return Check(
        "updates",
        "Updates",
        OK,
        "An Update Server is configured. Check for updates from Admin → Licensing.",
    )


# Entries waiting beyond this many say the collector is not keeping up.
FORWARD_BEHIND_WARNING = 50_000


def _audit_forward(db: Session) -> Check:
    from app import audit_forward
    from app.models import AuditForwardState

    s = get_settings()
    label = "Audit log forwarding"
    if not audit_forward.configured(s):
        return Check(
            "audit_forward",
            label,
            OFF,
            "Not configured: the audit log is kept here only. Admin → Audit exports it.",
            "Set RS_AUDIT_FORWARD_URL to push it to a SIEM as it grows.",
        )
    if bad := audit_forward.problem(s):
        return Check("audit_forward", label, PROBLEM, f"{bad}.", "Correct the setting.")
    state = db.get(AuditForwardState, 1)
    to = audit_forward.where(s)
    waiting = audit_forward.behind(db, state)
    if state is not None and state.failures:
        since = state.failing_since or state.last_try_at
        when = f" since {since:%Y-%m-%d %H:%M} UTC" if since else ""
        return Check(
            "audit_forward",
            label,
            PROBLEM,
            f"Pushing to {to} has failed {state.failures} time(s) in a row{when}: "
            f"{state.last_error}. {waiting} entries wait.",
            "Check the collector and its key. Pushing starts again by itself.",
        )
    if state is None or state.last_ok_at is None:
        return Check(
            "audit_forward",
            label,
            WARNING,
            f"Configured for {to}; nothing has been pushed yet. {waiting} entries wait.",
            "The sweep pushes once a minute: look again in a minute.",
        )
    if waiting > FORWARD_BEHIND_WARNING:
        return Check(
            "audit_forward",
            label,
            WARNING,
            f"Pushing to {to}, {waiting} entries behind.",
            "Raise RS_AUDIT_FORWARD_BATCH, or check how fast the collector answers.",
        )
    return Check(
        "audit_forward",
        label,
        OK,
        f"Pushing to {to}: {state.sent} entries taken, the last push at "
        f"{state.last_ok_at:%Y-%m-%d %H:%M} UTC; {waiting} wait.",
    )


def _keys(db: Session) -> Check:
    """The keys of this installation, by identifier, and whether what is
    stored can be read with them (app/keys.py, app/key_rotation.py)."""
    from app import key_rotation, keys

    label = "Keys"
    session, data = keys.session_keys(), keys.data_keys()
    callback = keys.callback_key()
    found = key_rotation.standing(db)
    held = (
        f"Sessions are signed with key {session[0].id}, stored secrets are encrypted under "
        f"key {data[0].id}, callback tokens are signed with key {callback.id}."
    )
    unreadable = found.total[key_rotation.UNREADABLE]
    earlier = found.total[key_rotation.EARLIER]
    if unreadable:
        return Check(
            "keys",
            label,
            PROBLEM,
            f"{unreadable} stored secret(s) cannot be read with the keys this installation "
            f"holds (of {found.stored}). {held}",
            "They were encrypted under an earlier key. List that key in "
            "RS_DATA_KEY_PREVIOUS and run `python -m app.keys rotate`, or enter those "
            "secrets again (target sign-ins, channels, trackers, the model's key, second "
            "factors). `python -m app.keys status` says which tables.",
        )
    if earlier:
        return Check(
            "keys",
            label,
            WARNING,
            f"{earlier} stored secret(s) are still encrypted under an earlier key (of "
            f"{found.stored}). {held}",
            "Run `python -m app.keys rotate` in the API container. A scanner that holds "
            "only RS_DATA_KEY cannot read them until then.",
        )
    shared = [
        name
        for name, own in (("RS_DATA_KEY", data[0].own), ("RS_OAST_KEY", callback.own))
        if not own
    ]
    if shared:
        return Check(
            "keys",
            label,
            WARNING,
            f"One secret does more than one job: {' and '.join(shared)} "
            f"{'is' if len(shared) == 1 else 'are'} not set, so RS_SECRET_KEY, which signs "
            f"sessions, also {'does that work' if len(shared) == 1 else 'does theirs'}. A "
            "process given one of these keys holds them all.",
            "Set " + " and ".join(shared) + " to values of their own (openssl rand -hex 32), "
            'then run `python -m app.keys rotate` (docs/guide/install.md, "Keys").',
        )
    more = []
    if len(session) > 1:
        more.append(f"{len(session) - 1} earlier session key(s) are still honoured")
    if len(data) > 1:
        more.append(
            f"{len(data) - 1} earlier data key(s) are still held, and nothing is stored "
            "under them: they can be removed"
        )
    return Check("keys", label, OK, held + (" " + "; ".join(more) + "." if more else ""))


def _evidence_at_rest(db: Session) -> Check:
    """How much of the stored evidence is encrypted, and what is said of the
    disk the rest is on (app/atrest.py, app/evidence_rotation.py)."""
    from app import evidence_rotation as evidence
    from app import keys

    label = "Encryption at rest"
    found = evidence.standing(db)
    key = keys.data_key().id
    unreadable = found.total[evidence.UNREADABLE]
    waiting = found.total[evidence.PLAIN] + found.total[evidence.EARLIER]
    if unreadable:
        return Check(
            "evidence_at_rest",
            label,
            PROBLEM,
            f"{unreadable} stored evidence value(s) (of {found.stored}) are encrypted under a "
            "key this installation does not hold: that proof, those files or reports cannot "
            "be read.",
            "List the earlier data key in RS_DATA_KEY_PREVIOUS and run `python -m app.keys "
            "rotate`. `python -m app.keys status` says which tables.",
        )
    if waiting:
        return Check(
            "evidence_at_rest",
            label,
            WARNING,
            f"{waiting} stored evidence value(s) (of {found.stored}) are not yet encrypted "
            f"under the data key in use ({found.total[evidence.PLAIN]} not encrypted, "
            f"{found.total[evidence.EARLIER]} under an earlier key). What is stored from now "
            "on is.",
            "Take a backup, then run `python -m app.keys rotate` in the API container. It "
            'can be stopped and run again (docs/guide/install.md, "Encryption at rest").',
        )
    encrypted = (
        f"The {found.stored} stored evidence value(s) (proof of findings, screenshots, attached "
        f"files, documents, reports) are encrypted under the data key {key}."
    )
    rest = (
        "Finding text, the request log and the files of the content volume are not encrypted "
        "by the application: they rely on the disk."
    )
    if not get_settings().storage_encrypted:
        return Check(
            "evidence_at_rest",
            label,
            WARNING,
            f"{encrypted} {rest} It has not been stated that the disk is encrypted.",
            "Put the database's volume and the content volume on encrypted storage (LUKS, or "
            "the platform's disk encryption), then set RS_STORAGE_ENCRYPTED=true. This "
            "cannot be checked from inside a container: the setting records what you state "
            '(docs/guide/install.md, "Encryption at rest").',
        )
    return Check(
        "evidence_at_rest",
        label,
        OK,
        f"{encrypted} {rest} The operator states that the disk is encrypted "
        "(RS_STORAGE_ENCRYPTED); this is not checked.",
    )


def _second_factor(db: Session) -> Check:
    """Whether a second factor is required of the people who run scans and
    manage the installation, and how many of them have one."""
    from app import second_factor
    from app.models import User
    from app.rbac import Role

    label = "Second factor"
    settings = get_settings()
    staff = [Role(r) for r in second_factor.STAFF_ROLES]
    local = (
        User.is_active.is_(True),
        User.password_hash.is_not(None),
        User.role.in_(staff),
    )
    accounts = int(db.scalar(select(func.count()).select_from(User).where(*local)) or 0)
    without = int(
        db.scalar(
            select(func.count()).select_from(User).where(*local, User.totp_enabled_at.is_(None))
        )
        or 0
    )
    sso = "Accounts that sign in only through an identity provider are left to its own factor."
    if settings.require_second_factor:
        return Check(
            "second_factor",
            label,
            OK,
            "Required of every account that has a password. "
            f"{accounts - without} of the {accounts} Admin, Lead and Tester account(s) with a "
            f"password have set one up; the others can do nothing else until they have. {sso}",
        )
    missing = [r for r in second_factor.STAFF_ROLES if r not in settings.second_factor_role_names]
    if not missing:
        return Check(
            "second_factor",
            label,
            OK,
            "Required of "
            + ", ".join(sorted(settings.second_factor_role_names))
            + f" accounts that have a password. {accounts - without} of the {accounts} Admin, "
            "Lead and Tester account(s) with a password have set one up; the others can do "
            f"nothing else until they have. {sso}",
        )
    if accounts == 0:
        return Check(
            "second_factor",
            label,
            OK,
            f"Not required of {', '.join(missing)} accounts, and none of them has a password "
            f"here. {sso}",
        )
    return Check(
        "second_factor",
        label,
        WARNING,
        f"Not required of {', '.join(missing)} accounts: {without} of the {accounts} Admin, "
        "Lead and Tester account(s) with a password have no second factor. These are the "
        "accounts that run scans, approve them and manage the installation.",
        "Set RS_SECOND_FACTOR_ROLES=Admin,Lead,Tester (a new installation's .env has it) and "
        "restart: each such account is then asked to set one up before anything else. Tell "
        "people first; they need an authenticator app. RS_REQUIRE_SECOND_FACTOR=true asks it "
        "of every account with a password.",
    )


def _retention(db: Session) -> Check:
    """Whether anything is ever removed: the periods an administrator set
    per class of data, and what is past them now (app/retention.py)."""
    from app import retention

    label = "Data retention"
    held = retention.periods(db)
    request_log = get_settings().scan_request_log_days
    log_line = (
        f"The request log is kept {request_log} day(s) after a scan ends."
        if request_log > 0
        else "The request log is kept for good (RS_SCAN_REQUEST_LOG_DAYS=0)."
    )
    if not held.any:
        return Check(
            "retention",
            label,
            WARNING,
            "No retention period is set: the proof of findings, reports, findings and AI "
            f"logs of closed projects are kept for good. {log_line}",
            "Set periods under Admin → Data retention, from what your contracts and the law "
            "ask for. Nothing is removed for a day after a period is set, and what is "
            "removed is written to the audit log.",
        )
    names = {
        retention.PROOF: "proof",
        retention.REPORT: "reports",
        retention.FINDING: "findings",
        retention.AI_LOG: "AI logs",
    }
    set_ = ", ".join(
        f"{names[kind]} {held.days(kind)} day(s)" if held.days(kind) else f"{names[kind]} kept"
        for kind in retention.CLASSES
    )
    waiting = sum(sum(counts.values()) for counts in retention.due(db, held).values())
    in_force = held.in_force_at()
    now = datetime.now(UTC)
    when = (
        f" The periods were changed and are acted on from {in_force:%Y-%m-%d %H:%M} UTC."
        if in_force is not None and now < in_force
        else ""
    )
    return Check(
        "retention",
        label,
        OK,
        f"After a project is closed (AI logs: after they were written): {set_}. "
        f"{waiting} record(s) are past their period and go at the next hourly sweep.{when} "
        f"{log_line}",
    )


def _password_lists() -> Check:
    """What a chosen password is checked against (app/password_policy.py):
    the list that ships and the pattern checks always, and whatever lists
    the operator installed. Whether one of them is a list of breached
    passwords is what an assessor asks."""
    from app import password_policy

    label = "Password lists"
    installed = password_policy.installed_lists()
    directory = get_settings().password_list_dir.strip()
    always = (
        "A chosen password is refused when it is on the short list that ships with "
        "RiftScope, a simple pattern, or built from the product's, the account's or the "
        "firm's name."
    )
    if not installed:
        return Check(
            "password_lists",
            label,
            WARNING,
            f"{always} No list of common or breached passwords is installed beside it.",
            "Put a list in the directory RS_PASSWORD_LIST_DIR names"
            + (f" ({directory})" if directory else "")
            + ": text, one password a line, or SHA-1 hashes in order. Nothing is fetched "
            "from the network (docs/guide/install.md, Passwords).",
        )
    described = ", ".join(
        f"{one['file']} ({one['entries']} passwords)"
        if one["kind"] == "passwords"
        else f"{one['file']} (hashes)"
        for one in installed
    )
    return Check("password_lists", label, OK, f"{always} Installed lists: {described}.")


def one_firm(db: Session) -> Check:
    """The deployment rule that one installation serves one testing firm
    (docs/adr/0018-access-control.md), with what the installation itself
    says of whose it is. Whether a second firm's people were given accounts
    cannot be told from inside; what can is whether a firm is named at all."""
    from app import report_identity
    from app.models import Organization

    label = "One firm per installation"
    licensed = report_identity.license_name(db).strip()
    held = report_identity.row(db)
    named = (held.firm_name if held is not None else "").strip()
    clients = int(
        db.scalar(
            select(func.count()).select_from(Organization).where(Organization.is_sample.is_(False))
        )
        or 0
    )
    rule = (
        "Nothing in the application keeps two testing firms apart: a second firm takes an "
        "installation of its own, with its own database and secret key."
    )
    if not licensed and not named:
        return Check(
            "one_firm",
            label,
            WARNING,
            "Nothing states which testing firm this installation serves: no license names "
            f"one and no firm name is set for its reports. {rule}",
            "Set the firm's name under Admin → Report identity, or install the firm's license.",
        )
    firm = named or licensed
    two_names = (
        f" The license names {licensed}; its reports are issued as {named}."
        if licensed and named and licensed.casefold() != named.casefold()
        else ""
    )
    return Check(
        "one_firm",
        label,
        OK,
        f"This installation serves one testing firm: {firm}.{two_names} Its {clients} client "
        "organization(s) are that firm's clients, kept apart by organization and, where a "
        f"project is restricted, by membership. {rule}",
    )


def _upload_scan() -> Check:
    """Whether uploaded files are passed to a scanner, and whether the one
    configured can run (app/upload_scan.py). The command's arguments are not
    shown, only its program."""
    from app import upload_scan

    label = "Upload scanning"
    if not upload_scan.configured():
        return Check(
            "upload_scan",
            label,
            OFF,
            "Not configured: uploaded files are not checked by a scanner. RiftScope ships "
            "none and contacts none.",
            "Optional. Put a scanner in the API's container and name its command in "
            "RS_UPLOAD_SCAN_COMMAND (docs/guide/install.md, Scanning uploaded files).",
        )
    if found := upload_scan.problem():
        return Check(
            "upload_scan",
            label,
            PROBLEM,
            f"{found}. Every upload is refused until this is put right.",
            "Correct RS_UPLOAD_SCAN_COMMAND, or empty it to take uploads without a scanner "
            "(docs/guide/install.md, Scanning uploaded files).",
        )
    program = upload_scan.arguments()[0]
    limit = get_settings().upload_scan_timeout_seconds
    return Check(
        "upload_scan",
        label,
        OK,
        f"Every uploaded file is passed to {program} before it is used, with {limit} "
        "seconds for each. A file it reports, and a file it could not check, is refused. "
        "Whether it finds what it should is not checked here: upload a test file.",
    )


def _scanner_keys(found: dict[str, Any], where: str, key: str) -> Check:
    """Whether a scanner could sign a session (it should not hold that key)."""
    label = "Scanner's keys"
    if found.get("session"):
        return Check(
            key,
            label,
            WARNING,
            "This scanner holds RS_SECRET_KEY, which signs sessions. It runs a browser on "
            "pages a target wrote: code that ran in it could sign in as anyone.",
            "Give the scanner RS_DATA_KEY (and RS_OAST_KEY for callbacks) and remove "
            'RS_SECRET_KEY from its environment (docs/guide/install.md, "Keys").',
            where=where,
        )
    return Check(
        key,
        label,
        OK,
        "This scanner holds no session key: it cannot sign a session.",
        where=where,
    )


def _scanner_role(found: dict[str, Any], where: str, key: str) -> Check:
    """Whether a scanner's database account could change the accounts."""
    label = "Scanner's database account"
    role = str(found.get("role") or "its account")
    held = [str(x) for x in found.get("accounts") or []]
    if held:
        shown = ", ".join(held[:5]) + (f" and {len(held) - 5} more" if len(held) > 5 else "")
        return Check(
            key,
            label,
            WARNING,
            f"This scanner connects as {role}, which can change accounts, tokens or what "
            f"vouches for the installation ({shown}). It runs a browser on pages a target "
            "wrote: code that ran in it could make itself an administrator.",
            "Give the scanner a role of its own: set RS_WORKER_DB_PASSWORD (the shipped "
            "stack then makes the role), or `python -m app.dbroles grant-scanner <role>` "
            '(docs/guide/install.md, "Database accounts for the scanner and the listener").',
            where=where,
        )
    return Check(
        key,
        label,
        OK,
        f"This scanner connects as {role}, which cannot change an account, an API token, "
        "the sign-in settings, the license, an authorization record or a checkpoint.",
        where=where,
    )


def _database_role(db: Session) -> Check:
    """Whether the role this process connects as could rewrite the audit log
    (app/dbroles.py)."""
    from app import dbroles

    label = "Database role"
    found = dbroles.standing(db)
    fix = (
        "Optional hardening: give the application a role of its own "
        '(docs/guide/install.md, "A database role for the application").'
    )
    if found.superuser or found.owns:
        what = "is a superuser" if found.superuser else "owns the audit log's tables"
        return Check(
            "database_role",
            label,
            WARNING,
            f"The application connects as {found.role}, which {what}: that role can switch "
            "the append-only triggers off and rewrite entries. Signed checkpoints show such "
            "a change afterwards; they do not prevent it.",
            fix,
        )
    if found.holds:
        return Check(
            "database_role",
            label,
            WARNING,
            f"The application connects as {found.role}, which holds rights the append-only "
            f"tables should not give it ({', '.join(found.holds)}).",
            "Run `python -m app.dbroles grant " + found.role + "` as the owner of the tables.",
        )
    return Check(
        "database_role",
        label,
        OK,
        f"The application connects as {found.role}, which can read and append to the audit "
        "log, its checkpoints and the authorization records, and cannot change or remove "
        "their rows or touch their triggers.",
    )


# The sweep signs a checkpoint at least once a day; older than this and it is
# not running. Entries may wait for the hourly sweep, not for much longer.
CHECKPOINT_STALE = timedelta(hours=26)
CHECKPOINT_BEHIND = timedelta(hours=2)


def _audit_checkpoints(db: Session) -> Check:
    """The newest signed checkpoint of the audit log: that there is one, that
    it is recent, that it was signed here and that the log still has the
    entry it signed. The whole walk is Admin → Audit → Verify; this reads a
    few rows."""
    from app import audit_checkpoints as cp
    from app.models import AuditCheckpoint, AuditLog

    label = "Audit log checkpoints"
    key = cp.fingerprint(cp.signer().public_key_pem())
    newest = db.scalar(select(AuditCheckpoint).order_by(AuditCheckpoint.seq.desc()).limit(1))
    if newest is None:
        if db.scalar(select(AuditLog.id).limit(1)) is None:
            return Check("audit_checkpoints", label, OK, "The audit log is empty: nothing to sign.")
        return Check(
            "audit_checkpoints",
            label,
            WARNING,
            "No checkpoint has been signed yet: the audit log is held by its hash chain "
            "only, which whoever can write to its table can recompute.",
            "The hourly sweep signs the first one within a minute or two of start-up. "
            "If this stays, the background workers are off in every API process "
            "(RS_BACKGROUND_JOBS).",
        )
    said = cp.read(newest)
    now = datetime.now(UTC)
    if not cp.signature_holds(newest) or cp.fingerprint(newest.public_key) not in (
        cp.trusted_fingerprints()
    ):
        return Check(
            "audit_checkpoints",
            label,
            PROBLEM,
            f"Checkpoint {newest.seq} was not signed with a key this installation holds.",
            "If RS_SECRET_KEY was changed, list the earlier key's fingerprint in "
            "RS_AUDIT_CHECKPOINT_KEYS. Otherwise treat the audit log as changed: "
            "Admin → Audit → Verify says what does not hold.",
        )
    if said.get("chain_ok") is False or not cp._anchor_holds(db, said):
        return Check(
            "audit_checkpoints",
            label,
            PROBLEM,
            f"The audit log does not match checkpoint {newest.seq}, signed "
            f"{newest.created_at:%Y-%m-%d %H:%M} UTC: entries were changed or removed.",
            "Admin → Audit → Verify says which. Compare with a copy held elsewhere "
            "(an export, the collector the log is forwarded to) before relying on the log.",
        )
    waiting = db.execute(
        select(func.count(), func.min(AuditLog.created_at))
        .where(AuditLog.id > newest.through_id)
        .where(AuditLog.action != cp.ACTION)
    ).one()
    stale = now - newest.created_at > CHECKPOINT_STALE
    behind = waiting[1] is not None and now - waiting[1] > CHECKPOINT_BEHIND
    if stale or behind:
        return Check(
            "audit_checkpoints",
            label,
            WARNING,
            f"The newest checkpoint ({newest.seq}) was signed {newest.created_at:%Y-%m-%d %H:%M} "
            f"UTC; {waiting[0]} entries since are held by the hash chain only.",
            "The hourly sweep signs them. If this stays, the background workers are off "
            "in every API process (RS_BACKGROUND_JOBS).",
        )
    return Check(
        "audit_checkpoints",
        label,
        OK,
        f"{newest.seq} signed; the newest at {newest.created_at:%Y-%m-%d %H:%M} UTC covers "
        f"the log up to entry {newest.through_id}. Signing key fingerprint (SHA-256): {key}.",
    )


def _address() -> Check:
    s = get_settings()
    url = (s.public_url or "").strip()
    local = any(h in url for h in ("://localhost", "://127.0.0.1", "://[::1]"))
    if url.lower().startswith("https://"):
        return Check("address", "Address", OK, f"Served at {url}, over TLS.")
    if local:
        return Check(
            "address",
            "Address",
            WARNING,
            f"Served at {url}: links in notifications and reports point to this machine only.",
            "Set RS_PUBLIC_URL to the address people use.",
        )
    return Check(
        "address",
        "Address",
        WARNING,
        f"Served at {url}, without TLS: sign-in cookies and target credentials cross the "
        "network in the clear.",
        "Put it behind a proxy that terminates TLS and set RS_PUBLIC_URL to the https address.",
    )


def _disk() -> Check:
    worst: tuple[int, str] | None = None
    for path in dict.fromkeys((get_settings().offline_data_dir, tempfile.gettempdir())):
        try:
            there = path if os.path.exists(path) else os.path.dirname(path) or "."
            free = shutil.disk_usage(there).free
        except OSError:
            continue
        if worst is None or free < worst[0]:
            worst = (free, path)
    if worst is None:
        return Check("disk", "Disk", WARNING, "Free space could not be read.")
    free, path = worst
    gb = free / 1024**3
    if free < LOW_DISK_BYTES:
        return Check(
            "disk",
            "Disk",
            WARNING,
            f"{gb:.1f} GB free at {path}: uploads, decompiled apps and reports may not fit.",
            "Free space on the host, or move the content volume to a larger disk.",
        )
    return Check("disk", "Disk", OK, f"{gb:.0f} GB free.")


def run(db: Session) -> dict[str, Any]:
    """Every check, and how they stand together."""
    from app.scanning import dispatch

    checks: list[Check] = [_database(db)]
    executor, alive = _executor(db)
    checks.append(executor)

    # This process: it runs the scans where there is no worker, and "Test
    # login" starts a browser here either way.
    here = executor_environment()
    hold_here = here.get("hold") if isinstance(here.get("hold"), dict) else hold_facts()
    external = dispatch.is_external()
    workers = [e for e in alive if e.kind == "worker"]
    if external:
        for e in workers:
            env = e.environment or {}
            checks.append(_browser(env.get("browser"), f"worker {e.owner}", f"browser:{e.owner}"))
            if isinstance(env.get("proxy"), dict):
                checks.append(_proxy(env["proxy"], f"worker {e.owner}", f"proxy:{e.owner}"))
            if isinstance(env.get("denied"), dict):
                checks.append(_denied(env["denied"], f"worker {e.owner}", f"denied:{e.owner}"))
            if isinstance(env.get("hold"), dict):
                checks.append(_hold(env["hold"], f"worker {e.owner}", f"hold:{e.owner}"))
            if isinstance(env.get("keys"), dict):
                checks.append(_scanner_keys(env["keys"], f"worker {e.owner}", f"keys:{e.owner}"))
            if isinstance(env.get("database"), dict) and env["database"]:
                checks.append(
                    _scanner_role(env["database"], f"worker {e.owner}", f"dbrole:{e.owner}")
                )
        checks.append(_browser(here["browser"], "API (Test login)", "browser:api"))
        checks.append(_proxy(proxy_facts(), "API (retests, Test login)", "proxy:api"))
        checks.append(_denied(denied_facts(), "API (retests, Test login)", "denied:api"))
        # A retest of a Nuclei finding starts Nuclei in the API process.
        checks.append(_hold(hold_here, "API (retests)", "hold:api"))
    else:
        checks.append(_browser(here["browser"], "", "browser"))
        checks.append(_proxy(proxy_facts(), "", "proxy"))
        checks.append(_denied(denied_facts(), "", "denied"))
        checks.append(_hold(hold_here, "", "hold"))
    # The engines of the process that scans: a worker's own account where one
    # has given it, this process's otherwise (they are built from one image).
    engines = here["engines"]
    for e in workers if external else []:
        told = (e.environment or {}).get("engines")
        if isinstance(told, dict):
            engines = {**engines, **{k: bool(v) for k, v in told.items()}}
            break
    checks.append(_nuclei(db, engines["nuclei"]))
    checks.append(_tool("zap", "ZAP", engines["zap"], "plans cannot include ZAP."))
    checks.append(
        _tool(
            "decompilers",
            "jadx and apktool",
            engines["jadx"] and engines["apktool"],
            "an uploaded Android app is not decompiled, so its code is not reviewed.",
        )
    )
    checks += [
        _mobsf(),
        _callback(db),
        _mail(),
        _updates(),
        _audit_forward(db),
        _audit_checkpoints(db),
        _keys(db),
        _evidence_at_rest(db),
        _database_role(db),
        _second_factor(db),
        one_firm(db),
        _password_lists(),
        _upload_scan(),
        _retention(db),
        _address(),
        _disk(),
    ]

    counts = {
        state: sum(1 for c in checks if c.state == state) for state in (OK, WARNING, PROBLEM, OFF)
    }
    return {
        "generated_at": datetime.now(UTC),
        "ok": counts[PROBLEM] == 0,
        "counts": counts,
        "checks": [asdict(c) for c in checks],
    }
