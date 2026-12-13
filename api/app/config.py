from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.ai import catalog as ai_catalog

# The environments that may run on development defaults (the built-in signing
# key, the development vendor key). Every other value is treated as production.
# The development vendor key. Its private half is deploy/dev-keys/vendor-dev-private.pem.
DEV_VENDOR_PUBLIC_KEY = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MCowBQYDK2VwAyEAIbjpZ6sIY+vrS7qai9Pd+Dr9FiOHEiA3Qs8NAsjaZM4=\n"
    "-----END PUBLIC KEY-----\n"
)

_DEVELOPMENT_ENVS = frozenset({"development", "dev", "local", "test", "testing", "ci"})
# The dead-man's switch never trips on fewer than this many missed polls, so a
# couple of slow ones do not end every running scan (app/scanning/dispatch.py).
SIGNAL_GRACE_POLLS = 5
# openssl rand -hex 32 gives 64; anything much shorter was typed, not generated.
MIN_SECRET_KEY_LENGTH = 32
# What compose.yaml used for the database when RS_DB_PASSWORD was not set.
KNOWN_DATABASE_PASSWORD = "riftscope"  # noqa: S105  (the published default, to warn about)


class Settings(BaseSettings):
    """Runtime configuration. Every value can be overridden with an RS_-prefixed env var."""

    model_config = SettingsConfigDict(env_prefix="RS_", env_file=".env", extra="ignore")

    env: str = "development"
    database_url: str = "postgresql+psycopg://riftscope:riftscope@localhost:5432/riftscope"
    # The connection the migrations use, where the application connects as a
    # role of its own that cannot change the schema or rewrite the audit log
    # (app/dbroles.py; docs/guide/install.md). Unset: the same as above. Give
    # it only to the step that runs the migrations, not to the API or worker.
    migration_database_url: str = ""
    # What the operator states about the disk under the database and the
    # content volume. It cannot be checked from inside a container; the
    # system check shows it as a statement (app/system_check.py).
    storage_encrypted: bool = False
    # The roles the scanner and the callback listener connect as, and their
    # passwords (app/dbroles.py, "ensure"). Only the step that runs after the
    # migrations reads these: it makes the two roles, or sets their passwords,
    # and gives each the rights it needs and no more. A password left unset:
    # no role is made for that process.
    worker_db_role: str = "riftscope_worker"
    worker_db_password: str = ""
    callback_db_role: str = "riftscope_callback"
    callback_db_password: str = ""

    # Session signing. MUST be overridden outside development. Only the API
    # needs it (app/keys.py says which process needs which key).
    secret_key: str = "dev-insecure-change-me"  # noqa: S105  (rejected in production)
    # Session keys replaced since, separated by commas: a session signed with
    # one is honoured until it expires. Remove an entry a day after the change.
    secret_key_previous: str = ""
    # Encrypts the secrets stored in the database. Unset: derived from
    # ``secret_key``, as before the two were separate. The API and the scanner
    # need it. After setting or changing it: python -m app.keys rotate.
    data_key: str = ""
    # Data keys replaced since, separated by commas: what they encrypted is
    # still read, until ``python -m app.keys rotate`` has written it again.
    data_key_previous: str = ""
    # Signs the tokens of the out-of-band check. Unset: derived from
    # ``secret_key``. The callback listener needs this key and no other.
    oast_key: str = ""
    session_cookie: str = "rs_session"
    session_ttl_minutes: int = 60 * 8
    # A session that no request of its holder's has used for this long ends
    # (app/sessions.py). A page refreshing itself does not count as use.
    session_idle_minutes: int = Field(default=60, ge=1, le=7 * 24 * 60)
    # Whether the session cookies carry ``Secure``. Left unset, it follows the
    # public URL: on behind https, off for a plain-http lab or local run.
    cookie_secure: bool | None = None

    # Public URL of the web app; used for OIDC redirects.
    public_url: str = "http://localhost:5173"

    # Seeded administrator (created once if no admin exists).
    admin_email: str = "admin@riftscope.local"
    admin_password: str | None = None
    admin_name: str = "Administrator"

    # Email/password fallback can be disabled once SSO is live.
    password_login_enabled: bool = True
    # Passwords someone chooses (app/password_policy.py). Words that are easy
    # to guess here, beside the product's name, the host name and the
    # account's own address and name: the firm's name, its city, a team's
    # name. Comma-separated.
    password_context_words: str = ""
    # A directory of lists of common or breached passwords the operator
    # installed; every file in it is used. Empty or absent: the shipped list
    # and the pattern checks alone. Nothing is fetched.
    password_list_dir: str = ""
    # A password someone else made for an account (the first administrator's,
    # one an administrator typed or reset) is refused at sign-in when it was
    # not used within this many hours (app/temporary_passwords.py).
    temporary_password_hours: int = Field(default=72, ge=1, le=24 * 90)
    # A scanner for uploaded files (app/upload_scan.py): a command the
    # operator provides, written as it would be typed, with ``{file}`` where
    # the file's path goes (or the path is added at the end). It is run with
    # no shell, on every uploaded file, and a file it does not pass is
    # refused. Empty: no scanner, uploads are taken as they are. RiftScope
    # ships no scanner and contacts none.
    upload_scan_command: str = ""
    # How long one run may take before it is killed and the upload refused.
    upload_scan_timeout_seconds: int = Field(default=60, ge=1, le=3600)
    max_failed_logins: int = 10
    lockout_minutes: int = 15
    # Failed sign-ins from one client address (whatever accounts they named,
    # existing or not) before that address is refused for the rest of the
    # window; 0 switches the limit off (app/sign_in_throttle.py).
    sign_in_client_failures: int = Field(default=30, ge=0, le=100_000)
    sign_in_client_window_minutes: int = Field(default=15, ge=1, le=24 * 60)
    # A second factor (a code from an authenticator app) for every account that
    # has a password. True: such an account can do nothing but set one up
    # until it has. Accounts that sign in only through an identity provider
    # are left to that provider's own second factor. API tokens are not
    # sign-ins and keep working; a new one is refused until the factor is set
    # up. Wrong codes count towards the same lock as wrong passwords.
    require_second_factor: bool = False
    # The same, for the accounts of these roles only (a comma-separated list
    # of role names: Admin, Lead, Tester, Developer, ClientViewer). The
    # example environment of a new installation names Admin, Lead and
    # Tester; an installation from before leaves it empty and is told so by
    # the system check, not held to it.
    second_factor_roles: str = ""
    # A sign-in older than this many minutes is confirmed again (a code, or
    # the password where no factor is set up) before deleting a project,
    # granting destructive testing or making an API token.
    step_up_minutes: int = Field(default=10, ge=1, le=24 * 60)

    # OIDC SSO. Enabled when issuer + client id + secret are all set.
    oidc_issuer: str | None = None
    oidc_client_id: str | None = None
    oidc_client_secret: str | None = None
    oidc_provider_name: str = "SSO"
    oidc_scopes: str = "openid email profile"
    # Unknown SSO users are rejected unless auto-provisioning is turned on.
    oidc_auto_provision: bool = False
    oidc_default_role: str = "Developer"

    # SAML 2.0 single sign-on (app/saml.py): RiftScope asks the identity
    # provider by a redirect and takes its signed answer posted back. Enabled
    # when the provider's entity id, its sign-in address (the HTTP-Redirect
    # binding) and its signing certificate are all set. The roles a person's
    # groups give are set on the Admin › Sign-in screen, for both providers.
    saml_idp_entity_id: str | None = None
    saml_idp_sso_url: str | None = None
    # The provider's signing certificate, PEM. Several PEM blocks while the
    # provider changes its certificate: a signature by any of them is taken.
    saml_idp_certificate: str | None = None
    # RiftScope's own entity id. Unset: the address of its metadata
    # (<public url>/api/auth/saml/metadata).
    saml_sp_entity_id: str | None = None
    saml_provider_name: str = "SAML"
    # The attributes read for the e-mail address and the display name, comma
    # separated, the first one present winning. Unset: the usual names
    # (app/saml.py). Without an address attribute, a NameID that is an
    # address is used.
    saml_email_attributes: str | None = None
    saml_name_attributes: str | None = None
    # As for OpenID Connect: an unknown person is refused unless this is on.
    saml_auto_provision: bool = False
    saml_default_role: str = "Developer"

    cors_origins: list[str] = Field(default_factory=lambda: ["http://localhost:5173"])

    # ── Phase 7: on-prem & offline ──────────────────────────────────────────
    # The vendor public key(s) that verify licenses and content bundles: one PEM
    # block, or several while a key is rotated or while two signature schemes
    # are in use (Ed25519, ML-DSA-65; the scheme is read from each key). Used
    # only when the build has no key of its own under api/vendor-keys
    # (app/offline/trust.py). Unset, with no built-in key, nothing verifies and
    # the install runs as Community.
    vendor_public_key: str = ""
    # The signature schemes a license, bundle, definition package, catalog or
    # revocation list must each carry a valid signature of, from a trusted key
    # of that scheme: a comma-separated list from app/offline/schemes.py
    # (ed25519, ml-dsa-65). The default is what every release has done. With
    # "ed25519,ml-dsa-65" a document needs both signatures, and one signed with
    # Ed25519 alone is refused, the installed license included: set it only
    # once the vendor signs with both and a key of each scheme is trusted here
    # (docs/adr/0030-crypto-agility.md). A name this build does not know stops
    # the API from starting.
    signature_schemes: str = "ed25519"
    # Trust DEV_VENDOR_PUBLIC_KEY too. Development only: its private half is in
    # the repository (deploy/dev-keys), so anyone can sign a license with it.
    trust_dev_vendor_key: bool = False
    # The vendor's Update Server, for activating a license online and checking
    # for definition updates when an administrator asks for it
    # (app/offline/online.py, app/offline/updates.py), and on a schedule once an
    # administrator has switched automatic updates on (app/offline/agent.py).
    # Unset: activation is by exchanging a request and a key, and definitions
    # arrive as bundle files. Ignored when air-gapped.
    update_server_url: str | None = None
    # Where verified offline bundle content is written on import.
    offline_data_dir: str = "offline-data"
    # Marks an air-gapped deployment: shown in the UI, and no call is made to
    # the Update Server whatever update_server_url says.
    air_gapped: bool = False
    # Optional path to a Nuclei templates directory mounted into the container.
    # Takes precedence over a nuclei_templates bundle. Empty => use the bundle (if any).
    nuclei_templates_dir: str = ""
    # ZAP's launcher: a name on PATH, or a full path. ZAP is run once per scan
    # that asks for it and exits (app/scanning/zap.py).
    zap_path: str = "zap.sh"
    # Heap for ZAP's JVM, in megabytes.
    zap_memory_mb: int = Field(default=1024, ge=256, le=16_384)

    # ── Out-of-band callbacks (app/oast) ────────────────────────────────────
    # The address of the callback listener as the *targets* reach it, e.g.
    # http://10.20.0.5:8787 — what a probe hands a target to fetch. Empty: no
    # out-of-band check is planned. The listener itself is `python -m app.oast`.
    oast_public_url: str = ""
    # The practice target that comes with the install (compose.yaml, the
    # `practice` profile): http://practice:8000. With it set, a Lead or Admin
    # can make the sample project, which scans that address and nothing else
    # without an RoE or an ownership proof (app/practice.py). It must be an
    # address inside the install: a service name without a dot, or a loopback
    # or private address. Empty: no sample project is offered.
    practice_target_url: str = ""
    # Where the listener binds.
    oast_bind_host: str = "0.0.0.0"  # noqa: S104  (it is there to be reached)
    oast_port: int = Field(default=8787, ge=1, le=65_535)
    # How long a scan waits, after its last probe, for a callback to arrive.
    oast_grace_seconds: float = Field(default=6.0, ge=0.0, le=120.0)
    # Callbacks by DNS (app/oast/dns.py). A zone delegated to the listener,
    # e.g. oast.example.com: `python -m app.oast` then also answers DNS for
    # it, a probe hands the target a name under it (<token>.oast.example.com)
    # instead of the listener's own address, and a lookup of that name is a
    # callback — heard even from a server that resolves names and may not
    # connect out. Empty: HTTP callbacks only, as before.
    oast_dns_zone: str = ""
    # The address every name under the zone resolves to: the listener's, as
    # the targets reach it (IPv4). Needed with the zone.
    oast_dns_answer: str = ""
    # Where the DNS responder binds. Port 53 is what a delegation points at;
    # another port serves a forwarder or a test.
    oast_dns_bind_host: str = "0.0.0.0"  # noqa: S104  (it is there to be reached)
    oast_dns_port: int = Field(default=53, ge=1, le=65_535)

    # ── Rendering crawl (app/scanning/render.py) ────────────────────────────
    # A crawl that renders pages starts Chromium on pages the target wrote.
    # Chromium's own sandbox needs user namespaces, which a container often
    # does not allow; without it a flaw in the browser is a flaw in this
    # container. "auto" (the default) starts it with its sandbox and, where
    # the host refuses that, without — and the system check says which it
    # was. "required" never runs it without: the browser then does not start
    # and the scan says so. "off" does not try the sandbox at all.
    # deploy/seccomp-chromium.json is the Docker profile that allows it.
    render_sandbox: Literal["auto", "required", "off"] = "auto"
    # The older switch: true means "off" above, whatever render_sandbox says.
    render_no_sandbox: bool = False

    # ── Engines (app/scanning/engine_hold.py) ───────────────────────────────
    # Nuclei and ZAP are told to send everything through the scope proxy.
    # "auto" (the default) also starts them in a network namespace of their
    # own, whose only way out is that proxy, where the host lets an ordinary
    # user make user namespaces (the condition of the browser's sandbox:
    # deploy/seccomp-chromium.json), and as before where it does not; the
    # system check says which. "required" never starts an engine outside
    # one: where the host refuses, the engine does not run and the scan says
    # so. "off" does not try.
    engine_hold: Literal["auto", "required", "off"] = "auto"

    # ── Scan execution ──────────────────────────────────────────────────────
    # Where approved scans run. "embedded": in threads of the API process (the
    # single-process default). "external": the API only queues them and a
    # separate `python -m app.worker` process claims and runs them, so an API
    # restart does not end a scan.
    scan_worker: Literal["embedded", "external"] = "embedded"
    # Names the executor on the scans it claims. Empty = "api" for the embedded
    # API and "worker" for the worker; give each worker its own id if you run
    # more than one, so a restarting worker only closes out its own scans.
    scan_worker_id: str = Field(default="", max_length=64)
    # How often the executor looks for queued scans, per-scan stop requests and
    # the kill switch in the database.
    scan_poll_seconds: float = Field(default=2.0, ge=0.2, le=60.0)
    # A scan holds each connection to the address its egress policy vetted.
    # Through an outbound proxy it cannot: the proxy looks the name up again.
    # So where the environment of the process that scans names a proxy for a
    # target (HTTP_PROXY, HTTPS_PROXY, ALL_PROXY — and the target not on
    # NO_PROXY), the scan's requests are refused, and say so. True lets a scan
    # go through that proxy knowingly, as it silently did before.
    scan_allow_env_proxy: bool = False
    # A port scan sends nothing: it opens a connection, listens and closes.
    # An SSH server that lists its algorithms only after the client's
    # identification line (OpenSSH does) is therefore not read for the
    # report's cryptographic inventory. True sends that one line
    # ("SSH-2.0-RiftScope…") to a service that announced itself as SSH and
    # did not list them unasked; nothing follows it
    # (app/scanning/ssh_algorithms.py).
    scan_ssh_identification: bool = False
    # How long the request log of a finished scan is kept, in days (0 keeps
    # it for good). Every request a scan sends is a row; a year of scans is
    # tens of millions. What a finding keeps as its proof is not part of the
    # log and stays with the finding.
    scan_request_log_days: int = Field(default=180, ge=0, le=3650)
    # Addresses no scan of this installation may reach, whatever a project's
    # Rules of Engagement switches say. A project's switch for private
    # addresses is set by its Lead; this list is the operator's, read from
    # the environment, and nothing in the application changes it.
    #   auto (the default)  the installation itself: the loopback addresses
    #                       of the process that scans and, in a container,
    #                       the networks it sits on (where the database and
    #                       the other services are); outside a container,
    #                       the machine's own addresses
    #                       (app/scanning/own_networks.py);
    #   a list              networks in CIDR form, separated by commas
    #                       ("auto, 10.0.0.0/8, fd00::/8"); "auto" may be one
    #                       of them;
    #   none, or empty      nothing is denied here: for a lab whose targets
    #                       run on the installation's own machine or network.
    scan_denied_networks: str = "auto"
    # Whether a Full scan crawls (and, where a browser is installed, draws
    # its pages in it) when whoever plans it says neither yes nor no. A scan
    # that does not crawl checks the base address and nothing else: on a
    # test application that was 1 known weakness of 15 found, against 6 with
    # the crawl (docs/pentest-readiness-review-2026-11-27.md). A Quick scan
    # and a Focus scan do not crawl unless asked to; false keeps a Full scan
    # to one page too, as it was.
    scan_full_crawls: bool = True
    # How often the executor checks for due scan schedules, and for a due
    # automatic check for definitions (app/offline/agent.py).
    schedule_tick_seconds: float = Field(default=30.0, ge=1.0, le=3600.0)
    # The kill switch, a Stop and a withdrawn authorization reach a running
    # scan through the executor's poll of the database. When that poll has not
    # succeeded for this long, the executor ends the scans it is running by
    # itself (what they found is kept): a scan nobody can stop any more must
    # not go on sending traffic. 0 switches this off.
    scan_signal_grace_seconds: float = Field(default=60.0, ge=0.0, le=3600.0)
    # An executor that has not reported for this long is taken for lost: the
    # scans it had claimed are closed out as interrupted — with what their
    # stages had found — and their slots and targets are free again. It
    # reports every poll (two seconds), so this is some forty reports missed;
    # it has to stay above the dead-man's grace above (a scan ends itself
    # before its executor is taken for lost, not after).
    scan_executor_timeout_seconds: float = Field(default=90.0, ge=30.0, le=86_400.0)
    # On shutdown the executor asks its running scans to end and waits this
    # long for them, so each keeps what it found and is closed out at once
    # rather than left "running" until the next start. Give the container at
    # least this much to stop (compose: stop_grace_period).
    scan_shutdown_grace_seconds: float = Field(default=20.0, ge=0.0, le=600.0)
    # A sign-in that needs a code a person types (sent to them by SMS or
    # e-mail) makes the scan wait for it on the scan's page. It waits this
    # long each time; with nobody there the sign-in fails, and the scan as a
    # scan with a refused sign-in does. The scan's own time limit and a stop
    # end the wait sooner (app/scanning/code_wait.py).
    sign_in_code_wait_seconds: float = Field(default=600.0, ge=30.0, le=3600.0)
    # An approval is for about now. A scan that has waited longer than this for
    # an executor or a free slot is not started: it is blocked as "approved too
    # long ago" and must be planned and approved again. 0 = wait for ever.
    scan_approval_max_age_hours: float = Field(default=24.0, ge=0.0, le=8760.0)
    # A scheduled run that is found overdue by more than this — the executor
    # was not running at its hour — is recorded as missed and not started; the
    # schedule moves on to its next time. A schedule that runs more often than
    # this uses its own interval instead. 0 = start it however late.
    schedule_misfire_grace_hours: float = Field(default=6.0, ge=0.0, le=168.0)

    # ── APK static analysis (app/apk/) ──────────────────────────────────────
    # The largest APK accepted for analysis. The reverse proxy caps a request
    # body at 512 MB (web/nginx.conf, deploy/nginx.conf).
    apk_max_mb: int = Field(default=200, ge=1, le=500)
    # Wall-clock budget for one analysis; the checks that did not finish are
    # reported as incomplete. Kept under the proxy's 300 s read timeout.
    apk_analysis_seconds: float = Field(default=120.0, ge=5.0, le=280.0)

    # ── APK deep analysis (app/apk/pipeline.py) ─────────────────────────────
    # After the built-in checks, a background job runs the stages below on the
    # scan executor. Each is optional: one that is not configured or installed
    # is reported as unavailable and the others still run. The APK is kept
    # under RS_OFFLINE_DATA_DIR only until the job ends.
    #
    # MobSF, called over its REST API (upload, scan, report). Blank = off.
    mobsf_url: str = ""  # e.g. http://mobsf:8000
    mobsf_api_key: str = ""  # MobSF's MOBSF_API_KEY
    # One MobSF scan, upload to report. A large app takes many minutes.
    mobsf_timeout_seconds: int = Field(default=1800, ge=60, le=14_400)
    # MobSF keeps what it is sent. By default the scan is deleted from it once
    # the report has been read, so the APK lives in one place only.
    mobsf_keep_scans: bool = False
    # Decompiling with jadx and apktool, when they are installed.
    apk_decompile: bool = True
    # The commands: a name on PATH, or a full path.
    jadx_path: str = "jadx"
    apktool_path: str = "apktool"
    apk_decompile_seconds: int = Field(default=900, ge=30, le=7200)
    # Heap for the decompilers' JVMs, in megabytes.
    apk_decompile_memory_mb: int = Field(default=2048, ge=256, le=32_768)
    # What one decompiler may write to its working directory, in megabytes. A
    # large app decompiles to a few hundred; a crafted archive asks for far more.
    apk_decompile_disk_mb: int = Field(default=4096, ge=64, le=1_048_576)
    # Decompiled code handed to the AI layer for review: how many files, and
    # how much of each. The review is a proposal; a person approves it.
    apk_review_max_files: int = Field(default=40, ge=1, le=400)
    apk_review_file_chars: int = Field(default=6000, ge=500, le=40_000)
    # The review runs by itself when the AI layer works offline (the built-in
    # proposer or a self-hosted model). With a hosted model the code would
    # leave this installation, so that needs this switch as well.
    apk_review_hosted: bool = False

    # ── Agent access (app/agent_access.py): the Model Context Protocol ─────
    # An outside agent reads and proposes through POST /api/mcp only while an
    # administrator has switched Agent access on (Admin → Agent access).
    # This is the operator's hand on it: false holds it off whatever the page
    # says, and the protocol library is then never loaded. Unset, it follows
    # the installation: allowed, except where RS_AIR_GAPPED=true, since what
    # a tool returns goes to the model of whoever connects. An air-gapped
    # installation whose agents run a model inside sets it to true.
    mcp_enabled: bool | None = None
    # Requests one API token may make to the endpoint in a minute.
    mcp_calls_per_minute: int = Field(default=60, ge=1, le=6000)

    # ── Phase 8: AI layer (optional, propose-only) ──────────────────────────
    # The AI layer only ever PROPOSES; a human approves and the deterministic
    # engine acts. It can be turned off entirely (ai_enabled=False or mode
    # "disabled"). Default mode is the built-in deterministic proposer, which
    # needs no external model and makes no network calls — a safe air-gapped
    # default. Switch to a self-hosted OpenAI-compatible endpoint for an
    # offline model, or to a hosted model on a connected install.
    ai_enabled: bool = True
    # heuristic | self_hosted | hosted | disabled. ("anthropic", the hosted
    # mode's older name, is still read and means hosted.)
    ai_mode: str = "heuristic"
    # A hosted model's id, or the name a self-hosted endpoint serves. The
    # default is the model catalog's (app/ai/catalog.yaml), which is data.
    ai_model: str = Field(default_factory=ai_catalog.default_model)
    # Which backend the hosted mode asks, where this build has more than
    # one; unset, the model catalog's (``hosted.backend``).
    ai_hosted_backend: str | None = None
    ai_base_url: str | None = None  # self-hosted OpenAI-compatible base, e.g. http://llm:8000/v1
    ai_api_key: str | None = None  # hosted key, or self-hosted key if required
    ai_timeout_s: int = 60  # one model call, its retries included
    # A whole proposal. Most are one call; a large function catalog is several.
    # Kept under the reverse proxy's 300 s read timeout.
    ai_total_timeout_s: int = 240
    ai_max_evidence_chars: int = 6000  # evidence is truncated to this before redaction
    # Mask personal data (e-mail addresses, telephone numbers, NIK, NPWP) in
    # what a model is sent, in addition to secrets. False leaves it in for a
    # model inside the installation only: a call that leaves the installation
    # is never sent it (app/ai/boundary.py).
    ai_redact_pii: bool = True
    # Minutes of a person's work an accepted proposal stands in for, by agent
    # kind — the console's "time saved" estimate is accepted proposals times
    # these. Agents carry defaults; set what your own team measures, as JSON:
    # RS_AI_MINUTES_SAVED='{"triage": 6, "reporter": 60}'.
    ai_minutes_saved: dict[str, int] = Field(default_factory=dict)
    # How much of the layer's work a model does, where a model is configured:
    # none | less | half | full (app/ai/levels.py). The planning roles ask a
    # few times a pentest; the roles that read findings ask once a finding.
    # An administrator's choice on the AI settings screen is used in place of
    # this; a project may choose a lower level, never a higher one.
    ai_level: str = "less"
    # A second model for the roles that read findings (triage, fix advice,
    # compliance mapping), which ask the most: unset, the one model answers
    # all. With a hosted model, a hosted model id; with a self-hosted one, a
    # name that endpoint serves.
    ai_bulk_model: str | None = None
    # A model for each kind of work (app/ai/routing.py). ``ai_model`` is the
    # planning seat's and answers an empty seat; the run seat's works inside
    # a scan (the director, the composer); the reading seat's reads documents
    # and findings in bulk (``ai_bulk_model`` is its older name and still
    # counts where this one is unset).
    ai_run_model: str | None = None
    ai_reading_model: str | None = None
    # An address of its own for the reading seat: a self-hosted,
    # OpenAI-compatible model inside the network, for documents that must
    # not leave it, beside whatever answers the other seats. Like
    # ai_base_url it is the operator's, in the environment only.
    ai_reading_base_url: str | None = None
    ai_reading_api_key: str | None = None
    # The same for the other two seats: a self-hosted, OpenAI-compatible
    # address of its own for the run seat or the planning seat, whatever
    # answers the rest. Unset, a seat is answered at the installation's one
    # address (ai_base_url) or by the hosted model, as the mode says.
    ai_run_base_url: str | None = None
    ai_run_api_key: str | None = None
    ai_planning_base_url: str | None = None
    ai_planning_api_key: str | None = None
    # An administrator's changes to the role table: {role: {"seat": …,
    # "effort": …}}. Empty: every role sits where the table puts it.
    ai_roles: dict[str, dict[str, str]] = Field(default_factory=dict)
    # One call of the planning seat, its retries included: a model asked to
    # think takes longer than one that rates a finding.
    ai_planning_timeout_s: int = 150
    # Prices, US dollars a million tokens, for models the built-in list does
    # not hold or prices that differ: {model: {"input": …, "output": …}}.
    ai_prices: dict[str, dict[str, float]] = Field(default_factory=dict)
    # The most money (US dollars) models may cost in a calendar month (UTC);
    # 0 = no cap. Counted from each model's price (app/ai/pricing.py).
    ai_monthly_cost_cap: float = Field(default=0.0, ge=0)
    # Where a hosted model declines a request, let the provider answer it
    # with the model it recommends instead (the Messages API's fallbacks).
    ai_provider_fallback: bool = True
    # A case the run seat's model gave up on is tried once more by the
    # planning seat's. Off until it has been measured.
    ai_second_try: bool = False
    # The most tokens (in and out together) the installation may spend on
    # models in a calendar month (UTC); 0 = no cap. When it is reached the
    # built-in form of each agent answers until the month ends.
    ai_monthly_token_cap: int = Field(default=0, ge=0)
    # The same two caps for one project: the most tokens, and the most money
    # (US dollars), models may spend on any one project in a calendar month
    # (UTC); 0 = no cap. Each project is held to the same figure. When a
    # project reaches it the built-in forms answer for that project until
    # the month ends, and other projects go on.
    ai_project_monthly_token_cap: int = Field(default=0, ge=0)
    ai_project_monthly_cost_cap: float = Field(default=0.0, ge=0)
    # The most model-backed proposals one user (or one API token's user) may
    # ask for in an hour; 0 = no limit. A script in a loop is stopped here
    # before it is stopped by the bill.
    ai_proposals_per_user_per_hour: int = Field(default=120, ge=0)

    # ── Notifications (app/notify.py) ───────────────────────────────────────
    # Webhooks are outbound requests to an admin-supplied URL, so they are
    # guarded against SSRF (app/outbound.py): https only, and no private /
    # loopback / link-local / reserved / metadata destinations. The two switches
    # below relax that for a lab or an internal chat server. The same guard (and
    # the same switches) covers a Jira base URL in issue-tracker sync.
    notify_allow_http: bool = False
    notify_allow_private: bool = False
    notify_timeout_seconds: float = 10.0
    # Email goes through this SMTP relay. With no host set, email channels are
    # shown as "not configured" and their deliveries fail with that reason.
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_user: str | None = None
    smtp_password: str | None = None
    smtp_from: str = "RiftScope <riftscope@localhost>"
    smtp_starttls: bool = True
    # TLS from the first byte (what port 465 is for), instead of STARTTLS on a
    # plain connection. Unset: yes on port 465, no on any other. Set it for a
    # relay that speaks implicit TLS on a port of its own.
    smtp_implicit_tls: bool | None = None

    # The audit log, pushed as it grows to a collector the operator names — a
    # SIEM's HTTP input (app/audit_forward.py). Each entry goes once, in order,
    # as a line of JSON with its hashes, in lots of ``audit_forward_batch``.
    # Unset: nothing is pushed (GET /api/audit/export still hands it over).
    audit_forward_url: str = ""
    # The header the collector reads its key from, and its whole value
    # ("Bearer …", "Splunk …"). Kept out of every log, answer and record.
    audit_forward_header: str = "Authorization"
    audit_forward_authorization: str = ""
    audit_forward_batch: int = Field(default=500, ge=1, le=5000)
    # A collector inside the network may speak plain HTTP; say so to allow it.
    audit_forward_allow_http: bool = False
    # A CA bundle for a collector whose certificate a private CA signed.
    audit_forward_ca_file: str = ""
    # Where a collector named for the first time starts: "beginning" (the whole
    # log, which lets it check the chain from its first entry) or "now".
    audit_forward_start: str = "beginning"

    # Signed checkpoints of the audit log (app/audit_checkpoints.py) are
    # signed with a key derived from ``secret_key``. After that secret is
    # changed, the checkpoints signed before are signed with a key this
    # installation no longer holds: list here the fingerprints (SHA-256, hex)
    # of the earlier keys, separated by commas, for them to be accepted. The
    # fingerprint of the key in use is shown on the system check page and by
    # GET /api/audit/checkpoints/key; write it down outside this installation.
    audit_checkpoint_keys: str = ""

    # Background workers (notification sender, hourly sweep). They start only
    # from the app's startup hook; set false to keep this process from running
    # them (e.g. a second replica).
    background_jobs: bool = True

    # Capacity of one API process (app/admission.py). At most this many
    # requests are served at once; the rest wait their turn, for up to
    # request_queue_seconds, and are then answered 503. The limit must stay
    # below the database connections the process may open (pool + overflow),
    # and below the 40 threads requests run on: that is what keeps a busy
    # server answering. Each process has a pool of its own, the scan worker
    # too, so PostgreSQL's max_connections has to cover all of them.
    db_pool_size: int = Field(default=10, ge=1, le=500)
    db_max_overflow: int = Field(default=20, ge=0, le=500)
    max_concurrent_requests: int = Field(default=16, ge=1, le=32)
    request_queue_seconds: float = Field(default=10.0, ge=0.05, le=120.0)

    @field_validator("ai_model", mode="before")
    @classmethod
    def _blank_model_is_the_catalogs(cls, v: object) -> object:
        # A compose file passes an unset variable through as an empty string:
        # the model is then the model catalog's default, as if it were unset.
        if v is None or (isinstance(v, str) and not v.strip()):
            return ai_catalog.default_model()
        return v

    @field_validator(
        "cookie_secure",
        "smtp_implicit_tls",
        "mcp_enabled",
        "ai_api_key",
        "ai_base_url",
        "ai_run_model",
        "ai_reading_model",
        "ai_reading_base_url",
        "ai_reading_api_key",
        "ai_run_base_url",
        "ai_run_api_key",
        "ai_planning_base_url",
        "ai_planning_api_key",
        "ai_hosted_backend",
        "saml_idp_entity_id",
        "saml_idp_sso_url",
        "saml_idp_certificate",
        "saml_sp_entity_id",
        "saml_email_attributes",
        "saml_name_attributes",
        mode="before",
    )
    @classmethod
    def _blank_is_unset(cls, v: object) -> object:
        # A compose file passes an unset variable through as an empty string.
        return None if isinstance(v, str) and not v.strip() else v

    @model_validator(mode="after")
    def _secure_cookies_follow_the_url(self) -> "Settings":
        if self.cookie_secure is None:
            self.cookie_secure = self.public_url.strip().lower().startswith("https://")
        return self

    @property
    def secure_cookies(self) -> bool:
        return bool(self.cookie_secure)

    def cookie_name(self, base: str) -> str:
        """The name a cookie is set under. Where cookies are ``Secure`` (the
        address is https) it carries the ``__Host-`` prefix: a browser keeps
        such a cookie only when a secure page set it, with ``Path=/`` and no
        ``Domain``, so neither another host of the same domain nor a
        plain-http page can plant one or overwrite ours. Over plain http a
        browser refuses the prefix, so there the name stays as it is."""
        return f"__Host-{base}" if self.secure_cookies else base

    def cookie_path(self, narrow: str) -> str:
        """The path a short-lived cookie is set for: the routes that read it,
        or ``/`` where the name has the ``__Host-`` prefix, which a browser
        accepts with no other path."""
        return "/" if self.secure_cookies else narrow

    @property
    def secret_key_problem(self) -> str | None:
        """Why the session-signing key cannot be used here (None = it can).

        The key signs every session and derives the key that encrypts stored
        target credentials: whoever knows it can sign in as anyone. A
        placeholder copied from an example file is refused everywhere; outside
        development the key must also be long, and not a development one."""
        key = self.secret_key.strip()
        if key.lower().startswith("change-me"):
            return "RS_SECRET_KEY is still the placeholder from the example file"
        if self.is_development:
            return None
        if key.startswith("dev-"):
            return "RS_SECRET_KEY must be set outside development"
        if len(key) < MIN_SECRET_KEY_LENGTH:
            return f"RS_SECRET_KEY must be at least {MIN_SECRET_KEY_LENGTH} characters"
        return None

    @property
    def database_password_warning(self) -> str | None:
        """What is wrong with the database password outside development
        (None = nothing known). The password the example files and the compose
        files once fell back to is in the repository, and everything RiftScope
        knows is in that database: findings, the stored target credentials
        (encrypted with the secret key) and the audit log. It is a warning and
        not a refusal to start, because changing it on a running install is a
        step in the database first (deploy/README.md), not in this file."""
        if self.is_development:
            return None
        from sqlalchemy.engine import make_url
        from sqlalchemy.exc import ArgumentError

        try:
            password = make_url(self.database_url).password
        except ArgumentError:
            return None
        if password is None:
            return None  # a socket, a certificate, a password file: not ours to judge
        if password == KNOWN_DATABASE_PASSWORD or password.lower().startswith("change-me"):
            return (
                "the database password is the one from the example files, which anyone who "
                'has read them knows. Change it (deploy/README.md, "Database password")'
            )
        return None

    @property
    def scan_signal_grace_effective(self) -> float:
        """The dead-man's grace an executor really runs with (0 = off)."""
        if self.scan_signal_grace_seconds <= 0:
            return 0.0
        return max(self.scan_signal_grace_seconds, SIGNAL_GRACE_POLLS * self.scan_poll_seconds)

    @property
    def scan_executor_problem(self) -> str | None:
        """Why an executor must not start with these settings (None = it may).

        Two clocks decide what becomes of a scan whose executor has lost the
        database: after the dead-man's grace the scan ends itself, and after
        the executor timeout everybody else takes the executor for lost and
        closes its scans out. In that order nothing is sent for a scan that
        reads "interrupted". The other way round — or with the grace switched
        off while the scans run in a process of their own — a scan goes on
        sending traffic after its row was closed and its slot given away."""
        grace = self.scan_signal_grace_effective
        if grace <= 0:
            if self.scan_worker == "external":
                return (
                    "RS_SCAN_SIGNAL_GRACE_SECONDS is 0 with RS_SCAN_WORKER=external: a worker "
                    "that loses the database would go on scanning with nobody able to stop "
                    "it. Set a grace smaller than RS_SCAN_EXECUTOR_TIMEOUT_SECONDS "
                    f"({self.scan_executor_timeout_seconds:g})"
                )
            return None
        if grace >= self.scan_executor_timeout_seconds:
            how = (
                f"RS_SCAN_SIGNAL_GRACE_SECONDS ({self.scan_signal_grace_seconds:g})"
                if grace == self.scan_signal_grace_seconds
                else f"{SIGNAL_GRACE_POLLS} polls of RS_SCAN_POLL_SECONDS "
                f"({self.scan_poll_seconds:g}), {grace:g} seconds,"
            )
            return (
                f"{how} must be smaller than RS_SCAN_EXECUTOR_TIMEOUT_SECONDS "
                f"({self.scan_executor_timeout_seconds:g}): a scan has to end itself before "
                "its executor is taken for lost, not after"
            )
        return None

    @property
    def second_factor_role_names(self) -> frozenset[str]:
        """The role names of RS_SECOND_FACTOR_ROLES, as the roles spell them."""
        from app.rbac import Role

        by_lower = {r.value.lower(): r.value for r in Role}
        asked = {n.strip().lower() for n in self.second_factor_roles.split(",") if n.strip()}
        return frozenset(by_lower[n] for n in asked if n in by_lower)

    @property
    def second_factor_roles_problem(self) -> str | None:
        """A name in RS_SECOND_FACTOR_ROLES that is no role (None = none): a
        misspelt role would be an account left without the rule, silently."""
        from app.rbac import Role

        known = {r.value.lower() for r in Role}
        asked = [n.strip() for n in self.second_factor_roles.split(",") if n.strip()]
        unknown = [n for n in asked if n.lower() not in known]
        if unknown:
            return f"RS_SECOND_FACTOR_ROLES names {', '.join(unknown)}: the roles are " + ", ".join(
                r.value for r in Role
            )
        return None

    @property
    def capacity_problem(self) -> str | None:
        """Why the request limit and the connection pool do not fit together
        (None = they do). A request holds a connection for as long as it is
        being served, so the requests let in at once must be fewer than the
        connections there are; the spare ones are for the background jobs."""
        connections = self.db_pool_size + self.db_max_overflow
        if self.max_concurrent_requests >= connections:
            return (
                f"RS_MAX_CONCURRENT_REQUESTS ({self.max_concurrent_requests}) must be smaller "
                f"than RS_DB_POOL_SIZE + RS_DB_MAX_OVERFLOW ({connections})"
            )
        return None

    @property
    def smtp_configured(self) -> bool:
        return bool(self.smtp_host)

    @property
    def oidc_enabled(self) -> bool:
        return bool(self.oidc_issuer and self.oidc_client_id and self.oidc_client_secret)

    @property
    def saml_enabled(self) -> bool:
        return bool(self.saml_idp_entity_id and self.saml_idp_sso_url and self.saml_idp_certificate)

    @property
    def is_development(self) -> bool:
        return self.env.strip().lower() in _DEVELOPMENT_ENVS

    @property
    def is_production(self) -> bool:
        """Anything that is not explicitly development or test. A mistyped
        ``RS_ENV`` ("prod", "staging") gets the production guards, not none."""
        return not self.is_development


@lru_cache
def get_settings() -> Settings:
    return Settings()
