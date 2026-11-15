## 7. Security design

This section describes how RiftScope protects its assets, and where each protection is implemented and tested. It defines the security controls `SEC-01` to `SEC-40` (register in §7.8). Behaviour that the controls act on is described in §4: sign-in in §4.1, target authorization in §4.2, the scan lifecycle in §4.3, the egress proxy in §4.4, AI assistance in §4.6, definitions in §4.8 and licensing in §4.9. The full role and permission matrix is in RS-AM §6 ([RS-AM](../admin-manual/ADMIN-MANUAL.en.md)); this section describes the model and its enforcement point only. Settings are named here; their full reference is RS-AM §5.2.

Backend modules are named by their Python module path under `api/app/` (for example `app.scanning.egress_proxy`). Containers use the fixed identifiers `C-01 db`, `C-02 api`, `C-03 worker`, `C-04 mobsf` and `C-05 web`. The *scan executor* is the process that runs scans: `C-03 worker` when `RS_SCAN_WORKER=external` (the root `compose.yaml`), otherwise `C-02 api` (`RS_SCAN_WORKER=embedded`, the default and the setting of the offline and Coolify compose files).

### 7.1 Threat model summary

The threat model below is a design-level summary built from the code at commit `814d332`. It follows STRIDE (Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege). The labels `B1` to `B7` name trust boundaries inside this section only; they are not document-wide identifiers.

#### 7.1.1 Assets

| Asset | Why it matters | Where it lives |
|---|---|---|
| Target authorization records | They decide what may be scanned: the signed Rules of Engagement (RoE), ownership verification, the authorization window and the destructive-testing grant | `projects`, `targets` and `documents` tables in `C-01 db` |
| Scan egress capability | Traffic sent to a system nobody authorized is unauthorized scanning, which is illegal | The scan executor (`C-03 worker`, or `C-02 api` in embedded mode) and, for retests, test logins and ownership checks, `C-02 api` |
| Findings, evidence and reports | Confidential vulnerability data of the assessed organization | `C-01 db` |
| Stored secrets | Target login credentials, webhook signing secrets, issue-tracker tokens and the Update Server instance token | `C-01 db`, encrypted (§7.5) |
| `RS_SECRET_KEY` | Signs every session and derives the key that encrypts stored secrets. Whoever holds it can sign in as anyone | Environment of `C-02 api` and `C-03 worker` |
| User credentials | Password hashes, API token hashes and session cookies | `C-01 db`; the browser's cookie store |
| Audit log | Accountability for sign-ins, approvals, grants and configuration changes | `audit_log` table in `C-01 db` |
| Vendor trust root and license state | Decide the edition, the limits and whether definitions install | `api/vendor-keys/` in the image, `RS_VENDOR_PUBLIC_KEY`, `C-01 db` |
| Definitions content | Decides what scans test (probe lists, header rules, Nuclei templates, CVE data, APK rule classification) | `RS_OFFLINE_DATA_DIR` volume and `C-01 db` |
| Uploaded APKs | Intellectual property of the app's owner | `RS_OFFLINE_DATA_DIR/apk-jobs` until the deep-analysis job ends; `C-04 mobsf` until the report is read (unless `RS_MOBSF_KEEP_SCANS=true`) |

#### 7.1.2 Actors

| Actor | Trust | How it reaches RiftScope |
|---|---|---|
| Signed-in user (Admin, Lead, Tester, Developer, Client viewer) | Trusted within the role's permissions and, when pinned, one organization | Web app through `C-05 web` |
| CI pipeline | Acts as the token's owner; cannot approve or grant (`SEC-11`) | `Authorization: Bearer rs_…` |
| Unauthenticated network client | Untrusted | The published port of `C-05 web`: sign-in, `/api/health`, the OIDC routes, `/api/docs` |
| Insider exceeding their authority | Authenticated, possibly malicious | Any route the role allows |
| Hostile or compromised target | Untrusted data source | Responses to scans, retests and verification checks; DNS answers for its name |
| Hostile file | Untrusted | APK uploads, content bundles, Nuclei template archives, documents, API specifications |
| Vendor (Update Server and its signing key) | Trusted signer | Signed licenses, bundles and packages; the `/v1` instance API when online |
| External services | Partly trusted | OIDC identity provider, AI provider, webhook receivers, Jira or GitHub, SMTP relay |
| MobSF | Third-party program, partly trusted | Receives APKs from the executor and returns a JSON report |
| Host administrator | Fully trusted: holds the database, the environment and the secrets | Host shell, environment variables, database |

#### 7.1.3 Trust boundaries

| Label | Boundary | Enforced by |
|---|---|---|
| B1 | Browser or CI client to `C-05 web` | TLS terminated in front of `C-05 web` (an operator task), nginx body limits and security headers (`SEC-23`, `SEC-38`) |
| B2 | `C-05 web` to `C-02 api` | Same-origin reverse proxy; authentication, CSRF guard, RBAC, body limit and admission control in the API (`SEC-03` to `SEC-11`, `SEC-23`, `SEC-24`) |
| B3 | `C-02 api` and `C-03 worker` to `C-01 db` | Database credentials; the `data` network is `internal: true` in `deploy/docker-compose.offline.yml` (`SEC-39`) |
| B4 | Scan traffic to targets | Authorization gate, egress policy, scoped transport, egress proxy, kill switch (`SEC-12` to `SEC-22`); a host firewall is an operator task (RS-AM §10) |
| B5 | `C-02 api` and `C-03 worker` to `C-04 mobsf` | The internal `mobsf` network and MobSF's API key (`SEC-39`) |
| B6 | `C-02 api` (and the worker for automatic update checks) to external services | SSRF guard, https-only Update Server channel, redaction before any model call (`SEC-27` to `SEC-30`) |
| B7 | Vendor to installation | Ed25519 signatures verified against the vendor public key (`SEC-33` to `SEC-35`) |

```mermaid
flowchart LR
    subgraph B1Z["Users' network"]
        U["Users by role"]
        CI["CI pipeline (API token)"]
    end
    subgraph HOST["RiftScope host (root compose.yaml)"]
        WEB["C-05 web (nginx)"]
        API["C-02 api"]
        WRK["C-03 worker with per-scan egress proxy"]
        DB[("C-01 db")]
        subgraph MNET["mobsf network (internal)"]
            MOB["C-04 mobsf"]
        end
    end
    T["Authorized targets"]
    EXT["IdP, AI provider, webhooks, Jira or GitHub, SMTP"]
    US["Update Server (vendor)"]
    FILES["Signed license and bundle files"]
    U -- "B1: HTTPS via operator TLS" --> WEB
    CI -- "B1" --> WEB
    WEB -- "B2: /api reverse proxy" --> API
    API -- "B3" --> DB
    WRK -- "B3" --> DB
    API -- "B5" --> MOB
    WRK -- "B5" --> MOB
    WRK -- "B4: scans, scope-enforced" --> T
    API -- "B4: retests, test logins, ownership checks" --> T
    API -- "B6: SSRF guard, redaction" --> EXT
    API -- "B6: admin-initiated, https" --> US
    WRK -- "B6: automatic checks, opt-in" --> US
    FILES -- "B7: Ed25519 verified" --> API
```

The diagram shows the five containers of the root `compose.yaml` inside the host, MobSF alone on its internal network, and the seven trust boundaries crossed by traffic to users, the database, MobSF, the authorized targets, external services, the vendor's Update Server and imported signed files.

In `deploy/docker-compose.offline.yml` there is no worker and no MobSF: `C-02 api` runs scans itself, sits on the `edge` and `data` networks, and `C-01 db` is reachable only on the internal `data` network.

#### 7.1.4 Threats

| STRIDE | Threat | Affected asset | Controls | Residual risk |
|---|---|---|---|---|
| Spoofing | Password guessing or credential stuffing at `POST /api/auth/login` | User credentials | `SEC-01`, `SEC-02` | The lock is per account, not per source address, so an attacker who knows an address can keep that account locked (15 minutes per 10 failures) |
| Spoofing | Forged or stolen session cookie | User credentials | `SEC-03`, `SEC-04`, `SEC-07` | A stolen cookie works until it expires (8 hours) or the user's session version changes; it is not bound to a client |
| Spoofing | Stolen API token used as its owner | User credentials | `SEC-10`, `SEC-11` | A token is a bearer secret valid until revoked or expired (at most 365 days). Reactivating a user re-enables tokens that were not revoked (`OI-P2-01`) |
| Spoofing | SSO account takeover through an unverified email or an over-privileged first sign-in | User credentials | `SEC-06` | Linking relies on the identity provider's `email_verified` claim; the redirect flow has no automated test (`OI-P2-06`) |
| Spoofing | False client address written into the audit log | Audit log | `SEC-37` | Behind a second proxy in front of nginx the recorded address is that proxy's (`LIM-14`) |
| Tampering | Cross-site request forgery of a state-changing request | Target authorization records, findings | `SEC-05`, `SEC-03` | None known while the custom header is required |
| Tampering | Forged license, bundle or package; license signed with the development key | Vendor trust root and license state, definitions | `SEC-33`, `SEC-34`, `SEC-35` | A build from source can be edited; release images must carry the vendor key under `api/vendor-keys/` (`LIM-23`) |
| Tampering | Editing or deleting audit entries | Audit log | `SEC-36` | The account that owns the schema can drop the triggers and recompute the unkeyed chain (`OI-P2-02`, `LIM-15`) |
| Tampering | Changing stored secrets or target settings in the database | Stored secrets | `SEC-32` | Authenticated encryption detects tampering of secrets, not of other columns |
| Tampering | Malicious content in a definitions package | Definitions content | `SEC-35`, `SEC-18` | Definitions are data; Nuclei templates are still run by Nuclei and rely on the template screen |
| Repudiation | Denying an approval, a grant or a configuration change | Audit log | `SEC-36`, `SEC-37`, `SEC-11` | An automatic definitions check has no actor; its entry names the administrator who enabled the mode |
| Information disclosure | A client viewer reads another organization's projects, findings, reports or documents | Findings, evidence and reports | `SEC-09`, `SEC-08` | None known; scoping fails closed |
| Information disclosure | Secrets captured in evidence, or sent to a hosted AI model | Stored secrets, evidence | `SEC-29`, `SEC-30` | Pattern redaction can miss an unknown secret shape; a hosted model is used only when configured |
| Information disclosure | A database dump reveals credentials | Stored secrets, user credentials | `SEC-32`, `SEC-01`, `SEC-10` | The encryption key derives from `RS_SECRET_KEY`, held in the same deployment |
| Information disclosure | Clickjacking, MIME sniffing or cached API responses | Findings, evidence and reports | `SEC-38` | No automated test of the headers (`OI-P2-04`); the CSP allows inline styles |
| Denial of service | Oversized request bodies, sent before authentication | API availability | `SEC-23` | None known |
| Denial of service | A request flood stalls the API | API availability | `SEC-24` | Excess requests are refused with `503`; one API process uses one CPU core (`LIM-18`) |
| Denial of service | A crafted archive (APK, bundle) or decompiler output exhausts memory or disk | Executor availability | `SEC-25`, `SEC-26` | jadx and apktool are external programs, bounded only by time, heap and a disk quota |
| Denial of service | A hostile target stalls the scanner with slow or huge responses | Executor availability | `SEC-16`, `SEC-17` | None known |
| Elevation of privilege | A user scans a system that is not authorized | Scan egress capability | `SEC-12`, `SEC-13`, `SEC-14`, `SEC-15`, `SEC-16`, `SEC-17` | Network-layer confinement of the executor is an operator task (`LIM-03`) |
| Elevation of privilege | DNS rebinding, a private address or a cloud metadata endpoint reached through an in-scope name | Internal network | `SEC-15`, `SEC-16`, `SEC-17` | Behind an outbound HTTP proxy connections cannot be pinned to the vetted address (`LIM-13`) |
| Elevation of privilege | An external engine bypasses the proxy (other protocols, other ports) | Scan egress capability | `SEC-17`, `SEC-18` | Inside an HTTPS tunnel the proxy sees host and port only (`LIM-02`) |
| Elevation of privilege | An API token or the AI approves work | Target authorization records | `SEC-11`, `SEC-14`, `SEC-30` | An Admin's full API token can still change configuration (`LIM-20`) |
| Elevation of privilege | Destructive testing without authorization | Targets | `SEC-19` | Destructive checks are stubs in this build (`LIM-01`) |
| Elevation of privilege | Server-side request forgery through a webhook URL, a Jira base URL or the ownership check | Internal network | `SEC-27`, `SEC-13` | `RS_NOTIFY_ALLOW_HTTP` and `RS_NOTIFY_ALLOW_PRIVATE` relax the guard when set |
| Elevation of privilege | MobSF used as a way out of the host | Internal network | `SEC-39` | A platform that attaches its own network to every service gives MobSF a route out |
| Elevation of privilege | A first SSO sign-in creates an account with too much access | User credentials | `SEC-06` | Auto-provisioning is off by default; the default role is `Developer` |

**Sources:** `compose.yaml`, `deploy/docker-compose.offline.yml`, `deploy/nginx.conf`, `deploy/README.md` (Network posture, APK deep analysis), `README.md` (Non-negotiable invariants), `api/app/deps.py`, `api/app/routers/auth.py`, `api/app/routers/oidc.py`, `api/app/api_tokens.py`, `api/app/audit.py`, `api/app/crypto.py`, `api/app/scanning/policy.py`, `api/app/scanning/egress_proxy.py`, `api/app/scanning/nuclei_screen.py`, `api/app/offline/trust.py`, `api/app/outbound.py`

### 7.2 Authentication and session security

Every authenticated request resolves to a user in `app.deps.get_current_user`. A request that carries `Authorization: Bearer rs_…` is judged by that API token alone; any other request needs a valid session cookie. People sign in with a password or through OIDC single sign-on (SSO).

#### 7.2.1 Passwords and lockout

- **Hashing.** `app.security` hashes with `argon2-cffi`'s `PasswordHasher()` using the library's default parameters. `api/uv.lock` pins `argon2-cffi` 25.1.0. Per that library's documentation its defaults are Argon2id, time cost 3, memory 65,536 KiB, parallelism 4, a 16-byte random salt and a 32-byte hash (the RFC 9106 low-memory profile). RiftScope's code does not set these values and does not rehash when they change (`OI-P2-03`).
- **Timing.** For an unknown account, `verify_password` still verifies against a fixed dummy hash, and a locked account's password is still verified, so response time does not reveal whether an account exists or is locked.
- **Policy.** A new password must be 12 to 1,024 characters (`MIN_PASSWORD_LENGTH`; schemas `PasswordChangeIn` and `UserCreateIn`). A sign-in password is accepted at 1 to 1,024 characters. The seeded administrator (`app.seed`) refuses a password that starts with `change-me` or is shorter than 12 characters.
- **Uniform refusal.** `POST /api/auth/login` answers every refusal (unknown address, wrong password, disabled account, locked account) with the same `401` and the message `Invalid email or password`.
- **Lockout.** `RS_MAX_FAILED_LOGINS` (default 10) consecutive failures lock the account for `RS_LOCKOUT_MINUTES` (default 15). The count is one SQL `UPDATE` computed in the database, so parallel guesses each count. When the threshold is reached the counter resets and `locked_until` is set. A correct password clears the counter only if the account is still unlocked at that instant.
- **Password change.** `POST /api/auth/password` requires the current password. Wrong guesses count towards the same lock; while the account is locked the route answers `429` with `Too many wrong attempts. Try again later.` The route is human-only (`SEC-11`), because it answers with a session.
- **Switching passwords off.** With `RS_PASSWORD_LOGIN_ENABLED=false` the login route answers `403` with `Password login is disabled`. API tokens keep working.
- **Audit.** Failures are recorded as `auth.login_failed` and lockouts as `auth.lockout` (details: email and whether the attempt was a sign-in or a password change). The password is never recorded.

#### 7.2.2 Sessions

- **Token.** A session is a JWT signed with HMAC-SHA256 (`HS256`) using `RS_SECRET_KEY`. Its claims are `sub` (user id), `ver` (the user's `session_version`), `iat` and `exp`. Decoding accepts `HS256` only.
- **Lifetime.** `RS_SESSION_TTL_MINUTES` (default 480, that is 8 hours), counted from issue. There is no renewal. Sessions are issued at password sign-in, at a password change and at the end of the SSO callback.
- **Cookie.** Name `rs_session` (`RS_SESSION_COOKIE`), `HttpOnly`, `SameSite=Lax`, `Path=/`, `Max-Age` equal to the lifetime. `Secure` is set when `RS_COOKIE_SECURE=true`, or when `RS_COOKIE_SECURE` is unset and `RS_PUBLIC_URL` starts with `https://`.
- **Per-request check.** The signature and expiry must verify, the user must exist and be active, and the token's `ver` must equal the user's current `session_version`; otherwise `401` (`Not authenticated` or `Session is no longer valid`).
- **Revocation.** There is no per-session record. Incrementing `users.session_version` revokes every outstanding session of that user. This happens on sign-out (only a token that is still current can do it, and it signs the user out on every device), on a password change (the current session is then re-issued), and on a change of role, organization or active state (`app.routers.users`).
- **SSO round trip.** During the OIDC redirect, Starlette's `SessionMiddleware` keeps the state, nonce and PKCE verifier in a cookie named `rs_oidc`, signed with `RS_SECRET_KEY`, with a maximum age of 600 seconds, `SameSite=Lax`, and `Secure` under the same rule as the session cookie.

#### 7.2.3 Cross-site request forgery

The middleware `csrf_and_headers` in `app.main` refuses any request whose method is not `GET`, `HEAD` or `OPTIONS` unless it carries the header `X-RiftScope-CSRF: 1`. The refusal is `403` with `Missing CSRF header`. A cross-site form cannot set a custom header, and a cross-origin script that sets one needs a CORS preflight, which succeeds only for the origins in `RS_CORS_ORIGINS`. The web app sends the header on every mutating request (`web/src/lib/api.ts`). A request that authenticates with an API token and carries no session cookie is exempt, because it has no ambient credential a foreign page could use. `SameSite=Lax` on the session cookie is a second layer.

#### 7.2.4 OIDC single sign-on

- **Enabling.** SSO is on when `RS_OIDC_ISSUER`, `RS_OIDC_CLIENT_ID` and `RS_OIDC_CLIENT_SECRET` are all set. Authlib's Starlette client reads the provider's metadata from `<issuer>/.well-known/openid-configuration` and requests the scopes in `RS_OIDC_SCOPES` (default `openid email profile`).
- **Flow.** `GET /api/auth/oidc/login` redirects to the provider with `redirect_uri` `<RS_PUBLIC_URL>/api/auth/oidc/callback`, using the authorization-code flow with PKCE (`code_challenge_method` `S256`). `GET /api/auth/oidc/callback` exchanges the code (`authorize_access_token`), which checks the state and PKCE verifier kept in `rs_oidc` and returns the ID-token claims. Any `OAuthError` redirects to `/login?error=sso_failed`.
- **Account mapping** (`resolve_sso_user`). A user is found by issuer and subject. Failing that, an existing account is linked by email only when the claim `email_verified` is `true` and the account has no other subject (`user.sso_link` is audited). Failing that, a new account is created only when `RS_OIDC_AUTO_PROVISION=true`, the token has an email, the license includes SSO provisioning, a seat is free and the default role (`RS_OIDC_DEFAULT_ROLE`, default `Developer`) is not `ClientViewer`. SSO never changes an existing account's role.
- **Refusals** redirect to `/login?error=<code>` with one of `sso_invalid_token`, `sso_email_unverified`, `sso_account_conflict`, `sso_not_provisioned`, `sso_seat_limit` or `account_disabled`.

#### 7.2.5 API tokens

- **Format.** `rs_` followed by 43 URL-safe characters from `secrets.token_urlsafe(32)` (256 bits). The token is shown once, at creation. The database keeps its SHA-256 hash and an 11-character display prefix.
- **Validity.** Default expiry 90 days, at most 365; at most 25 active tokens per user. A token stops working when it is revoked, when it expires, or while its user is inactive. It does not stop working when password sign-in is disabled, when the user's password changes or when the account is locked.
- **Use.** A presented token longer than 200 characters is refused. A request that presents a token is judged by it alone: a bad token is refused even with a valid session cookie. The token acts with its user's current role. A read-only token may only make `GET`, `HEAD` and `OPTIONS` requests (otherwise `403`). Last use is recorded at most once a minute.
- What a token may not do is in §7.3.4.

#### 7.2.6 Start-up guards for the signing key

`create_app` refuses to start when `Settings.secret_key_problem` reports a problem. A key that starts with `change-me` is refused in every environment. Outside development a key must not start with `dev-` and must be at least 32 characters long. Development means `RS_ENV` is one of `development`, `dev`, `local`, `test`, `testing` or `ci`; every other value gets the production checks. The worker applies the same check before it starts (`app.worker.main`). The root `compose.yaml` defaults `RS_ENV` to `development`; the offline and Coolify compose files set `production` (`LIM-24`).

**Sources:** `api/app/security.py` (`hash_password`, `verify_password`, `create_session_token`, `decode_session_token`), `api/app/sessions.py` (`issue_session`), `api/app/deps.py` (`get_current_user`), `api/app/routers/auth.py` (`login`, `logout`, `change_password`, `_record_failed_login`), `api/app/routers/oidc.py` (`_oauth`, `resolve_sso_user`, `oidc_callback`), `api/app/main.py` (`csrf_and_headers`, `SessionMiddleware`), `api/app/api_tokens.py`, `api/app/config.py` (`Settings`, `secret_key_problem`), `api/app/schemas.py` (`LoginIn`, `PasswordChangeIn`), `api/app/seed.py`, `api/app/worker.py`, `api/uv.lock`, `web/src/lib/api.ts`, `compose.yaml`

### 7.3 Authorization model

#### 7.3.1 Roles and permissions

Roles are coarse; permissions are what the code checks. `app.rbac` defines five roles (`Admin`, `Lead`, `Tester`, `Developer`, `ClientViewer`) and 19 permissions (`Permission`), and maps each role to a fixed set in `ROLE_PERMISSIONS`. `Admin` holds every permission; `Lead` holds 15, `Tester` 8, `Developer` 6 and `ClientViewer` 3 (`projects:read`, `findings:read`, `reports:read`). `projects:delete` and `system:manage` belong to `Admin` alone. The full role-by-permission matrix is maintained in RS-AM §6 (matrix in §6.1) and is not repeated here.

#### 7.3.2 Enforcement point

- **Server side.** Every protected route declares the permission it needs through the FastAPI dependency `app.deps.require(permission)`, usually as a typed alias such as `Runner = Annotated[User, Depends(require(Permission.SCANS_RUN))]`. The dependency first authenticates (`get_current_user`, §7.2) and then answers `403` with `Missing permission: <permission>` when the role lacks it. This dependency is the only place a permission is decided.
- **Frontend mirror.** `GET /api/auth/me` returns the signed-in user's `permissions`, computed from the same matrix (`app.serializers.me_out` calls `rbac.permissions_for`). The web app's `useAuth().can()`, `ProtectedRoute` and the `permission` field of navigation entries (`web/src/lib/nav.ts`) hide pages and controls the user cannot use. The mirror is read-only and never authoritative: a hidden control that is called anyway is refused by the API.
- **License layer.** Routes that start gated work also declare `app.entitlements.require_feature(...)`. It runs after authentication, so an anonymous caller learns nothing about the license. License state never gates the authorization gate, the kill switch, other safety controls or signing in (`DEC-13`).

#### 7.3.3 Organization scoping

`app.scoping` adds row-level scoping on top of RBAC. A user is restricted when they are pinned to an organization (`users.organization_id`) or hold `ClientViewer`. A restricted user sees only projects of their organization; a `ClientViewer` with no organization sees nothing (fail closed). Staff roles without an organization see every organization. `get_project_or_404` and `get_target_or_404` answer `404`, not `403`, for an object the user may not see, so its existence is not revealed. SSO auto-provisioning never creates a `ClientViewer` (§7.2.4), and moving a user to another organization revokes their sessions (§7.2.2).

#### 7.3.4 API tokens: what they cannot do

- **Approve or grant.** `app.deps.require_human` (used as `dependencies=[HumanOnly]`) refuses any request authenticated by an API token with `403` and `This action needs a signed-in person: API tokens cannot approve or grant`. It guards 19 routes: approving or rejecting a scan, approving an ownership letter (per target and per project), approving, rejecting or promoting an AI proposal, accepting a risk, granting destructive testing, resuming after the kill switch, creating, changing and deleting users, creating API tokens, approving or running a schedule, approving a specification's functions, changing one's own password, and deleting a project. `tests/test_api_tokens.py` pins this exact set.
- **Halting is allowed, resuming is not.** `POST /api/system/kill-switch` needs `scans:run` and accepts a token, so a pipeline can stop scanning; `POST /api/system/resume` is human-only.
- **Writing as a read-only token.** Refused by HTTP method (§7.2.5).
- **Hiding.** Every audit entry written while a token authenticated the request carries `via_token` with the token's display prefix (`app.audit.record`).
- A full (not read-only) token of an `Admin` can still change configuration that is not an approval or grant (`LIM-20`).

#### 7.3.5 Authorization of actions on targets

Target authorization is a second authorization layer that applies to every role, including `Admin`. Its runtime flow is in §4.2 and §4.3.

- **The gate.** `app.gate.evaluate_target` is the single decision. A target is actionable only when it is `ready`, its ownership is `verified`, its project is `active` with a signed RoE on file, and the current time is inside the project's authorization window. A mobile app target is never actionable. `assert_actionable` is called when a scan is planned and approved, when the dispatcher starts it, on every executor poll while it runs (`app.scanning.dispatch.enforce_gate`, which ends a running scan whose authorization was withdrawn), and before a retest, a test login, a scheduled run and an AI-drafted plan.
- **Database constraints.** The schema backs the gate: `ck_target_ready_verified` (a target is `ready` only when `verified`), `ck_target_verified_evidence` (a verified target records when and how), `ck_project_active_has_roe` (an active project has an RoE document), `ck_project_window_order` and `ck_project_destructive_requires_roe`.
- **Ownership verification** (`app.verification`, `targets:verify`, held by `Admin` and `Lead`). A DNS TXT record at `_riftscope.<hostname>`, a token file at `/.well-known/riftscope-challenge.txt`, or a signed authorization letter that a second person approves (the uploader cannot approve their own letter). The HTTP check connects only to vetted public addresses, follows no redirects and caps what it reads (`SEC-13`).
- **Scan approval.** A planned scan waits in `awaiting_approval` until a person approves it (human-only). The scan configuration's `second_approver` policy (`off` by default, `destructive` or `always`) can require that the approver is not the requester. An approval older than `RS_SCAN_APPROVAL_MAX_AGE_HOURS` (default 24) is not started; the scan is blocked and must be planned again.
- **Destructive testing** needs two keys: the project's destructive grant (`projects:manage`, human-only, licensed feature `scan.destructive`, refused for a closed project or an incomplete signed RoE) and the scan's own opt-in. The grant is checked again at approval and at start; a running scan keeps the grant it started with. Until both keys are present the scan transport and the egress proxy permit only `GET`, `HEAD` and `OPTIONS` (`SEC-19`).

**Sources:** `api/app/rbac.py`, `api/app/deps.py` (`require`, `require_human`, `HumanOnly`), `api/app/serializers.py` (`me_out`), `api/app/entitlements.py` (`require_feature`), `api/app/scoping.py`, `api/app/gate.py`, `api/app/models.py` (`Project`, `Target` constraints), `api/app/verification.py`, `api/app/routers/scans.py` (`approve_scan`), `api/app/routers/projects.py` (`authorize_destructive`), `api/app/routers/system.py` (`engage_kill_switch`, `resume_scanning`), `api/app/scanning/dispatch.py` (`_start_refusal`, `enforce_gate`), `api/app/scanning/settings.py` (`needs_second_approver`), `api/tests/test_api_tokens.py` (`HUMAN_ONLY`), `web/src/routes/ProtectedRoute.tsx`, `web/src/lib/nav.ts`

### 7.4 Input handling and request limits

#### 7.4.1 Request size

Two layers cap what a request may carry. nginx (`C-05 web`) caps the body per location. Inside the API, `app.body_limit.BodyLimitMiddleware` is the outermost middleware: it answers `413` without reading a request whose `Content-Length` is over its route's limit, and cuts off a body that grows past the limit while it streams. The API limit holds when the API is reached without nginx.

| Route | nginx `client_max_body_size` | API limit (`app.body_limit`) |
|---|---|---|
| Any other `/api/` route (JSON) | 2 MB | 2 MB (`DEFAULT_LIMIT`) |
| `/api/uploads/<id>` (one piece of a staged upload) | 8 MB | 8 MB + 64 KB (`staging.MAX_CHUNK_BYTES`) |
| `/api/projects/<id>/apk`, `/api/targets/<id>/apk` | 512 MB | `RS_APK_MAX_MB` (default 200, at most 500) + 1 MB |
| `/api/system/nuclei-templates` | 512 MB | 300 MB + 1 MB |
| `/api/system/bundles` | 512 MB | 2,048 MB + 1 MB (a larger bundle is sent in pieces) |
| RoE and ownership letters (`/api/projects/<id>/roe`, `.../verify/letter`, `/api/targets/<id>/verify/letter`) | 20 MB | 15 MB + 1 MB |
| API specifications (`/api/targets/<id>/specs`, `.../specs/text`) | 20 MB | 16 MB + 1 MB |
| `/api/system/scan-config/import`, `/api/system/scan-wordlists/bulk`, `/api/projects/<id>/targets/bulk` | 20 MB | 8 MB |

Schemas bound strings where it matters (for example passwords at 1,024 characters). A value the database cannot store, such as a NUL character, is answered `422` instead of `500` (`app.main`, handler for `DataError`).

#### 7.4.2 Concurrency

`app.admission.AdmissionMiddleware` admits at most `RS_MAX_CONCURRENT_REQUESTS` (default 16, range 1–32) requests into the application at once. Others wait, first come first served, holding no thread and no database connection. A request that has waited `RS_REQUEST_QUEUE_SECONDS` (default 10) is answered `503` with `Retry-After: 2` and `The server is busy. Try again in a moment.` At most 20 requests per admitted slot may wait (320 by default); beyond that a request is refused at once. `/api/health` bypasses the queue. The API does not start when the limit is not smaller than `RS_DB_POOL_SIZE` + `RS_DB_MAX_OVERFLOW` (`Settings.capacity_problem`). Capacity effects are in §8.1 and §8.2.

#### 7.4.3 Uploads and hostile files

- **Documents** (RoE, ownership letters; `app.documents.store_upload`). The declared content type must be `application/pdf`, `image/png`, `image/jpeg` or `text/plain` (else `415`); empty files are refused; at most 15 MB. The file is stored in the database with its SHA-256. Downloads are served as `attachment` with a sanitised `Content-Disposition` (ASCII fallback plus RFC 5987 `filename*`), so a crafted file name cannot add a header. The content itself is not inspected (`OI-P2-14`, `LIM-26`).
- **Staged uploads** (`app.staging`, `app.routers.uploads`). A large file is sent in pieces of at most 8 MB (the web app sends 4 MB). An upload belongs to the user who started it, must receive each piece at the offset where it ends, may not exceed its declared size, and is removed after one hour without activity. A user holds at most three unfinished uploads. Each kind of file has its own size limit and permission (`app.uploads.KINDS`: APK with `scans:run`, Nuclei templates and bundles with `system:manage`) and the license feature it needs is checked when the upload begins. Pieces are kept in `riftscope-uploads` under the system temporary directory, created with mode `0700`; starting a fourth unfinished upload drops the oldest.
- **APK analysis** (`app.apk.container`). An APK is treated as a hostile ZIP archive: nothing is extracted to disk and no declared size is trusted. Limits per analysis: 100,000 entries, 96 MB per inflated entry, 1,024 MB inflated in total, 4 MB of manifest, 100 DEX files and 120 seconds (`RS_APK_ANALYSIS_SECONDS`). A check stopped by a limit is reported as incomplete, not clean. One API process runs at most two analyses at once and answers a third with `429`.
- **Decompilers** (`app.apk.decompile`). jadx and apktool run with a time limit (`RS_APK_DECOMPILE_SECONDS`, 900), a heap limit (`RS_APK_DECOMPILE_MEMORY_MB`, 2048) and a disk quota for their output (`RS_APK_DECOMPILE_DISK_MB`, 4096).
- **Bundles** (`app.offline.bundle`). The manifest and its signature must come first in the archive and are read under small caps (1 MB and 4,096 bytes). Nothing else is read until the signature verifies. The reader is then capped at the content size the signed manifest declares, which stops gzip bombs and padded archives; only listed files are extracted, each checked for size and SHA-256, with no `..`, empty or `.` path segments and no file named `_manifest.json`; at most 10,000 entries (`SEC-35`).
- **Licenses.** A license over 64 KiB is refused before parsing (`app.offline.license.MAX_LICENSE_BYTES`).

#### 7.4.4 Data from targets

Responses from targets are untrusted. The scoped transport (`app.scanning.transport`) caps each response body (64 KiB, or 2 MiB where a check reads a whole script), applies a socket timeout (default 8 seconds) and a wall-clock limit per request (four times the timeout, at least 5 seconds), and caps decompression as it inflates. The egress proxy refuses request bodies over 8 MiB, more than 200 header lines, header lines over 64 KiB, and closes an exchange idle for 120 seconds. Evidence is redacted before it is stored (`SEC-29`). Text from targets and findings that reaches an AI model is fenced inside per-call nonce delimiters and declared untrusted data in the system preamble (`app.ai.prompts`, `SEC-30`). Redaction patterns are written to run in linear time on hostile input (`app.redaction`).

#### 7.4.5 Output encoding

HTML reports escape text that comes from findings. The PDF renderer (`app/reporting/html_to_pdf.cjs`) loads the report into Chromium with JavaScript disabled, in an offline browser context, and aborts every request that is not a `data:` URL, so a report cannot fetch anything. CSV and spreadsheet exports neutralise values that a spreadsheet would read as formulas (`app.reporting.textsafe.defuse_formula`) and drop control characters. Evidence placed in issue-tracker descriptions cannot break out of its code block.

#### 7.4.6 Outbound requests and SSRF

Requests to a URL an administrator typed in (notification webhooks, a Jira base URL) go through `app.outbound`. The URL must be `https` (unless `RS_NOTIFY_ALLOW_HTTP=true`) and contain no user name or password. The host is resolved and every address must be public: private, loopback, link-local, reserved, multicast, unspecified, shared (100.64.0.0/10) and cloud-metadata addresses are refused (unless `RS_NOTIFY_ALLOW_PRIVATE=true`); an IPv4-mapped IPv6 address is judged as its IPv4 form. The connection then goes to exactly the vetted address (`transport.pinned_send`), so a second DNS answer cannot substitute an internal one, and redirects are never followed. The guard runs when a channel or connection is saved and again at every send. The Update Server channel is separate (`SEC-28`): `RS_UPDATE_SERVER_URL` must be `https://` outside development, redirects are not followed, and no call is made when `RS_AIR_GAPPED=true`. Scan traffic is governed by the egress policy, not by this guard (§7.7).

**Sources:** `deploy/nginx.conf`, `web/nginx.conf`, `api/app/body_limit.py`, `api/app/admission.py`, `api/app/config.py` (`capacity_problem`), `api/app/main.py`, `api/app/documents.py`, `api/app/staging.py`, `api/app/uploads.py`, `api/app/routers/uploads.py`, `api/app/routers/apk.py` (`MAX_CONCURRENT`), `api/app/apk/container.py` (`Limits`), `api/app/apk/decompile.py`, `api/app/offline/bundle.py`, `api/app/offline/license.py`, `api/app/scanning/transport.py`, `api/app/scanning/egress_proxy.py`, `api/app/redaction.py`, `api/app/ai/prompts.py`, `api/app/reporting/html_to_pdf.cjs`, `api/app/reporting/textsafe.py`, `api/app/outbound.py`, `api/app/offline/online.py` (`problem`, `_client`)

### 7.5 Cryptography and key management

#### 7.5.1 Inventory

| Purpose | Mechanism | Key material | Code |
|---|---|---|---|
| Session tokens | JWT, HMAC-SHA256 (`HS256` only) | `RS_SECRET_KEY` | `app.security` |
| OIDC round-trip cookie `rs_oidc` | Starlette `SessionMiddleware` signed cookie | `RS_SECRET_KEY` | `app.main` |
| Stored secrets (target credentials, webhook secrets, tracker tokens, Update Server instance token) | Fernet (AES-128-CBC with HMAC-SHA256, versioned token) | 32-byte key derived from `RS_SECRET_KEY` with HKDF-SHA256, no salt, `info` = `riftscope.target-auth.v1` | `app.crypto` |
| Passwords | Argon2id with per-hash random salt (library defaults, §7.2.1) | none | `app.security` |
| API tokens | SHA-256 of a 256-bit random token | none | `app.api_tokens` |
| Licenses, license keys (`RSK1-…`) and activation keys | Ed25519 signature over the exact payload bytes | Vendor public key (verify only) | `app.offline.license`, `app.offline.licensekey`, `app.offline.signing` |
| Content bundles v1 and v2, definition packages | Ed25519 signature over the canonical manifest; SHA-256 of every listed file | Vendor public key (verify only) | `app.offline.bundle`, `app.offline.package`, `app.offline.packages` |
| Audit log | SHA-256 hash chain, unkeyed | none | `app.audit` |
| Uploaded documents | SHA-256 digest stored beside the file | none | `app.documents` |
| Webhook deliveries | `X-RiftScope-Signature: sha256=<HMAC-SHA256 of the body>` when the channel has a secret | Channel secret (stored encrypted) | `app.notify` |
| Ownership challenge | `riftscope-site-verification=` followed by `secrets.token_urlsafe(24)` | none | `app.verification` |

Signing keys never live in RiftScope. The vendor's Ed25519 private key signs licenses and bundles on the vendor side (see US-TSD §7, repository `UpdateServer`, `docs/tsd/TSD.en.md`); RiftScope holds public keys only. `app.offline.signing` also contains `LocalSigner` and `KmsSigner` classes used by the vendor-side command-line tools (`api/tools/riftlicense.py`, `api/tools/riftbundle.py`), never by the running service.

#### 7.5.2 `RS_SECRET_KEY` and derived keys

One secret signs sessions, signs the OIDC round-trip cookie and derives the encryption key for stored secrets. It is checked at start-up (§7.2.6). The API and the worker must share it, because the worker decrypts target credentials when it logs in to a target. Consequences of rotating it:

- every session and every pending SSO round trip becomes invalid;
- every stored secret becomes undecryptable (`app.crypto.SecretDecryptError`). Target logins then fail as misconfigured, notification and tracker deliveries fail, and the installation registers again with the Update Server as a new instance would. There is no re-encryption tool (`LIM-12`).

#### 7.5.3 Encryption of stored secrets

`app.crypto.encrypt_json` serialises the secret fields as compact JSON and encrypts them with Fernet; `decrypt_json` reverses it. Fernet authenticates the ciphertext, so a tampered or truncated value fails closed. Secrets are encrypted before they reach the database and are never returned by the API (the target, notification and tracker routes report only whether a secret is set). Target credentials are decrypted only in the process that performs the login (`app.target_auth`). The same derived key protects all four kinds of secret, although its `info` label names target authentication only.

#### 7.5.4 Vendor signatures

- **Licenses.** `app.offline.license.verify` parses a JSON wrapper with `payload` (a string) and `signature` (base64), and verifies the Ed25519 signature over the UTF-8 bytes of `payload` with `cryptography`'s `Ed25519PublicKey.verify`. It refuses files over 64 KiB, malformed wrappers and payload fields outside their bounds. A license bound to another installation (`instance`, of the form `rsi_` followed by 32 hexadecimal characters) is invalid here. Expiry is judged against the later of the wall clock and the latest date the installation has observed (`system_state.clock_high_water`), so setting the clock back does not revive a license. An older license cannot replace a newer one. Expired licenses keep working for `grace_days` (default 14); after that the installation runs as Community. The field-level format is in US-TSD §6; what RiftScope accepts and refuses is in §6.3.
- **License keys and activation keys.** An `RSK1-…` key carries the same payload bytes and signature as a license file, packed as Crockford base32 with a CRC-32, and is verified exactly like the file. An activation key is the license re-signed by the vendor with `instance` set to this installation. An activation request (`RSR1-…`) is not signed; its CRC-32 only catches typing errors.
- **Bundles and packages.** The signature covers the canonical manifest, which lists every file with its size and SHA-256. Import refuses a bad signature, a file not listed, a changed size or hash, a downgrade, and (for v2 packages) a release the vendor revoked, a release made after the license's update entitlement ended, or one built for another engine version (`app.offline.packages`).

#### 7.5.5 Trust root and the development key

`app.offline.trust.trusted` decides which public keys verify licenses and bundles:

1. Keys built into the build: every `*.pem` under `api/vendor-keys/` (at most 8). When at least one exists, these are the only trust roots; configuration cannot add to or replace them in any environment.
2. Otherwise the Ed25519 keys in `RS_VENDOR_PUBLIC_KEY` (one or several PEM blocks, to allow rotation).
3. The development key (`DEV_VENDOR_PUBLIC_KEY` in `app.config`; its private half is in `deploy/dev-keys/`, so anyone can sign with it) is trusted only when `RS_TRUST_DEV_VENDOR_KEY=true` and `RS_ENV` is a development environment, and never beside built-in keys. It is never accepted as a built-in key.

With no trusted key nothing verifies, no license installs, no bundle imports, and the installation runs as Community. Outside development, `trust.problem` stops the API from starting when `RS_TRUST_DEV_VENDOR_KEY=true` or when `RS_VENDOR_PUBLIC_KEY` holds the development key, and in every environment when `RS_VENDOR_PUBLIC_KEY` is set but holds no Ed25519 key. A key is identified by `key_id`: the first 16 hexadecimal characters of the SHA-256 of its PEM encoding (`signing.key_id`). At the documented commit `api/vendor-keys/` contains only a `README.md`; release images must add the vendor key (`LIM-23`).

#### 7.5.6 Transport security

RiftScope's containers speak plain HTTP to each other. TLS for users is terminated in front of `C-05 web` by the operator's reverse proxy or platform, and `RS_COOKIE_SECURE` (or an `https://` `RS_PUBLIC_URL`) marks cookies `Secure`. nginx sets no `Strict-Transport-Security` header. Outbound, the Update Server must be `https://` outside development; integrations must be `https` unless relaxed (§7.4.6); SMTP uses implicit TLS on port 465 and otherwise STARTTLS when `RS_SMTP_STARTTLS=true` (the default). The scan transport verifies a target's certificate unless the target's owner accepted that certificate in the target's scan settings.

**Sources:** `api/app/security.py`, `api/app/main.py`, `api/app/crypto.py`, `api/app/target_auth.py`, `api/app/api_tokens.py`, `api/app/offline/signing.py`, `api/app/offline/trust.py`, `api/app/offline/license.py` (`verify`), `api/app/offline/licensekey.py`, `api/app/offline/bundle.py`, `api/app/offline/packages.py`, `api/app/offline/service.py` (`clock_high_water`), `api/app/offline/online.py`, `api/app/notify.py` (`sign`, SMTP sender), `api/app/verification.py` (`new_token`), `api/app/config.py` (`DEV_VENDOR_PUBLIC_KEY`), `api/app/scanning/transport.py`, `api/vendor-keys/README.md`, `deploy/README.md` (Which key is trusted, Keys in a KMS/HSM), `docs/licensing.md` (§8)

### 7.6 Audit logging

#### 7.6.1 Events

`app.audit.record` appends one entry per security-relevant action, in the same database transaction as the change it records, so both commit or neither does. 121 call sites at commit `814d332` write the following actions (grouped by prefix; `{a,b}` abbreviates alternatives).

| Area | Actions |
|---|---|
| Sign-in | `auth.login` (details: method `password` or `sso`), `auth.login_failed`, `auth.lockout`, `auth.logout` |
| Users and access | `user.create`, `user.delete`, `user.role_change`, `user.organization_change`, `user.activate`, `user.deactivate`, `user.password_change`, `user.sso_link`, `api_token.create`, `api_token.revoke`, `organization.{create,update}` |
| Projects and authorization | `project.{create,update,activate,close,delete}`, `project.roe_upload`, `project.destructive_authorize`, `project.destructive_revoke` |
| Targets and verification | `target.{create,update,delete,ready}`, `target.verify.{dns_txt,well_known}`, `target.verify.letter_upload`, `target.verify.letter_approve`, `target.verification_revoke`, `target.preflight.{allowed,blocked}`, `target.auth.{update,clear,test}`, `target.scan_settings.update` |
| Scans | `scan.{plan,approve,reject,queued,start,stop,blocked,killed,cancelled,interrupted,executed,scheduled}`, `schedule.{create,update,approve,enable,disable,delete,skip,missed,error}`, `scan_preset.{create,update,delete}`, `killswitch.engage`, `killswitch.resume` |
| Scan configuration | `scan_settings.update`, `scan_settings.apk_rule`, `scan_settings.apk_rule_reset`, `scan_config.{import,revert}`, `header_rule.{add,update,reset,delete}`, `wordlist.{add,bulk_add,toggle,default_toggle,delete}`, `nuclei_templates.{upload,remove}` |
| Findings | `finding.{update,manual_create,severity_confirm,reopened,risk_accept,risk_acceptance_expired,risk_acceptance_ended,compliance_map}`, `finding.{suppressed_by_rule,suppression_released}`, `finding.{retest_start,retest_done,retest_result}`, `finding.{issue_create,issue_unlink,issue_close_comment,fix_claimed_by_tracker}`, `suppression_rule.{create,update,delete}`, `resolution.promote` |
| Specifications and reports | `spec.ingest`, `spec.approve`, `function.decide`, `report.generate` |
| Licensing and definitions | `license.install`, `license.activate_online`, `bundle.import`, `definitions.{check,install,reject,revoked}`, `updates.settings` |
| AI and APK | `ai.{propose,approve,reject}`, `apk.analyze`, `apk.deep_analysis`, `apk.review.apply` |
| Integrations | `notification_channel.{create,update,delete,test}`, `tracker.{connect,update,disconnect}` |

#### 7.6.2 Entry content

Each entry holds `created_at` (UTC), the actor's id and email (empty for system actions such as an automatic definitions check), `action`, `entity_type`, `entity_id`, the project and target it concerns, the client address (`SEC-37`) and a JSON `details` object. An action taken with an API token adds `via_token` (the token's display prefix, never the token). Passwords are never written; the password-change entry records only the fact of the change. Entries that change the scan configuration also create a configuration version (`app.scan_config_history.note_audit`).

#### 7.6.3 Integrity properties

- **Hash chain.** Each entry stores `prev_hash` and `hash` = SHA-256 of `prev_hash`, a newline and the canonical JSON (sorted keys, compact separators) of the entry's content. The first entry's `prev_hash` is `genesis`. The hashed field names are frozen: the project column is hashed under its original name `engagement_id`, so existing hashes stay valid after the rename in migration 0018.
- **Linear order.** Writers take the PostgreSQL transaction-level advisory lock `0x52696674` before reading the previous hash, so concurrent writers cannot fork the chain.
- **Append-only at the database.** Migration 0002 adds triggers that raise `audit_log is append-only: <operation> is not permitted` on `UPDATE`, `DELETE` and `TRUNCATE`.
- **Verification.** `GET /api/audit/verify` (`audit:read`, held by `Admin` and `Lead`) recomputes the whole chain in batches of 5,000 rows and returns `ok`, `entries` and `first_bad_id`.
- **Reading.** `GET /api/audit` filters, searches (with a trigram index from migration 0017) and pages the log; `GET /api/audit/facets` lists filter values. Both need `audit:read`.

#### 7.6.4 Limits of the integrity guarantee

The chain is tamper-evident against editing or deleting individual rows. It is not keyed and its head is not anchored outside the database, and the account that runs the migrations owns the table (the downgrade of migration 0002 drops the triggers). Someone holding that account can therefore disable the triggers, change rows and recompute every later hash, and `/api/audit/verify` would report a clean chain. The module docstring of `app.audit` states that such a bypass would be detected; that holds only for partial edits (`OI-P2-02`, `LIM-15`). Signing operations of the vendor key are audited by the vendor's KMS or HSM, not by RiftScope (`deploy/README.md` §8).

**Sources:** `api/app/audit.py` (`record`, `verify_chain`, `_content`, `_hash`), `api/app/routers/audit.py`, `api/alembic/versions/0002_phase1_engagement_authorization_core.py`, `api/alembic/versions/0017_audit_log_paging_indexes.py`, `api/alembic/versions/0018_rename_engagement_to_project.py`, `api/app/api_tokens.py` (`via_token`), `api/app/routers/users.py`, `api/app/routers/auth.py`, `api/app/scan_config_history.py`, `api/app/offline/agent.py`

### 7.7 Network security

#### 7.7.1 Container networks

| Deployment file | Networks | Published host ports | Notes |
|---|---|---|---|
| `compose.yaml` (root) | `default` (db, api, worker, web); `mobsf`, `internal: true` (api, worker, mobsf) | None (`expose` only) | `docker-compose.override.yml`, merged automatically when present, publishes web on `8080` and db on `127.0.0.1:5432` for local development |
| `deploy/docker-compose.offline.yml` | `data`, `internal: true` (db, api); `edge` (api, web) | web on `${RS_HTTP_PORT:-8080}` | No worker, no MobSF; `RS_ENV=production`, `RS_AIR_GAPPED=true` |
| `deploy/docker-compose.coolify.yml` | Coolify's own network | None (the platform's proxy routes to web) | MobSF is a commented block with an internal `mobsf` network |

Only `C-05 web` is meant to be reachable by users. `C-02 api` is reached through nginx's `/api/` reverse proxy, which makes the browser's traffic same-origin.

#### 7.7.2 Scan egress below the AI and the engines

RiftScope originates scan traffic only from code that consults `app.scanning.policy.evaluate` before a connection opens (§4.4):

- **Built-in checks, crawl, target login and TLS probes** send only through `app.scanning.transport.ScopedHttpClient`.
- **Nuclei and ZAP** are started with a per-scan `app.scanning.egress_proxy.EgressProxy` as their proxy. It listens on `127.0.0.1` on an ephemeral port inside the executor process, exists for one scan, and closes every connection when it stops.
- **Policy.** The only allowed host is the target's hostname (lower case, without a trailing dot). Allowed ports are the target's own port plus 80 and 443. The time must be inside the authorization window. Every address the name resolves to must be acceptable: cloud-metadata addresses (seven listed in `METADATA_IPS`, including `169.254.169.254`, `fd00:ec2::254` and `168.63.129.16`) need the project's `allow_metadata_ip`; private, loopback, link-local, reserved and other non-global addresses need `allow_private_ips`. Both flags are set on the project by `projects:manage` and audited as `project.update`.
- **Pinning.** The connection goes only to an address that was vetted, so a rebinding name cannot redirect it. A host's addresses are reused for 30 seconds, but every request is decided again against them.
- **What the proxy sees.** For a `CONNECT` tunnel (HTTPS) it decides host, port, window and addresses when the tunnel opens, and closes open tunnels within 0.5 seconds of a halt. For a plain-HTTP request it also enforces the permitted methods and the target's excluded paths. Inside a tunnel it cannot see methods, paths or the request count (`LIM-02`); the Nuclei template screen (`SEC-18`) holds back templates that would need that.
- **Host firewall.** `deploy/README.md` (Network posture) recommends a host with no default route or a deny-by-default egress firewall that allows only the targets named in the RoE, and holding the engines' container to the targets at the network layer. RiftScope does not ship such rules (`LIM-03`); see RS-AM §10.

#### 7.7.3 MobSF isolation

In the root `compose.yaml`, `C-04 mobsf` is attached only to the `mobsf` network, which is `internal: true`: the API and the worker can reach it, and it can reach nothing outside. Its port is not published. It requires `MOBSF_API_KEY`, taken from `RS_MOBSF_API_KEY` on both sides, and sets `MOBSF_DOMAIN_MALWARE_SCAN=0` so it does not look up domains an app names. MobSF is not behind the scope proxy; the network is what contains it. RiftScope deletes each scan from MobSF after reading the report unless `RS_MOBSF_KEEP_SCANS=true`. A platform that attaches its own network to every service gives MobSF a route out again (`DEC-04`).

#### 7.7.4 Outbound connections

| Connection | From | To | When | Controls |
|---|---|---|---|---|
| Scans | Scan executor | Authorized targets | Approved scans and schedules | `SEC-12` to `SEC-22` |
| Retests, test logins, ownership checks | `C-02 api` (also when a worker runs scans) | Targets; DNS for TXT records | A user's action | Gate, egress policy, verification fetch policy (`OI-P2-09`, `LIM-07`) |
| APK deep analysis | Scan executor | `C-04 mobsf` | After an APK upload | Internal network, API key |
| Update Server | `C-02 api` (manual); scan executor (automatic mode) | `RS_UPDATE_SERVER_URL` | An administrator's action, or every 6 hours by default once automatic updates are switched on | `SEC-28` |
| Webhooks, Jira, GitHub | `C-02 api` (background jobs) | Administrator-supplied URLs | Notifications, issue sync | `SEC-27` |
| SMTP | `C-02 api` | `RS_SMTP_HOST` | Email notifications | TLS as in §7.5.6 |
| Identity provider | `C-02 api` | `RS_OIDC_ISSUER` | SSO sign-in | OIDC with PKCE (`SEC-06`) |
| AI model | `C-02 api`; scan executor for the APK code review | `RS_AI_BASE_URL` (self-hosted) or the hosted provider | AI proposals | Redaction (`SEC-29`); hosted mode refused when `RS_AIR_GAPPED=true` |

With `RS_AIR_GAPPED=true`, or with no `RS_UPDATE_SERVER_URL`, RiftScope makes no call to the vendor. The default AI mode (`heuristic`) makes no network call.

#### 7.7.5 Browser-facing hardening

nginx (`deploy/nginx.conf`, identical in content to `web/nginx.conf`) sets `server_tokens off`, and on every response `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` and `Referrer-Policy: same-origin`. Pages of the web app also carry the Content Security Policy `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`; `'unsafe-inline'` styles are needed because the component library writes `<style>` elements at run time. nginx replaces `X-Real-IP` with the connecting address and allows the API 300 seconds to answer. The API itself adds `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin` and `Cache-Control: no-store` to its responses. `/api/docs` and `/api/openapi.json` are served without sign-in (`OI-P2-15`).

**Sources:** `compose.yaml`, `docker-compose.override.yml`, `deploy/docker-compose.offline.yml`, `deploy/docker-compose.coolify.yml`, `deploy/nginx.conf`, `web/nginx.conf`, `deploy/README.md` (Network posture, APK deep analysis), `api/app/scanning/policy.py` (`METADATA_IPS`, `evaluate`, `scope_ports`), `api/app/scanning/runner.py` (`build_context`), `api/app/scanning/transport.py`, `api/app/scanning/egress_proxy.py`, `api/app/scanning/proxy_thread.py`, `api/app/routers/projects.py`, `api/app/routers/findings.py` (retest thread), `api/app/offline/agent.py`, `api/app/offline/online.py`, `api/app/ai/providers/__init__.py`, `api/app/main.py`

### 7.8 Security controls register

Each control names the code that implements it and the automated tests that exercise it. Test references are `file::function` under `api/tests/` unless stated otherwise; every name was checked against the test files at commit `814d332`. A control with a gap in its tests is also logged in Appendix C.

| SEC-NN | Control | Threat addressed | Mechanism | Code | Tests |
|---|---|---|---|---|---|
| SEC-01 | Password hashing and password policy | Cracking of stolen hashes; weak passwords; account discovery by timing | Argon2id with the library's default parameters; new passwords 12–1,024 characters; unknown accounts verified against a dummy hash | `api/app/security.py` (`hash_password`, `verify_password`); `api/app/schemas.py` (`PasswordChangeIn`, `UserCreateIn`); `api/app/seed.py` | `test_auth.py::test_wrong_password_and_unknown_user_look_identical`, `test_auth.py::test_seed_admin_does_not_use_a_placeholder_or_short_password`. The minimum length for created users and changed passwords has no direct test (`OI-P2-18`) |
| SEC-02 | Login lockout and uniform refusal | Password guessing; learning which accounts exist or are locked | 10 consecutive failures lock for 15 minutes, counted by one atomic SQL update; one `401` for every refusal; wrong current passwords count too | `api/app/routers/auth.py` (`login`, `_record_failed_login`, `change_password`); `api/app/config.py` (`max_failed_logins`, `lockout_minutes`) | `test_auth.py::test_lockout_after_repeated_failures`, `::test_lock_expires_and_success_resets_the_counter`, `::test_failed_login_count_is_atomic`, `::test_parallel_failures_lock_the_account`, `::test_wrong_current_passwords_lock_the_account`, `::test_inactive_user_cannot_log_in` |
| SEC-03 | Signed session cookie | Session forgery; theft of the cookie by script or over plain HTTP | `HS256` JWT (`sub`, `ver`, `iat`, `exp`), 8-hour lifetime; `HttpOnly`, `SameSite=Lax`, `Secure` behind https | `api/app/security.py` (`create_session_token`, `decode_session_token`); `api/app/sessions.py` (`issue_session`); `api/app/config.py` (`secure_cookies`) | `test_auth.py::test_login_and_me` (asserts `HttpOnly`), `test_auth.py::test_tampered_session_rejected`, `test_startup_guards.py::test_session_cookies_are_secure_behind_https_unless_told_otherwise`. `SameSite` is not asserted (`OI-P2-04`) |
| SEC-04 | Per-user session revocation | Use of a session after sign-out, password change, role or organization change, or deactivation | `users.session_version` compared on every request and incremented on those events | `api/app/deps.py` (`get_current_user`); `api/app/routers/auth.py` (`logout`, `change_password`); `api/app/routers/users.py` | `test_auth.py::test_password_change_revokes_other_sessions`, `::test_logout_revokes_the_session_on_the_server`, `::test_logout_without_a_valid_session_is_harmless`; `test_rbac.py::test_role_change_revokes_target_sessions`; `test_access_control.py::test_moving_a_viewer_to_another_organization_ends_their_sessions` |
| SEC-05 | CSRF header guard | Cross-site request forgery | Methods other than `GET`, `HEAD`, `OPTIONS` need `X-RiftScope-CSRF: 1`, except token-only requests | `api/app/main.py` (`csrf_and_headers`); `web/src/lib/api.ts` | `test_auth.py::test_mutations_require_csrf_header`; `test_api_tokens.py::test_csrf_header_is_still_required_for_cookie_sessions`, `::test_bearer_token_authenticates_as_the_user_without_csrf_header` |
| SEC-06 | OIDC sign-in with PKCE and safe account linking | Account takeover through SSO; privilege gained at a first sign-in; login CSRF | Authorization-code flow with PKCE `S256`, state and nonce in the signed `rs_oidc` cookie; link only verified emails; auto-provisioning off by default, never `ClientViewer`, never elevates | `api/app/routers/oidc.py` (`_oauth`, `resolve_sso_user`, `oidc_callback`); `api/app/main.py` (`SessionMiddleware`) | `test_oidc.py::test_links_existing_user_by_verified_email`, `::test_unverified_email_is_not_linked`, `::test_unknown_user_rejected_without_auto_provision`, `::test_existing_subject_wins_over_email`, `::test_disabled_user_rejected`, `::test_auto_provision_never_creates_an_unpinned_client_viewer`, `::test_auto_provisioning_is_audited`. The redirect flow (PKCE, state, nonce) has no automated test (`OI-P2-06`) |
| SEC-07 | Secret-key strength guard | Forgeable sessions and decryptable secrets from a placeholder or weak key | API and worker refuse to start on a `change-me…` key anywhere, and outside development on a `dev-…` key or one under 32 characters | `api/app/config.py` (`secret_key_problem`); `api/app/main.py` (`create_app`); `api/app/worker.py` (`main`) | `test_startup_guards.py::test_the_placeholder_key_is_refused_everywhere`, `::test_a_weak_key_is_refused_outside_development`, `::test_an_unknown_environment_gets_the_production_guards`, `::test_a_good_key_passes` |
| SEC-08 | Server-side RBAC | A user acting beyond their role | `require(permission)` dependency on every protected route; matrix in `rbac.py`; the frontend reads the user's permissions from `/api/auth/me` and only hides controls | `api/app/rbac.py`; `api/app/deps.py` (`require`); `api/app/serializers.py` (`me_out`); `web/src/routes/ProtectedRoute.tsx` | `test_rbac.py::test_every_role_has_a_permission_set`, `::test_client_viewer_is_read_only`, `::test_only_lead_and_admin_can_verify_targets`, `::test_user_endpoints_enforce_roles`; `test_audit.py::test_audit_requires_permission`, `::test_developer_cannot_read_audit`; `test_access_control.py::test_generating_a_report_needs_reports_generate` |
| SEC-09 | Organization scoping, fail closed | A client viewer reading another organization's data | Restricted users see only their organization; an unpinned `ClientViewer` sees nothing; invisible objects answer `404` | `api/app/scoping.py` (`visible_projects`, `get_project_or_404`, `get_target_or_404`) | `test_access_control.py::test_unpinned_client_viewer_sees_nothing`, `::test_pinned_client_viewer_sees_only_their_organization`, `::test_created_viewer_is_scoped_end_to_end`, `::test_documents_are_scoped_to_the_owning_project`, `::test_client_viewer_must_be_created_with_an_organization` |
| SEC-10 | API token issuance, storage and limits | Token theft from the database; over-broad or long-lived automation access | 256-bit random token shown once, SHA-256 at rest; 90-day default and 365-day maximum expiry; 25 active per user; read-only tokens by HTTP method; current role; inactive user refused | `api/app/api_tokens.py`; `api/app/routers/api_tokens.py` | `test_api_tokens.py::test_token_is_shown_once_and_stored_only_as_a_hash`, `::test_expiry_bounds`, `::test_read_only_token_can_only_read`, `::test_invalid_revoked_expired_tokens_and_deactivated_users`, `::test_token_follows_the_users_current_role`, `::test_admin_lists_and_revokes_any_token_others_cannot`. Tokens come back on reactivation (`OI-P2-01`) |
| SEC-11 | Human-only approvals and grants | Automation or a leaked token approving scans, letters, proposals, risk or destructive testing | `require_human` on 19 routes; actions through a token are marked `via_token` in the audit log | `api/app/deps.py` (`require_human`, `HumanOnly`); `api/app/audit.py` (`record`) | `test_api_tokens.py::test_human_only_routes_are_exactly_the_approval_and_grant_routes`, `::test_a_token_is_refused_on_every_human_only_route`, `::test_a_token_can_plan_a_scan_but_not_approve_it`, `::test_audit_entries_from_a_session_carry_no_token_note` |
| SEC-12 | Authorization gate | Acting on a target without verified ownership, an active project, a signed RoE or an open window | `gate.evaluate_target`, asked at plan, approval, start, every executor poll, retest, test login, schedule and AI plan; database `CHECK` constraints behind it | `api/app/gate.py`; `api/app/scanning/dispatch.py` (`_start_refusal`, `enforce_gate`); `api/app/routers/scans.py`; `api/app/scanning/retest.py`; `api/app/models.py` (`Project`, `Target` constraints) | `test_gate.py` (11 tests, for example `::test_unverified_target_is_blocked`, `::test_window_closed_is_blocked`, `::test_closed_project_blocks_even_a_ready_target`); `test_scan_queue.py::test_a_queued_scan_is_blocked_if_the_gate_fails_when_it_starts`, `::test_revoking_verification_ends_the_scan_running_on_that_target`, `::test_a_scan_ends_when_its_window_runs_out`, `::test_the_executor_learns_of_a_withdrawal_made_by_another_process`; `test_review_flow.py::test_a_retest_is_not_started_when_the_gate_has_closed`; `test_auth_scan.py::test_test_login_blocked_when_not_actionable`. The constraints are not exercised directly (`OI-P2-08`) |
| SEC-13 | Ownership verification | Claiming a target one does not control; SSRF through the HTTP check | DNS TXT, well-known file, or a signed letter approved by a second person; HTTP check pinned to vetted public addresses, no redirects, capped read | `api/app/verification.py`; `api/app/routers/targets.py` (`_run_check`) | `test_verification.py::test_dns_verification_succeeds`, `::test_well_known_verification_succeeds`, `::test_well_known_wrong_token_fails`, `::test_letter_flow_with_four_eyes`, `::test_letter_uploader_cannot_approve_their_own_upload`, `::test_fetcher_refuses_internal_addresses_by_default`, `::test_fetcher_refuses_a_name_with_any_internal_address`, `::test_fetcher_caps_what_it_returns`, `::test_ready_requires_verified` |
| SEC-14 | Scan approval policy | A scan starting without a person's approval, or long after it | Human approval; optional second approver (`off`, `destructive`, `always`); approval lapses after 24 hours in the queue; a plan whose inputs changed is not approved | `api/app/routers/scans.py` (`approve_scan`); `api/app/scanning/settings.py` (`needs_second_approver`); `api/app/scanning/dispatch.py` | `test_workflow.py::test_scan_pauses_for_approval`, `::test_reject_scan`; `test_scan_engine.py::test_second_approver_policy`; `test_scan_schedules.py::test_second_approver_policy_applies_to_schedules`; `test_review_flow.py::test_an_approval_does_not_wait_in_the_queue_for_ever`, `::test_a_plan_is_not_approved_once_the_lists_or_the_credentials_changed` |
| SEC-15 | Egress policy | Traffic to out-of-scope hosts or ports, outside the window, or to private and metadata addresses | Deny by default: host, port, window and every resolved address decided per connection | `api/app/scanning/policy.py` (`evaluate`, `ip_category`, `scope_ports`); `api/app/scanning/runner.py` (`build_context`) | `test_egress.py::test_out_of_scope_host_is_denied`, `::test_outside_window_is_denied`, `::test_private_and_loopback_denied_by_default`, `::test_metadata_ip_denied_even_when_private_allowed`, `::test_metadata_allowed_only_with_explicit_grant`, `::test_mapped_and_shared_addresses_are_not_public`; `test_scope_hardening.py::test_port_outside_the_scope_is_denied`, `::test_build_context_scopes_the_targets_port_plus_80_and_443`, `::test_a_trailing_dot_names_the_same_host_on_both_sides` |
| SEC-16 | Scoped transport for built-in checks | Out-of-scope traffic; DNS rebinding; state-changing requests; stalls caused by a hostile target | Every request resolved, vetted and sent to the vetted address only; safe methods only; caps on body, time and decompression; excluded paths and logout links refused | `api/app/scanning/transport.py` (`ScopedHttpClient`) | `test_egress.py::test_transport_allows_in_scope_get`, `::test_transport_denies_out_of_scope`, `::test_transport_rejects_non_safe_methods`, `::test_transport_records_blocked_requests`; `test_scope_hardening.py::test_client_refuses_another_port_on_the_scoped_host`; `test_transport_limits.py::test_headers_dripped_a_byte_at_a_time_are_cut_off`, `::test_a_compressed_body_is_capped_as_it_is_inflated`, `::test_the_total_limit_follows_the_request_timeout` |
| SEC-17 | Per-scan egress proxy for external engines | Nuclei or ZAP reaching anything outside scope | Loopback proxy per scan; `CONNECT` and absolute-form requests decided by the egress policy; methods and excluded paths enforced on plain HTTP; tunnels closed on a halt | `api/app/scanning/egress_proxy.py` (`EgressProxy`); `api/app/scanning/proxy_thread.py` | `test_scope_hardening.py::test_proxy_forwards_the_target_port_and_refuses_the_rest`, `::test_proxy_refuses_connect_to_another_port`, `::test_each_plain_http_request_is_a_connection_and_a_decision_of_its_own`; `test_nuclei.py::test_scope_proxy_refuses_everything_once_halted`; `test_review_net.py::test_a_halt_closes_the_tunnels_that_are_open`; CI job `compose` (`.github/smoke-nuclei`, `.github/smoke-zap`) |
| SEC-18 | Nuclei template screen | Templates that open their own sockets, use other ports or send unsafe methods past the proxy | Only templates that speak HTTP alone, about the target, on in-scope ports, with permitted methods, and not self-contained, intrusive, dos or fuzz, are handed to Nuclei | `api/app/scanning/nuclei_screen.py`; `api/app/scanning/nuclei.py` | `test_scope_hardening.py::test_nuclei_is_held_to_http_templates`; `test_nuclei.py::test_nuclei_is_given_only_the_screened_templates`, `::test_a_template_for_a_port_out_of_scope_is_left_out`, `::test_the_engine_screens_by_the_ports_the_scope_allows` |
| SEC-19 | Non-destructive default and two-key destructive authorization | Data-modifying or brute-force tests without written authorization | Only `GET`, `HEAD`, `OPTIONS` unless the project grant (manager, human, signed RoE, database constraint) and the scan's opt-in are both present; checked again at approval and start; destructive classes ship as stubs | `api/app/scanning/transport.py` (`DESTRUCTIVE_METHODS`); `api/app/scanning/egress_proxy.py`; `api/app/routers/projects.py` (`authorize_destructive`); `api/app/scanning/destructive.py`; `api/app/models.py` (`ck_project_destructive_requires_roe`) | `test_destructive.py::test_transport_blocks_state_changing_methods_by_default`, `::test_grant_requires_signed_roe`, `::test_tester_cannot_grant`, `::test_destructive_scan_refused_without_project_grant`, `::test_destructive_scan_refused_at_approval_after_revoke`, `::test_every_destructive_class_of_this_build_is_a_stub`; `test_scan_queue.py::test_destructive_grant_is_rechecked_when_the_scan_starts`; `test_workflow.py::test_destructive_classes_are_not_in_any_plan` |
| SEC-20 | Kill switch | Scanning that must stop now, everywhere | Persisted `system_state.scanning_halted` plus an in-process event checked before every request; executors poll the database; queued scans end as `killed`; resume is human-only | `api/app/scanning/killswitch.py`; `api/app/routers/system.py` (`engage_kill_switch`, `resume_scanning`); `api/app/scanning/dispatch.py` | `test_workflow.py::test_kill_switch_blocks_new_scans`, `::test_kill_switch_halts_in_flight_scan`; `test_scan_worker.py::test_the_worker_observes_the_kill_switch_from_the_database`, `::test_the_embedded_loop_never_un_halts_the_api_process`; `test_scan_queue.py::test_the_kill_switch_ends_queued_scans_too`, `::test_nothing_starts_while_the_kill_switch_is_engaged_in_the_database`; `test_zap.py::test_the_time_limit_and_the_kill_switch_stop_zap_and_what_it_started` |
| SEC-21 | Dead-man's switch and executor lease | A scan nobody can stop any more (its executor lost the database) going on sending traffic | Scans end themselves after `RS_SCAN_SIGNAL_GRACE_SECONDS` without a successful poll; a silent executor's scans are closed after `RS_SCAN_EXECUTOR_TIMEOUT_SECONDS`; start refused when the grace is not the shorter of the two | `api/app/config.py` (`scan_executor_problem`); `api/app/scanning/dispatch.py` (`ExecutorLoop`); `api/app/scanning/monitor.py` (`reap_lost`); `api/app/worker.py` | `test_scan_monitor.py::test_a_scan_nobody_can_stop_any_more_stops_itself`, `::test_an_executor_loop_arms_and_feeds_the_switch`, `::test_the_scans_of_a_lost_executor_are_closed_out`; `test_review_flow.py::test_settings_under_which_a_scan_outlives_its_row_are_refused`, `::test_a_second_worker_under_the_same_id_does_not_start` |
| SEC-22 | Per-target rate limit and request budget | Overloading a target; sending more than was planned | Rates of 2, 4 or 8 requests per second by intensity (at most 50), capped by the target's ceiling; one clock per target per process; `max_requests_per_scan` (5,000) | `api/app/scanning/ratelimit.py`; `api/app/scanning/target_rate.py`; `api/app/scanning/settings.py`; `api/app/scanning/target_settings.py` (`cap_rate`) | `test_egress.py::test_rate_limiter_spaces_requests`; `test_review_flow.py::test_retests_of_one_target_share_its_rate`, `::test_parallel_retests_keep_to_the_targets_ceiling`, `::test_a_retest_has_a_request_budget`; `test_tls_check.py::test_probe_honours_halt_budget_and_rate_limit` |
| SEC-23 | Request body limits | Memory or disk exhaustion by large bodies sent before authentication | nginx limits per location; `BodyLimitMiddleware` outermost, `413` on declared or streamed excess | `deploy/nginx.conf`; `web/nginx.conf`; `api/app/body_limit.py` | `test_request_limits.py::test_every_file_route_has_a_limit_of_its_own_and_the_rest_the_default`, `::test_file_routes_are_all_known_to_the_limiter`, `::test_an_oversized_request_is_refused_before_it_is_read`, `::test_a_body_longer_than_it_declared_is_cut_off_at_the_limit`, `::test_a_nul_character_is_a_client_error_not_a_crash` |
| SEC-24 | Admission control | API stall under load | 16 requests inside, a 10-second queue of up to 320, then `503` with `Retry-After`; health check exempt; start refused when the limit does not fit the pool | `api/app/admission.py`; `api/app/config.py` (`capacity_problem`) | `test_admission.py::test_only_the_limit_is_inside_and_the_rest_wait_their_turn`, `::test_a_request_that_waits_too_long_is_told_the_server_is_busy`, `::test_a_full_queue_refuses_at_once`, `::test_the_health_check_does_not_wait`, `::test_the_limit_must_fit_inside_the_connection_pool` |
| SEC-25 | Upload validation and staged uploads | Unexpected file types; header injection through file names; use of another user's upload | Document type allow-list and 15 MB; staged uploads bound to their starter, offset-checked, size-capped and expiring; permission and limit per kind; two APK analyses per process | `api/app/documents.py`; `api/app/staging.py`; `api/app/uploads.py`; `api/app/routers/uploads.py`; `api/app/routers/apk.py` | `test_uploads.py::test_an_upload_belongs_to_whoever_started_it`, `::test_a_piece_must_start_where_the_upload_ends`, `::test_an_upload_takes_no_more_than_it_declared`, `::test_each_kind_of_file_has_its_own_limit_and_permission`, `::test_abandoned_uploads_are_removed_and_one_user_holds_only_a_few`; `test_access_control.py::test_download_survives_any_filename`; `test_apk_api.py::test_an_oversized_upload_is_refused`, `::test_a_failed_analysis_gives_its_slot_back` |
| SEC-26 | Hostile archive handling | ZIP bombs, entry floods, decompiler output floods, bundle bombs | APK read budgets (entries, per entry, total, time); decompiler time, heap and disk limits; bundle reader capped to the signed manifest | `api/app/apk/container.py` (`Limits`); `api/app/apk/decompile.py`; `api/app/offline/bundle.py` | `test_apk_engine.py::test_a_zip_bomb_stops_at_the_read_budget`, `::test_too_many_entries_are_refused`, `::test_an_oversized_entry_makes_its_checks_incomplete_not_clean`, `::test_the_entries_of_a_zip64_archive_are_counted_before_they_are_read`; `test_apk_deep.py::test_a_decompiler_is_stopped_when_it_writes_more_than_it_may`, `::test_a_decompiler_that_is_missing_or_too_slow_is_reported`; `test_offline.py::test_bundle_cannot_expand_beyond_what_its_manifest_declares`, `::test_bundle_manifest_and_signature_must_come_first_and_be_small` |
| SEC-27 | Outbound SSRF guard | Webhook or tracker URLs pointing at internal services or metadata endpoints | `https` only, no URL credentials, every resolved address public, connection pinned, no redirects; checked when saved and when sent | `api/app/outbound.py` (`vet_url`, `send`); `api/app/notify.py`; `api/app/trackers/service.py` | `test_notifications.py::test_guard_refuses_non_public_addresses`, `::test_guard_rules`, `::test_send_connects_to_the_vetted_address_and_does_not_follow_redirects`, `::test_delivery_is_blocked_by_the_guard_at_send_time`, `::test_redirect_response_is_a_permanent_failure`; `test_trackers.py::test_jira_requests_are_blocked_when_the_host_turns_internal`, `::test_a_saved_token_is_not_carried_to_another_jira_server` |
| SEC-28 | Update Server channel restrictions | Unencrypted or redirected vendor traffic; calls from an air-gapped installation | `https://` outside development; no redirects; off when air-gapped or unconfigured; automatic mode only when an administrator switches it on and the license includes updates; instance token encrypted; everything received is verified | `api/app/offline/online.py` (`problem`, `_client`); `api/app/offline/agent.py`; `api/app/offline/updates.py` | `test_online_activation.py::test_the_address_must_be_https_outside_development`, `::test_off_when_not_configured_or_air_gapped`, `::test_what_the_server_sends_is_verified_here`; `test_update_agent.py::test_a_new_install_checks_only_when_asked`, `::test_air_gapped_or_no_server_is_off_whatever_was_chosen`, `::test_switched_off_nothing_is_asked_of_the_vendor`, `::test_automatic_needs_a_license_that_includes_updates`; `test_online_updates.py::test_a_package_signed_with_another_key_is_refused_even_when_the_catalog_lists_it` |
| SEC-29 | Secret redaction | Secrets stored in evidence or sent to a model | One redactor masks secrets and PII by pattern; the AI layer also scrubs the exact stored target credentials before and after the prompt is built; the request log masks credentials | `api/app/redaction.py`; `api/app/secret_patterns.py`; `api/app/ai/redaction.py`; `api/app/scanning/normalize.py` | `test_ai_safety.py::test_redaction_masks_secrets_in_every_form`, `::test_stored_target_credentials_never_reach_a_model`, `::test_redaction_runs_in_linear_time_on_hostile_input`, `::test_more_credential_shapes_are_masked`; `test_ai.py::test_redaction_strips_secrets_and_pii`; `test_auth_scan.py::test_api_key_in_query_is_scrubbed_from_request_log` |
| SEC-30 | AI propose-only boundary | The AI sending traffic or changing data without a person; prompt injection through evidence | Proposals apply only on approval (`ai:approve`, human-only); an approved plan becomes a scan awaiting approval; untrusted data fenced with a per-call nonce; hosted mode refused when air-gapped; hosted APK code review needs `RS_APK_REVIEW_HOSTED` | `api/app/ai/service.py`; `api/app/ai/agents/planner.py`; `api/app/ai/prompts.py`; `api/app/ai/providers/__init__.py` (`current_mode`); `api/app/routers/ai.py` | `test_ai.py::test_planner_approve_creates_awaiting_scan`, `::test_data_boundary_fences_with_nonce`, `::test_mode_selection_and_airgap_guard`, `::test_developer_can_propose_but_not_approve`, `::test_client_viewer_cannot_propose`, `::test_triage_reject_leaves_finding_untouched`; `test_ai_safety.py::test_a_proposal_can_only_be_decided_once` |
| SEC-31 | Report and export output encoding | Script injection in reports; formula injection in spreadsheets; reports fetching external content | HTML escaping; PDF rendered offline with JavaScript off and every non-`data:` request aborted; formulas defused; control characters dropped | `api/app/reporting/html.py`; `api/app/reporting/html_to_pdf.cjs`; `api/app/reporting/textsafe.py` (`defuse_formula`) | `test_report_html.py::test_text_from_findings_is_escaped`, `::test_the_document_loads_nothing_from_outside`; `test_report_integrity.py::test_csv_export_defuses_formulas`, `::test_xlsx_export_stores_strings_not_formulas`, `::test_exports_drop_control_characters_instead_of_failing`; `test_trackers.py::test_evidence_cannot_get_out_of_its_code_block` |
| SEC-32 | Encryption of stored secrets | Disclosure or tampering of credentials in the database | Fernet with a key derived from `RS_SECRET_KEY` by HKDF-SHA256; secrets never returned by the API | `api/app/crypto.py`; `api/app/target_auth.py`; `api/app/routers/targets.py`; `api/app/routers/notifications.py`; `api/app/routers/trackers.py`; `api/app/offline/online.py` | `test_auth_scan.py::test_secret_encryption_round_trip_and_rotation`, `::test_set_get_clear_auth_hides_secret`; `test_notifications.py::test_webhook_secret_is_encrypted_and_never_returned`; `test_trackers.py::test_connection_token_is_encrypted_and_never_returned` |
| SEC-33 | Vendor trust root; development key refused | Self-signed licenses; trust in a key whose private half is public | Built-in keys pin trust; configured keys only without built-in ones; the development key only in development and only when asked for; otherwise the API does not start | `api/app/offline/trust.py` (`trusted`, `problem`); `api/app/main.py` (`create_app`) | `test_trust.py::test_nothing_is_trusted_by_default`, `::test_the_development_key_must_be_asked_for_and_only_in_development`, `::test_built_in_keys_cannot_be_added_to_or_replaced`, `::test_with_no_trusted_key_the_install_is_community`; `test_startup_guards.py::test_the_app_does_not_start_on_a_bad_key_or_the_development_vendor_key` |
| SEC-34 | License verification and anti-rollback | Forged, altered, transferred, replayed or clock-revived licenses | Ed25519 over the payload bytes; 64 KiB cap; installation binding; clock high-water mark; an older license cannot replace a newer one | `api/app/offline/license.py` (`verify`); `api/app/offline/licensekey.py`; `api/app/offline/service.py` | `test_offline.py::test_signing_roundtrip_and_tamper`, `::test_license_states`, `::test_clock_set_back_does_not_revive_a_license`, `::test_install_refuses_older_license_than_the_active_one`, `::test_signed_license_with_bad_fields_is_rejected`, `::test_oversized_license_upload_is_refused`; `test_licensekey.py::test_a_round_trip_keeps_the_signed_bytes`; `test_activation.py::test_offline_activation_end_to_end` |
| SEC-35 | Signed bundle and package verification | Tampered, injected, downgraded or withdrawn content | Manifest signature checked before content is read; only listed files, with size and hash; no unsafe paths; downgrade, revocation, engine and entitlement checks | `api/app/offline/bundle.py` (`verify`, `check_manifest`); `api/app/offline/package.py`; `api/app/offline/packages.py` | `test_offline.py::test_bundle_bad_signature`, `::test_bundle_content_tamper_detected`, `::test_bundle_downgrade_rejected`, `::test_bundle_rejects_files_the_manifest_does_not_list`, `::test_bundle_signature_is_checked_before_content_is_read`; `test_definitions.py::test_a_bundle_signed_with_another_key_is_refused`, `::test_a_tampered_package_is_refused`, `::test_a_withdrawn_release_never_installed_here_does_not_install_from_an_older_file` |
| SEC-36 | Hash-chained, append-only audit log | Undetected change or deletion of the record; denial of actions | SHA-256 chain written under an advisory lock in the same transaction as the change; triggers block `UPDATE`, `DELETE`, `TRUNCATE`; verification endpoint | `api/app/audit.py`; `api/app/routers/audit.py`; `api/alembic/versions/0002_phase1_engagement_authorization_core.py` | `test_audit.py::test_actions_are_recorded_with_a_chain`, `::test_chain_verifies_clean`, `::test_tampering_breaks_the_chain`, `::test_audit_log_is_append_only_at_the_database`, `::test_hash_format_is_frozen`; `test_access_control.py::test_user_lifecycle_is_audited_without_secrets`, `::test_password_change_is_audited_without_the_password`. A full recomputation is not detectable (`OI-P2-02`) |
| SEC-37 | Trusted client address for audit records | False addresses in the audit log | `X-Real-IP`, which nginx overwrites with the connecting address; `X-Forwarded-For` ignored; socket peer as fallback | `api/app/deps.py` (`client_ip`); `deploy/nginx.conf` | `test_access_control.py::test_audit_ip_comes_from_the_proxy_not_the_client` |
| SEC-38 | Browser security headers and same-origin proxy | Clickjacking, MIME sniffing, script injection, caching of sensitive responses | nginx: `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, CSP on app pages, `server_tokens off`; API: `nosniff`, `Referrer-Policy`, `Cache-Control: no-store` | `deploy/nginx.conf`; `web/nginx.conf`; `api/app/main.py` (`csrf_and_headers`) | No automated test (`OI-P2-04`) |
| SEC-39 | Network isolation of the database and MobSF | Direct access to the database; MobSF contacting the internet | `data` network internal (offline compose); `mobsf` network internal (root compose); no published API, database or MobSF port | `compose.yaml` (`networks`, service `mobsf`); `deploy/docker-compose.offline.yml` | No automated test of the isolation; CI job `compose` proves only that the worker reaches MobSF (`OI-P2-05`) |
| SEC-40 | Unprivileged containers and verified engine downloads | Impact of a compromised process; tampered engine binaries | API image runs as user `riftscope` (uid 10001); the air-gapped image starts with no network; Nuclei and ZAP downloads checked against SHA-256 at build | `api/Dockerfile`; `deploy/Dockerfile.api` | CI job `airgapped-image` (checks uid 10001 and a start with `--network none`). Checksum verification has no test; jadx and apktool downloads are not checksum-verified and MobSF is pulled as `latest` (`OI-P2-07`, `LIM-16`) |

#### 7.8.1 Controls by invariant

| Invariant (§2.3) | Controls |
|---|---|
| 1. Authorized targets only | `SEC-12`, `SEC-13`, `SEC-14`, `SEC-15` |
| 2. AI proposes, human approves, engine acts | `SEC-30`, `SEC-11`, `SEC-14` |
| 3. Non-destructive by default | `SEC-19`, `SEC-16`, `SEC-17`, `SEC-18` |
| 4. Scope enforced below the AI | `SEC-15`, `SEC-16`, `SEC-17`, `SEC-18`, `SEC-20`, `SEC-21`; a host firewall (RS-AM §10) adds network-layer enforcement |

**Sources:** the files named in the Code column; `api/tests/` (every cited test function verified by name); `.github/workflows/ci.yml` (jobs `compose`, `airgapped-image`); `README.md` (Non-negotiable invariants)

## 8. Non-functional design

### 8.1 Performance and capacity

#### 8.1.1 Targets

The RiftScope repository states no formal performance requirement. Two sources give criteria:

- The load-test report (`docs/load-test-2026-11-13.md`) describes its "works well" band as 95 % of requests answered in under 1.5 s.
- The definitions requirement document in the Update Server repository (`docs/requirements/scan-definitions-and-updates.md`, NFR-03) sets initial targets for definition processing, "to confirm with Phase 1 measurements": full `cve-db` compressed ≤ 150 MB; daily `cve-db` delta ≤ 5 MB; validate and activate a full `cve-db` ≤ 2 minutes on reference hardware; CVE lookup per banner or component ≤ 5 ms at p95; activate any rule package ≤ 10 seconds.

#### 8.1.2 Measured results

The figures below are quoted from the load-test report. Sections 1–6 of the report were measured at RiftScope commit `1dfa8b2`; section 8 repeats the ramps after admission control and server-side paging were added. Neither is the documented build `814d332`; the measurements were not repeated for this document (`OI-P2-16`).

| Measure | Target or criterion | Measured (report section) | Assessment |
|---|---|---|---|
| Interactive latency, real page mix, one API process | 95 % under 1.5 s | After the fixes: 200 users p95 186 ms; 300 users p95 715 ms; 400 users p95 1,831 ms; no errors up to 400 users (§8) | Met up to 300 concurrent users |
| Behaviour past capacity | An overloaded server refuses at once and recovers with the load (`app.admission`) | 800 users: 47 % answered `503`, health check answers at once; pool timeouts in the API log: none, against 144–506 per run before (§8) | Met |
| Same, before the fixes | Same | Works well up to ~20 users; from 80 users the API stalls: CPU drops to 4 %, requests wait 30 s and return 500, `/api/health` stops answering (§1, §3.1) | Superseded by `SEC-24` |
| Sign-in (Argon2) | None stated | 5 sign-ins/s per core, 0.17 s each; 16 at once take 3.1 s each and 1 GB (§3.3) | Unchanged after the fixes (§8) |
| Technical report, 400 findings | Within nginx's 300 s `proxy_read_timeout` | PDF 9 s, DOCX 7 s alone; 25–28 s each with three at once; ~3 GB of host memory for three (§3.3) | Within the timeout; DOCX is built inside the API process and slows other requests while it runs |
| `GET /api/audit/verify` | None stated | 0.45 s of CPU per 20,000 audit entries, on every Audit page load (§3.3) | Grows with the log; measured at `1dfa8b2` only |
| Built-in scan checks | None stated | 8 scans at once used 15 % of a core and 137 MB (§2) | Not a constraint |
| NFR-03 definition targets | As in §8.1.1 | Not measured | Unverified |

Step table quoted from the report (§8, "RiftScope, real page mix, after"; one process; the API test suite was running on the same machine during this run, so the figures are on the low side). Columns: users, requests per second, error %, latency p50 and p95 (ms), API CPU (% of one core), API memory (MB).

| users | req/s | err % | p50 | p95 | API CPU | API MB |
|---|---|---|---|---|---|---|
| 20 | 7.0 | 0 | 10 | 61 | 9 | 186 |
| 50 | 17.3 | 0 | 11 | 71 | 19 | 213 |
| 100 | 35.8 | 0 | 12 | 75 | 35 | 260 |
| 150 | 51.2 | 0 | 17 | 99 | 52 | 315 |
| 200 | 69.2 | 0 | 25 | 186 | 67 | 318 |
| 300 | 95.1 | 0 | 256 | 715 | 98 | 366 |
| 400 | 97.9 | 0 | 1,400 | 1,831 | 99 | 388 |
| 800 | 157.5 | 47.0 | 4,071 | 5,081 | 99 | 408 |

#### 8.1.3 Test conditions

As stated in the report (§1, §5):

- A "concurrent user" is a signed-in person who opens a page every 5–15 s (10 s on average); 20 concurrent users is typically 60–100 people signed in during a working day.
- Stack: PostgreSQL 16 with default settings, one uvicorn process, nginx with the repository's own `nginx.conf`, started natively (no Docker daemon was available). API, database, nginx and the load generator were each pinned to their own CPU core of a 4-core, 16 GB machine (Intel Xeon 2.1 GHz cores).
- Data: 201 users in five roles, 10 organizations, 40 projects, 403 targets, 1,360 scans, 16,006 findings, 72,000 request-log rows, 138 reports, 20,000 audit entries, and an Enterprise license signed with the development key.
- Load: Locust 2.47, stepped ramps of 50–60 s per step; page views make the calls the React app makes on each page (read from `web/src`, not captured from a browser). Real scans ran only against a stub server on `127.0.0.1`.
- Limits: one run per scenario (expect ±10–15 %); no TLS proxy, Docker network or real network latency in the path; Python 3.13 (the images use 3.12). Not load-tested: Nuclei, ZAP, jadx and apktool, MobSF, realistic-size APK uploads, OIDC sign-in, outbound integrations, AI drafting.

#### 8.1.4 Capacity model

One API process serves requests on one CPU core. The report's sizing (§2) for up to ~20 users as shipped is `api` 2 vCPU and 4 GB, `db` 1 vCPU, 2 GB and 20 GB SSD, `web` 0.5 vCPU and 256 MB, `worker` 2 vCPU and 4 GB, and `mobsf` 2 vCPU and 4–8 GB (an estimate); on one host, 4 vCPU and 8 GB without MobSF, or 8 vCPU and 16 GB with MobSF, ZAP and APK decompiling. Section 8 states that after the fixes these sizes carry ten times the users or more, that beyond about 300 users the answer is more API processes, and that memory per process is 0.2–0.5 GB. More API processes are added behind `C-05 web` with `RS_BACKGROUND_JOBS=false` on all but one, so the notification sender and the hourly sweep run once (`deploy/README.md`, Capacity of the API process). Each process keeps its own database pool (up to 30 connections with the defaults), so PostgreSQL's `max_connections` must cover every API process and every worker.

**Sources:** `docs/load-test-2026-11-13.md` (§1, §2, §3, §5, §8), `tools/loadtest/README.md`, `deploy/README.md` (Capacity of the API process), `api/app/admission.py`, `api/app/config.py`, `/home/user/UpdateServer/docs/requirements/scan-definitions-and-updates.md` (§9, NFR-03)

### 8.2 Concurrency and limits

Settings below are environment variables (full reference: RS-AM §5.2) unless marked *scan configuration*, which is stored in the database and edited under **System → Scan configuration**.

| Limit | Setting (default, range) | Enforced by | When exceeded |
|---|---|---|---|
| Requests inside one API process | `RS_MAX_CONCURRENT_REQUESTS` (16, 1–32) | `app.admission` | The request waits its turn |
| Wait for a turn | `RS_REQUEST_QUEUE_SECONDS` (10, 0.05–120) | `app.admission` | `503` with `Retry-After: 2` |
| Waiting requests | 20 per admitted slot (320 by default), fixed | `app.admission` (`WAITING_PER_SLOT`) | `503` at once |
| Request threads | 40 (Starlette's default pool), fixed | `app.admission` (`THREAD_POOL_SIZE`) | The admission limit stays below it |
| Database connections per process | `RS_DB_POOL_SIZE` (10, 1–500) + `RS_DB_MAX_OVERFLOW` (20, 0–500), `pool_pre_ping` on | `app.db.get_engine` | The API refuses to start when `RS_MAX_CONCURRENT_REQUESTS` is not smaller than their sum |
| Scans running at once | *Scan configuration* `max_concurrent_scans` (2, 1–20) and the license's `concurrent_scans` ceiling; one scan per target | `app.scanning.dispatch` | The scan stays `queued` |
| Request rate per target | *Scan configuration* `rate_passive` / `rate_active` / `rate_thorough` (2 / 4 / 8 requests/s, at most 50); target's `max_rate_per_second`; Nuclei `nuclei_rate_limit` (20) | `app.scanning.ratelimit`, `app.scanning.target_rate` | The sender waits |
| Requests per scan | *Scan configuration* `max_requests_per_scan` (5,000, 0–1,000,000) | `app.scanning.transport` | Further requests are refused and logged |
| Engine run time | *Scan configuration* `nuclei_timeout_seconds` (3,600), `zap_timeout_seconds` (900); `RS_ZAP_MEMORY_MB` (1024) | `app.scanning.nuclei`, `app.scanning.zap` | The engine is stopped; partial results are kept |
| APK analysis in the request | 2 per API process; `RS_APK_ANALYSIS_SECONDS` (120, 5–280); `RS_APK_MAX_MB` (200, 1–500) | `app.routers.apk`, `app.apk.container` | `429` for a third; checks past the deadline are incomplete |
| APK deep analysis | One job at a time per executor; `RS_MOBSF_TIMEOUT_SECONDS` (1800), `RS_APK_DECOMPILE_SECONDS` (900), `RS_APK_DECOMPILE_MEMORY_MB` (2048), `RS_APK_DECOMPILE_DISK_MB` (4096) | `app.apk.pipeline`, `app.apk.decompile`, `app.apk.mobsf` | The stage fails with the reason; other stages still run |
| Staged uploads | 3 unfinished per user; 1 hour idle; 8 MB per piece | `app.staging` | The oldest is dropped; idle uploads are removed |
| API tokens | 25 active per user | `app.routers.api_tokens` | Creation refused |
| AI calls | `RS_AI_TIMEOUT_S` (60), `RS_AI_TOTAL_TIMEOUT_S` (240), evidence truncated to `RS_AI_MAX_EVIDENCE_CHARS` (6000) | `app.ai.service`, providers | The proposal fails with the reason |
| Notifications | `RS_NOTIFY_TIMEOUT_SECONDS` (10); 5 attempts | `app.notify` | Retried, then given up |
| Proxy wait for the API | nginx `proxy_read_timeout 300s` | `C-05 web` | `504` from nginx |

Executor timing settings: `RS_SCAN_POLL_SECONDS` (2, 0.2–60), `RS_SCHEDULE_TICK_SECONDS` (30, 1–3,600), `RS_SCAN_SIGNAL_GRACE_SECONDS` (60, 0–3,600; never fewer than five polls), `RS_SCAN_EXECUTOR_TIMEOUT_SECONDS` (180, 30–86,400), `RS_SCAN_SHUTDOWN_GRACE_SECONDS` (20, 0–600), `RS_SCAN_APPROVAL_MAX_AGE_HOURS` (24, 0–8,760) and `RS_SCHEDULE_MISFIRE_GRACE_HOURS` (6, 0–168). The executor refuses to start when the effective signal grace is not shorter than the executor timeout, or is 0 with an external worker (`Settings.scan_executor_problem`).

Work that is not held to an API slot runs in background threads: scans and APK jobs on the executor, retests in a thread of the API process that received the request, the notification sender and the sweeps where `RS_BACKGROUND_JOBS=true`.

**Sources:** `api/app/config.py` (`Settings`, `capacity_problem`, `scan_executor_problem`), `api/app/admission.py`, `api/app/db.py`, `api/app/scanning/settings.py` (`ScanSettings`), `api/app/scanning/target_settings.py`, `api/app/scanning/dispatch.py`, `api/app/routers/apk.py`, `api/app/apk/container.py`, `api/app/apk/pipeline.py` (`MAX_PARALLEL`), `api/app/staging.py`, `api/app/api_tokens.py`, `api/app/notify.py`, `api/app/routers/findings.py`, `deploy/nginx.conf`, `deploy/README.md` (Running scans in a separate worker)

### 8.3 Reliability and recovery

#### 8.3.1 Executor modes

With `RS_SCAN_WORKER=embedded` the API runs scans in its own threads, and restarting it ends them: at the next start they are marked failed (interrupted), and queued scans are kept and start afterwards (`LIM-25`). With `RS_SCAN_WORKER=external` the API only queues approved scans and `python -m app.worker` claims and runs them, so an API restart does not end a scan (`DEC-03`). The two processes share only the database.

#### 8.3.2 Worker restarts and shutdown

- `SIGTERM` or `SIGINT` drains the worker: it starts nothing more, asks running scans to end at their next request, and waits up to `RS_SCAN_SHUTDOWN_GRACE_SECONDS` for each to store what it found; the root compose file gives it `stop_grace_period: 30s`.
- If the worker's loop ends on an error, it drains and exits with status 1; the root compose file restarts it (`restart: unless-stopped`).
- At start a worker closes out only the scans that its own `RS_SCAN_WORKER_ID` left running, and refuses to start while another live worker reports under the same id.
- A worker that starts before the API has applied migrations stops on the old schema and is started again by its restart policy (comment in `compose.yaml`).

#### 8.3.3 Scan recovery

- Every executor writes a heartbeat to `scan_executors` on each poll. A running scan whose executor has been silent for `RS_SCAN_EXECUTOR_TIMEOUT_SECONDS` is closed out as failed (interrupted) by another executor or by the API's housekeeping thread, which runs every minute. An executor is declared lost only on a second look, so a reader coming back from a database outage does not act on stale data.
- An executor that cannot read the database for `RS_SCAN_SIGNAL_GRACE_SECONDS` ends its own scans (dead-man's switch, `SEC-21`).
- Findings are stored when a run ends; an executor killed outright loses the findings of its running scans, while the request log and the stages recorded up to its last report remain (`LIM-05`).
- An approved scan that waited longer than `RS_SCAN_APPROVAL_MAX_AGE_HOURS` is blocked; a scheduled run found later than `RS_SCHEDULE_MISFIRE_GRACE_HOURS` is recorded as missed, and the schedule moves to its next time.
- An APK deep-analysis job that was running when its executor stopped is started once more if its file is still there (`MAX_ATTEMPTS` = 2); a job that takes its executor down a second time is closed out as failed. APK files are deleted when the job finishes, fails or is given up.
- In embedded mode the API removes working directories that engine runs of a killed process left behind (`app.workdirs.sweep_stale`).

#### 8.3.4 Kill switch

The kill switch's source of truth is the `system_state` row. The process that engages it sets its in-process flag in the same request; executors read the row on every poll (`RS_SCAN_POLL_SECONDS`), halt running scans and end queued ones as `killed`. A worker never clears its flag on a stale read: only a resume read from the database clears it, and the API process never un-halts itself from a poll. A worker that cannot read the database stops its scans after the signal grace (`SEC-20`, `SEC-21`).

#### 8.3.5 Retries

| What | Retry behaviour | Code |
|---|---|---|
| Notification deliveries | 5 attempts; pauses of 30, 120, 600 and 1,800 s before attempts 2–5; a refusal by the SSRF guard or a redirect is permanent | `app.notify` (`MAX_ATTEMPTS`, `BACKOFF_SECONDS`) |
| Issue-tracker close comments | Bounded attempts, best effort | `app.trackers.service` |
| Automatic definition checks | After a failure: 5 minutes, doubling up to a day, ±20 % jitter, never sooner than the server's `Retry-After`; after a success: the interval ±10 % | `app.offline.agent` |
| Kept scan connections | A request that finds its kept connection closed is sent once more on a new one | `app.scanning.transport` (`KeptConnections`) |
| Web app reads | A failed query is retried once, except on a 4xx answer | `web/src/main.tsx` (`QueryClient`) |
| APK deep analysis after a crash | One more attempt | `app.apk.pipeline` |

#### 8.3.6 Idempotency and exclusivity

- The scan queue, due schedules, APK jobs, notification deliveries and the due automatic definitions check are claimed with `SELECT … FOR UPDATE SKIP LOCKED`; the scan queue also takes one advisory lock so two executors cannot both take the last slot. One scan runs per target at a time.
- Approval decisions on one plan are taken one after the other; an AI proposal can be decided only once, and concurrent approvals wait for a lock.
- Audit writes are serialised by an advisory lock (§7.6.3).
- A definitions check, manual or automatic, holds a PostgreSQL session-level advisory lock on a connection of its own.
- Staged uploads accept a piece only at the current offset, so a resent piece cannot be applied twice.
- Seeding the administrator is idempotent; importing the same or an older v1 bundle version is refused as a downgrade, and a v2 package older than one installed before is refused; an older license cannot replace a newer one.

#### 8.3.7 Database and migrations

Schema changes are Alembic migrations (`api/alembic/versions/`, 40 at commit `814d332`), applied by the API container's start command (`alembic upgrade head`). CI applies all migrations and then downgrades to base on every run (§8.5). Backup and restore are operator procedures (RS-AM §9.4, §9.5).

**Sources:** `deploy/README.md` (Running scans in a separate worker, APK deep analysis), `compose.yaml` (service `worker`), `api/app/worker.py`, `api/app/main.py` (`_startup_sync`, `_shutdown`), `api/app/scanning/dispatch.py`, `api/app/scanning/monitor.py`, `api/app/scanning/killswitch.py`, `api/app/scanning/runner.py` (`recover_interrupted`), `api/app/scanning/schedules.py`, `api/app/sweeps.py`, `api/app/apk/pipeline.py`, `api/app/workdirs.py`, `api/app/notify.py`, `api/app/trackers/service.py`, `api/app/offline/agent.py`, `api/app/scanning/transport.py`, `api/app/staging.py`, `web/src/main.tsx`, `api/Dockerfile`, `.github/workflows/ci.yml`

### 8.4 Observability

| Signal | What it shows | Access |
|---|---|---|
| Application log | Plain-text lines (`%(asctime)s %(levelname)s %(name)s %(message)s`) on standard error at `INFO` and above, from loggers under `riftscope` (for example `riftscope.dispatch`, `riftscope.monitor`, `riftscope.notify`, `riftscope.updates`, `riftscope.worker`). The scan lifecycle is logged at `INFO` | Container logs. The API adds its handler only when the server has configured none |
| `GET /api/health` | `{"status": "ok"}` after a `SELECT 1` on the database; bypasses admission control, so it answers while the API is saturated | No sign-in. `deploy/docker-compose.coolify.yml` uses it as the API healthcheck; the root compose file has a healthcheck for `db` only |
| `GET /api/system/scan-monitor` | Executors and when each last reported, the queue, every running scan with its stage and last activity, the last day's outcomes, and alerts. With `?strict=true` the status is `503` while a `danger` alert stands (no executor for waiting scans, or a silent executor holding scans) | `scans:run`; usable with an API token by a monitoring system |
| `GET /api/system/scan-state` | Kill-switch state, who changed it and why | `targets:read` |
| Scan records | Per scan: the stages with timing and outcome, live progress (`scan_live_progress`), and the request log (`scan_requests`), including refused requests and their reasons | Scans pages and API (`targets:read` and scan permissions) |
| Audit log | Every security-relevant action (§7.6) and chain verification | `audit:read` |
| Notification delivery log | Attempts, status and last error per delivery (`notification_deliveries`) | Administrators |
| Definitions update state | Time, trigger, outcome and error of the last check; per package the last check, success and refusal (`definition_update_state`, `definition_package_status`) | **System → Licensing & Offline** |

RiftScope exposes no metrics endpoint and writes no structured (JSON) logs (`LIM-17`). Logs are kept by the container runtime; retention and forwarding are operator tasks (RS-AM §9.2).

**Sources:** `api/app/main.py` (`_startup_logging`), `api/app/worker.py` (`main`), `api/app/routers/health.py`, `api/app/admission.py` (`EXEMPT_PATHS`), `api/app/routers/system.py` (`scan_monitor`, `scan_state`), `api/app/scanning/monitor.py` (`snapshot`), `api/app/models.py` (`ScanExecutor`, `ScanLiveProgress`, `ScanRequest`, `DefinitionUpdateState`, `DefinitionPackageStatus`), `api/app/notify.py`, `api/app/offline/agent.py`, `compose.yaml`, `deploy/docker-compose.coolify.yml`

### 8.5 Quality assurance and CI

#### 8.5.1 CI pipeline

`.github/workflows/ci.yml` runs on every push to `main`, on every pull request, and by hand (`workflow_dispatch`). It has four jobs:

| Job | Steps, in order |
|---|---|
| `api` — API (lint, types, tests) | Service `postgres:16-alpine`. `uv sync`; **Ruff (lint)** `uv run ruff check .`; **Ruff (format)** `uv run ruff format --check .`; **Mypy** `uv run mypy app`; **Migrations round-trip** `uv run alembic upgrade head` then `uv run alembic downgrade base`; **PDF toolchain** (Playwright 1.49.1 and Chromium, so report tests render real PDFs); **Pytest** `uv run pytest -q` |
| `web` — Web (lint, types, tests, build) | pnpm 10, Node.js 22, `pnpm install --frozen-lockfile`; **ESLint** `pnpm lint`; **Typecheck** `pnpm exec tsc -b`; **Unit tests** `pnpm test` (Vitest); **Build** `pnpm build` |
| `compose` — Docker Compose smoke test | Builds and starts the root stack with generated secrets; waits up to 120 s for `/api/health` through nginx; signs in as the seeded administrator and polls `/api/system/apk-engines` until MobSF is reachable and jadx and apktool are present; checks that the `worker` service runs and logged its start; decompiles a real APK built by `.github/smoke-apk` inside the worker; runs a real ZAP passive scan through a scope proxy that allows nothing else (`.github/smoke-zap`); runs the real Nuclei through RiftScope's adapter and the scope proxy (`.github/smoke-nuclei`); tears the stack down |
| `airgapped-image` — Air-gapped API image starts without a network | Builds `deploy/Dockerfile.api` and runs it with `--network none`, checking that it runs as uid 10001, that `alembic` and `uvicorn` run, and that `create_app()` loads |

#### 8.5.2 Static checks

- **Ruff** (`api/pyproject.toml`): line length 100, target Python 3.12, rule sets `E`, `F`, `I`, `B`, `UP`, `S` and `SIM` (`S` is the flake8-bandit security rule set), `B008` ignored; tests may use `assert` and literal test secrets (`S101`, `S105`, `S106`).
- **Mypy**: Python 3.12, the pydantic plugin, `strict_optional`, `warn_unused_ignores`, `ignore_missing_imports`.
- **TypeScript**: `strict: true` in `web/tsconfig.app.json` and `web/tsconfig.node.json`; ESLint per `web/eslint.config.js`.

#### 8.5.3 Test inventory

At commit `814d332`, `api/tests/` holds 91 Python files: 85 test modules with 1,728 test functions, plus helpers (`conftest.py`, `apk_builder.py`, `defpack.py`, `pieces.py`, `tls_util.py`, `__init__.py`). Tests run against a real PostgreSQL database (a service container in CI). Targets are local stub servers, and integrations are replaced by fakes (`app/trackers/base.py`: no test talks to a real tracker). `tests/test_entitlements.py` fails when a route that changes state has no license decision. The web app has 49 Vitest test files under `web/src`.

#### 8.5.4 What CI does not cover

CI never contacts a real identity provider, AI provider, issue tracker, chat webhook or SMTP relay, and never runs two workers at once (`LIM-22`). It runs no dependency vulnerability scan and no container image scan; the README's own summary of CI lists fewer steps than `ci.yml` runs (`OI-P2-17`).

**Sources:** `.github/workflows/ci.yml`, `.github/smoke-apk/`, `.github/smoke-zap/`, `.github/smoke-nuclei/`, `api/pyproject.toml`, `web/package.json`, `web/tsconfig.app.json`, `web/eslint.config.js`, `api/tests/`, `README.md` (Checks), `docs/REVIEW.md` (§3)

## 9. Design decisions

Each decision records what the sources say. Where the sources record no alternative, the entry says so rather than inventing one.

### 9.1 DEC-01 Signed license file verified offline, no license server

**Context.** RiftScope runs on-premises and fully disconnected; entitlement must work with no network. The licensing review compared meters and required each to work air-gapped: per-scan metering needs usage reporting, and a database restore resets a counter.

**Decision.** A license is a JSON document whose payload is signed with the vendor's Ed25519 key. It is installed as a `.riftlicense` file or pasted as an `RSK1-…` key and verified fully offline (`SEC-34`). A license can require activation: the installation's request goes to the vendor, and the vendor's activation key binds the license to that installation, with no network on either side. Without a license in force the installation runs as Community.

**Alternatives considered.** A license server is ruled out in so many words ("never a license server", `deploy/README.md`). Per-scan metering was rejected because it does not work air-gapped. Online activation exists as an optional path that an administrator starts by pressing **Activate online**.

**Consequences.** No dependency on the vendor's availability. Rolling the clock back is countered by the clock high-water mark, which in turn has no reset in the UI (`LIM-11`). Trust depends on the image carrying the vendor key (`DEC-09`, `LIM-23`).

**Sources:** `deploy/README.md` (introduction, §5), `docs/licensing.md` (§1, §4, §8), `docs/review-2026-11-12.md` (§5, "The model and why"), `README.md` (Licensing), `api/app/offline/license.py`, `api/app/offline/licensekey.py`, `api/app/offline/service.py`

### 9.2 DEC-02 Scope enforced below the AI and the engines

**Context.** Scanning a system without authorization is illegal, and invariant 4 (§2.3) requires that the engine cannot reach anything the scope does not allow. Nuclei and ZAP are other people's programs with behaviour RiftScope does not control.

**Decision.** One pure, deterministic egress policy (`app.scanning.policy`) decides every connection: host, port, authorization window and every resolved address. The built-in checks send only through the scoped transport, and the external engines only through a per-scan forward proxy, both of which consult the policy and connect only to vetted addresses (`SEC-15` to `SEC-18`). The AI has no network path to targets at all (`DEC-05`).

**Alternatives considered.** The sources record two complements, not replacements: confining the executor at the network layer so that only the proxy can reach the network (recommended to operators, not shipped), and terminating TLS in the scope proxy with a per-run CA so that methods, paths and budgets are also enforced inside HTTPS tunnels (proposed by the scanner review, not built).

**Consequences.** Scope holds whatever a planner, an engine or the AI proposes, and the policy can be tested exhaustively. Inside an HTTPS tunnel the proxy sees only host and port (`LIM-02`), which is why the Nuclei template screen exists. A host firewall remains the operator's responsibility (`LIM-03`).

**Sources:** `README.md` (Non-negotiable invariants), `deploy/README.md` (Network posture), `api/app/scanning/policy.py`, `api/app/scanning/transport.py`, `api/app/scanning/egress_proxy.py`, `api/app/scanning/nuclei_screen.py`, `docs/review-2026-11-12.md` (§3.1, §5 "Still open"), `docs/scanner-review-2026-11-13.md` (§0, §5.5)

### 9.3 DEC-03 Scans in a separate worker process, coordinated through the database

**Context.** When the API runs scans in its own threads, restarting the API ends every running scan.

**Decision.** Both modes are supported. `RS_SCAN_WORKER=embedded` (the default, used by the offline and Coolify compose files) runs scans in the API. `RS_SCAN_WORKER=external` (the root `compose.yaml`) makes the API queue approved scans only; `python -m app.worker`, built from the same image, claims them with `SELECT … FOR UPDATE SKIP LOCKED`. Stop requests and the kill switch travel through the database, and every executor writes a heartbeat so that a lost executor's scans are closed out.

**Alternatives considered.** Embedded execution is the other option and remains the default. The sources do not record a message broker being considered; `app.scanning.dispatch` states that everything the executor needs is in the database, so the processes never share memory.

**Consequences.** An API restart no longer ends scans. The kill switch reaches a worker's scans within one poll interval rather than at the next request (`LIM-04`). The worker needs the same `RS_SECRET_KEY`, the shared content volume and the same network reach to targets. Retests and test logins still run in the API (`LIM-07`), and a lost executor's scans are closed out, not taken over (`LIM-27`).

**Sources:** `deploy/README.md` (Running scans in a separate worker), `compose.yaml` (service `worker`), `api/app/worker.py`, `api/app/scanning/dispatch.py`, `api/app/scanning/monitor.py`, `api/app/config.py` (`scan_worker`)

### 9.4 DEC-04 MobSF isolated on an internal network

**Context.** MobSF is a separate program. It is not behind the scope proxy and, when it can, contacts hosts an app names (reputation and geolocation lookups, App Link `assetlinks.json` checks, the Play Store).

**Decision.** MobSF runs as `C-04 mobsf` on the `mobsf` network, which is `internal: true`; only `C-02 api` and `C-03 worker` attach to it, with the key from `RS_MOBSF_API_KEY`. Domain lookups are switched off (`MOBSF_DOMAIN_MALWARE_SCAN=0`), and RiftScope deletes each scan from MobSF after reading its report. The stage is optional: with `RS_MOBSF_URL` blank it is off and nothing is sent.

**Alternatives considered.** None recorded beyond leaving the stage off, or keeping scans in MobSF for its own UI (`RS_MOBSF_KEEP_SCANS=true`).

**Consequences.** MobSF can be reached but cannot reach out. A platform that attaches its own network to every service breaks the isolation; the Coolify file carries MobSF only as a commented block. The isolation has no automated test (`OI-P2-05`) and the image is not pinned (`LIM-16`).

**Sources:** `compose.yaml` (service `mobsf`, `networks`), `deploy/docker-compose.coolify.yml`, `deploy/README.md` (APK deep analysis), `api/app/apk/mobsf.py`, `api/app/config.py`

### 9.5 DEC-05 AI proposes, a person approves, the deterministic engine acts

**Context.** Invariant 2 (§2.3). A hosted model is an external service, and target content can carry prompt injection.

**Decision.** The AI layer only produces stored proposals. Applying one needs `ai:approve` and a signed-in person (`SEC-11`, `SEC-30`). An approved scan plan becomes a scan that still awaits human approval before it runs. Input to every provider is redacted and scrubbed of stored credentials (`SEC-29`), and untrusted data is fenced with a per-call nonce. Modes are `heuristic` (the default built-in deterministic proposer), `self_hosted`, `anthropic` (refused when `RS_AIR_GAPPED=true`) and `disabled`.

**Alternatives considered.** The configuration records the choice of default: the built-in proposer needs no external model and makes no network call, "a safe air-gapped default"; model-backed modes are options.

**Consequences.** The AI cannot send traffic or change data without a person, and safety does not depend on the model following its prompt. A hosted model reviews decompiled APK code only with `RS_APK_REVIEW_HOSTED=true`. The quality of proposals depends on the configured mode.

**Sources:** `README.md` (Non-negotiable invariants), `api/app/config.py` (AI layer), `api/app/ai/service.py`, `api/app/ai/agents/planner.py`, `api/app/ai/prompts.py`, `api/app/ai/redaction.py`, `api/app/ai/providers/__init__.py`, `api/app/routers/ai.py`

### 9.6 DEC-06 Non-destructive by default, with a two-key destructive authorization

**Context.** Invariant 3 (§2.3). Data-modifying and brute-force techniques need explicit, separate, written authorization for each project.

**Decision.** The scan transport and the egress proxy permit only `GET`, `HEAD` and `OPTIONS` unless the project carries the destructive grant and the scan opted in (`SEC-19`). The grant needs a manager, a person and a complete signed RoE, and is enforced by a database constraint. The destructive check functions ship as empty stubs; a deployment fills in exactly what its RoE permits, and until then a plan says the class is "not implemented in this build — nothing was sent".

**Alternatives considered.** Shipping ready-to-run exploit payloads was rejected: "each project authorizes a specific, written set of techniques" (`app.scanning.destructive`).

**Consequences.** A destructive scan of this build sends no destructive traffic (`LIM-01`). Target logins may use a state-changing method on any scan, because a login is authorized; they still pass every scope check. Nuclei templates with unsafe methods are held back unless both keys are present.

**Sources:** `README.md` (Non-negotiable invariants), `api/app/scanning/destructive.py`, `api/app/scanning/transport.py`, `api/app/scanning/egress_proxy.py`, `api/app/scanning/nuclei_screen.py`, `api/app/routers/projects.py` (`authorize_destructive`), `api/app/models.py`, `api/app/scanning/dispatch.py`

### 9.7 DEC-07 Offline-first definitions; online updates only by an administrator's choice

**Context.** Installations may be air-gapped, and detection content changes more often than code. The definitions requirement document adopts an "antivirus model" (engine and definitions released separately; definitions are data, never code) and cites a faulty content update that crashed millions of machines as the reason a bad release must be caught and withdrawable.

**Decision.** Definitions arrive as signed bundles that an administrator imports (`SEC-35`). An installation that can reach the Update Server checks when an administrator presses **Check for updates**, and on a schedule (every 6 hours by default) only after an administrator switches automatic updates on. Air-gapped or unconfigured installations are off whatever was chosen. Definitions select among things the engine already does; a refused package changes nothing; an ended update subscription freezes definitions rather than removing them.

**Alternatives considered.** The requirement document's decision D2 recommends `manual` until an administrator turns on `automatic`, and `off` for air-gapped installations; the code follows it. Automatic updates by default were not chosen.

**Consequences.** RiftScope never contacts the vendor unless an administrator asked for it. Content freshness depends on operators. Administrator rollback and pinning, definition provenance on scans and separate key roles are not built (`LIM-28`, `LIM-29`, `LIM-32`).

**Sources:** `deploy/README.md` (introduction, §6), `api/app/offline/agent.py`, `api/app/offline/packages.py`, `api/app/offline/defs.py`, `api/app/offline/bundle.py`, `/home/user/UpdateServer/docs/requirements/scan-definitions-and-updates.md` (§2, §12, §13)

### 9.8 DEC-08 Server-side RBAC with a read-only frontend mirror

**Context.** Permission decisions must hold for API clients and pipelines, not only for the web app.

**Decision.** The role-to-permission matrix lives in one module (`app.rbac`) and is enforced by the `require` dependency on each route (§7.3.2). The web app receives the user's permission list from `/api/auth/me` and uses it only to hide what the user cannot do. Organization scoping (`SEC-09`) and human-only routes (`SEC-11`) add to it.

**Alternatives considered.** None recorded. `app.rbac` states the intent: keep the matrix in one place so it can be reviewed there and mirrored, read-only, by the frontend.

**Consequences.** One review point, and the UI can never grant anything. Roles are not configurable: changing what a role may do is a code change, and RS-AM §6 must follow `rbac.py`.

**Sources:** `api/app/rbac.py`, `api/app/deps.py`, `api/app/serializers.py` (`me_out`), `web/src/routes/ProtectedRoute.tsx`, `web/src/lib/nav.ts`, `README.md` (Authentication & authorization)

### 9.9 DEC-09 Vendor trust root pinned by the build, not by configuration

**Context.** The 12 November review (finding L2) showed that the trust root was the environment variable `RS_VENDOR_PUBLIC_KEY`, that the root compose file defaulted to development, which trusted the development key, and that the development key's private half is in the repository, so a license signed with it verified as unlimited.

**Decision.** Public keys under `api/vendor-keys/` travel with the image and, when present, are the only trust roots. `RS_VENDOR_PUBLIC_KEY` is used only when none is built in. The development key needs `RS_TRUST_DEV_VENDOR_KEY=true` in a development environment, and production refuses to start with it (`SEC-33`).

**Alternatives considered.** The previous design (configuration as the trust root, checked only for "not the development key") was replaced.

**Consequences.** An installation cannot be pointed at a key of its own. Release images must carry the vendor key (`LIM-23`). Keys rotate by shipping a second key beside the first. A build from source can always be edited; signed updates and image distribution are the controls with teeth (review §5).

**Sources:** `api/app/offline/trust.py`, `deploy/README.md` (Which key is trusted, §8), `docs/review-2026-11-12.md` (§5, L2 and "Still open")

### 9.10 DEC-10 Stateless signed sessions revoked by a per-user version

**Context.** Sessions must end on sign-out and whenever a user's access changes.

**Decision.** A session is a signed JWT in an `HttpOnly` cookie, carrying the user's `session_version`; there is no session table. Incrementing the version revokes all of the user's sessions (`SEC-03`, `SEC-04`).

**Alternatives considered.** None recorded. The sign-out handler records the trade-off: with no per-session record, revoking one session means revoking all of the user's sessions.

**Consequences.** Signing out ends the user's sessions on every device. Each request reads the user row, which also applies role and active-state changes at once. Rotating `RS_SECRET_KEY` ends every session.

**Sources:** `api/app/security.py`, `api/app/sessions.py`, `api/app/deps.py` (`get_current_user`), `api/app/routers/auth.py` (`logout`)

### 9.11 DEC-11 Admission control instead of unbounded concurrency

**Context.** The load test showed the API stalling instead of slowing down: each request held one of 15 database connections while waiting for one of 40 threads, and from 64 simultaneous cheap requests nothing moved until 30-second timeouts fired, the health check included.

**Decision.** An ASGI middleware admits a limited number of requests (below both the thread pool and the connection pool), queues the rest on the event loop, answers `503` with `Retry-After` after `RS_REQUEST_QUEUE_SECONDS`, exempts `/api/health`, and the API refuses to start with a limit that does not fit the pool (`SEC-24`). The big lists were paged on the server at the same time.

**Alternatives considered.** Recorded in the load-test report: a larger pool of 50 connections only moved the stall; `uvicorn --limit-concurrency 12` removed it by refusing the excess at once (tested on the Update Server only). The report names not holding a database connection across thread hand-offs as the lasting fix.

**Consequences.** Overload produces `503` answers and a responsive health check instead of a stall (§8.1). Throughput per process is still one CPU core (`LIM-18`).

**Sources:** `api/app/admission.py`, `api/app/config.py` (`capacity_problem`), `docs/load-test-2026-11-13.md` (§1, §3.1, §4, §8), `deploy/README.md` (Capacity of the API process)

### 9.12 DEC-12 Hash-chained, append-only audit log in the application database

**Context.** Authorization decisions, approvals and grants must be accountable, and the record must resist quiet alteration.

**Decision.** Audit entries are written in the same PostgreSQL transaction as the change they record, chained with SHA-256 under an advisory lock, protected by append-only triggers, and verifiable through `/api/audit/verify` (`SEC-36`).

**Alternatives considered.** None recorded. Signing operations of the vendor key are audited separately, in the vendor's KMS or HSM.

**Consequences.** An entry exists exactly when its change committed. Verification time grows with the log (§8.1). The chain has no key and no external anchor (`LIM-15`, `OI-P2-02`), and there is no retention or pruning path.

**Sources:** `api/app/audit.py`, `api/app/routers/audit.py`, `api/alembic/versions/0002_phase1_engagement_authorization_core.py`, `deploy/README.md` (§8), `docs/load-test-2026-11-13.md` (§3.3)

### 9.13 DEC-13 License state never gates safety controls or sign-in

**Context.** A lapsed or missing license must not make an assessment unsafe or lock people out. Before the 12 November review, having no license meant having no limits at all (finding L1).

**Decision.** The authorization gate, ownership verification, the RoE, scope enforcement, the kill switch, Stop, revoking verification and the audit log work the same in every edition and license state; signing in is never gated; limits stop new work, never what exists; no environment variable turns enforcement off; with no license in force the installation runs as Community. Gated work is checked when it is requested and again when deferred work starts (approval, dispatch, schedules, retests).

**Alternatives considered.** The earlier behaviour (no license, no limits) was replaced by the Community edition.

**Consequences.** Safety and licensing are independent, and `tests/test_entitlements.py` fails when a state-changing route has no license decision.

**Sources:** `docs/licensing.md` (§1 Principles), `README.md` (Licensing), `api/app/entitlements.py`, `api/app/scanning/dispatch.py` (`_start_refusal`), `docs/review-2026-11-12.md` (§5, L1)

## 10. Known limitations and planned work

Every entry was checked against the code at commit `814d332`. Where a review document lists a limitation that the code has since removed, the entry is left out and the stale statement is logged in Appendix C. Items in §10.2 are not available in this version and must not appear in procedures.

### 10.1 Limitations of the documented build

| LIM-NN | Limitation or planned item | Impact | Status | Sources |
|---|---|---|---|---|
| LIM-01 | The four destructive check classes (active SQL injection, brute force, command injection, file-upload abuse) are stubs | A destructive scan sends no destructive traffic and produces no findings for those classes; the plan and timeline say so | As built, by design (`DEC-06`) | `api/app/scanning/destructive.py`, `api/tests/test_destructive.py` |
| LIM-02 | Inside an HTTPS `CONNECT` tunnel the egress proxy enforces host, port, window and address only, not methods, excluded paths or the request budget | A target's excluded paths do not bind Nuclei or ZAP over HTTPS; unsafe-method Nuclei templates are held back by the template screen instead | As built | `api/app/scanning/egress_proxy.py`, `api/app/scanning/nuclei_screen.py`, `docs/REVIEW.md` (§3) |
| LIM-03 | No network-layer confinement of the scan executor is shipped | If an engine opened a connection outside the proxy, only a host firewall would stop it; the operator must provide one | As built; recommended to operators | `deploy/README.md` (Network posture), `docs/review-2026-11-12.md` (§5 "Still open") |
| LIM-04 | The kill switch and Stop reach scans run by an external worker within one poll interval, not at the next request | Up to `RS_SCAN_POLL_SECONDS` (default 2 s) of further traffic after a halt | As built | `api/app/scanning/killswitch.py`, `deploy/README.md` (Running scans in a separate worker) |
| LIM-05 | Findings are stored when a run ends, not per stage | An executor killed outright loses the findings of its running scans; the request log and recorded stages remain | As built | `deploy/README.md`, `docs/scanner-review-2026-11-13.md` (§0) |
| LIM-06 | The per-target rate limit is per process | The API (retests, test logins) and each worker pace a target separately; Nuclei and ZAP pace themselves | As built | `api/app/scanning/target_rate.py` |
| LIM-07 | Retests, test logins and ownership checks run in the API process, also when an external worker runs scans | The API container also sends traffic to targets and needs the same firewall allowances; a retest in progress ends when the API restarts | As built (`OI-P2-09`) | `api/app/routers/findings.py` (retest thread), `api/app/scanning/retest.py`, `api/app/routers/targets.py` |
| LIM-08 | Schedules are in UTC only | Operators convert local times by hand | As built | `api/app/scanning/schedules.py`, `docs/REVIEW.md` (§3) |
| LIM-09 | The crawl reads links from HTML, `robots.txt` and sitemaps and executes no JavaScript | Pages reachable only through script are not crawled | As built | `api/app/scanning/crawl.py` |
| LIM-10 | Risk acceptances and false-positive rules expire in the hourly sweep | An expired acceptance or rule stays in force for up to an hour | As built | `api/app/sweeps.py`, `docs/REVIEW.md` (§3) |
| LIM-11 | The license clock high-water mark cannot be reset from the UI | A clock that once jumped forward by mistake stays binding until `system_state.clock_high_water` is cleared in the database | As built | `api/app/offline/service.py`, `docs/REVIEW.md` (§3) |
| LIM-12 | Rotating `RS_SECRET_KEY` has no re-encryption path | All sessions end; stored target credentials, webhook secrets and tracker tokens must be entered again; the installation registers with the Update Server again | As built | `api/app/crypto.py`, `api/app/offline/online.py` |
| LIM-13 | Behind an outbound HTTP proxy, connections are sent by host name and cannot be pinned to the vetted address; the TLS check cannot run | DNS-rebinding protection depends on the outbound proxy; TLS findings are reported as not finished | As built | `api/app/scanning/transport.py` (`_outbound_proxy_applies`), `api/app/outbound.py` |
| LIM-14 | The audit client address is the address nginx accepted the connection from | Behind a second proxy in front of nginx, every audit address is that proxy's, unless nginx is configured with `set_real_ip_from` (the shipped configuration is not) | As built | `api/app/deps.py` (`client_ip`), `deploy/nginx.conf`, `docs/REVIEW.md` (§3) |
| LIM-15 | The audit chain is unkeyed and not anchored outside the database | An attacker with the schema owner's database access can rewrite the log undetectably | As built (`OI-P2-02`) | `api/app/audit.py`, `api/alembic/versions/0002_phase1_engagement_authorization_core.py` |
| LIM-16 | jadx and apktool downloads are not checksum-verified at build; the MobSF image is pulled as `latest` | Supply-chain integrity of those components rests on the download source | As built (`OI-P2-07`) | `api/Dockerfile`, `deploy/Dockerfile.api`, `compose.yaml`, `docs/scanner-review-2026-11-13.md` (§0) |
| LIM-17 | No metrics endpoint and no structured logs | Monitoring uses `/api/health`, `/api/system/scan-monitor` and plain-text logs | As built | `api/app/main.py`, `api/app/routers/health.py` |
| LIM-18 | One API process uses one CPU core | Beyond about 300 concurrent users, more API containers are needed, with `RS_BACKGROUND_JOBS=false` on all but one | As built | `docs/load-test-2026-11-13.md` (§8), `deploy/README.md` (Capacity of the API process) |
| LIM-19 | Deactivating a user does not revoke their API tokens | Reactivating the user makes every unexpired, unrevoked token work again | As built (`OI-P2-01`) | `api/app/routers/users.py`, `api/app/api_tokens.py` (`authenticate`) |
| LIM-20 | A full (not read-only) API token of an `Admin` can change configuration that is not an approval or grant | A leaked Admin token can, for example, change scan configuration or notification channels | As built | `api/app/deps.py` (`require_human`), `docs/REVIEW.md` (§3) |
| LIM-21 | The definition packages `remediation-kb` and `taxonomy`, and the kinds `PageSignatureSet`, `CheckCatalog`, `SecretPatternSet` and `LibrarySignatureSet`, are recognised but not read | What they describe is still built into the code; such content installs without effect | As built | `api/app/offline/packages.py` (`SUPPORTED`), `api/app/offline/defs.py` |
| LIM-22 | Integrations were not exercised against real services: Jira and GitHub sync, SMTP with implicit TLS (port 465), the AI providers, OIDC against an identity provider, two workers at once | Behaviour against those services rests on documentation and fakes | Open verification gap | `docs/REVIEW.md` (§3), `.github/workflows/ci.yml` |
| LIM-23 | `api/vendor-keys/` holds no key at commit `814d332` | An image built from this tree trusts only `RS_VENDOR_PUBLIC_KEY`, or nothing (Community); release images must add the vendor key | Release step | `api/vendor-keys/README.md`, `api/app/offline/trust.py`, `docs/review-2026-11-12.md` (§5 "Still open") |
| LIM-24 | The root `compose.yaml` defaults `RS_ENV` to `development` | The production checks on the secret key and the vendor key apply only when the operator sets `RS_ENV`; the offline and Coolify files set `production` | As built | `compose.yaml`, `api/app/config.py` (`is_development`) |
| LIM-25 | In embedded mode (the default, and the offline and Coolify files) restarting the API ends running scans | They are marked failed (interrupted) at the next start; queued scans are kept | As built (`DEC-03`) | `deploy/README.md` (Running scans in a separate worker), `api/app/main.py` (`_startup_sync`) |
| LIM-26 | Document uploads are read whole into memory and typed by the declared `Content-Type` | Up to 15 MB per upload in memory; a file's content is not checked against its declared type | As built (`OI-P2-14`) | `api/app/documents.py`, `docs/REVIEW.md` (§3) |
| LIM-27 | A lost executor's running scans are closed out, not taken over by another executor | The scan must be planned and approved again | As built | `api/app/scanning/monitor.py`, `docs/REVIEW.md` (§3, "Not started") |

### 10.2 Planned or proposed work (not in this version)

| LIM-NN | Limitation or planned item | Impact | Status | Sources |
|---|---|---|---|---|
| LIM-28 | Administrator rollback and pinning of definition releases (requirements ACT-06, UPD-10) | A vendor revocation falls back to the newest retained release, but an administrator cannot choose a release | Planned: pinning in Phase 3 | `/home/user/UpdateServer/docs/requirements/scan-definitions-and-updates.md` (§12), `api/app/offline/packages.py` |
| LIM-29 | Definition provenance on scans, APK analyses, findings and reports (AUD-02, UI-04) | A finding does not record which definition releases produced it | Planned: Phase 1 remainder | Requirements §12 (status note), `api/app/models.py` |
| LIM-30 | Finding continuity across definition updates (requirements §7.10) | Not guaranteed by a dedicated mechanism yet | Planned: Phase 1 remainder | Requirements §12 (status note) |
| LIM-31 | Deltas, staged rollout with automatic pause, an urgent release path and approval mode for definition updates | Each update is a full package; every eligible installation receives a release at once | Planned: Phase 3 | Requirements §12; `/home/user/UpdateServer/README.md` ("Not built yet") |
| LIM-32 | Separate key roles and key lists for definition packages (PKG-09); KMS-held keys on the Update Server | v2 packages verify against the same vendor keys as licenses | Planned: Phase 3 | Requirements §12; `/home/user/UpdateServer/README.md` ("Not built yet"); `api/app/offline/packages.py` |
| LIM-33 | Automatic CVE ingestion (NVD, CVE List, OSV) on the Update Server | The `cve-db` package is built from uploaded records; its freshness depends on the vendor's process | Planned (Update Server) | `/home/user/UpdateServer/README.md` ("Not built yet") |
| LIM-34 | KEV and EPSS enrichment, re-matching stored evidence, an on-premises mirror | Not available | Planned: Phase 4 | Requirements §12 |
| LIM-35 | Time zones for schedules; a UI to test a tracker connection | See `LIM-08`; tracker settings are verified only when used | Not started | `docs/REVIEW.md` (§3, "Not started") |
| LIM-36 | TLS termination in the scope proxy with a per-run CA; a crawl that renders JavaScript | Would close `LIM-02` and `LIM-09` | Proposed by the scanner review; not scheduled | `docs/scanner-review-2026-11-13.md` (§0, §5.5) |

**Sources:** as listed per row

<!-- APPENDIX-A -->
