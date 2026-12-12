# 0044. A person's session is a signed cookie tied to a version kept on the account; a program signs in with an API token that is stored only as a hash

- Status: accepted; written up on 12 December 2026 from `api/app/sessions.py`, `api/app/security.py`, `api/app/deps.py`, `api/app/main.py` and `api/app/api_tokens.py`; the decision itself was taken before 21 November 2026
- Date: 2026-12-12
- Matrix rows: F7

## Context

Two kinds of caller reach the API: a person in a browser, and a program such as a CI job. The rule that only a person approves (record 0036) rests on the API being able to tell them apart.

No plan document gives the reasons for the session design. The reason is not on record. For API tokens, the module's opening comment gives its reasons, quoted below.

## Decision

1. A session is a signed token in a cookie: HTTP-only, SameSite lax, marked secure when the public address is https (`api/app/sessions.py:10`). The token holds the account's id, a version number, when it was issued and when it ends (`api/app/security.py:29`). There is no table of sessions.
2. The account holds the current version (`api/app/models.py:134`). A request whose token carries another version is refused (`api/app/deps.py:44`). Raising the number ends every session of that account at once: at a change of password, role or organization, at deactivation, and at signing out (`README.md:175`).
3. A request that changes anything must carry a header a page from another site cannot set (`api/app/main.py:72`). A request that signs in with a token and carries no cookie is exempt, since there is nothing for a foreign page to ride on (`api/app/main.py:146`).
4. Passwords are hashed with Argon2 (`api/app/security.py:11`).
5. An API token is `rs_` and 256 random bits, shown once. The database holds its SHA-256 hash and a short prefix. The comment gives the reason for a fast hash: "the token is high-entropy random data, not a human-chosen password" (`api/app/api_tokens.py:1`).
6. A token acts as its owner with the owner's current role. Deactivating the owner turns every token off. A read-only token may send only GET, HEAD and OPTIONS (`api/app/api_tokens.py:124`).
7. A change of password or a lockout does not turn a token off: "neither is evidence the token leaked, and a lockout must not be a way to stop someone's pipeline" (`api/app/api_tokens.py:1`).
8. A token never approves or grants anything (record 0036).

## Consequences

- The API keeps no session state. Any API process can answer any request, and one database read per request checks the version.
- One session of an account cannot be ended alone: raising the version ends them all.
- A session lasts until its end time unless the version changes. A stolen cookie works until then or until the person signs out.
- A token that leaks is good until it is revoked, it expires, or its owner is deactivated.
- The later records build on this: signing keys with ids and the rules for transport (record 0016), and the second factor and the confirmation before a sensitive act (record 0018).
