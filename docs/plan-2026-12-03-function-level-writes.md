# Plan: a higher account's functions that write, sent as a lower account (3 December 2026)

**Asked for on 3 December 2026** ("write plan and test and implement it"),
after a client's pentest found what RiftScope had not. The decisions in
section 6 were taken as recommended there, since the request was to build;
each is one setting or one rule to change if you want it otherwise. Section
9 says how far the building has come.

Written from `main` at `8b3859d` (AppTerrace/RiftScope#90 merged). Paths are
under `api/app/` unless they start with another folder.

## 1. Why

**What the pentest found.** An account with the ordinary user role could
make a new account with the superadmin role, and could remove other
superadmin accounts (CVSS 3.1 `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`, 8.8).
That is broken function-level authorization (OWASP API5:2023, CWE-862)
ending in privilege escalation (CWE-269): the application checks that the
caller is signed in, not that the caller may administer accounts.

**Why RiftScope did not find it.** No test sent what the pentester sent: a
request only a higher account should be able to make, sent again with a
lower account's session. Each test near it stopped short:

| Test | Why it misses this |
|---|---|
| Access matrix (`scanning/access_matrix.py`) | GET only: a lower account opening the administration's *page*, not calling its *function* |
| Who a function answers (`scanning/api_attacks.py`, `check_access_control`) | Skips every function that writes; compares a read with and without the session |
| Writes as another account (`scanning/api_objects.py`, `check_writes`) | PUT and PATCH of another account's existing object; never a POST that makes one |
| Removal as another account (same, `_remove_as_others`) | Built never to remove an account: left alone where the placeholder names a user or the function that makes one takes a password |
| A property a write does not offer (`scanning/api_properties.py`) | Never changes a one-word text such as a role, and never on a function that makes |
| A property at registration (`scanning/api_registration.py`) | Anonymous sign-up only, with the role `admin` |
| Design rules (`scanning/design_checks.py`) | A rule on a function that writes is "not tested" |
| Words in the address (`scanning/actions.py`) | `/users/add`, `/user/tambah`, `/user/hapus/{id}` are left alone by every class |

## 2. What the test does

A new part of the class **API access control**: `scanning/function_writes.py`,
sub-test `function_writes`. Both keys, like the rest of the class.

### 2.1 Where it runs

In a Focus scan of approved functions with the destructive authorization
for *API access control*, of a target that has **two accounts of different
rank** with a session (the scan's own counts). The **top** account is the
highest-ranked; the **lower** accounts are those ranked below it, the lowest
first (two at most). Accounts of the top's own rank are not asked: the same
rank is taken to be the same role.

### 2.2 Which functions

The approved functions are grouped by **collection**. A collection is sent
when it has all of:

- a function that **makes** one: `POST /users`, or `POST` to the collection
  with a word that names making (`/users/add`, `/users/create`, `/users/new`,
  `/users/store`, `/user/tambah`, `/user/simpan`), with a stated body;
- a function that **removes** one of them by its identifier:
  `DELETE /users/{id}`, or a `DELETE`, `POST` or `GET` with a word that names
  removing (`/users/{id}/delete`, `/user/hapus/{id}`);
- a function that **reads them back** as JSON: the list (`GET /users`) or the
  item (`GET /users/{id}`).

And it is either:

- **a collection of accounts**: its path names accounts (users, accounts,
  members, admins, staff, operators, employees; pengguna, akun, petugas,
  pegawai, karyawan, anggota) or the function that makes one takes a
  password; or
- **marked for a higher role**: the catalog says the function that makes one
  is for a role that names administration (admin, super, root, owner, staff,
  manager, operator, moderator, supervisor; petugas, pengelola) — the
  specification's own word or a person's.

A collection without a function that removes, or without a reader, is not
sent, and the run says why: what could not be removed or read back could
neither be shown nor be cleaned up. A collection that is neither of accounts
nor marked is not sent; the run counts it ("nothing says it is not for every
account").

The words in the address are allowed here, and only here, because every
object the test touches is one it made itself and can find by its marker.

### 2.3 What makes the top account higher

Read from the target's own data, before anything is sent. The list of a
collection of accounts is read once as the top account, and in it the
**top's own entry** and the **lower account's own entry** are found by their
user names (the names the accounts sign in with).

The fields that tell them apart and are named for what an account may do —
a role, a level, a group, an `is_admin`, a type of account (`role`,
`role_id`, `role.name`, `level`, `is_admin`, `user_type`, `jabatan`,
`hak_akses`) — are the **privilege fields**, with the top's values. Where
only the top's entry is found, its privilege fields whose value reads as
administration (`true`, `superadmin`, `admin`, `owner`) are used. Where no
entry is found (an account that signs in with a token has no user name), the
specification's choices for a privilege field of the body are ranked by name
— superadmin, root, owner above admin above manager, staff, editor — and the
highest is used.

Those values go into the body: a field the specification offers takes the
top's value (`role_id` ↔ `role.id`, `role` ↔ `role.name` match), and a
top-level field it does not offer is sent beside it, as the registration test
does. Nothing identifying (an id, an owner), no secret, no time, no counter is
ever a privilege field.

### 2.4 The steps, for one collection

1. **The top account makes one** — the *control* — with a body its
   specification takes: a made-up name `riftscope<mark>`, an address
   `riftscope<mark>@example.invalid`, one password in every password field,
   the privilege fields at the top's values. It is read back as the top
   account by its marker. Refused, or not found: the collection is "not
   tested" and nothing else is sent to it.
2. **Each lower account makes one** with the same kind of body and its own
   marker, the privilege fields at the **top's** values. Where that is
   refused as a body (400, 409, 422) and the body held privilege fields, it is
   sent once more as the **plain body**: each privilege field the body offers
   at a value known to be low — the lower account's own, `false`, the lowest
   of the specification's choices — or left out where it is not required.
   Where a required privilege field has no value known to be low, the plain
   body is never sent; where, besides, nothing says what the top's values
   are, the collection is not sent at all and the run says why. What it made
   is read back **as the top account**:
   - it holds a privilege field at the top's value → **finding**: the lower
     account made an account with a higher role;
   - it was made, the privilege it asked for was not given → a finding at
     lower confidence for a collection of accounts ("a lower account makes
     accounts"), and the full finding for a function marked for a higher role;
   - refused as the caller (401, 403, 404, 405) → held for that account;
   - refused as a body, or taken and not found → not judged, and said.
   What it made is removed by the top account at once and read again to see
   that it is gone.
3. **The lower account removes the top's** (collections of accounts only —
   the existing removal test covers other objects): the control, sent to the
   function that removes, as the lowest account and, where that is refused,
   with no session. Read back as the top account: gone → **finding**: the
   lower account (or a call with no session) removed an account the top
   account had made, with the role it had.
4. **The control is removed** by the top account, and read again.

At most one finding of each kind a collection: after a lower account was
shown to make (or remove), the next is not asked.

A collection counts as asked — for the coverage catalog, for "no longer
observed" in the next scan, and for a retest's "fixed" — only where it came
to a verdict: a finding, or every lower account held. A collection whose
control could not be made, or whose run stopped half-way, was not asked, and
a finding of it is not called fixed for that.

### 2.5 What a finding says

| Title | CWE | Severity | Confidence | CVSS 3.1 |
|---|---|---|---|---|
| API function lets a lower account make an account with a higher role | 269 | High | High (Medium where the top's values came from the specification, not the accounts' own entries) | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` (8.8) |
| API function for a higher role is taken from a lower account | 862 | Medium | Medium | `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N` (6.5) |
| API function that makes accounts is taken from a lower account | 862 | Medium | Low | `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N` (4.3) |
| API function lets a lower account remove an account | 862 | High | High | `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H` (8.1) |
| API function removes an account without a session | 306 | Critical | High | `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H` (9.1) |

A finding names the functions, the accounts by their labels, the privilege
fields and the values the top account holds in them (a role is not a
secret: it is what the finding is about), and the made-up name of each
account the run made. It names no other value. Its proof is what the lower
account was answered and what the top account read back, with every
password the run made masked.

## 3. What is sent, and what may be left

- **Accounts are made on the target**, up to three a collection: the
  control, with the top account's role, and one for each lower account that
  is let make one — with the top's role if the target gives it. Each is
  removed by the top account through the approved function that removes,
  and read again. **If that fails, the account stays**: the run says so in
  capitals with its made-up name, and so does the finding. Its password is
  random, is masked everywhere and kept nowhere, and its address is at
  `example.invalid`, which no mail reaches.
- **Nothing that was there before is changed or removed**: the only
  identifiers a removal is sent for are those of objects the run made and
  found again by their marker.
- The plan says all of this in words, and lists the collections and their
  functions, before a person approves it.

## 4. Bounds

Four collections a run, two lower accounts a collection. Per collection: the
list read, and searched for two accounts it did not show (3); the control
made, sent again as the plain body, read back twice (4); each lower account
the same, and what it made removed and read twice (7 each); the removal as
two askers, each read twice (6); the control removed and read twice (3). 30
requests at most a collection, 120 a run (`api_attacks.ROLE_REQUESTS`),
added to the class's run bound (`api_attacks.RUN_BOUND`) and so to the
plan's estimate.

## 5. Where it shows

- **Plan**: a note under the class names the collections, their functions,
  the accounts by label, and says in capitals what is made and what may stay.
  Where it cannot run, the note says why (no account ranks below another; no
  function that removes).
- **Coverage**: the sub-test `function_writes` of *API access control*
  (`app/methodology.py`), counted toward WSTG-IDNT-03 (provisioning),
  WSTG-ATHZ-02, WSTG-ATHZ-03 and API5:2023.
- **Advice**: a playbook of its own (`reporting/mitigation.py`), English and
  Indonesian (`reporting/remediation_text.py`): check the caller's role in the
  function itself, never only in the page or the menu; set the role of a new
  account from the caller's rights, never from the body.
- **Retest**: a finding's retest plan holds the collection's functions (the
  one found, and those it needs to make, read and remove), aimed at the
  finding's function (`scanning/retest_plans.py`).
- **CWE-269** is mapped to API5:2023 (`app/top10.py`).
- **Who a method is for.** A Focus scope holds one entry a path, and kept
  the role of its first method only: a `POST /articles` marked `admin`
  beside a `GET /articles` for every account read as for every account. The
  entry now also keeps, under `roles`, the role of each method that differs
  from the first (`scanning/focus.py`), and `api_attacks.functions_of` reads
  it. A plan made before reads as it did.

## 6. Decisions taken

1. **Accounts are made, and removed, on the target**, with the destructive
   authorization, one of them with the top account's role; where no function
   removes them the collection is not sent. *Alternative:* allow a
   collection with no removal and leave what is made (as the registration
   test does).
2. **What counts as a function of a higher account**: one that makes
   accounts, or one the catalog marks for an administrative role. A function
   that makes anything else, taken from a lower account, is counted and not
   filed: nothing says it is not for everyone. *Alternative:* file those as
   leads.
3. **A lower account that makes an account without being given a higher
   role** is filed at low confidence for a person to confirm (some
   applications let users invite users). *Alternative:* a note only.
4. **The values of a higher role are read from the target's own accounts**,
   then from the specification's choices; never guessed beyond those.

## 7. Tests

- A fixture API (`api/tests/roles_api.py`): a superadmin, an admin and an
  ordinary user, and four collections of accounts — `/users` (any signed-in
  account makes an account with whatever role it is sent, and removes any),
  `/staff` (the twin that checks the caller's role), `/members` (any account
  makes one, the role set by the server), `/pengguna` (an Indonesian
  application's words: `POST /pengguna/tambah` with a `level_id`,
  `GET /pengguna/hapus/{id}`) — and `/articles` (marked for `admin` in the
  catalog, taken from anyone), `/notes` (for everyone). A switch makes
  `/users` check the caller's role, for the retest.
- `api/tests/test_function_writes.py`: the findings and the values in them;
  nothing found at the sound twin; what the run made is removed and nothing
  else; a removal that fails is said in capitals; without both keys nothing
  is sent; one account, or accounts of one rank, send nothing; bounds; the
  privilege fields learned from the data, from the specification, and not
  from a name or an address; the words in the address; the plan's note; the
  retest's functions; the advice in both languages.

## 8. Not built

- A **function marked for no role that makes something other than an
  account**: taken from a lower account, it is counted, not filed (decision
  2) — unless a rule of the target's design names it (section 10).
- **Design rules on functions that write other than a `POST` that makes**
  (a rule on a `PUT` or a `DELETE` alone), and a rule on a function whose
  collection cannot be removed from or read back: the rule ledger still
  says "not tested" for those.
- Reading back from an **HTML page** (a server-drawn list): JSON only.
- A collection **under another object** (`/orgs/{org}/users`).
- **Signing in as the account a lower account made**, to see the role from
  its own side: the top account's reading is the proof.
- Changing the role of an account **that was there before the run**, and a
  lower account raising **its own** role through such a function: only an
  account the run made is ever changed (section 10). A role sent at
  registration, or as a property of the caller's own object, is the
  registration and property tests'.

## 9. Progress

**Built (3 December 2026)**, as sections 2 to 7 say, with what building it
changed:

- `scanning/function_writes.py`: the survey of collections, the privilege
  fields read from the accounts' own entries or the specification, the
  steps, the five findings, the notes, the plan's note. The scan's client
  masks the password of every account the run makes
  (`transport.ScopedHttpClient.also_mask`), in the log, the proofs and the
  browser's pictures.
- The **plain body** (section 2.4, step 2) asks for a value known to be low
  rather than leaving the privilege fields to the body's defaults: a default
  for a boolean is `true`, and the first of a role's choices may be
  `superadmin`.
- A finding of the escalation is at **Medium confidence** where the top's
  values came from the specification and not from the accounts' own
  entries: the target's own data did not say that value is higher.
- A collection counts as **asked only on a verdict** (section 2.4): counting
  it before would have let a retest call a finding fixed after a run that
  could not make the control.
- **The bound** is 30 requests a collection, not 26: the list is also
  searched for the accounts' own entries, and what is made is read twice.
- **A function for a higher role, taken from a lower account, is Medium**,
  as its vector scores (6.5), not High as section 2.5 first said: a write
  the caller should not make, and nothing shown read or put out of reach.
  The suite holds every written-out severity to its vector
  (`tests/test_severity_matches_vector.py`).
- **Who a method is for** (section 5): found by the end-to-end test — the
  Focus scope lost a `POST`'s own role beside a `GET`. Fixed in
  `scanning/focus.py` and `api_attacks.functions_of`.
- **Nothing made goes unnamed.** Each `POST` is kept for the clean-up as
  soon as it is answered, before it is read back: a run halted, or out of
  requests, between the two names it in capitals ("THE RUN STOPPED BEFORE
  IT COULD FIND WHAT IT MADE"). A `POST` answered with a server error or not
  at all may still have made something: it is looked for by its marker,
  removed where found, and never sent again as the plain body (that could
  make a second). A `POST` the scan's own client refused to send made
  nothing, and the run says so rather than asking a person to look.
- Wired into the runner (after the registration test), the planner's notes,
  the class's bound and effects (`api_attacks`), the coverage catalog
  (`app/methodology.py`, `reporting/methodology_text.py`), the advice
  (`reporting/mitigation.py`, `reporting/remediation_text.py`), the retest
  plans (`scanning/retest_plans.py`) and CWE-269 to API5:2023
  (`app/top10.py`).

**Tested**: `api/tests/test_function_writes.py` (53 tests, on the fixture
`api/tests/roles_api.py`), among them a scan through the API — plan, run,
findings, the accounts as they were, a retest that finds it again and, once
`/users` checks the caller's role, fixed. The five titles were added to the
advice tests (`tests/test_remediation.py`).

**The run against the benchmark's Gitea**, left open here for want of
Docker, was made on 4 December 2026: section 10.5.

## 10. A second pass: a role raised, and the design's rules (4 December 2026)

**Asked for on 4 December 2026** ("strengthen again for this kind of
attack"), after the first pass was merged. The first pass sends what the
pentester sent: the function that makes an account, and the one that removes
one. Two ways to the same end were left, and both are closed here.

### 10.1 A lower account raises the role of an account that exists

An application that checks who may make an account often forgets the
function beside it that changes one: `PUT /users/{id}/role`, or a
`PATCH /users/{id}` that takes a `role` it does not list. The result is the
pentest's finding by another door — an ordinary account ends up controlling
a superadmin.

- **Which functions.** One that changes one object by its identifier, with a
  stated body (`function_writes.changer_of`): `PUT` or `PATCH` on
  `{collection}/{id}`; a `PUT`, `PATCH` or `POST` on `{collection}/{id}/<word>`
  where the word names changing or giving (`edit`, `update`, `ubah`, `role`,
  `permissions`, `promote`, `akses`, `hak-akses`, `peran`, `jabatan`); or
  `{collection}/<word that names changing>/{id}`. Only for a collection of
  accounts the first pass already sends. Two a collection at most: one named
  for giving a role first, then a `PATCH`, then a `PUT`.
- **The steps.** The top account makes one more account with the plain body
  — a role known to be low — and reads it back. Each lower account sends the
  function for that account with the top's values, and the top account reads
  the account again. A `PATCH` is sent the privilege fields alone, **also
  where its specification offers none** (the one-word text the property test
  never sends); a `PUT` or `POST` is sent every field of its body, filled
  from what the account shows, with the privilege fields beside them.
- **The finding**: *API function lets a lower account raise an account's
  role* — the account, read as the top account, now shows the top's value
  where it showed the low one. CWE-269, High, the same vector as the
  escalation (8.8); High confidence where the values came from the accounts'
  own entries, Medium from the specification. Its endpoint is the function
  that changes; its retest is that function with the collection's, and makes
  no account as a lower one.
- **Not a finding**: refused as the caller — held. Taken, and the role did
  not change — held, and said. Refused as a body, or not read again — said,
  not judged. Where nothing says which role is low and which high, nothing is
  sent.
- **What it changes**: only the account the run made for it, removed again
  like the others and named in capitals where it could not be. **No account
  that was there before is sent to such a function**, and a lower account is
  never sent its own identifier: an account the run raised could not be put
  back with certainty, and one that raised itself would hold the top's role
  for the rest of the run.

### 10.2 A rule of the design says who may call a function that makes

A rule read from the target's approved design — "only Superadmin may add
users" — named a function, and the rule ledger said of it: "not tested, its
function writes". With both keys it is now asked.

- **Which rules.** A permission rule that names a `POST`
  (`function_writes.rule_marks`), where that function's collection also has a
  function that removes and one that reads back. The rule marks the function
  where the catalog marks it for no role: a collection that is not of
  accounts and that nothing else says is not for everyone is now sent.
- **Who is sent.** For a rule that says who alone may ("only", "allow"): the
  account of the rule's role makes the control, and the accounts ranked below
  it — two at most — are sent the function. For a rule that says who may not
  ("deny"): the highest account ranked above the rule's account makes the
  control, and the rule's account is sent it.
- **The finding** is the first pass's (*API function for a higher role is
  taken from a lower account*, CWE-862, Medium), with the rule quoted in its
  description and its evidence, and at High confidence: the application's own
  design says the function is not for every account.
- **The rule ledger** (`check_ctx.rule_verdicts`) now says of such a rule
  *broken*, *held*, or *not tested* with the reason — the rule's account
  carries no session, or no account of the run ranks below it. A verdict a
  read of the same rule gave stands unless this one is *broken*.

### 10.3 Bounds, and where it shows

- **50 requests a collection, 200 a run** (`api_attacks.ROLE_REQUESTS`): the
  first pass's 30, the control sent once more without the fields nobody has
  to send (2, section 10.5), the account made low and read (3), two
  functions that change as two askers, each read again (12), and its
  removal (3).
- The plan's note names the functions that change beside each collection,
  and the rule that marks one; the class's effects say that an account is
  made low and sent to be raised.
- The advice (`reporting/mitigation.py`, `remediation_text.py`, English and
  Bahasa Indonesia) has the new finding's steps: check the caller's role in
  the function that changes one, never take a role from the body of a
  general update, and the `curl` that shows it.

### 10.4 Tests

`api/tests/test_function_writes.py` (65 tests): a role raised through the
function named for it, and through a `PATCH` whose specification offers no
role; the twin that checks who gives a role holds for both lower accounts;
which paths change one; a design rule on a function that makes, broken —
and held, and one nobody of the run can ask. The whole scan through the API
now also finds the raised role, retests it (still there), and finds it
fixed once the function checks the caller. The fixture
(`api/tests/roles_api.py`) has `PATCH /users/{id}` and
`PUT /users/{id}/role`, open to anyone, and `/staff` twins that are not.

### 10.5 Run against Gitea, and what it changed

The run section 9 left open was made on 4 December 2026, with Docker: the
benchmark's Gitea 1.24 — a sound application — handed its own description
of `/api/v1/admin/users` (`GET`, `POST`, `DELETE …/{username}`,
`PATCH …/{username}`), its administrator and an ordinary user, both keys, a
Focus scan. **No finding of this test, and no account left behind** — but
the first run asked nothing: the control was refused (HTTP 422) and the
test said so and stopped. Gitea is shaped as many applications are, and
four things in the test were not ready for it. Each is fixed and tested:

- **A body with every field of the specification is refused.** A scan fills
  each field, and a target refuses a made-up value in one nobody has to send
  (`visibility`, `source_id`). The control is now sent once more with the
  fields the specification requires and the account's name, address and
  password alone; where that is taken, it is what every later body of the
  collection is, and the run says so.
- **A yes or no named for the password was sent the password**
  (`must_change_password`, which the catalog marks a secret for its name):
  a made-up secret and the run's password now go to texts only
  (`api_attacks._made`, `api_registration._value`), and such a field takes
  a value of its own type. This mends every body a scan makes of a
  specification, the registration test's among them.
- **The role is shown under one name and taken under another**: the list
  shows `is_admin`, the function that changes takes `admin`. A yes or no is
  matched without the word that only says it is one (`function_writes._fit`,
  `_shown`).
- **A `PATCH` requires fields of its own** (`login_name`, `source_id`): it is
  sent those, as the account shows them, beside the role.

And two that the same run showed could mislead:

- **A function that names the account by another placeholder** than the one
  that removes (`/users/{user_id}/role` beside `DELETE /users/{id}`) is
  filled from the account's own entry; a 404 there is said and not judged —
  it may be the wrong identifier, and reading it as a refusal would count a
  function as asked that was not.
- **Accounts with no user name** (a login by a header or a token) cannot be
  found in the list, so nothing read from the target says what is high. The
  highest choice of the changing function's own specification is then sent
  (a yes or no called `admin`, the highest of a role's choices), at Medium
  confidence. An account that does not show the field afterwards is said
  and not judged.

With these, the run on Gitea sends all of it — the control made, the
ordinary user's `POST` refused (403), an account made low and the ordinary
user's `PATCH` with `admin: true` refused (403), the removal refused for the
ordinary user (403) and for a call with no session (401), both accounts
removed again — files nothing, counts both functions as asked, and leaves
the accounts as they were — as the module alone, and as a whole Focus scan
through the API (299 requests, the one finding a missing header).

**That it finds what is there** was shown on the same Gitea: handed a second
administrator as the "lower" account — an account that can do all of it, as
a broken application's ordinary user could — the test files the three
findings (makes accounts, Medium; raises an account's role through the
`PATCH`, High; removes an account, High) and leaves the accounts as they
were.

The benchmark's own rounds on Gitea do not reach these functions (it hands
Gitea no description of its API, and the scan's browser saw three calls,
none of them these): that run filed nothing of this test either. Two of its
findings are not yet judged in `tools/benchmark/adjudicated.yaml` — an
upload that takes a script's name, and a session that stays signed in after
another sign-in — both from checks added since the last benchmark run, and
neither of this test.

