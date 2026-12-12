# Root-cause note: template

Copy this file to `docs/security/root-causes/<date>-<short-name>.md` for every confirmed vulnerability in RiftScope's own code, and for every vulnerable component that reached a release. It is written before the fix is merged and finished when the fix is released. It answers NIST SP 800-218 (SSDF v1.1) practice RV.3:

- RV.3.1: "Analyze identified vulnerabilities to determine their root causes."
- RV.3.2: "Analyze the root causes over time to identify patterns, such as a particular secure coding practice not being followed consistently."
- RV.3.3: "Review the software for similar vulnerabilities to eradicate a class of vulnerabilities, and proactively fix them rather than waiting for external reports."
- RV.3.4: "Review the SDLC process, and update it if appropriate to prevent (or reduce the likelihood of) the root cause recurring in updates to the software or in new software that is created."

A note with a secret, a client's name or a working attack against an unpatched release in it is kept out of the repository until the fix is released. **[OWNER TO FILL: where such a note is kept until then]**

---

```
# <One line: what was wrong>

- Reference: <advisory or issue id>
- Reported by, on: <who, date; "found by the daily audit" counts>
- Confirmed on: <date>            Fixed in: <commit>            Released in: <version, date>
- Severity as it applies to RiftScope: <CVSS 4.0 vector and score, and one sentence on why>
- Versions affected:

## 1. What happened
What an attacker could do, from where, with what access. What was actually observed (was it used?).

## 2. The immediate cause
The line or the configuration that was wrong: file:line, or the component and version.

## 3. The root cause (RV.3.1)
Why that line could be written and merged. Ask "why" until the answer is a rule, a check or a
habit, not a person. Mark one:
[ ] a requirement was missing (secure-development.md had no rule for this)
[ ] a requirement existed and nothing checked it
[ ] a check existed and was suppressed or excepted (where: noqa, static-suppressions,
    secret-scan-allow, image-scan-exceptions)
[ ] the threat was not in the threat model
[ ] a component: taken without the checks of CP-1, or not updated within SECURITY.md's times
[ ] other:

## 4. The same fault elsewhere (RV.3.3)
What was searched for (the pattern, the command), in which repositories (RiftScope, Update
Server), and what was found and fixed. "Nothing else found" needs the search that showed it.

## 5. What changes so that it does not come back (RV.3.4)
At least one of, each with its commit:
- a test that fails on the fault
- a check in the gate (a lint rule, a rule in tools/static_checks.py)
- a rule in secure-development.md, or an entry in threat-model.md
- a row of the gap matrix changed

## 6. Times
Reported → acknowledged → confirmed → fixed on main → released → advisory. Against the times in
SECURITY.md: which were kept, which were not, and why.

## 7. Who was told
Customers, by which advisory; the reporter; where the law asks for it, an authority
(docs/privacy/breach-runbook.md when personal data was involved).
```

---

## Reading the notes together (RV.3.2)

Once a quarter the notes of the past year are read side by side. The question is which box of section 3 is ticked most often, and for which part of the code. A pattern becomes a check in the gate or a rule in `secure-development.md`, and the reading is recorded as one dated line here:

| Date | Notes read | Pattern found | What changed |
|---|---|---|---|
| *(none yet: no note has been written)* | | | |
