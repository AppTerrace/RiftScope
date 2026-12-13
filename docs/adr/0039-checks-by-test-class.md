# 0039. What a scan can run is a fixed list of test classes, each registered with one function; a plan names classes and nothing else

- Status: accepted; written up on 12 December 2026 from `api/app/scanning/checks.py`, `api/app/scanning/destructive.py`, `api/app/scanning/planner.py` and `api/app/enums.py`; the decision itself was taken before 21 November 2026
- Date: 2026-12-12
- Matrix rows: F7

## Context

A person approves a plan before anything is sent (record 0036). For the approval to mean something, the plan has to say what will run in terms that stay the same from one scan to the next, and the engine has to run that and nothing more.

No plan document gives a reason for the form chosen. The reason is not on record. What follows describes what the code does.

## Decision

1. What a scan can run is named by two closed lists in code: `TestClass` for the tests that only read (`api/app/enums.py:120`) and `DestructiveClass` for those that need both keys (`api/app/enums.py:345`; record 0035).
2. Each class is registered with one function: `CHECKS` (`api/app/scanning/checks.py:4103`) and `DESTRUCTIVE_CHECKS` (`api/app/scanning/destructive.py:73`). A class that works on an API's functions has a second function in `API_CHECKS` (`api/app/scanning/destructive.py:81`). A class with no function registered does not run.
3. A check is a function of the scan's client, an address and a context, and yields findings one at a time. It has no other way to send: the client is the one of record 0034.
4. The planner is a pure function of the choices made (profile, intensity, target) and uses no model (`api/app/scanning/planner.py:1`). The plan it writes stores the names of the classes (`api/app/models.py:656`), and the run executes those names.
5. Every finding is stamped with the class that made it (`api/app/scanning/checks.py:4145`). A retest runs that one class again (`api/app/scanning/retest.py:1`).
6. A deployment whose rules of engagement cover less registers a function that does nothing for a destructive class. The plan and the scan then say the class is not in this build (`api/app/scanning/destructive.py:22`).
7. What a class looks for is, where it can be, data an operator may edit without a code change: the header rules (`api/app/scanning/header_rules.py:1`) and the probe lists (`api/app/scanning/wordlists.py:1`). The class and its function stay in code.

## Consequences

- A plan is a list a reviewer can read and compare, and it means the same in every scan.
- The round designer of a pentest and a model can choose only among the families built from these classes (`api/app/scanning/families.py:1`). A name that is not on the list is not something a round can do.
- Adding a kind of test is a code change and a release. An operator can change rules and lists, never add a class.
- The later records build on the class: the impact class of a request follows the test class that sends it (record 0010), and the registry of single checks added since names, for every check, the class that runs it (`api/app/scanning/check_registry.py:1`).
- The external engines are not classes. They are chosen beside them in the plan (record 0040).
