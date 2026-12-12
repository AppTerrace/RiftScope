# 0045. Five roles and one permission table; which projects a person sees is decided in one module that every read goes through

- Status: accepted; written up on 12 December 2026 from `api/app/rbac.py`, `api/app/scoping.py`, `api/app/deps.py` and `docs/guide/install.md`; the decision itself was taken before 21 November 2026
- Date: 2026-12-12
- Matrix rows: F7

## Context

One installation holds the projects of several client organizations of one testing firm (record 0002, point 2). The firm's own people work across clients. A client's people must see their own organization and nothing else.

The opening comment of the permission module gives the reason for its form: "Keep the matrix here so it can be reviewed in one place and mirrored (read-only) by the frontend" (`api/app/rbac.py:1`). No plan document says more.

## Decision

1. There are five roles: Admin, Lead, Tester, Developer and Client viewer (`api/app/rbac.py:10`). A person has one.
2. Code never asks for a role. It asks for a permission (`api/app/rbac.py:18`), and one table says which role holds which (`api/app/rbac.py:58`). A route names the permission it needs (`api/app/deps.py:186`).
3. The table is enforced by the API. The web application reads it to hide what a person cannot do, and decides nothing (`README.md:168`).
4. Which rows a person may see is a second question, answered in one module (`api/app/scoping.py:1`). A person pinned to an organization sees that organization's projects only. A Client viewer with no organization sees nothing (`api/app/scoping.py:39`). The other roles with no organization see every organization.
5. Everything reached through a project or a target is fetched through that module's functions (`api/app/scoping.py:128`, `api/app/scoping.py:139`), "so both rules hold for findings, scans, reports and the rest without each of them asking".
6. A project a person may not see answers as one that does not exist.
7. Later features take the rights of the person who uses them and add none. The plan of 10 December 2026 states it as a rule: "One set of rights. A feature acts as a user with that user's role and organization scoping [...]. No second permission model" (`docs/plan-2026-12-10-next-features.md`, section 2, rule 5).

## Consequences

- Who may do what can be read in one file.
- Organizations separate clients from each other. They do not separate two testing firms: staff roles see every organization. The installation guide says it: "This is a rule you keep, not one the product enforces: nothing in it keeps two firms apart" (`docs/guide/install.md`, *One installation, one testing firm*).
- The scoping is in the application, not in the database. A query that does not go through the module is not scoped, so a new route has to use it; nothing in the database stops one that does not.
- A new kind of right is a new permission in the table, not a new role, unless the roles themselves change.
- Record 0018 added a second rule to the same module (a restricted project is open only to its members and to administrators) and the checks before sensitive acts.
