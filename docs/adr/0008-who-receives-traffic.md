# 0008. A sign-in host is named in the authorization record, and the installation's own addresses are denied by default

- Status: accepted
- Date: 2026-12-11
- Matrix rows: A2c

## Context

NIST SP 800-115, section 5.2.2 (Penetration Testing Logistics), footnote 20:

> "If given a list of authorized IP addresses to use as targets, assessors should verify that all public addresses (i.e., not private, unroutable addresses) are under the organization's purview before testing begins."

Appendix B, the Rules of Engagement template, section 5.2 (Technical Test Components):

> "Significant detail should be included on what activities will occur on the target network to ensure that all parties are aware of what is authorized and to be expected as a result of the testing."

Source: NIST SP 800-115, September 2008, https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-115.pdf.

The matrix lists row A2c under PTES, Pre-engagement Interactions. No copy of that text was at hand when this was written, so it is not quoted here; the row keeps its reference and this record rests on the clauses above.

A target is tested only after its ownership is proved. The audit found three ways traffic reached a host with no such proof (matrix row A2c):

1. A login's settings can name up to five sign-in hosts (a single sign-on service, the address a token is renewed at). The scan's browser types a password there. Anyone who may edit a target could name any host.
2. `RS_SCAN_DENIED_NETWORKS`, the operator's list of addresses no project can allow, was empty unless set. One Lead's switch for private addresses then opened every private range, the installation's own network with it: its database, its scope proxy, its other services.
3. `RS_SCAN_ALLOW_ENV_PROXY=true` sends scans through an outbound proxy that looks names up for itself, so the address a scan vetted is not what is connected to. The system check said so; the log of the process did not.

A sign-in host cannot be asked for proof of ownership the way a target is: it is usually a third party's service, used by the client. What can be asked is that the client says so.

## Decision

### Sign-in hosts

1. The authorization record (ADR 0005) names the sign-in hosts: exact host names, no wildcard, no port (a login's settings say which port; the record says whose host).
2. Activation records the sign-in hosts the project's logins name at that moment, beside its targets. Afterwards a host is added or taken away by amendment, with its document.
3. Saving a login (a target's own, or a further account's) that names a host the record in force does not is refused (409) and says what to do. A draft has no record and is set up freely.
4. The gate refuses a target whose login names a host the record does not, whatever wrote the login. So taking a host out of the record stops the targets that still sign in there.
5. The transport applies the same rule where the request is made (`ScopedHttpClient._recorded`): a sign-in host the record does not name is not added to the scope of a login, and its port is not opened.
6. Existing installations: migration 0080 gives every active project whose logins name a host its record does not one more version, marked as recorded at the migration, with those hosts added and nothing else changed. A record is never edited, which is why this is a new version.

### The installation's own addresses

7. `RS_SCAN_DENIED_NETWORKS` defaults to `auto`: the loopback addresses of the process that scans and, in a container, the networks its interfaces sit on (`api/app/scanning/own_networks.py`). With Docker Compose those are the installation's own networks. Outside a container only the machine's own addresses are taken: the network a machine is plugged into is as often where the targets are.
8. `auto` can stand in a list beside networks (`auto, 10.0.0.0/8`). A list without it is the list alone, as before. `none`, or an empty value, denies nothing: for a lab whose targets run on the installation's own machine. The tests and the benchmark say `none`, because their targets are servers on the loopback address.
9. The sample project's practice target is a service of the installation, on a network of the installation. Its scan is exempt from what `auto` adds and from nothing else: the networks an operator listed still apply, and the gate lets the sample project hold that one target only.
10. The system check shows the networks in force for each process that scans, and warns where there are none.

### What a weakened setting removes

11. A process that scans writes one warning to its log at start for each of: no denied networks; scans allowed through an environment proxy. Each names what is lost (for the proxy: that the checks of private and denied addresses bind nothing the proxy then connects to).

## Consequences

- An installation that tests lab targets on its own Docker network must now say so (`RS_SCAN_DENIED_NETWORKS=none`, or a list). The changelog says this under *When upgrading*.
- On an active project, a login with a new sign-in host needs the amendment first. This is the same order as for a target added after activation.
- A sign-in host is still not asked for proof of ownership. The control is the signatory's written permission, kept with its document.
- Not changed: `RS_SCAN_ALLOW_ENV_PROXY` itself. It is off by default, the system check marks it, and it is now also in the log.
