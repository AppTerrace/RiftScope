# 0048. RiftScope needs no outbound connection for its own operation: content arrives as signed bundles, and one setting marks an installation as air-gapped

- Status: accepted; written up on 12 December 2026 from `deploy/README.md` (opening and section 1), `api/app/offline/bundle.py`, `api/app/config.py` and `api/app/ai/providers/__init__.py`; the decision itself was taken before 21 November 2026
- Date: 2026-12-12
- Matrix rows: F7

## Context

Some of the organizations RiftScope is built for test on networks with no way out. A scanner depends on content that changes: vulnerability data, templates, mappings. A product that fetched those itself could not run there.

The deployment guide states the decision in its first lines (`deploy/README.md:3`). No plan document gives a reason beyond the need to run disconnected.

## Decision

1. "The application needs no outbound internet for its own operation" (`deploy/README.md:3`). The only traffic RiftScope starts by itself is a scan reaching the targets of a project.
2. Content (CVE data, Nuclei templates, the CWE and OWASP mappings) arrives as a bundle: a dated, versioned, signed archive a person imports (`api/app/offline/bundle.py:1`).
3. Import checks the signature over the manifest before anything is unpacked, unpacks only the files the manifest lists, checks each file's size and hash, and refuses an older version than the one installed (`api/app/offline/bundle.py:422`).
4. The running product holds the vendor's public key only. It verifies and never signs (`deploy/README.md:12`).
5. The images hold everything needed at run time, the browser for rendering reports and the fonts included. The host that runs them pulls nothing (`deploy/README.md:86`).
6. One setting, `RS_AIR_GAPPED`, marks an installation as air-gapped (`api/app/config.py:162`). With it set, no call is made to the Update Server whatever else is configured (`api/app/offline/online.py:62`), a hosted model is refused (`api/app/ai/providers/__init__.py:112`), and a self-hosted model at a public address is refused (`api/app/ai/providers/__init__.py:126`).
7. Where there is a network, contact with the vendor happens only when an administrator asked for it: activating a license, checking for definitions, or switching automatic updates on. Automatic is never the default (`docs/licensing.md`, section 8.2).

## Consequences

- The same images run connected and disconnected. There is no separate product for the air gap; a compose file and an example environment for it ship in `deploy/`.
- Content on a disconnected installation is as new as the last bundle someone carried in.
- `RS_AIR_GAPPED` is the application's own promise not to call out. It is not a network control. The guide says the host's firewall should hold the boundary (`deploy/README.md:7`).
- A new feature that would reach outside has to ask the setting. The later ones do: agent access is off by default on an air-gapped installation (`api/app/agent_access.py:49`).
- The later records build on this: which keys an image trusts (record 0020), role keys, a last day of import and the list that revokes (record 0024), and what may be sent to a model (record 0015).
