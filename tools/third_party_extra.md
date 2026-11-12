## Programs installed in the images, beside the application

Kept by hand: check it when a Dockerfile changes.

| Program | Version | License | How it is used |
|---|---|---|---|
| Nuclei (ProjectDiscovery) | 3.11.1 | MIT | Run as a separate process by the scan engine |
| ZAP (Zed Attack Proxy) | 2.17.0 | Apache-2.0 | Run as a separate process for passive scans |
| jadx | 1.5.1 | Apache-2.0 | Run as a separate process to decompile uploaded APKs |
| Apktool | 2.11.1 | Apache-2.0 | Run as a separate process to decode uploaded APKs |
| Chromium | Debian package | BSD-3-Clause and others | Renders reports to PDF |
| Playwright | see `api/Dockerfile` | Apache-2.0 | Drives Chromium |
| Node.js | 22 | MIT and others | Runs the PDF renderer |
| OpenJDK runtime | Debian package | GPL-2.0 with the Classpath exception | Runs ZAP, jadx and Apktool |
| Python | 3.12 / 3.13 | PSF-2.0 | Runs the application |
| nginx | image `nginx` | BSD-2-Clause | Serves the web app |
| PostgreSQL | image `postgres:16` | PostgreSQL License | The database, as its own container |
| MobSF | image `opensecurity/mobile-security-framework-mobsf` | GPL-3.0 | An optional, separate container called over HTTP. It is pulled from its publisher, not distributed with this product. **If an offline kit includes its image, that is distribution: include its license and a source offer.** |

Apache-2.0 programs come with NOTICE files; an image that includes them keeps
those files where the program's archive put them.

## Fonts

| Font | License | Where |
|---|---|---|
| Geist, Geist Mono | SIL Open Font License 1.1 | `api/app/reporting/fonts/` (license text in `OFL.txt`), and the web bundle |

## Data

Definition bundles carry data from third parties, under these terms:

| Data | Source | Terms |
|---|---|---|
| CVE records | NVD (NIST) | Public domain in the United States. NVD asks for the notice: "This product uses the NVD API but is not endorsed or certified by the NVD." |
| CVE List, Vulnrichment | CVE Program, CISA | CVE Terms of Use; CC0 for Vulnrichment |
| Advisories | OSV, GitHub Advisory Database | CC-BY-4.0: attribution required |
| Nuclei templates | ProjectDiscovery nuclei-templates | MIT |
| CWE, OWASP Top 10, MASVS names and mappings | MITRE; OWASP | CWE Terms of Use; CC-BY-SA-4.0 for OWASP material (attribution; share-alike applies to adapted text) |

The attribution these ask for belongs in the product's About page and in each
bundle's manifest. The requirements list this as decision D13: have it reviewed
before bundles ship to customers.
