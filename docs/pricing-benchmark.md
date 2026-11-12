# Pricing benchmark: pentest management, DAST and mobile testing tools

Read date for every source below: **12 November 2026**. Prices are public list prices unless the confidence column says otherwise.

Conversion rates used (market rates, first week of November 2026): **1 EUR = 1.12 USD**, **1 USD = Rp 18,070**. Annual figures marked "(calc)" are my arithmetic from a published monthly or per-day price, not a figure the vendor prints.

Confidence labels:

- **List**: the number was read on the vendor's own page today.
- **Indirect**: the number comes from a marketplace listing, a search-engine extract of a page I could not open, a review site, or buyer data. It is not a confirmed list price.
- **Unknown**: the vendor hides the price and no credible third-party figure was found.

---

## 1. Comparables

### 1a. Pentest management and reporting platforms (priced per user)

| Vendor | Unit | Public price, USD per year (original) | What is included | Source | Confidence |
|---|---|---|---|---|---|
| Dradis Pro, Assess | Seat, minimum 3 | $1,200 per seat ($100/month, billed yearly; also £960 / €1,080). Minimum $3,600 | Self-hosted only (Docker, VM, air-gap with offline activation). Unlimited projects, report templates, QA, results portal, API, 2FA | https://dradis.com/pricing.html and https://dradis.com/tools/deployment.html | List |
| Dradis Pro, Remediate | Seat, minimum 3 | $2,400 per seat ($200/month, billed yearly). Minimum $7,200 | Assess plus remediation tracking, Jira / ServiceNow / Azure DevOps | https://dradis.com/pricing.html | List |
| Dradis Pro, Enterprise | Seat, minimum 5 | Contact sales | Remediate plus audit log, LDAP/SAML, priority support | https://dradis.com/pricing.html | Unknown |
| AttackForge Core, Pro | 1 tester | $600 (calc; $50/month) | Hosted dedicated tenant, unlimited projects, reports, tool imports | https://attackforge.com/pricing.html | List |
| AttackForge Core, Team | 5 testers | $1,800 (calc; $150/month), about $360 per tester | 5 new projects per month, QA workflows | same | List |
| AttackForge Core, Consultancy | 10 testers | $3,600 (calc; $300/month), about $360 per tester | 10 new projects per month, scheduling | same | List |
| AttackForge Core, SME | 20 testers | $9,600 (calc; $800/month), about $480 per tester | 20 new projects per month, assets module, API, AI | same | List |
| AttackForge Enterprise | Unlimited users | Contact sales | Only tier with a self-hosted option, SSO, SLA | same | Unknown |
| SysReptor Professional | User | About $672 (€50 per user per month, billed annually = €600) | Self-hosted or cloud, role-based access, SSO, audit log, collaboration. Community edition is free for up to 3 users | https://sysreptor.com/pricing (price is drawn by script; the €50 figure is from a search-engine extract of the vendor's page, the "billed annually" label and plan structure I read directly) | Indirect |
| Hexway Hive, Pentest plan | User | About $936 ($78 per user per month, billed annually) | Self-hosted pentest workspace and reporting; free Community tier | https://www.g2.com/products/hexway-hive/pricing (vendor pricing page returned 404; figure from search extract) | Indirect |
| Faraday, Professional | Bundle of 5 users | About $8,000 ($670/month billed annually), about $1,600 per user | Vulnerability management and pentest collaboration, on-prem or cloud. Vendor's pricing page now shows three tiers with no prices | https://faradaysec.com/pricing (no prices shown); figure from review-site extracts | Indirect |
| Cyver Core, Starter | Up to 5 pentest users | About $1,330 (€99/month, annual term) | Cloud, client portal, unlimited clients and projects | https://core.cyver.io/pricing/ (blocked to me; figure from search extract) | Indirect |
| Cyver Core, Professional | Unlimited users | About $7,380 (€549/month, annual term) | Starter plus API and role-based access | same | Indirect |
| PlexTrac | Package | Contact sales. Buyer data: median contract $40,998 per year, range $37,285 to $42,412 | Reporting, findings management, AI add-on | https://plextrac.com/pricing/ and https://www.vendr.com/marketplace/plextrac-inc | Indirect |
| Pentest-Tools.com | Asset bundle, unlimited users | From $864 (NetScan, 16 assets), $1,260 (AppScan, 5 assets), $1,710 (Exploit, 5 assets), all (calc) from $96 / $140 / $190 per month with "pay only 9 months" on yearly billing | Cloud scanners plus pentest report generator | https://pentest-tools.com/pricing | List (starting prices only) |
| Ghostwriter | n/a | Free | Open source, BSD-3 | https://www.ghostwriter.wiki/ | List |
| Reconmap | n/a | Free (MIT). Hosted version exists; no price found | Open source | https://github.com/reconmap/reconmap | List (free); hosted price unknown |

Per-seat tester tooling that buyers will hold alongside or compare against:

| Vendor | Unit | USD per year | Notes | Source | Confidence |
|---|---|---|---|---|---|
| Burp Suite Professional | Named user | $499 | Page shows "BUY - $499"; some review sites still show $475 or $449 | https://portswigger.net/burp/pro | List |
| Caido Individual | User | About $200 ($20/month) | From the vendor's August 2025 blog; today's pricing page did not show numbers | https://www.caido.io/blog/2025-08-21-localized-pricing/ | Indirect (dated) |
| ProjectDiscovery (Nuclei vendor), pay as you go | Seat | $2,100, $4,200 or $8,400 | AI-driven testing platform, up to 5 seats | https://projectdiscovery.io/pricing | List |
| Nessus Professional | Scanner licence | $4,790 | Vendor's structured data on the buy page | https://www.tenable.com/buy | List |
| Nessus Expert | Scanner licence | $6,790 | Adds web app scanning (5 domains) and attack-surface discovery | same | List |
| Core Impact Basic / Pro | User | $9,450 / $12,600 | Vendor page blocked to me; figures from search extract of vendor pages, US only | https://www.coresecurity.com/products/core-impact/pricing | Indirect |

### 1b. DAST and web scanners (priced per target, site or scan)

| Vendor | Unit | Public price, USD per year (original) | What is included | Source | Confidence |
|---|---|---|---|---|---|
| Burp Suite DAST (was Enterprise) | Custom, unlimited users | Contact sales. Third-party blogs cite starting points of roughly $4,000 to $8,400 and an old self-hosted unlimited tier at $49,999; none confirmed | Self-hosted or cloud, hourly or unlimited scanning | https://portswigger.net/burp/dast/pricing | Unknown (third-party figures are weak) |
| Acunetix Premium | 5 targets | $7,000 for 12 months, $1,400 per target | Cloud DAST | https://aws.amazon.com/marketplace/pp/prodview-cene4t3k5k5wm | Indirect (vendor's own AWS Marketplace listing) |
| Invicti Enterprise, on demand or on-premise | 50 targets | $37,000 for 12 months, $740 per target | Enterprise DAST; same price hosted and on-prem | same | Indirect (vendor's AWS listing) |
| Invicti Agentic Pentest | Per pentest | $500 maximum per pentest | One application and its APIs | https://www.acunetix.com/ordering/ | List |
| Tenable Web App Scanning | 5 domains base | $6,790, $1,358 per domain | Cloud DAST | https://www.tenable.com/buy | List |
| Rapid7 InsightAppSec | App | $2,100 (from $175/month, billed annually) | Cloud DAST | https://www.rapid7.com/products/insightappsec/pricing/ and https://aws.amazon.com/marketplace/pp/prodview-mw5fc5pgnsjey | List |
| Snyk API & Web (was Probely) | Provisioned target per day | About $1,095 per target (calc; 3 credits per day at $1 per credit) | Enterprise credit plan | https://snyk.io/plans/ | List |
| Detectify | Platform fee plus per target | Platform fee from €0, €2,500 ($2,800), €5,000 ($5,600), €15,000 ($16,800). Per-target fee not published | App and API scanning, surface monitoring | https://detectify.com/pricing | List (partial) |
| Qualys WAS | Web app | Contact sales. Third-party sites repeat about $1,995 for 25 apps; not confirmed | Cloud DAST | https://www.cycognito.com/learn/attack-surface-management/qualys-pricing/ | Unknown (third-party figure is weak) |
| Intruder | Base fee plus per target | Not published ("base fee plus a small fee per target"; annual saves 20%). A blog reports the AWS listing at $2,870 for 5 infrastructure licences; I could not open the listing | Cloud vulnerability scanning | https://www.intruder.io/pricing | Unknown (blog figure is weak) |
| HostedScan Basic / Premium / Professional | 5 targets, unlimited users | $468 / $1,308 / $2,268, about $94 to $454 per target. Struck-through figures of $708 / $1,908 / $3,228 appear to be monthly billing | Hosted open-source scanners (ZAP, OpenVAS, Nmap); Professional adds SSO, white label | https://hostedscan.com/pricing | List |
| Astra Scanner Lite / Scanner | 1 target | $699 / $1,999 | Cloud DAST | https://www.getastra.com/pricing | List |
| Astra Scanner Agency | Pool of 5 targets, swap every 30 days | $4,999, about $1,000 per slot | Aimed at agencies | same | List |
| Pentest-Tools.com AppScan | 5 assets | From $1,260 (calc), about $252 per asset | Web and API scanning | https://pentest-tools.com/pricing | List (starting price) |
| StackHawk Wingman | User | $120 (calc; $10 per user per month), 50 scans per user per month | Developer DAST; Scale tier is contact sales | https://www.stackhawk.com/pricing/ | List |
| ZAP | n/a | Free | Open source (Apache-2.0; licence not re-read today) | https://www.zaproxy.org/ | List |

### 1c. Mobile app security testing

| Vendor | Unit | Public price, USD per year (original) | What is included | Source | Confidence |
|---|---|---|---|---|---|
| MobSF | n/a | Free | Open source, GPL-3.0; static and dynamic analysis. Paid support packages exist, unpriced | https://github.com/MobSF/Mobile-Security-Framework-MobSF | List |
| JEB Android | User | $1,200 per year or $140 per month | Android reverse-engineering desktop tool | https://www.pnfsoftware.com/jeb/buy | List |
| JEB Pro | User / floating seat | $2,000 / $4,000 | All modules | same | List |
| Oversecured, Scan | Per scan | $500 per scan | One-off Android or iOS static scan | https://oversecured.com/pricing | List |
| Oversecured, Business | App | $12,000 (calc; $1,000 per month per app) | Continuous scanning | same | List |
| Ostorlab, AppSec Mobile | App per platform | From $5,489 (calc; $499 per app per month, yearly = 11 payments) | Static, dynamic, CI/CD, SSO. Free community static scan | https://www.ostorlab.co/pricing | List |
| NowSecure | App | Not on the vendor site. AWS listing, 12 months: Baseline $5,000 per app, Advanced $10,000 per app, platform support $22,500. Buyer data: median $54,688 | Automated mobile testing | https://aws.amazon.com/marketplace/pp/prodview-r3mgeqaz4vpvo and https://www.vendr.com/marketplace/nowsecure | Indirect |
| Appknox | Unique app | Contact sales; no figure found that I trust | SAST, DAST, API testing; on-prem as add-on | https://www.appknox.com/pricing | Unknown |
| Data Theorem | App or organisation | Contact sales | Mobile Secure | https://appsecsanta.com/data-theorem | Unknown |

### 1d. Perpetual versus subscription, and maintenance

| Evidence | Figure | Source | Confidence |
|---|---|---|---|
| Oracle support on perpetual licences | About 22% of net licence value per year | https://oraclelicensingexperts.com/blog/oracle-perpetual-vs-subscription-license/ | Indirect (licensing advisory citing the vendor price list) |
| Subscription as a share of perpetual price | "Frequently 25 to 35% of the equivalent perpetual price per year"; break-even between years 3 and 5 | same | Indirect |
| General maintenance range | 20 to 25% of perpetual price per year (search extracts of several licensing guides) | https://www.bterrell.com/learning-center/articles/how-does-erp-perpetual-licensing-compare-to-erp-subscription-pricing | Indirect |
| Practitioner rule of thumb | Perpetual (without maintenance) to annual subscription of 2:1 to 2.5:1, "2.2 a sweet spot" | Finance forum thread; the host was unreachable from this session, figure from search extract only | Indirect (weak) |
| Security-specific data point | Acunetix 11 (2017): one-year licences $2,495 to $6,995, perpetual "approximately double" | https://www.helpnetsecurity.com/2017/07/10/acunetix-11-review/ (search extract; page refused my fetch) | Indirect (dated) |
| Direction of travel | Burp, Nessus and Dradis publish subscription prices only; Acunetix and HCL AppScan are reported to have dropped perpetual licences. No pentest or DAST vendor in this benchmark publishes a perpetual price today | Vendor pages above; user and reseller reports via search extract | Indirect |
| Monthly versus annual premium | Pentest-Tools: yearly = 9 months. HostedScan: $59 monthly vs $39 annual. Intruder: annual saves 20%. Ostorlab: yearly = 11 months. JEB Android: $140 per month vs $1,200 per year | Vendor pages above | List |

### 1e. South-East Asia and Indonesia

| Evidence | Figure | Source | Confidence |
|---|---|---|---|
| Incumbents' regional pricing | PortSwigger sells in USD, EUR and GBP only; Dradis in USD, GBP, EUR. No vendor in this benchmark publishes a rupiah or SEA price | https://portswigger.net/buy/pro, https://dradis.com/pricing.html | List |
| Local reseller price for an imported tool | One Indonesian online store lists Burp Suite Professional at Rp 13,000,000 before VAT (Rp 14,430,000 with VAT), about $719 against the $499 list, a 44% premium | https://tisera.id/produk/detail/burp-suite-professionalMfNMEltvnR2292 (page blocked to me; search extract; listing date unknown) | Indirect |
| A security tool using purchasing-power pricing | Caido cut its Brazil price by about 50% (55 BRL per month against about 110) as an experiment | https://www.caido.io/blog/2025-08-21-localized-pricing/ | List |
| Price level, Indonesia | Price-level ratio (PPP factor to market rate) 0.321 in 2020 | https://www.indexmundi.com/facts/indonesia/ppp-conversion-factor (World Bank series; latest year not retrieved) | Indirect (dated) |
| Tester salaries, Indonesia | Job adverts: roughly Rp 7 to 16 million per month for junior to mid penetration testers, up to Rp 20 million for leads | Glints and Kalibrr adverts via search extract | Indirect (small sample) |
| Currency drift | Rupiah moved from about 16,675 to about 18,070 per USD during 2026, about 8% weaker | https://databoks.katadata.co.id/en/market/statistics/32ec67c22c32882/rupiah-exchange-rate-strengthens-to-idr-180691-per-us-dollar-monday-09-november-2026 | Indirect |
| Public-sector demand signal | An Indonesian state body issued a renewal tender for Burp Suite Enterprise (30 concurrent scans, 12 months); no price in the document | BPJS Ketenagakerjaan procurement PDF via search extract | Indirect |
| Tax | VAT at an effective 11% (12% rate on an 11/12 base); withholding tax of 20% on royalty-type payments to foreign vendors unless a treaty reduces it. Whether a software licence counts as a royalty was not confirmed | https://taxsummaries.pwc.com/Indonesia/Corporate/Other-taxes, https://www.rsm.global/indonesia/en/node/372 | Indirect (needs a tax adviser) |

---

## 2. What the benchmark implies

All recommendations below are my judgement built on the comparables. None is a market fact. USD, per year, before tax.

### 2a. Price per tester seat per year

The product overlaps two things a tester already pays for: a reporting and engagement platform, and scanning capacity. It does not replace Burp Suite Professional ($499), so the buyer's mental budget is "reporting platform plus some scanner value", not "everything".

Anchors:

- Self-hosted reporting platforms cluster at **$670 to $1,200** per seat (SysReptor about $672, Hexway about $936, Dradis Assess $1,200).
- The next step up, with remediation tracking and integrations, is **$1,600 to $2,400** (Faraday about $1,600 per user, Dradis Remediate $2,400).
- Hosted, non-air-gap tools are cheaper per head: AttackForge $360 to $600 per tester, Cyver about $266 per user at 5 users. These set the floor a price-sensitive consultancy will quote back.
- Enterprise deals are sized by contract, not seat: PlexTrac's median contract is about $41,000 (buyer data). Dradis Enterprise starts at 5 seats above $2,400.
- Dradis is the closest structural match (self-hosted, air-gap, per seat, minimum seats, three tiers) and is the strongest single comparable.

| Edition | Low | Mid | High | Reasoning |
|---|---|---|---|---|
| Standard | $600 | $900 | $1,200 | Between SysReptor and Dradis Assess. Mid sits just under Hexway. Includes a small target pool, which those tools lack |
| Professional | $1,200 | $1,800 | $2,400 | Between Dradis Assess and Remediate; above Faraday's per-user figure because of the bundled scanner, retests and client portal |
| Enterprise | $2,400 | $3,600 | $5,000 | Starts at Dradis Remediate. Set a minimum of 5 to 10 seats so the entry deal is $18,000 to $36,000, under PlexTrac's $41,000 median |

Suggested minimums: 3 seats for Standard and Professional (Dradis does this), 5 or more for Enterprise.

### 2b. Target packs

Per-target DAST prices split into two bands:

- Proprietary engines: **$740 to $2,100** per target (Invicti $740 at 50 targets, Snyk about $1,095, Tenable $1,358, Acunetix $1,400, Rapid7 $2,100).
- Hosted wrappers around open-source engines: **$94 to $454** per target (HostedScan), about $252 (Pentest-Tools), and $699 to $1,999 (Astra).

The product's scanner uses built-in checks plus Nuclei and ZAP and runs on the customer's hardware, so the lower band is the honest comparison. Consultancies also rotate targets between clients, so price a pool of concurrently active targets, as Astra's agency plan does ($1,000 per slot).

| Pack of 10 extra active targets, per year | Low | Mid | High |
|---|---|---|---|
| Price | $600 | $1,200 | $2,000 |
| Per target | $60 | $120 | $200 |

The mid figure sits between HostedScan Basic ($94) and Pentest-Tools ($252) per target, and is about a tenth of the proprietary engines'.

### 2c. Mobile add-on

The feature is Android static analysis. MobSF does that for free, which caps the price. The per-app vendors (Oversecured $12,000, Ostorlab about $5,500, NowSecure $5,000 to $10,000 per app) sell to app owners and are not the right comparison for a tester seat. JEB Android at $1,200 per user is the nearest per-seat paid tool, and it does far more reverse-engineering.

| Mobile add-on, per seat per year | Low | Mid | High |
|---|---|---|---|
| Price | $300 | $600 | $1,000 |

Mid is half of JEB Android. Above about $1,000 the buyer will stay with MobSF plus JEB. An alternative is a flat per-instance price of $1,500 to $3,000.

### 2d. Perpetual licence and maintenance

| Item | Low | Mid | High | Reasoning |
|---|---|---|---|---|
| Perpetual price as a multiple of the annual subscription | 2.0x | 2.5x | 3.0x | Rule of thumb 2 to 2.5x; Acunetix's old 2x; "subscription is 25 to 35% of perpetual" implies 2.9 to 4x |
| Maintenance, % of perpetual price per year, from year 2 | 18% | 20% | 25% | Oracle and SAP at 22%; general range 20 to 25% |

At 2.5x and 20%, maintenance costs half a subscription per year, so a perpetual buyer breaks even against subscription in year 4. That is inside the 3 to 5 year break-even range the evidence gives. No current competitor sells perpetual, so this is a differentiator for air-gapped and public-sector buyers, and there is no competitor price to undercut.

### 2e. Engagement licences (30 and 90 days)

Monthly billing elsewhere costs 9% to 51% more than annual on a like-for-like month. JEB Android's month is 11.7% of its year. Per-engagement products sit at $500 (Oversecured scan, Invicti agentic pentest).

| Licence, as % of the annual seat price | Low | Mid | High |
|---|---|---|---|
| 30 days | 12% | 15% | 20% |
| 90 days | 30% | 35% | 40% |

At the Professional mid price of $1,800 that gives about **$270 for 30 days** and **$630 for 90 days** per seat (range $215 to $360 and $540 to $720). Four 90-day licences cost 140% of an annual seat, which keeps annual the better deal for a regular user.

### 2f. South-East Asia adjustment

What the evidence says:

- Pure purchasing power would suggest a cut of about two-thirds (price level 0.32). Nobody in this category prices that way.
- Incumbents give no regional discount, and the one Indonesian reseller price found is 44% above list. Buyers there are used to paying a premium for imported tools, in dollars.
- A Professional seat at $1,800 is roughly 2 to 5 months of a junior-to-mid Indonesian tester's salary (Rp 7 to 16 million, about $390 to $885, per month). That is the real constraint for consultancies.
- Caido's 50% Brazil cut is the only purchasing-power precedent in security tooling, and it is for an individual plan.

| SEA price as a share of the global list | Low | Mid | High |
|---|---|---|---|
| Multiplier | 0.50 | 0.65 | 0.80 |

At the mid multiplier and Rp 18,070 per USD:

| Edition | Global mid | SEA mid (USD) | SEA mid (IDR) |
|---|---|---|---|
| Standard | $900 | $585 | about Rp 10.6 million |
| Professional | $1,800 | $1,170 | about Rp 21.1 million |
| Enterprise | $3,600 | $2,340 | about Rp 42.3 million |

Standard then lands below the local street price of one Burp seat (Rp 13 million), which is an easy sentence for a sales conversation.

Supporting suggestions:

- Publish a rupiah price book and hold it for 12 months; the rupiah lost about 8% this year.
- Leave 20 to 30% for a local reseller inside the list price, since public bodies and banks buy through local entities.
- Tie the regional price to the billing entity's country in the licence terms to limit arbitrage.
- Give banks, telcos and government the smaller discount (0.80): they already pay dollar prices for Burp, Nessus and Acunetix.

---

## 3. Limits of the evidence

### Not verified

- **Hidden prices**: Burp Suite DAST, PlexTrac, AttackForge Enterprise (the only self-hosted AttackForge tier), Dradis Enterprise, Faraday, Qualys WAS, Intruder, Appknox, Data Theorem, StackHawk Scale, Detectify's per-target fee.
- **Read second-hand only** (pages blocked or script-rendered): SysReptor's €50, Cyver, Hexway, Core Impact, the Indonesian Burp reseller listing, Caido's current price. Each is marked Indirect above.
- **Perpetual multiples** rest on general enterprise-software rules of thumb and one 2017 security data point. No current security vendor publishes a perpetual price to compare against.
- **South-East Asia**: no rupiah list price from any competitor, no Indonesian e-Katalog record, no data on what local consultancies actually pay, and only one reseller listing of unknown date. The price-level figure is from 2020. The tax treatment of licence fees needs an Indonesian tax adviser.
- **Discounting**: every figure is list. Vendr-style buyer data suggests 20 to 35% off list is common for the larger vendors; real street prices for the small reporting vendors are unknown.
- AttackForge and Pentest-Tools annual figures are my multiplication of monthly prices.

### Three questions for real prospects

1. "What do you pay per tester per year today for reporting and scanning tools, in which currency, and through which reseller?" This replaces the weakest part of the benchmark, the SEA street price, with real numbers.
2. "Would you rather buy this as a yearly subscription, own it outright with yearly maintenance, or pay per engagement, and who signs off each kind of spend?" This tests whether perpetual and engagement licences are worth offering, and at what multiple.
3. "How many targets and how many mobile apps does one tester touch in a month, and would you pay for those separately or expect them inside the seat?" This sizes the target pool, the pack price and the Mobile add-on against free MobSF and ZAP.
