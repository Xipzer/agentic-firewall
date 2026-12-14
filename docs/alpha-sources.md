# Alpha sources: network threat intelligence for agentic-firewall (18 Nov 2026, refreshed 30 Nov 2026)

**Next review: 21 Dec 2026** (ISC coverage, ET growth and open calls). Full rating review: 28 Feb 2027.

## Changelog

| Date | Change |
|---|---|
| 14 Dec 2026 | **ISC lost 96% of records** as 13 Nov left the window. All downloads returned HTTP 200. See [measurements and calls](#14-dec-2026). Section 8 rank 2 update: `afw status` now reports `shrink_warning` below half the median of the last accepted sizes on reporting days in the previous 30 UTC days. Advisory only. |
| 30 Nov 2026 (weekly run, 09:00 UTC) | Feed size check only (full review not due). All ten URLs HTTP 200, same formats. Counts: DROP v4 1,727, v6 90, Feodo 1, ET 577, blocklist.de 21,955, ISC research (30-day window) 19,042 records, Tor 1,257, fullbogons v4 3,000 lines, KEV `2026.11.27` with 1,808 entries, all within 1% of the 01:30 measurement. **IPsum grew 24%** (144,993 to 179,755) in eight hours; growth does not trip the guards and IPsum is `observe` only, but check the research-scanner share at the 14 Dec review. No new calls to grade eight hours after the full refresh |
| 30 Nov 2026 | Re-downloaded every default feed (section 0.1, section 2.1). **Fixed:** the ISC research-scanner URL now needs an explicit date window; the default returned 812 IPs instead of 14,879 and would have silently dropped the `benign-scanner` labels. **Demoted:** Feodo Tracker to `observe` (no change for 153 days; its only entry is an AWS address); Shadowserver catalogue speed from B to **C** (first to list on 2% of shared CVEs in 180 days). **Promoted:** Censys to **B+** for attacker-infrastructure mapping. **Added:** section 6 (calls graded 18 to 30 Nov), section 7 (new sources: CSIRT Italia AI-infrastructure feeds, Team Cymru, ReliaQuest, Wiz Research, VulnCheck Canaries, the GreyNoise event pages, research on attacks against AI defenders), section 8 (what this changes for afw). Raw notes in [alpha-log-2026-11-30.md](alpha-log-2026-11-30.md) |
| 29 Nov 2026 | Addendum on the November breaches |
| 20 Nov 2026 | Addendum on the ARTEX timeline |
| 18 Nov 2026 | First version |

What this file is for: picking the threat feeds the gateway pulls by default, and the people, labs and datasets worth watching because they have been **early and right** about network threats. It feeds the fast tier (IP and CIDR reputation), the medium tier (sensitivity per port and per service) and the slow tier (context for explanations).

Labels: **[judgement]** marks my own inference. Everything else has a link, or was measured from the live files on 18 Nov 2026 or 30 Nov 2026 (section 2.1 shows how). Every URL in the feed tables was downloaded on both dates and the format was checked against the real file.

---

### 14 Dec 2026

The [configured window](https://isc.sans.edu/api/threatcategory/research/2026-11-14/2026-12-14?json) returned 812 records twice, down from 19,042. Starting on [13 Nov](https://isc.sans.edu/api/threatcategory/research/2026-11-13/2026-12-14?json) gave 13,129, and [1 Nov](https://isc.sans.edu/api/threatcategory/research/2026-11-01/2026-12-14?json) gave 19,027 (17,975 unique). A fresh install lacks the old copy that protects existing installations against a sudden fall. Historical labels may be obsolete.

IPsum 155,037 rows. At scores 3+, 5+, 7+, the wider reference matched 4,276/17,601, 1,075/3,595 and 155/433 respectively, versus just 19, 12 and 6 with the configured window. Keep observe only. Other feeds parsed as before: DROP v4 1,756, v6 90 (last modified 4 Dec), Feodo 1 (still 30 Jun), ET 1,801 (up from 577, check churn refusals), blocklist.de 25,947, Tor 1,353, fullbogons 2,991/159,205. CSIRT Italia MISP unique IPs per framework: ARTEX 3,455, DeepSeek 2,566, CyberStrike 2,094, PentAGI 563, Redamon 33, CAIRN 19, HexStrike 1. Counts alone do not establish current activity.

Source checks (partial, no rating changes): [CISA KEV](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) 2026.12.11, 1,826 entries, still lacks [VulnCheck's Node-RED call](https://www.vulncheck.com/blog/exploitation-targeting-node-red) and GreyNoise's Java4Shell subject. Absence does not settle exploitation. [Bitdefender, 10 Dec](https://www.bitdefender.com/en-us/blog/businessinsights/nemesiis-ai-agents-join-edge-exploitation-playbook-in-four-hours) reported ARTEX-style deployment 4 h 25 min after first observed IIS exploitation on 9 Dec. This supports Team Cymru's earlier forecast of automated edge targeting. Candidate for timing evidence, not a lead over KEV (CVE-2026-142748 added 9 Dec); framework markers alone do not prove autonomy.

For NemesIIS, [GreyNoise](https://www.greynoise.io/blog/threatwatch-nemesiis-cve-2026-142748-tracker) published its tracker on 9 Dec, the same day as KEV. [Unit 42](https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/) and [Wiz](https://www.wiz.io/blog/blocking-active-nemesiis-exploitation-with-the-wiz-sensor) published these reports on 11 Dec. These are publication dates, not first sightings. No December items in the watchTowr or XLab RSS snapshots. Beaumont, Censys, VulnCheck and ReliaQuest RSS requests failed.

## 0. Recommended v0.1 default feed set

Fetch with `If-Modified-Since`, keep the last good copy if a fetch fails, and give every resulting verdict a TTL (DESIGN.md requires this). "Inbound" means the source address of unsolicited traffic arriving on the WAN. "Outbound" means the destination of traffic leaving the LAN.

| # | Feed | URL | Format | Action class | Why |
|---|---|---|---|---|---|
| 1 | Spamhaus DROP (IPv4) | `https://www.spamhaus.org/drop/drop_v4.json` | JSON Lines: one `{"cidr","sblid","rir"}` object per line; the last line is a `{"type":"metadata",...}` record. 1,739 CIDRs | `drop`, both directions, TTL 48h refreshed daily | Hijacked or criminal-operated netblocks only. Spamhaus says legitimate networks are never listed and calls it "free for any use" ([DROP page](https://www.spamhaus.org/blocklists/do-not-route-or-peer/)). I measured zero overlap with Cloudflare, Google or AWS ranges |
| 2 | Spamhaus DROPv6 | `https://www.spamhaus.org/drop/drop_v6.json` | Same JSON Lines format, 90 IPv6 CIDRs | `drop`, both directions | Same policy. IPv6 matters because home devices are often directly reachable on v6 |
| 3 | abuse.ch Feodo Tracker, recommended | `https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt` | Plain IPs, `#` comments | **`observe` from 30 Nov** (was `drop`, mainly outbound). Return to `drop` automatically once the file changes again | An IP is only added if it gives a valid botnet C2 response ([Feodo blocklist](https://feodotracker.abuse.ch/blocklist/)). CC0, commercial use allowed ([abuse.ch terms 3.4](https://abuse.ch/terms-of-use/)). **Stale:** 1 entry, Last-Modified 30 Jun 2026 (153 days on 30 Nov), and that one address (`50.16.16.211`) is inside AWS's published ranges, where addresses are reassigned. The section 5 staleness rule applies |
| 4 | Proofpoint ET compromised-ips | `https://rules.emergingthreats.net/blockrules/compromised-ips.txt` | Plain IPv4, no comments. 581 IPs | `throttle` inbound, TTL 24h; promote to `drop` if the host also trips a local heuristic | Small and quiet. Only 1 known research scanner in 581 entries (measured) |
| 5 | blocklist.de "all" | `https://lists.blocklist.de/lists/all.txt` | Plain IPs, v4 and v6 (248 v6), no comments. About 25,700 IPs | `throttle`, **inbound only**, TTL 48h | Attackers reported by fail2ban users in the last 48 hours, regenerated every 30 min ([export page](https://www.blocklist.de/en/export.html)). Never use it outbound: it contains 40 Cloudflare IPs, mostly Cloudflare-to-origin addresses (`162.158.x`) misreported by sites behind Cloudflare (measured) |
| 6 | IPsum | `https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt` | TSV `ip<TAB>count`, `#` header. About 139,000 IPv4 | `observe`: add to the fast-tier score according to the count | Counts how many of 30+ public lists name each IP ([repo](https://github.com/stamparm/ipsum)). A useful prior, but high counts are dominated by benign research scanners (section 2.3), so it must not drop on its own |
| 7 | SANS ISC research scanners | **Use a date window:** `https://isc.sans.edu/api/threatcategory/research/<today-30d>/<today>?json`. The bare `https://isc.sans.edu/api/threatcategory/research?json` only returns the last 7 days | JSON array `{ipv4, added, lastseen, type}`. 30-day window on 30 Nov: 19,027 records, 17,975 unique IPs. Bare URL on 30 Nov: **812** (it was 14,879 on 18 Nov) | Label `benign-scanner`: `observe`, and suppress escalation. Keep the union of the last good copies for 30 days, and alert if a fetch is less than half the previous size | Cuts the biggest source of noise in feeds 5 and 6, and keeps the gateway visible to Shadowserver, whose reports warn ISPs about exposed devices [judgement]. Most labels (Censys, Shadowserver, Expanse) were last refreshed on 13 Nov, so they fell out of the 7-day default around 20 Nov (section 0.1) |
| 8 | Tor bulk exit list | `https://check.torproject.org/torbulkexitlist` | Plain IPs. About 1,280. Regenerated within the hour | `observe` (`throttle` only for a port the user marks sensitive) | Tor is not malicious in itself. Useful context for forwarded services |
| 9 | Team Cymru fullbogons (v4 and v6) | `https://www.team-cymru.org/Services/Bogons/fullbogons-ipv4.txt`, `...fullbogons-ipv6.txt` | CIDR, `#` header, updated every few hours | Anti-spoofing `drop` on **WAN ingress source only**, with exceptions for the LAN prefixes and, on CGNAT lines, `100.64.0.0/10` | Includes RFC1918 (`10.0.0.0/8` etc.) and `100.64.0.0/10`. Applying it anywhere else breaks the home network (section 2.3) |

**Sensitivity inputs (not IP lists), polled by the slow tier:** CISA KEV JSON (`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`), the GreyNoise blog RSS (`https://www.greynoise.io/blog/rss.xml`), watchTowr Labs RSS (`https://labs.watchtowr.com/rss/`) and the ISC port history API. Section 3 says what each one changes.

**Candidate, not yet default (section 7.1):** the CSIRT Italia AI-attack infrastructure MISP feeds (ARTEX, CyberStrike, PentAGI, DeepSeek Harness, Redamon, CAIRN, HexStrike). Run them as a label (`infra.ai-framework`) with a 7-day TTL for one review cycle before they touch any verdict.

**Deliberately left out of the default set:** FireHOL level1 (bogons inside; better to take its parts directly), DShield `block.txt` (non-commercial licence; more than half research scanners), ThreatFox and URLhaus (now need an account key, limit commercial use and ban AI training), SSLBL (deprecated), Binary Defense (non-commercial only), AbuseIPDB and GreyNoise APIs (account needed and the free limits are too small for a feed). Reasons are in section 2.

### 0.1 Re-verification, 30 Nov 2026 (00:15 to 01:30 UTC)

Every default URL returned HTTP 200 and the same format as on 18 Nov. Overlap figures use the 30-day ISC research list (17,975 IPs). Full table in [alpha-log-2026-11-30.md](alpha-log-2026-11-30.md).

| # | Feed | 18 Nov | 30 Nov | What changed | Action change |
|---|---|---|---|---|---|
| 1 | DROP v4 | 1,739 CIDRs | 1,727 CIDRs, 15,137,792 addresses; generated 28 Nov 12:26 UTC | Still 0 Cloudflare, Google or AWS. Research-scanner overlap now **3 blocks**, not 1: `104.152.52.0/24` (internettl), `151.243.11.0/24` (ISC "flowiq", SBL701301) and `176.65.148.0/22` (1 Censys IP) | None. **[judgement]** Spamhaus and ISC disagree on two more blocks; treat a research label inside DROP as "drop, but do not escalate" |
| 2 | DROPv6 | 90 | 90, file dated 20 Nov | No change | None |
| 3 | Feodo | 1 | 1, unchanged since 30 Jun | Only entry is an AWS address | **Demoted to `observe`** |
| 4 | ET compromised-ips | 581 | 577 | 1 research scanner, 1 Tor exit; Google 134, AWS 18 (was 153 and 4) | None (inbound only) |
| 5 | blocklist.de | 25,695 (248 v6) | 21,972 (428 v6) | Cloudflare 20 (was 40); research 1.7% | None (inbound only) |
| 6 | IPsum | about 139,000 | 144,993 | Research share at count 3+: 22.9%; 5+: 34.4%; 7+: 36.8% | None (`observe`) |
| 7 | ISC research | 14,879 | 812 with the old URL, 17,975 with a 30-day window | Labels stale since 13 Nov | **URL changed**, size alarm added |
| 8 | Tor exits | about 1,280 | 1,258 | Fresh (Last-Modified 29 Nov 23:47) | None |
| 9 | Fullbogons | n/a | v4 2,998 lines, v6 158,901 lines; updated 29 Nov 20:55 | Still contains `10.0.0.0/8`, `100.64.0.0/10`, `192.168.0.0/16` | None (WAN ingress only) |

Also checked: FireHOL level1 still contains RFC1918 and CGNAT space (4,600 entries); DShield `block.txt` now has known research scanners in 14 of its top 20 /24s (11 on 18 Nov). Both stay out of the default set. CISA KEV JSON: catalogue `2026.11.27`, 1,808 entries.

**Lesson for section 5 [judgement]:** the staleness rule caught Feodo, but nothing in section 5 would have caught a list that kept updating while quietly shrinking. Add a size check: a fetch below half the previous size keeps the last good copy and raises a warning.

---

## 1. How to read the ratings

The scale matches the house standard, applied to threats:

- **A (alpha):** has been early and right more than once, with public, dated evidence. For a blocklist: precise (few false positives that can be measured) and fresh. Act on changes.
- **B (good data, mixed calls):** the data is useful but the source's own calls are mixed, or it is right but rarely first. Use the data and discount the headline.
- **C (consensus / lagging):** confirms what others found days or weeks later. Use it as the **truth set** for scoring others, not as a trigger.
- **D (noise):** volume without precision, or no checkable record.

A source can hold two ratings, for example A as a dataset and C as a speed signal.

---

## 2. Machine-consumable IP and CIDR blocklists

### 2.1 Measured snapshots

**30 Nov 2026, 00:15 to 00:40 UTC.** Same method as below, but the research-scanner set is the ISC 30-day window (17,975 IPs), because the old URL had shrunk to 812 (section 0.1).

| List | Entries | Known research scanners | Tor exits | Cloudflare / Google / AWS IPs |
|---|---|---|---|---|
| Spamhaus DROP v4 | 1,727 CIDRs (15.1M addresses) | 220, in 3 blocks (`104.152.52.0/24`, `151.243.11.0/24`, `176.65.148.0/22`) | 0 | 0 / 0 / 0 |
| Spamhaus DROPv6 | 90 CIDRs | 0 | 0 | 0 / 0 / 0 |
| Feodo recommended | 1 | 0 | 0 | 0 / 0 / 1 |
| ET compromised-ips | 577 | 1 | 1 | 0 / 134 / 18 |
| blocklist.de all | 21,972 | 363 (1.7%) | 4 | 20 / 277 / 79 |
| CINS Army | 15,000 | 1,333 (8.9%) | 0 | 0 / 423 / 388 |
| IPsum, count 3 or more | 17,418 | 3,981 (22.9%) | 125 | 0 / 868 / 491 |
| IPsum, count 5 or more | 2,495 | 858 (34.4%) | 1 | 0 / 121 / 19 |
| IPsum, count 7 or more | 117 | 43 (36.8%) | 0 | 0 / 14 / 2 |
| DShield `block.txt` | 20 /24s | 14 of 20 contain known research scanners | n/a | n/a |
| CSIRT Italia ARTEX feed (candidate) | 3,455 IPs | 0 | 0 | 0 / 20 / 24 |
| CSIRT Italia open-proxy feed (not for use) | 12,382 IPs | 0 | 1 | **250** / 80 / 623 |

**18 Nov 2026, 10:30 to 10:50 UTC.**

I downloaded each list and compared it with three things: the SANS ISC research-scanner list (feed 7, 14,879 IPs), the Tor bulk exit list, and the published ranges of Cloudflare (`https://www.cloudflare.com/ips-v4`), Google (`https://www.gstatic.com/ipranges/goog.json`) and AWS (`https://ip-ranges.amazonaws.com/ip-ranges.json`). Overlap with a research scanner or a big cloud does not make an entry wrong. It shows how much of the list is noise, or shared infrastructure that cannot be blocked outbound.

| List | Entries | Known research scanners | Tor exits | Cloudflare / Google / AWS IPs |
|---|---|---|---|---|
| Spamhaus DROP v4 | 1,739 CIDRs (15.1M addresses) | 141, all in one /24 (`104.152.52.0/24`, SBL683405), which ISC labels "internettl". Spamhaus and ISC disagree on this block | 0 | 0 / 0 / 0 |
| FireHOL level1 | 4,630 CIDRs (611M addresses, mostly bogons) | 0 single IPs | 0 | n/a (CIDR list) |
| ET compromised-ips | 581 | 1 | 2 | 0 / 153 / 4 |
| blocklist.de all | 25,695 | 302 (1.2%) | 28 | 40 / 621 / 52 |
| FireHOL level2 | 15,879 entries | 152 | 28 | 29 / 761 / 48 |
| CINS Army | 15,000 (capped) | 1,028 (6.9%) | 0 | 0 / 746 / 134 |
| Binary Defense banlist | 1,775 | 316 (17.8%) | 0 | 0 / 231 / 23 |
| IPsum, count 3 or more | 18,339 | 2,401 (13%) | 325 | 0 / 1,102 / 192 |
| IPsum, count 5 or more | 3,629 | 652 (18%) | 11 | 0 / 219 / 4 |
| IPsum, count 7 or more | 290 | 122 (42%) | 0 | n/a |
| DShield `block.txt` | 20 /24s | 11 of the 20 /24s contain known research scanners (Censys, Shadowserver on Hurricane Electric, Bitsight, Driftnet, Google Cloud) | n/a | n/a |

### 2.2 Per-feed detail

| Feed | Exact URL (verified) | Format | Update cadence | Licence / terms, commercial use? | False-positive profile | Private or bogon ranges? | Action | Rating |
|---|---|---|---|---|---|---|---|---|
| **Spamhaus DROP v4/v6** | `https://www.spamhaus.org/drop/drop_v4.json`, `https://www.spamhaus.org/drop/drop_v6.json`. Legacy text: `https://www.spamhaus.org/drop/drop.txt`, `https://www.spamhaus.org/drop/dropv6.txt` (`CIDR ; SBLnnn` lines, `;` comments) | JSON Lines plus a metadata line | Listings re-evaluated daily. "Please DO NOT auto-fetch the DROP list more than once per hour" ([DROP page](https://www.spamhaus.org/blocklists/do-not-route-or-peer/)). Spamhaus recommends the JSON files for new users (same page) | Free of charge under the [DROP terms](https://www.spamhaus.org/drop/terms/). The FAQ calls it "free for any use". **Restriction:** you may not use the Spamhaus name in marketing or commercial materials (terms 3.2) | Very low. Only RIR-allocated blocks, never "legitimate network" space (terms 1.1). Stale copies are the main risk: blocks get reassigned (terms 4.2), hence a TTL | No | `drop` | **A** |
| **Spamhaus EDROP** | `https://www.spamhaus.org/drop/edrop.txt` | Now a stub saying "This list has been merged into drop.txt" | Merged on 10 Apr 2024 ([Spamhaus](https://www.spamhaus.org/resource-hub/network-security/spamhaus-drop-and-edrop-to-become-a-single-list/)) | n/a | n/a | n/a | Do not fetch | n/a |
| **Spamhaus ASN-DROP** | `https://www.spamhaus.org/drop/asndrop.json` | JSON Lines `{asn, rir, domain, cc, asname}`, about 450 ASNs | Daily | As DROP | Low, but ASN mapping needs an IP-to-ASN table, and some listed ASNs are hijacked rather than owned | n/a | `drop` inbound once the gateway has an ASN table (AFP `context.asn` already exists). v0.2 | **A-** |
| **abuse.ch Feodo Tracker (recommended)** | `https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt` (also `ipblocklist.txt`, 5 IPs, the last 30 days) | Plain IPs, `#` header and footer | Generated every 5 minutes; fetch every 5 to 15 ([Feodo](https://feodotracker.abuse.ch/blocklist/)) | CC0, commercial and non-commercial ([abuse.ch terms 3.4](https://abuse.ch/terms-of-use/)) | Very low (needs a live C2 response). **But nearly empty**: abuse.ch says the datasets are empty because of the Emotet (2021) and Operation Endgame (2024) takedowns ([FAQ](https://feodotracker.abuse.ch/faq/)). 30 Nov: unchanged since 30 Jun; the one entry is an AWS address | No | `observe` until the file changes (was `drop`) | **A** precision, **D** coverage, **D** freshness (30 Nov) |
| **abuse.ch SSLBL IP list** | `https://sslbl.abuse.ch/blacklist/sslipblacklist.txt` | File body says "This list has been deprecated on 2025-01-03" | None | CC0 | n/a | n/a | Do not use | n/a |
| **abuse.ch ThreatFox / URLhaus** | Anonymous URLs such as `https://threatfox.abuse.ch/export/csv/ip-port/recent/` and `https://urlhaus.abuse.ch/downloads/text_online/` now return **HTTP 410**. Keyed form: `https://threatfox-api.abuse.ch/v2/files/exports/<AUTH-KEY>/full.csv.zip` ([export page](https://threatfox.abuse.ch/export/)) | CSV, JSON, hosts file, RPZ | 5 minutes. IOCs expire after 6 months (since 1 May 2025) | Free auth key, **not-for-profit use only**; commercial users need a paid Spamhaus subscription (terms 3.1, 4.1). Also: data "may not be used to customise, train, or otherwise improve any artificial intelligence model" without Spamhaus's written consent (terms 7.3) | Medium (cloud IPs change hands, which is why they expire IOCs) | No | Optional, user-supplied key, `observe` only. Never feed it into slow-tier learning or the compiled-rule history | **B** |
| **FireHOL level1** | `https://iplists.firehol.org/files/firehol_level1.netset` (fresher; source date 18 Nov 05:29) or `https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset` (a day behind when checked) | CIDR, `#` header | Checked every minute; changes when its sources change | FireHOL says each source keeps its own licence ([README](https://github.com/firehol/blocklist-ipsets)). It includes DShield, which is non-commercial | Low for the DROP part. **Confirmed: it contains fullbogons**, including `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16` and `224.0.0.0/3` (header: "includes: dshield feodo fullbogons spamhaus_drop") | **Yes** | Do not use as a block list on a home gateway. Take DROP, Feodo and fullbogons separately | **B** |
| **FireHOL level2** | `https://iplists.firehol.org/files/firehol_level2.netset` | CIDR, `#` header | Minutes | Mixed (blocklist.de, dshield_1d, greensnow) | As blocklist.de; 29 Cloudflare IPs | No | `throttle` inbound if used; redundant with blocklist.de | **B-** |
| **DShield / SANS ISC `block.txt`** | `https://feeds.dshield.org/block.txt` (same file at `https://isc.sans.edu/block.txt`) | TSV: start, end, prefix, attack count, network name, country, abuse email. `#` header | Several times a day; covers the top 20 /24s over the last three days | **CC BY-NC-SA 2.5** (file header). Not usable in the commercial edition without permission | High as a block list: 11 of the 20 /24s on 18 Nov held known research scanners. It ranks volume, not intent | No | `observe` | **C** as a block list (the underlying DShield data is **B**, section 3) |
| **CINS Army** | `https://cinsscore.com/list/ci-badguys.txt` | Plain IPv4, no comments. Capped at 15,000 since 25 Sep 2017 ([CINS](https://cinsscore.com/)) | Several times a day | "Parse and use in any way you see fit" (same page) | 6.9% research scanners; large Google Cloud share | No | `observe` | **B-** |
| **ET compromised-ips** | `https://rules.emergingthreats.net/blockrules/compromised-ips.txt` | Plain IPv4 | Daily (directory listing shows all files rebuilt together) | Proofpoint ET Open. No licence text in the file [judgement: fine to fetch at runtime; check before redistributing] | Low noise (1 scanner in 581) | No | `throttle` inbound | **B+** |
| **ET emerging-Block-IPs** | `https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt` | Mixed IPs and CIDRs with section comments. BSD-style header | Daily | BSD-style | A composite of Feodo, DShield top attackers and Spamhaus DROP (its own header and sections) | No | Skip: redundant with feeds 1 and 3 | **C** |
| **blocklist.de** | `https://lists.blocklist.de/lists/all.txt`; per-service lists such as `ssh.txt` and `mail.txt` on the [export page](https://www.blocklist.de/en/export.html) | Plain IPs, v4 and v6 | Every 30 minutes; 48-hour window | "Free and voluntary service"; files are "as they are, to be used at your own risk". No explicit commercial clause [judgement: ask before using it in the enterprise edition] | Moderate. Includes Cloudflare egress IPs, which come from mis-attributed reports | No | `throttle` inbound only | **B** |
| **Tor bulk exit list** | `https://check.torproject.org/torbulkexitlist` (alternative: `https://www.dan.me.uk/torlist/?exit`, rate-limited) | Plain IPs | Regenerated within the hour (Last-Modified 2 minutes old when checked) | Public | Not a threat list. Exits carry legitimate users | No | `observe` | **B** as context |
| **IPsum** | `https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt`; pre-cut levels at `.../levels/3.txt` etc. | TSV `ip<TAB>count` | Daily (last commit 18 Nov 02:04 UTC) | Unlicense for the repo; the underlying lists keep their own terms [judgement] | Counter-intuitive: the higher the count, the larger the share of research scanners (42% at 7 or more), because scanners touch every sensor | No | `observe` (score) | **B** |
| **Binary Defense banlist** | `https://www.binarydefense.com/banlist.txt` | Plain IPs with `#` sections; embeds Feodo and Spamhaus DROP | Rev number changes daily | "May not be used for commercial resale or in products that are charging fees" (file header) | 17.8% research scanners | No | Skip | **C** |
| **GreyNoise Community API** | `https://api.greynoise.io/v3/community/<ip>` | JSON `{noise, riot, classification, name, last_seen}` | Live | 10 lookups a day unauthenticated; 50 a week with a free account, and **free accounts need a business email** ([docs](https://docs.greynoise.io/docs/using-the-greynoise-community-api)). The free plan includes 1 blocklist ([pricing](https://www.greynoise.io/pricing)) | Good labels (benign, malicious, RIOT for known-good services) | n/a | Slow-tier enrichment for a handful of IPs a day; not a feed | **A** data, **D** as a free feed |
| **AbuseIPDB blacklist** | `https://api.abuseipdb.com/api/v2/blacklist` (header `Key:`, `Accept: text/plain` for plain IPs) | JSON or plain | Free tier: 5 downloads a day, up to 10,000 IPs, fixed confidence of 100 ([pricing](https://www.abuseipdb.com/pricing), [docs](https://docs.abuseipdb.com/)) | Account and terms of use; custom confidence is a paid feature | Crowd-reported. AbuseIPDB itself recommends a 75 to 100 confidence for blocking and warns lists must be refreshed or flushed (docs) | No | Optional `throttle` inbound with a user key | **B** |
| **CrowdSec community blocklist** | Only via the CrowdSec Security Engine ([docs](https://docs.crowdsec.net/docs/next/central_api/community_blocklist/)) | Engine-managed | Continuous | Free tiers: "Lite" unless you contribute signals; contributors get about 15,000 IPs tailored to their scenarios | Consensus-filtered | No | Candidate integration for v0.2 (it has a signal-sharing model similar to AFP) | **B** (not measured here) |
| **Threatview.io high-confidence IP feed** | `https://threatview.io/Downloads/IP-High-Confidence-Feed.txt` | Plain IPs | Daily | No clear terms on the file | Contains 5 non-global addresses (starting with `0.0.0.2`) and 2 unparseable lines (measured). A quality warning | Some | Skip | **D** |

### 2.3 Findings that change the design

1. **The best-known malware C2 lists are close to empty.** Feodo Tracker holds 1 IP and SSLBL was retired on 3 Jan 2025. Law-enforcement takedowns removed those families ([Feodo FAQ](https://feodotracker.abuse.ch/faq/)). Outbound C2 blocking for a home network now depends on keyed or paid data (ThreatFox, Spamhaus BCL) or on local behaviour detection. **[judgement]** For v0.1 the outbound value comes from DROP plus the behaviour heuristics in section 4.
2. **abuse.ch terms changed in a way that matters for an AI project.** Apart from Feodo, SSLBL and YARAify (CC0), the platforms are not-for-profit only, and their data may not be used to "train, or otherwise improve any artificial intelligence model" ([terms 7.3](https://abuse.ch/terms-of-use/)). **[judgement]** The slow tier compiles rules from incidents, which arguably counts as "improving a model". Keep ThreatFox and URLhaus out of the default set, and tag any verdict they cause so it is excluded from learning and replay training sets.
3. **FireHOL level1 contains RFC1918 and CGNAT space.** Confirmed in the live file: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` and `100.64.0.0/10` are all present. On a home gateway this would drop the LAN, and on CGNAT lines (common on mobile, fixed-wireless and some fibre ISPs) the ISP's own gateway. Bogon filtering must be a separate WAN-ingress anti-spoof rule with local exceptions, never part of reputation scoring.
4. **High "badness" counts are mostly internet scanners.** 42% of IPs on 7 or more lists in IPsum, and 11 of DShield's top 20 /24s, belong to known research scanners. **[judgement]** Blocking them does little harm to a home user, but they consume the action budget, inflate "attacks blocked" counts, and can hide the gateway from Shadowserver, whose free reports tell ISPs and CERTs about vulnerable devices. Label them `benign-scanner` using feed 7 (and GreyNoise RIOT/benign where an account is available).
5. **IP reputation decays fast for residential sources.** GreyNoise analysed 4 billion sessions over 90 days: 39% of unique IPs attacking edge devices are residential, each residential IP averages fewer than 3 sessions and the median is 1, and 78% are seen at most twice before rotating ([GreyNoise, 2 Apr 2026](https://www.greynoise.io/blog/invisible-army-why-ip-reputation-fails-against-rotation-economy)). Residential entries therefore need short TTLs (hours, not weeks), and behaviour matters more than the address.
6. **Behind NAT, inbound lists only matter for forwarded ports and IPv6.** **[judgement]** A home router already drops unsolicited IPv4. Inbound reputation is worth applying to (a) port forwards, (b) IPv6 hosts reachable from outside and (c) UPnP-opened ports, which the gateway should watch. Outbound and LAN-to-LAN behaviour is where home compromise shows (section 4).
7. **Attack lists must be inbound only.** blocklist.de and FireHOL level2 contain Cloudflare IPs. Applied outbound they would break many websites. Only DROP and Feodo are safe both ways.

---

## 3. Early-warning venues: who saw it first

### 3.1 Dated scorecard of recent waves

"Lead" is days from the first public, specific signal to the CISA KEV listing (dates from the [CISA KEV JSON](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json), checked 18 Nov 2026).

| Wave | First public signal | Vendor / CISA KEV | Lead | Who was right |
|---|---|---|---|---|
| Cisco ASA zero-days (CVE-2025-20333, CVE-2025-20362) | GreyNoise, **4 Sep 2025**: 25,000 IPs scanning ASA, "new vulnerability potentially incoming" ([GreyNoise](https://www.greynoise.io/blog/scanning-surge-cisco-asa-devices)) | Cisco disclosure and KEV **25 Sep 2025**; CISA Emergency Directive 25-03 (same page) | **21 days** | GreyNoise. A non-specific call (no CVE named) that a specific product was being prepared for |
| Fortinet FortiWeb path traversal (CVE-2025-64446) | Defused honeypot captured a working exploit and posted it on **6 Oct 2025** ([Rapid7](https://www.rapid7.com/blog/post/etr-critical-vulnerability-in-fortinet-fortiweb-exploited-in-the-wild/)); PwnDefend flagged a "suspected Fortinet zero-day" on 13 Nov ([Arctic Wolf](https://arcticwolf.com/resources/blog/cve-2025-64446/)); watchTowr reproduced it ([watchTowr](https://labs.watchtowr.com/when-the-impersonation-function-gets-used-to-impersonate-users-fortinet-fortiweb-auth-bypass/)) | Advisory and KEV **14 Nov 2025** (silently patched before that) | **39 days** | Defused (honeypot), then watchTowr for confirmation |
| Fortra GoAnywhere MFT (CVE-2025-10035) | Fortra's advisory of 18 Sep 2025 implied the bug was found in an internal check on 11 Sep. watchTowr then published "credible evidence of in-the-wild exploitation ... dating back to September 10, 2025", eight days before the advisory ([watchTowr part 2](https://labs.watchtowr.com/it-is-bad-exploitation-of-fortra-goanywhere-mft-cve-2025-10035-part-2/); [Help Net](https://www.helpnetsecurity.com/2025/09/26/fortra-goanywhere-zero-day-cve-2025-10035/)) | KEV **29 Sep 2025** | A few days ahead of KEV, and it corrected the vendor's account | watchTowr |
| CitrixBleed 2 (CVE-2025-5777) | Kevin Beaumont named it and warned it had been exploited as a zero-day for about a month while Citrix said there was no evidence ([Dark Reading](https://www.darkreading.com/vulnerabilities-threats/citrixbleed-2-cisco-zero-day-bugs); naming per [Tenable](https://www.tenable.com/blog/cve-2025-5777-cve-2025-6543-frequently-asked-questions-about-citrixbleed-2)). Amazon's MadPot honeypots later confirmed pre-disclosure exploitation ([AWS](https://aws.amazon.com/blogs/security/amazon-discovers-apt-exploiting-cisco-and-citrix-zero-days/)) | KEV **10 Jul 2025** | Days to weeks (I could not fetch Beaumont's own dated post; Medium blocks automated reads) | Beaumont, against the vendor |
| Oracle Identity Manager (CVE-2025-61757) | SANS ISC (Ullrich), **20 Nov 2025**, found matching requests in honeypot logs from 30 Aug to 9 Sep ([ISC diary 32506](https://isc.sans.edu/diary/32506)) | KEV **21 Nov 2025** | **A false early signal.** The diary's own update says those early scans came from Searchlight Cyber's research (via [SecurityWeek](https://www.securityweek.com/critical-oracle-identity-manager-flaw-possibly-exploited-as-zero-day/)) | Lesson: matching old logs to a new PoC finds researchers as well as attackers. Score retrospective claims as "unconfirmed" until the source IPs are attributed |
| D-Link DIR-823X Mirai campaign (CVE-2025-29635) | Akamai SIRT honeypots, **March 2026**; first exploitation a year after disclosure ([Akamai](https://www.akamai.com/blog/security-research/cve-2025-29635-mirai-campaign-targets-d-link-devices)) | KEV **24 Apr 2026** | About 4 to 7 weeks | Akamai SIRT |
| Aisuru IoT botnet | XLab profiled it first in **Aug 2024** ([XLab](https://blog.xlab.qianxin.com/large-scale-botnet-airashi-en/)); on 15 Sep 2025 it reported the Totolink firmware-update-server compromise ([XLab](https://blog.xlab.qianxin.com/super-large-scale-botnet-aisuru-en/)); Krebs credits XLab as first ([Krebs, Oct 2025](https://krebsonsecurity.com/2025/10/ddos-botnet-aisuru-blankets-us-isps-in-record-ddos/)) | US DoJ disrupted Aisuru, Kimwolf, JackSkid and Mossad C2 on **19 Mar 2026** ([DoJ](https://www.justice.gov/usao-ak/pr/authorities-disrupt-worlds-largest-iot-ddos-botnets-responsible-record-breaking-attacks)) | About 19 months before the takedown | XLab |
| Kimwolf (Aisuru's Android variant spreading **through residential proxies into home LANs**) | Synthient confirmed on **1 Dec 2025** that operators used IPIDEA exit nodes to reach devices behind home firewalls ([Wikipedia summary with sources](https://en.wikipedia.org/wiki/Ipidea); [Synthient](https://synthient.com/blog/a-broken-system-fueling-botnets)) | Krebs, 2 Jan 2026 ([Krebs](https://krebsonsecurity.com/2026/01/the-kimwolf-botnet-is-stalking-your-local-network/)); Google disrupted IPIDEA ([Google](https://cloud.google.com/blog/topics/threat-intelligence/disrupting-largest-residential-proxy-network)); DoJ 19 Mar 2026; arrest 21 May 2026 ([DoJ](https://www.justice.gov/usao-ak/pr/canadian-man-arrested-international-authorities-charged-administrating-kimwolf-ddos)) | About 1 month before mainstream coverage | Synthient |
| React2Shell (CVE-2025-55182) | Beaumont argued the industry was overreacting: "a niche situation to actually be exploitable" ([DoublePulsar](https://doublepulsar.com/cybersecurity-industry-overreacts-to-react-vulnerability-starts-panic-burns-own-house-down-again-e85c10ad1607); quote from [his LinkedIn post](https://www.linkedin.com/posts/kevin-beaumont-security_cybersecurity-industry-overreacts-to-react-activity-7402669167750877184-UyK1)) | KEV **5 Dec 2025**, with ransomware use marked "Known" | n/a | A **mixed call** for Beaumont: right that many reports were alarmist [judgement], but it was widely exploited and used by ransomware groups |

Base rates that set how fast the daemon must react: VulnCheck found 28.96% of 2025 KEVs were exploited on or before the day the CVE was published, and 23.43% in the first half of 2026 ([VulnCheck 2026](https://www.vulncheck.com/blog/state-of-exploitation-2026), [1H 2026](https://www.vulncheck.com/blog/state-of-exploitation-1h-2026)). **[judgement]** A CVE-triggered response alone is too late for about a quarter of cases. Behaviour-based and scan-spike signals (GreyNoise, ISC port history) are the only things that can move first.

### 3.2 Source table

| # | Source | Early on | Track-record evidence | Rating | How a daemon watches it | What it feeds into the firewall |
|---|---|---|---|---|---|---|
| 1 | **GreyNoise research** (blog and Labs) | Scanning and brute-force spikes against edge products before a CVE exists; residential-proxy behaviour | Across 216 spikes since Sep 2024, 80% were followed by a new CVE for the same technology within six weeks and 50% within three ([GreyNoise, 31 Jul 2025](https://www.greynoise.io/blog/greynoise-uncovers-early-warning-signals-emerging-vulnerabilities)). The Cisco ASA call (above) came true 21 days later. Caveat: the 80% figure is self-published by a vendor, and only covers enterprise edge products. **30 Nov:** first-hand exploitation ahead of KEV twice in November (SSHole 2 days, 4EverAble2Shell 3 days), N-able CVEs exploited on its sensors from 11 Nov and still not in KEV on 27 Nov, and a "low risk" call on Java4Shell holding so far (section 6). Leads are short, so the A threshold (median 7 days) is not met | **A-** (kept) | RSS `https://www.greynoise.io/blog/rss.xml` (verified). Parse titles for vendor and product names. The vendor-spike event feed is paid | "Spike on product X" → raise sensitivity for X's ports and URL paths (for a home user: VPN, NAS, router admin ports) for 6 weeks, and send the spike's source IPs (if published) to `observe` |
| 2 | **Shadowserver Foundation** | Exploitation seen in its honeypots; exposure counts per country; free daily reports for network owners | Its honeypot-observed exploitation catalogue holds 1,495 CVEs, 117 of them in no other catalogue ([CIRCL mirror](https://vulnerability.circl.lu/known-exploited-vulnerabilities-catalog/?catalog_uuid=c8fb6bf1-f81f-4cb8-95b1-eadbb3b54ee8)). Its Citrix CVE-2023-3519 campaign analysis ([Shadowserver](https://www.shadowserver.org/news/technical-summary-of-observed-citrix-cve-2023-3519-incidents/)) is one of the standard references. CIRCL's scorecard grades its catalogue **C (71.24)**, almost the same as CISA (73.69), on metadata quality as well as speed ([scorecard](https://vulnerability.circl.lu/kev-catalogs/scorecard)). **30 Nov:** over the last 180 days it was first to list on only **2%** of CVEs it shares with another catalogue, though usually within about a day of the first ([CIRCL comparison, 23 Nov](http://www.vulnerability-lookup.org/2026/11/23/kev-catalogs-compared/); scorecard of 29 Nov) | **A** as a dataset, **C** on speed (demoted from B, 30 Nov). A well-known source with a poor recent speed record: use it as a second witness, not a trigger | Public [dashboard](https://dashboard.shadowserver.org/statistics/honeypot/vulnerability/monitoring/) (page-watch). The CIRCL vulnerability-lookup API (`https://vulnerability.circl.lu/api/`) exposes the catalogue with first-seen dates | New CVE first seen in honeypots that affects a device class on the LAN → alert and raise sensitivity for that device's ports |
| 3 | **watchTowr Labs** | Edge appliance exploitation and vendor under-disclosure; reproduces exploits fast | GoAnywhere (evidence of exploitation from 10 Sep, eight days before the vendor advisory), FortiWeb confirmation (above) | **A-** | RSS `https://labs.watchtowr.com/rss/` (verified) | Product named in a post → raise sensitivity; add published IOCs to `observe` |
| 4 | **Kevin Beaumont (DoublePulsar)** | Mass exploitation of edge and enterprise products, often before the vendor admits it | Hits: CitrixBleed 2 (above); named and tracked ProxyNotShell ([DoublePulsar](https://doublepulsar.com/proxynotshell-the-story-of-the-claimed-zero-day-in-microsoft-exchange-5c63d963a9e9)). Mixed: React2Shell (above) | **B+** | RSS `https://doublepulsar.com/feed` (verified, works even though the HTML pages block bots) | Slow-tier context. Raise sensitivity only when a post names active exploitation |
| 5 | **Defused** (deception honeypots) | Capturing working exploits for edge products | FortiWeb: 39 days before KEV (above). One strong public example found | **B+** (needs more examples to reach A) | Posts on X ([example](https://x.com/defusedcyber/status/1975242250373517373)); no feed verified. Cheapest route: watch for "Defused" in GreyNoise, Rapid7 and watchTowr RSS | As watchTowr |
| 6 | **SANS ISC / DShield** (Johannes Ullrich and handlers) | Port-level scanning trends; first exploit attempts against honeypots; daily diary | Volume data is excellent and free. Calls are mixed: the Oracle OIM "early exploitation" turned out to be researchers' own scans (above) | **B** (data **A**; feed handling needs care, section 0.1). 30 Nov: diary 33550 gave a usable scanner fingerprint (section 6) | RSS `https://isc.sans.edu/rssfeed_full.xml`. JSON APIs (verified): `https://isc.sans.edu/api/porthistory/<port>/<from>/<to>?json` (daily records, targets and sources per port), `https://isc.sans.edu/api/topports/records/10?json`, research scanners (feed 7). Note: `https://isc.sans.edu/api/intelfeed?json` mixes benign entries (it lists `1.1.1.1` as "mastodon"), so never block from it | **Port spike rule:** if `sources` for a port rises above, for example, 3 times its 28-day median, raise sensitivity on that port for 7 days (throttle new inbound flows, escalate first contacts) |
| 7 | **VulnCheck KEV** | Exploited-in-the-wild status before CISA | Across 376 shared CVEs in 2024 to 2025: mean lead over CISA 28.13 days, **median 3 days**, ahead in 67.6% of cases ([VulnCheck, 11 Feb 2026](https://www.vulncheck.com/blog/economic-value-lead-time)). Self-published; it has a "lower publication threshold" (same post), so expect more false positives | **A-** on speed | API `https://api.vulncheck.com/v3/index/vulncheck-kev` needs a free community token (returns 401 without one) ([docs](https://docs.vulncheck.com/community/vulncheck-kev/introduction)) | New KEV entry affecting a product seen on the LAN (from local fingerprinting) → alert and tighten that device's rules |
| 8 | **CISA KEV** | Authoritative "exploited" status | Designed for compliance, not speed (VulnCheck's comparison above). Grade C on CIRCL's scorecard. **30 Nov:** among the six catalogues CIRCL compares (VulnCheck is not one), CISA was first or same day on 56% of shared CVEs in the last 180 days, the joint best with ENISA ([CIRCL, 23 Nov](http://www.vulnerability-lookup.org/2026/11/23/kev-catalogs-compared/)). It still trails first-hand sensors such as GreyNoise by days (section 6) | **C** (truth set; kept) | JSON `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` (verified; the CSV URL returns 403 to scripts) | Ground truth for the registry (section 5); late confirmation |
| 9 | **CIRCL vulnerability-lookup** | Aggregates the KEV catalogues (CISA, ENISA, Shadowserver, CIRCL and others) with first-seen dates, and scores them on speed and quality | A measuring tool rather than a caller. It already computes "first to list" and "lag" per catalogue ([scorecard](https://vulnerability.circl.lu/kev-catalogs/scorecard)) | **B** (instrument) | API `https://vulnerability.circl.lu/api/` | Automates half of the registry in section 5 |
| 10 | **Censys** | Exposure counts after disclosure; mapping attacker infrastructure | Says it reaches a newly exposed host within 2 to 11 hours and revisits every 8 to 14 hours ([Censys](https://censys.com/blog/same-vulnerability-different-numbers/)). Good at counting, rarely first on exploitation. **30 Nov:** counted 1,465 exposed ARTEX consoles on 4 Nov and published on 5 Nov, eight days before the FBI's "over 1,600"; its scan history shows the attacker server CrowdStrike named was exposing tools from 18 Aug ([Censys](https://censys.com/blog/artex-agentic-asbestos/)) | **B** on exploitation, **B+** on attacker infrastructure (promoted 30 Nov) | RSS `https://censys.com/feed/` (verified) | Context for explanations; not a trigger |
| 11 | **ProjectDiscovery nuclei-templates** | The moment a check becomes one command for anyone | **[judgement]** A template means scanning is about to become cheap and widespread, so it is a "weaponisation clock" rather than an early warning. Lead time not measured here; the registry should measure it | **B** (unproven) | Atom `https://github.com/projectdiscovery/nuclei-templates/releases.atom` (verified) | New template for a product on the LAN → raise sensitivity on its paths and ports for 14 days |
| 12 | **Public PoC trackers** (nomi-sec PoC-in-GitHub, trickest/cve) | When exploit code appears | Volume trackers with no curation. Fake PoCs that carry malware are common [judgement] | **C** | `https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/<year>/<CVE>.json` (verified) and the commits Atom feed | Same as 11, at lower confidence |
| 13 | **Mainstream security news** (BleepingComputer, The Record, Dark Reading) | Amplification | Usually reports the sources above after they publish | **C** | RSS, e.g. `https://www.bleepingcomputer.com/feed/` | Explanations only |

---

## 4. Home-network threat intelligence

What actually hits homes in 2025 to 2026, and who saw it first.

| # | Source | Early on | Evidence | Rating | How to watch | What it feeds |
|---|---|---|---|---|---|---|
| 1 | **QiAnXin XLab** | Large IoT DDoS botnets, router campaigns | First profiled Aisuru in Aug 2024, about 19 months before the DoJ takedown; reported the Totolink update-server compromise ([XLab](https://blog.xlab.qianxin.com/super-large-scale-botnet-aisuru-en/)); Krebs credits it as first ([Krebs](https://krebsonsecurity.com/2025/10/ddos-botnet-aisuru-blankets-us-isps-in-record-ddos/)). Also legacy-router campaigns such as AryStinger ([XLab](https://blog.xlab.qianxin.com/arystinger-botnet-hijacks-legacy-routers-for-global-attacks-en/)) | **A** | RSS `https://blog.xlab.qianxin.com/rss/` (verified) | Router or IoT brand named → raise sensitivity for that device; C2 IPs and domains → `drop` outbound with a 7-day TTL |
| 2 | **Synthient** (Ben Brundage) | Residential proxy networks and botnets reaching **into** home LANs | Kimwolf through IPIDEA exit nodes, confirmed on 1 Dec 2025, about 2 million IPs tracked by 30 Dec ([Wikipedia with sources](https://en.wikipedia.org/wiki/Ipidea)); a month before mainstream coverage | **A-** | Blog behind a bot challenge (`https://synthient.com/blog/`, HTTP 403 to scripts). Watch via Krebs RSS (`https://krebsonsecurity.com/feed/`, verified, tag "Synthient") | **LAN rule:** any LAN device that accepts ADB on TCP 5555 from another LAN host, or makes many short SOCKS-like outbound sessions, goes to `quarantine`/`throttle` and is escalated |
| 3 | **Akamai SIRT** | Mirai variants exploiting router, NVR and camera bugs, often zero-days | InfectedSlurs zero-days in routers and NVRs (Nov 2023) ([Akamai](https://www.akamai.com/blog/security-research/new-rce-botnet-spreads-mirai-via-zero-days); [BleepingComputer](https://www.bleepingcomputer.com/news/security/new-botnet-malware-exploits-two-zero-days-to-infect-nvrs-and-routers/)); GeoVision exploitation first seen in April 2025 ([Akamai](https://www.akamai.com/blog/security-research/active-exploitation-mirai-geovision-iot-botnet)); D-Link CVE-2025-29635 in March 2026, weeks before KEV (above) | **A-** | Akamai blocks scripted fetches (403). Page-watch `https://www.akamai.com/blog/security-research` with a browser user-agent, or pick it up from BleepingComputer RSS | Exploited path or port for a device class on the LAN → block inbound exposure (UPnP, port forwards) for that device |
| 4 | **GreyNoise (residential and IoT research)** | How residential and IoT traffic behaves | The "rotation economy" numbers in section 2.3; proxyjacking of edge devices ([GreyNoise, 15 Oct 2026](https://www.greynoise.io/blog/proxyjacking-edge-devices-residential-proxies)); seasonal spikes in compromised home routers ([GreyNoise](https://www.greynoise.io/blog/your-ip-address-might-be-someone-elses-problem)) | **A** as design input | RSS above | Short TTLs for residential sources; check the gateway's **own** public IP against GreyNoise once a day (a "noise: true" result means something on the LAN is scanning the internet) |
| 5 | **Palo Alto Unit 42** | Deep technical write-ups after the fact | Kimwolf v7: spreads via residential proxies to unauthenticated ADB on port 5555; detection hints include Tor or SOCKS5 traffic from TV boxes and connections to localhost port 23075 ([Unit 42](https://unit42.paloaltonetworks.com/kimwolf-v7-botnet-malware/)). Months after Synthient | **B** | RSS `https://unit42.paloaltonetworks.com/feed/` (verified) | Gives concrete signatures for the medium tier |
| 6 | **Lumen Black Lotus Labs** | Router malware at ISP scale | Pumpkin Eclipse: about 600,000 routers bricked on 25 to 27 Oct 2023, published in May 2024 and later corrected to name ActionTec as the main victim ([Lumen](https://www.lumen.com/blog/en-us/pumpkin-eclipse)). Strong analysis, but retrospective | **B** | Page-watch | Context |
| 7 | **Brian Krebs** | Attribution and operators; amplifies XLab and Synthient | Followed Aisuru and Kimwolf from 2025 through the 2026 takedowns ([Krebs, Mar 2026](https://krebsonsecurity.com/2026/03/feds-disrupt-iot-botnets-behind-huge-ddos-attacks/)) | **B+** | RSS (verified) | Slow-tier context |
| 8 | **Google Threat Intelligence, FBI and DoJ** | Takedowns and public advisories | IPIDEA disruption ([Google](https://cloud.google.com/blog/topics/threat-intelligence/disrupting-largest-residential-proxy-network)); FBI residential proxy advisory ([FBI](https://www.fbi.gov/investigate/cyber/alerts/2026/evading-residential-proxy-networks-protecting-your-devices-from-becoming-a-tool-for-criminals)) | **C** (late by design, authoritative) | Page-watch | Truth set for the registry |

**What this means for the gateway [judgement].** The 2025 to 2026 home threat is mostly **outbound and sideways**, not inbound. Cheap Android TV boxes ship with proxy SDKs, attackers reach them through residential proxy networks and turn them into DDoS and proxy nodes (Unit 42, Synthient, Google above). Static inbound IP lists hardly touch this. The v0.1 heuristics that matter most:

- Inventory LAN devices. Flag TV boxes and IoT that listen on ADB (5555) or Telnet (23).
- Alert on LAN-to-LAN connection attempts to 5555 or 23, and on IoT devices making many short sessions to many distinct public IPs (proxy-node behaviour).
- Alert on new outbound SOCKS5, Tor or high-port fan-out from IoT; `throttle` and escalate.
- Watch UPnP port-mapping requests and treat any new mapping as an escalation.
- Check the gateway's own public IP daily against GreyNoise and the ISC data: if it shows up as a scanner, something inside is compromised.

---

## 5. Registry method: tracking calls against outcomes

Keep one JSON Lines registry in the repo (proposed path `intel/registry.jsonl`) with two record types.

**Call** (an early signal):

```json
{"kind":"call","source":"greynoise-blog","id":"gn-2025-09-04-asa","ts":"2025-09-04","subject":{"vendor":"cisco","product":"asa"},"claim":"scan-spike","specificity":"product","url":"https://www.greynoise.io/blog/scanning-surge-cisco-asa-devices"}
```

**Outcome** (the truth, added later):

```json
{"kind":"outcome","call":"gn-2025-09-04-asa","ts":"2025-09-25","result":"confirmed","evidence":"CISA KEV CVE-2025-20333","lead_days":21}
```

How to score:

1. **Truth set.** An outcome is "confirmed" when the CVE or campaign appears in CISA KEV, the Shadowserver honeypot catalogue or a vendor advisory admitting exploitation. VulnCheck KEV counts as a second witness, not the only one. Use the CIRCL API to get first-seen dates for every catalogue at once.
2. **Windows.** Spike-type calls get 42 days (GreyNoise's own six-week window). Exploitation claims get 30 days. With no confirmation by then, the outcome is "miss". Retrospective claims stay "unconfirmed" until the source IPs are attributed (the Oracle OIM lesson).
3. **Per-source metrics,** computed monthly by a script: hit rate (confirmed / calls), median lead in days against the earliest of CISA and Shadowserver, and specificity (CVE-specific calls count double).
4. **Promote to A** after at least 3 confirmed calls in 12 months with a median lead of 7 days or more and a hit rate of 60% or more. **Demote by one grade** after 2 consecutive misses, or if the median lead goes to zero (the source has become an amplifier). Name the misses for popular sources in this file, as with React2Shell above.
5. **Blocklists get scored differently.** Weekly, for every list: entry count and churn; share of research scanners, Tor exits and big cloud or CDN ranges (as in section 2.1); entries that are non-global or unparseable; days since the last change (this is how Feodo's emptiness and SSLBL's retirement would have been caught automatically); and **local precision**, meaning the share of the list's verdicts the user later overrode with `allow`. Demote a list from `drop` to `throttle` if local overrides exceed 1% of its verdicts in a month. Demote to `observe` if it goes 30 days without a change while it claims a daily update.
6. **Review quarterly** and record promotions and demotions in this file with dates, so the default feed set in section 0 always follows the evidence.

**Sources to evaluate next [judgement]:** Spamhaus Botnet C2 (BCL, paid), CrowdSec CTI, Spur (residential proxy detection, paid), Defused (once a feed exists), and GreyNoise Block on its free plan (1 list). Add each as a call source for one quarter before it touches any verdict.

---

## Addendum, 20 Nov 2026: the ARTEX timeline as a test of who was early

Dates from the Microsoft post and BleepingComputer's report of the FBI advisory (links in [agentic-attackers.md](agentic-attackers.md)); the FBI PDF and the vendor posts they cite were not read directly.

| Date (2026) | Event |
|---|---|
| July | ARTEX published on GitHub |
| August | First use by attackers (per the FBI) |
| September | Storm-0940 campaigns begin (per Microsoft) |
| 8 Oct | Author removes the repository after abuse reports |
| 15 to 16 Oct | Huntress and ConnectWise report the supply-chain compromise |
| 21 Oct | Microsoft attributes it and describes ARTEX |
| 13 Nov | FBI FLASH advisory; MalwareMustDie publishes a detection pack |
| 20 Nov | Mainstream press |

**Reading [judgement]:** incident responders (Huntress) and vendor threat teams (Microsoft, CrowdStrike) led the government advisory by three to four weeks and the mainstream press by five. The tool was public for about three months before any of them. The earliest signal would have been the repository itself and the forums discussing it, which this registry does not yet watch. **Proposed addition:** a watch on new offensive-AI frameworks on code hosts (stars and forks growing fast on pentest-agent repositories), rated once it has a record.

## Addendum, 29 Nov 2026: who was early on the November breaches

See the "Who was early" table in [incidents-2026-11.md](incidents-2026-11.md). Additions to watch: Scott Helme at Report URI (third-party script compromises, same-day and with evidence), Wiz and Sentra research (cloud trust abuse, ten days ahead of victim notices), Dream Security (edge-device exploit chains), and the What Got Pwned daily ledger. [judgement] Vendor statements were consistently the last and least specific source; rate them C for speed.

---

## 6. Calls graded, 18 to 30 Nov 2026

Raw notes, with every link, in [alpha-log-2026-11-30.md](alpha-log-2026-11-30.md). Truth set: CISA KEV catalogue `2026.11.27`.

### 6.1 Calls and outcomes

| Source | Call (date) | Outcome | Lead | Verdict |
|---|---|---|---|---|
| GreyNoise | SSHole (CVE-2026-123158, OpenSSH on musl): first successful exploitation on its sensors 7 Nov ([event page](https://sshole.events.greynoise.io/)) | KEV 9 Nov | 2 days | Hit, first-hand |
| GreyNoise | N-able N-central: 15 intrusions on its sensors from 11 Nov, first one through the documented factory account plus CVE-2026-125882; "4EverAble2Shell" (CVE-2026-90436) succeeded 15 Nov ([event page](https://nable.events.greynoise.io/)) | CVE-2026-90436 in KEV 18 Nov; the N-able CVEs are not in KEV on 27 Nov | 3 days; N-able open at 16+ days | Hit, first-hand |
| GreyNoise | Java4Shell (CVE-2026-114938), 18 Nov: mass exploitation "difficult"; 7 IPs, 0 intrusions ([GreyNoise](https://www.greynoise.io/blog/global-event-java4shell-cve-2026-114938-live-activity-report)). VulnCheck said the same on 17 Nov | Not in KEV on 27 Nov | n/a | Holding; closes 30 Dec |
| GreyNoise | GT13 campaign on Check Point management servers, 23 Nov ([GreyNoise](https://www.greynoise.io/blog/check-point-security-management-servers-intrusion-campaign)) | Check Point: the CVE used was disclosed in July with exploitation noted ([BleepingComputer](https://www.bleepingcomputer.com/news/security/hackers-compromise-check-point-servers-in-22-organizations/)); in KEV since 22 Jul | Late on the CVE | Mixed: first on the campaign, not on the flaw |
| Censys | 1,465 exposed ARTEX consoles on 4 Nov, published 5 Nov ([Censys](https://censys.com/blog/artex-agentic-asbestos/)) | FBI FLASH 13 Nov: over 1,600 consoles | 8 days | Hit |
| Team Cymru | CyberStrikeAI behind the FortiGate campaign, and a forecast of "automated, AI-driven targeting of vulnerable edge devices", about 2 Mar ([BleepingComputer](https://www.bleepingcomputer.com/news/security/cyberstrikeai-tool-adopted-by-hackers-for-ai-powered-attacks/)) | CSIRT Italia (23 Nov), Swiss NCSC (24 Nov) and Unit 42 (24 Nov) all name CyberStrikeAI in real attacks | about 8.5 months | Hit, early |
| ReliaQuest | An intrusion run mostly by LLM agents, CAIRN panel on the attacking host, 7 Oct ([ReliaQuest](https://reliaquest.com/blog/threat-spotlight-how-ai-agents-turned-one-exposed-endpoint-into-a-server-takeover/)) | Unit 42 on CAIRN 12 Nov; CSIRT Italia CAIRN feed 18 Nov; Unit 42 cites ReliaQuest on 24 Nov | 36 days | Hit, early |
| Wiz Research | Honeypots on AI infrastructure: LiteLLM CVE-2026-59822 exploited, blind prompt injection with DNS callbacks, 27 Aug ([Wiz](https://www.wiz.io/blog/ai-infrastructure-honeypot)) | KEV 2 Sep; the class then recurs in KEV: GPUStack 9 Nov, LiteLLM CVE-2026-40217 18 Nov, MONAI Label 23 Nov | 6 days on the CVE | Hit |
| CSIRT Italia | AI-framework infrastructure feeds from 11 to 12 Nov; bulletin of mass compromise by agent frameworks 23 Nov ([ACN](https://www.acn.gov.it/portale/w/impiego-di-agenti-di-ia-in-campagne-di-compromissione-automatizzate)) | Swiss NCSC: first confirmed AI-agent attacks; every case known to it ended in a compromise, 24 Nov ([NCSC](https://www.bacs.admin.ch/en/26-ki-agenten-1-en)) | 1 day on the bulletin | Hit; feed precision unproven |
| Unit 42 | Agentic campaigns of July to September, 24 Nov ([Unit 42](https://unit42.paloaltonetworks.com/autonomous-ai-agent-threat-campaigns/)) | Retrospective | Two to four months after | Right but late (rating B kept) |
| ISC (Guy Bruneau) | `109.160.32.0/24` scanning and logging into SSH sensors since 5 Sep, ZMap-style first packets, 23 Nov ([diary 33550](https://isc.sans.edu/diary/33550)) | The whole /24 is in Spamhaus DROP on 30 Nov (SBL699996); listing date not established | n/a | Right; DROP agrees |
| VulnCheck Canaries | Node-RED CVE-2026-58115 exploited 30 Oct ([VulnCheck](https://www.vulncheck.com/blog)) | Not in KEV on 27 Nov | open | Open; closes 29 Nov for the 30-day rule, so recorded as **unconfirmed** rather than a miss, because KEV is not complete [judgement] |
| Scott Helme | Optimizely injection, 16 to 17 Nov (incidents-2026-11.md) | KEV CVE-2026-132224, 24 Nov | about 7 days | Hit |
| Dream Security | Palo Alto chain, 26 Oct (incidents-2026-11.md) | KEV CVE-2026-46300, 28 Oct | 2 days | Hit |

**No calls to grade in the window:** watchTowr (last post 5 Nov), Kevin Beaumont (last post 30 Oct), XLab (last post 5 Nov). Akamai SIRT, Synthient and Defused could not be checked properly: Akamai and Synthient return 403 to scripts and no November item was found by search. Their ratings stand on older evidence.

### 6.2 Promotions and demotions (30 Nov 2026)

| Source | From | To | Evidence |
|---|---|---|---|
| Shadowserver catalogue, speed | B | **C** | First to list on 2% of shared CVEs in 180 days (CIRCL). Dataset stays **A** |
| Feodo Tracker, as a feed | `drop` | **`observe`** | No change for 153 days; only entry is an AWS address |
| ISC research list, as a feed | trusted | **trusted with a size alarm** | Bare URL shrank to 812 entries |
| Censys, attacker infrastructure | B | **B+** | ARTEX console count 8 days before the FBI |
| GreyNoise | A- | A- (kept) | Three first-hand hits, but leads of 2 to 3 days. Not yet the 7-day median the A rule asks for |
| Unit 42 | B | B (kept) | Agentic report useful but two to four months after the campaigns |
| Krebs | B+ | B+ (kept) | Amplified Google and Helme in the window |
| Synthient | A- | A- (kept) | Credited by Google on the XCPE takedown (3 Nov, via Krebs). A third independent confirmation within 12 months would make it A |
| CISA KEV | C | C (kept) | Best of the catalogues CIRCL compares, still days behind first-hand sensors |

**Plain statement on well-known sources [judgement]:** Shadowserver's honeypot catalogue is excellent as evidence but has stopped being early. Kevin Beaumont and watchTowr were silent for the whole window, so this refresh adds nothing to their record either way. Unit 42's widely shared agentic-attack report describes campaigns that ended in September.

---

## 7. New alpha (proposed 30 Nov 2026)

Each source enters as a call source for one review cycle before it changes any verdict (section 5 rule).

### 7.1 For AI-agent-driven attacks

| # | Source | Early on | Track-record evidence | Rating | How a daemon watches it | What it feeds |
|---|---|---|---|---|---|---|
| 1 | **CSIRT Italia (ACN) AI-attack MISP feeds** | Infrastructure of named agent frameworks: ARTEX, CyberStrike, PentAGI, DeepSeek Harness, Redamon, CAIRN, HexStrike | Feeds live from 11 to 12 Nov, before the 23 Nov bulletin and the Swiss confirmation on 24 Nov. Measured on 30 Nov: 6,714 IPs summed across the six framework feeds that list IPs, 0 research scanners, 0 Cloudflare, at most 1 IP per feed already in blocklist.de ([log](alpha-log-2026-11-30.md)). The bulletin itself warns that not all indicators are malicious and that each is valid only for the dates in its comment | **B** (new; precision unknown) | `https://www.csirt.gov.it/feed-misp/<uuid>.json`, one file per framework (UUIDs in the bulletin), updated daily. MISP event JSON: take `ip-src`/`ip-dst` attributes and the date in `comment`. Licence terms for reuse: **not stated on the bulletin page; not verified** | Label `infra.ai-framework`, TTL 7 days from the comment date. Inbound: escalate and lengthen any block a heuristic already chose. Outbound from a LAN host: alert (something inside is talking to an attack console). Never use the open-proxy file outbound: it holds 250 Cloudflare addresses |
| 2 | **Team Cymru (Will Thomas)** | Spotting new offensive-AI platforms on attacker infrastructure from NetFlow | CyberStrikeAI, about 2 Mar 2026, eight months before European agencies confirmed its use (section 6) | **B+** (one strong call) | Team Cymru blog; BushidoToken's own blog [not checked for a feed] | Names of frameworks to watch for in item 1 and on code hosts |
| 3 | **ReliaQuest Threat Research** | Incident-response evidence of agent-run intrusions | CAIRN on 7 Oct, 36 days before Unit 42; its C2 address was reused in Unit 42's later report | **B+** (one strong call) | Blog page-watch | Behaviour signatures for the medium tier |
| 4 | **Censys ARC, AI-framework counts** | Exposed attack consoles (ARTEX default port 8787) | Section 6 | **B+** | RSS `https://censys.com/feed/` | Cross-check for item 1 |
| 5 | **Unit 42 agentic report** | Machine-speed fingerprints | Median 1.4 s between commands under an agent, 23.9 s for the human phase; tailored follow-up scan 21 s after a port sweep; webshell entry in every case ([Unit 42](https://unit42.paloaltonetworks.com/autonomous-ai-agent-threat-campaigns/)) | **B** (late, but the numbers are new) | RSS (verified) | Thresholds for `chain.agentic` (section 8) |

### 7.2 For edge devices, admin interfaces and AI infrastructure

| # | Source | Early on | Track-record evidence | Rating | How to watch | What it feeds |
|---|---|---|---|---|---|---|
| 6 | **GreyNoise Global Event pages** (`*.events.greynoise.io`) | Minute-level timelines from disclosure to first exploitation, with attacker IPs and sensor builds | SSHole, N-central and Java4Shell (section 6). Under three days from public exploit to first exploitation in all three exploited cases | Part of GreyNoise, **A-** | Linked from the GreyNoise blog RSS; pages are large (5 to 14 MB) | Reaction-time base rates; attacker IPs into `observe` |
| 7 | **VulnCheck Canaries** | Exploitation seen on its own honeypots, often for products CISA has not listed | Node-RED 30 Oct, Langflow and Gotenberg in October and November, credential harvesting in 18% of 694 CVEs seen (blog index, [VulnCheck](https://www.vulncheck.com/blog)). No confirmed lead yet in this window | **B** (watch) | Blog page; the canary data itself needs an account | Sensitivity for products on the LAN |
| 8 | **Wiz Research honeypots** | Attacks on self-hosted AI tools (LiteLLM, Langflow, Flowise, Ollama, Node-RED) | CVE-2026-59822 six days before KEV; the class recurred in KEV three times in November | **B+** | Wiz blog [no feed checked] | Admin-door list for AI services (section 8) |
| 9 | **Previdian KEV catalogue** (formerly KEVIntel) | Breadth of exploited-CVE listings | Graded B 80.88 by CIRCL on 29 Nov; 3,243 entries, 450 in no other catalogue; but only 34% first in the last 180 days by CIRCL's 23 Nov count, with a 110-day median delay when not first ([CIRCL](http://www.vulnerability-lookup.org/2026/11/23/kev-catalogs-compared/)) | **B** for coverage, **C** for speed | Via the CIRCL API (`https://vulnerability.circl.lu/api/`) | Second witness in the truth set |
| 10 | **ISC handler diaries (Guy Bruneau)** | Small, specific scanner fingerprints from DShield sensors | Diary 33550: ZMap-style first packet (IPID 54321, TTL 230+), then normal TTL and SSH login | **B** | ISC RSS | Fast-tier fingerprint (section 8) |

### 7.3 For attacks on AI defenders (prompt injection through logs, poisoning)

| # | Source | What it showed | Date | Rating | What it feeds |
|---|---|---|---|---|---|
| 11 | **Sygnia** | A prompt hidden in a PowerShell script block made an MDR's LLM summary hide a Mimikatz run; a human caught it ([Sygnia](https://www.sygnia.co/blog/log-prompt-poisoning-xdr-ai-risks/)) | 6 Aug 2025 | **B+** (first practical demonstration I found; later work confirms it) | Test cases for the slow tier |
| 12 | **Karanjai et al., LogInject** | Passive prompt injection in network-log fields: 83.4% average success across three production models; "Context Stitching" splits a payload across several log entries to beat per-entry filters (76.4%); layered defences left 8.4% ([arXiv 2607.14493](https://arxiv.org/abs/2607.14493)) | 16 Jul 2026 | **B** (academic, not yet seen in the wild) | A benchmark to run against afw's model path |
| 13 | **Wiz, blind prompt injection in the wild** | Requests to agent frameworks carrying instructions to run a command that fires a DNS lookup to an OAST callback domain; payload then fetched from Pastebin ([Wiz](https://www.wiz.io/blog/ai-infrastructure-honeypot)) | 27 Aug 2026 | **B+** (in-the-wild evidence) | Outbound callback detection (section 8) |
| 14 | **Eye Security, OpenClaw** | Attacker-supplied HTTP header values stored verbatim in an agent's logs and later read as instructions ([Eye Security](https://eye.security/blog/log-poisoning-openclaw-ai-agent-injection-risk/)) | 17 Feb 2026 | **B** | Same as 12 |
| 15 | **GreyNoise GT13 tradecraft** | An agent-assisted actor patched its own relay with nftables to keep rivals out ([GreyNoise](https://www.greynoise.io/blog/check-point-security-management-servers-intrusion-campaign)) | 23 Nov 2026 | n/a (one observation) | Tamper detection on afw's own host (section 8) |

**Not opened, so not rated:** the GreyNoise "AI Cyber Index" benchmark (12 Nov), the Shah 2026 paper on log-borne remote code execution (cited by a vendor summary as arXiv 2604.15368), the Claroty Team82 Danfoss research (cited by Censys), and the full CSIRT Italia YARA feed.

**Status of the 18 Nov "evaluate next" list:** Spamhaus BCL, CrowdSec CTI, Spur and GreyNoise Block were not evaluated in this refresh. Defused still has no feed that I could find.

---

## 8. What this changes for afw

Ranked by how much harm or missed detection each item removes, against how little it costs the owner. These are proposals for the code, with the source that justifies each. Status on 30 Nov: rows 1 and 2 partly built (noted in the row); the rest not built.

| Rank | Change | Kind | Justified by |
|---|---|---|---|
| 1 | **Fix the ISC research-scanner URL** in `configs/afw.example.yaml` (`isc-research-scanners`) to a rolling 30-day window, and keep the union of the last good copies for 30 days. **[judgement, not tested]** afw's 50% change guard (`internal/reputation`) would most likely have refused the shrunken file and kept the old copy, so it failed safe, but the feed has probably been stuck in error since about 20 Nov and its copy is ageing. **Built 30 Nov:** feed URLs take `{date}` and `{date-30d}` (UTC), and the example uses `.../research/{date-30d}/{date}?json`. The 30-day union is not built | Feed | Section 0.1; ISC API docs on the 7-day default |
| 2 | **Feed health: add a shrink check and a staleness check** to the feed state shown in `afw status`. Warn when a feed is below half its 30-day median size, and move a list to `observe` when its Last-Modified is older than 30 days while it claims frequent updates. Apply it now to Feodo. **Built 30 Nov:** a refresh under half the previous size is refused like a churn refusal, and both show in `afw status` as the feed's `refused` and `refused_at` until a refresh is accepted; a feed whose contents have not changed for `stale_after` (default 168h) shows `stale`. Not built: the 30-day median and the automatic move to `observe` | Threshold | Section 0.1 (Feodo 153 days stale, AWS entry; ISC shrink) |
| 3 | **New class `chain.agentic`** in `internal/coverage/taxonomy.go` (family "automated intrusion chain", See partial, Act partial). Raise a chain to agentic when one source moves from a port sweep to service-specific probes on exactly the ports that answered within about 60 seconds, or keeps a stage-to-stage cadence faster than a person can type. Escalate it ahead of an ordinary `chain`. **Built 30 Nov, weekly run (cadence half, wording only):** a chain whose every stage begins within 60 s of the one before is marked machine speed (`MachineSpeed` on the decision, said in the reason and in the human question). Not built: the class name `chain.agentic` (it would change the expected class in the rail `TestKillChainIsLinkedAndEscalated`, so it waits for Xipz), the earlier escalation, and the sweep-then-tailored-probe test | Detection, taxonomy | Unit 42 (1.4 s median gap; tailored scan 21 s after a sweep); CSIRT Italia and Swiss NCSC (agents chain stages within hours) |
| 4 | **Lengthen campaign memory at range level.** Keep `ChainWindow` (3 h) for one address, but remember stages per /24 and per ASN for 7 days, so an agent that rotates addresses or returns days later is still one story | Threshold | GreyNoise GT13 (99 addresses, activity spread over a month); ISC 109.160.32.0/24 (159 IPs over three months); CSIRT Italia ("anche a distanza di tempo": chaining even after time has passed) |
| 5 | **New label `infra.ai-framework`** fed by the CSIRT Italia MISP files, TTL 7 days from each indicator's date, inbound escalate only, outbound alert. A MISP-attribute parser is needed in `internal/reputation` (today it reads plain, TSV, JSON lines and JSON arrays). Shadow mode for one review cycle | Feed, taxonomy | Section 7.1 item 1 |
| 6 | **New class `c2.oob-callback`** (family "command and control"): a LAN server or IoT device resolving or connecting to out-of-band testing and paste or webhook services (OAST domains, `webhook.site`, raw Pastebin, tunnelling services) is the sign that a blind injection or exploit succeeded. Alert and escalate; never auto-block a person's workstation for it **[judgement]** | Detection, taxonomy | Wiz (OAST callbacks after blind prompt injection); Unit 42 IOCs (`webhook.site`, `pastebin.com/raw`); CSIRT Italia mitigation list (tunnelling, webhook and OAST platforms) |
| 7 | **Treat self-hosted AI services as admin doors.** Add them to the door list's sensitive set so that any outside connection triggers the existing one-question flow and port lock. **[judgement]** Common default ports: Ollama 11434, LiteLLM 4000, Langflow 7860, Flowise 3000, n8n 5678, Node-RED 1880, ComfyUI 8188; to be confirmed against each project before coding. Propose class `access.exposed-admin` (family "initial access", See partial, Act partial) so coverage reports it separately from `access.exploit` | Detection, taxonomy | KEV: 15 entries for self-hosted AI or automation tools added in 2026 (Langflow, LiteLLM, n8n, Marimo, Ray, MLflow, GPUStack, MONAI Label), three of them in November (GPUStack 9 Nov, LiteLLM 18 Nov, MONAI Label 23 Nov); Wiz honeypots; GreyNoise N-central (first intrusion used the factory account) |
| 8 | **SOHO edge devices in the door list.** When the inventory sees a DrayTek, Zyxel, Hikvision or similar device with an admin port reachable from the WAN, say so plainly: agent frameworks are exploiting years-old bugs in exactly these | Detection | CSIRT Italia's 81 CVEs include DrayTek CVE-2020-8515 and CVE-2024-12987, Zyxel CVE-2023-28771, CVE-2022-30525 and CVE-2020-29583, Hikvision CVE-2021-36260 and CVE-2017-7921, DVR CVE-2018-9995 |
| 9 | **Fingerprint stateless scanners** in the fast tier (raise `recon.fingerprint` from partial): a first SYN with IPID 54321 and a TTL far above the source's later packets marks a ZMap-family sweep. Link it to brute force from the same /24 | Detection | ISC diary 33550 |
| 10 | **Prompt-injection hardening of the slow tier, with a new class `defence.prompt-injection`** (family "attacks on the defence"). Quote every attacker-controlled field one by one, cap each field, never merge fields from many records into one free-text block (Context Stitching beats per-entry filters), and add LogInject-style cases to the tests of the model path. The model's advice is already treated as unproven; this measures how often attacker text moves it | Detection, taxonomy, test | LogInject (83.4% success, 76.4% with stitching); Sygnia; Eye Security; Wiz |
| 11 | **Tamper check on afw's own host:** alert when an nftables table that afw did not create appears, or afw's own table changes outside afw. Fold into `defence.manipulation` | Detection | GreyNoise GT13 patched its relay with nftables |
| 12 | **Reaction time.** Poll the GreyNoise and CSIRT Italia sources at least hourly, and apply a sensitivity bump for a product on the day a public exploit appears rather than waiting for KEV | Threshold | GreyNoise event timelines: under three days from public exploit to first exploitation in all three exploited cases; Swiss NCSC asks for critical patches within 24 hours |
| 13 | **Registry scoring:** use CISA plus GreyNoise event pages for "first confirmed exploitation"; count Shadowserver only as a second witness | Registry | Section 6.2 |
