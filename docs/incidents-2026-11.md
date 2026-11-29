# What got attacked in mid to late November 2026, and why it worked

Read on 29 Nov 2026. Covers incidents disclosed between about 15 and 29 November. Every claim has a link. **[judgement]** marks my own reading. Where the cause is not public, this says so instead of guessing.

Two trackers counted the volume: [What Got Pwned](https://whatgotpwned.com/weekly/2026-W48) logged 127 incidents in the week of 23 to 29 November alone, 17 of them supply-chain, and [What Was Hacked](https://whatwashacked.com/data-breaches/2026-11) lists 569 for the month.

## The short version

Nearly every breach with a published cause came through one of six doors. None of them is a clever new technique. What is new is speed: several agencies now report attackers driving these old doors with AI agents ([Italy and Switzerland, 25 Nov](https://www.bleepingcomputer.com/news/security/italy-and-switzerland-warn-of-autonomous-ai-driven-cyberattacks/)).

| # | Door | Seen in | The actual failing |
|---|---|---|---|
| 1 | **Somebody else holds your keys** | Qubole (Chase, Visa, Mastercard), Salesforce connected apps, KARTE (ZOZO, 15 million), Rackspace Spot, Radware, Flight Centre | Access granted to a vendor never expired, was far wider than needed, and worked from anywhere |
| 2 | **Developer login to production** | 1Password, Todoist | One stolen developer credential could change the build pipeline, and the pipeline handed out stronger credentials |
| 3 | **An admin or test door left on the internet** | Radware, Palo Alto firewalls, Check Point, Drupal, ZOZO, Seekom | Management and development systems reachable by anyone, often with a known unpatched flaw |
| 4 | **Someone else's script on your page** | Optimizely (178 organisations) | Sites ran a vendor's code with full trust; only 15% had a policy that limited what it could do |
| 5 | **A person was talked into it** | Inception vishing campaign, Boston Scientific, stolen mailbox logins (Okinawa office, UCHealth) | Sign-in codes and approvals can be read out or relayed; help desks reset access on a phone call |
| 6 | **Old data nobody needed** | ZOZO, Todoist, Air Creebec, Qubole, KARTE | Copies of production data in test systems, 10-year-old password formats, records of customers who left years ago |

A seventh item is not an attack at all: **the defence hurt itself.** The NSA's network was down for four days after emergency patching, and Salesforce cut off a partner on a false alarm.

## The headline government cases: cause not public

| Who | What is known | How they got in |
|---|---|---|
| CIA, ODNI, NGA | An unclassified open-source intelligence analysis system was breached; no classified data ([NYT](https://www.nytimes.com/2026/11/24/us/politics/spy-agencies-computer-network-breaches.html), [AP](https://apnews.com/article/cia-cyberattack-unclassified-system-bfa6d3b02e3b0e2779dfb613c900bd77), [CyberScoop](https://cyberscoop.com/cia-odni-osint-data-breach/)) | **Not disclosed.** One tracker says an AI-powered penetration-testing framework was reportedly used ([TBR](https://thebostonreport.com/warfare/us-hacks-tracker/)); unconfirmed. An analyst quoted by CyberScoop notes such systems "have to stay open to the public internet to do their job" |
| FBI | Apparent intrusion into the National Crime Information Center, the database police use for warrants; second FBI breach since September ([Axios](https://www.axios.com/2026/11/21/fbi-hack-personal-records-ncic)) | **Not disclosed**; the FBI has not confirmed it |
| USDA | Farm payment systems taken offline; staff told to "reset all database passwords in all environments" ([Nextgov](https://www.nextgov.com/cybersecurity/2026/11/usda-grapples-security-breach-it-staff-take-multiple-systems-offline/417350/)) | **Not disclosed.** [judgement] A reset of every database password suggests stolen credentials, not proof |
| FinCEN (US Treasury) | Unauthorised access to "a limited subset of its systems" ([The Verge](https://www.theverge.com/policy/1041957/fincen-treasury-cybersecurity-incident)) | **Not disclosed** |
| UK Department for Work and Pensions | Took nearly all online services offline after "an attempt to gain unauthorised access"; no evidence of data taken so far ([GOV.UK](https://www.gov.uk/government/news/temporary-disruption-to-some-dwp-online-services), [BBC](https://www.bbc.co.uk/news/articles/cmlyeqd14d7qo)) | **Not disclosed** |

Officials say the run of US outages in the same fortnight (Microsoft, FAA, Chase, NSA) were separate faults, not attacks ([timeline](https://applescoop.org/story/every-major-outage-november-2026-timeline-faa-microsoft-chase-united)). Fox reports the CIA and FBI intrusions were found on the same day; no link between them has been shown.

## Door 1: somebody else holds your keys

**Qubole, behind the Chase, Visa and Mastercard notices.** Companies had given the analytics vendor Qubole a standing role in their Amazon cloud accounts. An attacker with Qubole's own credentials walked into dozens of them between 14 and 26 October, read about 100 passwords and keys in 7 minutes in one case, and copied storage. Nothing was changed, so nothing broke ([BleepingComputer](https://www.bleepingcomputer.com/news/security/vendor-data-breach-exposes-chase-visa-mastercard-customer-info/), [chain write-up](https://incidenture.com/2026/chase-visa-mastercard-vendor-data-breach/)). The link to the three card firms is an assessment, not confirmed.

Why it worked, per Wiz and Sentra as summarised there:
- The roles **outlived the relationship**: many customers had stopped using Qubole in the spring; the roles still read nearly all the data taken.
- The "secret" that guards such roles (ExternalId) is not secret: the vendor holds it.
- The roles trusted the vendor **from anywhere**. A rule limiting them to the vendor's own network would, on its own, have blocked every break-in they observed.
- **Read-only is still a breach**, and without read logging several victims could not tell what was taken.

**Salesforce.** No flaw in Salesforce itself. Attackers use stolen application credentials and trusted integration sessions belonging to connected apps, and Salesforce says the speed "far exceed[s] standard human operator capabilities" ([Salesforce threat intel](https://www.salesforce.com/blog/artex-agentic-ai-attacks/)). In November it cut off the GoFundMe Pro app after token misuse ([report](https://www.weekcrm.com/news/2026-11-22-salesforce-disables-gofundme-pro-connected-app-after-token-m)) and the Every.org app after exposed credentials ([advisory](https://status.salesforce.com/generalmessages/20000279)).

**Others in the same family:** KARTE, a marketing platform, was breached through a server flaw and leaked data on about 15 million ZOZOTOWN customers, including firms that had already ended their contracts ([ZOZO](https://corp.zozo.com/information/20261120-482917/)). Rackspace Spot was entered with "leaked credentials", exposing customers' Kubernetes secrets ([BleepingComputer](https://www.bleepingcomputer.com/news/security/rackspace-spot-breach-let-hackers-access-customer-kubernetes-secrets/)). Flight Centre's exposure came through a supplier's booking system ([roundup](https://cybersecurityhunter.com/cyber-news-roundup-24-november-to-27-november-2026/)).

## Door 2: developer login to production

**1Password.** An employee's GitHub account was taken over. The attacker read private code, reached the build system and pushed malicious code to backend services, which then downloaded customer account records. Vaults were not exposed ([BleepingComputer](https://www.bleepingcomputer.com/news/security/1password-customer-data-stolen-after-employee-github-account-breach/)).

**Todoist.** A stolen version-control credential let the attacker edit automated workflows in three repositories to harvest more credentials. One of those could change how employees sign in; the attacker took over an employee account, reached the cloud, created extra accounts and downloaded data. From first use to export: under 23 hours. Detection came from spotting an unexpected administrator account ([Todoist's own report](https://www.todoist.com/help/todoist/get-started/security-incident-in-november-2026-cG0EIACNU)). How the first credential was stolen is not established; a compromised employee device is their leading theory.

The failing in both: **the pipeline is a skeleton key**. Whoever can edit a workflow can make it print its secrets.

## Door 3: an admin or test door left on the internet

- **Radware** (a security vendor): an "internal-only" management interface was "reachable from the Public Internet without requiring authentication". It exposed customers' cloud storage keys. Found ten hours later ([BleepingComputer](https://www.bleepingcomputer.com/news/security/radware-discloses-breach-exposing-customer-cloud-access-keys/)).
- **Palo Alto firewalls**: attackers chained two known flaws to get full control. Every observed case was a device with its management page exposed to the internet, "a configuration our best practices advise against". One request gave full control of 24 firewalls ([BleepingComputer](https://www.bleepingcomputer.com/news/security/palo-alto-networks-warns-of-fragnesia-flaw-exploited-in-pan-os-attacks/), [details](https://kyberkit.com/en/articles/palo-alto-pan-os-fragnesia-cve-2026-46300-fix)).
- **Check Point**: 24 management servers at 22 organisations compromised using a flaw disclosed and patched in **July**; the attackers then switched firewall protections off ([BleepingComputer](https://www.bleepingcomputer.com/news/security/hackers-compromise-check-point-servers-in-22-organizations/)).
- **Drupal**: the installer page left reachable lets anyone take over a site; exploited within a day of disclosure ([BleepingComputer](https://www.bleepingcomputer.com/news/security/hackers-now-exploit-critical-drupal-rce-flaw-to-hijack-sites/)).
- **ZOZO**: a flaw in a **development** system gave access to its admin page, which held the cloud credentials for **production** ([ZOZO](https://corp.zozo.com/information/20261127-029115/)).

Italy's and Switzerland's cyber agencies say AI agents are now doing this at scale: five agents under a coordinator, chaining small weaknesses, compromising many systems "within a few hours". Switzerland asks for critical patches within **24 hours** ([BleepingComputer](https://www.bleepingcomputer.com/news/security/italy-and-switzerland-warn-of-autonomous-ai-driven-cyberattacks/)).

## Door 4: someone else's script on your page

**Optimizely.** A flaw in its signup flow let an attacker act as customers' administrators and add code to their projects. For about 16 hours on 16 November, 178 organisations, including the BBC, CNN, Zoom, Salesforce, HSBC and IKEA, served it to visitors from Optimizely's trusted address. It swapped crypto wallet addresses, skimmed cards and loaded iPhone exploit kits ([Scott Helme](https://blog.report-uri.com/worlds-largest-brands-infected-with-malware-via-optimizely/), [Optimizely's report](https://pages.optimizely.com/rs/947-RKE-048/images/Security%20Incident%20Report%20-%20Optimizely%20Web%20Experimentation%20-%20Nov%2017%202026.pdf)).

Helme checked 256 affected sites: 68 had no content security policy at all, 50 had one that allowed everything the attack needed, and only **24 (15%) blocked it**. Cards typed into a payment provider's own embedded form were out of reach.

## Door 5: a person was talked into it

A campaign now calling itself Inception phones employees while posing as IT support, sends them to a look-alike sign-in page, and relays their password and code in real time; then it registers its own device ([Okta via The Hacker News](https://thehackernews.com/2026/11/okta-links-shinyhunters-associated.html), [Canadian Cyber Centre](https://www.cyber.gc.ca/en/alerts-advisories/al26-028-ongoing-help-desk-voice-phishing-campaign-targeting-canadian-organizations)). Okta's own finding is the important one: the kit "is not designed to bypass phishing-resistant methods like passkeys".

A research summary of four years of these cases finds three routes, each needing a different fix ([SecSIG](https://www.secsig.org/research-library/human-factors/help-desk-voice-phishing/)):

| Route | What the person is asked to do | What stops it |
|---|---|---|
| Live relay | Type a code or approve a prompt | Sign-in bound to the real site (passkeys, security keys), with weaker fallbacks removed |
| Help-desk reset | Reset a password or move the second factor for a "colleague" | Treat recovery and new-device enrolment as high-risk events |
| Delegated access | Approve an attacker's app | Allow-list which apps can be connected |

## Door 7: the defence hurt itself

- The NSA's classified staff network was down for almost four days; officials tied it to urgent patching ([timeline](https://applescoop.org/story/every-major-outage-november-2026-timeline-faa-microsoft-chase-united)).
- Salesforce cut off the RB2B app for a day and then said it "was a false positive" ([advisory](https://status.salesforce.com/generalmessages/20000277?locale=en-US)).
- Rackspace shut all customers out of their own console while it cleaned up, so they could not rotate their stolen keys.

This is the risk [self-harm.md](self-harm.md) is written around: a defence acting fast enough to matter is fast enough to do damage.

## What would have stopped each one

| Door | The cheapest thing that works | Cost to the people using it |
|---|---|---|
| 1 | Expire vendor access automatically unless renewed; limit it to the vendor's network; log reads | None day to day. A renewal click a few times a year |
| 2 | Pipelines get short-lived credentials per job; changing a workflow needs a second person | A review on rare changes |
| 3 | No management or test system reachable from the internet; alert the moment one is | None, if a private network path exists |
| 4 | A page policy that lists what scripts may load and where data may go; payment fields hosted by the payment firm | None for visitors |
| 5 | Passkeys for everyone; new devices and resets need a second person or a waiting period | **Less** than today: nothing to type or read out |
| 6 | Delete on a schedule; never copy real data into test systems | None |
| 7 | Every automatic action expires, is reversible, and is tested where it cannot hurt | None |

## On people being the way in

Xipz's concern: every extra security step makes systems harder to run, and people cannot follow complex procedures reliably for years. The evidence above points to a way out that does not rely on memory or vigilance.

1. **The strongest fix is also the easiest to use.** A passkey has nothing to remember, type or read out, so there is nothing a caller can ask for. The successful attacks all targeted codes and approvals, which are the *harder* methods.
2. **Do not ask people to detect lies.** Ask them to follow one rule that needs no judgement: *"IT never calls you. If someone does, hang up and call the number on your badge."* A rule that short survives years. The Canadian advisory notes callers hang up when the employee tries to verify.
3. **Make the dangerous actions rare and shared.** Adding a device, resetting access and approving a new app happen a few times a year. Requiring a second person or a 24-hour wait for those costs almost nothing and removes the whole help-desk route.
4. **Limit what one person's mistake can reach.** In every door-1 and door-2 case the first stolen credential was not the disaster; what it could *reach* was. Access that expires and is narrow turns a breach into an incident.
5. **Practise the rare task with the system, not from memory.** For things done once a year (recovery, rotating keys, the off switch), the system should walk the person through it each time, and have them rehearse on a safe copy. afw's interface already does this for its own risky actions: two presses in place, a typed word for the off switch.

[judgement] The pattern across all six doors is the same: security that depends on someone remembering to do something (revoke the vendor role, patch within a day, spot the fake caller, delete the old copy) fails over time. Security that happens **by default and expires by default** does not.

## What this means for afw

Honest scope first: afw is a network firewall. Of the six doors, it can act on **one** directly.

| Door | Can afw help? | How |
|---|---|---|
| 3. Exposed admin or test doors | **Yes, directly** | Decoys and chain detection catch the scanning and probing that precede these. The door list tells the owner what the outside has reached, and a port lock closes an admin port to everyone but the owner's addresses |
| 1 and 2. Stolen keys used from elsewhere | Partly | The theft happens in someone else's cloud. On your own network afw marks a device that proves hostile as not trusted and lets the owner quarantine or contain it. It does not yet notice unusually large uploads |
| 4. Third-party scripts | No | Happens in visitors' browsers |
| 5. People | No, except its own operator | afw's own controls already follow rules 3 and 5 above |
| 6. Old data | No | |
| 7. Self-harm | **Yes** | Already the centre of the design |

### What was built from this, and what was not

Each proposal was weighed on one question: does it make a real difference to the person running afw, without costing them more attention than it saves? Details in [devices-and-doors.md](devices-and-doors.md).

| Proposal | Decision | Why |
|---|---|---|
| **Exposure report** | **Built**, as the door list | Costs the owner nothing: one question per admin port, once. It lists only ports an outside address has actually connected to, so it cannot cry wolf |
| **Management lock** | **Built**, opt-in and on trial | The one measure here that would have stopped door 3 outright. On by default it would lock owners out, so it is never automatic, refuses to shut out the person setting it, and removes itself unless kept |
| **Knowing when an inside device is no longer trustworthy** (added by Xipz) | **Built** | Doors 1, 2 and 5 all end with one compromised machine or login reaching everything. afw now remembers, by hardware address, which devices proved hostile, and the owner can quarantine one or, if it is essential, contain it to the places it already used |
| **Patch pressure** | **Not built** | afw sees ports, not software versions. The alerts would be either constant or dependent on an inventory kept by hand |
| **Outgoing volume baselines** | **Not built yet** | High false-alarm cost (backups, photo sync) for a theft pattern that mostly happens in cloud accounts afw cannot see |

## Who was early

For the source registry ([alpha-sources.md](alpha-sources.md)):

| Source | What they caught | Lead |
|---|---|---|
| Scott Helme, Report URI | Optimizely injection, with a per-site table of whose policy held | Same day; a day before the vendor confirmed |
| Wiz and Sentra | The Qubole cross-account abuse, with the exact fix | 9 Nov, ten days before the banks' notices |
| GreyNoise | The Check Point campaign across 22 organisations | Before the vendor commented |
| Dream Security | The Palo Alto chain | 26 Oct, a month before the vendor's kernel fix |
| [What Got Pwned](https://whatgotpwned.com/weekly/2026-W48) | A daily confirmed-incident ledger, strong on Japan | New to this registry; worth watching |

[judgement] Vendors' own statements were consistently last and least specific. Independent researchers with their own telemetry were first and gave the fix.
