# Can the defence be turned against us?

An active defence is a machine that takes actions on input an attacker partly controls. If the attacker can steer those actions, the defence becomes their weapon: an autoimmune response. This document is the rule set that stops that, now and for every tier we add later.

The goal is a hard guarantee, not a best effort: **the worst an attacker can make afw do must cost us less than what afw stops.**

## The model

Every action has three parts an attacker might control:

1. **Evidence**: what we saw. Packets can carry forged source addresses; feeds can be wrong or poisoned; peers can be compromised; later, traffic content will reach an LLM.
2. **Subject**: who we act on. An attacker wants that to be something we need: our resolver, our bank, a CDN, our own phone, a LAN device.
3. **Effect**: what the action does. The damage depends on the blast radius (which traffic stops), duration and reversibility.

A rail must cap at least one of these so that, for every input an attacker can craft, the effect on us stays below the damage they intended. Ideally it caps all three.

## Ten rules

| # | Rule | What it stops | Status |
|---|---|---|---|
| 1 | **Harm direction.** A verdict built from what a subject *sent us* only limits what that subject can *start*. It never touches connections we start, or replies to them | Getting a shared address (CDN, cloud, CGNAT) blocked to cut us off from services we use | Built: verdict drops match `ct direction original` only. Lab-tested |
| 2 | **Proof proportional to force.** Evidence that can be forged (SYNs, UDP) can at most throttle new connections, never drop | Spoofing your DNS resolver's address to get it blocked | Built |
| 3 | **Earned trust.** A source with 3+ long sessions of real use, the first and last at least 20 hours apart, is judged on proven evidence only; spoofed packets in its name can at most get it watched. Calendar days are not counted, since sessions either side of midnight are minutes apart. Sources still earning trust are capped at 64 per /24 or /48 and are evicted before trusted ones, so one range cannot wipe the table | Framing your own phone or a regular client | Built (`Incumbent`), persisted across restarts |
| 4 | **Proven evidence only escalates punishment.** Repeat-offender TTL growth needs non-spoofable evidence | Ratcheting a spoofed victim's block up to 24 hours | Built |
| 5 | **Separate budgets.** Actions on forgeable evidence draw on half the budget and half the active slots; they cannot spend what proven attacks need | Flooding fake scanners to exhaust the budget before the real attack | Built |
| 6 | **No blind spots on demand.** Login and admin ports get their own sampling budget; conntrack backs up the sampler; and in memory, sources with proven evidence are only pushed out by other proven sources, never by forgeable noise | Noise floods that blind the sensor, or push a brute forcer out of memory, during a brute force | Built |
| 7 | **Hard limits nobody can talk past.** Protected subjects, minimum prefix width, TTL caps, the internal-device cap and the global budget apply to every tier, peers and future LLMs included. The guard can only downgrade | Any single confused component taking the network down | Built |
| 8 | **Distrust inputs about inputs.** Feeds are sanitised, churn-limited and https-only; peers are signed, rate-limited, never relayed, and their spoofability travels with them | Poisoned feeds, compromised peers, loops | Built |
| 9 | **Never amplify.** The defence never sends traffic towards a subject (no resets, no ICMP, no abuse reports, no decoy replies) on forgeable evidence | Reflection: making us attack a third party | Holds today because afw only drops silently. Binding rule for v0.2 decoys and v0.3 reports |
| 10 | **Recoverable by construction.** Everything expires, restarts fail open, probation disarms, panic always works, and unblocks hold in grace | Any remaining mistake becoming permanent | Built |

## How rule 1 changes the maths

Before rule 1, dropping an address dropped *all* its packets, including replies to our own connections. An attacker renting a Cloudflare Workers or AWS Lambda address could brute-force us, get that shared address dropped, and cut us off from every site behind it. The attack's real yield was the outage, not the login.

Now the same drop only stops that address from opening connections to us. The attacker gets nothing they did not already lose. The only remaining collateral is other users of the same address who connect *to* us (for example a shared mobile carrier address and your home server). That is rule 3's job, and the verdict is escalated with a "may be a shared address" note.

## Attacks considered, and the answer to each

| Attack | Outcome now |
|---|---|
| Spoof SYN floods "from" 1.1.1.1 | 1.1.1.1 is auto-protected. Even if it were not, forged evidence can only throttle new inbound connections, and our DNS queries are outbound |
| Brute-force from a cloud or CDN egress address | Dropped for inbound only; our traffic to that provider is untouched |
| Spoof scans "from" your phone so your home server rejects it | Your phone has earned trust: observed only |
| Real abuse from an address shared with your phone (CGNAT) | Dropped for 10 minutes, escalated as a possible shared address; you can `afw unblock` |
| Exhaust the budget with spoofed sources, then attack | Spoofed actions use their own half; proven drops still have budget; exhaustion is a critical escalation, and an attacker the budget refused is tried again as soon as it refills |
| Repeatedly spoof a victim to get it blocked for a day | TTL never grows on forgeable evidence: 10 minutes, every time |
| Flood noise to hide a brute force from the sampler | Sensitive ports have their own sampling budget |
| Poison a feed with the LAN or a giant range | Stripped by the sanitiser; a sudden large change is refused |
| Compromise a peer | Its verdicts are weighted evidence, pass every local rail, last at most an hour and are never relayed |
| Groom trust, then attack | Trust takes real use spread over 20 hours and only protects against forged evidence; proven abuse still drops |
| Groom a familiar service from inside, then guess passwords on it | Familiarity takes 10+ completed sessions over 2+ hours on that one service and is lost after 7 days unused. Inside devices are only watched anyway; guessing on any other port is still seen |
| Spoof a LAN device's address to get it "quarantined" | afw never holds a device by itself; only a person can, and the hold is enforced on the hardware address, not the IP ([devices-and-doors.md](devices-and-doors.md)). Internal devices are otherwise capped at observe. The original rule stands: link-layer identity (MAC, switch port) and proven evidence, never IP alone |

## Holds and locks are bounded too

Holding an inside device and locking a port are the two actions that can cut off something the owner needs. Both are a person's decision, never afw's, a peer's or an adviser's. The rails, each with a test in `rails.txt`:

| What could go wrong | Why it cannot |
|---|---|
| afw quarantines an essential machine on a false alarm | afw only lowers trust and tells the owner. It never holds |
| An attacker forges a device's address to get it marked hostile | Forgeable evidence gives "acting oddly" for a day at most. Only proven evidence gives lasting distrust |
| The owner is tricked into holding the router | Anything on the never-blocked list, and any hardware address that answers for one, is refused. An existing hold is released the moment that becomes true |
| A hold lands on a Wi-Fi extender and cuts off everything behind it | A hardware address answering for several IPv4 addresses cannot be held |
| A critical device is cut off with one careless press | Needs a typed confirmation; containing it is offered first |
| afw crashes and a held device stays cut off with no button to release it | Holds expire in the kernel after 5 minutes unless afw renews them |
| A port lock shuts out the person who set it | It refuses if the person asking would be turned away, never cuts a connection already open, runs on trial, and can only be kept after someone it allows has got through |
| A lock on trial outlives a crash | The kernel removes it by itself |

## Decoys and chains are bounded too

- **A decoy cannot take over a real service.** It binds its port directly, so if anything already uses the port the bind fails and that decoy is skipped (tested).
- **A decoy touch cannot be forged.** The source is only reported after the TCP handshake completes, which an off-path attacker cannot do with someone else's address. The machine's own addresses and protected subjects are never acted on.
- **A decoy cannot be used to exhaust afw.** Held connections are capped in total and per source with hard deadlines; beyond the caps a touch is still reported but not held. It never parses what it receives, and stores it as escaped data.
- **A decoy never sends first.** It only writes on an established connection, so it cannot be aimed at a forged address (rule 9).
- **A chain only counts as proven when two of its stages are proven.** Otherwise forged scan traffic could be stitched onto a source's real behaviour to turn a throttle into a drop (tested: `TestForgedStageCannotUpgradeToDrop`).

## Break-glass is bounded too

Break-glass lets afw act harder in an emergency (see [attack-universe.md](attack-universe.md)). It is built so the emergency itself cannot be turned against us:

- It is triggered by **harm to the service**, which an attacker can only produce by actually attacking, never by a single signal that is cheap to fake.
- It **prioritises the known good** rather than blocking more of the unknown: trusted, protected and LAN sources are never limited.
- It raises *how hard* afw acts (thresholds, budget) but never *what it may act on*. Rules 1, 2, 3, 7 and 10 still hold.
- If an attacker holds break-glass on, the cost to us is that unknown newcomers share a capped lane, which is the right trade during a flood, and a human is told at once.

## Rules for the tiers still to come

These bind v0.2 and v0.3 before they are written:

- **The model is untrusted, not just its inputs.** Its provider, endpoint or weights can be compromised. Built: it has one narrow door, its answers are only ever unproven evidence, it can never lift an action or name a source the firewall has not flagged itself, and three dishonest answers suspend it. See [untrusted-model.md](untrusted-model.md).
- **The LLM never sees traffic as instructions.** SNI, hostnames, user agents and usernames are attacker-written text. They reach the model as quoted data, and the model's output is only ever a *proposal* that goes through the same guard.
- **Simulate before applying.** A proposed rule is replayed against the last days of journal first. If it would have blocked established, long-lived sessions (our real usage), it is rejected or sent to a human.
- **No rule wider than its evidence.** A compiled rule's match cannot be broader than the subjects in its provenance, without human approval.
- **The learning loop cannot be trained to allow.** Allow-listing and "benign" labels come only from humans and curated feeds, never from observed traffic. Otherwise an attacker could teach the system that their pattern is normal.
- **Quarantine and decoys need link-layer proof and rule 9.** Rerouting must never send traffic towards a forgeable source.
- **No denial of wallet.** An attacker who can trigger escalations can make us spend model tokens. Escalations are grouped into incidents before any model sees them, research scanners never escalate, and the slow tier has a hard daily token budget. When it is spent, the fast tier and rails keep working on their own: the model is an analyst, never a dependency.
- **A self-harm breaker.** If our own outbound success rate or DNS health drops after new actions, the newest actions roll back first and the incident is escalated.
