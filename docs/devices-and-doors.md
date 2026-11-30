# Your own side: devices and doors

Most of afw watches strangers. This part watches what is yours: the machines inside your network, and the ports the outside world can reach. It came out of the November 2026 breach review ([incidents-2026-11.md](incidents-2026-11.md)), where the repeated failures were an admin page left reachable and one compromised machine that could reach everything.

**Status, honestly:** every rule below has a test, and the kernel behaviour is proven against a real kernel with a second virtual machine ([lab_test.go](../internal/daemon/lab_test.go)). It has not run on a real network yet.

## The two rules

1. **afw only tells you. You decide.** By itself afw lowers its trust in a device and lists a door. Holding a device or locking a port can cut off something you need, so only a person can do it, from the command line or the interface on the machine itself. Peers and the AI adviser have no say.
2. **Every one of your decisions can undo itself.** A hold lapses if afw stops running. A lock runs on trial and removes itself unless you keep it.

## Devices

### When afw stops trusting one

| State | What caused it | How it ends |
|---|---|---|
| **Trusted** | Nothing known against it | |
| **Acting oddly** | Evidence that someone else on the network could have forged, such as a burst of unanswered connection attempts | By itself, after a quiet day |
| **Not trusted** | Proven evidence: it completed connections that only it could have made, to a decoy or in the quick-fire pattern of password guessing | Only when you say it is clean |

"Not trusted" does not expire. A machine that goes quiet has not become clean.

Attempts alone are never proof, however many: a neighbour on the same network can send packets that carry another device's address. That includes attempts to reach an address on a threat list, which afw blocks before they complete. A device that keeps trying stays on "acting oddly" for as long as it tries. Addresses known only from such attempts may take at most an eighth of the device list and only ever push each other out, so a flood of made-up addresses cannot make afw forget a real device or the places it usually talks to.

afw judges every inside device the same way, including the ones on the never-blocked list. If you scan your own network from your laptop, afw will say the laptop touched a decoy, and you say it is clean.

Trust belongs to the **hardware address**, read from the kernel's neighbour table. A device keeps its record when it is given a new IP address, and the next device to get its old address starts clean.

### What you can do

```
afw devices
afw device 192.168.1.77 quarantine
afw device 192.168.1.50 contain
afw device 192.168.1.77 release     # lift the hold, keep the distrust
afw device 192.168.1.77 trust       # it is clean again
```

| Hold | What it does | For |
|---|---|---|
| **Quarantine** | The device cannot start any connection through afw. Connections made *to* it still work, so you can log in and clean it | Anything you can live without for a while |
| **Contain** | The device can only start connections to the places it had already used before afw first found fault with it. Everything new is cut | A machine you cannot switch off: a controller, a file server |

Mark the machines you cannot switch off as `critical` in the config. afw then refuses to quarantine them without a second, typed confirmation, and offers containing first.

### What afw refuses, so a hold cannot hurt you

- Anything on the never-blocked list, including your router and DNS server.
- A hardware address that also answers for a never-blocked address. An existing hold is released the moment this becomes true, and you are told.
- A hardware address that answers for several IPv4 addresses: that is a Wi-Fi extender or a router, and holding it would cut off everything behind it.
- A device whose hardware address afw cannot see, because it sits behind another router. afw can flag it but not hold it.
- Containing a device that talks to more than 64 places, or to none yet.
- More than 64 holds at once.

### Limits

- **afw can only cut traffic that passes through it.** On a gateway that is everything leaving the device's network segment. On a single host it is only traffic to that host. Two devices on the same switch still reach each other directly; real isolation of those needs the switch or the Wi-Fi access point.
- **A device that changes its hardware address escapes** and shows up as a new device. [judgement] Malware rarely does this, because it also breaks the device's own connection, but it is possible.
- **Contain works by destination address.** A service that moves between addresses, as most cloud services do, will stop working for a contained device. It suits machines with fixed peers.
- **If the compromise is older than afw's first evidence,** the attacker's server may already be among the "usual" places. The list is shown before you confirm.
- IPv6 hardware addresses need the `ip` command to be installed.

## Doors

`afw doors`, or the Network view, lists every port of yours that **an outside address has completed a connection to** in the last two weeks.

It is built from proof only. afw does not scan you and does not guess from open sockets. So a port your router already closes never appears, and a port that is open but that nobody has found yet does not appear either. [judgement] On the internet of 2026 an open port is found within hours, so the second case is short-lived, but the list is evidence of exposure, not a guarantee of its absence.

When one of the doors is an admin or database port (the `sensitive_ports` list), afw asks once: lock it, or say it is meant to be open. It does not ask again.

### Locking a port

```
afw lock 22 -allow 203.0.113.7
afw lock 22 keep
afw lock 22 off
```

A locked port accepts new connections only from your own network, the never-blocked list and the outside addresses you listed (here or under `lock.allow`). This is the fix for the most repeated cause in the breach review: every observed case in the November Palo Alto attacks was a device with its management page open to the internet ([BleepingComputer](https://www.bleepingcomputer.com/news/security/palo-alto-networks-warns-of-fragnesia-flaw-exploited-in-pan-os-attacks/)).

A lock that shuts out its owner would be the defence turned on the defender, so:

1. **It refuses to start** if you run `afw lock` over SSH from an address the lock would turn away.
2. **It never cuts a connection that is already open.** The session you set it from stays up.
3. **It starts on trial** (10 minutes by default). The kernel removes it by itself, even if afw has crashed.
4. **It can only be kept with proof:** afw must have seen a new connection get through since the lock began. It shows you which address that was, so you can tell your own test from someone else's.
5. `afw panic` removes it with everything else.

Locks are off by default and are never applied in watch-only mode.

### Limits

- The listed addresses are shared by every locked port.
- A lock is by port number as the outside world sees it. On a gateway that forwards port 2222 to a machine's port 22, lock 2222.
- Addresses inside your own network always pass. A compromised inside device is what the device holds above are for.

## What was considered and not built

| Idea | Decision | Why |
|---|---|---|
| Hold a device automatically on proven evidence | Not built | A decoy touch is strong evidence, but the owner's own network scanner produces it too. An automatic hold on a false alarm cuts off a working machine with nobody watching. It may become an opt-in for devices not marked critical once this has run on real networks |
| Lock admin ports by default | Not built | It would lock out every owner who manages a machine from an address they have not listed yet |
| Let regular visitors through a lock automatically | Not built | afw cannot see whether a long SSH session ever logged in, so "regular" is not proof of "allowed". Regular outside users of a port are shown before you lock it instead |
| Patch alerts from the list of flaws known to be exploited | Not built | afw sees ports, not software versions. It would either warn about everything on port 443 or need an inventory you keep up to date by hand, which is the kind of chore that decays. The operating system's automatic updates do this job better |
| Flag unusually large uploads | Not built yet | It needs the kernel's per-connection byte counting, which is off by default ([kernel documentation](https://www.kernel.org/doc/html/latest/networking/nf_conntrack-sysctl.html)), several days of learning per device, and it would raise the alarm on every backup and photo sync. The November thefts it was meant for happened inside cloud accounts, which a network firewall cannot see |
