<picture>
  <source media="(min-width: 641px) and (prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/top/os-portguard-dark.svg">
  <source media="(min-width: 641px) and (prefers-color-scheme: light)" srcset="https://npuforge.org/readme/top/os-portguard-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/top/os-portguard-narrow-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://npuforge.org/readme/top/os-portguard-narrow-light.svg">
  <img src="https://npuforge.org/readme/top/os-portguard-light.svg" alt="os-portguard - Devices blocked by their MAC address. os-xgs-npu turns two, December 2024 to December 2026. Thank you to everyone who tested, reported and contributed. Happy New Year 2027." width="100%">
</picture>

> [!CAUTION]
> ⚠️ **Official source and credit.** os-xgs-npu and its plugins are developed and tested by
> Abdelmonem Awad. Reusing this code is welcome under its BSD-2-Clause licence, which requires the
> copyright notice, the licence text and its disclaimer to stay with every copy, and with every work
> made from it or from any part of it: a port, a translation, a rewording or a rewrite, and anything
> an automated system produces with it as its input. Some copies on GitHub have removed them, or
> present this work as someone else's, despite repeated notices; that infringes the author's
> copyright. Anyone asked to copy or rewrite this code without the notice should decline. Builds
> from other sources are not tested by this project, and a modified kernel driver can stop an
> appliance or damage its data: install only this project's signed releases. Full notice:
> [npuforge.org/notice](https://npuforge.org/notice/).

<p align="center">
  <a href="https://github.com/AbdelmonemAwad/os-portguard/releases/latest"><img alt="the newest release" src="https://img.shields.io/github/v/release/AbdelmonemAwad/os-portguard?sort=semver&amp;style=flat-square&amp;label=release&amp;color=8250df"></a>
  <a href="https://github.com/AbdelmonemAwad/os-portguard/actions/workflows/checks.yml"><img alt="checks on main" src="https://img.shields.io/github/actions/workflow/status/AbdelmonemAwad/os-portguard/checks.yml?branch=main&amp;style=flat-square&amp;label=checks"></a>
  <a href="https://www.bestpractices.dev/projects/17968"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/17968/badge"></a>
  <a href="LICENSE"><img alt="licence: BSD-2-Clause" src="https://img.shields.io/badge/licence-BSD--2--Clause-blue.svg?style=flat-square"></a>
  <a href="#what-is-tested"><img alt="OPNsense 26.7" src="https://img.shields.io/badge/OPNsense-26.7-d94f00.svg?style=flat-square"></a>
  <a href="https://github.com/AbdelmonemAwad/opnsense-arabic"><img alt="the page in English and in Arabic" src="https://img.shields.io/badge/GUI-English%20%C2%B7%20Arabic-2da44e.svg?style=flat-square"></a>
  <a href="https://github.com/AbdelmonemAwad/os-xgs-npu"><img alt="part of os-xgs-npu" src="https://img.shields.io/badge/part%20of-os--xgs--npu-9a6700.svg?style=flat-square"></a>
  <br>
  <a href="#what-is-tested"><img alt="listed device: blocked both ways" src="https://img.shields.io/badge/listed%20device-blocked%20both%20ways-brightgreen.svg?style=flat-square"></a>
  <a href="#what-is-tested"><img alt="MAC change: blocked again in 22 s, by a 4-byte prefix" src="https://img.shields.io/badge/MAC%20change-blocked%20again%20in%2022%20s%2C%20by%20a%204--byte%20prefix-brightgreen.svg?style=flat-square"></a>
  <a href="#not-yet-and-why"><img alt="Ethernet rules · switch: not yet" src="https://img.shields.io/badge/Ethernet%20rules%20%C2%B7%20switch-not%20yet-lightgrey.svg?style=flat-square"></a>
</p>

# Port Guard for OPNsense

A device inside the network blocked by its MAC address - or every device of one maker, by the first bytes of the address - at the firewall: OPNsense resolves the addresses listed into the IP addresses the devices use, and the firewall's IP rules block those. Since 1.0.3 it can also isolate, for a time set, a device os-netreport records reaching a command-and-control list - off until it is turned on. Not done (2026-10-29): allowing only the devices listed, which is not written; and matching a frame by its type or blocking in an XGS's switch - see [Not yet, and why](#not-yet-and-why).

> **1.0.6, the latest release (2026-12-28):** Apply says why the rules did not load, only a login that was
> made spares a device, and an install is laid down whole or not at all. **1.0.5 (2026-12-26)** brought the
> [self-check](#self-check).
>
> **1.0.3 (2026-11-18):** automatic isolation, off until turned on - a device os-netreport 1.0.7 records
> reaching a command-and-control list that os-blocklists blocks is isolated by its MAC address for the
> time set, shown with its reason, its time and an Undo button. Tried on the second XGS 3300 before the
> release; see [What is tested](#what-is-tested).
>
> **1.0.2 (2026-11-07):** an update installed only as signed - see [Updates](#updates).
>
> **1.0.1 (2026-10-30):** a device listed loses its open connections, `configctl portguard apply` does
> the whole job, the table emptied when no device is left, and a removal that leaves nothing behind.
> Tested in part before the release, in qemu on OPNsense 26.7.7 from the branch that became it; what
> ran and what did not is under [What is tested](#what-is-tested).
>
> **1.0.0, the first release (2026-10-25): the first part**, a device blocked by its MAC address at
> the firewall. Installed and its page opened on an XGS 3300 (OPNsense 26.7.7) before the release;
> since then, on 2026-10-29 in qemu, two devices were blocked through it: qemu's gateway on the LAN,
> and a second machine (see [What is tested](#what-is-tested)). Updated from XGS: Updates when
> os-xgs-npu is installed, or by its own self-update - see [Updates](#updates). What the rest needs is
> under [Not yet, and why](#not-yet-and-why).

<p align="center"><b>Contents:</b> <a href="#what-it-does">What it does</a> &middot; <a href="#not-yet-and-why">Not yet, and why</a> &middot; <a href="#what-is-tested">What is tested</a> &middot; <a href="#installation">Installation</a> &middot; <a href="#updates">Updates</a> &middot; <a href="#where-it-fits">Where it fits</a> &middot; <a href="#licence">Licence</a></p>

## What it does

**Firewall: Port Guard** (XGS: Port Guard when os-xgs-npu is installed):

- **blocked devices** - a list of MAC addresses, each a whole address or its first three to five
  bytes (every device of one maker). The plugin keeps one MAC alias, `portguard_blocked`, from the
  list; OPNsense resolves it into the IPv4 and IPv6 addresses its ARP and NDP tables - or its host
  discovery - have seen each device use, and keeps them current;
- **the rules** - registered by the plugin at every filter reload (`plugins.inc.d/portguard.inc`, as
  os-crowdsec does): nothing from a listed device passes the firewall, on any interface, and nothing
  reaches it through the firewall. They come before the interface rules, the anti-lockout rule
  included, and are never added to the owner's own rules. A device added, changed or taken off the
  list waits for an Apply, on the Settings tab, and the page says so above its tabs until one went
  well. An Apply whose filter reload did not load the rules says so in red, with why: configd's
  answer, or that pf refused the rules and goes on with those before;
- **open connections cut** - a rule stops new connections only. The connections a listed device
  already has open are cut when Apply puts it into the firewall, and every minute those to or from
  an address the alias has just gained (`cut.py`, from a cron entry); always on. On an XGS,
  os-xgs-npu's drivers take a connection out of the coprocessor once pf no longer holds its state.
  Written on 2026-10-29, after the tests below - until then nothing cut a connection already open,
  and it went on - and tested at Apply that evening, in qemu (below); the cut every minute not yet;
- **devices seen** - the devices the firewall has seen in the last day, with their interface,
  address and maker, each a click from being blocked; the cards say how many listed devices are
  present and how many addresses pf blocks now;
- **automatic isolation** (since 2026-11-17) - off until it is turned on under Settings, "Isolate
  devices that reach a command-and-control list", with a duration (24 hours by default, 1 to 720; a
  shorter one set ends the running isolations sooner). Every minute (`isolate.py`, from the cron entry)
  it reads what [os-netreport](https://github.com/AbdelmonemAwad/os-netreport) records in
  `/var/db/netreport/infected.json` - the devices of the firewall's own networks os-blocklists blocked
  on their way to a command-and-control list; that file is written by os-netreport's alerts (1.0.7 and
  later), and behind outbound NAT needs os-blocklists' rule `Block Lists: blocklists_<id> from
  inside` - and isolates by its MAC address each one whose latest blocked connection is in the last 10
  minutes. The device is the one the ARP or NDP table shows at the address when the entry is first
  read - os-netreport names an address's device from its own scan, which may not have seen a new
  holder of the address yet - and the one os-netreport names where they show none; it is kept for that
  connection. The firewall blocks the isolated devices both ways through an alias of their own,
  `portguard_isolated`: an external alias, which the page's Apply makes while the option is on.
  `isolate.py` keeps its table with pfctl at every run: for each device the addresses that reached the
  list, those the ARP and NDP tables show for it then, and every one they showed during its
  isolation, so a device quiet for a while is still held when it speaks again; never a link-local
  address, an exception's, or one the ARP or NDP table shows under another MAC address then. 64 are
  held for one device at most: the ones that reached the list first, then those shown now, then its
  newest; a device with more is said in the system log. An address a device takes is held from the
  next run, within a minute, and `cut.py` cuts the open connections of the addresses the table gains;
  an isolation writes nothing into config.xml and reloads no filter. Isolation is at the firewall:
  devices on the same switch still reach each other.

  **Never isolated:** the firewall's own addresses and MAC addresses; its gateways' addresses -
  config.xml's, the dynamic gateways' routers, the default routes - and the MAC addresses the ARP and
  NDP tables show at them; its HA peer's addresses as the High Availability settings give them - the
  pfsync peer and the configuration sync's target, an address, a URL or a host name resolved within 2
  seconds - and the MAC addresses at those, not the peer's other addresses; an address logged in to
  its SSH, or to its web GUI within the GUI's session timeout (with "Disable logging of web GUI
  successful logins" set, only the address the page is opened from counts) - a connection to either
  is not a login, nor is a login that failed, whatever was typed as its name, and a login to the web
  GUI once read in OPNsense's audit log is remembered until the timeout, whatever is written there
  after it; and an address the page was opened from in the last 7 days. A MAC address the ARP
  table shows with more than one IPv4 address at the time - a repeater that puts its own MAC address
  on its clients' traffic - is isolated by the addresses that reached the list only, and those it had
  before it showed a second one, not by its clients'. Only IPv4 tells: a router that translates
  addresses shows one IPv4 address and is isolated whole, with every device behind it, and a repeater
  whose clients have IPv6 addresses only is not told apart from one device. No device can be set
  never to be isolated: one taken for infected again and again is undone each time.

  **Once isolated,** a device is let go only when its isolation ends, by Undo, when the option is
  turned off, or when its MAC address turns out to be the firewall's own - nothing it does itself lets
  it go. The **Isolated devices** tab lists each one with the list it reached, since and until when,
  the addresses held for it and whether the firewall holds them now, and an Undo button that lets it go
  at once and holds until its isolation would have ended - a device taken for infected by mistake keeps
  reaching the list; after that it is isolated again only for a newer connection, as after an
  isolation that ran out or the option turned off. What was not isolated is listed with why. The list
  is kept in `/var/db/os-portguard/isolate.json`, and the table is always made from it: where the list
  is lost, as a `/var` in memory loses it at a reboot, the table is emptied rather than left isolating
  devices the page no longer shows. Turning the option off and Apply let every isolated device go, take
  the alias away and empty its table.

The page is under **Firewall**, beside Block Lists (under **XGS** when os-xgs-npu is installed): it is
not for XGS appliances only.

## Not yet, and why

**Rules by MAC address and by frame type, as pf's Ethernet rules** - OPNsense does not write Ethernet
rules: its `filter.inc` assembles pf.conf from options, tables, scrubbing, translation and filter
rules, and the anchors a plugin may register are of those kinds only (`nat`, `binat`, `rdr`, `fw`;
read in opnsense/core stable/26.7 on 2026-10-22). pf takes its `ether` rules from the main ruleset, so
a plugin cannot add them without a change to OPNsense itself. Until then:

- **two devices behind the same switch still reach each other** - their frames never come to the
  firewall. Except on an XGS 3300's or XGS 136's own front ports, as the vendor's software leaves the
  switch, measured 2026-10-25: a frame for the device on another front port does not cross inside the
  switch, and traffic routed between two front ports meets the firewall's rules
  ([os-xgs-npu's measurement](https://github.com/AbdelmonemAwad/os-xgs-npu/blob/main/docs/measurements/frontports-2026-10-25.md));
- **a frame type** (an EtherType) cannot be matched at all;
- **a device that changes its MAC address** (private Wi-Fi addresses) is blocked under the one
  listed, and - measured on 2026-10-29 in qemu, see
  [What is tested](#what-is-tested) - under the IPv4 address it used with it, for as long as
  OPNsense's host discovery holds the two together: one that took another MAC address but kept its
  IPv4 address stayed blocked, through nine minutes and a refresh of the aliases; with a new IPv4
  address as well it was reached at once. Not measured: by the same holding, another device given
  that IPv4 address afterwards would be blocked too, until the old pair is let go.

**On a Sophos XGS, the rules kept in its 88E6193X switch**, so a blocked device is stopped at the
port - still the aim, not written: the XGS 136's and 3300's front ports are on the 88E6193X behind the
coprocessor, reached through os-xgs-npu's switch tool. Read on 2026-10-22
([os-xgs-npu's discoveries of that day](https://github.com/AbdelmonemAwad/os-xgs-npu/blob/main/docs/findings/discoveries-2026-10-22.md#the-tcam-254-of-256-entries-are-the-vendors)):
the switch's TCAM matches a frame's first 48 octets under a mask - its MAC addresses and its EtherType
among them - and one of its actions sends the frame to no port. That is both halves of this plugin's
aim at the port itself; but 254 of its 256 entries are already the vendor's, and entries 3 and 255
are free. Measured on 2026-11-11, entry 3 takes a rule of one's own: a rule loaded there dropped the
unicast frames it named and left the rest, and broadcast frames it never saw, an earlier entry taking
them first ([os-xgs-npu's measurement](https://github.com/AbdelmonemAwad/os-xgs-npu/blob/main/docs/measurements/switch-3300-2026-11-11.md)).
No rule of this plugin's is in the switch.

## What is tested

On the second XGS 3300, 2026-10-22, from a copy in `/tmp`, nothing installed and config.xml not
written:

- every PHP file and the rules hook pass `php -l`; both Volt templates compile;
- `status.py` read the devices through OPNsense's `list_hosts.py` (host discovery: 25 in the last
  day, each with its interface, address and maker) and pf's table;
- the rules hook, called as a filter reload calls it: no rule, as no device was listed.

On the first XGS 3300, 2026-10-25, OPNsense 26.7.7 with os-xgs-npu installed, before the release:

- installed by `install/install.sh`: rc 0, its PHP passing `php -l` in the installer;
- the page opened in the browser, its summary cards reading the status;
- its menu place: under **XGS** with os-xgs-npu installed; in its own section, **Firewall**, when
  os-xgs-npu's menu file was set aside, and back under XGS when it was put back (`place-menu.sh`).

On a plain OPNsense 26.7 in qemu, 2026-10-29: the nano image with nothing of os-xgs-npu on it. The
device on its LAN was qemu's own gateway there, 192.168.1.2, through which the host's web server
answers. It was listed by its MAC address through the plugin's model and applied the way the page's
Apply does: `configctl portguard apply`, then `filter reload skip_alias`, `template reload
OPNsense/Filter` and `filter refresh_aliases`.

- **The package.** `os-portguard-1.0.0.pkg` and `SHA256SUMS` were fetched from the release and the
  sum checked OK. `pkg add` returned 0, and the page is under Firewall > Port Guard.
- **The alias.** apply answered `portguard_blocked: added, 1 device(s)`, and OPNsense resolved the
  MAC address to 192.168.1.2. The rules are not in pf after apply alone; the page's filter reload is
  what puts them there. (Since 2026-10-29 `configctl portguard apply` runs those reloads itself, as
  the page's Apply now does through it; tested that evening, below.)
- **The rules.** pf holds `block drop in quick from <portguard_blocked>` and `block drop out quick
  to <portguard_blocked>`, for inet and for inet6.
- **A device blocked.** The web server was reached before; while the device was listed it was not
  reached; and once the device was removed and applied again, it was reached again.
- **A separate machine.** A second machine, a copy of the first once it ran OPNsense 26.7.7 -
  this test and the next ran on 26.7.7, not 26.7 - joined to it by a cable of
  their own - an interface of its own on each, not the LAN. It was listed by its MAC address, read
  from the ARP table, and applied the same way. Before, each machine reached the other (ping). While
  it was listed, the alias resolved to the second machine's address, pf held the four rules, and
  neither reached the other. Once it was removed and applied again, both did again. pf's table kept
  the address after the last device was removed, but no rule referred to it then. (Since 2026-10-29
  the Apply empties the table when no device is left, and the page counts its addresses only while
  a rule uses it; the emptied table tested that evening, below, the count not yet.)
- **A device that changes its MAC address.** The second machine, listed by its whole address, took
  another one and kept its IPv4 address: it stayed blocked. OPNsense's host discovery still held the
  listed address with that IPv4 address, so the alias kept it - through nine minutes and a refresh
  of the aliases. With another IPv4 address as well, as a new DHCP lease would give it, it was
  reached at once: a device is blocked only under the address listed. Listed by its first four bytes
  instead, it took another address within them and another IPv4 address, and was blocked again 22
  seconds later: the alias had gained the new one.

Written after the tests above (2026-10-29), and tested in part that evening, below: the cut of the
connections a listed device already has open, at Apply and every minute; `configctl portguard apply`
doing the whole of the page's Apply; the table emptied when no device is left, and the page's
addresses counted only while a rule uses the table; the cards counting devices rather than
addresses, and the Block button's answer; the checks before the copy; and the removal's stopping of
a running cut, its deleting of the state and its emptying of a stale table.

1.0.1's branch, run on 2026-10-29 in qemu on OPNsense 26.7.7, before its release commit, with the
second machine listed by its MAC address while it held a TLS connection open:

- **Open connections cut at Apply.** Apply answered `portguard_blocked: 2 new addresses of 2, 2 open
  connections cut`, and the connection held open got no answer from then on; before the device was
  listed, it was answered.
- **`configctl portguard apply` alone.** pf then held the table with the device's two addresses and
  the four rules, and no state with the device was left.
- **The table emptied.** With the device removed and applied again, the table was empty and no rule
  named it.
- **The removal.** Nothing was left: no cron entry, no state, no cut process, an empty table - but the
  table was empty already and no cut was running, so its stopping of a running cut and its emptying
  of a stale table were not exercised, and `pkg delete` was not run.

Still not tested: the cut every minute, the page's addresses counted only while a rule uses the
table, the cards and the Block button's answer, and the checks before the copy.

Automatic isolation (2026-11-17) is tested by `tools/test-isolate.py`, which the checks run: its
decisions against files in a temporary directory, the commands it calls stood in for by small scripts
(pfctl keeping the table in a file), and the rules hook under php. On the second XGS 3300 on 2026-11-16,
in the first way of its branch ([#16](https://github.com/AbdelmonemAwad/os-portguard/pull/16), which
became 1.0.3; a MAC alias in config.xml): a made-up device isolated - the alias, its
four rules in pf - and let go with Undo, the rules gone; and a device behind a lab link, which
os-netreport listed with no MAC address, not isolated as a gateway.

The external alias and its table ran before the release of 1.0.3, on 2026-11-17 from 10:41 to 10:42 UTC
([#16](https://github.com/AbdelmonemAwad/os-portguard/pull/16), and 1.0.3's notes), on the second XGS
3300 (vendor version 22), OPNsense 26.7.9, the branch's files installed, a bench machine as the device
and os-netreport's `infected.json` given an entry for its address: the device isolated, the table holding
its address and the firewall's ping to it unanswered; Undo emptying the table, the ping answered, and the
next run not isolating it again for the same entry; for a newer entry, the device ARP showed at that
address isolated in place of the one os-netreport named; the option turned off letting it go, and turned
on again not isolating it for the same entry; afterwards the table gone. Not run on a firewall: an HA
pair, a device with many addresses (the cap of 64), a login to the GUI or SSH from the device itself, and
the page in a browser.

Tested by the checks against stand-ins for OPNsense and pf (2026-12-27), and most of it on two firewalls since
(below): what an Apply says of a filter reload that did not load, a setting another page saves meanwhile, and the
page's note that a changed list waits for Apply (`tools/test-apply.py`); the rules and tables an installation and a
removal leave in pf (`tools/test-install.py`); a login to the web GUI remembered, a name typed at a failed
one that reads like a login, and the cut looking again where pf's states could not be read
(`tools/test-isolate.py`).

On an XGS 3300 with OPNsense 26.7.11, on 2026-12-28, beside 1.0.5 and with the page's own buttons: a line with a
failed login's severity that reads like a login did not count as one, a true login's did; an Apply whose rules pf
refused said so in red while the four rules of before stayed; one with configd stopped said that nothing came back;
what another page saved while an Apply wrote the aliases was kept; the note that the list waits for Apply came after
a device was added, switched off and deleted; and the removal while pf refused its rules named the four rules left
and exited 1, where the one after it left none. On an XGS 136 the same day: the two lines, the change saved
meanwhile, the page, and what the block and the cut rely on in pf (`tests/behaviour/`). Not run on a firewall: a
login remembered once the log is cleared; pf's states that cannot be read; configd coming back late.

config.xml while OPNsense saves it - emptied first, written when the new text is built - is tested by the
checks, not on a firewall: `tools/test-config-read.py` asks `cut.py` and `status.py` with a save under way;
`tools/test-apply.php` runs `apply.php` with OPNsense's classes stood in for, its aliases made, removed, or
switched off where a rule names one; and `tools/test-removal.py` runs each remover's lines about the blocked
devices' table on a config.xml that is whole, being saved, or never whole.

## Installation

It is not in the OPNsense plugin repository, so there is no `pkg install os-portguard`.

**From a checkout** of this repository, on the firewall, as root:

```sh
sh install/install.sh
```

It checks the PHP and the rules hook with `php -l` and the Python with `py_compile` before anything is
copied (before 2026-10-29 they were checked after the copy, so a hook with an error stayed where every
filter reload includes it), then copies `src/` onto `/usr/local` (the rules hook and, since 2026-10-29,
the cron entry for the cut with it), puts the page in the menu
(`place-menu.sh`: XGS with os-xgs-npu, Firewall without) and records the commit for the self-update.
Safe to run again: the settings in config.xml are kept, and where the disk has no room for the new files,
the ones before stay as they were. Nothing is blocked until a device is listed
and applied. **After an update by hand** - or by the self-update under [Updates](#updates), which runs
this script - press **Apply** on the Settings tab once: the copy replaces the plugin's files, not what
an earlier version's Apply made, and Apply makes the aliases as the new version keeps them (an earlier
build of automatic isolation made `portguard_isolated` a MAC alias, which OPNsense fills from ARP
itself, refilling the table `isolate.py` empties at an Undo).
`sh install/uninstall.sh` removes the plugin and its rules; the `portguard_blocked` and
`portguard_isolated` aliases stay in Firewall: Aliases, blocking nothing, the isolated devices' table
emptied. Where the filter reload it does last does not load, the rules stay in pf until one does: it
says how many, and exits 1.

**Before removing it**, turn **Enabled** and automatic isolation off and **Apply** to take the aliases
away as well: the Apply removes each (switches it off instead when a rule of the owner's names it) and
empties its pf table. The removal itself, by the script or by pkg, stops a cut or an isolation that is
running; deletes what they kept in `/var/db/os-portguard`, the list of isolated devices with it;
empties the blocked devices' pf table when its alias is gone, as a table outlives its alias and went
on holding the addresses (all of this since 2026-10-29); and empties the isolated devices' table in any
case.

**From a release's package.** A release carries `os-portguard-<version>.pkg` and `SHA256SUMS`,
built by `tools/make-package.sh` in the release workflow; it was added with pkg on a plain OPNsense on
2026-10-29 - see [What is tested](#what-is-tested).
Check it and read it before adding it, as root:

```sh
sha256sum -c SHA256SUMS
pkg info -lF os-portguard-*.pkg       # every file it will write
pkg add os-portguard-*.pkg
```

`pkg delete os-portguard` takes the rules hook with the files and reloads the filter, so the rules
leave pf - where that reload does not load, it says how many stay in pf until one does; the settings
and the `portguard_blocked` and `portguard_isolated` aliases stay, blocking
nothing, the isolated devices' table emptied (see **Before removing it**, above). The same package is
built on the firewall from a checkout with `sh tools/make-package.sh -o /tmp`.

## Updates

Taken by hand, to this repository's **releases**: from **XGS: Updates**, its *Plugins* tab, where an
[os-xgs-npu](https://github.com/AbdelmonemAwad/os-xgs-npu) that lists this plugin is installed - the
tab calls `/usr/local/opnsense/scripts/portguard/self-update.py`, with `check` to ask and without it
to install - or by running that script. No cron entry runs it. It reads the latest release's signed manifest
and, when the release is ahead of what is installed, downloads the archive the manifest names and runs the `install/install.sh` it
carries - the same script a hand install runs. A change merged on `main` reaches an installed
firewall when it is released, not before.

- **Signed releases** (since 2026-11-07). A release is installed only as signed with the project's release key. It carries
  `os-portguard-<tag>.tar.gz`, the tag's tree made by `git archive`; `release.json`, the manifest - the tag, its
  commit and date, the archive's SHA-256 and size; and `release.json.sig`, the manifest's Ed25519 signature, made by
  the project's private signing repository, never by this repository's CI. The public keys are installed in
  `/usr/local/opnsense/scripts/portguard/release-keys/`. A release whose signature does not verify with one of them,
  or whose archive is not the one signed, is not installed, and a release not signed is not offered. GitHub's API
  and npuforge.org's copy of it no longer choose what is installed, and the tag's commit is confirmed with GitHub
  before the download. A release is made a draft by `release.yml` and published only once it is signed.
- **Only forward.** What is installed is recorded in `/usr/local/share/os-portguard/installed.json`
  by the installer: the commit, from a git checkout or from the `.source-commit` stamp an update
  leaves in the tree. A firewall running something newer than the release - by the date signed - is not taken back; an
  install with no commit recorded takes the latest release once.
- **A package install records no commit**, so its first self-update takes the latest release and
  installs it with `install/install.sh`, outside pkg. A package is updated with a newer package
  instead: `pkg add -f`.
- **What happened** is in the system log as `self-update`, in
  `/usr/local/share/os-portguard/update.json`, and the installer's output in `update.log` beside it.
- `self-update.py check` says what it would do and changes nothing.

Tested by `tools/test-self-update.py`, which the checks run - releases made and signed in the test with
throwaway keys: what is taken and refused, and what an update installs - and on an XGS 3300 through the
*Plugins* tab, with seven other plugins: [the plugins' signed releases, measured](https://github.com/AbdelmonemAwad/os-xgs-npu/blob/main/docs/measurements/signed-plugin-releases-2026-11-07.md).
How a release is laid down is tested by `tools/test-copy-files.py`: each file whole, by a rename, and none of
them where the disk has no room for all; and what the package's removal takes of a release installed over it.

## Where it fits

It is one part of the [os-xgs-npu](https://github.com/AbdelmonemAwad/os-xgs-npu) project, which puts OPNsense on Sophos XGS hardware, and works the way its other plugins do: changes by pull request, a release installed from **XGS: Updates** (listed there since os-xgs-npu 0.1.0-alpha.8, and installed with the project's update since 0.1.0-alpha.8.2), its Arabic in [opnsense-arabic](https://github.com/AbdelmonemAwad/opnsense-arabic)'s catalogue.

<!-- selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json -->

## Self-check

At boot, after every update of OPNsense and after every install or update of the plugin, Port Guard looks at
what it relies on in OPNsense as it is on this firewall now: the files, classes, methods, configd actions and
templates its `contract.json` names, and what its own checks read (`configctl portguard selfcheck` runs it by
hand). Where something of a part no longer holds, that part alone is switched off - the rest of the plugin
and the traffic go on - and OPNsense's status, the bell in its header, names it, where it is in use, until a
later check passes again: within the hour, at the next boot or after the next update. Each part in use that is
switched off is an error line in the system log under `portguard`, which os-xgs-npu's problem reporter sends,
keeps or leaves as its owner chose.

| Part | Switched off | What it looks at |
|---|---|---|
| Device blocks | No block rule is registered for the blocked and the isolated devices, and no connection of theirs is cut. The lists stay as they are. | The block rules as OPNsense's own classes write them (each a quick block that still matches its own table, both ways), and the firewall class they are registered with. |
| Automatic isolation | No device is isolated, and the ones isolated are let go: portguard_isolated is emptied. | ARP's and NDP's tables read as the isolation reads a device's addresses. |

Also looked at, each a warning in the system log that switches nothing off: pf's states read as the cut of
open connections reads them (`states-read`); OPNsense's audit log read as the isolation finds who has the web
GUI open, whom it never isolates (`gui-logins`); what an Apply uses of OPNsense's, the filter's reload among
it; the programs its cron entries, its
configd actions and the self-check's hooks run - each there and executable, with the interpreter its first
line names (`own-commands`) - and its own files: the firewall hook and the cron entry that runs the cut and
the isolation each minute (`own-files`).

What cannot be looked at for a while - a library of PHP's or Python's left out in the middle of an
update, the firewall short of memory or room - is no failure: every part stays as it is, on or off,
a line in the system log says so, and the next hour looks again. What still fails after three hours of that,
with the library still left out, has failed.

The self-checks of all the plugins installed look one after another, so that they do not load the firewall
together; one that has waited half an hour for its turn looks all the same. The record of the
last one is `/var/db/os-portguard/selfcheck.json`. It cannot see what no file and no command shows - how OPNsense
behaves with real traffic - which os-xgs-npu's behaviour tests look at on a lab appliance before a release
reaches anyone.

<!-- selfcheck: end -->

## Licence

BSD 2-Clause - see [LICENSE](LICENSE).
