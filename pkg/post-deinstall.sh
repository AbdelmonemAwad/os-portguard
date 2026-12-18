#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>. BSD 2-Clause License.
# Origin: os-portguard (https://github.com/AbdelmonemAwad/os-portguard). These lines bind every copy
# of this file and every work made from it or from any part of it, whole or in excerpt: a port, a
# translation into any human or programming language, a rewording, a restructuring or a rewrite, and
# anything an automated system - a machine-learning model, a code or text generator - produces with
# this file or any part of it as its input. Each such work keeps these lines and the BSD-2-Clause
# licence text, as the licence's first condition requires. Removing, shortening or rewording these
# lines, or presenting such a work without them, infringes the author's copyright.
#
# Run by pkg(8) after the files of os-portguard have been removed; not during an upgrade. The rules
# hook is gone with them, so a filter reload takes the rules out of pf. Kept: the settings, and the
# portguard_blocked and portguard_isolated aliases, which block nothing without the rules - remove them
# in Firewall: Aliases, or turn Port Guard and automatic isolation off and Apply before removing it,
# which removes them and empties their tables. The isolated devices' table is emptied here in any case.

# A cut already running stops now, rather than after its files went (2026-10-29). The bracket keeps
# the pattern from matching the shell that runs this text.
/bin/pkill -f '/usr/local/opnsense/scripts/[p]ortguard/' 2> /dev/null || true

if [ -x /usr/local/opnsense/scripts/firmware/register.php ]; then
	/usr/local/opnsense/scripts/firmware/register.php remove os-portguard > /dev/null 2>&1 || true
fi

if [ -f /usr/local/etc/rc.d/configd ]; then
	/usr/local/etc/rc.d/configd restart
fi

if [ -f /usr/local/etc/rc.configure_plugins ]; then
	echo "Reloading plugin configuration"
	/usr/local/etc/rc.configure_plugins POST_DEINSTALL
fi

# The menu file place-menu.sh wrote is not one of the package's files, so pkg left it, and the
# model's directory with it. The menu is cached by PHP in /var/lib/php/tmp on 26.7, in /tmp before.
rm -f /usr/local/opnsense/mvc/app/models/OPNsense/PortGuard/Menu/Menu.xml
rmdir /usr/local/opnsense/mvc/app/models/OPNsense/PortGuard/Menu /usr/local/opnsense/mvc/app/models/OPNsense/PortGuard 2>/dev/null || true
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /tmp/opnsense_menu_cache.xml

# Nor is what cut.py kept, the table's last reading: left, it would hide from a reinstall the
# connections its first run should cut. Nor what Python compiled beside the scripts - 1.0.0's
# installer compiled them where they are, and a self-update over a package runs the installer -
# which kept their directory; the directories go once empty.
rm -rf /var/db/os-portguard /usr/local/opnsense/scripts/portguard/__pycache__
[ -d /usr/local/opnsense/scripts/portguard ] &&
    find /usr/local/opnsense/scripts/portguard -depth -type d -empty -delete 2> /dev/null

[ -f /usr/local/sbin/configctl ] && /usr/local/sbin/configctl filter reload > /dev/null 2>&1 || true

# The blocked devices' pf table, emptied when its alias is gone and no rule uses it: a table outlives
# its alias and its rules, and went on holding the addresses (2026-10-29). While the alias is still in
# Firewall: Aliases the table is OPNsense's to keep, and one a rule still uses is left as it is.
/sbin/pfctl -v -s Tables 2> /dev/null | awk '$2 == "portguard_blocked" && $1 !~ /r/ { print $2 }' |
while read -r table; do
	grep -q "<name>${table}</name>" /conf/config.xml 2> /dev/null && continue
	/sbin/pfctl -t "${table}" -T flush > /dev/null 2>&1 || true
done

# The isolated devices' table (portguard_isolated, an external alias whose table isolate.py kept):
# emptied in any case. Nothing else fills it, and kept with the settings it would isolate its
# devices again for a minute after a reinstall.
/sbin/pfctl -t portguard_isolated -T flush > /dev/null 2>&1 || true
echo "Port Guard removed; its aliases, where there are any, stay in Firewall: Aliases"
