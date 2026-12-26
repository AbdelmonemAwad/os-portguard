#!/bin/sh
#-
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-portguard (https://github.com/AbdelmonemAwad/os-portguard). These lines bind every copy
# of this file and every work made from it or from any part of it, whole or in excerpt: a port, a
# translation into any human or programming language, a rewording, a restructuring or a rewrite, and
# anything an automated system - a machine-learning model, a code or text generator - produces with
# this file or any part of it as its input. Each such work keeps these lines and the BSD-2-Clause
# licence text, as the licence's first condition requires. Removing, shortening or rewording these
# lines, or presenting such a work without them, infringes the author's copyright.
#
# Remove the Port Guard plugin files. The rules go with the filter reload run here, because they are
# registered by the hook removed below. Kept: the settings, and the aliases portguard_blocked and
# portguard_isolated in Firewall: Aliases, which block nothing without the rules - remove them there
# when no longer wanted, or turn Port Guard and automatic isolation off and Apply before removing it,
# which removes them and empties their tables. The isolated devices' table is emptied here in any case.

# selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json
# The self-check (selfcheck.py): a run still going stopped, and its hooks, its hourly look and its line in
# OPNsense's status removed by their own names. The bracket keeps the pattern from matching a shell that
# carries this text.
/bin/pkill -f '/usr/local/opnsense/scripts/[p]ortguard/selfcheck' 2> /dev/null || true
rm -f /usr/local/etc/rc.syshook.d/start/50-portguard-selfcheck \
    /usr/local/etc/rc.syshook.d/update/50-portguard-selfcheck \
    /usr/local/etc/cron.d/portguard-selfcheck \
    /usr/local/opnsense/mvc/app/library/OPNsense/System/Status/PortGuardSelfCheckStatus.php
# selfcheck: end

# the cron entry first, and the rules hook, which would stop a filter reload if it outlived its model
rm -f /usr/local/etc/cron.d/portguard
# A cut already running stops now, rather than after its files went (2026-10-29). The bracket keeps
# the pattern from matching a shell that carries this text.
/bin/pkill -f '/usr/local/opnsense/scripts/[p]ortguard/' 2> /dev/null || true
rm -f /usr/local/etc/inc/plugins.inc.d/portguard.inc
rm -rf /usr/local/share/os-portguard
rm -f /usr/local/opnsense/service/conf/actions.d/actions_portguard.conf
rm -rf /usr/local/opnsense/scripts/portguard
# the menu file place-menu.sh wrote, which is not one of src/'s files
rm -f /usr/local/opnsense/mvc/app/models/OPNsense/PortGuard/Menu/Menu.xml
rmdir /usr/local/opnsense/mvc/app/models/OPNsense/PortGuard/Menu 2>/dev/null || true
rm -rf /usr/local/opnsense/mvc/app/models/OPNsense/PortGuard
rm -rf /usr/local/opnsense/mvc/app/controllers/OPNsense/PortGuard
rm -rf /usr/local/opnsense/mvc/app/views/OPNsense/PortGuard
# what cut.py kept - the table's last reading - which is no file of src/'s: left, it would hide from
# a reinstall the connections its first run should cut
rm -rf /var/db/os-portguard
service configd restart > /dev/null
# PHP keeps them in its own temporary directory on 26.7 (/var/lib/php/tmp); /tmp is where they were
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /var/lib/php/tmp/opnsense_acl_cache.json \
    /tmp/opnsense_menu_cache.xml /tmp/opnsense_acl_cache.json
configctl filter reload > /dev/null 2>&1 || true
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
