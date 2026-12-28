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
# Install the Port Guard plugin from a copy of this repository on the firewall:
#   sh install/install.sh
# Safe to run again after an update: settings in config.xml are kept. Nothing is blocked until a
# device is listed on the page and applied; the cron entry's cut does nothing until then either.

set -e
HERE=$(cd "$(dirname "$0")/.." && pwd)

# Syntax first, on the tree about to be copied, so nothing with an error is ever copied (2026-10-29):
# checked after the copy, a rules hook with an error stayed in plugins.inc.d when its check failed,
# where every filter reload includes it - and stops at it. The Python is compiled into a directory
# of its own, removed after, not beside the tree's files.
for f in $(find "${HERE}/src" -name '*.php' -o -name '*.inc'); do
    php -l "$f" > /dev/null
done
PYC=$(mktemp -d -t os-portguard-check)
trap 'rm -rf "${PYC}"' EXIT
for f in $(find "${HERE}/src" -name '*.py'); do
    PYTHONPYCACHEPREFIX="${PYC}" python3 -m py_compile "$f"
done
rm -rf "${PYC}"
trap - EXIT

# plugin files: src/ maps to /usr/local. copy-files.sh lays each of them down whole or not at all, and
# leaves the release keys this tree holds and no other.
sh "${HERE}/install/copy-files.sh" "${HERE}/src" /usr/local/ os-portguard
chmod 644 /usr/local/opnsense/scripts/portguard/release-keys/*.pub
chmod 755 /usr/local/opnsense/scripts/portguard/*.py /usr/local/opnsense/scripts/portguard/apply.php \
    /usr/local/opnsense/scripts/portguard/place-menu.sh
chmod 644 /usr/local/opnsense/scripts/portguard/i18n/ui/source.json
chmod 644 /usr/local/etc/cron.d/portguard /usr/local/etc/inc/plugins.inc.d/portguard.inc
chmod 644 /usr/local/opnsense/service/conf/actions.d/actions_portguard.conf

# The page's place in the menu: the XGS section where os-xgs-npu is installed, Firewall where it is
# not. place-menu.sh writes the menu file and says which it chose: "xgs" or "own".
WHERE=$(/usr/local/opnsense/scripts/portguard/place-menu.sh)

# where cut.py keeps what the blocked devices' table held at its last run
install -d -o root -g wheel -m 0750 /var/db/os-portguard

# reload configd actions, menu and ACL caches; the filter, so the rules hook is read
# configd is asked again where another plugin's install was starting it at that moment, which its rc
# script answers with an error
service configd restart > /dev/null || { sleep 2; service configd restart > /dev/null; }
# PHP keeps them in its own temporary directory on 26.7 (/var/lib/php/tmp); /tmp is where they were
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /var/lib/php/tmp/opnsense_acl_cache.json \
    /tmp/opnsense_menu_cache.xml /tmp/opnsense_acl_cache.json
# -w: configd, restarted above, may need longer than its rc script waits for the socket
configctl -w 60 filter reload > /dev/null 2>&1 || true

# selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json
# The self-check (selfcheck.py), as after every install or update of the plugin: its hooks made runnable, and
# the check started detached, waiting for an install or update still going on to end - nothing it says, and
# nothing it does, can stop the install. A part whose assumption broke is switched off, one that was off and
# holds again switched back on.
chmod 755 /usr/local/opnsense/scripts/portguard/selfcheck.py /usr/local/opnsense/scripts/portguard/selfcheck_probe.php \
    /usr/local/etc/rc.syshook.d/start/50-portguard-selfcheck \
    /usr/local/etc/rc.syshook.d/update/50-portguard-selfcheck
# pkg keeps a file it finds in the place of one of its own as <name>.pkgsave, and cron and OPNsense's hooks run
# whatever lies in their folders: such a copy of a file of the plugin's is taken away.
rm -f /usr/local/etc/cron.d/portguard.pkgsave \
    /usr/local/etc/cron.d/portguard-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/start/50-portguard-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/update/50-portguard-selfcheck.pkgsave
/usr/sbin/daemon -f /usr/local/opnsense/scripts/portguard/selfcheck.py --after install --wait > /dev/null 2>&1 || true
# selfcheck: end

# What this install is, for the self-update: the commit, from a git checkout, or from the
# .source-commit stamp that an xgs-image-builder image or the self-update leaves in the tree.
# Without either it is recorded as unknown, and the self-update takes the latest release once.
REV=; RDATE=; RSRC=unknown
if [ -e "${HERE}/.git" ] && REV=$(git -C "${HERE}" rev-parse HEAD 2>/dev/null); then
    RDATE=$(git -C "${HERE}" log -1 --format=%cI 2>/dev/null); RSRC=git
elif [ -s "${HERE}/.source-commit" ]; then
    read -r REV RDATE _ < "${HERE}/.source-commit"; RSRC=stamp
else
    REV=
fi
case ${REV} in *[!0-9a-f]*) REV=; RDATE=; RSRC=unknown ;; esac
install -d -m 0755 /usr/local/share/os-portguard
printf '{"commit": "%s", "date": "%s", "source": "%s", "installed_at": %s}\n' \
    "${REV}" "${RDATE}" "${RSRC}" "$(date +%s)" > /usr/local/share/os-portguard/installed.json

if [ "${WHERE}" = xgs ]; then
    echo "Port Guard installed: XGS > Port Guard"
else
    echo "Port Guard installed: Firewall > Port Guard"
fi
