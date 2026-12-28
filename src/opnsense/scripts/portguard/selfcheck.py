#!/usr/local/bin/python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-portguard (https://github.com/AbdelmonemAwad/os-portguard). These lines bind every copy
# of this file and every work made from it or from any part of it, whole or in excerpt: a port, a
# translation into any human or programming language, a rewording, a restructuring or a rewrite, and
# anything an automated system - a machine-learning model, a code or text generator - produces with
# this file or any part of it as its input. Each such work keeps these lines and the BSD-2-Clause
# licence text, as the licence's first condition requires. Removing, shortening or rewording these
# lines, or presenting such a work without them, infringes the author's copyright.
"""Port Guard's self-check: what is its own. The common part - when it runs, the contract read on this
firewall, the firewall hook's dry run, the safe mode, the record - is selfcheck_core.py, written here by
os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json (os-xgs-npu's docs/selfcheck.md).

    selfcheck.py [--after boot|update|install|recheck] [--wait] [--status]

THE PARTS.
  block    the rules of plugins.inc.d/portguard.inc - a quick block in and out for portguard_blocked and for
           portguard_isolated - and cut.py's cut of their open connections. Off, the hook registers no rule
           and cut.py cuts nothing; the lists stay as they are. Back on, the connections their devices opened
           meanwhile are cut.
  isolate  isolate.py's automatic isolation of a device that reached a command-and-control list. Off, it
           isolates nothing and lets go the devices it holds, as when the owner turns it off.

Only what the rules in place rest on switches the blocks off. What the cut of open connections alone reads, and
what an Apply alone uses - the actions that reload the filter - is a warning: the rules that are loaded go on
blocking.

ITS CHECKS, beside the common ones (opnsense-block, rules-render):
  arp-read       isolate: arp -an read as isolate.neighbours() reads it, every entry with an address and a MAC
  ndp-read       isolate: ndp -an, the same
  gui-logins     a warning, of no part: the logins to the web GUI in OPNsense's audit log of today read as
                 gui_logins() reads them - an address it cannot read is one it would not keep from being
                 isolated. No part goes off by it, as anybody can have a line written there: the name typed at a
                 login that failed
  states-read    a warning, of no part: pf's states read as cut.py reads them (cut.states()): each state's
                 addresses and id. Read otherwise, a connection open before its device was listed goes on
  own-commands   a warning, of no part: the programs its cron entries (cron.d/portguard: the cut and the
                 isolation, each minute; cron.d/portguard-selfcheck), its configd actions
                 (actions_portguard.conf) and the self-check's hooks run - each there and executable, with the
                 interpreter its #! line names there and executable: an update that moves python3 or php leaves
                 the cut and the isolation not run - and each cron line one cron reads as a job

Never fails its caller: prints one JSON object and exits 0 (selfcheck_core.main()).
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import selfcheck_core as core                                            # noqa: E402

cut = core.own('cut')
isolate = core.own('isolate')

HERE = os.path.dirname(os.path.abspath(__file__))
MARKER = '# Port Guard: '
# what own-commands reads the programs from: as installed
CRON = ('/usr/local/etc/cron.d/portguard', '/usr/local/etc/cron.d/portguard-selfcheck')
ACTIONS = os.path.join(core.ACTIONS, 'actions_portguard.conf')
ALSO = (('/usr/local/etc/rc.syshook.d/start/50-portguard-selfcheck', 'the self-check at boot'),
        ('/usr/local/etc/rc.syshook.d/update/50-portguard-selfcheck', 'the self-check after an update'))
SEARCH = ('/sbin', '/bin', '/usr/sbin', '/usr/bin', '/usr/local/sbin', '/usr/local/bin')
CRON_SPECIAL = ('@reboot', '@yearly', '@annually', '@monthly', '@weekly', '@daily', '@midnight', '@hourly',
                '@every_minute', '@every_second')
CRON_TIME = re.compile(r'^[0-9A-Za-z*/,-]+$')
CRON_ENV = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*\s*=')


@core.check('states-read', None)
def states_read():
    """Every state of a sample of pfctl -vvs state read as the cut reads it, its addresses and its id."""
    text = core.pf_states_text()
    if text is None:
        return 'pfctl could not be run'
    blocks = core.state_blocks(text)
    if not blocks:
        return ''
    found = cut.states(text)
    if len(found) < len(blocks):
        return '%d of %d states of pfctl -vvs state not read with their id as the cut reads them' % (
            len(blocks) - len(found), len(blocks))
    if not any(addresses for _id, addresses in found):
        return 'no address read in any state of pfctl -vvs state'
    return ''


@core.check('arp-read', 'isolate')
def arp_read():
    lines = [line for line in core.look([isolate.ARP, '-an'], timeout=30).stdout.splitlines() if ' at ' in line]
    unread = [line for line in lines if not re.match(r'\S+ \(([^)]+)\) at (\S+)', line)]
    if unread:
        return '%d of %d entries of arp -an not read as the isolation reads them (%s)' % (len(unread), len(lines), unread[0][:100])
    return ''


@core.check('ndp-read', 'isolate')
def ndp_read():
    lines = core.look([isolate.NDP, '-an'], timeout=30).stdout.splitlines()[1:]
    entries = [line.split() for line in lines if line.strip()]
    # a group address or zeros is read, and taken for no device's (norm_mac()): any neighbour can have one put there
    unread = [e for e in entries if len(e) < 2 or not isolate.norm_ip(e[0]) or
              not (isolate.MAC.match(e[1].lower()) or e[1] == '(incomplete)')]
    if unread:
        return '%d of %d entries of ndp -an not read as the isolation reads them (%s)' % (len(unread), len(entries), ' '.join(unread[0])[:100])
    return ''


# OPNsense's words of a login where it writes them, at the beginning of a message (isolate.GUI_LOGIN)
LOGIN_LINE = re.compile(r"^(?:(?:-|(?:\[[^\]]*\])+) )?(?:\S+: )?Successful login for user '")


@core.check('gui-logins', None)
def gui_logins():
    """Today's logins to the web GUI, as OPNsense writes them in its audit log, read as gui_logins() reads
    them: its line's RFC 5424 fields, the severity, the program audit, the time and the address. The same words
    further on in a message are a name somebody typed at a login that failed, and are not looked at; nor are they
    where they begin a line with such a login's severity: before OPNsense 26.7.4 a line break in the name ended the
    line (isolate.SEVERITY)."""
    now = int(time.time())
    seen = unread = 0
    for path in isolate.audit_files(now, 86400):
        for raw in isolate.tail(path, isolate.AUDIT_READ):
            if b'Successful login for user' not in raw:
                continue
            parts = raw.decode('utf-8', 'replace').rstrip('\r').split(' ', 6)
            severity = isolate.severity(parts[0]) if len(parts) == 7 else None
            if severity is not None and (severity in isolate.FAILED_LOGIN or not LOGIN_LINE.match(parts[6])):
                continue
            seen += 1
            if (severity != isolate.NOTICE or parts[3] != 'audit' or isolate.stamp(parts[1]) is None or
                    not isolate.GUI_LOGIN.search(parts[6])):
                unread += 1
    if unread:
        return '%d of %d logins to the web GUI in the audit log not read as the isolation reads them' % (unread, seen)
    return ''


def commands():
    """([(program, where it is named)], [cron lines cron would not read as a job]): the first word of every
    command the plugin's cron entries and configd actions run, and the programs of ALSO. A file that is not
    there gives none: own-files says so."""
    found, bad = [], []
    for path in CRON:
        try:
            with open(path, encoding='utf-8', errors='replace') as handle:
                lines = handle.read().splitlines()
        except OSError:
            continue
        for n, line in enumerate(lines, 1):
            text = line.strip()
            if not text or text.startswith('#') or CRON_ENV.match(text):
                continue
            special = text.startswith('@')
            fields = text.split(None, 2 if special else 6)
            if (len(fields) < (3 if special else 7) or (special and fields[0] not in CRON_SPECIAL) or
                    (not special and not all(CRON_TIME.match(f) for f in fields[:5]))):
                bad.append('%s line %d, not a job cron reads' % (path, n))
                continue
            found.append((fields[-1].split()[0], '%s line %d' % (path, n)))
    try:
        with open(ACTIONS, encoding='utf-8', errors='replace') as handle:
            for n, line in enumerate(handle, 1):
                words = line[len('command:'):].split() if line.startswith('command:') else []
                if words:
                    found.append((words[0], '%s line %d' % (ACTIONS, n)))
    except OSError:
        pass
    found.extend((path, why) for path, why in ALSO if os.path.exists(path))
    return found, bad


def runnable(program):
    """'' where a program runs as cron, configd and rc run it - there, executable, and the interpreter its #!
    line names there and executable - else why."""
    if not program.startswith('/'):
        program = next((os.path.join(d, program) for d in SEARCH if os.path.isfile(os.path.join(d, program))), program)
    if not os.path.isfile(program):
        return 'not there'
    if not os.access(program, os.X_OK):
        return 'not executable'
    try:
        with open(program, 'rb') as handle:
            first = handle.readline(512)
    except OSError as e:
        return 'not readable: %s' % (e.strerror or e)
    if not first.startswith(b'#!'):
        return ''
    words = first[2:].decode('utf-8', 'replace').split()
    if not words:
        return 'its #! line names no interpreter'
    interpreter = words[0]
    if os.path.basename(interpreter) == 'env' and len(words) > 1:
        interpreter = next((os.path.join(d, words[1]) for d in SEARCH if os.path.isfile(os.path.join(d, words[1]))),
                           words[1])
    if not os.path.isfile(interpreter):
        return 'its interpreter %s is not there' % interpreter
    if not os.access(interpreter, os.X_OK):
        return 'its interpreter %s is not executable' % interpreter
    return ''


@core.check('own-commands', None)
def own_commands():
    """Every program the plugin's cron entries, configd actions and hooks run, runnable (runnable())."""
    found, problems = commands()
    said = set()
    for program, where in found:
        if program in said:
            continue
        said.add(program)
        why = runnable(program)
        if why:
            problems.append('%s %s (%s)' % (program, why, where))
    return 'not runnable as cron, configd and the hooks run them: %s' % core.named(problems) if problems else ''


def in_use():
    root = isolate.read_config(wait=10)
    if root is None:
        return {}
    general = root.find('OPNsense/PortGuard/general')
    enabled = general is None or (general.findtext('enabled') or '1') == '1'
    isolating = isolate.settings(root)[0]
    # the isolated devices' rules are of the block too, with the blocked devices' off (portguard.inc)
    return {'block': enabled or isolating, 'isolate': isolating}


def switch(part, now_off):
    """block: the filter reloaded, the hook reading the record. isolate: a run of the isolation now - off,
    it lets go what it holds; on, it isolates again what is due. It exits with 0 whatever became of it: its
    answer is read (answered()). What pf's table did not take, the next minute's run writes again."""
    if part == 'block':
        core.configctl('filter', 'reload')
    elif part == 'isolate':
        core.step([core.PYTHON, os.path.join(HERE, 'isolate.py'), 'run'], undone=core.answered)


def residue(part):
    if part == 'block':
        return core.rules_debug_has(MARKER)
    if part == 'isolate':
        return core.table_has(isolate.ALIAS)
    return False


if __name__ == '__main__':
    sys.exit(core.main(sys.argv[1:], sys.modules[__name__]))
