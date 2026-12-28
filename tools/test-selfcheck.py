#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-portguard (https://github.com/AbdelmonemAwad/os-portguard). These lines bind every copy
# of this file and every work made from it or from any part of it, whole or in excerpt: a port, a
# translation into any human or programming language, a rewording, a restructuring or a rewrite, and
# anything an automated system - a machine-learning model, a code or text generator - produces with
# this file or any part of it as its input. Each such work keeps these lines and the BSD-2-Clause
# licence text, as the licence's first condition requires. Removing, shortening or rewording these
# lines, or presenting such a work without them, infringes the author's copyright.
"""Port Guard's own self-check (src/opnsense/scripts/portguard/selfcheck.py) and what its safe mode switches
off, with stand-ins and no OPNsense; the common part is tools/test-selfcheck-core.py's.

  - the blocks' rules and the dry run's samples as opnsense/core 26.7's own Firewall classes wrote them
    (tools/fixtures/selfcheck-rules-26.7.json) pass the common judgement, each matching its own table;
  - states-read and gui-logins, warnings, and arp-read and ndp-read on what FreeBSD and OPNsense 26.7 print, passing,
    and on lines they cannot read, failing; an entry that a neighbour put into the NDP table, and a login that failed with
    the words of one that did not as its name, fail nothing, nor does one whose name breaks the line, and no part goes
    off by the logins;
  - in use: the blocks while Port Guard is on, the isolation while it is turned on; switch() and residue();
  - cut.py cuts nothing while the blocks are off, nor the isolated devices' while the isolation is off, and
    cuts once they are back what a listed device opened meanwhile;
  - status.py and isolate.py's list say which part is switched off, where it is in use, and of which this, or
    switching it on again, is not done yet: the page says each in its own words;
  - isolate.py isolates nothing and lets go what it holds while the isolation is off, and the system log says
    the self-check let them go;
  - every block rule of a direction written commented out, as OPNsense writes a rule it cannot place
    (os-xgs-npu issue 1286): unplaced() names the direction, in or out, rules-render fails and the blocks go
    off; one among others written, an owner's, fails nothing;
  - own-commands: the programs the plugin's cron entries, configd actions and the self-check's hooks name are
    its own files, each with an interpreter OPNsense has; in a made-up tree one not there, not executable, or
    whose interpreter is gone fails, and so does a cron line that is not a job;
  - with PHP: the hook registers no rule while the blocks are off, and keeps what it caught.

    python3 tools/test-selfcheck.py
"""
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'src', 'opnsense', 'scripts', 'portguard'))
import cut                                                               # noqa: E402
import isolate                                                           # noqa: E402
import selfcheck                                                         # noqa: E402
import selfcheck_core as core                                            # noqa: E402
import status                                                            # noqa: E402

FAILED = []
WORK = tempfile.mkdtemp(prefix='portguard-selfcheck-')


def ok(cond, what):
    print('%s %s' % ('ok  ' if cond else 'FAIL', what))
    if not cond:
        FAILED.append(what)


# ----------------------------------------------------------- the rules as OPNsense 26.7 writes them
with open(os.path.join(ROOT, 'tools', 'fixtures', 'selfcheck-rules-26.7.json'), encoding='utf-8') as handle:
    RENDERED = json.load(handle)['rules']
bad = [(r['conf'].get('descr'), core.judge(r)) for r in RENDERED if core.judge(r)]
ok(not bad and len(RENDERED) == 10, 'the hook\'s 8 rules and the 2 samples, as core 26.7 writes them, pass the judgement %s' % bad[:2])
lines = [line for r in RENDERED for line in r['text'].splitlines() if line and not line.startswith('#')]
ok(all(('<portguard_blocked>' in line) != ('<portguard_isolated>' in line) for line in lines),
   'each line written matches one of its two tables')

# ----------------------------------------------------------------------------------- the readings
STATES = ('all tcp 192.0.2.10:50123 -> 198.51.100.7:443       ESTABLISHED:ESTABLISHED\n'
          '   [1:2 +4] wscale 7  [3:4 +5] wscale 7\n'
          '   age 00:01:00, expires in 23:59:56, 10:10 pkts, 400:900 bytes, rule 117\n'
          '   id: 6912ab0000000001 creatorid: 44128282\n'
          'all udp 2001:db8::10[5353] -> 2001:db8::1[53]       MULTIPLE:SINGLE\n'
          '   age 00:00:05, expires in 00:00:55, 1:1 pkts, 70:120 bytes, rule 90\n'
          '   id: 6912ab0000000002 creatorid: 44128282\n')
core.pf_states_text = lambda limit=core.STATE_LINES: STATES
ok(('states-read', None) in [(cid, p) for cid, p, _f, _e in core.CHECKS],
   'states-read is a warning, of no part: the rules block without it')
ok(selfcheck.states_read() == '', 'pf\'s states read as the cut reads them: each its addresses and its id')
core.pf_states_text = lambda limit=core.STATE_LINES: STATES.replace('   id: 6912ab0000000002 creatorid: 44128282\n', '')
ok('not read with their id' in selfcheck.states_read(), 'a state without its id fails')
core.pf_states_text = lambda limit=core.STATE_LINES: None
ok(selfcheck.states_read() == 'pfctl could not be run', 'pfctl not run: failed')

ARP = ('? (192.0.2.10) at 02:00:00:00:00:10 on igb1 expires in 1199 seconds [ethernet]\n'
       '? (192.0.2.1) at 02:00:00:00:00:01 on igb1 permanent [ethernet]\n'
       '? (192.0.2.30) at (incomplete) on igb1 expired [ethernet]\n')
NDP = ('Neighbor                             Linklayer Address  Netif Expire    1s 5s\n'
       '2001:db8::10                         02:00:00:00:00:10    igb1 23h59m58s  S R\n'
       'fe80::1%igb1                         02:00:00:00:00:01    igb1 permanent R R\n'
       '2001:db8::30                         (incomplete)         igb1 expired   N\n')
answers = {}
isolate.run_cmd = lambda args, timeout=30: answers.get(os.path.basename(args[0]), '')
core.look = lambda argv, timeout=60: subprocess.CompletedProcess(argv, 0, answers.get(os.path.basename(argv[0]), ''), '')
answers.update(arp=ARP, ndp=NDP)
ok(selfcheck.arp_read() == '' and selfcheck.ndp_read() == '', 'ARP and NDP as FreeBSD prints them are read, incomplete ones too')
answers['arp'] = ARP + '192.0.2.40 is at 02:00:00:00:00:40 on igb1\n'
ok('not read' in selfcheck.arp_read(), 'an ARP entry written otherwise fails')
answers['ndp'] = NDP + '2001:db8::40 at 02:00:00:00:00:40 igb1\n'
ok('not read' in selfcheck.ndp_read(), 'an NDP entry written otherwise fails')
answers['ndp'] = NDP + ('2001:db8::50                         01:00:5e:00:00:50    igb1 23h59m58s  S\n'
                        '2001:db8::51                         33:33:00:00:00:51    igb1 23h59m58s  S\n'
                        '2001:db8::52                         0:0:0:0:0:0          igb1 23h59m58s  S\n'
                        '2001:db8::53                         00:00:00:00:00:00    igb1 23h59m58s  S\n')
ok('1 of 7' in selfcheck.ndp_read(), 'a group address and zeros, which a neighbour can announce, are read; one written '
   'otherwise still fails (%s)' % selfcheck.ndp_read())
answers['ndp'] = answers['ndp'].replace('0:0:0:0:0:0          igb1', '01:00:5e:00:00:52    igb1')
ok(selfcheck.ndp_read() == '' and not any(m.startswith(('01:', '33:', '00:')) for m in isolate.neighbours().values()),
   '... and are taken for no device')

audit = os.path.join(WORK, 'audit.log')
now = int(time.time())
stamp = time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(now - 60)) + 'Z'
GOOD = "<37>1 %s fw.example audit 1234 - [meta sequenceId=\"1\"] /index.php: Successful login for user 'root' from: 192.0.2.50\n" % stamp
isolate.audit_files = lambda now, window: [audit]
with open(audit, 'w') as h:
    h.write(GOOD + '<38>1 %s fw.example sshd 99 - [meta] something else\n' % stamp)
ok(selfcheck.gui_logins() == '', 'a login to the web GUI as OPNsense 26.7 writes it in its audit log is read')
with open(audit, 'w') as h:
    h.write(GOOD + "%s fw.example audit: Successful login for user 'root' from: 192.0.2.51\n" % stamp)
ok('1 of 2 logins' in selfcheck.gui_logins(), 'a login written otherwise fails: an address the isolation would not spare')
with open(audit, 'w') as h:
    h.write(GOOD + GOOD.replace('<37>1', '<38>1'))
ok('1 of 2 logins' in selfcheck.gui_logins(), '... and one that is no notice: the isolation takes notices alone')
for sd, name in (('[meta sequenceId="2"] ', "x: Successful login for user 'y' from: nowhere"), ('- ', "Successful login for user 'y"),
                 ('[a b="1"][meta sequenceId="2"] ', "/index.php: Successful login for user 'y' from: 192.0.2.52 ")):
    with open(audit, 'w') as h:
        h.write(GOOD + "<35>1 %s fw.example audit 1234 - %s/index.php: Web GUI authentication error for '%s' from 192.0.2.53\n" % (stamp, sd, name))
    ok(selfcheck.gui_logins() == '', 'a login that failed, its name the words of one that did not: not looked at (%s)' % name)
with open(audit, 'w') as h:
    h.write(GOOD.replace('from: ', 'at '))
ok('1 of 1 logins' in selfcheck.gui_logins(), 'a login at the beginning of its message, written otherwise, fails')
with open(audit, 'w') as h:
    h.write(GOOD + ''.join("<%d>1 %s fw.example audit 1234 - [meta] %s\n" % (number, stamp, line) for number, line in (
        (36, 'user x'), (36, "Successful login for user 'y"), (36, 'could not authenticate for WebGui. [using A + B]'),
        (35, "/index.php: Web GUI authentication error for 'x"), (35, "Successful login for user 'y' from 192.0.2.53"))))
ok(selfcheck.gui_logins() == '' and [c[1] for c in core.CHECKS if c[0] == 'gui-logins'] == [None],
   'a login that failed under a name with a line break, a login\'s words after it: not looked at, and no part goes off by '
   'the logins (%s)' % selfcheck.gui_logins())
with open(audit, 'w') as h:
    h.write(GOOD.replace('[meta sequenceId="1"]', '-') + GOOD.replace('[meta', '[a b="1"][meta'))
ok(selfcheck.gui_logins() == '', 'a login with no structured data, or with more of it, is read')
os.remove(audit)
ok(selfcheck.gui_logins() == '', 'no audit log today: nothing to look at')

# ----------------------------------- every block rule written commented out (os-xgs-npu issue 1286)


def unplaceable(rule, why='Unable to convert address, see from for details'):
    """A rule as OPNsense writes one it cannot place: its reason on a #debug: line, each line commented out."""
    lines = [line for line in rule['text'].splitlines() if line.strip() and not line.startswith('#')]
    return dict(rule, text='#debug:%s\n%s' % (why, ''.join('# %s\n' % line for line in lines)))


BLOCKS = [r for r in RENDERED if core.ACTION.get(str(r['conf'].get('type'))) == 'block']
WAYS = sorted({str(r['conf'].get('direction') or 'in') for r in BLOCKS})
ok(BLOCKS and core.unplaced(RENDERED) == [], 'the rules as core 26.7 writes them: each direction blocks (%s)' % ', '.join(WAYS))
got = core.unplaced([unplaceable(r) for r in RENDERED])
ok(len(got) == len(WAYS) and all('blocking nothing (Unable to convert address' in p for p in got) and
   all(any('"block %s"' % way in p for p in got) for way in WAYS),
   'every block rule written commented out fails, a direction at a time, with OPNsense\'s reason (%s)' % [p[:100] for p in got])
for way in WAYS:
    got = core.unplaced([unplaceable(r) if str(r['conf'].get('direction') or 'in') == way else r for r in RENDERED])
    ok(len(got) == 1 and got[0].startswith('every "block %s" rule written commented out' % way),
       'those of one direction alone (%s): that direction fails' % way)
ok(core.unplaced([unplaceable(BLOCKS[0])] + [r for r in RENDERED if r is not BLOCKS[0]]) == [],
   'one rule commented out among others of its direction written fails nothing')
core._probe = {'firewall': {'rules': [unplaceable(r) for r in RENDERED], 'nat': [], 'error': None, 'stopped': None}}
core.PLUGIN = selfcheck
result = core.rules_check()
ok(result['id'] == 'rules-render' and result['part'] == 'block' and not result['ok'] and 'commented out' in result['reason'],
   'rules-render fails on them, for block (%s)' % result['reason'][:120])
ok(core.decide({}, [result], 1795000000, '26.7')[:2] == ({'block': {'since': 1795000000, 'checks': ['rules-render'], 'opnsense': '26.7'}}, ['block']),
   'and block goes off for it')
core._probe = {'firewall': {'rules': RENDERED, 'nat': [], 'error': None, 'stopped': None}}
ok(core.rules_check()['ok'], 'written as core 26.7 writes them, rules-render passes')
core._probe = None

# ------------------------------------------------------------------------- in use, switch, residue
CONF = '<opnsense><OPNsense><PortGuard><general>%s</general></PortGuard></OPNsense></opnsense>'
isolate.read_config = lambda wait=None: ET.fromstring(CONF % '<enabled>1</enabled><auto_isolate>1</auto_isolate>')
ok(selfcheck.in_use() == {'block': True, 'isolate': True}, 'both in use while on')
isolate.read_config = lambda wait=None: ET.fromstring(CONF % '<enabled>0</enabled>')
ok(selfcheck.in_use() == {'block': False, 'isolate': False}, 'neither while off, the isolation off by default')
for given in ('<auto_isolate>1</auto_isolate>',):
    isolate.read_config = lambda wait=None, given=given: ET.fromstring(CONF % ('<enabled>0</enabled>' + given))
    ok(selfcheck.in_use() == {'block': True, 'isolate': True},
       'the blocked devices off, %s: the blocks in use all the same, the isolated devices\' rules are theirs' % given)
ran, said = [], ['OK', '{"on": true, "message": "isolate: 0 isolated, 0 new, 0 let go"}']
core.run = lambda argv, timeout=60, **kw: ran.append(argv) or subprocess.CompletedProcess(
    argv, 0, said[argv[0] != core.CONFIGCTL], '')
selfcheck.switch('block', True)
selfcheck.switch('isolate', True)
ok(ran == [[core.CONFIGCTL, '-w', str(core.CONFIGD_WAIT), 'filter', 'reload'],
           [core.PYTHON, os.path.join(selfcheck.HERE, 'isolate.py'), 'run']],
   'switch(): the filter reloaded for the blocks, a run of the isolation for it')
said[0], core.TRY_AGAIN = 'Error (1)', 0
try:
    selfcheck.switch('block', False)
    ok(False, 'a filter reload that failed is an error')
except RuntimeError as error:
    ok('Error (1)' in str(error), 'a filter reload that failed is an error: the kit keeps the switch due')
said[1] = '{"message": "isolate: another run is busy", "status": "failed"}'
try:
    selfcheck.switch('isolate', True)
    ok(False, 'a run of the isolation that did nothing is an error')
except RuntimeError as error:
    ok('another run is busy' in str(error), 'a run of the isolation that did nothing, though it exits with 0, is an error too')
core.rules_debug_has = lambda marker, path=None: marker == '# Port Guard: '
core.table_has = lambda name: name == 'portguard_isolated'
ok(selfcheck.residue('block') and selfcheck.residue('isolate'), 'a rule left, an address left: residues')
core.rules_debug_has = lambda marker, path=None: False
core.table_has = lambda name: False
ok(not selfcheck.residue('block') and not selfcheck.residue('isolate'), 'nothing left: none')

# --------------------------------------------------------------------- cut.py and isolate.py, off
record = os.path.join(WORK, 'selfcheck.json')
os.environ['SELFCHECK_RECORD'] = record


def offs(*parts):
    with open(record, 'w') as h:
        json.dump({'off': {p: {'since': 1} for p in parts}}, h)


def due_now(part):
    """on again, its switch not done yet"""
    with open(record, 'w') as h:
        json.dump({'off': {}, 'due': {part: 1}}, h)


# a listed device with a connection open; the blocks switched off, one more opened meanwhile; the blocks back. pfctl
# and config.xml are stand-ins, in a folder of their own
AT = os.path.join(WORK, 'cut')
os.makedirs(AT)
PF, KILLS, LIVE = (os.path.join(WORK, name) for name in ('pfctl', 'kills', 'states'))
with open(PF, 'w') as h:
    h.write('#!/bin/sh\ncase "$1 $2" in\n"-t portguard_blocked") echo 192.0.2.10 ;;\n"-t "*) exit 1 ;;\n'
            '"-ss -vv") cat "%s" ;;\n"-k id") echo "$4" >> "%s" ;;\nesac\n' % (LIVE, KILLS))
os.chmod(PF, 0o755)
with open(os.path.join(WORK, 'config.xml'), 'w') as h:
    h.write('<opnsense><OPNsense><PortGuard><general><enabled>1</enabled></general></PortGuard><Firewall><Alias><aliases>'
            '<alias><name>portguard_blocked</name><enabled>1</enabled></alias></aliases></Alias></Firewall></OPNsense></opnsense>')
kept = {name: getattr(cut, name) for name in ('CONFIG', 'STATUS', 'SNAPSHOT', 'ISOLATED_SNAPSHOT', 'PFCTL', 'log')}
cut.CONFIG, cut.STATE_DIR, cut.PFCTL, cut.log = os.path.join(WORK, 'config.xml'), AT, PF, lambda message: None
cut.STATUS, cut.SNAPSHOT, cut.ISOLATED_SNAPSHOT = (os.path.join(AT, name) for name in ('status.json', 'blocked.json', 'isolated.json'))


def open_now(*ids):
    with open(LIVE, 'w') as h:
        h.write(''.join('all tcp 192.0.2.10:5%s -> 198.51.100.7:443       ESTABLISHED:ESTABLISHED\n   id: %s creatorid: 1\n' % (i, i) for i in ids))


def killed():
    try:
        with open(KILLS) as h:
            return h.read().split()
    except OSError:
        return []


offs()
open_now('0001')
cut.run()
first = killed()
offs('block')
open_now('0002')
cut.run()
while_off = killed()
ok(first == ['0001'] and while_off == first and not os.path.exists(cut.SNAPSHOT),
   'the blocks switched off: nothing cut, and what the table held forgotten (%s, %s)' % (first, while_off))
due_now('block')
cut.run()
ok(killed() == first and not os.path.exists(cut.SNAPSHOT), 'on again with the filter reload still due: nothing cut yet')
offs()
summary = cut.run()
ok(killed() == ['0001', '0002'] and summary['total'] == 2,
   'back on: the connection a listed device opened meanwhile is cut, though the table is as it was (%s)' % killed())
for name, value in kept.items():
    setattr(cut, name, value)

# what the page is told
status.CONFIG, status.run = os.path.join(WORK, 'config.xml'), lambda args, timeout=60: ''


def page(given, *off, whole=None):
    with open(status.CONFIG, 'w') as h:
        h.write(CONF % given)
    offs(*off)
    if whole:
        with open(record, 'w') as h:
            json.dump(whole, h)
    with contextlib.redirect_stdout(io.StringIO()) as out:
        status.main()
    return json.loads(out.getvalue())


ok(page('<enabled>1</enabled>')['blocks_off'] is False and page('<enabled>1</enabled>', 'block')['blocks_off'] is True,
   'status.py says the blocks are switched off by the self-check')
ok(page('<enabled>0</enabled>', 'block')['blocks_off'] is False, '... not where nothing is to be blocked')
ok(page('<enabled>1</enabled>')['blocks_late'] is False and page('<enabled>1</enabled>', 'block')['blocks_late'] is False,
   '... and nothing of a switch still to be done')
for given in ({'off': {}, 'due': {'block': 1}}, {'off': {'block': {'since': 1}}, 'due': {'block': 1}}):
    got = page('<enabled>1</enabled>', whole=given)
    ok([got['blocks_off'], got['blocks_late']] == [False, True], 'the filter reload not done yet: said as that, not as off (%s)' % given)
ok(page('<enabled>0</enabled>', whole=given)['blocks_late'] is False, '... not where nothing is to be blocked')
for given in ('<auto_isolate>1</auto_isolate>',):
    ok(page('<enabled>0</enabled>' + given, 'block')['blocks_off'] is True, '... and where only %s has rules' % given)

cut.watched = lambda path=None, table=cut.TABLE: (_ for _ in ()).throw(AssertionError('read while off'))
offs('block')
summary, _write = cut.one(cut.TABLE, os.path.join(WORK, 'snap'), {})
ok(summary['cut'] == 0 and 'self-check' in summary['message'], 'cut.py cuts nothing of the blocked devices while the blocks are off')
summary, _write = cut.one(cut.ISOLATED, os.path.join(WORK, 'snap2'), {})
ok(summary['cut'] == 0, '... nor of the isolated ones')
offs('isolate')
summary, _write = cut.one(cut.ISOLATED, os.path.join(WORK, 'snap2'), {})
ok(summary['cut'] == 0 and 'self-check' in summary['message'], 'nothing of the isolated devices while the isolation is off')
seen = []
cut.watched = lambda path=None, table=cut.TABLE: seen.append(table) or False
cut.forget = lambda snapshot=None: None
cut.one(cut.TABLE, os.path.join(WORK, 'snap'), {})
ok(seen == [cut.TABLE], 'the blocked devices\' cut goes on while only the isolation is off')

# the system log of a device let go: the self-check's hold said as such, not as the owner's option turned off
logged = []
real = (isolate.commit, isolate.fill_table, isolate.save, isolate.log)
isolate.fill_table = lambda want: {'status': 'ok', 'held': len(want)}
isolate.save = lambda path, value: None
isolate.log = logged.append
gone_state = {'isolated': {}, 'released': {'02:00:00:00:00:66': {'last': 1, 'until': 0, 'addresses': [], 'reason': 'turned off'}}}
isolate.commit(gone_state, [], ['02:00:00:00:00:66'], {}, {'addr': {}, 'mac': {}}, 'ready', 1795000000,
               {'02:00:00:00:00:66': 'held off'})
ok(logged == ['isolation of 02:00:00:00:00:66 ended: the self-check switched the isolation off'],
   'commit(): a device a held-off run lets go is said let go by the self-check (%s)' % logged)
del logged[:]
isolate.commit(gone_state, [], ['02:00:00:00:00:66'], {}, {'addr': {}, 'mac': {}}, 'ready', 1795000000)
ok(logged == ['isolation of 02:00:00:00:00:66 ended: automatic isolation turned off'],
   '... and without a reason given, as its record says (%s)' % logged)
isolate.commit, isolate.fill_table, isolate.save, isolate.log = real

calls = {}
isolate.read_config = lambda wait=None: ET.fromstring(CONF % '<auto_isolate>1</auto_isolate>')
isolate.load = lambda path, default: {'isolated': {'02:00:00:00:00:66': {}}}
isolate.table_now = lambda: {'192.0.2.66'}
isolate.neighbours = lambda: calls.setdefault('neighbours', {})
isolate.step = lambda state, entries, exc, on, hours, now: (calls.__setitem__('on', on), ([], ['02:00:00:00:00:66']))[1]
isolate.commit = lambda *a: calls.__setitem__('commit', a)
isolate.alias_state = lambda root: None
answer = isolate.do_run(1795000000)
ok(answer.get('safe_mode') and calls.get('on') is False and 'neighbours' not in calls and calls.get('commit'),
   'isolate.py while the isolation is off: run as off - nothing isolated, what it holds let go (%s)' % answer)
ok(calls['commit'][7:] == ({'02:00:00:00:00:66': 'held off'},),
   '... and commit() told the self-check let it go (%s)' % (calls['commit'][7:],))
isolate.infected = lambda state, table=None: {}
ok(isolate.do_list('', 1795000000).get('held_off') is True, 'its list says so: the page tells it from an isolation turned off')
ok(isolate.do_list('', 1795000000).get('held_late') is False, '... with nothing of it still to be done')
due_now('isolate')
answer = isolate.do_list('', 1795000000)
ok([answer.get(k) for k in ('held_off', 'held_late')] == [False, True], '... and while the run that brings it back is due, that')
offs()
answer = isolate.do_list('', 1795000000)
ok([answer.get(k) for k in ('held_off', 'held_late')] == [False, False], '... and neither once it is back on')
calls.clear()
isolate.exceptions = lambda root, state, now, table=None: {'addr': {}, 'mac': {}}
answer = isolate.do_run(1795000000)
ok(calls.get('on') is True and not answer.get('safe_mode'), 'back on: it runs on')
ok(calls['commit'][7:] == (None,), '... and a device it lets go is said as its record says')

# ------------------------------------------------------------------------------------ own-commands
ok(('own-commands', None) in [(cid, p) for cid, p, _f, _e in core.CHECKS], 'own-commands is a warning, of no part')
SAVED = (selfcheck.CRON, selfcheck.ACTIONS, selfcheck.ALSO)


def src(path):
    """/usr/local/X as src/X."""
    return os.path.join(ROOT, 'src', path[len('/usr/local/'):])


# the plugin's own files: every program they name is one of its files, with a #! line of an interpreter
# OPNsense has
selfcheck.CRON = tuple(src(p) for p in SAVED[0])
selfcheck.ACTIONS = src(SAVED[1])
selfcheck.ALSO = tuple((src(p), why) for p, why in SAVED[2])
found, bad = selfcheck.commands()
ok(not bad and found, 'its cron lines are jobs cron reads, and they and its configd actions name programs (%d)' % len(found))
for program in sorted({p for p, _where in found}):
    here = src(program) if program.startswith('/usr/local/') else program
    with open(here, 'rb') as handle:
        first = handle.readline()
    ok(first.split()[0] in (b'#!/usr/local/bin/python3', b'#!/usr/local/bin/php', b'#!/bin/sh'),
       '%s is a file of the plugin\'s, run by %s' % (program if program.startswith('/usr/local/') else
                                                       os.path.relpath(program, ROOT), first.decode().strip()))
# a made-up tree: what passes and what fails
T = tempfile.mkdtemp(prefix='own-commands-')


def made(name, text, mode):
    full = os.path.join(T, name)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, 'w', encoding='utf-8', newline='') as handle:
        handle.write(text)
    os.chmod(full, mode)
    return full


PY = made('bin/python3', '#!/bin/sh\n', 0o755)
GOOD = made('scripts/good.py', '#!%s\nprint()\n' % PY, 0o755)
CRONFILE = made('cron.d/x', '# a comment\nSHELL=/bin/sh\n* * * * * root %s > /dev/null 2>&1\n@hourly root %s --x\n' % (GOOD, GOOD), 0o644)
ACTIONSFILE = made('actions_x.conf', '[a]\ncommand:%s\nparameters:\ntype:script_output\n' % GOOD, 0o644)
HOOK = made('hook', '#!/bin/sh\nexit 0\n', 0o755)
selfcheck.CRON, selfcheck.ACTIONS, selfcheck.ALSO = (CRONFILE, os.path.join(T, 'cron.d', 'gone')), ACTIONSFILE, ((HOOK, 'a hook'),)
ok(selfcheck.own_commands() == '', 'all there and executable, their interpreters too: passes')
made('scripts/good.py', '#!%s\nprint()\n' % PY, 0o644)
ok('good.py not executable' in selfcheck.own_commands(), 'a program not executable fails, named (%s)' % selfcheck.own_commands())
made('scripts/good.py', '#!%s\nprint()\n' % os.path.join(T, 'gone', 'python3'), 0o755)
ok('its interpreter %s is not there' % os.path.join(T, 'gone', 'python3') in selfcheck.own_commands(),
   'a program whose interpreter is gone fails (an update that moved python3)')
made('scripts/good.py', '#!/usr/bin/env %s\nprint()\n' % os.path.basename(PY), 0o755)
selfcheck.SEARCH = (os.path.dirname(PY),)
ok(selfcheck.own_commands() == '', '#!/usr/bin/env: the interpreter looked for where cron\'s and configd\'s PATH has it')
os.remove(GOOD)
ok('good.py not there' in selfcheck.own_commands(), 'a program not there fails')
made('scripts/good.py', '#!%s\nprint()\n' % PY, 0o755)
made('cron.d/x', '* * * * root %s\n@often root %s\n' % (GOOD, GOOD), 0o644)
said = selfcheck.own_commands()
ok('line 1, not a job cron reads' in said and 'line 2, not a job cron reads' in said, 'a cron line cron would not read as a job fails (%s)' % said)
os.chmod(HOOK, 0o644)
made('cron.d/x', '', 0o644)
ok('hook not executable (a hook)' in selfcheck.own_commands(), 'a hook not executable fails')
selfcheck.CRON, selfcheck.ACTIONS, selfcheck.ALSO = SAVED
shutil.rmtree(T, ignore_errors=True)

# ------------------------------------------------------------------------- PHP: the hook in safe mode
PHP = shutil.which('php')
if PHP is None:
    ok(True, 'no php here: the hook is not run')
else:
    harness = os.path.join(WORK, 'hook.php')
    with open(harness, 'w') as h:
        h.write(r'''<?php
namespace OPNsense\Firewall { class Plugin { public $n = 0; public $refuse = false;
  public function registerFilterRule($p, $c) { if ($this->refuse) { throw new \Exception('refused'); } $this->n++; } } }
namespace {
define('PORTGUARD_SELFCHECK_RECORD', $argv[2]);
$config = ['OPNsense' => ['PortGuard' => ['general' => ['enabled' => '1', 'auto_isolate' => '1']],
  'Firewall' => ['Alias' => ['aliases' => ['alias' => [['name' => 'portguard_blocked', 'enabled' => '1'],
  ['name' => 'portguard_isolated', 'enabled' => '1']]]]]]];
require $argv[1];
$fw = new OPNsense\Firewall\Plugin();
$fw->refuse = ($argv[3] ?? '') === 'refuse';
portguard_firewall($fw);
echo json_encode([$fw->n, $GLOBALS['portguard_selfcheck_error'] ?? null]);
}
''')
    hook = os.path.join(ROOT, 'src', 'etc', 'inc', 'plugins.inc.d', 'portguard.inc')

    def hook_run(rec, *extra):
        out = subprocess.run([PHP, harness, hook, rec] + list(extra), capture_output=True, text=True)
        try:
            return json.loads(out.stdout)
        except ValueError:
            return out.stdout + out.stderr

    offs('block')
    ok(hook_run(record) == [0, None], 'the hook registers no rule while the blocks are off')
    ok(hook_run('') == [8, None], 'with the record not read it registers its 8 rules')
    ok(hook_run('', 'refuse') == [0, 'refused'], 'a rule refused stops neither the hook nor the reload: kept for the dry run')

# ------------------------------------------------------------------------------- the page itself
VIEW = os.path.join(ROOT, 'src', 'opnsense', 'mvc', 'app', 'views', 'OPNsense', 'PortGuard', 'index.volt')
JQUERY = r"""
/* in place of jQuery and of OPNsense's own: what is said of an element, by its selector */
const said = {}, asks = {};
const element = function (name) {
    const it = {name: name, words: '', parts: []};
    const answers = {
        text: function (v) { if (v === undefined) { return it.words; } it.words = String(v); said[name] = Object.assign(said[name] || {}, {text: it.words}); return me; },
        html: function (v) { it.words = String(v); return me; },
        append: function (part) { it.parts.push(part); said[name] = Object.assign(said[name] || {}, {parts: it.parts}); return me; },
        empty: function () { it.parts = []; return me; },
        toggle: function (v) { said[name] = Object.assign(said[name] || {}, {shown: v}); return me; },
        show: function () { return answers.toggle(true); },
        ready: function (f) { f(); return me; },
        toJSON: function () { return it.words || it.parts.map(function (p) { return p.toJSON(); }).join(' | '); }
    };
    const me = new Proxy(function () {}, {get: function (_t, key) { return answers[key] || function () { return me; }; }});
    return me;
};
const known = {};
const $ = function (what) {
    if (typeof what !== 'string') { return element('?'); }
    if (what.charAt(0) === '<') { return element('new'); }
    known[what] = known[what] || element(what);
    return known[what];
};
$.each = function (list, f) { Object.keys(list).forEach(function (k) { f(k, list[k]); }); };
const document = {}, window = {location: {hash: ''}}, history = {};
const ajaxGet = function (url, _d, f) { asks[url] = f; }, ajaxCall = function () {}, saveFormToEndpoint = function () {};
const mapDataToFormUI = function () { return $('form'); };
"""


def drawn(url, answer):
    """What the page writes, by selector, once `url` has answered so: its own script, the Volt expressions replaced."""
    with open(VIEW, encoding='utf-8') as h:
        script = h.read().split('<script>', 1)[1].split('</script>', 1)[0]
    script = re.sub(r"\{\{ lang\._\('((?:[^'\\]|\\.)*)'\) \}\}", lambda m: m.group(1).replace('"', '\\"'), script)
    script = re.sub(r'\{\{.*?\}\}', 'volt', script)
    script = JQUERY + script + '\nasks[%s](%s);\nprocess.stdout.write(JSON.stringify(said));\n' % (json.dumps(url), json.dumps(answer))
    out = subprocess.run([shutil.which('node') or 'node', '-'], input=script, capture_output=True, text=True, timeout=60)
    if out.returncode:
        return {'error': out.stderr.strip()[-600:]}
    return json.loads(out.stdout)


OFF, LATE = 'switched off by the self-check: ', 'not yet switched off, or on again, by the self-check: '
if not shutil.which('node'):
    # on a CI runner a skip would pass with nothing looked at
    ok(not os.environ.get('CI'), 'node(1) is not here: the page is not looked at')
else:
    STATUS = {'enabled': True, 'listed': [{'mac': 'a'}], 'seen': [], 'blocked_now': [], 'counters': {}, 'source': 'discovery',
              'blocks_off': False, 'blocks_late': False}
    LIST = {'on': True, 'held_off': False, 'held_late': False, 'isolated': [], 'not_isolated': []}
    for url, given, key, named, note in (
            ('/api/portguard/service/status', STATUS, 'blocks', 'Device blocks: ', '#pg-blocks-off'),
            ('/api/portguard/service/isolated', LIST, 'held', 'Automatic isolation: ', '#pg-isolate-note')):
        for off, late, want in ((False, False, None), (True, False, named + OFF), (False, True, named + LATE)):
            got = drawn(url, dict(given, **{key + '_off': off, key + '_late': late}))
            said = got.get(note, got)
            ok(said.get('shown') is (want is not None) and (want is None or said['text'].startswith(want)),
               'the page, %s off %s, its switch not done yet %s: %s' % (named[:-2], off, late, said))

shutil.rmtree(WORK, ignore_errors=True)
print('%d failed' % len(FAILED) if FAILED else 'all passed')
sys.exit(1 if FAILED else 0)
