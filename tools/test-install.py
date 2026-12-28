#!/usr/local/bin/python3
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
"""The installer and the removal, run in a temporary root.

As os-quota's test: the scripts are run with sh from a copy of the repository in which their absolute paths
are moved into the temporary root - /usr/local, /var/db/os-portguard, PHP's /var/lib/php/tmp, what they read
and remove in /tmp, /conf/config.xml, /sbin/pfctl, /bin/pkill, /usr/sbin/daemon - and stand-ins answer for what
only a firewall has: service, configctl, pfctl, pkill and daemon, each writing down how it was called. The
stand-in for pf keeps rules and tables in a file: a filter reload writes /tmp/rules.debug as OPNsense does,
with the plugin's rules while the hook is there and without them once it is gone, and gives them to pf; a
table stays held by the rules a reload replaced, as FreeBSD's pf keeps those for some seconds more; and pf can
refuse a reload, which leaves the rules before it and /tmp/rules.error (filter.inc). What FreeBSD does
otherwise is bridged in the copy: BSD's `mktemp -t prefix` takes a prefix, which a stand-in gives GNU's
mktemp; and install's -o root -g wheel, which a test run by anyone cannot take, is left out by a stand-in.

What is checked is what is there afterwards: every file of src/ laid down and the filter reloaded with the
hook; and after a removal nothing of the plugin's files, none of its rules in pf, the isolated devices' table
empty, the blocked devices' left to OPNsense while its alias is in Firewall: Aliases and taken out of pf once
it is not, though a rule held it a moment ago; the filter reloaded though configd is slow to come back; and
where pf refused that reload, the rules still in pf said, with an exit of 1 - those of the plugin, not one of
the owner's that uses its alias.

    python3 tools/test-install.py"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = ['install/install.sh', 'install/uninstall.sh', 'pkg/post-deinstall.sh', 'src/opnsense/scripts/portguard/place-menu.sh']
LOCAL = '/usr/local'
MENU = '/usr/local/opnsense/mvc/app/models/OPNsense/PortGuard/Menu/Menu.xml'
HOOK = '/usr/local/etc/inc/plugins.inc.d/portguard.inc'
TABLES = ('portguard_blocked', 'portguard_isolated')
CONFIG = '<opnsense><OPNsense><Firewall><Alias><aliases>%s</aliases></Alias></Firewall></OPNsense></opnsense>'
NAMED = CONFIG % ''.join('<alias><name>%s</name></alias>' % name for name in TABLES)
# each of the hook's eight rules (plugins.inc.d/portguard.inc) as OPNsense writes it into /tmp/rules.debug, and
# as `pfctl -s rules` prints it
HOOKS = [(way, family, table) for table in TABLES for family in ('inet', 'inet6') for way in ('in', 'out')]
WRITTEN = ['block %s log quick %s from {%s} to {%s} label "%032x" # Port Guard: %s devices %s' % (
    (way, family) + (('<%s>' % table, 'any') if way == 'in' else ('any', '<%s>' % table)) + (number, table[10:], way))
           for number, (way, family, table) in enumerate(HOOKS)]
PLUGIN_RULES = ['block drop %s log quick %s from %s to %s label "%032x"' % (
    (way, family) + (('<%s>' % table, 'any') if way == 'in' else ('any', '<%s>' % table)) + (number,))
                for number, (way, family, table) in enumerate(HOOKS)]
# two of the owner's, one of which uses an alias of the plugin's as the plugin's own do
OWNER_WRITTEN = ['block in quick inet from {<portguard_blocked>} to {any} label "0b1c5a0e-0000-4000-8000-000000000001" # mine',
                 'pass in quick on igb1 inet from {any} to {any} keep state label "0b1c5a0e-0000-4000-8000-000000000002" # mine too']
OWNER_RULES = ['block drop in quick inet from <portguard_blocked> to any label "0b1c5a0e-0000-4000-8000-000000000001"',
               'pass in quick on igb1 inet all flags S/SA keep state label "0b1c5a0e-0000-4000-8000-000000000002"']

# pf and configd in one: what is asked is in argv, what pf holds in a file
STAND_IN = '''#!%s
import json, os, sys
PF, LOG, HOOK, TMP, PLUGIN, WRITTEN, OWNER_WRITTEN = %r
with open(LOG, 'a') as h:
    h.write(' '.join([os.path.basename(sys.argv[0])] + sys.argv[1:]) + (' hook=' + ('yes' if os.path.exists(HOOK) else 'no')
            if sys.argv[0].endswith('configctl') else '') + chr(10))
with open(PF) as h:
    pf = json.load(h)
asked = sys.argv[1:]
if sys.argv[0].endswith('configctl'):
    if asked[:1] == ['-w']:
        asked = asked[2:]
    elif pf['slow']:
        sys.exit('configd socket missing (@/var/run/configd.socket)')
    if asked[:2] == ['filter', 'reload']:
        hooked = os.path.exists(HOOK)
        os.replace(TMP + '/rules.debug', TMP + '/rules.debug.old')
        with open(TMP + '/rules.debug', 'w') as h:
            h.write(chr(10).join(WRITTEN * hooked + OWNER_WRITTEN) + chr(10))
        if pf['refuse']:
            with open(TMP + '/rules.error', 'w') as h:
                h.write('There were error(s) loading the rules')
        else:
            pf['rules'] = [r for r in pf['rules'] if r not in PLUGIN] + PLUGIN * hooked
    print('OK')
elif asked == ['-s', 'rules']:
    print(chr(10).join(pf['rules']))
elif asked == ['-v', '-s', 'Tables']:
    for name, table in pf['tables'].items():
        print('-pa%%s--%%s%%s' %% ('-r'[table['held']], chr(9), name))
elif asked[:1] == ['-t'] and asked[1] in pf['tables']:
    if asked[2:] in (['-T', 'kill'], ['-T', 'flush']):
        pf['tables'][asked[1]]['addresses'] = []
    if asked[2:] == ['-T', 'kill']:
        del pf['tables'][asked[1]]
with open(PF, 'w') as h:
    json.dump(pf, h)
'''

failures = 0
checks = 0


def check(name, got, want):
    global failures, checks
    checks += 1
    ok = got == want
    failures += 0 if ok else 1
    print('%s %s%s' % ('ok  ' if ok else 'FAIL', name, '' if ok else ' - got %r, want %r' % (got, want)))


class Box:
    """A temporary root, a copy of the repository whose scripts work in it, and the stand-ins."""

    def __init__(self, tmp):
        self.fake = os.path.join(tmp, 'root')
        self.repo = os.path.join(tmp, 'repo')
        self.bin = os.path.join(tmp, 'bin')
        self.calls = os.path.join(tmp, 'calls')
        self.state = os.path.join(tmp, 'pf')
        shutil.copytree(ROOT, self.repo, ignore=shutil.ignore_patterns('.git', '__pycache__', '*.pyc'))
        # every file as a checkout has it, not runnable: the scripts set what must be
        for base, _, files in os.walk(self.repo):
            for name in files:
                os.chmod(os.path.join(base, name), 0o644)
        for script in SCRIPTS:
            path = os.path.join(self.repo, script)
            with open(path, encoding='utf-8') as handle:
                text = handle.read()
            # a path where one starts, not one inside another (/var/lib/php/tmp/ holds /tmp/ too)
            text = re.sub(r'(?<![\w/.-])(/usr/local/|/var/lib/php/tmp/|/tmp/opnsense_|/tmp/rules\.|/sbin/pfctl|'
                          r'/var/db/os-portguard|/conf/config\.xml|/bin/pkill|/usr/sbin/daemon\b)',
                          lambda m: self.fake + m.group(1), text)
            self.write(path, text)
        self.stub(self.bin + '/service', 'echo "service $*" >> %s' % self.calls)
        self.stub(self.bin + '/mktemp', 'if [ "$1" = -d ] && [ "$2" = -t ]; then exec %s -d "${TMPDIR:-/tmp}/$3.XXXXXX"; fi\n'
                  'exec %s "$@"' % ((self.real('mktemp'),) * 2))
        self.stub(self.bin + '/install', 'a=""\nwhile [ $# -gt 0 ]; do case "$1" in -o|-g) shift 2 ;; *) a="$a \'$1\'"; shift ;; '
                  'esac; done\neval exec %s $a' % self.real('install'))
        self.stub(self.fake + '/bin/pkill', 'echo "pkill $*" >> %s\nexit 1' % self.calls)
        self.stub(self.fake + '/usr/sbin/daemon', 'echo "daemon $*" >> %s' % self.calls)
        stand_in = STAND_IN % (sys.executable, (self.state, self.calls, self.fake + HOOK, self.fake + '/tmp', PLUGIN_RULES,
                                                WRITTEN, OWNER_WRITTEN))
        os.makedirs(self.fake + '/tmp')
        self.write(self.bin + '/configctl', stand_in, 0o755)
        # where the package's script looks for the two
        self.stub(self.fake + '/usr/local/sbin/configctl', 'exec configctl "$@"')
        self.stub(self.fake + '/usr/local/etc/rc.d/configd', 'exec service configd "$@"')
        self.write(self.fake + '/sbin/pfctl', stand_in, 0o755)

    @staticmethod
    def real(name):
        return shutil.which(name, path=os.defpath) or '/usr/bin/' + name

    def stub(self, path, body):
        self.write(path, '#!/bin/sh\n' + body + '\n', 0o755)

    @staticmethod
    def write(path, text, mode=0o644):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8', newline='\n') as handle:
            handle.write(text)
        os.chmod(path, mode)

    def pf(self, refuse=False, slow=False, blocking=True):
        """pf as it is while Port Guard blocks: its rules, and in each table an address a rule holds."""
        rules = (PLUGIN_RULES if blocking else []) + OWNER_RULES
        self.write(self.state, json.dumps({'refuse': refuse, 'slow': slow, 'rules': rules, 'tables': dict(
            [(name, {'held': blocking, 'addresses': ['192.0.2.66']}) for name in TABLES + ('bogons',)])}))
        for name in ('rules.debug', 'rules.debug.old'):
            self.write(self.fake + '/tmp/' + name, '\n'.join((WRITTEN if blocking else []) + OWNER_WRITTEN) + '\n')

    def held(self, name):
        """The addresses pf holds in a table; None where the table is gone."""
        with open(self.state, encoding='utf-8') as handle:
            return json.load(handle)['tables'].get(name, {'addresses': None})['addresses']

    def rules(self):
        with open(self.state, encoding='utf-8') as handle:
            return json.load(handle)['rules']

    def run(self, script):
        """A script of the copy: its exit, and the last line it said. Before the package's, src/'s files are taken
        out, as pkg takes them out before it runs it."""
        if script.startswith('pkg/'):
            for path in filter(os.path.exists, [self.fake + path for path in source_files()]):
                os.remove(path)
        if os.path.exists(self.calls):
            os.remove(self.calls)
        environ = dict(os.environ, PATH=self.bin + os.pathsep + os.environ.get('PATH', ''), TMPDIR=os.path.dirname(self.fake))
        done = subprocess.run(['sh', os.path.join(self.repo, script)], env=environ, capture_output=True, text=True, timeout=300)
        return done.returncode, ((done.stdout + done.stderr).strip().splitlines() or [''])[-1]

    def called(self, *prefix):
        try:
            with open(self.calls, encoding='utf-8') as handle:
                return [c for c in handle.read().splitlines() if c.startswith(prefix)]
        except OSError:
            return []

    def plugin_files(self):
        """Every file under the root that the plugin has a hand in."""
        out = []
        for base, _, files in os.walk(self.fake):
            out += [os.path.join(base, name)[len(self.fake):] for name in files]
        return sorted(path for path in out if 'portguard' in path.lower())


def source_files():
    out = []
    for base, _, files in os.walk(os.path.join(ROOT, 'src')):
        if '__pycache__' not in base:
            out += [LOCAL + os.path.join(base, name)[len(os.path.join(ROOT, 'src')):] for name in files if not name.endswith('.pyc')]
    return sorted(out)


def installed(box):
    """The plugin installed by install.sh, pf holding its rules and tables, what it keeps on disk there."""
    box.pf()
    answer = box.run('install/install.sh')
    box.write(box.fake + '/var/db/os-portguard/isolate.json', '{}')
    return answer


def removal(box, script, refused):
    """A removal by a script, which ends with refused where pf refused its filter reload."""
    say = os.path.basename(script)
    box.write(box.fake + '/conf/config.xml', NAMED)
    installed(box)
    rc, said = box.run(script)
    left = [f for f in box.plugin_files() if not f.startswith('/usr/local/share/')] if refused == 0 else box.plugin_files()
    check('%s: nothing of the plugin left' % say, left, [])
    check('%s: configd restarted, then the filter reloaded, without the hook' % say, box.called('service', 'configctl'),
          ['service configd restart', 'configctl -w 60 filter reload hook=no'])
    check('%s: none of its rules in pf, the owner\'s left' % say, box.rules(), OWNER_RULES)
    check('%s, the aliases in Firewall: Aliases: the blocked devices\' table left to OPNsense, the isolated devices\' '
          'emptied, a table of pf\'s own untouched' % say, [box.held(name) for name in TABLES + ('bogons',)],
          [['192.0.2.66'], [], ['192.0.2.66']])
    check('%s: said, a rule of the owner\'s with one of the aliases not counted' % say, (rc, said),
          (0, 'Port Guard removed; its aliases, where there are any, stay in Firewall: Aliases'))

    box.write(box.fake + '/conf/config.xml', CONFIG % '')
    installed(box)
    rc, said = box.run(script)
    check('%s, the aliases gone: their tables taken out, though pf keeps the rules the reload replaced for some seconds '
          'more; a table of pf\'s own untouched' % say, [box.held(name) for name in TABLES + ('bogons',)],
          [None, None, ['192.0.2.66']])

    installed(box)
    box.pf(slow=True)
    rc, said = box.run(script)
    check('%s, configd slow to come back: waited for, and none of its rules in pf' % say, (rc, box.rules()), (0, OWNER_RULES))

    box.write(box.fake + '/conf/config.xml', NAMED)
    installed(box)
    box.pf(refuse=True)
    rc, said = box.run(script)
    check('%s, pf refusing the reload: its rules still in pf, said with their number' % say,
          (len(box.rules()), rc, 'pf still holds 8 of its rules' in said, 'rules.error' in said),
          (len(PLUGIN_RULES + OWNER_RULES), refused, True, True))
    check('%s, pf refusing the reload: no device isolated any more' % say, box.held(TABLES[1]), [])
    rc, said = box.run(script)
    check('%s once more, pf still refusing: said again' % say, (rc, 'pf still holds 8 of its rules' in said), (refused, True))

    installed(box)
    box.pf(blocking=False)
    rc, said = box.run(script)
    check('%s, Port Guard off before it: no rule of its to speak of' % say, (rc, box.rules(), 'still holds' in said),
          (0, OWNER_RULES, False))


with tempfile.TemporaryDirectory() as work:
    root = Box(work)
    root.write(root.fake + '/conf/config.xml', NAMED)
    check('install.sh: done, where the page is', installed(root), (0, 'Port Guard installed: Firewall > Port Guard'))
    laid = [f for f in root.plugin_files() if f.startswith(LOCAL) and not f.startswith('/usr/local/share/') and f != MENU]
    check('install.sh: every file of src/ laid down, and nothing else', laid, source_files())
    check('install.sh: configd restarted, then the filter reloaded, with the hook', root.called('service', 'configctl'),
          ['service configd restart', 'configctl -w 60 filter reload hook=yes'])
    root.pf(slow=True, blocking=False)
    root.run('install/install.sh')
    check('install.sh, configd slow to come back: the plugin\'s rules in pf', sorted(root.rules()), sorted(PLUGIN_RULES + OWNER_RULES))
    removal(root, 'install/uninstall.sh', 1)
    # pkg goes on whatever the script answers: what is left is said, and the script ends with 0
    removal(root, 'pkg/post-deinstall.sh', 0)

print('%d checks, %d failures' % (checks, failures))
sys.exit(1 if failures else 0)
