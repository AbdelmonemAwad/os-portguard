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
"""The pf tables a removal takes out, by the config.xml it finds.

install/uninstall.sh and pkg/post-deinstall.sh take out the pf table of an alias of the plugin's that is gone from
Firewall: Aliases, and leave the table of one that is still there. config.xml says which. OPNsense saves that file
in place - emptied first, written when the new text is built - and read then it would name no alias, and both
tables would be taken out: it is given 5 seconds to have its end. The lines are taken from each
script and run on a config.xml here, with pfctl and sleep stood in for.

    python3 tools/test-removal.py"""
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TABLE = 'portguard_blocked'
OTHER = 'portguard_isolated'

failures = checks = 0


def check(name, got, want):
    global failures, checks
    checks += 1
    ok = got == want
    failures += 0 if ok else 1
    print('%s %s%s' % ('ok  ' if ok else 'FAIL', name, '' if ok else ' - got %r, want %r' % (got, want)))


def config(*names):
    """config.xml with an alias of the owner's and those named."""
    return ('<opnsense><OPNsense><Firewall><Alias><aliases>%s</aliases></Alias></Firewall></OPNsense></opnsense>\n'
            % ''.join('<alias><name>%s</name></alias>' % name for name in ('office',) + names))


def lines(script):
    """The script's own lines about the tables, to the end of their loop."""
    with open(os.path.join(ROOT, script), encoding='utf-8') as handle:
        text = handle.read()
    start = text.index('for second in ')
    return text[start:text.index('\ndone\n', text.index('/sbin/pfctl -t "${table}" -T ', start)) + 6]


def write(path, text, mode=0o644):
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write(text)
    os.chmod(path, mode)


def removal(script, now, later=None, seconds=0):
    """[what it did, in order] - a second waited, a table taken out - with config.xml holding `now`, and `later` once so
    many seconds have been waited."""
    with tempfile.TemporaryDirectory() as tmp:
        conf, calls = os.path.join(tmp, 'config.xml'), os.path.join(tmp, 'calls')
        write(conf, now)
        write(calls, '')
        if later is not None:
            write('%s.%d' % (conf, seconds), later)
        write(os.path.join(tmp, 'pfctl'), '#!/bin/sh\necho "pfctl $*" >> %s\n' % calls, 0o755)
        write(os.path.join(tmp, 'sleep'), '#!/bin/sh\necho "sleep $*" >> %s\nlater=%s.$(grep -c "^sleep " %s)\n'
                                          '[ ! -f "$later" ] || mv "$later" %s\n' % (calls, conf, calls, conf), 0o755)
        text = lines(script).replace('/sbin/pfctl', tmp + '/pfctl').replace('/conf/config.xml', conf)
        subprocess.run(['sh', '-c', text], env=dict(os.environ, PATH=tmp + os.pathsep + os.environ['PATH']), timeout=60)
        with open(calls, encoding='utf-8') as handle:
            return [re.sub(r'^pfctl -t (\S+) -T kill$', r'\1 taken out', line) for line in handle.read().splitlines()]


OUT = '%s taken out'

for script in ('install/uninstall.sh', 'pkg/post-deinstall.sh'):
    check('%s: both tables left while their aliases are there' % script, removal(script, config(TABLE, OTHER)), [])
    check('%s: one taken out once its alias is gone' % script, removal(script, config(OTHER)), [OUT % TABLE])
    check('%s: and both' % script, removal(script, config()), [OUT % TABLE, OUT % OTHER])
    check('%s, config.xml empty as it looks, whole 2 seconds later: waited for, and the aliases found' % script,
          removal(script, '', config(TABLE, OTHER), 2), ['sleep 1'] * 2)
    check('%s, config.xml half written: waited for too' % script,
          removal(script, config(TABLE, OTHER)[:60], config(TABLE, OTHER), 1), ['sleep 1'])
    check('%s, config.xml without its end: 5 seconds waited, no table taken out' % script,
          removal(script, ''), ['sleep 1'] * 5)

print('%d of %d checks failed' % (failures, checks) if failures else '%d checks passed' % checks)
sys.exit(1 if failures else 0)
