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
"""The readers of config.xml while OPNsense saves it.

OPNsense saves the file in place: Config::save() empties it, builds the new text and then writes it, so a
read in between finds nothing, or a text without its end. Each reader here is asked with a save under way -
the file emptied, a part of the text a moment later, all of it at last - and says what the whole file says.
One that stays without its end, and one that is not there, are answered as files that cannot be read:
nothing cut and nothing forgotten, and the page told.

    python3 tools/test-config-read.py"""
import contextlib
import io
import json
import os
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, 'src', 'opnsense', 'scripts', 'portguard')
sys.path.insert(0, SCRIPTS)
import cut                                                               # noqa: E402
import status                                                            # noqa: E402

failures = 0
checks = 0


def check(name, got, want):
    global failures, checks
    checks += 1
    ok = got == want
    failures += 0 if ok else 1
    print('%s %s%s' % ('ok  ' if ok else 'FAIL', name, '' if ok else ' - got %r, want %r' % (got, want)))


def write(path, text):
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write(text)


def patience(seconds):
    """How long a save is waited for: the seconds the scripts have, but for a file that never gets its end"""
    for module in (cut,):
        module.SAVE_WAIT = seconds


def saving(path, text):
    """A save as OPNsense makes it: the file emptied now, a part of the text later, then all of it."""
    def rest():
        for part in (text[:len(text) // 2], text):
            time.sleep(0.25)
            write(path, part)
    write(path, '')
    thread = threading.Thread(target=rest)
    thread.start()
    return thread


def page():
    """What status.py prints for the page, the firewall's commands saying nothing"""
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        status.main()
    return json.loads(out.getvalue())


CONFIG = (
    '<opnsense><interfaces><lan><if>igb1</if></lan></interfaces><OPNsense><PortGuard><general><enabled>1</enabled>'
    '<auto_isolate>1</auto_isolate></general><devices><device><enabled>1</enabled><mac>02:00:00:00:53:01</mac></device>'
    '</devices></PortGuard><Firewall><Alias><aliases><alias><enabled>1</enabled><name>portguard_blocked</name></alias>'
    '<alias><enabled>1</enabled><name>portguard_isolated</name></alias></aliases></Alias></Firewall></OPNsense></opnsense>')

# (what reads it, how it is asked, what it answers for a file that cannot be read)
READERS = (
    ('cut.py watched(), the blocked devices', lambda: cut.watched(path), None),
    ('cut.py watched(), the isolated devices', lambda: cut.watched(path, cut.ISOLATED), None),
    ('status.py', page, {'error': 'config.xml could not be read'}),
)


with tempfile.TemporaryDirectory() as tmp:
    path = os.path.join(tmp, 'config.xml')
    status.CONFIG = path
    status.run = lambda args, timeout=60: ''

    for name, ask, unread in READERS:
        write(path, CONFIG)
        whole = ask()
        check('%s: the file read' % name, whole != unread, True)
        save = saving(path, CONFIG)
        got = ask()
        save.join()
        check('%s: a save under way waited for' % name, got, whole)
        write(path, CONFIG[:-len('</opnsense>')])
        patience(0.4)
        began = time.monotonic()
        got = ask()
        check('%s: one that stays without its end cannot be read, and is waited for no longer' % name,
              (got, 0.4 <= time.monotonic() - began < 2), (unread, True))
        patience(5.0)
        os.remove(path)
        began = time.monotonic()
        got = ask()
        check('%s: one that is not there cannot be read, and is not waited for' % name,
              (got, time.monotonic() - began < 2), (unread, True))

print('%d of %d checks failed' % (failures, checks) if failures else '%d checks passed' % checks)
sys.exit(1 if failures else 0)
