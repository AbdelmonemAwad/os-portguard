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
"""Apply: apply.php run as configd runs it, and what the page makes of its answer.

apply.php runs with stand-ins for what it reaches of OPNsense - a script/load_phalcon.php of this test's on PHP's
include path giving Config (config.xml as a JSON file here, locked and saved as OPNsense's Config locks and saves
it), Backend, and the Alias and the plugin's own models over it - and with /tmp's rules files in a directory of the
test's. The page's own script runs under node with stand-ins for jQuery and OPNsense's functions.

What is checked: a filter reload pf took is ok; one configd answers with an error, one it does not answer and one
pf refused - OK all the same, with what pf said of them left in /tmp/rules.debug.error - are failed, with why, and
the rest of Apply runs on: the aliases, the cut, the isolation; an older refusal says nothing of a reload pf took,
nor of one with the firewall disabled, which writes no rules, nor does the empty file of another reload just begun,
nor /tmp/rules.error alone, which OPNsense writes of an alias of ports by URL too. A configuration another page
saves while Apply is under way is kept, with Apply's own change. And the page: what changed in grey, an Apply that failed in red with why, one that
brought no answer said as that and not as "Nothing to change.", the note that the list has changed shown for each
change OPNsense's grid makes and left standing until an Apply went well, a status that did not come said so, and
Block beside each device seen, under the name OPNsense's grid asks for.

    python3 tools/test-apply.py"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APPLY = os.path.join(ROOT, 'src', 'opnsense', 'scripts', 'portguard', 'apply.php')
PAGE = os.path.join(ROOT, 'src', 'opnsense', 'mvc', 'app', 'views', 'OPNsense', 'PortGuard', 'index.volt')

failures = 0
checks = 0


def check(name, got, want):
    global failures, checks
    checks += 1
    ok = got == want
    failures += 0 if ok else 1
    print('%s %s%s' % ('ok  ' if ok else 'FAIL', name, '' if ok else ' - got %r, want %r' % (got, want)))


# ---------------------------------------------------------------------------------------------------- apply.php
STAND_INS = r'''<?php
namespace OPNsense\Core {
    class Config
    {
        private static $me = null;
        private $file;
        public $data;
        public static function getInstance()
        {
            if (self::$me === null) {
                self::$me = new self();
                self::$me->file = fopen(getenv('TEST_DIR') . '/config.xml', 'r+');
                self::$me->load();
            }
            return self::$me;
        }
        private function load()
        {
            fseek($this->file, 0);
            $this->data = json_decode(stream_get_contents($this->file), true);
        }
        public function lock()
        {
            flock($this->file, LOCK_EX);
            $this->load();
            return $this;
        }
        /* the configuration as OPNsense holds it, as text: what names an alias is looked for in it */
        public function __toString()
        {
            return json_encode($this->data);
        }
        public function save()
        {
            flock($this->file, LOCK_EX);
            fseek($this->file, 0);
            ftruncate($this->file, 0);
            fwrite($this->file, json_encode($this->data));
            fflush($this->file);
            flock($this->file, LOCK_UN);
        }
    }
    class Backend
    {
        public function configdRun($event)
        {
            $dir = getenv('TEST_DIR');
            file_put_contents($dir . '/asked', $event . "\n", FILE_APPEND);
            if ($event !== 'filter reload skip_alias') {
                return strpos($event, 'portguard ') === 0 ? '{"status": "ok"}' : "OK\n\n";
            }
            /* by another process, as the reload is one: PHP then goes on giving what it read of a file before */
            foreach (json_decode(getenv('TEST_FILES') ?: '[]', true) as $name => $text) {
                exec($text === null ? "rm -f '$dir/$name'" : "printf %s " . escapeshellarg($text) . " > '$dir/$name'");
            }
            return getenv('TEST_ANSWER');
        }
    }
}
namespace OPNsense\Firewall {
    use OPNsense\Core\Config;

    class Alias
    {
        public $aliases;
        private $rows;
        public function __construct()
        {
            $this->rows = array_map(fn ($row) => (object)$row, Config::getInstance()->data['aliases']);
            $this->aliases = (object)['alias' => $this];
        }
        public function getByName($name)
        {
            foreach ($this->rows as $row) {
                if ($row->name === $name) {
                    return $row;
                }
            }
            return null;
        }
        public function iterateItems()
        {
            return new \ArrayIterator($this->rows);
        }
        public function Add()
        {
            return $this->rows[] = (object)[];
        }
        public function del($id)
        {
            unset($this->rows[$id]);
        }
        public function performValidation()
        {
            /* another page saves its setting now: it waits where config.xml is locked, and is done at once where not */
            if (getenv('TEST_OTHER')) {
                exec(PHP_BINARY . ' ' . getenv('TEST_OTHER') . ' > /dev/null 2>&1 &');
                for ($i = 0; $i < 20 && !file_exists(getenv('TEST_DIR') . '/other-done'); $i++) {
                    usleep(100000);
                    clearstatcache();
                }
            }
            return [];
        }
        public function serializeToConfig()
        {
            Config::getInstance()->data['aliases'] = array_values(array_map(fn ($row) => (array)$row, $this->rows));
        }
    }
}
namespace OPNsense\PortGuard {
    class PortGuard
    {
        public $general;
        public $devices;
        public function __construct()
        {
            $data = \OPNsense\Core\Config::getInstance()->data;
            $this->general = (object)$data['general'];
            $rows = array_map(fn ($mac) => (object)['enabled' => '1', 'mac' => $mac], $data['devices']);
            $this->devices = (object)['device' => new class ($rows) {
                private $rows;
                public function __construct($rows)
                {
                    $this->rows = $rows;
                }
                public function iterateItems()
                {
                    return new \ArrayIterator($this->rows);
                }
            }];
        }
    }
}
'''
OTHER = r'''<?php
require getenv('TEST_DIR') . '/script/load_phalcon.php';
$config = OPNsense\Core\Config::getInstance()->lock();
$config->data['other'] = 'saved meanwhile';
$config->save();
touch(getenv('TEST_DIR') . '/other-done');
'''
STEPS = ['filter reload skip_alias', 'template reload OPNsense/Filter', 'filter refresh_aliases', 'portguard cut', 'portguard isolate']


def applied(answer='OK\n\n', files=None, before=None, other=False):
    """apply.php run on one listed device. The filter's reload answers so, and writes these files of /tmp, or takes
    away one given as None; before gives those there before Apply, each its age in seconds and what it holds. Its
    answer, what it asked configd and config.xml afterwards."""
    with tempfile.TemporaryDirectory() as work:
        os.makedirs(os.path.join(work, 'script'))
        with open(APPLY, encoding='utf-8') as handle:
            script = handle.read()
        script = script.replace("'/tmp/", "'%s/" % work).replace("'/conf/", "'%s/" % work).replace('/sbin/pfctl', 'true')
        for name, text in (('apply.php', script), ('script/load_phalcon.php', STAND_INS), ('other.php', OTHER),
                           ('config.xml', json.dumps({'general': {'enabled': '1', 'auto_isolate': '0'}, 'aliases': [],
                                                      'devices': ['02-00-00-00-00-66']}))):
            with open(os.path.join(work, name), 'w', encoding='utf-8') as handle:
                handle.write(text)
        for name, (ago, text) in (before or {}).items():
            path = os.path.join(work, name)
            with open(path, 'w', encoding='utf-8') as handle:
                handle.write(text)
            os.utime(path, (os.stat(path).st_atime - ago, os.stat(path).st_mtime - ago))
        env = dict(os.environ, TEST_DIR=work, TEST_ANSWER=answer, TEST_FILES=json.dumps(files or {}))
        if other:
            env['TEST_OTHER'] = os.path.join(work, 'other.php')
        done = subprocess.run(['php', '-d', 'include_path=' + work, os.path.join(work, 'apply.php')], env=env,
                              capture_output=True, text=True, timeout=60)
        if other:
            wait = 'for i in 1 2 3 4 5 6 7 8 9 10; do [ -f "$1/other-done" ] && exit 0; sleep 1; done; exit 1'
            subprocess.run(['sh', '-c', wait, 'sh', work], check=False)
        try:
            said = json.loads(done.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            said = {'unreadable': done.stdout + done.stderr}
        with open(os.path.join(work, 'asked'), encoding='utf-8') as handle:
            asked = handle.read().splitlines()
        with open(os.path.join(work, 'config.xml'), encoding='utf-8') as handle:
            return said, asked, json.load(handle)


REFUSED = ['filter reload: pf refused the rules and goes on with those before; OPNsense\'s status says why']
SAID = '/tmp/rules.debug:60: syntax error'
TAKEN = {'rules.debug': 'pass all', 'rules.debug.error': None}
HOUR_AGO = {'rules.debug': (3601, 'pass all'), 'rules.debug.error': (3600, SAID), 'rules.error': (3600, SAID)}
for what, given, want in (
        ('pf took the rules', {'files': TAKEN}, ('ok', None)),
        ('pf took them, and had refused some an hour ago', {'files': TAKEN, 'before': HOUR_AGO}, ('ok', None)),
        ('the firewall disabled, no rules written, pf had refused some an hour ago', {'before': HOUR_AGO}, ('ok', None)),
        ('pf took them, OPNsense says an alias of ports by URL is wrong', {'files': dict(TAKEN, **{'rules.error': 'not a port'})}, ('ok', None)),
        ('pf took them, another reload has just begun', {'files': dict(TAKEN, **{'rules.debug.error': ''})}, ('ok', None)),
        ('pf refused the rules', {'files': {'rules.debug': 'x', 'rules.debug.error': SAID, 'rules.error': SAID}, 'before': HOUR_AGO},
         ('failed', REFUSED)),
        ('pf refused the first rules it was ever given', {'files': {'rules.debug': 'x', 'rules.debug.error': SAID}}, ('failed', REFUSED)),
        ('configd answers with an error', {'answer': 'Error (1)\n\n', 'files': TAKEN}, ('failed', ['filter reload: Error (1)'])),
        ('configd does not answer', {'answer': ''}, ('failed', ['filter reload: no answer']))):
    answer, asked_for, saved = applied(**given)
    check('apply.php, %s' % what, (answer.get('status', answer), answer.get('errors')), want)
    check('... what it did said all the same, and the rest of Apply run', (answer.get('changes'), asked_for),
          (['portguard_blocked: added', '1 device(s)'], STEPS))
answer, asked_for, saved = applied(files=TAKEN, other=True)
check('apply.php, another page saving its setting meanwhile: both changes are in config.xml',
      (answer.get('status'), saved.get('other'), [row['name'] for row in saved['aliases']]), ('ok', 'saved meanwhile', ['portguard_blocked']))

# ----------------------------------------------------------------------------------------------------- the page
JQUERY = r'''
/* in place of jQuery and of OPNsense's own: each element's words, class and whether it is shown, by its selector */
const seen = {}, clicks = {}, events = {}, grids = {};
const known = {};
const $ = function (what) {
    const name = typeof what === 'string' ? what : (what && what.name) || '?';
    if (known[name] && name.charAt(0) !== '<') { return known[name]; }
    const it = {name: name};
    const note = function (key, value) { seen[name] = Object.assign(seen[name] || {}, {[key]: value}); };
    const answers = {
        name: name,
        text: function (v) { if (v === undefined) { return it.words || ''; } it.words = String(v); note('text', it.words); return me; },
        html: function (v) { it.words = String(v); return me; },
        attr: function (key, v) { if (v !== undefined && key === 'class') { note('class', v); } return me; },
        show: function () { note('shown', true); return me; },
        hide: function () { note('shown', false); return me; },
        toggle: function (v) { note('shown', !!v); return me; },
        click: function (f) { clicks[name] = f; return me; },
        UIBootgrid: function (given) { grids[name] = given; return me; },
        on: function (what, f) { events[what] = f; return me; },
        ready: function (f) { f(); return me; }
    };
    const me = new Proxy(function () {}, {get: function (_t, key) { return answers[key] || function () { return me; }; }});
    known[name] = me;
    return me;
};
$.each = function (list, f) { Object.keys(list).forEach(function (k) { f(k, list[k]); }); };
const document = {}, window = {location: {hash: ''}}, history = {};
const ajaxGet = function (url, _data, f) { if (STATUS && url.endsWith('/service/status')) { f(STATUS); } };
const mapDataToFormUI = function () { return $('form'); };
const saveFormToEndpoint = function (_url, _form, saved) { saved(); };
const ajaxCall = function (_url, _data, f) { f(ANSWER); };
'''


def page(then, answer=None, status=None):
    """What the page shows once its script has run and then this: Apply answered so, the status so (None: not yet)."""
    with open(PAGE, encoding='utf-8') as handle:
        script = handle.read().split('<script>', 1)[1].split('</script>', 1)[0]
    script = re.sub(r"\{\{ lang\._\('((?:[^'\\]|\\.)*)'\) \}\}", lambda m: m.group(1).replace('"', '\\"'), script)
    script = re.sub(r'\{\{.*?\}\}', 'volt', script)
    script = ('const ANSWER = %s, STATUS = %s;\n' % (json.dumps(answer), json.dumps(status)) + JQUERY + script +
              '\n%s\nprocess.stdout.write(JSON.stringify(seen));\n' % then)
    done = subprocess.run([shutil.which('node') or 'node', '-'], input=script, capture_output=True, text=True, timeout=60)
    return {'stopped': done.stderr.strip()[-600:]} if done.returncode else json.loads(done.stdout)


def pressed(answer):
    """What the page says once Apply is pressed and answered so, the note that the list has changed shown before."""
    said = page("$('#pg-apply-needed').show();\nclicks['#applyAct'].call($('#applyAct'));", answer=answer)
    result = said.get('#pg-result', {})
    return said.get('stopped', (result.get('class'), result.get('text'), said.get('#pg-apply-needed', {}).get('shown')))


if not shutil.which('node'):
    # on a CI runner a skip would pass with nothing looked at
    check('node(1) is not here: the page is not looked at', bool(os.environ.get('CI')), False)
else:
    NO_ANSWER = 'The apply did not return anything that could be read.'
    for what, answer, want in (
            ('went well', {'status': 'ok', 'changes': ['portguard_blocked: added', '1 device(s)']},
             ('text-muted', 'portguard_blocked: added · 1 device(s)', False)),
            ('went well with nothing to change', {'status': 'ok', 'changes': []}, ('text-muted', 'Nothing to change.', False)),
            ('failed, with why', {'status': 'failed', 'changes': ['portguard_blocked: added'], 'errors': REFUSED},
             ('alert alert-danger', 'portguard_blocked: added · ' + REFUSED[0], True)),
            ('failed without a word', {'status': 'failed'}, ('alert alert-danger', NO_ANSWER, True)),
            ('brought nothing', None, ('alert alert-danger', NO_ANSWER, True)),
            ('ended in the web server\'s own error', {'status': 503, 'statusText': 'Service Unavailable'},
             ('alert alert-danger', NO_ANSWER, True))):
        check('the page, an Apply that %s: its line, and whether the changed list is still said' % what, pressed(answer), want)
    for what, then, want in (('as it opens: nothing said of Apply', '', None),
                             ('the grid says that its list has changed: Apply asked for', "events['settings-changed']();", True)):
        said = page(then)
        check('the page, %s' % what, said.get('stopped', said.get('#pg-apply-needed', {}).get('shown')), want)
    # OPNsense's grid draws the column "commands" with the formatter of that name, and no other
    DEVICE = {'mac': '02:00:00:00:00:07', 'ip': '192.0.2.7', 'vendor': 'Example "Works"', 'listed': False, 'blocks_off': False}
    BUTTON = ('<button type="button" class="btn btn-default btn-xs pg-block" data-row-id="02:00:00:00:00:07" '
              'data-ip="192.0.2.7" data-vendor="Example &quot;Works&quot;">Block</button>')
    for what, row, want in (('one not blocked: Block', DEVICE, BUTTON),
                            ('one blocked: said', dict(DEVICE, listed=True), '<span class="label label-danger">blocked</span>'),
                            ('one blocked, its entry switched off: said', dict(DEVICE, listed=True, blocks_off=True),
                             '<span class="label label-warning">blocked (off)</span>')):
        said = page("const draw = grids['#grid-seen'].options.formatters.commands;\n"
                    "seen.drawn = {text: draw ? draw({id: 'commands'}, %s) : 'nothing'};" % json.dumps(row))
        check('the page, the Commands column of the devices seen, %s' % what, said.get('stopped', said.get('drawn', {}).get('text')), want)
    for what, status in (('failed', {}), ('told that it could not be read', {'error': 'Status could not be read.'})):
        said = page('', status=status)
        check('the page, a status that %s: said so' % what, said.get('stopped', said.get('<div class="v"/>', {}).get('text')),
              'Status could not be read.')

print('%d checks, %d failures' % (checks, failures))
sys.exit(1 if failures else 0)
