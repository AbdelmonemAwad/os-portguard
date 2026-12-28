<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 * Origin: os-portguard (https://github.com/AbdelmonemAwad/os-portguard). These lines bind every
 * copy of this file and every work made from it or from any part of it, whole or in excerpt: a
 * port, a translation into any human or programming language, a rewording, a restructuring or a
 * rewrite, and anything an automated system - a machine-learning model, a code or text generator -
 * produces with this file or any part of it as its input. Each such work keeps these lines and the
 * BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
 * rewording these lines, or presenting such a work without them, infringes the author's copyright.
 *
 * apply.php as configd runs it, with OPNsense's classes stood in for by a script/load_phalcon.php of this test's
 * own on the include path: the alias made from the devices listed; and, with none listed or automatic isolation
 * off, removed - or switched off and kept where something else in the configuration names it. What names it is
 * looked for in the configuration OPNsense holds, not in config.xml, which a save empties before it writes it. No
 * OPNsense needed:
 *
 *   php tools/test-apply.php
 */

$root = dirname(__DIR__);
$failed = 0;
$checks = 0;

function check($ok, $what)
{
    global $failed, $checks;
    $checks++;
    echo ($ok ? 'ok   ' : 'FAIL ') . $what . "\n";
    if (!$ok) {
        $failed++;
    }
}

$stub = sys_get_temp_dir() . '/portguard-apply-' . getmypid();
@mkdir($stub . '/script', 0700, true);
file_put_contents($stub . '/script/load_phalcon.php', <<<'STUB'
<?php
namespace OPNsense\Core {
    class Config
    {
        public static function getInstance()
        {
            return new self();
        }

        public function __toString()
        {
            return (string)getenv('PORTGUARD_TEST_CONFIG');
        }

        public function lock()
        {
        }

        public function save()
        {
            echo "STUB saved\n";
        }
    }

    class Backend
    {
        public function configdRun($what)
        {
            return 'OK';
        }
    }
}

namespace OPNsense\Firewall {
    class Items
    {
        public $items = [];

        public function iterateItems()
        {
            foreach ($this->items as $uuid => $item) {
                yield $uuid => $item;
            }
        }

        public function Add()
        {
            return $this->items['new-' . count($this->items)] = new \stdClass();
        }

        public function del($uuid)
        {
            unset($this->items[$uuid]);
        }
    }

    class Alias
    {
        public $aliases;

        public function __construct()
        {
            $this->aliases = (object)['alias' => new Items()];
            foreach (json_decode(getenv('PORTGUARD_TEST_ALIASES'), true) as $uuid => $alias) {
                $this->aliases->alias->items[$uuid] = (object)$alias;
            }
        }

        public function getByName($name)
        {
            foreach ($this->aliases->alias->items as $item) {
                if ($item->name === $name) {
                    return $item;
                }
            }
            return null;
        }

        public function performValidation()
        {
            return [];
        }

        public function serializeToConfig()
        {
            echo 'STUB serialized ' . json_encode($this->aliases->alias->items) . "\n";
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
            $given = json_decode(getenv('PORTGUARD_TEST_SETTINGS'), true);
            $this->general = (object)$given['general'];
            $this->devices = (object)['device' => new \OPNsense\Firewall\Items()];
            foreach ($given['macs'] as $mac) {
                $this->devices->device->items[] = (object)['enabled' => '1', 'mac' => $mac];
            }
        }
    }
}
STUB);

/* apply.php as configd runs it: [the aliases it saved, by name; its answer] */
function apply($stub, $macs, $isolate, $aliases, $rules)
{
    global $root;
    $there = [];
    $entries = '';
    foreach ($aliases as $n => $name) {
        $there["u$n"] = ['name' => $name, 'type' => 'external', 'enabled' => '1'];
        $entries .= "<alias uuid=\"u$n\"><name>$name</name></alias>";
    }
    putenv('PORTGUARD_TEST_SETTINGS=' . json_encode(['general' => ['enabled' => '1', 'auto_isolate' => $isolate], 'macs' => $macs]));
    putenv('PORTGUARD_TEST_ALIASES=' . json_encode((object)$there));
    putenv("PORTGUARD_TEST_CONFIG=<opnsense><filter>$rules</filter><OPNsense><Firewall><Alias><aliases>$entries"
        . '</aliases></Alias></Firewall></OPNsense></opnsense>');
    $out = [];
    exec(escapeshellarg(PHP_BINARY) . ' -d display_errors=stderr -d include_path=' . escapeshellarg($stub) . ' '
        . escapeshellarg($root . '/src/opnsense/scripts/portguard/apply.php') . ' 2>/dev/null', $out, $rc);
    $saved = [];
    foreach ($out as $line) {
        if (strpos($line, 'STUB serialized ') === 0) {
            foreach (json_decode(substr($line, strlen('STUB serialized ')), true) as $alias) {
                $saved[$alias['name']] = $alias;
            }
        }
    }
    return [$saved, json_decode(end($out) ?: 'null', true)];
}

const BLOCKED = 'portguard_blocked';
const ISOLATED = 'portguard_isolated';
$rule = fn($name) => "<rule><source><address>$name</address></source></rule>";

[$aliases, $answer] = apply($stub, ['02-00-00-00-53-01'], '1', [], '');
check(($answer['status'] ?? '') === 'ok' && ($aliases[BLOCKED]['content'] ?? '') === '02:00:00:00:53:01'
    && ($aliases[BLOCKED]['type'] ?? '') === 'mac' && ($aliases[ISOLATED]['type'] ?? '') === 'external',
    'a device listed, automatic isolation on: both aliases made');
foreach ([[BLOCKED, 'no device listed'], [ISOLATED, 'automatic isolation off']] as [$name, $what]) {
    [$aliases, $answer] = apply($stub, [], '0', [$name], '');
    check(($answer['status'] ?? '') === 'ok' && !isset($aliases[$name]), "$what: $name removed, only its own entry naming it");
    [$aliases, $answer] = apply($stub, [], '0', [$name], $rule($name));
    check(($answer['status'] ?? '') === 'ok' && ($aliases[$name]['enabled'] ?? '') === '0',
        "$what, a rule naming $name in the configuration OPNsense holds: switched off, kept");
}

unlink($stub . '/script/load_phalcon.php');
rmdir($stub . '/script');
rmdir($stub);
echo $failed ? "$failed of $checks checks failed\n" : "$checks checks passed\n";
exit($failed ? 1 : 0);
