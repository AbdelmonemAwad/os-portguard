{#
 # SPDX-License-Identifier: BSD-2-Clause
 # Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 # Origin: os-portguard (https://github.com/AbdelmonemAwad/os-portguard). These lines bind every
 # copy of this file and every work made from it or from any part of it, whole or in excerpt: a
 # port, a translation into any human or programming language, a rewording, a restructuring or a
 # rewrite, and anything an automated system - a machine-learning model, a code or text generator -
 # produces with this file or any part of it as its input. Each such work keeps these lines and the
 # BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
 # rewording these lines, or presenting such a work without them, infringes the author's copyright.
 #
 # Firewall: Port Guard (XGS: Port Guard when os-xgs-npu is installed) - the devices blocked by their
 # MAC address, and the devices the firewall sees, each a click from being blocked - and the devices
 # isolated for reaching a command-and-control list (isolate.py), each with an undo button.
 #}

<style>
    /* KIT-CSS-BEGIN */
    .xgs-cards { display: flex; flex-wrap: wrap; gap: 12px; padding: 15px; }
    .xgs-cards.xgs-top { padding: 0 0 15px; }
    .xgs-card { flex: 1 1 200px; min-width: 190px; border: 1px solid rgba(128, 128, 128, 0.25);
                border-inline-start: 4px solid #9e9e9e; border-radius: 3px; padding: 10px 14px;
                background-color: rgba(128, 128, 128, 0.04); }
    .xgs-card.ok { border-inline-start-color: #5cb85c; }
    .xgs-card.warn { border-inline-start-color: #f0ad4e; }
    .xgs-card.bad { border-inline-start-color: #d9534f; }
    .xgs-card .k { font-size: 11px; text-transform: uppercase; letter-spacing: .04em; opacity: 0.6; }
    .xgs-card .v { font-size: 19px; font-weight: 600; line-height: 1.3; margin: 2px 0; }
    .xgs-card .s { font-size: 12px; opacity: 0.7; }
    .xgs-card .fa { opacity: 0.35; float: inline-end; font-size: 18px; margin-top: 2px; }
    .xgs-head { padding-top: 5px; padding-bottom: 5px; font-size: 16px; }
    /* KIT-CSS-END */
    /* a maker's name begins as its own letters do: on an Arabic page "CORP." had its full stop in front of the name */
    .tabulator-cell[tabulator-field="vendor"] { unicode-bidi: plaintext; text-align: -webkit-match-parent; text-align: match-parent; }
    /* A grid whose columns fill the width shows a one-pixel sideways bar when no vertical one takes
       the difference; wide screens never need to scroll it sideways. */
    @media (min-width: 768px) {
        #{{ formGridDevice['table_id'] }} .tabulator-tableholder, #grid-seen .tabulator-tableholder { overflow-x: hidden; }
    }
</style>

<script>
    $(document).ready(function () {
        /* KIT-JS-BEGIN */
        /* A string as OPNsense's API and Volt's lang._() hand it over - escaped - made plain for .text(). */
        function plain(value) {
            return $('<textarea/>').html(value === null || value === undefined ? '' : String(value)).text();
        }

        /* One card: cls '' (grey, no judgement), 'ok', 'warn' or 'bad'; icon a Font Awesome name. */
        function card(cls, icon, key, value, sub) {
            return $('<div class="xgs-card"/>').addClass(cls)
                .append($('<i class="fa"/>').addClass(icon))
                .append($('<div class="k"/>').text(plain(key)))
                .append($('<div class="v"/>').text(plain(value)))
                .append($('<div class="s"/>').text(plain(sub || ' ')));
        }

        /* Until the first reading: the same cards, their keys, and an ellipsis for every value. */
        function cards_wait(target, keys) {
            $(target).empty();
            $.each(keys, function (i, key) {
                $(target).append(card('', 'fa-ellipsis-h', key, '…', ''));
            });
        }

        /* The selected tab kept in the address, as on OPNsense's own tabbed pages. */
        function keep_tab() {
            if (window.location.hash !== '') {
                $('a[href="' + window.location.hash + '"]').tab('show');
            }
            $('.nav-tabs a').on('shown.bs.tab', function (e) {
                history.pushState(null, null, e.target.hash);
            });
        }
        /* KIT-JS-END */

        /* what the page says while the self-check has a part switched off (selfcheck.py) */
        const switched_off = "{{ lang._('switched off by the self-check: something it relies on in OPNsense changed. It is switched on again when a later check passes: every hour, and at the next boot or update.') }}";
        /* and while that, or switching it on again, is not done yet */
        const switched_late = "{{ lang._('not yet switched off, or on again, by the self-check: something it relies on in OPNsense changed. It is tried every hour, and at the next boot or update; until then it may be as it was.') }}";

        /* A device with several addresses - IPv4, IPv6, a link-local one - is a row of status.py's list
           for each; the cards count devices, by MAC address (2026-10-29: they counted rows, so a device
           with three addresses was three devices). */
        function devices(rows) {
            return new Set(rows.map(function (d) { return d.mac; })).size;
        }

        function draw(data) {
            const $cards = $('#pg-cards').empty();
            /* a call that failed - the web server's error, a session that ended - hands over {} */
            if (!data || data.error || !data.seen) {
                $cards.append(card('bad', 'fa-shield', "{{ lang._('Port Guard') }}", "{{ lang._('Status could not be read.') }}", ''));
                return;
            }
            const present = devices(data.seen.filter(function (d) { return d.listed; }));
            /* the blocks switched off by the self-check: said above the tabs, whichever is open */
            $('#pg-blocks-off').text(plain("{{ lang._('Device blocks') }}" + ': ' + (data.blocks_late ? switched_late : switched_off)))
                .toggle(!!(data.blocks_off || data.blocks_late));
            $cards.append(card(!data.enabled || !data.listed.length ? '' : (data.blocks_off || data.blocks_late ? 'warn' : 'ok'), 'fa-shield', "{{ lang._('Devices listed') }}",
                data.enabled ? String(data.listed.length) : "{{ lang._('off') }}",
                present + ' ' + "{{ lang._('of them seen now') }}"));
            $cards.append(card(data.blocked_now.length ? 'ok' : '', 'fa-ban', "{{ lang._('Addresses blocked now') }}",
                String(data.blocked_now.length), data.blocked_now.slice(0, 3).join(' ')));
            const packets = (data.counters.in || 0) + (data.counters.out || 0);
            $cards.append(card('', 'fa-filter', "{{ lang._('Blocked') }}", packets.toLocaleString(),
                "{{ lang._('packets since table loaded') }}"));
            $cards.append(card('', 'fa-sitemap', "{{ lang._('Devices seen') }}", String(devices(data.seen)),
                data.source === 'discovery' ? "{{ lang._('from host discovery') }}" : "{{ lang._('from the ARP and NDP tables') }}"));
        }

        function refresh() {
            ajaxGet('/api/portguard/service/status', {}, draw);
        }

        $("#{{ formGridDevice['table_id'] }}").UIBootgrid({
            search: '/api/portguard/settings/search_device',
            get: '/api/portguard/settings/get_device/',
            set: '/api/portguard/settings/set_device/',
            add: '/api/portguard/settings/add_device/',
            del: '/api/portguard/settings/del_device/',
            toggle: '/api/portguard/settings/toggle_device/'
        });

        /* What stands in the Commands column of the devices seen: Block, or that the device is blocked. OPNsense's grid
           draws the column whose id is "commands" with the formatter of that name alone, whatever its data-formatter
           says (opnsense_bootgrid.js, _parseColumns): named "block" only, the button was never drawn. Given under both
           names, for a grid that still reads data-formatter. */
        function block_button(column, row) {
            if (row.listed && row.blocks_off) {
                return '<span class="label label-warning">' + "{{ lang._('blocked') }}" + ' (' + "{{ lang._('off') }}" + ')</span>';
            }
            if (row.listed) {
                return '<span class="label label-danger">' + "{{ lang._('blocked') }}" + '</span>';
            }
            const quoted = function (v) {
                return String(v === null || v === undefined ? '' : v).replace(/"/g, '&quot;');
            };
            return '<button type="button" class="btn btn-default btn-xs pg-block" data-row-id="' + quoted(row.mac) +
                '" data-ip="' + quoted(row.ip) + '" data-vendor="' + quoted(row.vendor) + '">' + "{{ lang._('Block') }}" + '</button>';
        }

        /* The devices the firewall sees, from the same status script; the API escapes what it
           returns, so nothing here escapes it again. */
        $('#grid-seen').UIBootgrid({
            search: '/api/portguard/service/search_seen',
            options: {
                selection: false,
                formatters: {
                    mono: function (column, row) {
                        return '<code>' + row[column.id] + '</code>';
                    },
                    commands: block_button,
                    block: block_button
                }
            }
        });

        $(document).on('click', '.pg-block', function () {
            const mac = $(this).attr('data-row-id') || '';
            const ip = $(this).attr('data-ip') || '';
            const vendor = $(this).attr('data-vendor') || '';
            stdDialogConfirm("{{ lang._('Block this device') }}",
                "{{ lang._('Nothing will pass the firewall to or from it once applied - this page included, if it is the device you are using now.') }}" +
                '<br/><br/><code>' + $('<div/>').text(mac + '  ' + ip).html() + '</code>',
                "{{ lang._('Yes') }}", "{{ lang._('Cancel') }}", function () {
                    ajaxCall('/api/portguard/settings/add_device', {'device': {'enabled': '1', 'mac': mac,
                        'description': (vendor + ' ' + ip).trim()}}, function (data) {
                        if (!data || data.result !== 'saved') {
                            /* Refused - listed already, though switched off, say: the model's reasons,
                               not the note that the list has changed, which it has not (2026-10-29). */
                            const reasons = data && data.validations ? Object.values(data.validations) : [];
                            if (reasons.length) {
                                stdDialogInform("{{ lang._('Block this device') }}",
                                    $('<div/>').text(reasons.map(plain).join(' ')).html(), "{{ lang._('Close') }}");
                            }
                            $("#{{ formGridDevice['table_id'] }}").bootgrid('reload');
                            return;
                        }
                        $("#{{ formGridDevice['table_id'] }}").bootgrid('reload');
                        $('#grid-seen').bootgrid('reload');
                        $('#pg-apply-needed').show();
                        refresh();
                    });
                });
        });

        /* a device added, changed, switched or deleted in the list waits for Apply too: OPNsense's grid
           sends this event for each */
        $(document).on('settings-changed', function () {
            $('#pg-apply-needed').show();
        });

        /* The Isolated devices tab: what isolate.py isolated, why and until when, each with Undo; and
           what os-netreport recorded that was not isolated, with why. Reading it also tells isolate.py
           the address this page is opened from, which it never isolates. */
        const not_why = {
            'no MAC': "{{ lang._('not isolated: no MAC') }}",
            'this firewall': "{{ lang._('not isolated: this firewall') }}",
            'a gateway': "{{ lang._('not isolated: a gateway') }}",
            'the address this page is opened from': "{{ lang._('not isolated: an address this page was opened from') }}",
            'the HA peer': "{{ lang._('not isolated: the HA peer') }}",
            'logged in to the web GUI or SSH of this firewall': "{{ lang._('not isolated: logged in to the web GUI or SSH of this firewall') }}",
            'undone': "{{ lang._('not isolated again: undone, until its isolation would have ended and a newer connection') }}",
            'expired': "{{ lang._('not isolated again: its isolation ended, until a newer connection') }}",
            'turned off': "{{ lang._('not isolated again: let go when automatic isolation was turned off, until a newer connection') }}",
            'firewall MAC': "{{ lang._('not isolated again: let go as a MAC address of this firewall, until a newer connection') }}"
        };

        function when(seconds) {
            return seconds ? new Date(seconds * 1000).toLocaleString() : '';
        }

        function reached(list) {
            return "{{ lang._('reached %s') }}".replace('%s', plain(list || '?'));
        }

        function draw_isolated(data) {
            const $rows = $('#pg-isolated tbody').empty();
            const $others = $('#pg-not-isolated tbody').empty();
            /* a list that could not be read (another run holds the list, isolate.py stopped) is said so,
               not drawn as "off" and empty */
            if (!data || data.error || data.status === 'failed' || typeof data.on !== 'boolean') {
                $('#pg-isolate-note').text(plain("{{ lang._('Status could not be read.') }}") +
                    (data && data.message ? ' (' + plain(data.message) + ')' : '')).show();
                return;
            }
            /* off, or switched off by the self-check, which lets go what was isolated */
            $('#pg-isolate-note').text(plain(data.held_off || data.held_late ?
                "{{ lang._('Automatic isolation') }}" + ': ' + (data.held_late ? switched_late : switched_off) :
                "{{ lang._('Automatic isolation is off; it is turned on under Settings.') }}"))
                .toggle(!data.on || !!data.held_off || !!data.held_late);
            (data.isolated || []).forEach(function (d) {
                /* the addresses held for it (those that reached the list where none is); a device ARP and
                   NDP show no address of now, one whose MAC address others share, and one the firewall's
                   table does not hold are said, not drawn as held */
                const $where = $('<td/>').text(((d.holding || []).length ? d.holding : (d.addresses || [])).join(' '));
                if (!(d.addresses_now || []).length) {
                    $where.append($('<div class="text-muted"/>')
                        .text(plain("{{ lang._('No address of it is seen now.') }}")));
                }
                if (d.shared) {
                    $where.append($('<div class="text-muted"/>')
                        .text(plain("{{ lang._('Its MAC address shows more than one IPv4 address: only the addresses that reached the list, and those it had alone, are held.') }}")));
                }
                if (d.held === false) {
                    $where.append($('<div class="text-warning"/>')
                        .text(plain("{{ lang._('The firewall does not hold its addresses now.') }}")));
                }
                $rows.append($('<tr/>')
                    .append($('<td/>').append($('<code/>').text(d.mac)))
                    .append($where)
                    .append($('<td/>').text(plain(d.name || '')))
                    .append($('<td/>').text(reached(d.list)))
                    .append($('<td/>').text(when(d.since)))
                    .append($('<td/>').text(when(d.until)))
                    .append($('<td/>').append($('<button type="button" class="btn btn-default btn-xs pg-undo"/>')
                        .attr('data-mac', d.mac).text(plain("{{ lang._('Undo') }}")))));
            });
            if (!(data.isolated || []).length) {
                $rows.append($('<tr/>').append($('<td colspan="7" class="text-muted"/>')
                    .text(plain("{{ lang._('No device is isolated.') }}"))));
            }
            (data.not_isolated || []).forEach(function (d) {
                $others.append($('<tr/>')
                    .append($('<td/>').text(d.address || ''))
                    .append($('<td/>').append($('<code/>').text(d.mac || '-')))
                    .append($('<td/>').text(plain(d.name || '')))
                    .append($('<td/>').text(reached(d.list)))
                    .append($('<td/>').text(when(d.last)))
                    .append($('<td/>').text(plain(not_why[d.reason] || d.reason || ''))));
            });
            $('#pg-not-isolated-box').toggle((data.not_isolated || []).length > 0);
        }

        function refresh_isolated() {
            ajaxGet('/api/portguard/service/isolated', {}, draw_isolated);
        }

        $(document).on('click', '.pg-undo', function () {
            const mac = $(this).attr('data-mac') || '';
            stdDialogConfirm("{{ lang._('Undo the isolation') }}",
                "{{ lang._('The device is let through at once. It is not isolated again before its isolation would have ended, and after that only when os-netreport records a newer connection of it to a command-and-control list.') }}" +
                '<br/><br/><code>' + $('<div/>').text(mac).html() + '</code>',
                "{{ lang._('Yes') }}", "{{ lang._('Cancel') }}", function () {
                    ajaxCall('/api/portguard/service/release', {'mac': mac}, function (data) {
                        if (!data || data.status !== 'ok') {
                            stdDialogInform("{{ lang._('Undo the isolation') }}",
                                $('<div/>').text(plain("{{ lang._('The isolation could not be undone.') }}") +
                                    (data && data.message ? ' ' + plain(data.message) : '')).html(), "{{ lang._('Close') }}");
                        }
                        refresh_isolated();
                        refresh();
                    });
                });
        });

        /* Apply is the Settings form's own button: the note takes the reader there. */
        $('#pg-apply-go').click(function (e) {
            e.preventDefault();
            $('#maintabs a[href="#settings"]').tab('show');
        });

        /* the cards, and the list of the tab on screen */
        $('#refreshAct').click(function () {
            refresh();
            const tab = $('#maintabs li.active a').attr('href');
            if (tab === '#devices') {
                $("#{{ formGridDevice['table_id'] }}").bootgrid('reload');
            } else if (tab === '#seen') {
                $('#grid-seen').bootgrid('reload');
            } else if (tab === '#isolated') {
                refresh_isolated();
            }
        });

        mapDataToFormUI({'frm_general': '/api/portguard/settings/get'}).done(function () {
            $('.selectpicker').selectpicker('refresh');
        });

        $('#applyAct').click(function () {
            const $button = $(this).prop('disabled', true);
            const $progress = $('#frm_general_progress').addClass('fa fa-spinner fa-pulse');
            const done = function () {
                $progress.removeClass('fa fa-spinner fa-pulse');
                $button.prop('disabled', false);
            };
            saveFormToEndpoint('/api/portguard/settings/set', 'frm_general', function () {
                ajaxCall('/api/portguard/service/apply', {}, function (data) {
                    done();
                    const ok = !!data && data.status === 'ok';
                    const lines = (data && data.changes ? data.changes : []).concat(data && data.errors ? data.errors : []);
                    /* failed without a word: configd away, or an Apply longer than the two minutes it is waited for */
                    const silent = ok ? "{{ lang._('Nothing to change.') }}" : "{{ lang._('The apply did not return anything that could be read.') }}";
                    $('#pg-result').attr('class', ok ? 'text-muted' : 'alert alert-danger')
                        .text(plain(lines.length ? lines.join(' · ') : silent)).show();
                    /* the list still waits for an Apply after one that failed */
                    if (ok) {
                        $('#pg-apply-needed').hide();
                    }
                    refresh();
                    refresh_isolated();
                    $('#grid-seen').bootgrid('reload');
                });
            }, false, done);
        });

        cards_wait('#pg-cards', ["{{ lang._('Devices listed') }}", "{{ lang._('Addresses blocked now') }}",
            "{{ lang._('Blocked') }}", "{{ lang._('Devices seen') }}"]);
        refresh();
        refresh_isolated();
        keep_tab();
    });
</script>

<div class="xgs-cards xgs-top" id="pg-cards"></div>
<div class="text-muted clearfix" style="padding: 0 0 10px;">
    <button id="refreshAct" class="btn btn-default btn-xs pull-right" type="button" title="{{ lang._('Refresh') }}"><i class="fa fa-fw fa-refresh"></i></button>
    {{ lang._('A listed device is stopped at the firewall: nothing it sends passes through it, and nothing reaches it through it. Two devices behind the same switch still reach each other - their frames never come to the firewall.') }}
</div>
<div id="pg-blocks-off" class="alert alert-warning" style="display: none; margin: 0 0 10px;"></div>
<div id="pg-apply-needed" style="display: none; padding: 0 0 10px;">
    <a href="#settings" id="pg-apply-go" class="text-warning">{{ lang._('List changed; Apply puts it into the firewall.') }}</a>
</div>

<ul class="nav nav-tabs" data-tabs="tabs" id="maintabs">
    <li class="active"><a data-toggle="tab" href="#devices">{{ lang._('Blocked devices') }}</a></li>
    <li><a data-toggle="tab" href="#seen">{{ lang._('Devices seen') }}</a></li>
    <li><a data-toggle="tab" href="#isolated">{{ lang._('Isolated devices') }}</a></li>
    <li><a data-toggle="tab" href="#settings">{{ lang._('Settings') }}</a></li>
</ul>

<div class="tab-content content-box">
    <div id="devices" class="tab-pane active">
        {{ partial('layout_partials/base_bootgrid_table', formGridDevice) }}
    </div>
    <div id="seen" class="tab-pane">
        <table id="grid-seen" class="table table-condensed table-hover table-striped table-responsive">
            <thead>
                <tr>
                    <th data-column-id="id" data-type="string" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                    <th data-column-id="interface" data-type="string">{{ lang._('Interface') }}</th>
                    <th data-column-id="mac" data-formatter="mono" data-type="string">{{ lang._('MAC address') }}</th>
                    <th data-column-id="ip" data-type="string">{{ lang._('IP address') }}</th>
                    <th data-column-id="vendor" data-type="string">{{ lang._('Maker') }}</th>
                    <th data-column-id="commands" data-formatter="block" data-sortable="false" data-width="7em">{{ lang._('Commands') }}</th>
                </tr>
            </thead>
            <tbody></tbody>
            <tfoot></tfoot>
        </table>
    </div>
    <div id="isolated" class="tab-pane">
        <div class="text-muted" style="padding: 10px 15px 0;">
            {{ lang._('A device os-netreport saw reaching a command-and-control list is isolated by its MAC address for the time set under Settings: the firewall blocks the addresses it is seen with, both ways - an address it takes later from the next minute. Never the firewall itself, its gateways, its HA peer\'s addresses set under High Availability, an address logged in to its web GUI or SSH, or an address this page was opened from in the last 7 days.') }}
        </div>
        <div id="pg-isolate-note" class="text-warning" style="display: none; padding: 10px 15px 0;"></div>
        <table id="pg-isolated" class="table table-condensed table-striped">
            <thead>
                <tr>
                    <th>{{ lang._('MAC address') }}</th>
                    <th>{{ lang._('IP address') }}</th>
                    <th>{{ lang._('Name') }}</th>
                    <th>{{ lang._('Reason') }}</th>
                    <th>{{ lang._('Isolated at') }}</th>
                    <th>{{ lang._('Until') }}</th>
                    <th style="width: 7em;">{{ lang._('Commands') }}</th>
                </tr>
            </thead>
            <tbody></tbody>
        </table>
        <div id="pg-not-isolated-box" style="display: none;">
            <div class="xgs-head" style="padding: 10px 15px 0;">{{ lang._('Not isolated') }}</div>
            <table id="pg-not-isolated" class="table table-condensed table-striped">
                <thead>
                    <tr>
                        <th>{{ lang._('IP address') }}</th>
                        <th>{{ lang._('MAC address') }}</th>
                        <th>{{ lang._('Name') }}</th>
                        <th>{{ lang._('Reason') }}</th>
                        <th>{{ lang._('Last connection') }}</th>
                        <th>{{ lang._('Why not') }}</th>
                    </tr>
                </thead>
                <tbody></tbody>
            </table>
        </div>
    </div>
    <div id="settings" class="tab-pane">
        {{ partial("layout_partials/base_form", ['fields': generalForm, 'id': 'frm_general', 'apply_btn_id': 'applyAct']) }}
        <div style="padding: 0 15px 15px;"><div id="pg-result" style="display: none;"></div></div>
    </div>
</div>

{{ partial("layout_partials/base_dialog", ['fields': deviceForm, 'id': formGridDevice['edit_dialog_id'], 'label': lang._('Edit device')]) }}

{{ partial("OPNsense/PortGuard/credit") }}
