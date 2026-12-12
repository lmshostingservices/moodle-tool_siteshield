<?php
// This file is part of Moodle - https://moodle.org/
//
// Moodle is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Moodle is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with Moodle.  If not, see <https://www.gnu.org/licenses/>.

namespace tool_siteshield\task;

use tool_siteshield\local\engine;
use tool_siteshield\local\notifier;
use tool_siteshield\local\store;

/**
 * Every 15 minutes: compare code, moodledata scripts, admins, plugins and cron jobs with the baseline.
 *
 * @package    tool_siteshield
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class watch_task extends \core\task\scheduled_task {
    /**
     * Task name.
     *
     * @return string
     */
    public function get_name() {
        return get_string('task_watch', 'tool_siteshield');
    }

    /**
     * Compare and alert.
     *
     * @return void
     */
    public function execute() {
        // A quiet, missing or forged server engine report is itself a reason to alert.
        $link = \tool_siteshield\local\serverlink::read(true);
        if ($link['issues']) {
            notifier::process(['findings' => $link['issues']], 'watch');
        }
        $state = engine::baseline_state();
        if ($state === 'none') {
            mtrace('Site Shield: no baseline yet; the first clean scan records one.');
            return;
        }
        if ($state !== 'ok') {
            // Deleting or editing the baseline is how an attacker would make the watch go quiet.
            $finding = [
                'id' => 'baseline-' . $state,
                'severity' => 'high',
                'area' => get_string('serverlink_area', 'tool_siteshield'),
                'title' => get_string('baseline_' . $state, 'tool_siteshield'),
                'detail' => get_string('baseline_tampered_desc', 'tool_siteshield'),
                'fix' => get_string('baseline_tampered_fix', 'tool_siteshield'),
                'evidence' => [],
            ];
            $report = ['findings' => [$finding], 'counts' => ['critical' => 0, 'high' => 1, 'medium' => 0, 'low' => 0,
                'info' => 0, 'pass' => 0], 'score' => 90, 'verdict' => 'Exposed', 'meta' => ['time' => time()], 'notes' => []];
            store::save('watch', $report);
            set_config('lastwatch', time(), 'tool_siteshield');
            set_config('lastwatchserious', 1, 'tool_siteshield');
            $sent = notifier::process($report, 'watch');
            mtrace("Site Shield watch: the baseline is {$state}; {$sent} new alert(s).");
            return;
        }
        $report = engine::watch();
        $serious = $report['counts']['critical'] + $report['counts']['high'];
        // Only keep watch results that found something, plus one every 6 hours as a heartbeat.
        $last = store::latest('watch');
        if ($serious || !$last || $last['meta']['time'] < time() - 6 * HOURSECS) {
            store::save('watch', $report);
        }
        set_config('lastwatch', time(), 'tool_siteshield');
        set_config('lastwatchserious', $serious, 'tool_siteshield');
        $sent = notifier::process($report, 'watch');
        mtrace("Site Shield watch: {$serious} serious change(s), {$sent} new alert(s).");
    }
}
