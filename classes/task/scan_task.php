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
 * Daily full in-site scan.
 *
 * @package    tool_siteshield
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class scan_task extends \core\task\scheduled_task {
    /**
     * Task name.
     *
     * @return string
     */
    public function get_name() {
        return get_string('task_scan', 'tool_siteshield');
    }

    /**
     * Run the scan, save it and alert.
     *
     * @return void
     */
    public function execute() {
        self::run();
    }

    /**
     * Shared by the scheduled and the ad hoc task.
     *
     * @return void
     */
    public static function run(): void {
        mtrace('Site Shield: scanning...');
        $report = engine::scan();
        store::save('scan', $report);
        $sent = notifier::process($report, 'scan');
        // The very first clean scan on a site records a baseline, so the 15-minute watch has something to
        // compare with. Only once: after that a baseline is only ever recorded from the command line, so
        // deleting the file cannot get a new one, with an attacker's files in it, recorded overnight.
        // Never record one while there are critical findings: they would become "normal".
        if (engine::baseline_state() === 'none' && !get_config('tool_siteshield', 'baselineauto')) {
            if ($report['counts']['critical'] > 0) {
                mtrace('Site Shield: not recording a baseline while critical findings are open.');
            } else {
                engine::baseline();
                set_config('baselineauto', time(), 'tool_siteshield');
            }
        }
        $c = $report['counts'];
        mtrace("Site Shield: {$report['verdict']} (score {$report['score']}), critical {$c['critical']}, high {$c['high']}, " .
            "medium {$c['medium']}; {$sent} new alert(s).");
        set_config('scanrequested', 0, 'tool_siteshield');
    }
}
