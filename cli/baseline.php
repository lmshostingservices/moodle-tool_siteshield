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

/**
 * Record the in-site baseline that the 15-minute watch compares with.
 *
 * Only from the command line, on purpose: a stolen admin session must not be able to make a
 * planted file look normal. Refuses while critical findings are open.
 *
 * @package    tool_siteshield
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

define('CLI_SCRIPT', true);

require(__DIR__ . '/../../../../config.php');
require_once($CFG->libdir . '/clilib.php');

use tool_siteshield\local\engine;

[$options, $unrecognised] = cli_get_params(['help' => false, 'accept-risk' => false], ['h' => 'help']);

if ($options['help'] || $unrecognised) {
    echo get_string('cli_baseline_help', 'tool_siteshield') . "\n";
    exit($unrecognised ? 1 : 0);
}

cli_writeln(get_string('cli_baseline_checking', 'tool_siteshield'));
$report = engine::scan();
if ($report['counts']['critical'] > 0 && !$options['accept-risk']) {
    cli_error(get_string('cli_baseline_refused', 'tool_siteshield', $report['counts']['critical']), 2);
}
$counts = engine::baseline();
cli_writeln(get_string('baseline_saved', 'tool_siteshield', (object) $counts));
