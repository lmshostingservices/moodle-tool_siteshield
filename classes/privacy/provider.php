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

namespace tool_siteshield\privacy;

use core_privacy\local\metadata\collection;

/**
 * Privacy provider. Site Shield stores technical scan results about the site, not about users.
 *
 * Findings can name site administrator accounts (for example "new administrator: jsmith"), so the scan table is
 * declared. Results are deleted automatically after the newest 60 of each kind.
 *
 * @package    tool_siteshield
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class provider implements \core_privacy\local\metadata\provider, \core_privacy\local\request\data_provider {
    /**
     * Describe stored data.
     *
     * @param collection $collection
     * @return collection
     */
    public static function get_metadata(collection $collection): collection {
        $collection->add_database_table('tool_siteshield_scan', [
            'data' => 'privacy:metadata:scan:data',
            'timecreated' => 'privacy:metadata:scan:timecreated',
        ], 'privacy:metadata:scan');
        $collection->add_external_location_link(
            'webhook',
            ['findings' => 'privacy:metadata:webhook:findings'],
            'privacy:metadata:webhook'
        );
        return $collection;
    }
}
