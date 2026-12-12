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
 * Upgrade steps for Site Shield.
 *
 * @package    tool_siteshield
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

/**
 * Upgrade Site Shield.
 *
 * @param int $oldversion
 * @return bool
 */
function xmldb_tool_siteshield_upgrade($oldversion) {
    global $DB;
    $dbman = $DB->get_manager();

    if ($oldversion < 2026121204) {
        // Accounts named in stored scans, for privacy export and erasure.
        $table = new xmldb_table('tool_siteshield_user');
        $table->add_field('id', XMLDB_TYPE_INTEGER, '10', null, XMLDB_NOTNULL, XMLDB_SEQUENCE, null);
        $table->add_field('scanid', XMLDB_TYPE_INTEGER, '10', null, XMLDB_NOTNULL, null, null);
        $table->add_field('userid', XMLDB_TYPE_INTEGER, '10', null, XMLDB_NOTNULL, null, null);
        $table->add_field('username', XMLDB_TYPE_CHAR, '100', null, XMLDB_NOTNULL, null, null);
        $table->add_field('ip', XMLDB_TYPE_CHAR, '45', null, null, null, null);
        $table->add_key('primary', XMLDB_KEY_PRIMARY, ['id']);
        $table->add_key('scanid', XMLDB_KEY_FOREIGN, ['scanid'], 'tool_siteshield_scan', ['id']);
        $table->add_key('userid', XMLDB_KEY_FOREIGN, ['userid'], 'user', ['id']);
        if (!$dbman->table_exists($table)) {
            $dbman->create_table($table);
        }

        // Keep the baseline a 1.0.2 site already has: record its hash, so a later deletion or edit is noticed.
        $file = \tool_siteshield\local\engine::baseline_file();
        if (is_file($file) && !is_link($file) && !get_config('tool_siteshield', 'baselinehash')) {
            set_config('baselinehash', hash_file('sha256', $file), 'tool_siteshield');
            set_config('baselinetime', filemtime($file), 'tool_siteshield');
            set_config('baselineauto', time(), 'tool_siteshield');
        }

        // Reports are no longer trusted on first sight: an administrator confirms the key. A key 1.0.1 or 1.0.2
        // already pinned stays trusted.
        upgrade_plugin_savepoint(true, 2026121204, 'tool', 'siteshield');
    }

    return true;
}
