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
use core_privacy\local\request\approved_contextlist;
use core_privacy\local\request\approved_userlist;
use core_privacy\local\request\contextlist;
use core_privacy\local\request\userlist;
use core_privacy\local\request\writer;

/**
 * Privacy provider.
 *
 * Site Shield stores technical scan results about the site. Some findings name accounts: new site
 * administrators, owners of administrator web service tokens, and the last IP address an administrator
 * signed in from. Every stored scan that names an account is linked to it in tool_siteshield_user, so the
 * account's data can be exported, and erased by replacing the name and IP address in the stored findings.
 *
 * @package    tool_siteshield
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class provider implements
    \core_privacy\local\metadata\provider,
    \core_privacy\local\request\core_userlist_provider,
    \core_privacy\local\request\plugin\provider {
    /** @var string what a name is replaced with when it is erased */
    const ERASED = '[erased account]';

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
        $collection->add_database_table('tool_siteshield_user', [
            'userid' => 'privacy:metadata:user:userid',
            'username' => 'privacy:metadata:user:username',
            'ip' => 'privacy:metadata:user:ip',
        ], 'privacy:metadata:user');
        $collection->add_external_location_link(
            'webhook',
            ['findings' => 'privacy:metadata:webhook:findings'],
            'privacy:metadata:webhook'
        );
        return $collection;
    }

    /**
     * Scans are site-wide, so the data is in the system context.
     *
     * @param int $userid
     * @return contextlist
     */
    public static function get_contexts_for_userid(int $userid): contextlist {
        $list = new contextlist();
        $list->add_from_sql(
            'SELECT ctx.id FROM {context} ctx WHERE ctx.contextlevel = :level
                AND EXISTS (SELECT 1 FROM {tool_siteshield_user} u WHERE u.userid = :userid)',
            ['level' => CONTEXT_SYSTEM, 'userid' => $userid]
        );
        return $list;
    }

    /**
     * Accounts named in stored scans.
     *
     * @param userlist $userlist
     */
    public static function get_users_in_context(userlist $userlist) {
        if ($userlist->get_context()->contextlevel != CONTEXT_SYSTEM) {
            return;
        }
        $userlist->add_from_sql('userid', 'SELECT userid FROM {tool_siteshield_user}', []);
    }

    /**
     * Export the findings that name the account.
     *
     * @param approved_contextlist $contextlist
     */
    public static function export_user_data(approved_contextlist $contextlist) {
        global $DB;
        if (!self::has_system($contextlist->get_contextids())) {
            return;
        }
        $userid = $contextlist->get_user()->id;
        $refs = $DB->get_records('tool_siteshield_user', ['userid' => $userid], 'scanid');
        $out = [];
        foreach ($refs as $ref) {
            $scan = $DB->get_record('tool_siteshield_scan', ['id' => $ref->scanid]);
            if (!$scan) {
                continue;
            }
            $data = json_decode($scan->data, true) ?: [];
            $lines = [];
            foreach ($data['findings'] ?? [] as $f) {
                $f = \tool_siteshield\local\texts::finding($f);
                $text = json_encode([$f['title'] ?? '', $f['evidence'] ?? []]);
                if ($ref->username !== '' && strpos((string) $text, $ref->username) !== false) {
                    $lines[] = (object) ['title' => $f['title'] ?? '', 'evidence' => array_values(array_filter(
                        (array) ($f['evidence'] ?? []),
                        function ($e) use ($ref) {
                            return is_string($e) && strpos($e, $ref->username) !== false;
                        }
                    ))];
                }
            }
            $out[] = (object) [
                'scan' => $scan->kind,
                'time' => \core_privacy\local\request\transform::datetime($scan->timecreated),
                'username' => $ref->username,
                'ip' => $ref->ip,
                'findings' => $lines,
            ];
        }
        if ($out) {
            writer::with_context(\context_system::instance())->export_data(
                [get_string('pluginname', 'tool_siteshield')],
                (object) ['scans' => $out]
            );
        }
    }

    /**
     * Erase every account named in stored scans.
     *
     * @param \context $context
     */
    public static function delete_data_for_all_users_in_context(\context $context) {
        global $DB;
        if ($context->contextlevel != CONTEXT_SYSTEM) {
            return;
        }
        foreach ($DB->get_fieldset_sql('SELECT DISTINCT userid FROM {tool_siteshield_user}') as $userid) {
            self::erase((int) $userid);
        }
    }

    /**
     * Erase one account from stored scans.
     *
     * @param approved_contextlist $contextlist
     */
    public static function delete_data_for_user(approved_contextlist $contextlist) {
        if (self::has_system($contextlist->get_contextids())) {
            self::erase((int) $contextlist->get_user()->id);
        }
    }

    /**
     * Erase these accounts from stored scans.
     *
     * @param approved_userlist $userlist
     */
    public static function delete_data_for_users(approved_userlist $userlist) {
        if ($userlist->get_context()->contextlevel != CONTEXT_SYSTEM) {
            return;
        }
        foreach ($userlist->get_userids() as $userid) {
            self::erase((int) $userid);
        }
    }

    /**
     * Whether the system context is among these contexts.
     *
     * @param array $ids
     * @return bool
     */
    protected static function has_system(array $ids): bool {
        return in_array(\context_system::instance()->id, array_map('intval', $ids), true);
    }

    /**
     * Replace an account's name and IP address in every stored scan that names it, then drop the links.
     *
     * @param int $userid
     * @return void
     */
    protected static function erase(int $userid): void {
        global $DB;
        $refs = $DB->get_records('tool_siteshield_user', ['userid' => $userid]);
        foreach ($refs as $ref) {
            $scan = $DB->get_record('tool_siteshield_scan', ['id' => $ref->scanid]);
            if ($scan) {
                $data = json_decode($scan->data, true) ?: [];
                // Whole names only: erasing "admin" must not turn "administrator" into nonsense.
                $patterns = [];
                foreach (array_filter([(string) $ref->username, (string) $ref->ip], 'strlen') as $word) {
                    $patterns[] = '/(?<![A-Za-z0-9_.@-])' . preg_quote($word, '/') . '(?![A-Za-z0-9_@-])/u';
                }
                array_walk_recursive($data, function (&$v) use ($patterns) {
                    if (is_string($v) && $patterns) {
                        $v = preg_replace($patterns, self::ERASED, $v) ?? $v;
                    }
                });
                unset($data['meta']['userrefs'][$userid]);
                $DB->set_field('tool_siteshield_scan', 'data', json_encode($data, JSON_UNESCAPED_SLASHES), ['id' => $scan->id]);
            }
        }
        $DB->delete_records('tool_siteshield_user', ['userid' => $userid]);
    }
}
