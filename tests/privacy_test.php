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

namespace tool_siteshield;

use core_privacy\local\metadata\collection;
use tool_siteshield\privacy\provider;

#[\PHPUnit\Framework\Attributes\CoversClass(\tool_siteshield\privacy\provider::class)]
/**
 * Tests for the privacy provider.
 *
 * @package    tool_siteshield
 * @category   test
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 * @covers     \tool_siteshield\privacy\provider
 */
final class privacy_test extends \advanced_testcase {
    /**
     * The scan table and the webhook are both declared.
     */
    public function test_metadata(): void {
        $items = provider::get_metadata(new collection('tool_siteshield'))->get_collection();
        $names = array_map(fn($i) => $i->get_name(), $items);
        $this->assertContains('tool_siteshield_scan', $names);
        $this->assertContains('tool_siteshield_user', $names);
        $this->assertContains('webhook', $names);
    }

    /**
     * Accounts not named in any scan have no data.
     */
    public function test_no_user_data(): void {
        $this->resetAfterTest();
        $user = $this->getDataGenerator()->create_user();
        $this->assertCount(0, provider::get_contexts_for_userid($user->id));
        $userlist = new \core_privacy\local\request\userlist(\context_system::instance(), 'tool_siteshield');
        provider::get_users_in_context($userlist);
        $this->assertCount(0, $userlist);
    }

    /**
     * An account named in a scan is found, exported and erased, without touching other words.
     */
    public function test_export_and_erase(): void {
        $this->resetAfterTest();
        $user = $this->getDataGenerator()->create_user(['username' => 'admin2']);
        $other = $this->getDataGenerator()->create_user(['username' => 'keeper']);
        $report = ['score' => 50, 'counts' => ['critical' => 1], 'verdict' => 'Action needed now', 'notes' => [],
            'meta' => ['time' => time(), 'userrefs' => [
                $user->id => ['id' => $user->id, 'username' => 'admin2', 'ip' => '203.0.113.9'],
                $other->id => ['id' => $other->id, 'username' => 'keeper', 'ip' => ''],
            ]],
            'findings' => [['severity' => 'critical', 'area' => 'Watch', 'title' => 'New site administrator(s): admin2, keeper',
                'detail' => '', 'fix' => '', 'evidence' => ['admin2 (last login from 203.0.113.9)', 'keeper']]]];
        $scanid = \tool_siteshield\local\store::save('watch', $report);
        $system = \context_system::instance();

        $contextids = array_map('intval', provider::get_contexts_for_userid($user->id)->get_contextids());
        $this->assertContains((int) $system->id, $contextids);
        $userlist = new \core_privacy\local\request\userlist($system, 'tool_siteshield');
        provider::get_users_in_context($userlist);
        $this->assertEqualsCanonicalizing([(int) $user->id, (int) $other->id], array_map('intval', $userlist->get_userids()));

        $approved = new \core_privacy\local\request\approved_contextlist($user, 'tool_siteshield', [$system->id]);
        provider::export_user_data($approved);
        $data = \core_privacy\local\request\writer::with_context($system)->get_data([get_string('pluginname', 'tool_siteshield')]);
        $this->assertSame('admin2', $data->scans[0]->username);
        $this->assertCount(1, $data->scans[0]->findings);

        provider::delete_data_for_user($approved);
        $stored = $GLOBALS['DB']->get_field('tool_siteshield_scan', 'data', ['id' => $scanid]);
        $this->assertStringNotContainsString('admin2', $stored);
        $this->assertStringNotContainsString('203.0.113.9', $stored);
        $this->assertStringContainsString('New site administrator(s): ' . provider::ERASED . ', keeper', $stored);
        $this->assertCount(0, provider::get_contexts_for_userid($user->id));
        $this->assertCount(1, provider::get_contexts_for_userid($other->id));

        provider::delete_data_for_all_users_in_context($system);
        $this->assertCount(0, provider::get_contexts_for_userid($other->id));
    }
}
