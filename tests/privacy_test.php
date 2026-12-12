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
        $this->assertContains('webhook', $names);
    }

    /**
     * Scan results are not linked to users, so no user has contexts or data to export.
     */
    public function test_no_user_data(): void {
        $this->resetAfterTest();
        $user = $this->getDataGenerator()->create_user();
        $this->assertCount(0, provider::get_contexts_for_userid($user->id));
        $userlist = new \core_privacy\local\request\userlist(\context_system::instance(), 'tool_siteshield');
        provider::get_users_in_context($userlist);
        $this->assertCount(0, $userlist);
    }
}
