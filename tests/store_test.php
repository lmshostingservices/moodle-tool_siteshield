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

use tool_siteshield\local\notifier;
use tool_siteshield\local\store;

#[\PHPUnit\Framework\Attributes\CoversClass(\tool_siteshield\local\store::class)]
#[\PHPUnit\Framework\Attributes\CoversClass(\tool_siteshield\local\notifier::class)]
/**
 * Tests for saving scan results and for alert de-duplication.
 *
 * @package    tool_siteshield
 * @category   test
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 * @covers     \tool_siteshield\local\store
 * @covers     \tool_siteshield\local\notifier
 */
final class store_test extends \advanced_testcase {
    /**
     * A small report like the engine returns.
     *
     * @param array $findings
     * @return array
     */
    protected function report(array $findings = []): array {
        return [
            'score' => 80,
            'counts' => ['critical' => 0, 'high' => count($findings), 'medium' => 0, 'low' => 0, 'pass' => 1],
            'findings' => $findings,
        ];
    }

    /**
     * Saving keeps the newest results and prunes the oldest.
     */
    public function test_save_and_prune(): void {
        global $DB;
        $this->resetAfterTest();
        for ($i = 0; $i < store::KEEP + 5; $i++) {
            store::save('scan', $this->report());
        }
        $this->assertSame(store::KEEP, $DB->count_records('tool_siteshield_scan', ['kind' => 'scan']));
        $latest = store::latest('scan');
        $this->assertNotNull($latest);
        $this->assertSame(80, (int) $latest['score']);
        $this->assertNull(store::latest('watch'));
    }

    /**
     * A serious finding alerts once, not on every scan, and again if it comes back after a fix.
     */
    public function test_alert_dedupe(): void {
        $this->resetAfterTest();
        set_config('notifyadmins', 0, 'tool_siteshield');
        set_config('webhook', '', 'tool_siteshield');
        $finding = ['severity' => 'high', 'title' => 'Example finding', 'source' => 'Test'];
        $this->assertSame(1, notifier::process($this->report([$finding]), 'scan'));
        $this->assertSame(0, notifier::process($this->report([$finding]), 'scan'));
        $this->assertSame(0, notifier::process($this->report([]), 'scan'));
        $this->assertSame(1, notifier::process($this->report([$finding]), 'scan'));
    }

    /**
     * Alerts go to site administrators as Moodle messages when enabled.
     */
    public function test_alert_message(): void {
        $this->resetAfterTest();
        set_config('notifyadmins', 1, 'tool_siteshield');
        set_config('webhook', '', 'tool_siteshield');
        $sink = $this->redirectMessages();
        notifier::process($this->report([['severity' => 'critical', 'title' => 'Example', 'source' => 'Test']]), 'scan');
        $messages = $sink->get_messages();
        $this->assertCount(count(get_admins()), $messages);
        $this->assertSame('tool_siteshield', $messages[0]->component);
    }
}
