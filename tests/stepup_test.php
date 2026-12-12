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

use tool_siteshield\local\stepup;

#[\PHPUnit\Framework\Attributes\CoversClass(\tool_siteshield\local\stepup::class)]
/**
 * Tests for the fresh sign-in check.
 *
 * @package    tool_siteshield
 * @category   test
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 * @covers     \tool_siteshield\local\stepup
 */
final class stepup_test extends \advanced_testcase {
    /**
     * The default window is 15 minutes when the setting has never been saved.
     */
    public function test_default_window(): void {
        $this->resetAfterTest();
        unset_config('reauthminutes', 'tool_siteshield');
        $this->assertSame(15 * MINSECS, stepup::window());
    }

    /**
     * A recent sign-in passes, an old one or a missing one does not.
     */
    public function test_needed(): void {
        $this->resetAfterTest();
        set_config('reauthminutes', 15, 'tool_siteshield');
        $now = 1800000000;
        $this->assertFalse(stepup::needed((object) ['currentlogin' => $now - 60], $now));
        $this->assertFalse(stepup::needed((object) ['currentlogin' => $now - 15 * MINSECS], $now));
        $this->assertTrue(stepup::needed((object) ['currentlogin' => $now - 15 * MINSECS - 1], $now));
        $this->assertTrue(stepup::needed((object) ['currentlogin' => 0], $now));
        $this->assertTrue(stepup::needed((object) [], $now));
    }

    /**
     * Turning the setting off never asks for a fresh sign-in.
     */
    public function test_off(): void {
        $this->resetAfterTest();
        set_config('reauthminutes', 0, 'tool_siteshield');
        $this->assertSame(0, stepup::window());
        $this->assertFalse(stepup::needed((object) ['currentlogin' => 0], 1800000000));
    }

    /**
     * Every choice offered in settings is a whole number of minutes, including off.
     */
    public function test_choices(): void {
        $choices = stepup::choices();
        $this->assertArrayHasKey(0, $choices);
        $this->assertArrayHasKey(stepup::DEFAULT_MINUTES, $choices);
        foreach (array_keys($choices) as $minutes) {
            $this->assertIsInt($minutes);
        }
    }
}
