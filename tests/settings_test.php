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

use tool_siteshield\local\engine;
use tool_siteshield\local\stepup;

#[\PHPUnit\Framework\Attributes\CoversClass(\tool_siteshield\admin\setting_select::class)]
#[\PHPUnit\Framework\Attributes\CoversClass(\tool_siteshield\admin\setting_webhook::class)]
/**
 * Tests for the settings that protect Site Shield, the baseline record and failed step-up passwords.
 *
 * @package    tool_siteshield
 * @category   test
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 * @covers     \tool_siteshield\admin\setting_select
 * @covers     \tool_siteshield\admin\setting_webhook
 */
final class settings_test extends \advanced_testcase {
    /**
     * Load admin settings classes.
     */
    protected function setUp(): void {
        global $CFG;
        parent::setUp();
        require_once($CFG->libdir . '/adminlib.php');
        $this->resetAfterTest();
    }

    /**
     * An old session cannot turn step-up off from the settings page; a fresh one can, and admins are told.
     */
    public function test_settings_need_fresh_signin(): void {
        global $SESSION, $USER;
        $this->setAdminUser();
        set_config('reauthminutes', 15, 'tool_siteshield');
        $USER->currentlogin = time() - HOURSECS;
        unset($SESSION->tool_siteshield_stepup);
        $setting = new \tool_siteshield\admin\setting_select(
            'tool_siteshield/reauthminutes',
            'Fresh sign-in',
            '',
            15,
            stepup::choices()
        );

        // Saving the same value is allowed (the settings page saves every field).
        $this->assertSame('', $setting->write_setting('15'));
        $error = $setting->write_setting('0');
        $this->assertNotSame('', $error);
        $this->assertSame('15', (string) get_config('tool_siteshield', 'reauthminutes'));

        $SESSION->tool_siteshield_stepup = time();
        $sink = $this->redirectMessages();
        $this->assertSame('', $setting->write_setting('0'));
        $this->assertSame('0', (string) get_config('tool_siteshield', 'reauthminutes'));
        $this->assertGreaterThanOrEqual(1, $sink->count());
        $this->assertStringContainsString('Fresh sign-in', $sink->get_messages()[0]->subject);
    }

    /**
     * The webhook only takes https:// addresses and is masked.
     */
    public function test_webhook_https_only(): void {
        $setting = new \tool_siteshield\admin\setting_webhook('tool_siteshield/webhook', 'Webhook', '', '');
        $this->assertTrue($setting->validate(''));
        $this->assertTrue($setting->validate('https://hooks.example.com/services/abc'));
        $this->assertIsString($setting->validate('http://hooks.example.com/x'));
        $this->assertIsString($setting->validate('javascript:alert(1)'));
        $this->assertInstanceOf(\admin_setting_configpasswordunmask::class, $setting);
    }

    /**
     * A deleted or edited baseline is noticed, because its hash is kept in the database.
     */
    public function test_baseline_tamper_detected(): void {
        $file = engine::baseline_file();
        @mkdir(dirname($file), 0770, true);
        $this->assertSame('none', engine::baseline_state());
        file_put_contents($file, '{"code":{}}');
        set_config('baselinehash', hash_file('sha256', $file), 'tool_siteshield');
        set_config('baselinetime', time(), 'tool_siteshield');
        $this->assertSame('ok', engine::baseline_state());
        file_put_contents($file, '{"code":{"local/evil.php":"x"}}');
        $this->assertSame('changed', engine::baseline_state());
        $this->assertSame(0, engine::baseline_time());
        unlink($file);
        $this->assertSame('missing', engine::baseline_state());

        $this->setAdminUser();
        $sink = $this->redirectMessages();
        ob_start();
        (new \tool_siteshield\task\watch_task())->execute();
        ob_end_clean();
        $watch = \tool_siteshield\local\store::latest('watch');
        $this->assertSame(1, $watch['counts']['high']);
        $this->assertSame(get_string('baseline_missing', 'tool_siteshield'), $watch['findings'][0]['title']);
        $this->assertGreaterThanOrEqual(1, $sink->count());
    }

    /**
     * A wrong step-up password is logged as a failed sign-in and counts towards the lockout.
     */
    public function test_wrong_password_counts(): void {
        global $SESSION;
        set_config('lockoutthreshold', 5);
        $user = $this->getDataGenerator()->create_user(['password' => 'Right-Password-1']);
        $this->setUser($user);
        $events = $this->redirectEvents();
        $this->assertFalse(stepup::confirm_password('wrong'));
        $failed = array_filter($events->get_events(), fn($e) => $e instanceof \core\event\user_login_failed);
        $this->assertCount(1, $failed);
        $this->assertSame('1', (string) get_user_preferences('login_failed_count', 0, $user->id));
        $this->assertTrue(stepup::confirm_password('Right-Password-1'));
        $this->assertNotEmpty($SESSION->tool_siteshield_stepup);
    }
}
