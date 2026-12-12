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

#[\PHPUnit\Framework\Attributes\CoversClass(\tool_siteshield\local\engine::class)]
/**
 * Tests for the bundled scanner engine as the plugin loads it.
 *
 * Attack samples are assembled from pieces at run time so that this file is never itself
 * mistaken for a backdoor by Site Shield or by antivirus software.
 *
 * @package    tool_siteshield
 * @category   test
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 * @covers     \tool_siteshield\local\engine
 */
final class engine_test extends \advanced_testcase {
    /**
     * Load the engine once for each test.
     */
    protected function setUp(): void {
        parent::setUp();
        engine::load();
    }

    /**
     * The engine loads inside its own namespace and reports its version.
     */
    public function test_loads_namespaced(): void {
        $this->assertTrue(function_exists('\\tool_siteshield\\engine\\ms_scan_text'));
        $this->assertFalse(function_exists('ms_scan_text'));
        $this->assertMatchesRegularExpression('/^\d+\.\d+\.\d+$/', engine::version());
    }

    /**
     * Code that runs attacker input is caught as critical.
     */
    public function test_detects_backdoor(): void {
        $sample = '<?php ' . 'ev' . 'al(' . 'base64' . '_decode(' . '$_PO' . 'ST[\'x\']));';
        $hits = \tool_siteshield\engine\ms_scan_text($sample, ['critical', 'high']);
        $this->assertNotEmpty($hits);
    }

    /**
     * Ordinary Moodle code is not flagged.
     */
    public function test_clean_code_not_flagged(): void {
        global $CFG;
        $plugin = \core_component::get_plugin_directory('tool', 'siteshield');
        foreach ([$CFG->libdir . '/weblib.php', $plugin . '/index.php', $plugin . '/classes/local/engine.php'] as $file) {
            $rel = basename($file);
            $hits = \tool_siteshield\engine\ms_scan_text((string) file_get_contents($file), ['critical', 'high']);
            $this->assertSame([], $hits, $rel);
        }
    }

    /**
     * Inside Moodle the engine never runs shell commands.
     */
    public function test_no_shell_inside_moodle(): void {
        $this->assertFalse(\tool_siteshield\engine\ms_can_exec());
        $this->assertSame('', \tool_siteshield\engine\ms_cmd('echo unsafe'));
    }

    /**
     * A full in-site scan returns a scored report without touching the network.
     */
    public function test_scan_offline(): void {
        $this->resetAfterTest();
        set_config('online', 0, 'tool_siteshield');
        $report = engine::scan();
        $this->assertArrayHasKey('score', $report);
        $this->assertArrayHasKey('findings', $report);
        $this->assertGreaterThanOrEqual(0, $report['score']);
        $this->assertLessThanOrEqual(100, $report['score']);
    }

    /**
     * Cache files Moodle rebuilds itself are recognised; anything else in moodledata is not.
     */
    public function test_moodledata_generated(): void {
        $this->assertTrue(\tool_siteshield\engine\ms_is_moodledata_generated('cache/core_component.php'));
        $this->assertTrue(\tool_siteshield\engine\ms_is_moodledata_generated('localcache/di/CompiledContainer.php'));
        $this->assertFalse(\tool_siteshield\engine\ms_is_moodledata_generated('temp/shell.php'));
        $this->assertFalse(\tool_siteshield\engine\ms_is_moodledata_generated('cache/../filedir/x.php'));
    }

    /**
     * Reading the start of a folder returns nothing and raises no notice.
     */
    public function test_head_of_folder(): void {
        $this->assertSame('', \tool_siteshield\engine\ms_head(make_request_directory()));
    }

    /**
     * With online checks off, downloads are refused before any connection is made.
     */
    public function test_offline_blocks_downloads(): void {
        \tool_siteshield\engine\ms_offline(true);
        $this->assertNull(\tool_siteshield\engine\ms_http_get('https://download.moodle.org/api/1.3/pluglist.php'));
        \tool_siteshield\engine\ms_offline(false);
    }
}
