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

    /**
     * Downloads inside Moodle go through Moodle's curl class, so blocked hosts are not contacted.
     */
    public function test_downloads_respect_blocked_hosts(): void {
        global $CFG;
        require_once($CFG->libdir . '/filelib.php');
        $this->resetAfterTest();
        \curl::mock_response('answer');
        $this->assertSame('answer', \tool_siteshield\engine\ms_http_get('https://download.moodle.org/x'));
        $this->assertNull(\tool_siteshield\engine\ms_http_get('http://download.moodle.org/x'), 'https only');

        set_config('curlsecurityblockedhosts', 'localhost');
        $file = make_request_directory() . '/x.zip';
        $this->assertNull(\tool_siteshield\engine\ms_http_get('https://localhost/x'));
        $this->assertNull(\tool_siteshield\engine\ms_http_get('https://localhost/x', 30, $file));
        $this->assertFileDoesNotExist($file);
        // Moodle itself reports each blocked address as a debugging message.
        $this->assertDebuggingCalledCount(2);
    }

    /**
     * Inside Moodle, downloads are kept in the given folder or a Moodle temporary folder, never the system's.
     */
    public function test_cache_stays_in_moodle_folders(): void {
        global $CFG;
        $good = make_request_directory() . '/cache';
        $this->assertSame($good, \tool_siteshield\engine\ms_cache_dir(['cache' => $good]));

        // A folder every account can write to is refused.
        chmod($good, 0777);
        $this->assertNull(\tool_siteshield\engine\ms_cache_dir(['cache' => $good]));
        $this->assertNull(\tool_siteshield\engine\ms_cache_dir([]));
        $dir = \tool_siteshield\engine\ms_cache_dir(['cache' => $good, 'tempdir' => 'make_request_directory']);
        $this->assertDirectoryExists($dir);
        $this->assertStringStartsWith($CFG->localrequestdir ?? $CFG->tempdir, $dir);
    }

    /**
     * Every plugin, subplugins included, is found in the folder Moodle itself uses for it.
     */
    public function test_plugin_folders_match_moodle(): void {
        global $CFG;
        $root = !empty($CFG->root) ? $CFG->root : $CFG->dirroot;
        $site = new \tool_siteshield\engine\MS_Moodle($root);
        $found = $site->plugins();
        $checked = 0;
        foreach (\core_component::get_plugin_types() as $type => $typedir) {
            foreach (\core_component::get_plugin_list($type) as $name => $dir) {
                $comp = $type . '_' . $name;
                $this->assertArrayHasKey($comp, $found, $comp);
                $this->assertSame(realpath($dir), realpath($found[$comp]['dir']), $comp);
                $checked++;
            }
        }
        $this->assertGreaterThan(300, $checked);
    }

    /**
     * In a shared temp area, a folder this account owns but cannot open is still reported as a gap.
     */
    public function test_shared_temp_own_folder_is_gap(): void {
        if (!function_exists('posix_geteuid') || posix_geteuid() === 0) {
            $this->markTestSkipped('Needs posix and a non-root account.');
        }
        $dir = make_request_directory();
        mkdir($dir . '/locked');
        chmod($dir . '/locked', 0);
        \tool_siteshield\engine\ms_gap(null, true);
        iterator_to_array(\tool_siteshield\engine\ms_walk($dir, [], false, true));
        $gaps = array_map('tool_siteshield\engine\ms_render', \tool_siteshield\engine\ms_gap(null, true));
        chmod($dir . '/locked', 0700);
        $this->assertSame(['Folder could not be opened: ' . $dir . '/locked'], $gaps);
    }
}
