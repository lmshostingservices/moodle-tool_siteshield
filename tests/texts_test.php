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
use tool_siteshield\local\texts;

#[\PHPUnit\Framework\Attributes\CoversClass(\tool_siteshield\local\texts::class)]
/**
 * Tests for showing the engine's findings with language strings.
 *
 * @package    tool_siteshield
 * @category   test
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 * @covers     \tool_siteshield\local\texts
 */
final class texts_test extends \advanced_testcase {
    /**
     * Load the engine once for each test.
     */
    protected function setUp(): void {
        parent::setUp();
        engine::load();
    }

    /**
     * Load the plugin's English strings as they are in the file.
     *
     * @return string[]
     */
    protected function strings(): array {
        $string = [];
        include(\core_component::get_plugin_directory('tool', 'siteshield') . '/lang/en/tool_siteshield.php');
        return $string;
    }

    /**
     * Every text the engine can show has a language string with the same English text, and none is left over.
     */
    public function test_every_engine_text_has_a_string(): void {
        $expected = [];
        foreach (\tool_siteshield\engine\ms_areas() as $code => $text) {
            $expected['area_' . $code] = $text;
        }
        foreach (\tool_siteshield\engine\ms_finding_texts() as $code => [$title, $desc, $fix]) {
            $this->assertArrayHasKey(strtok($code, '_'), \tool_siteshield\engine\ms_areas(), $code);
            $expected['finding_' . $code] = $title;
            $expected['finding_' . $code . '_desc'] = $desc;
            $expected['finding_' . $code . '_fix'] = $fix;
        }
        foreach (\tool_siteshield\engine\ms_phrases() as $code => $text) {
            $expected['phrase_' . $code] = $text;
        }
        $expected = array_filter($expected, 'strlen');
        $actual = array_filter($this->strings(), function ($id) {
            return (bool) preg_match('/^(area|finding|phrase)_/', $id);
        }, ARRAY_FILTER_USE_KEY);
        ksort($expected);
        ksort($actual);
        $this->assertSame($expected, $actual);
    }

    /**
     * A finding is shown from language strings, with its values and phrases filled in.
     */
    public function test_finding_uses_strings(): void {
        $r = new \tool_siteshield\engine\MS_Report();
        $r->add('high', 'watch_newfile', ['place' => \tool_siteshield\engine\ms_t('place_code'), 'file' => 'local/x.php'], [
            'plain',
            \tool_siteshield\engine\ms_t('process', [
                'pid' => 7,
                'why' => \tool_siteshield\engine\ms_list('; ', [
                    \tool_siteshield\engine\ms_t('process_deleted'),
                    \tool_siteshield\engine\ms_t('process_data'),
                ]),
                'command' => 'x',
            ]),
        ]);
        // Reports are stored as JSON, and the texts the engine wrote are not what is shown.
        $stored = json_decode(json_encode($r->findings[0]), true);
        $english = $stored;
        $stored['title'] = $stored['detail'] = $stored['fix'] = $stored['area'] = 'not from the language pack';
        $stored['evidence'][1] = 'not from the language pack';
        $shown = texts::finding($stored);
        foreach (['title', 'detail', 'fix', 'area', 'evidence'] as $key) {
            $this->assertSame($english[$key], $shown[$key]);
        }
        $this->assertSame('New file in Moodle code: local/x.php', $shown['title']);
        $this->assertSame(
            'PID 7 (its program file was deleted after starting; runs a program stored in moodledata): x',
            $shown['evidence'][1]
        );
    }

    /**
     * Texts from an engine of another version that this plugin does not know are shown as they are.
     */
    public function test_unknown_texts_kept(): void {
        $old = ['severity' => 'high', 'area' => 'Watch', 'title' => 'Old', 'detail' => 'd', 'fix' => 'f', 'evidence' => ['e']];
        $this->assertSame($old, texts::finding($old));
        foreach (['made_up' => [], 'watch_newfile' => ['file' => 'x.php'], '../bad' => []] as $code => $params) {
            $shown = texts::finding(['code' => $code, 'params' => $params] + $old);
            $this->assertSame('Old', $shown['title'], $code);
            $this->assertSame('d', $shown['detail'], $code);
        }
        $shown = texts::finding(['code' => 'watch_config', 'evidencetexts' => [['t' => 'made_up', 'a' => []]]] + $old);
        $this->assertSame(['e'], $shown['evidence']);
    }

    /**
     * Notes are shown from language strings, or as they are when they have none.
     */
    public function test_notes(): void {
        $r = new \tool_siteshield\engine\MS_Report();
        $r->note('logs_read', ['files' => 2, 'lines' => '1,000']);
        $this->assertSame($r->notes, texts::notes(['notes' => ['x'], 'notetexts' => $r->notetexts]));
        $this->assertSame(['x'], texts::notes(['notes' => ['x']]));
    }
}
