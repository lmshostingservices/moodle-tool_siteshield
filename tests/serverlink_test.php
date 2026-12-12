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
use tool_siteshield\local\serverlink;

#[\PHPUnit\Framework\Attributes\CoversClass(\tool_siteshield\local\serverlink::class)]
/**
 * Tests for trusting what the root engine publishes.
 *
 * @package    tool_siteshield
 * @category   test
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 * @covers     \tool_siteshield\local\serverlink
 */
final class serverlink_test extends \advanced_testcase {
    /** @var string folder holding the test signing key */
    protected $keys;

    /**
     * Load the engine and make a signing key for the test.
     */
    protected function setUp(): void {
        parent::setUp();
        $this->resetAfterTest();
        if (!function_exists('sodium_crypto_sign_keypair')) {
            $this->markTestSkipped('PHP sodium is not available.');
        }
        engine::load();
        $this->keys = make_request_directory() . '/keys';
    }

    /**
     * Publish a signed report the way the root engine does.
     *
     * @param int $time report time
     * @param string|null $keys key folder, defaults to the test key
     * @return string the file written
     */
    protected function publish(int $time, ?string $keys = null): string {
        $payload = ['scanner' => 'site-shield', 'version' => '1.0.0', 'verdict' => 'Exposed', 'score' => 70,
            'counts' => ['critical' => 0, 'high' => 1, 'medium' => 0, 'low' => 0, 'info' => 0, 'pass' => 1],
            'meta' => ['time' => $time], 'findings' => [], 'notes' => []];
        $env = \tool_siteshield\engine\ms_sign_envelope($payload, ['keys' => $keys ?? $this->keys]);
        $file = engine::datadir() . '/server-report.json';
        file_put_contents($file, json_encode($env));
        return $file;
    }

    /**
     * The first signed report is accepted and its key pinned.
     */
    public function test_first_report_pins_key(): void {
        $this->publish(time() - 60);
        $link = serverlink::read(true);
        $this->assertNotNull($link['report']);
        $this->assertSame([], $link['issues']);
        $this->assertNotEmpty(get_config('tool_siteshield', 'serverkey'));
        $this->assertNotSame('', $link['fingerprint']);
    }

    /**
     * A report changed after signing is refused and raised as critical.
     */
    public function test_tampered_report_refused(): void {
        $file = $this->publish(time() - 60);
        serverlink::read(true);
        $env = json_decode(file_get_contents($file), true);
        $payload = json_decode(base64_decode($env['payload']), true);
        $payload['score'] = 100;
        $env['payload'] = base64_encode(json_encode($payload));
        file_put_contents($file, json_encode($env));
        $link = serverlink::read(true);
        $this->assertNull($link['report']);
        $this->assertSame('critical', $link['issues'][0]['severity']);
    }

    /**
     * A report signed by another key is refused once a key is pinned.
     */
    public function test_unknown_key_refused(): void {
        $this->publish(time() - 60);
        serverlink::read(true);
        $this->publish(time() - 30, make_request_directory() . '/otherkeys');
        $link = serverlink::read(true);
        $this->assertNull($link['report']);
        $this->assertSame('critical', $link['issues'][0]['severity']);
    }

    /**
     * Putting back an older genuine report is refused.
     */
    public function test_replay_refused(): void {
        $this->publish(time() - 60);
        serverlink::read(true);
        $this->publish(time() - 3600);
        $link = serverlink::read(true);
        $this->assertNull($link['report']);
        $this->assertSame('critical', $link['issues'][0]['severity']);
    }

    /**
     * Unsigned reports are ignored, and a late or missing report is a finding.
     */
    public function test_unsigned_and_stale(): void {
        $file = engine::datadir() . '/server-report.json';
        $payload = base64_encode(json_encode(['scanner' => 'site-shield']));
        $env = ['format' => 'site-shield-signed/1', 'alg' => 'none', 'payload' => $payload];
        file_put_contents($file, json_encode($env));
        $link = serverlink::read(true);
        $this->assertNull($link['report']);
        $this->assertSame('high', $link['issues'][0]['severity']);

        $this->publish(time() - 2 * DAYSECS);
        $link = serverlink::read(true);
        $this->assertNotNull($link['report']);
        $this->assertSame('high', $link['issues'][0]['severity']);

        unlink($file);
        $link = serverlink::read(true);
        $this->assertNull($link['report']);
        $this->assertCount(1, $link['issues']);
    }

    /**
     * Merging trust problems recounts the report so the verdict cannot stay green.
     */
    public function test_merge_recounts(): void {
        $report = ['score' => 100, 'counts' => ['critical' => 0], 'findings' => []];
        $merged = serverlink::merge($report, [['severity' => 'critical', 'title' => 'x']]);
        $this->assertSame(1, $merged['counts']['critical']);
        $this->assertLessThanOrEqual(25, $merged['score']);
    }
}
