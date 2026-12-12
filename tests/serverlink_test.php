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
     * Load the engine, make a signing key and a root publish folder for the test.
     */
    protected function setUp(): void {
        parent::setUp();
        $this->resetAfterTest();
        if (!function_exists('sodium_crypto_sign_keypair')) {
            $this->markTestSkipped('PHP sodium is not available.');
        }
        engine::load();
        $this->keys = make_request_directory() . '/keys';
        serverlink::$publishroot = make_request_directory();
        mkdir(serverlink::$publishroot . '/' . serverlink::site_id());
    }

    /**
     * Reset the publish folder override.
     */
    protected function tearDown(): void {
        serverlink::$publishroot = null;
        parent::tearDown();
    }

    /**
     * Publish a signed report the way the root engine does.
     *
     * @param int $time report time
     * @param array $overrides payload fields to change (null removes one)
     * @param string|null $keys key folder, defaults to the test key
     * @param string $name file name
     * @return string the file written
     */
    protected function publish(
        int $time,
        array $overrides = [],
        ?string $keys = null,
        string $name = 'server-report.json'
    ): string {
        $payload = ['scanner' => 'site-shield', 'version' => '1.0.3', 'verdict' => 'Exposed', 'score' => 70,
            'counts' => ['critical' => 0, 'high' => 1, 'medium' => 0, 'low' => 0, 'info' => 0, 'pass' => 1],
            'meta' => ['time' => $time], 'findings' => [], 'notes' => [],
            'kind' => $name === 'heartbeat.json' ? 'heartbeat' : 'check', 'site' => serverlink::site_id()];
        foreach ($overrides as $k => $v) {
            if ($v === null) {
                unset($payload[$k]);
            } else {
                $payload[$k] = $v;
            }
        }
        $env = \tool_siteshield\engine\ms_sign_envelope($payload, ['keys' => $keys ?? $this->keys]);
        $file = serverlink::dir() . '/' . $name;
        file_put_contents($file, json_encode($env));
        return $file;
    }

    /**
     * Publish a report and trust its key, as an administrator would.
     *
     * @return string the file written
     */
    protected function publish_trusted(): string {
        $file = $this->publish(time() - 60);
        $link = serverlink::read(true);
        $this->assertTrue(serverlink::pin($link['candidate']));
        $this->assertNotNull(serverlink::read(true)['report']);
        return $file;
    }

    /**
     * Reports are not trusted until an administrator confirms the key (no trust on first use).
     */
    public function test_key_must_be_confirmed(): void {
        $this->publish(time() - 60);
        $link = serverlink::read(true);
        $this->assertNull($link['report']);
        $this->assertSame('high', $link['issues'][0]['severity']);
        $this->assertSame('', (string) get_config('tool_siteshield', 'serverkey'));
        $this->assertNotSame('', $link['candidate']);

        $this->assertFalse(serverlink::pin('0000 0000 0000 0000 0000'));
        $this->assertTrue(serverlink::pin($link['candidate']));
        $link = serverlink::read(true);
        $this->assertNotNull($link['report']);
        $this->assertSame([], $link['issues']);
        $this->assertNotSame('', $link['fingerprint']);
    }

    /**
     * A report changed after signing is refused and raised as critical.
     */
    public function test_tampered_report_refused(): void {
        $file = $this->publish_trusted();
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
     * A report signed by another key is refused once a key is trusted.
     */
    public function test_unknown_key_refused(): void {
        $this->publish_trusted();
        $this->publish(time() - 30, [], make_request_directory() . '/otherkeys');
        $link = serverlink::read(true);
        $this->assertNull($link['report']);
        $this->assertSame('critical', $link['issues'][0]['severity']);
    }

    /**
     * Putting back an older genuine report is refused.
     */
    public function test_replay_refused(): void {
        $this->publish_trusted();
        $this->publish(time() - 3600);
        $link = serverlink::read(true);
        $this->assertNull($link['report']);
        $this->assertSame('critical', $link['issues'][0]['severity']);
    }

    /**
     * The 15-minute heartbeat is signed with the same key, but cannot stand in for the daily scan.
     */
    public function test_heartbeat_cannot_replace_report(): void {
        $this->publish_trusted();
        $beat = $this->publish(time() - 10, [], null, 'heartbeat.json');
        copy($beat, serverlink::dir() . '/server-report.json');
        $link = serverlink::read(true);
        $this->assertNull($link['report']);
        $this->assertSame('critical', $link['issues'][0]['severity']);
        $this->assertStringContainsString('wrong kind', $link['issues'][0]['detail']);
    }

    /**
     * A genuine report for another site on the same server is refused.
     */
    public function test_other_site_refused(): void {
        $this->publish_trusted();
        $this->publish(time() - 10, ['site' => str_repeat('a', 32)]);
        $link = serverlink::read(true);
        $this->assertNull($link['report']);
        $this->assertSame('critical', $link['issues'][0]['severity']);
    }

    /**
     * Reports from engines that do not bind kind and site are ignored.
     */
    public function test_old_engine_refused(): void {
        $this->publish_trusted();
        $this->publish(time() - 10, ['site' => null]);
        $link = serverlink::read(true);
        $this->assertNull($link['report']);
        $this->assertSame('high', $link['issues'][0]['severity']);
    }

    /**
     * When root's own folder exists, a report dropped into moodledata is not read.
     */
    public function test_root_folder_wins(): void {
        $file = $this->publish_trusted();
        $this->assertNotSame(engine::datadir(), serverlink::dir());
        rename($file, engine::datadir() . '/server-report.json');
        $link = serverlink::read(true);
        $this->assertNull($link['report']);
        $this->assertSame('high', $link['issues'][0]['severity']); // Missing, once a key is trusted.
    }

    /**
     * Unsigned reports are ignored, and a late or missing report is a finding.
     */
    public function test_unsigned_and_stale(): void {
        $this->publish_trusted();
        $file = serverlink::dir() . '/server-report.json';
        $payload = base64_encode(json_encode(['scanner' => 'site-shield']));
        $env = ['format' => 'site-shield-signed/1', 'alg' => 'none', 'payload' => $payload];
        file_put_contents($file, json_encode($env));
        $link = serverlink::read(true);
        $this->assertNull($link['report']);
        $this->assertSame('high', $link['issues'][0]['severity']);

        set_config('serverlast', 0, 'tool_siteshield');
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
