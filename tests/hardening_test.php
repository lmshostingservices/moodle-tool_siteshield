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

/**
 * Tests for the engine's defences against a web server that has been taken over: config.php tricks, unsafe
 * paths in root's scripts, links, swapped reports, zip bombs and scans that fail quietly.
 *
 * @package    tool_siteshield
 * @category   test
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 * @coversNothing
 */
final class hardening_test extends \advanced_testcase {
    /**
     * Load the engine.
     */
    protected function setUp(): void {
        parent::setUp();
        engine::load();
    }

    /** @var string[] private folders made outside moodledata, removed after each test */
    protected $private = [];

    /**
     * Remove private folders.
     */
    protected function tearDown(): void {
        foreach ($this->private as $dir) {
            remove_dir($dir);
        }
        parent::tearDown();
    }

    /**
     * A private folder below the system temp folder. The engine refuses to keep root's files below a folder
     * that other accounts can write to, which test moodledata usually is.
     *
     * @return string
     */
    protected function private_dir(): string {
        $dir = sys_get_temp_dir() . '/siteshield-test-' . random_string(12);
        mkdir($dir, 0700);
        $this->private[] = $dir;
        return $dir;
    }

    /**
     * A fake Moodle folder with the given config.php.
     *
     * @param string $config config.php source
     * @return array [root, dataroot]
     */
    protected function fake_site(string $config): array {
        global $CFG;
        $base = make_request_directory();
        mkdir($base . '/site');
        mkdir($base . '/data/filedir', 0777, true);
        copy($CFG->dirroot . '/version.php', $base . '/site/version.php');
        file_put_contents($base . '/site/config.php', str_replace('DATA', $base . '/data', $config));
        return [$base . '/site', $base . '/data'];
    }

    /**
     * Assignments a static reading cannot be sure of are flagged; Moodle's own layout is not.
     */
    public function test_config_tricks_flagged(): void {
        $m = \tool_siteshield\engine\MS_Moodle::class;
        $plain = "<?php\nunset(\$CFG);\nglobal \$CFG;\n\$CFG = new stdClass();\n\$CFG->dataroot = '/var/md';\n" .
            "require_once(__DIR__ . '/lib/setup.php');\n";
        [$shape, $dynamic] = $m::config_shape($plain);
        $this->assertSame(['count' => 1, 'nested' => false, 'literal' => true], $shape['dataroot']);
        $this->assertSame([], $dynamic);

        $tricks = [
            "if (false) { \$CFG->dataroot = '/x'; }",
            "if (false) \$CFG->dataroot = '/x';",
            "false && \$CFG->dataroot = '/x';",
            "return;\n\$CFG->dataroot = '/x';",
        ];
        foreach ($tricks as $trick) {
            [$shape] = $m::config_shape("<?php\n\$CFG->dataroot = '/var/md';\n" . $trick . "\n");
            $this->assertTrue($shape['dataroot']['count'] > 1 || $shape['dataroot']['nested'], $trick);
        }
        [$shape] = $m::config_shape("<?php\n\$CFG->dataroot = __DIR__ . '/../md';\n");
        $this->assertFalse($shape['dataroot']['literal']);
        [, $dynamic] = $m::config_shape("<?php\n\$k = 'dataroot';\n\$CFG->\$k = '/x';\n");
        $this->assertNotEmpty($dynamic);
    }

    /**
     * Paths root writes into scripts must be plain and outside system folders.
     */
    public function test_path_checks(): void {
        $bads = ['/', '/etc', '/etc/ssh', '/usr', '/root/x', '/var/x$(id)', '/var/www/../etc', "/var/md\nx", 'relative', ''];
        foreach ($bads as $bad) {
            $this->assertNotNull(\tool_siteshield\engine\ms_path_problem($bad, 'p'), $bad);
        }
        foreach (['/var/moodledata', '/srv/moodle/www', '/var/www/moodle', '/home/site/moodledata'] as $good) {
            $this->assertNull(\tool_siteshield\engine\ms_path_problem($good, 'p'), $good);
        }
        $this->assertFalse(\tool_siteshield\engine\ms_valid_user('root'));
        $this->assertFalse(\tool_siteshield\engine\ms_valid_user('www-data;id'));
        $this->assertTrue(\tool_siteshield\engine\ms_valid_user('www-data'));
    }

    /**
     * A config.php with a command hidden in dead code cannot get it into the root scripts.
     */
    public function test_kit_refuses_injected_dataroot(): void {
        $evil = "<?php\n\$CFG = new stdClass();\n\$CFG->dataroot = 'DATA';\n" .
            "if (false) { \$CFG->dataroot = '/var/x\$" . "(id>/tmp/siteshield-pwned)'; }\n";
        [$root] = $this->fake_site($evil);
        $out = make_request_directory() . '/kit';
        \tool_siteshield\engine\ms_harden(new \tool_siteshield\engine\MS_Moodle($root), ['out' => $out]);
        foreach (glob($out . '/*/*') as $f) {
            $this->assertStringNotContainsString('siteshield-pwned', file_get_contents($f), $f);
        }
        $lock = file_get_contents($out . '/scripts/lock-permissions.sh');
        $this->assertStringContainsString("DATA='/path/to/moodledata'", $lock);
        $this->assertStringContainsString('chown -hR', $lock);
        $this->assertStringContainsString('find -P', $lock);
    }

    /**
     * A plain config.php gives quoted, checked values in the scripts.
     */
    public function test_kit_quotes_values(): void {
        [$root, $data] = $this->fake_site("<?php\n\$CFG = new stdClass();\n\$CFG->dataroot = 'DATA';\n");
        $out = make_request_directory() . '/kit';
        $m = new \tool_siteshield\engine\MS_Moodle($root);
        \tool_siteshield\engine\ms_harden($m, ['out' => $out]);
        $lock = file_get_contents($out . '/scripts/lock-permissions.sh');
        $this->assertStringContainsString('CODE=' . escapeshellarg($m->root), $lock);
        $this->assertStringContainsString('DATA=' . escapeshellarg(realpath($data) ?: $data), $lock);
        $this->assertStringContainsString('fail "$p is a system folder"', $lock);
    }

    /**
     * Enrolment refuses unsafe moodledata paths, and a site file anyone else can change is ignored.
     */
    public function test_enrolment(): void {
        [$root, $data] = $this->fake_site("<?php\n\$CFG = new stdClass();\n\$CFG->dataroot = 'DATA';\n");
        $keys = $this->private_dir() . '/keys';
        $m = new \tool_siteshield\engine\MS_Moodle($root);
        foreach (['/', '/etc', $root . '/local'] as $bad) {
            [$ok] = \tool_siteshield\engine\ms_enroll($m, ['keys' => $keys, 'dataroot' => $bad, 'webuser' => 'www-data']);
            $this->assertFalse($ok, $bad);
        }
        // The moodledata folder must be given: config.php's value is only offered as a suggestion.
        [$ok, $msg] = \tool_siteshield\engine\ms_enroll($m, ['keys' => $keys, 'webuser' => 'www-data']);
        $this->assertFalse($ok);
        $this->assertStringContainsString('--dataroot=' . $data, $msg);
        [$ok, $msg] = \tool_siteshield\engine\ms_enroll($m, ['keys' => $keys, 'webuser' => 'www-data', 'dataroot' => $data]);
        $this->assertTrue($ok, $msg);
        $this->assertSame('', $m->enrolled['db']['type']);
        [$ok] = \tool_siteshield\engine\ms_enroll($m, ['keys' => $keys, 'webuser' => 'www-data', 'dataroot' => $data,
            'dbhost' => 'evil;host=x']);
        $this->assertFalse($ok);
        $file = \tool_siteshield\engine\ms_site_file(['keys' => $keys], $m->root);
        $this->assertSame(0600, fileperms($file) & 0777);

        $fresh = new \tool_siteshield\engine\MS_Moodle($root);
        $this->assertNotNull(\tool_siteshield\engine\ms_load_site($fresh, ['keys' => $keys]));
        $this->assertSame(realpath($data), $fresh->dataroot());

        chmod($file, 0666);
        $again = new \tool_siteshield\engine\MS_Moodle($root);
        $this->assertNull(\tool_siteshield\engine\ms_load_site($again, ['keys' => $keys]));
    }

    /**
     * Published reports name their kind and site; host-wide evidence stays on the server.
     */
    public function test_publish_binds_kind_and_site(): void {
        if (!function_exists('sodium_crypto_sign_keypair')) {
            $this->markTestSkipped('PHP sodium is not available.');
        }
        [$root, $data] = $this->fake_site("<?php\n\$CFG = new stdClass();\n\$CFG->dataroot = 'DATA';\n");
        $m = new \tool_siteshield\engine\MS_Moodle($root);
        $r = new \tool_siteshield\engine\MS_Report();
        $r->meta['time'] = time();
        $r->add('high', 'logs_bursts', [], [
            '198.51.100.7 POST / other-site.example',
            \tool_siteshield\engine\ms_t('log_iptime', ['ip' => '198.51.100.7', 'time' => 'now']),
        ]);
        $pub = $this->private_dir() . '/reports';
        $opts = ['keys' => make_request_directory() . '/keys', 'publish-root' => $pub];
        $this->assertTrue(\tool_siteshield\engine\ms_publish($r, $m, $opts, 'heartbeat.json'));
        $dir = $pub . '/' . \tool_siteshield\engine\ms_site_id($m->root, realpath($data));
        $env = json_decode(file_get_contents($dir . '/heartbeat.json'), true);
        $payload = json_decode(base64_decode($env['payload']), true);
        $this->assertSame('heartbeat', $payload['kind']);
        $this->assertSame(\tool_siteshield\engine\ms_site_id($m->root, realpath($data)), $payload['site']);
        $this->assertStringNotContainsString('198.51.100.7', json_encode($payload));
        // Readable by this site's web server group only, not by every account on the server.
        $this->assertSame(0750, fileperms($dir) & 0777);
        $this->assertSame(0640, fileperms($dir . '/heartbeat.json') & 0777);
    }

    /**
     * Links are never followed when reading or fingerprinting files.
     */
    public function test_links_not_followed(): void {
        $dir = make_request_directory();
        file_put_contents($dir . '/secret', 'root only');
        symlink($dir . '/secret', $dir . '/x.php');
        $this->assertSame('', \tool_siteshield\engine\ms_read($dir . '/x.php'));
        $this->assertSame('', \tool_siteshield\engine\ms_head($dir . '/x.php'));
        $this->assertStringStartsWith('link:', \tool_siteshield\engine\ms_fingerprint($dir . '/x.php'));
        $this->assertSame([], \tool_siteshield\engine\ms_scan_file($dir . '/x.php', ['critical', 'high']));
    }

    /**
     * Archives over the limits are refused; paths that escape the folder are skipped.
     */
    public function test_zip_limits(): void {
        if (!class_exists('ZipArchive')) {
            $this->markTestSkipped('ZipArchive is not available.');
        }
        $dir = make_request_directory();
        $zip = new \ZipArchive();
        $zip->open($dir . '/p.zip', \ZipArchive::CREATE);
        $zip->addFromString('plugin/version.php', 'a');
        $zip->addFromString('plugin/../../escape.php', 'b');
        $zip->addFromString('plugin/big.txt', str_repeat('x', 5000));
        $zip->close();
        $this->assertFalse(\tool_siteshield\engine\ms_extract_zip($dir . '/p.zip', $dir . '/a', false, 2, 1000000));
        $this->assertFalse(\tool_siteshield\engine\ms_extract_zip($dir . '/p.zip', $dir . '/b', false, 10, 1000));
        $this->assertTrue(\tool_siteshield\engine\ms_extract_zip($dir . '/p.zip', $dir . '/c', false, 10, 1000000));
        $this->assertFileExists($dir . '/c/plugin/version.php');
        $this->assertFileDoesNotExist($dir . '/escape.php');
    }

    /**
     * A scan that hits a regex limit says so instead of calling the file clean.
     */
    public function test_scan_failure_reported(): void {
        $old = ini_get('pcre.backtrack_limit');
        $oldjit = ini_get('pcre.jit');
        ini_set('pcre.jit', '0');
        ini_set('pcre.backtrack_limit', '1');
        // The sample is put together at run time so this file is never mistaken for a backdoor.
        $sample = '<' . '?php ' . 'ev' . 'al(' . '$_PO' . 'ST["x"]);';
        $hits = \tool_siteshield\engine\ms_scan_text(str_repeat('a', 2000) . $sample, ['critical', 'high']);
        ini_set('pcre.backtrack_limit', $old);
        ini_set('pcre.jit', $oldjit);
        $this->assertContains('scan-error', array_column($hits, 0));
    }

    /**
     * A finding keeps its id when only a count changes, and gets a new one when the evidence changes.
     */
    public function test_finding_ids(): void {
        $a = new \tool_siteshield\engine\MS_Report();
        $place = \tool_siteshield\engine\ms_t('place_data');
        $a->add('high', 'watch_newfiles', ['count' => 3, 'place' => $place], ['x.php']);
        $a->add('high', 'watch_newfiles', ['count' => 4, 'place' => $place], ['x.php']);
        $a->add('high', 'watch_newfiles', ['count' => 4, 'place' => $place], ['y.php']);
        $this->assertSame($a->findings[0]['id'], $a->findings[1]['id']);
        $this->assertNotSame($a->findings[1]['id'], $a->findings[2]['id']);
    }

    /**
     * Plugin types that point outside the site or through a link are refused and reported, never followed.
     */
    public function test_plugin_types_contained(): void {
        [$root] = $this->fake_site("<?php\n\$CFG = new stdClass();\n\$CFG->dataroot = 'DATA';\n");
        mkdir($root . '/lib');
        mkdir($root . '/local/good', 0777, true);
        mkdir($root . '/mod');
        // Moodle's remove_dir() follows links when it clears test folders, so these must only lead to an empty folder.
        $outside = make_request_directory();
        symlink($outside, $root . '/mod/linked');
        symlink($outside, $root . '/linkedtype');
        file_put_contents($root . '/lib/components.json', json_encode(['plugintypes' => [
            'local' => 'local', 'mod' => 'mod', 'up' => '../..', 'sneak' => 'local/../../..', 'abs' => '/etc', 'ln' => 'linkedtype',
        ]]));
        $m = new \tool_siteshield\engine\MS_Moodle($root);
        $this->assertSame(['local', 'mod'], array_keys($m->plugintypes));
        $this->assertSame(['up', 'sneak', 'abs', 'ln'], array_keys($m->rejectedtypes));
        $plugins = $m->plugins();
        $this->assertArrayHasKey('local_good', $plugins);
        $this->assertArrayNotHasKey('mod_linked', $plugins);
        $this->assertContains($root . '/mod/linked', $m->linkedplugins);
        unlink($root . '/mod/linked');
        unlink($root . '/linkedtype');
    }

    /**
     * Files that cannot be scanned whole make the scan incomplete, and the verdict says so.
     */
    public function test_incomplete_scan(): void {
        \tool_siteshield\engine\ms_gap(null, true);
        $dir = make_request_directory();
        // The sample is put together at run time so this file is never mistaken for a backdoor.
        $sample = '<' . '?php ' . 'ev' . 'al(' . '$_PO' . 'ST["x"]);';
        file_put_contents($dir . '/big.php', str_repeat(' ', 5000) . $sample);
        $hits = \tool_siteshield\engine\ms_scan_file($dir . '/big.php', ['critical', 'high'], 1000);
        $this->assertNotEmpty($hits, 'the end of a file too large to read whole is still checked');
        $r = new \tool_siteshield\engine\MS_Report();
        $r->add('low', 'watch_config');
        $this->assertSame('Scan incomplete', $r->verdict());
        $out = \tool_siteshield\engine\ms_report_array($r);
        $this->assertSame(1, $out['incomplete']);
        $this->assertContains('Parts of the scan could not be completed', array_column($out['findings'], 'title'));

        $clean = new \tool_siteshield\engine\MS_Report();
        $this->assertSame('Well protected', $clean->verdict());
    }

    /**
     * What the reader process sends back is checked before root adds it to the report.
     */
    public function test_reader_results_checked(): void {
        \tool_siteshield\engine\ms_gap(null, true);
        $r = new \tool_siteshield\engine\MS_Report();
        \tool_siteshield\engine\ms_import_reader($r, [
            'findings' => [
                ['severity' => 'high', 'code' => 'code_suspicious', 'params' => ['file' => str_repeat('x', 20000)],
                    'title' => 'A title the reader made up', 'evidence' => ['a.php', 'b.php', ['nested' => 'c.php']],
                    'evidencetexts' => [1 => ['t' => 'gap_file', 'a' => ['path' => 'b.php']]]],
                ['severity' => 'urgent', 'code' => 'code_suspicious'],
                ['severity' => 'high', 'code' => 'made_up'],
                'not a finding',
            ],
            'notes' => [['t' => 'note_php_noini', 'a' => []], ['t' => 'made_up', 'a' => []], 'A note'],
            'gaps' => [['t' => 'gap_file', 'a' => ['path' => 'x.php']]],
            'meta' => ['site' => 'https://example.test', 'root' => false, 'userrefs' => [['id' => '7', 'username' => 'admin']]],
        ]);
        $this->assertCount(1, $r->findings);
        $this->assertSame('Suspicious code in ' . str_repeat('x', 8000), $r->findings[0]['title']);
        $this->assertSame(['a.php', 'File could not be read: b.php', ''], $r->findings[0]['evidence']);
        $this->assertArrayNotHasKey('root', $r->meta);
        $this->assertSame('https://example.test', $r->meta['site']);
        $this->assertSame('admin', $r->meta['userrefs'][7]['username']);
        $this->assertCount(1, $r->notes);
        $this->assertStringStartsWith('No system php.ini', $r->notes[0]);
        $gaps = array_map('tool_siteshield\engine\ms_render', \tool_siteshield\engine\ms_gap(null, true));
        $this->assertSame(['File could not be read: x.php'], $gaps);
    }

    /**
     * The reader account is never root or the web server user.
     */
    public function test_reader_account_checked(): void {
        [$root] = $this->fake_site("<?php\n\$CFG = new stdClass();\n\$CFG->dataroot = 'DATA';\n");
        $m = new \tool_siteshield\engine\MS_Moodle($root, false);
        $this->assertFalse($m->parsed);
        $this->assertSame([], $m->cfg);
        $m->enrolled = ['reader' => 'root', 'webuser' => 'www-data'];
        $this->assertNull(\tool_siteshield\engine\ms_reader_account($m));
        $m->enrolled = ['reader' => '', 'webuser' => 'www-data'];
        $this->assertNull(\tool_siteshield\engine\ms_reader_account($m));
        $m->enrolled = ['reader' => 'bad name;', 'webuser' => 'www-data'];
        $this->assertNull(\tool_siteshield\engine\ms_reader_account($m));
        if (function_exists('posix_getpwuid') && ($me = posix_getpwuid(posix_geteuid())) && $me['uid'] !== 0) {
            $m->enrolled = ['reader' => $me['name'], 'webuser' => $me['name']];
            $this->assertNull(\tool_siteshield\engine\ms_reader_account($m), 'the web server user cannot be the reader');
        }
        $m->parse();
        $this->assertTrue($m->parsed);
    }
}
