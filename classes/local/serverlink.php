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

namespace tool_siteshield\local;

/**
 * Reads what the root-level engine publishes, and checks it can be trusted.
 *
 * The root engine signs every report with a key only root can read, and publishes it in a root-owned
 * folder (/var/lib/site-shield/reports/<site>). Moodle checks the signature against a key an
 * administrator confirmed, checks the report is the right kind and made for this site, refuses replayed
 * or forged reports, and raises its own findings when the engine goes quiet: no green status just
 * because nothing new was reported.
 *
 * @package    tool_siteshield
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class serverlink {
    /** @var int a daily server scan counts as late after this long */
    const REPORT_MAX_AGE = 26 * HOURSECS;

    /** @var int the 15-minute server watch counts as stopped after this long */
    const HEARTBEAT_MAX_AGE = HOURSECS;

    /** @var array|null cached result for this request */
    protected static $cache = null;

    /** @var string|null folder the root engine publishes to, for tests */
    public static $publishroot = null;

    /**
     * The id that binds a report to this site (same formula as the engine).
     *
     * @return string
     */
    public static function site_id(): string {
        global $CFG;
        engine::load();
        $dr = realpath($CFG->dataroot) ?: $CFG->dataroot;
        return \tool_siteshield\engine\ms_site_id(engine::moodle()->root, $dr);
    }

    /**
     * Folder the server reports are read from. Root's own folder when it exists; moodledata/siteshield for
     * engines that do not run as root (and older engines).
     *
     * @return string
     */
    public static function dir(): string {
        engine::load();
        $base = self::$publishroot ?? \tool_siteshield\engine\MS_PUBLISH_ROOT;
        $rootdir = rtrim($base, '/') . '/' . self::site_id();
        return @is_dir($rootdir) ? $rootdir : engine::datadir();
    }

    /**
     * The verified server report, heartbeat and any trust problems.
     *
     * @param bool $refresh read the files again
     * @return array ['report' => ?array, 'heartbeat' => ?array, 'issues' => array, 'fingerprint' => string, 'pinned' => int]
     */
    public static function read(bool $refresh = false): array {
        if (self::$cache !== null && !$refresh) {
            return self::$cache;
        }
        engine::load();
        $out = ['report' => null, 'heartbeat' => null, 'issues' => [], 'fingerprint' => '', 'pinned' => 0, 'candidate' => '',
            'dir' => self::dir()];
        $out['report'] = self::load('server-report.json', 'check', 'serverlast', $out['issues']);
        $out['heartbeat'] = self::load('heartbeat.json', 'heartbeat', 'heartbeatlast', $out['issues']);
        $key = (string) get_config('tool_siteshield', 'serverkey');
        if ($key !== '') {
            $out['fingerprint'] = self::fingerprint($key);
            $out['pinned'] = (int) get_config('tool_siteshield', 'serverkeypinned');
        } else if (($seen = (string) get_config('tool_siteshield', 'serverkeyseen')) !== '') {
            $out['candidate'] = self::fingerprint($seen);
            $out['issues'][] = self::issue('high', 'serverlink_notpinned', $out['candidate']);
        }
        $now = time();
        // Once the root engine has been set up, silence is a finding, not a pass.
        if ($key !== '') {
            if (!$out['report']) {
                if (!$out['issues']) {
                    $out['issues'][] = self::issue('high', 'serverlink_missing');
                }
            } else if ($now - $out['report']['meta']['time'] > self::REPORT_MAX_AGE) {
                $out['issues'][] = self::issue('high', 'serverlink_stale', userdate($out['report']['meta']['time']));
            }
            $pinnedat = (int) get_config('tool_siteshield', 'serverkeypinned');
            if (
                !get_config('tool_siteshield', 'heartbeatlast') && !$out['heartbeat'] && $pinnedat
                    && $now - $pinnedat > self::HEARTBEAT_MAX_AGE
            ) {
                // The 15-minute watch was never set up, or has never once reached this site.
                $out['issues'][] = self::issue('high', 'serverlink_nowatch');
            } else if (get_config('tool_siteshield', 'heartbeatlast')) {
                $beat = $out['heartbeat']['meta']['time'] ?? 0;
                if ($now - $beat > self::HEARTBEAT_MAX_AGE) {
                    $out['issues'][] = self::issue(
                        'high',
                        'serverlink_watchstopped',
                        userdate((int) get_config('tool_siteshield', 'heartbeatlast'))
                    );
                }
            }
        }
        self::$cache = $out;
        return $out;
    }

    /**
     * Read and verify one published file.
     *
     * @param string $name file name in the publish folder
     * @param string $kind the kind the signed payload must declare
     * @param string $lastkey config name holding the newest time seen, to refuse replays
     * @param array $issues problems found, added to
     * @return array|null the verified payload
     */
    protected static function load(string $name, string $kind, string $lastkey, array &$issues): ?array {
        $file = self::dir() . '/' . $name;
        if (is_link($file) || !is_file($file) || !is_readable($file) || filesize($file) > 8 * 1024 * 1024) {
            return null;
        }
        $env = json_decode((string) file_get_contents($file), true);
        $pinned = (string) get_config('tool_siteshield', 'serverkey');
        $check = \tool_siteshield\engine\ms_verify_envelope($env, $pinned !== '' ? $pinned : null);
        switch ($check['status']) {
            case 'valid':
                break;
            case 'unknownkey':
                $issues[] = self::issue('critical', 'serverlink_unknownkey', $name);
                return null;
            case 'badsig':
            case 'malformed':
                $issues[] = self::issue('critical', 'serverlink_badsig', $name);
                return null;
            case 'unsigned':
                $issues[] = self::issue('high', 'serverlink_unsigned', $name);
                return null;
            default:
                $issues[] = self::issue('medium', 'serverlink_nosodium', $name);
                return null;
        }
        $payload = $check['payload'];
        $complete = isset($payload['meta']['time'], $payload['findings'], $payload['counts']);
        if (($payload['scanner'] ?? '') !== 'site-shield' || !$complete) {
            $issues[] = self::issue('critical', 'serverlink_badsig', $name);
            return null;
        }
        // The signature proves root wrote it; these prove it is the right report for this site. A heartbeat is
        // signed with the same key, so without them it could be copied over the daily scan.
        if (!isset($payload['site'], $payload['kind'])) {
            $issues[] = self::issue('high', 'serverlink_oldengine', $name);
            return null;
        }
        if (!hash_equals(self::site_id(), (string) $payload['site'])) {
            $issues[] = self::issue('critical', 'serverlink_wrongsite', $name);
            return null;
        }
        if ($payload['kind'] !== $kind) {
            $issues[] = self::issue('critical', 'serverlink_wrongkind', $name);
            return null;
        }
        if ($pinned === '') {
            // Not trusted until an administrator compares the fingerprint with "site-shield key" on the server
            // and confirms it here. Trusting the first key seen would let whoever writes first choose it.
            if ((string) get_config('tool_siteshield', 'serverkeyseen') !== $check['key']) {
                set_config('serverkeyseen', $check['key'], 'tool_siteshield');
            }
            return null;
        }
        $time = (int) $payload['meta']['time'];
        if ($time > time() + 300) {
            $issues[] = self::issue('critical', 'serverlink_replay', $name);
            return null;
        }
        $last = (int) get_config('tool_siteshield', $lastkey);
        if ($time < $last) {
            // An older, genuinely signed report put back in place of a newer one.
            $issues[] = self::issue('critical', 'serverlink_replay', $name);
            return null;
        }
        if ($time > $last) {
            set_config($lastkey, $time, 'tool_siteshield');
        }
        $payload['meta']['time'] = $time;
        return $payload;
    }

    /**
     * A finding raised by Moodle about the link with the server engine.
     *
     * @param string $severity
     * @param string $id string id prefix
     * @param string|null $a value for the strings
     * @return array
     */
    protected static function issue(string $severity, string $id, ?string $a = null): array {
        return [
            'severity' => $severity,
            'area' => get_string('serverlink_area', 'tool_siteshield'),
            'title' => get_string($id, 'tool_siteshield', $a),
            'detail' => get_string($id . '_desc', 'tool_siteshield', $a),
            'fix' => get_string($id . '_fix', 'tool_siteshield', $a),
            'evidence' => [],
        ];
    }

    /**
     * Readable fingerprint of a base64 public key.
     *
     * @param string $key
     * @return string
     */
    public static function fingerprint(string $key): string {
        engine::load();
        $raw = base64_decode($key, true);
        return $raw === false ? '' : \tool_siteshield\engine\ms_key_fingerprint($raw);
    }

    /**
     * Trust the key that signed the reports waiting on the server, once an administrator has compared its
     * fingerprint with the output of "site-shield key".
     *
     * @param string $fingerprint the fingerprint the administrator confirmed
     * @return bool false when it no longer matches the key waiting
     */
    public static function pin(string $fingerprint): bool {
        $seen = (string) get_config('tool_siteshield', 'serverkeyseen');
        if ($seen === '' || !hash_equals(self::fingerprint($seen), $fingerprint)) {
            return false;
        }
        set_config('serverkey', $seen, 'tool_siteshield');
        set_config('serverkeypinned', time(), 'tool_siteshield');
        unset_config('serverkeyseen', 'tool_siteshield');
        self::$cache = null;
        return true;
    }

    /**
     * Forget the pinned key, for example after moving the engine to a new server.
     *
     * @return void
     */
    public static function unpin(): void {
        foreach (['serverkey', 'serverkeypinned', 'serverkeyseen', 'serverlast', 'heartbeatlast'] as $name) {
            unset_config($name, 'tool_siteshield');
        }
        self::$cache = null;
    }

    /**
     * Add trust problems to a report and recount it, so the score and verdict reflect them.
     *
     * @param array $report
     * @param array $issues
     * @return array
     */
    public static function merge(array $report, array $issues): array {
        if (!$issues) {
            return $report;
        }
        $report['findings'] = array_merge($issues, $report['findings']);
        $counts = array_fill_keys(['critical', 'high', 'medium', 'low', 'info', 'pass'], 0);
        foreach ($report['findings'] as $f) {
            $counts[$f['severity']] = ($counts[$f['severity']] ?? 0) + 1;
        }
        $report['counts'] = $counts;
        $score = 100 - $counts['critical'] * 30 - $counts['high'] * 10 - $counts['medium'] * 4 - $counts['low'];
        if ($counts['critical'] > 0) {
            $score = min($score, 25);
        }
        $report['score'] = max(0, min(100, $score));
        return $report;
    }
}
