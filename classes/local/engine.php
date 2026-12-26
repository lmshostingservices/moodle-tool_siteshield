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
 * Bridge between Moodle and the stand-alone Site Shield scanner engine.
 *
 * The engine lives in lib/engine/site-shield.php so the same file can be run by root from the command line,
 * outside Moodle, for the full server scan. Inside Moodle it runs from scheduled and ad hoc tasks only,
 * never during a page request.
 *
 * @package    tool_siteshield
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class engine {
    /** @var string Folder in moodledata shared with the root server scan. */
    const DATADIR = 'siteshield';

    /**
     * Load the engine as a library.
     *
     * @return void
     */
    public static function load(): void {
        if (!defined('SITESHIELD_LIBRARY')) {
            define('SITESHIELD_LIBRARY', true);
        }
        require_once(self::path());
        \tool_siteshield\engine\MS_CLI::$quiet = true;
        \tool_siteshield\engine\MS_CLI::$color = false;
        \tool_siteshield\engine\ms_transport([self::class, 'download']);
    }

    /**
     * Download for the engine's online checks, with Moodle's curl class, so the site's proxy settings and
     * blocked hosts and ports apply.
     *
     * @param string $url
     * @param int $timeout seconds
     * @param string|null $saveto file to save to, or null to return the content
     * @return string|null the content, or $saveto; null when the download failed
     */
    public static function download(string $url, int $timeout = 30, ?string $saveto = null): ?string {
        global $CFG;
        require_once($CFG->libdir . '/filelib.php');
        if (strpos($url, 'https://') !== 0) {
            return null;
        }
        $curl = new \curl();
        $options = [
            'CURLOPT_FOLLOWLOCATION' => true,
            'CURLOPT_MAXREDIRS' => 5,
            'CURLOPT_CONNECTTIMEOUT' => 15,
            'CURLOPT_TIMEOUT' => $saveto === null ? $timeout : 900,
            'CURLOPT_PROTOCOLS' => CURLPROTO_HTTPS,
            'CURLOPT_REDIR_PROTOCOLS' => CURLPROTO_HTTPS,
        ];
        if ($saveto !== null) {
            $result = $curl->download_one($url, null, $options + ['filepath' => $saveto]);
        } else {
            $result = $curl->get($url, [], $options);
        }
        $code = (int) ($curl->get_info()['http_code'] ?? 0);
        if ($curl->get_errno() || $result === false || $code < 200 || $code >= 400) {
            if ($saveto !== null && is_file($saveto)) {
                unlink($saveto);
            }
            return null;
        }
        return $saveto ?? (string) $result;
    }

    /**
     * Absolute path of the engine file.
     *
     * @return string
     */
    public static function path(): string {
        return dirname(__DIR__, 2) . '/lib/engine/site-shield.php';
    }

    /**
     * Engine version.
     *
     * @return string
     */
    public static function version(): string {
        self::load();
        return \tool_siteshield\engine\MS_VERSION;
    }

    /**
     * Folder for state shared between the plugin and the root scan.
     *
     * @return string
     */
    public static function datadir(): string {
        global $CFG;
        $dir = $CFG->dataroot . '/' . self::DATADIR;
        if (!is_dir($dir)) {
            @mkdir($dir, $CFG->directorypermissions ?? 02770, true);
        }
        return $dir;
    }

    /**
     * The Moodle installation as the engine sees it (read from disk, not from $CFG).
     *
     * @return \tool_siteshield\engine\MS_Moodle
     */
    public static function moodle(): \tool_siteshield\engine\MS_Moodle {
        global $CFG;
        self::load();
        $root = \tool_siteshield\engine\MS_Moodle::locate($CFG->dirroot) ?? $CFG->dirroot;
        return new \tool_siteshield\engine\MS_Moodle($root);
    }

    /**
     * Options passed to the engine, from the plugin settings.
     *
     * @return array
     */
    protected static function options(): array {
        $opts = [
            'state' => self::datadir() . '/state',
            'skip' => 'logs',
            'days' => 30,
            // Clean copies of Moodle and plugins decide what counts as official: keep them in Site Shield's own
            // folder in moodledata, never in a shared temp folder another account on the server could fill first.
            'cache' => self::datadir() . '/cache',
            // When that folder is not safe to use, the engine downloads to a Moodle temporary folder instead.
            'tempdir' => 'make_request_directory',
        ];
        if (!get_config('tool_siteshield', 'online')) {
            $opts['offline'] = true;
        }
        return $opts;
    }

    /**
     * Run the in-site scan.
     *
     * @return array report
     */
    public static function scan(): array {
        self::load();
        \core_php_time_limit::raise(1800);
        raise_memory_limit(MEMORY_HUGE);
        $report = \tool_siteshield\engine\ms_run_check(self::moodle(), self::options());
        return \tool_siteshield\engine\ms_report_array($report);
    }

    /**
     * Compare the site with the saved baseline.
     *
     * @return array report
     */
    public static function watch(): array {
        self::load();
        \core_php_time_limit::raise(600);
        $m = self::moodle();
        $r = new \tool_siteshield\engine\MS_Report();
        $r->meta['time'] = time();
        \tool_siteshield\engine\ms_watch($m, self::options(), $r);
        return \tool_siteshield\engine\ms_report_array($r);
    }

    /**
     * Save the current state as the baseline.
     *
     * @return array summary counts
     */
    public static function baseline(): array {
        self::load();
        \core_php_time_limit::raise(600);
        $m = self::moodle();
        $opts = self::options();
        $snap = \tool_siteshield\engine\ms_snapshot($m, $opts);
        $file = \tool_siteshield\engine\ms_state_file($opts, $m);
        $json = (string) json_encode($snap);
        if (!\tool_siteshield\engine\ms_atomic_write($file, $json, 0640)) {
            throw new \moodle_exception('baseline_notsaved', 'tool_siteshield', '', $file);
        }
        // The baseline file lives in moodledata, which the web server can change. Its hash and time are
        // kept in the database too, so a deleted or edited baseline is noticed instead of silently replaced.
        set_config('baselinehash', hash('sha256', $json), 'tool_siteshield');
        set_config('baselinetime', $snap['time'], 'tool_siteshield');
        return ['code' => count($snap['code']), 'data' => count($snap['data']), 'admins' => count($snap['admins']),
            'plugins' => count($snap['plugins']), 'time' => $snap['time']];
    }

    /**
     * When the baseline was saved, or 0 when there is none (or it is not the one recorded).
     *
     * @return int
     */
    public static function baseline_time(): int {
        return self::baseline_state() === 'ok' ? (int) get_config('tool_siteshield', 'baselinetime') : 0;
    }

    /**
     * The baseline file of the in-site watch.
     *
     * @return string
     */
    public static function baseline_file(): string {
        self::load();
        return \tool_siteshield\engine\ms_state_file(self::options(), self::moodle());
    }

    /**
     * Whether the baseline on disk is the one Site Shield recorded.
     *
     * @return string none (never recorded), ok, missing (deleted) or changed (edited or replaced)
     */
    public static function baseline_state(): string {
        self::load();
        $hash = (string) get_config('tool_siteshield', 'baselinehash');
        $file = self::baseline_file();
        if ($hash === '') {
            return 'none';
        }
        if (is_link($file) || !is_file($file)) {
            return 'missing';
        }
        return hash_equals($hash, (string) hash_file('sha256', $file)) ? 'ok' : 'changed';
    }

    /**
     * The latest root-level server scan published with "site-shield check --publish", if its signature checks out.
     *
     * @return array|null
     */
    public static function server_report(): ?array {
        return serverlink::read()['report'];
    }

    /**
     * Read one generated hardening file (for showing snippets on the page).
     *
     * @return array name => content
     */
    public static function hardening_snippets(): array {
        self::load();
        $dir = make_request_directory();
        $kit = \tool_siteshield\engine\ms_harden(self::moodle(), ['out' => $dir . '/kit']);
        $out = [];
        $files = [
            'php/99-site-shield.ini', 'moodle/config-additions.php', 'nginx/site-shield.conf', 'nginx/site-shield-http.conf',
            'apache/site-shield.conf', 'modsecurity/site-shield.conf', 'firewall/web-egress.nft',
        ];
        foreach ($files as $rel) {
            if (is_file($kit . '/' . $rel)) {
                $out[$rel] = (string) file_get_contents($kit . '/' . $rel);
            }
        }
        return $out;
    }
}
