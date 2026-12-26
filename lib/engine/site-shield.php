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

/**
 * Site Shield: server-side compromise scanner and hardening kit for Moodle.
 *
 * Built around how Moodle servers are actually being broken into in 2025-2026:
 *   - PHP2Shell (CVE-2026-109618 / -109619 and follow-ups): pre-auth RCE in PHP itself,
 *     worst on Apache mod_php, exploitable before any Moodle code runs.
 *   - Webshell "plugins" (e.g. local/moodle_webshell) and rogue themes/mods planted on
 *     sites, then Global Socket (GS) backdoors kept alive via cron/.bashrc, and gambling spam pages.
 *   - Admin-reachable code execution paths (plugin ZIP install, restore of crafted .mbz
 *     CVE-2026-26045, TeX filter / ImageMagick CVE-2026-26046, executable path settings).
 *   - Out-of-date Moodle (Google Drive repository RCE CVE-2026-7275, SQLi in auth_db etc).
 *
 * It never loads or runs your Moodle code: config.php and version.php are read with PHP's
 * tokenizer, the database is queried read-only with PDO, and files are compared with a clean
 * copy of the same release. When it runs as root, the paths it acts on (moodledata, where it
 * publishes) come from a root-owned site file written by "enroll", never from config.php, which
 * the web server may be able to change. Anything in config.php that the tokenizer cannot read
 * with certainty is reported, not trusted.
 *
 * Usage: php site-shield.php <command> [options]     (run "help" for details)
 *
 * @package    tool_siteshield
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

namespace tool_siteshield\engine;

// The engine is one self-contained script that root runs outside Moodle, so it has no MOODLE_INTERNAL
// check and keeps its few classes in this file: root verifies and runs a single file.
// phpcs:disable moodle.Files.MoodleInternal.MoodleInternalGlobalState
// phpcs:disable PSR1.Classes.ClassDeclaration.MultipleClasses

if (PHP_SAPI !== 'cli' && !defined('SITESHIELD_LIBRARY')) {
    // Never allow this file to run through a web server.
    http_response_code(404);
    exit;
}

if (!defined('SITESHIELD_LIBRARY')) {
    error_reporting(E_ALL & ~E_DEPRECATED);
    ini_set('display_errors', 'stderr');
    ini_set('memory_limit', '1024M');
}
@set_time_limit(0);

/**
 * Engine release.
 */
const MS_VERSION = '1.2.0';
/**
 * Date the signatures and release data were last updated.
 */
const MS_DATA_DATE = '2026-12-13';

// Threat data. Updated with each Site Shield release; "update-intel" refreshes
// the Moodle part online where possible.

/**
 * Minimum PHP releases that fix the whole PHP2Shell family (19 Nov 2026 releases).
 */
const MS_PHP_SAFE = [
    '8.2' => '8.2.36',
    '8.3' => '8.3.37',
    '8.4' => '8.4.28',
    '8.5' => '8.5.13',
    '8.6' => '8.6.0',
];

/**
 * Latest known Moodle security releases per branch, and whether the branch still gets security fixes.
 */
const MS_MOODLE_BRANCHES = [
    // Branch => [latest security release known, security-supported?, label].
    '503' => ['5.3.1', true, '5.3'],
    '502' => ['5.2.5', true, '5.2'],
    '501' => ['5.1.9', true, '5.1'],
    '500' => ['5.0.10', false, '5.0'],
    '405' => ['4.5.16', true, '4.5 LTS'],
    '404' => ['4.4.11', false, '4.4'],
    '403' => ['4.3.12', false, '4.3'],
    '402' => ['4.2.11', false, '4.2'],
    '401' => ['4.1.22', false, '4.1 LTS'],
];

/**
 * Directories (relative to the web root) seen on compromised Moodle sites, with the phrase that explains each.
 */
const MS_IOC_DIRS = [
    'local/moodle_webshell' => 'ioc_moodlewebshell',
    'mod/lanciau' => 'ioc_roguemodule',
    'theme/lanciau' => 'ioc_roguetheme',
    'lib/mlbackend/lmswithaipython' => 'ioc_oddfolder',
    'local/webshell' => 'ioc_webshellname',
    'local/shell' => 'ioc_webshellname',
    'local/cmd' => 'ioc_webshellname',
    'theme/shell' => 'ioc_webshellname',
    'blocks/rce' => 'ioc_rceblock',
];

/**
 * Plugins seen alongside compromises that may also be legitimate. Flag for review, not as proof.
 */
const MS_REVIEW_DIRS = [
    'payment/gateway/duitku' => 'ioc_duitku',
];

/**
 * Host files and paths from PHP2Shell, Global Socket and gambling-spam campaigns, with the phrase that explains each.
 */
const MS_IOC_FILES = [
    '/tmp/nfs' => 'ioc_tooldrop',
    '/tmp/.s2' => 'ioc_tooldrop',
    '/tmp/collect.sh' => 'ioc_collect',
    '/tmp/x1' => 'ioc_tooldrop',
    '/var/www/html/p1' => 'ioc_webrootdrop',
    '/var/log/apache2/.j' => 'ioc_hiddensshd',
    '/var/log/httpd/.j' => 'ioc_hiddensshd',
    '/tmp/CPconfigdaemon' => 'ioc_implant',
    '/tmp/.p_sock' => 'ioc_implantsocket',
];

/**
 * IPs reported as confirmed successful PHP2Shell exploitation / operator infrastructure.
 */
const MS_IOC_IPS = [
    '162.35.99.94', '15.204.59.70', '2.59.133.151', '23.234.81.67', '185.65.134.250',
    '206.245.153.56', '92.118.112.100',
];

/** Domains used by campaigns hitting PHP / Moodle sites. */
// Stored encoded so the engine's own source never matches its signatures (or antivirus rules).
/**
 * Campaign domains, stored encoded so the engine never matches its own signatures.
 */
const MS_IOC_DOMAINS_B64 = 'WyJwa3RvdG8uY2MiLCJnb2RvZnRodW5kZXIuc3QiLCJnc29ja2V0LmlvIiwiZ3MudGhjLm9yZyJd';

// Signatures for code scanning. Each: [id, severity, regex, phrase that describes it].
// Critical/high ones are written to give no hits on clean Moodle 4.5 - 5.3 code.

/**
 * Decode a signature stored in base64 (see MS_IOC_DOMAINS_B64).
 *
 * @param string $s
 * @return string
 */
function ms_b64(string $s): string {
    return (string) base64_decode($s, true);
}

/**
 * Domains used by the campaigns Site Shield looks for.
 *
 * @return array
 */
function ms_ioc_domains(): array {
    return json_decode(ms_b64(MS_IOC_DOMAINS_B64), true) ?: [];
}

/**
 * Signatures for web shells and backdoors, grouped by severity.
 *
 * @return array
 */
function ms_signatures(): array {
    $input = '\$_(?:GET|POST|REQUEST|COOKIE|SERVER\s*\[\s*[\'"]HTTP_|FILES)';
    return [
        // phpcs:ignore moodle.Files.LineLength -- pattern kept on one line so it can be reviewed.
        ['eval-decode', 'critical', '/\b(?:eval|assert)\s*\(\s*(?:@\s*)?(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|hex2bin|rawurldecode|convert_uudecode|strrev)\s*\(/i',
            'sig_eval_decode'],
        // phpcs:ignore moodle.Files.LineLength -- pattern kept on one line so it can be reviewed.
        ['exec-input', 'critical', '/\b(?:eval|assert|system|exec|passthru|shell_exec|popen|proc_open|pcntl_exec)\s*\(\s*(?:@\s*)?(?:stripslashes\s*\(\s*|trim\s*\(\s*|urldecode\s*\(\s*|base64_decode\s*\(\s*)?' . $input . '/i',
            'sig_exec_input'],
        ['call-input', 'critical', '/' . $input . '\s*\[[^\]]{1,40}\]\s*\(/i',
            'sig_call_input'],
        ['backtick-input', 'critical', '/\x60[^\x60\n]{0,40}' . $input . '/i',
            'sig_backtick_input'],
        ['preg-e', 'high', '/preg_replace\s*\(\s*([\'"])(.).{0,200}?\2[imsxuADSUX]*e[imsxuADSUX]*\1\s*,/',
            'sig_preg_e'],
        ['create-function', 'high', '/\bcreate_function\s*\(\s*[\'"][^\'"]*[\'"]\s*,\s*(?:base64_decode|' . $input . ')/i',
            'sig_create_function'],
        ['shell-names', 'critical', ms_b64(
            // phpcs:ignore moodle.Files.LineLength -- pattern kept on one line so it can be reviewed.
            'Lyg/OlxiRmlsZXNNYW5cYnxcYmIzNzRrXGJ8Yzk5c2hlbGx8cjU3c2hlbGx8SW5kb1hwbG9pdHxBbGZhLT9TaGVsbHxcYldTTyBbMC05XVwuWzAtOV18V2ViU2hlbGxPcmJ8R0lGODlhOz9ccyo8XD9waHB8VGlueSBGaWxlIE1hbmFnZXIgYnkpLw=='
        ),
            'sig_shell_names'],
        ['gs-backdoor', 'critical', ms_b64(
            'Lyg/OmdzLW5ldGNhdHxnc29ja2V0fEdTX0FSR1N8R1NPQ0tFVF9BUkdTfGRlZnVuY3RcLmRhdHxnc1wudGhjXC5vcmcpL2k='
        ),
            'sig_gs_backdoor'],
        ['gambling-seo', 'critical', ms_b64(
            // phpcs:ignore moodle.Files.LineLength -- pattern kept on one line so it can be reviewed.
            'Lyg/OnNsb3RccypnYWNvcnxzaXR1c1xzKig/OnNsb3R8dG90b3xqdWRpKXxqdWRpXHMqb25saW5lfHRvZ2VsXHMqb25saW5lfHBrdG90b3xtYXh3aW58YmFuZGFyXHMqdG9nZWx8cnRwXHMqc2xvdHxzY2F0dGVyXHMqaGl0YW0pL2k='
        ),
            'sig_gambling_seo'],
        ['bot-cloak', 'high', ms_b64(
            // phpcs:ignore moodle.Files.LineLength -- pattern kept on one line so it can be reviewed.
            'L0hUVFBfVVNFUl9BR0VOVC57MCwzMDB9KD86Z29vZ2xlYm90fGJpbmdib3R8Z29vZ2xlLWluc3BlY3Rpb250b29sfHlhbmRleCkuezAsNjAwfSg/OmhlYWRlclxzKlwoXHMqWyciXUxvY2F0aW9ufGZpbGVfZ2V0X2NvbnRlbnRzXHMqXChccypbJyJdaHR0cHM/OnxjdXJsX2V4ZWMpL2lz'
        ),
            'sig_bot_cloak'],
        // phpcs:ignore moodle.Files.LineLength -- pattern kept on one line so it can be reviewed.
        ['upload-raw', 'high', '/move_uploaded_file\s*\(\s*\$_FILES\s*\[[^\]]+\]\s*\[\s*[\'"]tmp_name[\'"]\s*\]\s*,\s*(?:\$_(?:GET|POST|REQUEST)|[\'"][^\'"]*\.php)/i',
            'sig_upload_raw'],
        ['write-input', 'high', '/\b(?:file_put_contents|fwrite|fputs)\s*\([^;]{0,120}' . $input . '/i',
            'sig_write_input'],
        ['include-input', 'critical', '/(?:^|[;{}):]\s*)(?:@\s*)?(?:include|require)(?:_once)?\s*\(?\s*(?:@\s*)?' . $input . '/i',
            'sig_include_input'],
        // phpcs:ignore moodle.Files.LineLength -- pattern kept on one line so it can be reviewed.
        ['remote-include', 'high', '/(?:^|[;{}):]\s*)(?:@\s*)?(?:include|require)(?:_once)?\s*\(?\s*[\'"](?:https?|ftp|data|php):\/\//im',
            'sig_remote_include'],
        ['obf-chars', 'medium', '/(?:\\\\x[0-9a-f]{2}){24,}|(?:chr\s*\(\s*\d+\s*\)\s*\.\s*){12,}/i',
            'sig_obf_chars'],
        ['long-b64', 'medium', '/[\'"][A-Za-z0-9+\/]{2000,}={0,2}[\'"]/',
            'sig_long_b64'],
        // phpcs:ignore moodle.Files.LineLength -- pattern kept on one line so it can be reviewed.
        ['hide-errors', 'low', '/error_reporting\s*\(\s*0\s*\).{0,200}set_time_limit\s*\(\s*0\s*\)|set_time_limit\s*\(\s*0\s*\).{0,200}error_reporting\s*\(\s*0\s*\)/is',
            'sig_hide_errors'],
    ];
}

// Small helpers.

/**
 * Whether a string contains another string.
 *
 * @param string $h
 * @param string $n
 * @return bool
 */
function ms_contains(string $h, string $n): bool {
    return $n === '' || strpos($h, $n) !== false;
}
/**
 * Whether a string starts with another string.
 *
 * @param string $h
 * @param string $n
 * @return bool
 */
function ms_starts(string $h, string $n): bool {
    return strncmp($h, $n, strlen($n)) === 0;
}

/**
 * Whether this PHP can run shell commands at all.
 *
 * @return bool
 */
function ms_can_exec(): bool {
    static $ok = null;
    if ($ok === null) {
        // Inside Moodle (web pages and scheduled tasks) Site Shield never runs shell commands.
        // Host checks that need them run only from the standalone command line, as root.
        if (defined('SITESHIELD_LIBRARY')) {
            $ok = false;
            return $ok;
        }
        $disabled = array_map('trim', explode(',', (string) ini_get('disable_functions')));
        $ok = function_exists('shell_exec') && !in_array('shell_exec', $disabled, true);
    }
    return $ok;
}

/**
 * Run a shell command (only fixed strings and escaped arguments are ever passed in).
 *
 * @param string $cmd
 * @return string
 */
function ms_cmd(string $cmd): string {
    if (!ms_can_exec()) {
        return '';
    }
    $out = @shell_exec($cmd . ' 2>/dev/null');
    return is_string($out) ? $out : '';
}

/**
 * Find a program on the PATH.
 *
 * @param string $bin
 * @return string
 */
function ms_which(string $bin): string {
    return trim(ms_cmd('command -v ' . escapeshellarg($bin)));
}

/**
 * Whether the engine is running as root.
 *
 * @return bool
 */
function ms_is_root(): bool {
    return function_exists('posix_geteuid') ? posix_geteuid() === 0 : trim(ms_cmd('id -u')) === '0';
}

/**
 * Whether this run acts for root: root itself, or the reader process root started to scan a site.
 *
 * Root's rules (only the enrolled paths and database, never config.php's) apply to both.
 *
 * @param bool|null $set mark this process as root's reader (set in the reader process only)
 * @return bool
 */
function ms_root_run(?bool $set = null): bool {
    static $forced = null;
    if ($set !== null) {
        $forced = $set;
    }
    return $forced ?? (ms_is_root() && !defined('SITESHIELD_LIBRARY'));
}

/**
 * Name of a user id, or the id itself when the name is unknown.
 *
 * @param int $uid
 * @return string
 */
function ms_user_name(int $uid): string {
    if (function_exists('posix_getpwuid')) {
        $p = @posix_getpwuid($uid);
        if ($p) {
            return $p['name'];
        }
    }
    return (string) $uid;
}

/**
 * A path relative to a base folder, for display.
 *
 * @param string $path
 * @param string $base
 * @return string
 */
function ms_rel(string $path, string $base): string {
    $base = rtrim($base, '/') . '/';
    return ms_starts($path, $base) ? substr($path, strlen($base)) : $path;
}

/**
 * A byte count in a readable unit.
 *
 * @param int $b
 * @return string
 */
function ms_human_bytes(int $b): string {
    $u = ['B', 'KB', 'MB', 'GB'];
    $i = 0;
    while ($b >= 1024 && $i < 3) {
        $b /= 1024;
        $i++;
    }
    return round($b, 1) . ' ' . $u[$i];
}

/**
 * Whether online checks are off for this run. Set once from the options, checked by every download.
 *
 * @param bool|null $set new value, or null to read
 * @return bool
 */
function ms_offline(?bool $set = null): bool {
    static $offline = false;
    if ($set !== null) {
        $offline = $set;
    }
    return $offline;
}

/**
 * The function that makes downloads when the engine is loaded inside Moodle.
 *
 * The plugin gives one built on Moodle's own curl class, so the site's proxy and blocked hosts apply. Inside
 * Moodle the engine never opens a connection itself: without a transport, there are no online checks.
 *
 * @param callable|null $set function (string $url, int $timeout, ?string $saveto): ?string, or null to read
 * @return callable|null
 */
function ms_transport(?callable $set = null): ?callable {
    static $transport = null;
    if ($set !== null) {
        $transport = $set;
    }
    return $transport;
}

/**
 * Fetch a URL over HTTPS. Returns null on failure.
 *
 * @param string $url
 * @param int $timeout
 * @param string|null $saveto
 * @return string|null
 */
function ms_http_get(string $url, int $timeout = 30, ?string $saveto = null): ?string {
    if (ms_offline()) {
        return null; // Online checks are off: never touch the network.
    }
    if (defined('SITESHIELD_LIBRARY')) {
        $transport = ms_transport();
        return $transport ? $transport($url, $timeout, $saveto) : null;
    }
    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        $fh = null;
        curl_setopt_array($ch, [
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_MAXREDIRS => 5,
            CURLOPT_CONNECTTIMEOUT => 15,
            CURLOPT_TIMEOUT => $saveto ? 900 : $timeout,
            CURLOPT_USERAGENT => 'site-shield/' . MS_VERSION,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
        ]);
        if ($saveto) {
            $fh = fopen($saveto, 'wb');
            curl_setopt($ch, CURLOPT_FILE, $fh);
        } else {
            curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        }
        $res = curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if ($fh) {
            fclose($fh);
        }
        if ($res === false || $code >= 400) {
            if ($saveto) {
                @unlink($saveto);
            }
            return null;
        }
        return $saveto ? $saveto : (string) $res;
    }
    if (!ms_starts($url, 'https://')) {
        return null; // Without curl only plain HTTPS with certificate checks is used.
    }
    $ctx = stream_context_create([
        'http' => ['timeout' => $timeout, 'user_agent' => 'site-shield/' . MS_VERSION, 'follow_location' => 0],
        'ssl' => ['verify_peer' => true, 'verify_peer_name' => true],
    ]);
    $res = @file_get_contents($url, false, $ctx);
    if ($res === false) {
        return null;
    }
    if ($saveto) {
        file_put_contents($saveto, $res);
        return $saveto;
    }
    return $res;
}

/**
 * Recursively list files under $dir. Skips listed directory names. Yields absolute paths.
 *
 * @param string $dir
 * @param array $skipdirs
 * @param bool $followlinks
 * @param bool $shared a shared temp area: folders of other accounts that cannot be opened are skipped quietly
 * @return \Generator
 */
function ms_walk(string $dir, array $skipdirs = [], bool $followlinks = false, bool $shared = false): \Generator {
    $stack = [$dir];
    while ($stack) {
        $d = array_pop($stack);
        $h = @opendir($d);
        if (!$h) {
            // In /tmp and /dev/shm, other services keep private folders (systemd-private-*, Site Shield's own
            // reader cache). This account cannot have written into a folder it cannot open, so it is no gap.
            $owner = @fileowner($d);
            $me = function_exists('posix_geteuid') ? posix_geteuid() : -1;
            if (!($shared && $d !== $dir && $owner !== false && $owner !== $me)) {
                ms_gap(ms_t('gap_folder', ['path' => $d]));
            }
            continue;
        }
        while (($e = readdir($h)) !== false) {
            if ($e === '.' || $e === '..') {
                continue;
            }
            $p = $d . '/' . $e;
            if (is_link($p) && !$followlinks) {
                yield $p;
                continue;
            }
            if (is_dir($p)) {
                if (!in_array($p, $skipdirs, true)) {
                    $stack[] = $p;
                }
                continue;
            }
            yield $p;
        }
        closedir($h);
    }
}

/**
 * Read the start of a file safely.
 *
 * @param string $file
 * @param int $bytes
 * @return string
 */
function ms_head(string $file, int $bytes = 4096): string {
    if (is_link($file) || !is_file($file)) {
        return ''; // Links, folders, sockets and devices are never opened.
    }
    $h = @fopen($file, 'rb');
    if (!$h) {
        return '';
    }
    $s = (string) fread($h, $bytes);
    fclose($h);
    return $s;
}

/**
 * Read a regular file, never through a link (root must not be tricked into reading files it is pointed at).
 *
 * @param string $file
 * @param int $max most bytes to read
 * @return string
 */
function ms_read(string $file, int $max = 8388608): string {
    if (is_link($file) || !is_file($file)) {
        return '';
    }
    return (string) @file_get_contents($file, false, null, 0, $max);
}

/**
 * Record something the scan could not check completely, or return (and optionally clear) what was recorded.
 *
 * Low-level readers have no report to hand, so they record here and MS_Report::finish() collects it.
 *
 * @param array|string|null $what what could not be checked (a phrase or plain text), or null to read
 * @param bool $take clear the list after reading
 * @return array phrases and plain texts
 */
function ms_gap($what, bool $take = false): array {
    static $gaps = [];
    if ($what !== null) {
        if (count($gaps) < 500) {
            $gaps[ms_render($what)] = $what;
        }
        return [];
    }
    $out = array_values($gaps);
    if ($take) {
        $gaps = [];
    }
    return $out;
}

/**
 * Fingerprint of a file for the baseline. A link is recorded by where it points, without following it.
 *
 * @param string $file
 * @return string
 */
function ms_fingerprint(string $file): string {
    if (is_link($file)) {
        return 'link:' . sha1((string) @readlink($file));
    }
    return is_file($file) ? (string) @sha1_file($file) : '';
}

/**
 * Whether a file name is one a web server may run as PHP.
 *
 * @param string $path
 * @return bool
 */
function ms_is_php_like(string $path): bool {
    $b = strtolower(basename($path));
    return (bool) preg_match('/\.(php\d?|phtml|pht|phar|phps|inc|module|shtml)$/', $b)
        || $b === '.htaccess' || $b === '.user.ini' || $b === 'php.ini';
}

// Texts.

// Every text a report shows has an identifier here, and the same English text as a language string in the
// Moodle plugin (finding_<code>, finding_<code>_desc, finding_<code>_fix, phrase_<code>, area_<code>). The command
// line output is English; the dashboard uses the identifiers and language strings. A unit test keeps both equal.

/**
 * Area names, keyed by the first part of a finding's code.
 *
 * @return string[]
 */
function ms_areas(): array {
    return [
        'accounts' => 'Accounts',
        'backdoors' => 'Backdoors',
        'code' => 'Code',
        'config' => 'Moodle config',
        'files' => 'Files',
        'hardening' => 'Hardening',
        'logs' => 'Logs',
        'moodle' => 'Moodle',
        'moodledata' => 'moodledata',
        'php' => 'PHP',
        'plugins' => 'Plugins',
        'server' => 'Server',
        'sessions' => 'Sessions',
        'settings' => 'Moodle settings',
        'siteshield' => 'Site Shield',
        'watch' => 'Watch',
        'webserver' => 'Web server',
    ];
}

/**
 * Title, explanation and fix of every finding.
 *
 * @return array[] code => [title, explanation, fix]
 */
function ms_finding_texts(): array {
    static $texts = null;
    return $texts ??= [
        'accounts_admintokens' => [
            '{$a->count} web service token(s) belong to site administrators',
            'A leaked admin token gives full API access without 2FA.',
            'Delete tokens you do not need, give the rest a dedicated non-admin user, an IP restriction and an '
                . 'expiry date.',
        ],
        'accounts_autoguest' => [
            'Visitors are signed in as guest automatically',
            '',
            'Turn off "Auto-login guests" unless you need it.',
        ],
        'accounts_loginas' => [
            'Roles other than manager can log in as other users',
            '"Log in as" skips the other person\'s password and 2FA.',
            'Limit moodle/user:loginas to roles that truly need it.',
        ],
        'accounts_manyadmins' => [
            '{$a->count} site administrators',
            'Every admin is a way in. Keep the list short.',
            'Review Site administration > Users > Permissions > Site administrators.',
        ],
        'accounts_newadmins' => [
            'New site administrator(s) in the last {$a->days} days',
            'Attackers add an admin account so they can return after a webshell is removed.',
            'Confirm each one. Remove any you do not recognise and check what they changed (Site admin > Reports '
                . '> Logs).',
        ],
        'accounts_noauth' => [
            'The "No authentication" plugin is enabled',
            'Anyone can create an account and sign in with any password. It exists only for testing.',
            'Site admin > Plugins > Authentication > Manage authentication: disable "No authentication".',
        ],
        'accounts_nomfa' => [
            'Multi-factor authentication (tool_mfa) is not enabled',
            '',
            'Enable MFA at least for administrators and managers.',
        ],
        'accounts_oddauth' => [
            'Uncommon authentication plugin(s) enabled: {$a->plugins}',
            'An authentication plugin decides who gets in. A rogue one is a perfect backdoor.',
            'Confirm you installed and configured each one.',
        ],
        'accounts_oldtokens' => [
            'Web service tokens without expiry or unused for 6 months',
            '{$a->never} never expire, {$a->stale} have not been used in 6 months. Tokens skip 2FA.',
            'Site admin > Server > Web services > Manage tokens: delete unused tokens, give the rest an expiry '
                . 'date and an IP restriction.',
        ],
        'accounts_riskyroles' => [
            'Everyday roles hold admin-level permissions',
            'Every signed-in user, guest or student gets these. Attackers grant them to keep control without an '
                . 'admin account.',
            'Site admin > Users > Permissions > Define roles: remove these permissions from the roles listed.',
        ],
        'accounts_selfregister' => [
            'Anyone can create an account (self-registration: {$a->method})',
            'Self-registration is on without reCAPTCHA, so bots can create accounts.',
            'Turn off self-registration if you do not need it, or add reCAPTCHA and an allowed e-mail domain '
                . 'list.',
        ],
        'accounts_selfregistercaptcha' => [
            'Anyone can create an account (self-registration: {$a->method})',
            'Self-registration is on, with reCAPTCHA.',
            'Turn off self-registration if you do not need it, or add reCAPTCHA and an allowed e-mail domain '
                . 'list.',
        ],
        'backdoors_attackfile' => [
            'Known attack file present: {$a->file}',
            '{$a->why}',
            'Treat the server as compromised: isolate it, keep a copy for investigation, and rebuild from clean '
                . 'sources.',
        ],
        'backdoors_cron' => [
            'Suspicious scheduled task in {$a->file}',
            'The cron entry {$a->why}.',
            'Remove it and investigate. Rebuilding the server is safest.',
        ],
        'backdoors_cronunexpected' => [
            'Unexpected cron job for the web user',
            'Crontab of "{$a->user}" runs: {$a->command}',
            'The web user should only run Moodle cron. Remove anything else unless you know what it is.',
        ],
        'backdoors_ldpreload' => [
            '/etc/ld.so.preload is in use',
            'Libraries listed here load into every program. Rootkits use it to hide.',
            'Check every library listed. If you did not add them, the server is rooted: rebuild it.',
        ],
        'backdoors_listening' => [
            'The web user is listening on a network port',
            'Bind shells and tunnels listen like this.',
            'Identify and stop the process, then investigate.',
        ],
        'backdoors_loginshell' => [
            'Web user "{$a->user}" has a login shell ({$a->shell})',
            '',
            'usermod -s /usr/sbin/nologin {$a->user}',
        ],
        'backdoors_none' => [
            'No known server backdoors found',
            '',
            '',
        ],
        'backdoors_pamsu' => [
            '/etc/pam.d/su lets anyone become root',
            'pam_permit.so in the su auth stack is the Fragnesia (CVE-2026-46300) privilege escalation seen '
                . 'after PHP2Shell.',
            'The server is rooted. Rebuild it and update the kernel.',
        ],
        'backdoors_processes' => [
            '{$a->count} suspicious process(es) running as the web user',
            'A web server user does not normally run shells, network tools or deleted programs. This is how '
                . 'webshells and PHP2Shell payloads look while active.',
            'Note the details, then isolate the server. Do not just kill them: they usually come back from cron '
                . 'or .bashrc.',
        ],
        'backdoors_service' => [
            'Suspicious start-up service: {$a->file}',
            'It {$a->why}. PHP2Shell operators persisted with systemd units and rc.local.',
            'Disable it and investigate.',
        ],
        'backdoors_sshkeys' => [
            'The web server user has SSH keys: {$a->file}',
            'Attackers using PHP2Shell add their SSH key to the web user (/var/www/.ssh/authorized_keys) to come '
                . 'back later.',
            'Unless you put it there on purpose, remove the file, rotate all secrets and investigate.',
        ],
        'backdoors_startupfile' => [
            'Backdoor in {$a->file}',
            'The file {$a->why}. Global Socket campaigns against Moodle put a base64 re-installer here.',
            'Remove the lines, kill the processes it started, and investigate how it got there.',
        ],
        'backdoors_sudo' => [
            'The web user can use sudo ({$a->file})',
            'Anyone who gets a webshell becomes root.',
            'Remove the sudo rule.',
        ],
        'backdoors_tempprograms' => [
            'Programs saved in temp folders by the web user',
            'Webshells and PHP2Shell payloads drop tools in /tmp, /var/tmp and /dev/shm.',
            'Keep copies for investigation, then remove them. Mount /tmp and /dev/shm with noexec.',
        ],
        'backdoors_uid0' => [
            'Extra accounts with root powers (UID 0)',
            '',
            'Remove them and investigate.',
        ],
        'code_addedfiles' => [
            '{$a->count} PHP file(s) added to Moodle core folders',
            'Backdoors are often added as harmless-looking PHP files next to core files.',
            'Review each file. For an exact comparison, pass --reference with the matching Moodle package, or '
                . 'upgrade to the latest release.',
        ],
        'code_addedfilesweekly' => [
            '{$a->count} PHP file(s) added to Moodle core folders',
            'Your site runs a weekly build ({$a->build}), so some of these may be legitimate fixes added after '
                . 'the {$a->release} release. Backdoors are often added as harmless-looking PHP files next to core '
                . 'files.',
            'Review each file. For an exact comparison, pass --reference with the matching Moodle package, or '
                . 'upgrade to the latest release.',
        ],
        'code_changedfiles' => [
            '{$a->count} Moodle core PHP file(s) differ from the official release',
            'Core files should be identical to the release unless you patched Moodle yourself.',
            'Review the changes (diff against the official file).',
        ],
        'code_changedfilesweekly' => [
            '{$a->count} Moodle core PHP file(s) differ from the official release',
            'Expected on a weekly build ({$a->build}).',
            'Review the changes (diff against the official file).',
        ],
        'code_coreadded' => [
            'Added core file with suspicious code: {$a->file}',
            'This file is not identical to Moodle {$a->release} and contains patterns used by webshells and '
                . 'backdoors.',
            'Compare it with the official file. If you did not change it, the site is compromised.',
        ],
        'code_corechanged' => [
            'Changed core file with suspicious code: {$a->file}',
            'This file is not identical to Moodle {$a->release} and contains patterns used by webshells and '
                . 'backdoors.',
            'Compare it with the official file. If you did not change it, the site is compromised.',
        ],
        'code_corelibrary' => [
            'Library core file with suspicious code: {$a->file}',
            'This file is not identical to Moodle {$a->release} and contains patterns used by webshells and '
                . 'backdoors.',
            'Compare it with the official file. If you did not change it, the site is compromised.',
        ],
        'code_hiddenfiles' => [
            '{$a->count} hidden file(s) added to the Moodle code',
            'Hidden files (starting with a dot) are a common hiding place.',
            'Review them.',
        ],
        'code_matches' => [
            'Moodle core code matches the official {$a->release} release ({$a->count} files)',
            '',
            '',
        ],
        'code_nopatterns' => [
            'No webshell patterns found in Moodle core code ({$a->count} PHP files; signature scan only)',
            '',
            '',
        ],
        'code_override' => [
            'Web server override that runs extra PHP: {$a->file}',
            'It contains "{$a->code}". Attackers use this to execute images or prepend a backdoor to every page.',
            'Remove it and look for the file it points to.',
        ],
        'code_phpini' => [
            'PHP settings override file in the code: {$a->file}',
            '',
            'Remove it unless you added it.',
        ],
        'code_suspicious' => [
            'Suspicious code in {$a->file}',
            'Matches patterns used by webshells and backdoors.',
            'Compare with the official Moodle file; if you did not change it, the site is compromised.',
        ],
        'config_datamoved' => [
            'config.php now points moodledata somewhere else',
            'Root enrolled {$a->enrolled} as moodledata, but config.php now says {$a->now}. Moving moodledata is '
                . 'rare; changing it in config.php is a way to hide files from scans.',
            'If you moved moodledata yourself, enroll again with --dataroot. Otherwise treat config.php as '
                . 'tampered with.',
        ],
        'config_dbchanged' => [
            'config.php names a different database than root enrolled',
            'These database settings in config.php differ from the ones recorded at enrolment: {$a->settings}. '
                . 'Root kept to the enrolled database. Pointing a site at another database is a way to hide '
                . 'administrator accounts from scans.',
            'If you moved the database yourself, enroll again. Otherwise treat config.php as tampered with.',
        ],
        'config_debug' => [
            'Debug output is forced on in config.php',
            'Debug messages reveal file paths, SQL and versions to visitors.',
            'Remove $CFG->debug / $CFG->debugdisplay from config.php on production.',
        ],
        'config_dirpermissions' => [
            'New moodledata folders are world-writable ({$a->mode})',
            'The installer default 02777 lets any local account or other site on the server write into '
                . 'moodledata.',
            'Set $CFG->directorypermissions = 02770; in config.php (and fix existing folders, see the '
                . 'lock-permissions script).',
        ],
        'config_dynamic' => [
            'config.php contains code that can change settings at run time',
            'It uses: {$a->code}. A normal config.php only assigns plain values.',
            'Remove this code from config.php, or move it somewhere Site Shield can check.',
        ],
        'config_execpaths' => [
            'Admins can change paths to server programs from the web',
            'Settings like pathtophp, pathtogs, aspellpath and the TeX filter\'s convert path are run as '
                . 'commands. An attacker with admin access can point them at anything (see CVE-2026-26046).',
            'Add to config.php:  $CFG->preventexecpath = true;   and set those paths in config.php if you need '
                . 'them.',
        ],
        'config_execpathslocked' => [
            'Executable paths are locked in config.php',
            '',
            '',
        ],
        'config_include' => [
            'config.php loads another file',
            'config.php includes: {$a->file}. Make sure you know what this file is.',
            'Review the included file for injected code.',
        ],
        'config_suspicious' => [
            'config.php contains suspicious code: {$a->what}',
            'Attackers edit config.php because it runs on every page.',
            'Compare config.php with your backup and remove anything you did not add.',
        ],
        'config_uncertain' => [
            'config.php sets key settings in a way that cannot be read with certainty',
            'Moodle runs config.php; Site Shield only reads it. A setting assigned twice, inside an if block, or '
                . 'from an expression can have a different value at run time. Attackers use this to point scans at the '
                . 'wrong folders.',
            'Set each of these once, as a plain value, at the top level of config.php.',
        ],
        'config_webinstall' => [
            'Plugins can be installed from the web interface',
            'Anyone who gets an admin session (stolen cookie, XSS, a rogue admin, or a server bug) can upload a '
                . 'ZIP that is a webshell. This is exactly how "local/moodle_webshell" and similar backdoors are '
                . 'planted.',
            'Add to config.php:  $CFG->disableupdateautodeploy = true;   Install plugins from the command line '
                . 'instead.',
        ],
        'config_webinstalloff' => [
            'Web-based plugin installation is disabled',
            '',
            '',
        ],
        'files_backups' => [
            '{$a->count} backup, dump or environment file(s) in the web root',
            'Database dumps, ZIP backups and old copies of config.php can be downloaded by anyone who guesses '
                . 'the name, including the database password.',
            'Move them out of the web root, and block these extensions in the web server (the hardening kit does '
                . 'this).',
        ],
        'files_codereadonly' => [
            'Moodle code is read-only for the web server',
            '',
            '',
        ],
        'files_codewritable' => [
            'The web server can change Moodle\'s code ({$a->writable} of {$a->total} files, {$a->percent}%)',
            'User "{$a->user}" can write to the code. A single webshell or PHP bug then becomes a permanent '
                . 'backdoor in core files, and survives "cleaning" the database.',
            'Make the code owned by root and read-only for "{$a->user}". Run the lock-permissions script from '
                . '"site-shield harden", and its unlock script only while upgrading.',
        ],
        'files_configreadable' => [
            'config.php is readable by every user on the server',
            'It holds the database password.',
            'chown root:{$a->user} config.php && chmod 640 config.php',
        ],
        'files_configwritable' => [
            'The web server can rewrite config.php',
            'config.php runs on every request, so whoever can write it owns the site.',
            'chown root:{$a->user} config.php && chmod 640 config.php',
        ],
        'files_datacode' => [
            'moodledata is inside the Moodle code folder',
            '{$a->path} is inside {$a->root}. Site Shield scans it as code, because a folder that config.php '
                . 'calls moodledata must not be hidden from the code scan.',
            'Move moodledata outside the Moodle folder and update $CFG->dataroot.',
        ],
        'files_dataopen' => [
            'moodledata is open to other users on the server ({$a->mode})',
            '',
            'chmod -R o-rwx {$a->path}',
        ],
        'files_dataweb' => [
            'moodledata is inside the web root',
            '{$a->path} can be reached from the web. Uploaded files and caches could be downloaded or, with a '
                . 'server bug, executed.',
            'Move moodledata outside the web root (for example /var/moodledata) and update $CFG->dataroot.',
        ],
        'files_git' => [
            'A .git folder is inside the web root',
            'If the web server hands it out, anyone can download your code history, including any secrets ever '
                . 'committed.',
            'Make sure the web server refuses /.git (the hardening kit does), or deploy without it.',
        ],
        'files_nobackups' => [
            'No backups, dumps or old config files in the web root',
            '',
            '',
        ],
        'files_tools' => [
            'Database or server tools are in the web root',
            'Tools like Adminer and phpinfo pages are among the first things attack bots request.',
            'Delete them from the web root.',
        ],
        'files_worldwritable' => [
            '{$a->count} code files or folders are world-writable',
            '',
            'chmod o-w on the Moodle code (the lock-permissions script does this).',
        ],
        'hardening_noexec' => [
            '{$a->folder} allows running programs',
            'Mounting it with noexec stops many dropped payloads from running.',
            'Add noexec,nosuid,nodev to {$a->folder} in /etc/fstab.',
        ],
        'logs_badips' => [
            'Requests from IP addresses tied to PHP2Shell attacks',
            '',
            'Block these addresses and review what they requested.',
        ],
        'logs_bursts' => [
            'PHP2Shell-style request bursts seen',
            'Groups of 3+ POST requests to / or /index.php within 10 seconds and with no User-Agent. The public '
                . 'PHP2Shell chain sends four such requests.',
            'If PHP was unpatched at that time, hunt for compromise from that date and consider rebuilding.',
        ],
        'logs_clean' => [
            'No signs of PHP2Shell or webshell use in the logs',
            '',
            '',
        ],
        'logs_memory' => [
            'PHP memory-corruption errors in the logs',
            '"Allowed memory size ... in Unknown on line 0" and "zend_mm_heap corrupted" are the error traces '
                . 'left by PHP2Shell exploit attempts.',
            'Match the times against your PHP patch date. If they came before the patch, look for webshells and '
                . 'new admin users from that time.',
        ],
        'logs_pluginupload' => [
            'Plugins were uploaded through the web interface',
            'Uploading a plugin ZIP is how webshell plugins (local/moodle_webshell) get installed by anyone who '
                . 'gets admin access.',
            'Confirm each upload was you. Then set $CFG->disableupdateautodeploy = true; in config.php.',
        ],
        'logs_segfaults' => [
            '{$a->count} PHP/Apache segmentation faults',
            'Crashing PHP workers are a sign of memory-corruption exploit attempts.',
            'Correlate times with other signals.',
        ],
        'logs_sessionid' => [
            'Malformed session ID warnings',
            '"Session ID is too long or contains illegal characters" appears during PHP2Shell exploitation (and '
                . 'sometimes from scanners).',
            'Correlate with the other signals.',
        ],
        'logs_webshellhit' => [
            'Webshell addresses answered successfully',
            'Requests for known webshell paths returned a success status, so a webshell was very likely present '
                . 'and used.',
            'Check each path on disk, then treat the site as compromised.',
        ],
        'logs_webshellprobes' => [
            '{$a->count} probes for known webshell paths (all failed)',
            'Bots constantly scan for webshells such as local/moodle_webshell/webshell.php. None of these '
                . 'succeeded.',
            '',
        ],
        'moodle_authdb' => [
            'External database authentication is enabled on a version with SQL injection (CVE-2026-7274)',
            '',
            'Upgrade Moodle.',
        ],
        'moodle_enroldatabase' => [
            'External database enrolment is enabled on a version with SQL injection (MSA-26-0049)',
            '',
            'Upgrade Moodle.',
        ],
        'moodle_googledrive' => [
            'Google Drive repository is enabled on a version with a known RCE (CVE-2026-7275)',
            '',
            'Upgrade Moodle, or disable the Google Drive repository until you can.',
        ],
        'moodle_latest' => [
            'Moodle {$a->release} is on the latest security release for its branch',
            '',
            '',
        ],
        'moodle_outdated' => [
            'Moodle {$a->release} (branch {$a->branch})',
            'This Moodle version no longer gets security fixes, and many known holes are public.',
            'Upgrade to a supported Moodle release (4.5 LTS or newer).',
        ],
        'moodle_unknownbranch' => [
            'Moodle {$a->release} (branch {$a->branch})',
            'Branch not in Site Shield\'s list yet.',
            'Upgrade to a supported Moodle release (4.5 LTS or newer).',
        ],
        'moodle_unsupported' => [
            'Moodle {$a->branch} no longer gets security fixes',
            'Installed: {$a->release}. Security fixes published since support ended are public but will never '
                . 'reach this version.',
            'Upgrade to Moodle 4.5 LTS or a current 5.x release.',
        ],
        'moodle_update' => [
            'Moodle security update available: {$a->current} → {$a->latest}',
            'Installed: {$a->release}. Every point release closes published security holes (2026 alone: SQL '
                . 'injections, an RCE in the Google Drive repository, auth bypasses, file read).',
            'Upgrade to {$a->latest} (git pull or replace the code, then php admin/cli/upgrade.php).',
        ],
        'moodledata_clean' => [
            'No runnable files hidden in moodledata',
            '',
            '',
        ],
        'moodledata_cleandeep' => [
            'No runnable files hidden in moodledata (including uploaded files)',
            '',
            '',
        ],
        'moodledata_links' => [
            '{$a->count} symbolic link(s) in moodledata',
            'Moodle does not create links here. Links can point a scan, a backup or the web server at files '
                . 'outside moodledata.',
            'Check where each link points and remove the ones you did not create.',
        ],
        'moodledata_programs' => [
            'Program files (ELF) stored in moodledata',
            'Backdoor binaries such as Global Socket\'s "defunct" are hidden in writable data folders.',
            'Keep a copy, remove them and investigate.',
        ],
        'moodledata_suspicious' => [
            'Suspicious file in moodledata: {$a->file}',
            'Moodle never stores runnable PHP here (except its own caches and language packs). Attackers hide '
                . 'webshells and loaders in moodledata because people only clean the code folder.',
            'Inspect the file. If you did not expect it, the site is compromised: keep a copy, remove it, and '
                . 'look for how it was written.',
        ],
        'php_autofile' => [
            '{$a->setting} is set for {$a->scope}',
            '{$a->setting} = {$a->value}. This injects code into every PHP request and is a favourite way to '
                . 'persist a backdoor.',
            'Confirm you set this on purpose (some WAFs use it). If not, remove it, restart PHP and treat the '
                . 'server as compromised.',
        ],
        'php_distrobuild' => [
            'Distribution PHP build: confirm PHP2Shell backport',
            '{$a->build}',
            'Your distribution keeps an older version number and backports fixes. Check its security notice for '
                . 'CVE-2026-109618, CVE-2026-109619 and the 19 Nov follow-up fixes, then run "apt list --upgradable" / '
                . '"dnf check-update" and update.',
        ],
        'php_eol' => [
            'End-of-life PHP {$a->branch} has no upstream PHP2Shell fix',
            '{$a->build}',
            'PHP {$a->branch} gets no upstream security releases. Unless your vendor backported the PHP2Shell '
                . 'fixes, this server can be taken over without a password. Upgrade PHP (and Moodle if it needs it) or '
                . 'isolate the site.',
        ],
        'php_fixed' => [
            'PHP {$a->version} includes all PHP2Shell fixes',
            '{$a->build}',
            '',
        ],
        'php_inion' => [
            '{$a->setting} is on for {$a->scope}',
            '',
            'Set {$a->setting} = Off.',
        ],
        'php_modphp' => [
            'Apache mod_php is enabled',
            'Every confirmed PHP2Shell web-server compromise so far ran on Apache mod_php: the bug fires before '
                . 'any PHP script runs, and PHP runs inside the Apache process.',
            'Switch Apache to PHP-FPM (mpm_event + proxy_fcgi) with a dedicated pool user for Moodle. This also '
                . 'stops one site\'s PHP from reading another\'s files.',
        ],
        'php_patchedbuild' => [
            'PHP2Shell fixes are in this build',
            '{$a->build}: the package changelog lists CVE-2026-109618 and CVE-2026-109619.',
            '',
        ],
        'php_unknown' => [
            'Could not determine PHP2Shell status',
            '{$a->build}',
            'Check this PHP build against your vendor\'s notice for CVE-2026-109618 / -109619.',
        ],
        'php_uploadprogress' => [
            'session.upload_progress is ON for {$a->scope}',
            'Session upload progress is the entry point PHP2Shell uses and it is on by default. Moodle core does '
                . 'not use it.',
            'Set session.upload_progress.enabled = 0 in php.ini (or the FPM pool) and restart PHP. Run '
                . '"site-shield harden" to generate the file.',
        ],
        'php_uploadprogressoff' => [
            'session.upload_progress is off for web PHP',
            '',
            '',
        ],
        'php_vulnerable' => [
            'PHP {$a->version} is vulnerable to PHP2Shell (pre-auth remote code execution)',
            '{$a->build}',
            'Update to PHP {$a->safe} or later (the 19 Nov 2026 release; the 21 Oct releases were incomplete), '
                . 'then restart every PHP-FPM pool and Apache. CISA lists CVE-2026-109618 as actively exploited.',
        ],
        'plugins_backdoor' => [
            'Known backdoor plugin present: {$a->folder}',
            '{$a->why}.',
            'The site is compromised. Take it offline, keep a copy, remove the plugin, then follow the clean-up '
                . 'steps in the README.',
        ],
        'plugins_fileadded' => [
            'Added file in plugin {$a->plugin}: {$a->file}',
            'This file is not in the official {$a->plugin} {$a->version} package from moodle.org. Trojanised '
                . 'plugins are a quiet way to keep a backdoor.',
            'Reinstall the plugin from moodle.org and find out how the file got there.',
        ],
        'plugins_filechanged' => [
            'Changed file in plugin {$a->plugin}: {$a->file}',
            'This file is not in the official {$a->plugin} {$a->version} package from moodle.org. Trojanised '
                . 'plugins are a quiet way to keep a backdoor.',
            'Reinstall the plugin from moodle.org and find out how the file got there.',
        ],
        'plugins_link' => [
            'Plugin folder is a link: {$a->folder}',
            'It points to {$a->target}. Moodle plugins are real folders; a link can hide code or send scans '
                . 'elsewhere. Site Shield did not follow it.',
            'Replace the link with the real plugin folder, or remove it if you do not know it.',
        ],
        'plugins_noversion' => [
            'Folder in a plugin location has no version.php: {$a->folder}',
            'Real plugins always have version.php. Attackers drop webshell folders into local/, theme/ or mod/.',
            'Inspect and remove it if you do not know it.',
        ],
        'plugins_recent' => [
            '{$a->count} plugin(s) installed in the last {$a->days} days',
            'Check that you installed each of these.',
            'Uninstall anything unknown and treat it as a compromise.',
        ],
        'plugins_review' => [
            'Review plugin: {$a->folder}',
            '{$a->why}',
            'If you did not install it, treat the site as compromised.',
        ],
        'plugins_suspicious' => [
            'Suspicious code in plugin {$a->plugin}: {$a->file}',
            '',
            'Compare with the plugin\'s official release.',
        ],
        'plugins_typeoutside' => [
            'Plugin type "{$a->type}" points outside the site or through a link',
            'Moodle\'s plugin lists (lib/components.json or a plugin\'s db/subplugins.json) give "{$a->folder}" '
                . 'as its folder. Real plugin types are plain folders inside Moodle. Site Shield did not follow it.',
            'Compare those files with a clean copy of Moodle and the plugin. Changing them is a way to hide code '
                . 'from scans.',
        ],
        'plugins_unlisted' => [
            '{$a->count} add-on plugin(s) are not in the Moodle plugins directory',
            'They could be your own or a vendor\'s, but backdoor plugins are never listed. These were checked '
                . 'with signatures only.',
            'Confirm where each came from.',
        ],
        'plugins_unpublished' => [
            '{$a->plugin} {$a->version} is not a version published on moodle.org',
            'It may be a development copy or modified. It was scanned with signatures instead.',
            'Install the official release from moodle.org/plugins.',
        ],
        'plugins_wrongname' => [
            'Plugin folder name does not match its component: {$a->folder}',
            'version.php says "{$a->declared}" but the folder means "{$a->expected}". Copies of other plugins '
                . 'are used to disguise backdoors.',
            'Inspect it.',
        ],
        'server_diskfull' => [
            'moodledata disk is almost full ({$a->percent}% free)',
            'A full disk stops uploads, sessions and logging, and hides what an attacker does next.',
            'Free space or grow the disk now.',
        ],
        'server_disklow' => [
            'moodledata disk is getting full ({$a->percent}% free)',
            '',
            'Plan more space.',
        ],
        'server_openservices' => [
            'Database or cache services listen on every network interface',
            'If the firewall ever slips, these are reachable from the internet. Redis and Memcached have no '
                . 'password by default.',
            'Bind them to 127.0.0.1 or a private network, and require a password for Redis.',
        ],
        'server_osold' => [
            'The operating system is out of standard support: {$a->system}',
            'Unsupported systems stop getting security fixes for the kernel, OpenSSL, SSH and PHP.',
            'Upgrade to a supported release, or confirm you have paid extended security maintenance.',
        ],
        'sessions_framing' => [
            'The site can be embedded in other websites',
            'Framing allows clickjacking of admin pages.',
            'Turn off "Allow frame embedding" unless an LMS integration needs it.',
        ],
        'sessions_insecurecookie' => [
            'Session cookies can be sent without HTTPS',
            'A session cookie sent over plain HTTP can be stolen and replayed: no password or 2FA needed.',
            'Turn on "Secure cookies only" (cookiesecure).',
        ],
        'sessions_scriptcookie' => [
            'Session cookies can be read by JavaScript',
            'Any cross-site scripting bug then becomes a full session takeover.',
            'Turn on "Only HTTP cookies" (cookiehttponly).',
        ],
        'settings_customtasks' => [
            '{$a->count} scheduled task(s) changed from their defaults',
            '',
            'Check that each change was made on purpose.',
        ],
        'settings_dbdone' => [
            'Database checks completed ({$a->count} site admins)',
            '',
            '',
        ],
        'settings_debug' => [
            'Developer debug messages are shown to visitors',
            'Error output reveals paths and SQL to attackers.',
            'Site admin > Development > Debugging: set to "None" or turn off "Display debug messages".',
        ],
        'settings_lockout' => [
            'Account lockout is off',
            'Credential-stuffing botnets hit Moodle login pages worldwide in 2025.',
            'Set Site admin > Security > Site security settings > Account lockout threshold (e.g. 10).',
        ],
        'settings_noantivirus' => [
            'No antivirus scans uploaded files',
            'ClamAV can stop known webshells and malware in uploads.',
            'Install ClamAV and enable the ClamAV antivirus plugin.',
        ],
        'settings_programpath' => [
            'Program path setting looks tampered: {$a->setting}',
            '{$a->setting} = "{$a->value}". Moodle runs this as a command, so shell symbols or a path in a '
                . 'temp/data folder means an attacker can run code (this is how CVE-2026-26046 is abused).',
            'Reset it to the real program path, set $CFG->preventexecpath = true, and investigate admin activity.',
        ],
        'settings_restore' => [
            '{$a->count} user(s) can restore course backups',
            'Roles allowed: {$a->roles}. CVE-2026-26045: a crafted .mbz backup restored by such a user can run '
                . 'code on the server. One phished teacher account is enough.',
            'Install Moodle\'s fix as soon as it is out. Until then, consider removing moodle/restore:uploadfile '
                . 'and moodle/restore:restorecourse from the teacher role and letting managers restore.',
        ],
        'settings_tex' => [
            'TeX notation filter is enabled',
            'CVE-2026-26046: TeX filter settings reach ImageMagick on the command line, giving admin-to-server '
                . 'code execution.',
            'Turn the filter off if you do not use it, or use MathJax instead. Set $CFG->preventexecpath = true.',
        ],
        'settings_teximagemagick' => [
            'TeX notation filter is enabled with ImageMagick',
            'CVE-2026-26046: TeX filter settings reach ImageMagick on the command line, giving admin-to-server '
                . 'code execution.',
            'Turn the filter off if you do not use it, or use MathJax instead. Set $CFG->preventexecpath = true.',
        ],
        'settings_webcron' => [
            'Cron can be started from the web',
            '',
            'Enable "Cron execution via command line only".',
        ],
        'siteshield_alertfailed' => [
            'Root could not send its alert',
            'Serious findings were not delivered ({$a->errors}). They will be sent again on the next run.',
            'Check the mail system on this server (sendmail or postfix) and the webhook address given to '
                . '"site-shield enroll".',
        ],
        'siteshield_dbnotenrolled' => [
            'Root has not recorded this site\'s database',
            'This site was enrolled before Site Shield 1.0.4, which also records the database root may read. '
                . 'Until then the database checks (new administrators, risky settings) are not run.',
            'Run enroll again: site-shield enroll --moodle={$a->root} --dataroot={$a->dataroot} '
                . '--webuser={$a->webuser}',
        ],
        'siteshield_incomplete' => [
            'Parts of the scan could not be completed',
            '{$a->count} file(s), folder(s) or check(s) could not be checked completely, so the result does not '
                . 'cover them. Attackers can pad or lock files to keep them out of a scan.',
            'Look at each item below. A very large or unreadable PHP file in Moodle\'s code or moodledata is '
                . 'suspicious in itself. If many files or folders are listed, check that the reader account can read '
                . 'the site: the lock-permissions script in the hardening kit makes code, config.php and moodledata '
                . 'readable by the web server\'s group.',
        ],
        'siteshield_notenrolled' => [
            'Root is reading this site\'s paths from config.php',
            'config.php can often be changed by the web server, so it must not decide where root looks or '
                . 'writes. Until the site is enrolled, root does not publish reports for the dashboard.',
            'Run once as root: site-shield enroll --moodle={$a->root} --email=you@example.com',
        ],
        'siteshield_pingfailed' => [
            'Root could not ping the outside monitor',
            'The ping to the monitor failed. If it keeps failing, the monitor will report this server as down.',
            'Check the ping address saved by "site-shield enroll" and this server\'s outgoing https.',
        ],
        'siteshield_pingrefused' => [
            'Root could not ping the outside monitor',
            'The ping to the monitor failed (HTTP {$a->code}). If it keeps failing, the monitor will report this '
                . 'server as down.',
            'Check the ping address saved by "site-shield enroll" and this server\'s outgoing https.',
        ],
        'siteshield_pingsetup' => [
            'Root could not ping the outside monitor',
            'The ping address must be https and the PHP curl extension must be installed for the command line.',
            'Give an https address with --ping when you enroll.',
        ],
        'siteshield_readerfailed' => [
            'The scan of this site did not finish',
            'The reader account {$a->reader} reads the site\'s code, moodledata and database. Its run failed: '
                . '{$a->error}. Nothing it would have checked is covered by this report.',
            'Run the same command by hand to see the error. A site this large may need a higher --max-time.',
        ],
        'siteshield_rootreads' => [
            'Root reads this site\'s files itself',
            'Site Shield normally reads the site\'s code, moodledata and database as a separate, unprivileged '
                . 'reader account, so that nothing an attacker plants in the site is ever opened by root. Here root '
                . 'does it itself, because {$a->why}.',
            'Run enroll again (it creates the reader account): site-shield enroll --moodle={$a->root} '
                . '--dataroot={$a->dataroot} --webuser={$a->webuser}',
        ],
        'watch_attackfile' => [
            'Known attack file present: {$a->file}',
            '{$a->why}',
            'Isolate the server.',
        ],
        'watch_badbaseline' => [
            'The baseline file cannot be read',
            '{$a->file} is damaged or was replaced.',
            'Find out who changed it, run "site-shield check", then record a new baseline.',
        ],
        'watch_cachecode' => [
            'Moodle cache file contains webshell code: {$a->file}',
            'Moodle writes this file itself, but it now holds patterns used by backdoors.',
            'Purge all caches, then find out how the code got there.',
        ],
        'watch_changed' => [
            '{$a->count} file(s) changed in {$a->place}',
            'Nobody should change code outside an upgrade.',
            'Review the changes.',
        ],
        'watch_changedupgraded' => [
            '{$a->count} file(s) changed in {$a->place}',
            'Moodle was upgraded since the baseline; run "baseline" again once checked.',
            'Review the changes.',
        ],
        'watch_churn' => [
            '{$a->count} code files changed or deleted since the baseline',
            'This many changes outside an upgrade is what ransomware, a wiper or a hijacked deployment looks '
                . 'like.',
            'Check the server now. Restore from a clean backup if you did not make these changes.',
        ],
        'watch_config' => [
            'config.php changed',
            '',
            'Review config.php.',
        ],
        'watch_cronchanged' => [
            'Changed: {$a->file}',
            'Scheduled tasks and the web user\'s start-up files are where backdoors re-install themselves.',
            'Review the file.',
        ],
        'watch_cronnew' => [
            'New: {$a->file}',
            'Scheduled tasks and the web user\'s start-up files are where backdoors re-install themselves.',
            'Review the file.',
        ],
        'watch_deleted' => [
            '{$a->count} code file(s) deleted since the baseline',
            '',
            'Confirm the deletions were intended.',
        ],
        'watch_newadmins' => [
            'New site administrator(s): {$a->names}',
            '',
            'Confirm or remove immediately.',
        ],
        'watch_newfile' => [
            'New file in {$a->place}: {$a->file}',
            '',
            'Check who added it.',
        ],
        'watch_newfiles' => [
            '{$a->count} new files in {$a->place}',
            'Usually a plugin install or deployment. Backdoors also arrive as new files.',
            'Confirm you added them, then record a new baseline.',
        ],
        'watch_newplugins' => [
            'New plugin folder(s): {$a->names}',
            '',
            'Confirm you installed them.',
        ],
        'watch_newshellfile' => [
            'New file in {$a->place}: {$a->file}',
            'It contains webshell patterns.',
            'Check who added it.',
        ],
        'watch_nobaseline' => [
            'No baseline yet',
            'Run "site-shield check" until it is clean, then "site-shield baseline".',
            '',
        ],
        'watch_nochanges' => [
            'No changes since the baseline of {$a->date}',
            '',
            '',
        ],
        'watch_systemchanged' => [
            'Server configuration changed: {$a->file}',
            'SSH, web server, PHP and service settings are changed by attackers to keep access.',
            'Confirm the change was yours.',
        ],
        'watch_systemnew' => [
            'New server configuration file: {$a->file}',
            'SSH, web server, PHP and service settings are changed by attackers to keep access.',
            'Confirm the change was yours.',
        ],
        'webserver_cliscripts' => [
            'Command-line scripts are reachable from the web',
            'Moodle refuses to run them, but nothing in admin/cli should be served.',
            'Block the path in the web server (see the generated config).',
        ],
        'webserver_configoutput' => [
            'config.php returns content',
            'It should return an empty page. Output here can mean a PHP error leaking paths or an injected '
                . 'backdoor.',
            'Block the path in the web server (see the generated config).',
        ],
        'webserver_developerfiles' => [
            'Developer files are public (composer.json)',
            'These reveal your exact versions.',
            'Block the path in the web server (see the generated config).',
        ],
        'webserver_done' => [
            'Outside checks completed against {$a->url}',
            '',
            '',
        ],
        'webserver_environment' => [
            'admin/environment.xml is public',
            'Reveals your Moodle version range.',
            'Block the path in the web server (see the generated config).',
        ],
        'webserver_gitpublic' => [
            'The .git folder can be downloaded',
            'Attackers can download your whole code history and any secrets committed to it.',
            'Block the path in the web server (see the generated config).',
        ],
        'webserver_moodledata' => [
            'moodledata files can be downloaded from the web',
            'Every uploaded file and the session data are exposed.',
            'Move moodledata outside the web root now.',
        ],
        'webserver_nohsts' => [
            'No HSTS header',
            '',
            'Add Strict-Transport-Security: max-age=31536000 (see the generated web server config).',
        ],
        'webserver_nohttps' => [
            'Site is checked over plain HTTP',
            'Passwords and session cookies can be captured.',
            'Serve Moodle over HTTPS only.',
        ],
        'webserver_vendorfiles' => [
            'vendor/ files are public',
            '',
            'Block the path in the web server (see the generated config).',
        ],
        'webserver_versionfiles' => [
            'Version-revealing text files are public (lib/upgrade.txt)',
            '',
            'Block the path in the web server (see the generated config).',
        ],
        'webserver_versions' => [
            'Server and PHP versions are advertised',
            'Mass scanners use these headers to pick targets for bugs like PHP2Shell.',
            'Set expose_php = Off, ServerTokens Prod (Apache) or server_tokens off (nginx).',
        ],
        'webserver_webshell' => [
            'A known webshell answers on your site',
            'local/moodle_webshell/webshell.php responded with 200.',
            'Block the path in the web server (see the generated config).',
        ],
    ];
}

/**
 * Shorter texts used inside findings, as evidence and as notes.
 *
 * @return string[] code => text
 */
function ms_phrases(): array {
    static $phrases = null;
    return $phrases ??= [
        'admin' => '{$a->user} (auth={$a->auth}, last login {$a->date} from {$a->ip})',
        'admin_created' => '{$a->user} created {$a->date}',
        'admin_nologin' => '{$a->user} (auth={$a->auth}, last login never)',
        'alert_badaddress' => 'the address is not valid',
        'alert_email' => 'email: {$a->error}',
        'alert_httpcode' => 'the webhook answered HTTP {$a->code}',
        'alert_mailrefused' => 'the mail system refused the message',
        'alert_noanswer' => 'no answer',
        'alert_nocurl' => 'the PHP curl extension is not installed for the command line',
        'alert_nomail' => 'PHP mail() is not available',
        'alert_nothttps' => 'the webhook is not an https address',
        'alert_notsaved' => 'could not save the alert record {$a->file}',
        'alert_unreachable' => 'the webhook could not be reached ({$a->error})',
        'alert_webhook' => 'webhook: {$a->error}',
        'dynamic_altsyntax' => 'if: ... endif; style blocks',
        'dynamic_include' => 'it loads another file',
        'dynamic_keys' => '$CFG keys chosen at run time ($CFG->$name or $CFG->{...})',
        'dynamic_replaced' => '$CFG is replaced as a whole',
        'dynamic_variables' => 'variable variables ($$name)',
        'evidence_onserver' => 'Server-wide details are kept on the server. Run "site-shield check" as root, or read '
            . 'root\'s alert e-mail.',
        'gap_config' => 'config.php could not be read ({$a->path})',
        'gap_dbnotenrolled' => 'Database checks: the database endpoint is not enrolled',
        'gap_dbquery' => 'Database query failed ({$a->error})',
        'gap_file' => 'File could not be read: {$a->path}',
        'gap_filesize' => 'File too large to scan completely ({$a->size} MB): {$a->path}',
        'gap_folder' => 'Folder could not be opened: {$a->path}',
        'gap_reader' => 'Site scan as {$a->reader}: {$a->error}',
        'hit' => '{$a->what} — {$a->where}',
        'hit_dicache' => 'Compiled container cache does not look like Moodle\'s own (possible planted code)',
        'hit_elf' => 'Program (ELF binary) inside the Moodle code',
        'hit_hookcache' => 'Hook cache file should be JSON but contains something else (possible planted code)',
        'hit_htaccess' => '.htaccess in moodledata was changed from Moodle\'s "deny from all"',
        'hit_langcode' => 'Language pack file contains code ({$a->code}); language files should only hold strings',
        'hit_line' => 'line {$a->line}: {$a->code}',
        'hit_mustache' => 'Compiled template cache file does not look like a Moodle template (possible planted code)',
        'hit_phpindata' => 'Executable file type stored in moodledata',
        'hit_scanerror' => 'Could not be scanned completely ({$a->error} for check {$a->check})',
        'ioc_collect' => 'PHP2Shell credential collection script',
        'ioc_duitku' => 'Found on a hacked site together with rogue plugins. It may be a real payment gateway, so '
            . 'confirm you installed it on purpose.',
        'ioc_hiddensshd' => 'Hidden sshd directory used for PHP2Shell persistence',
        'ioc_implant' => 'PHP2Shell follow-on implant (Check Point chain)',
        'ioc_implantsocket' => 'PHP2Shell follow-on implant socket',
        'ioc_moodlewebshell' => 'Public "Moodle webshell" plugin used by attackers; Imperva saw mass scanning for '
            . 'local/moodle_webshell/webshell.php',
        'ioc_oddfolder' => 'Non-standard directory found on a hacked Moodle 5.0 site',
        'ioc_rceblock' => 'Public proof-of-concept RCE block plugin name',
        'ioc_roguemodule' => 'Rogue activity module found on a hacked Moodle 5.0 site that redirected to gambling pages',
        'ioc_roguetheme' => 'Rogue theme found on a hacked Moodle 5.0 site that redirected to gambling pages',
        'ioc_tooldrop' => 'PHP2Shell post-exploitation tool drop',
        'ioc_webrootdrop' => 'PHP2Shell dropped file in web root',
        'ioc_webshellname' => 'Generic webshell plugin name',
        'log_ipcount' => '{$a->ip} ({$a->count} requests)',
        'log_iptime' => '{$a->ip} at {$a->time}',
        'note_code_badreference' => '--reference {$a->path} does not look like a Moodle code folder; ignored.',
        'note_code_noreference' => 'Could not download a clean copy of Moodle {$a->tag} (no internet access?). Core '
            . 'files were checked with signatures only. Pass --reference=/path/to/clean/moodle for a full comparison.',
        'note_code_ownlist' => 'Which plugins are part of Moodle was taken from the site\'s own lib/plugins.json, '
            . 'because no clean copy of Moodle was available.',
        'note_code_vendor' => '{$a->count} files in vendor/ (composer libraries) are not in the GitHub release, so they '
            . 'were checked with signatures instead.',
        'note_config_nodataroot' => 'Could not read $CFG->dataroot from config.php.',
        'note_data_unreadable' => 'moodledata ({$a->path}) was not readable; it was not scanned.',
        'note_db_badprefix' => 'Database checks skipped: the table prefix in config.php is not a plain name.',
        'note_db_noconnection' => 'Database checks skipped: could not connect ({$a->error}).',
        'note_db_nomysql' => 'Database checks skipped: the pdo_mysql PHP extension is not installed for the CLI.',
        'note_db_nopgsql' => 'Database checks skipped: the pdo_pgsql PHP extension is not installed for the CLI.',
        'note_db_nosettings' => 'Database checks skipped: could not read literal database settings from config.php.',
        'note_db_unsupported' => 'Database checks skipped: database type "{$a->type}" is not supported by Site Shield '
            . 'yet (MySQL, MariaDB and PostgreSQL are).',
        'note_host_nomoodle' => 'No Moodle installation found. Only server checks were run. Pass '
            . '--moodle=/path/to/moodle.',
        'note_host_nomoodleat' => 'No Moodle installation found at {$a->path}. Only server checks were run. Pass '
            . '--moodle=/path/to/moodle.',
        'note_host_notroot' => 'Not running as root: crontabs, other users\' files and some process details could not '
            . 'be checked. Run with sudo for a full scan.',
        'note_logs_notfound' => 'No readable web server logs found. Pass --logs=/path/to/access.log,/path/to/error.log '
            . 'to hunt in them.',
        'note_logs_read' => 'Log hunt read {$a->files} log file(s), {$a->lines} access-log lines.',
        'note_moodle_infobuiltin' => 'Could not reach download.moodle.org; Moodle versions were compared with Site '
            . 'Shield\'s built-in list ({$a->date}).',
        'note_moodle_infolive' => 'Moodle update information came live from download.moodle.org.',
        'note_php_noini' => 'No system php.ini directories found; PHP settings for the web were not checked. Check '
            . 'session.upload_progress.enabled in /admin/phpinfo.php.',
        'note_plugins_compared' => '{$a->count} add-on plugin(s) were compared file-by-file with their official '
            . 'moodle.org packages.',
        'note_plugins_nodirectory' => 'Could not reach the Moodle plugins directory; add-on plugins were checked with '
            . 'signatures only.',
        'note_web_unreachable' => 'Could not reach {$a->url} for the outside checks.',
        'place_code' => 'Moodle code',
        'place_data' => 'moodledata',
        'plugin_installed' => '{$a->plugin} {$a->version} installed {$a->date}',
        'process' => 'PID {$a->pid} ({$a->why}): {$a->command}',
        'process_data' => 'runs a program stored in moodledata',
        'process_deleted' => 'its program file was deleted after starting',
        'process_runs' => 'runs {$a->program}',
        'process_temp' => 'runs from a temp folder ({$a->program})',
        'reader_nochannel' => 'could not open a channel to the reader process',
        'reader_none' => 'no reader account was enrolled',
        'reader_nostart' => 'could not start the reader process',
        'reader_noswitch' => 'could not switch to the reader account {$a->reader}',
        'reader_stopped' => 'it stopped without a result (exit status {$a->status})',
        'reader_timeout' => 'it did not finish within {$a->minutes} minutes (raise --max-time)',
        'reader_toomuch' => 'it sent back more than 256 MB',
        'reader_unsupported' => 'PHP\'s pcntl and posix extensions are not available to the command line',
        'reader_unusable' => 'the reader account "{$a->reader}" is missing, or is root or the web server user',
        'service' => '{$a->name} on port {$a->port}',
        'shell_base64' => 'decodes base64: "{$a->code}"',
        'shell_devtcp' => 'opens a reverse shell (/dev/tcp): "{$a->code}"',
        'shell_eval' => 'evaluates generated shell code: "{$a->code}"',
        'shell_globalsocket' => 'Global Socket backdoor: "{$a->code}"',
        'shell_miner' => 'cryptominer: "{$a->code}"',
        'shell_netcat' => 'netcat with -e (reverse shell): "{$a->code}"',
        'shell_perl' => 'perl reverse shell: "{$a->code}"',
        'shell_pipe' => 'pipes a download into a shell: "{$a->code}"',
        'shell_python' => 'python reverse shell: "{$a->code}"',
        'shell_temp' => 'runs something from a temp folder: "{$a->code}"',
        'sig_backtick_input' => 'Runs a shell command (backticks) built from the web request',
        'sig_bot_cloak' => 'Shows different content to search engines (SEO cloaking)',
        'sig_call_input' => 'Calls a function whose name comes from the web request',
        'sig_create_function' => 'create_function with encoded or request-supplied code',
        'sig_eval_decode' => 'Runs hidden (encoded) code: the classic webshell loader',
        'sig_exec_input' => 'Runs a command or code taken straight from the web request',
        'sig_gambling_seo' => 'Gambling SEO spam text (seen on hacked Moodle sites)',
        'sig_gs_backdoor' => 'Global Socket backdoor (used to keep access to hacked Moodle servers)',
        'sig_hide_errors' => 'Silences errors and removes the time limit (common in webshells)',
        'sig_include_input' => 'Includes a file chosen by the web request',
        'sig_long_b64' => 'Very long base64 string inside PHP code',
        'sig_obf_chars' => 'Heavily character-encoded code (obfuscation)',
        'sig_preg_e' => 'preg_replace with the /e flag executes code',
        'sig_remote_include' => 'Includes code from a remote URL or stream',
        'sig_shell_names' => 'Text from a well-known webshell',
        'sig_upload_raw' => 'Saves an uploaded file to a path the requester controls',
        'sig_write_input' => 'Writes data from the web request into a file',
        'token' => 'token {$a->id} for {$a->user}, created {$a->created}, IP limit: {$a->iplimit}, expires: '
            . '{$a->expires}',
        'token_neverexpires' => 'never',
        'token_noiplimit' => 'none',
        'uncertain_expression' => 'set from an expression, not a plain value',
        'uncertain_key' => '{$a->setting}: {$a->why}',
        'uncertain_nested' => 'set inside an if block, loop or function',
        'uncertain_repeated' => 'set {$a->count} times',
    ];
}

/**
 * A phrase with its values, kept apart so it can be shown in any language.
 *
 * @param string $code key in ms_phrases()
 * @param array $params values for its placeholders: plain values, phrases or lists
 * @return array
 */
function ms_t(string $code, array $params = []): array {
    return ['t' => $code, 'a' => $params];
}

/**
 * Several values or phrases shown one after another.
 *
 * @param string $separator
 * @param array $items
 * @return array
 */
function ms_list(string $separator, array $items): array {
    return ['sep' => $separator, 'list' => array_values($items)];
}

/**
 * Put values into the placeholders of an English text.
 *
 * @param string $text
 * @param array $params
 * @return string
 */
function ms_fill(string $text, array $params): string {
    $map = [];
    foreach ($params as $k => $v) {
        $map['{$a->' . $k . '}'] = ms_render($v);
    }
    return $map ? strtr($text, $map) : $text;
}

/**
 * A plain value, phrase or list as English text.
 *
 * @param mixed $v
 * @return string
 */
function ms_render($v): string {
    if (!is_array($v)) {
        return (string) $v;
    }
    if (isset($v['list'])) {
        return implode($v['sep'], array_map('tool_siteshield\\engine\\ms_render', $v['list']));
    }
    return ms_fill(ms_phrases()[$v['t']], $v['a']);
}

/**
 * Remove secrets from every text in a value, phrase or list.
 *
 * @param array $values
 * @return array
 */
function ms_redact_all(array $values): array {
    array_walk_recursive($values, function (&$v) {
        if (is_string($v)) {
            $v = ms_redact($v);
        }
    });
    return $values;
}

/**
 * A value, phrase or list that came from another process, reduced to known phrases and bounded plain text.
 *
 * @param mixed $v
 * @param int $max longest plain text kept
 * @param int $depth
 * @return array|string
 */
function ms_clean_text($v, int $max = 4000, int $depth = 0) {
    if (!is_array($v)) {
        return is_scalar($v) ? substr((string) $v, 0, $max) : '';
    }
    if ($depth > 6) {
        return '';
    }
    $isphrase = is_string($v['t'] ?? null) && isset(ms_phrases()[$v['t']]);
    $items = $isphrase ? ($v['a'] ?? []) : ($v['list'] ?? null);
    if (!is_array($items)) {
        return '';
    }
    $out = [];
    foreach (array_slice($items, 0, 500, true) as $k => $item) {
        $out[is_int($k) ? $k : substr($k, 0, 50)] = ms_clean_text($item, $max, $depth + 1);
    }
    return $isphrase ? ms_t($v['t'], $out) : ms_list(is_string($v['sep'] ?? null) ? substr($v['sep'], 0, 5) : ', ', $out);
}

// Findings.

/**
 * Findings from one run, with the counts, score and verdict built from them.
 *
 * @package    tool_siteshield
 */
final class MS_Report {
    /** @var array<int,array> */
    public $findings = [];
    /** @var array Facts about the run: site, versions, times, accounts. */
    public $meta = [];
    /** @var string[] Notes for the report footer. */
    public $notes = [];
    /** @var array[] The same notes as phrases, so the dashboard can show them in the reader's language. */
    public $notetexts = [];
    /** @var array Files, folders and checks that could not be checked completely. */
    public $gaps = [];
    /** @var bool Whether finish() has added the incomplete-scan finding. */
    private $finished = false;

    /**
     * Take the gaps recorded while scanning, and add one finding that lists them.
     *
     * A scan that could not read everything must never look the same as a clean one.
     *
     * @return void
     */
    public function finish(): void {
        if ($this->finished) {
            return;
        }
        $this->finished = true;
        $gaps = [];
        foreach (array_merge($this->gaps, ms_gap(null, true)) as $gap) {
            $gaps[ms_render($gap)] = $gap;
        }
        $this->gaps = array_values($gaps);
        if (!$this->gaps) {
            return;
        }
        $n = count($this->gaps);
        $this->add('medium', 'siteshield_incomplete', ['count' => $n], array_slice($this->gaps, 0, 25));
    }

    /**
     * Severity order, most severe first.
     */
    const ORDER = ['critical' => 0, 'high' => 1, 'medium' => 2, 'low' => 3, 'info' => 4, 'pass' => 5];

    /**
     * Add a finding.
     *
     * The code names the finding's texts in ms_finding_texts(). The report carries the English texts (for the
     * command line, e-mails and webhooks) and also the code and values, from which the Moodle plugin builds the
     * finding with language strings.
     *
     * @param string $severity
     * @param string $code identifier of the finding; the part before the first "_" is its area
     * @param array $params values for the placeholders in the texts: plain values or phrases (see ms_t())
     * @param array $evidence plain values or phrases
     */
    public function add(string $severity, string $code, array $params = [], array $evidence = []): void {
        // Reports leave the server (dashboard, e-mail, webhook): never let a secret ride along.
        $params = ms_redact_all($params);
        [$title, $detail, $fix] = array_map(function ($text) use ($params) {
            return ms_fill($text, $params);
        }, ms_finding_texts()[$code]);
        $area = ms_areas()[strtok($code, '_')];
        $detail = ms_redact($detail);
        $evidencetexts = [];
        foreach ($evidence as $k => $item) {
            if (is_array($item)) {
                $evidencetexts[$k] = ms_redact_all($item);
            }
            $evidence[$k] = ms_redact(ms_render($item));
        }
        // A stable id: the same problem keeps its id when only a count in the title changes, and gets a.
        // New one when the evidence changes, so alerts neither repeat nor go quiet on new evidence.
        $ev = $evidence;
        sort($ev);
        $id = substr(sha1($severity . '|' . $area . '|' . preg_replace('/\d+/', '#', $title) . '|' . json_encode($ev)), 0, 16);
        $this->findings[] = compact(
            'id',
            'severity',
            'code',
            'params',
            'area',
            'title',
            'detail',
            'fix',
            'evidence',
            'evidencetexts'
        );
        if (!MS_CLI::$quiet && MS_CLI::$format === 'text' && $severity !== 'pass') {
            fwrite(STDERR, '  ' . MS_CLI::badge($severity) . ' ' . $title . "\n");
        }
    }
    /**
     * Remember an account a finding names, so the plugin can export or erase it on request (privacy).
     *
     * @param int $id user id
     * @param string $username
     * @param string $ip last IP address shown, if any
     * @return void
     */
    public function user(int $id, string $username, string $ip = ''): void {
        $this->meta['userrefs'][$id] = ['id' => $id, 'username' => $username, 'ip' => $ip];
    }
    /**
     * Record a check that passed.
     *
     * @param string $code
     * @param array $params
     */
    public function pass(string $code, array $params = []): void {
        $this->add('pass', $code, $params);
    }
    /**
     * Record a note for the report footer.
     *
     * @param string $code the note's phrase, without its "note_" prefix
     * @param array $params
     */
    public function note(string $code, array $params = []): void {
        $text = ms_redact_all(ms_t('note_' . $code, $params));
        $this->notetexts[] = $text;
        $this->notes[] = ms_render($text);
    }
    /**
     * Number of findings per severity.
     *
     * @return array
     */
    public function counts(): array {
        $c = array_fill_keys(array_keys(self::ORDER), 0);
        foreach ($this->findings as $f) {
            $c[$f['severity']]++;
        }
        return $c;
    }
    /**
     * Findings ordered from the most to the least severe.
     *
     * @return array
     */
    public function sorted(): array {
        $f = $this->findings;
        usort($f, function ($a, $b) {
            return self::ORDER[$a['severity']] <=> self::ORDER[$b['severity']];
        });
        return $f;
    }
    /**
     * 0-100 score; anything critical caps the score.
     *
     * @return int
     */
    public function score(): int {
        $c = $this->counts();
        $s = 100 - $c['critical'] * 30 - $c['high'] * 10 - $c['medium'] * 4 - $c['low'] * 1;
        if ($c['critical'] > 0) {
            $s = min($s, 25);
        }
        return max(0, min(100, $s));
    }
    /**
     * One-word verdict for the whole run.
     *
     * @return string
     */
    public function verdict(): string {
        $c = $this->counts();
        if ($c['critical'] > 0) {
            return 'Action needed now';
        }
        if ($c['high'] > 0) {
            return 'Exposed';
        }
        if ($this->gaps || ms_gap(null)) {
            return 'Scan incomplete';
        }
        if ($c['medium'] > 0) {
            return 'Needs hardening';
        }
        return 'Well protected';
    }
}

// CLI and output.

/**
 * Terminal output helpers.
 *
 * @package    tool_siteshield
 */
final class MS_CLI {
    /** @var string Output format: text, json or html. */
    public static $format = 'text';
    /** @var bool Whether to print progress lines. */
    public static $quiet = false;
    /** @var bool Whether to use terminal colours. */
    public static $color = true;

    /**
     * A coloured severity label.
     *
     * @param string $sev
     * @return string
     */
    public static function badge(string $sev): string {
        $map = [
            'critical' => ["\033[1;97;41m", 'CRITICAL'],
            'high' => ["\033[1;31m", 'HIGH    '],
            'medium' => ["\033[1;33m", 'MEDIUM  '],
            'low' => ["\033[36m", 'LOW     '],
            'info' => ["\033[90m", 'INFO    '],
            'pass' => ["\033[32m", 'OK      '],
        ];
        [$c, $t] = $map[$sev];
        return self::$color ? $c . $t . "\033[0m" : $t;
    }
    /**
     * Print a section heading.
     *
     * @param string $title
     */
    public static function section(string $title): void {
        if (!self::$quiet && self::$format === 'text') {
            fwrite(STDERR, "\n" . (self::$color ? "\033[1m" : '') . '▸ ' . $title . (self::$color ? "\033[0m" : '') . "\n");
        }
    }
    /**
     * Print a line unless output is quiet.
     *
     * @param string $msg
     */
    public static function say(string $msg): void {
        if (!self::$quiet) {
            fwrite(STDERR, $msg . "\n");
        }
    }
}

/**
 * Parse command line arguments into a command and options.
 *
 * @param array $argv
 * @return array
 */
function ms_parse_args(array $argv): array {
    $cmd = null;
    $opts = [];
    foreach (array_slice($argv, 1) as $a) {
        if (ms_starts($a, '--')) {
            $kv = explode('=', substr($a, 2), 2);
            $opts[$kv[0]] = $kv[1] ?? true;
        } else if ($cmd === null) {
            $cmd = $a;
        }
    }
    return [$cmd ?: 'help', $opts];
}

// Reading Moodle without running it.

/**
 * A Moodle code folder, read without running any of its code.
 *
 * @package    tool_siteshield
 */
final class MS_Moodle {
    /** @var string Folder with config.php. */
    public $root;
    /** @var string Folder the web server serves (root, or root/public on 5.1 and later). */
    public $webroot;
    /** @var array Literal $CFG values from config.php. */
    public $cfg = [];
    /** @var array Values from version.php. */
    public $version = [];
    /** @var string Moodle branch, such as 4.5. */
    public $branch = '';
    /** @var string Moodle release string. */
    public $release = '';
    /** @var array Plugin type => absolute folder. */
    public $plugintypes = [];
    /** @var array Plugin type => names of the standard plugins. */
    public $standard = [];
    /** @var string Text of config.php. */
    public $configtext = '';
    /** @var array how config.php sets each $CFG key: prop => ['count' => n, 'nested' => bool, 'literal' => bool] */
    public $cfgshape = [];
    /** @var string[] code in config.php that can change $CFG in ways a tokenizer cannot follow */
    public $cfgdynamic = [];
    /** @var array|null the root-owned site file written by "enroll", when one matches this site */
    public $enrolled = null;
    /** @var array plugin type => path the site's metadata gave, refused because it is not a plain path inside the site */
    public $rejectedtypes = [];
    /** @var string[] plugin folders that are links (never followed) */
    public $linkedplugins = [];

    /**
     * Find the Moodle code folder from a given path or the current folder.
     *
     * @param string|null $given
     * @return string|null
     */
    public static function locate(?string $given): ?string {
        $cands = [];
        if ($given) {
            $cands[] = rtrim($given, '/');
        } else {
            foreach (['/var/www/moodle', '/var/www/html/moodle', '/var/www/html', '/srv/moodle', '/var/www'] as $c) {
                $cands[] = $c;
            }
            foreach (glob('/var/www/*', GLOB_ONLYDIR) ?: [] as $c) {
                $cands[] = $c;
            }
            foreach (glob('/home/*/public_html', GLOB_ONLYDIR) ?: [] as $c) {
                $cands[] = $c;
            }
        }
        foreach ($cands as $c) {
            // Accept either the root or the public/ dir of a 5.1+ install.
            if (basename($c) === 'public' && is_file(dirname($c) . '/config.php') && is_file($c . '/version.php')) {
                return dirname($c);
            }
            if (is_file($c . '/config.php') && (is_file($c . '/version.php') || is_file($c . '/public/version.php'))) {
                return $c;
            }
        }
        return null;
    }

    /** @var bool whether config.php, version.php and the plugin lists have been read */
    public $parsed = false;

    /**
     * Find a Moodle site, and read its config.php, version.php and plugin types unless told not to.
     *
     * Root makes a site without reading it ($parse false) when its reader account will read the site instead.
     *
     * @param string $root
     * @param bool $parse
     */
    public function __construct(string $root, bool $parse = true) {
        $this->root = realpath($root) ?: $root;
        $this->webroot = is_file($this->root . '/public/version.php') ? $this->root . '/public' : $this->root;
        if ($parse) {
            $this->parse();
        }
    }

    /**
     * Read config.php, version.php and the plugin types.
     *
     * @return void
     */
    public function parse(): void {
        if ($this->parsed) {
            return;
        }
        $this->parsed = true;
        // Root never follows a config.php link: it could point at a file only root may read.
        $cfgfile = $this->root . '/config.php';
        $this->configtext = ms_is_root() ? ms_read($cfgfile, 1048576) : (string) @file_get_contents(
            $cfgfile,
            false,
            null,
            0,
            1048576
        );
        if ($this->configtext === '' && file_exists($cfgfile)) {
            ms_gap(ms_t('gap_config', ['path' => $cfgfile]));
        }
        $this->cfg = self::parse_assignments($this->configtext, 'CFG');
        [$this->cfgshape, $this->cfgdynamic] = self::config_shape($this->configtext);
        $vtext = ms_read($this->webroot . '/version.php', 1048576);
        $this->version = self::parse_vars($vtext);
        $this->branch = (string) ($this->version['branch'] ?? '');
        $this->release = (string) ($this->version['release'] ?? '');
        $this->load_plugin_types();
    }

    /**
     * Short version like 4.5.17 or 4.5.17+
     *
     * @return string
     */
    public function short_release(): string {
        return preg_match('/^(\d+\.\d+(?:\.\d+)?\+?)/', $this->release, $m) ? $m[1] : $this->release;
    }

    /**
     * The moodledata folder. When root has enrolled this site, the enrolled path wins over config.php.
     *
     * @return string
     */
    public function dataroot(): string {
        if ($this->enrolled !== null) {
            return rtrim((string) $this->enrolled['dataroot'], '/');
        }
        return rtrim((string) ($this->cfg['dataroot'] ?? ''), '/');
    }

    /**
     * Keys whose value decides where root looks and writes, and which database it reads.
     */
    const SECURITY_KEYS = [
        'dataroot',
        'dirroot',
        'wwwroot',
        'dbtype',
        'dbhost',
        'dbname',
        'dbuser',
        'prefix',
        'dboptions',
        'admin',
    ];

    /**
     * How config.php assigns $CFG keys, and any code that makes a static reading unreliable.
     *
     * Moodle runs config.php for real; Site Shield only reads it. A key assigned twice, inside an if block
     * or function, or from an expression can have a different value at run time than the one read here.
     *
     * @param string $code config.php source
     * @return array [shape, dynamic]
     */
    public static function config_shape(string $code): array {
        $shape = [];
        $dynamic = [];
        if ($code === '') {
            return [$shape, $dynamic];
        }
        $t = token_get_all($code);
        $n = count($t);
        $depth = 0;
        $dead = false;
        $prev = T_OPEN_TAG; // Last significant token, to tell a statement start from the middle of an expression.
        for ($i = 0; $i < $n; $i++) {
            $tok = $t[$i];
            $id = is_array($tok) ? $tok[0] : $tok;
            if (in_array($id, [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
                continue;
            }
            $start = in_array($prev, [';', '{', '}', T_OPEN_TAG, T_CLOSE_TAG, T_INLINE_HTML], true);
            $prev = $id;
            if ($tok === '{' || in_array($id, [T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES], true)) {
                $depth++;
                continue;
            }
            if ($tok === '}') {
                $depth = max(0, $depth - 1);
                continue;
            }
            if ($tok === '$') {
                $dynamic['variable-variable'] = ms_t('dynamic_variables');
                continue;
            }
            if (!is_array($tok)) {
                continue;
            }
            if (in_array($id, [T_ENDIF, T_ENDWHILE, T_ENDFOR, T_ENDFOREACH, T_ENDSWITCH, T_ENDDECLARE], true)) {
                $dynamic['alt-syntax'] = ms_t('dynamic_altsyntax');
            }
            if ($id === T_GOTO) {
                $dynamic['goto'] = 'goto';
            }
            if (in_array($id, [T_RETURN, T_EXIT, T_HALT_COMPILER], true) && $depth === 0) {
                $dead = true; // Anything after this line never runs.
            }
            if ($id === T_EVAL) {
                $dynamic['eval'] = 'eval()';
            }
            if ($id === T_STRING && in_array(strtolower($tok[1]), ['extract', 'parse_str', 'putenv', 'ini_set'], true)) {
                $dynamic[strtolower($tok[1])] = strtolower($tok[1]) . '()';
            }
            if (in_array($id, [T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE], true)) {
                $end = self::end_of_stmt($t, $i);
                $text = '';
                for ($k = $i; $k <= $end && $k < $n; $k++) {
                    $text .= is_array($t[$k]) ? $t[$k][1] : $t[$k];
                }
                if (!preg_match('#lib/setup\.php#', $text)) {
                    $dynamic['include'] = ms_t('dynamic_include');
                }
            }
            if ($id !== T_VARIABLE || $tok[1] !== '$CFG') {
                continue;
            }
            $j = self::skip_ws($t, $i + 1);
            if (($t[$j] ?? null) === '=') {
                // Moodle's own config.php starts with $CFG = new stdClass(); anything else replaces it.
                $k = self::skip_ws($t, $j + 1);
                $k2 = self::skip_ws($t, $k + 1);
                $cls = is_array($t[$k2] ?? null) ? ltrim($t[$k2][1], '\\') : '';
                if (!(is_array($t[$k] ?? null) && $t[$k][0] === T_NEW && strtolower($cls) === 'stdclass')) {
                    $dynamic['cfg-replaced'] = ms_t('dynamic_replaced');
                }
                continue;
            }
            if (!is_array($t[$j] ?? null) || $t[$j][0] !== T_OBJECT_OPERATOR) {
                continue;
            }
            $j = self::skip_ws($t, $j + 1);
            if (!is_array($t[$j] ?? null) || $t[$j][0] !== T_STRING) {
                $dynamic['cfg-dynamic-key'] = ms_t('dynamic_keys');
                continue;
            }
            $prop = $t[$j][1];
            $j = self::skip_ws($t, $j + 1);
            $op = $t[$j] ?? null;
            $compound = is_array($op) && in_array($op[0], [T_CONCAT_EQUAL, T_COALESCE_EQUAL, T_PLUS_EQUAL], true);
            if ($op !== '=' && !$compound) {
                continue;
            }
            [$val] = self::parse_value($t, self::skip_ws($t, $j + 1));
            $sh = $shape[$prop] ?? ['count' => 0, 'nested' => false, 'literal' => true];
            $sh['count']++;
            // Only a plain statement at the top level of the file is certain to run, once, in order.
            $sh['nested'] = $sh['nested'] || $depth > 0 || !$start || $dead;
            $sh['literal'] = $sh['literal'] && $val !== self::class && !$compound;
            $shape[$prop] = $sh;
        }
        return [$shape, array_values($dynamic)];
    }

    /**
     * Security-relevant $CFG keys that config.php sets in a way a static reading cannot be sure of.
     *
     * @return array key => reason (a phrase)
     */
    public function uncertain_keys(): array {
        $out = [];
        foreach (self::SECURITY_KEYS as $k) {
            $s = $this->cfgshape[$k] ?? null;
            if ($s === null) {
                continue;
            }
            if ($s['count'] > 1) {
                $out[$k] = ms_t('uncertain_repeated', ['count' => $s['count']]);
            } else if ($s['nested']) {
                $out[$k] = ms_t('uncertain_nested');
            } else if (!$s['literal']) {
                $out[$k] = ms_t('uncertain_expression');
            }
        }
        return $out;
    }

    /**
     * Extract literal "$<var>->prop = value;" assignments using the tokenizer.
     *
     * @param string $code
     * @param string $var
     * @return array
     */
    public static function parse_assignments(string $code, string $var): array {
        $out = [];
        if ($code === '') {
            return $out;
        }
        $t = token_get_all($code);
        $n = count($t);
        for ($i = 0; $i < $n; $i++) {
            if (!is_array($t[$i]) || $t[$i][0] !== T_VARIABLE || $t[$i][1] !== '$' . $var) {
                continue;
            }
            $j = self::skip_ws($t, $i + 1);
            if (!is_array($t[$j]) || $t[$j][0] !== T_OBJECT_OPERATOR) {
                continue;
            }
            $j = self::skip_ws($t, $j + 1);
            if (!is_array($t[$j]) || $t[$j][0] !== T_STRING) {
                continue;
            }
            $prop = $t[$j][1];
            $j = self::skip_ws($t, $j + 1);
            if ($t[$j] !== '=') {
                continue;
            }
            [$val, $end] = self::parse_value($t, self::skip_ws($t, $j + 1));
            if ($val !== self::class) {
                $out[$prop] = $val;
            } else if (!array_key_exists($prop, $out)) {
                $out[$prop] = null; // Set, but not to a plain literal.
            }
            $i = $end;
        }
        return $out;
    }

    /**
     * Extract "$name = literal;" top-level variables (version.php).
     *
     * @param string $code
     * @return array
     */
    public static function parse_vars(string $code): array {
        $out = [];
        $t = token_get_all($code);
        $n = count($t);
        for ($i = 0; $i < $n; $i++) {
            if (!is_array($t[$i]) || $t[$i][0] !== T_VARIABLE) {
                continue;
            }
            $j = self::skip_ws($t, $i + 1);
            if (($t[$j] ?? null) !== '=') {
                continue;
            }
            [$val, $end] = self::parse_value($t, self::skip_ws($t, $j + 1));
            if ($val !== self::class) {
                $out[substr($t[$i][1], 1)] = $val;
            }
            $i = $end;
        }
        return $out;
    }

    /**
     * Index of the next token that is not whitespace or a comment.
     *
     * @param array $t
     * @param int $i
     * @return int
     */
    private static function skip_ws(array $t, int $i): int {
        $n = count($t);
        while ($i < $n && is_array($t[$i]) && in_array($t[$i][0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
            $i++;
        }
        return $i;
    }

    /**
     * Returns [value, lastIndex]; value === self::class when not a literal.
     *
     * @param array $t
     * @param int $i
     * @return array
     */
    private static function parse_value(array $t, int $i): array {
        $n = count($t);
        if ($i >= $n) {
            return [self::class, $i];
        }
        $tok = $t[$i];
        $neg = false;
        if ($tok === '-') {
            $neg = true;
            $i = self::skip_ws($t, $i + 1);
            $tok = $t[$i];
        }
        if (is_array($tok)) {
            switch ($tok[0]) {
                case T_CONSTANT_ENCAPSED_STRING:
                    $s = $tok[1];
                    $q = $s[0];
                    $s = substr($s, 1, -1);
                    $s = $q === "'" ? str_replace(["\\'", '\\\\'], ["'", '\\'], $s) : stripcslashes($s);
                    return [$s, self::end_of_stmt($t, $i)];
                case T_LNUMBER:
                    $v = intval($tok[1], 0);
                    if (preg_match('/^0[0-7]+$/', $tok[1])) {
                        $v = octdec($tok[1]);
                    }
                    return [$neg ? -$v : $v, self::end_of_stmt($t, $i)];
                case T_DNUMBER:
                    return [$neg ? -(float) $tok[1] : (float) $tok[1], self::end_of_stmt($t, $i)];
                case T_STRING:
                    $l = strtolower($tok[1]);
                    if (in_array($l, ['true', 'false', 'null'], true)) {
                        $v = $l === 'true' ? true : ($l === 'false' ? false : null);
                        $k = self::skip_ws($t, $i + 1);
                        if (($t[$k] ?? ';') === ';') {
                            return [$v, $k];
                        }
                    }
                    break;
                case T_ARRAY:
                    $k = self::skip_ws($t, $i + 1);
                    if ($t[$k] === '(') {
                        return self::parse_array($t, $k + 1, ')');
                    }
                    break;
            }
        } else if ($tok === '[') {
            return self::parse_array($t, $i + 1, ']');
        }
        return [self::class, self::end_of_stmt($t, $i)];
    }

    /**
     * Parse a literal array starting at a token index.
     *
     * @param array $t
     * @param int $i
     * @param string $close
     * @return array
     */
    private static function parse_array(array $t, int $i, string $close): array {
        $arr = [];
        $n = count($t);
        $depth = 0;
        $key = null;
        while ($i < $n) {
            $i = self::skip_ws($t, $i);
            $tok = $t[$i] ?? null;
            if ($tok === $close) {
                return [$arr, self::end_of_stmt($t, $i)];
            }
            if ($tok === ',') {
                $i++;
                continue;
            }
            [$v, $e] = self::parse_scalar($t, $i);
            $k = self::skip_ws($t, $e + 1);
            if (is_array($t[$k] ?? null) && $t[$k][0] === T_DOUBLE_ARROW) {
                [$v2, $e2] = self::parse_scalar($t, self::skip_ws($t, $k + 1));
                if ($v !== self::class) {
                    $arr[$v] = $v2 === self::class ? null : $v2;
                }
                $i = $e2 + 1;
            } else {
                if ($v !== self::class) {
                    $arr[] = $v;
                }
                $i = $e + 1;
            }
            if (++$depth > 500) {
                break;
            }
        }
        return [$arr, $i];
    }

    /**
     * Parse a literal scalar or constant starting at a token index.
     *
     * @param array $t
     * @param int $i
     * @return array
     */
    private static function parse_scalar(array $t, int $i): array {
        $tok = $t[$i] ?? null;
        if (is_array($tok)) {
            if ($tok[0] === T_CONSTANT_ENCAPSED_STRING) {
                $s = substr($tok[1], 1, -1);
                return [$tok[1][0] === "'" ? str_replace(["\\'", '\\\\'], ["'", '\\'], $s) : stripcslashes($s), $i];
            }
            if ($tok[0] === T_LNUMBER) {
                return [(int) $tok[1], $i];
            }
            if ($tok[0] === T_DNUMBER) {
                return [(float) $tok[1], $i];
            }
            if ($tok[0] === T_STRING) {
                $l = strtolower($tok[1]);
                return [$l === 'true' ? true : ($l === 'false' ? false : ($l === 'null' ? null : self::class)), $i];
            }
        }
        // Skip an unknown expression up to the next , or closing bracket at this depth.
        $depth = 0;
        $n = count($t);
        for (; $i < $n; $i++) {
            $x = $t[$i];
            if ($x === '(' || $x === '[') {
                $depth++;
            } else if ($x === ')' || $x === ']') {
                if ($depth === 0) {
                    return [self::class, $i - 1];
                }
                $depth--;
            } else if ($x === ',' && $depth === 0) {
                return [self::class, $i - 1];
            }
        }
        return [self::class, $i];
    }

    /**
     * Index of the semicolon that ends the current statement.
     *
     * @param array $t
     * @param int $i
     * @return int
     */
    private static function end_of_stmt(array $t, int $i): int {
        $n = count($t);
        $depth = 0;
        for (; $i < $n; $i++) {
            $x = $t[$i];
            if ($x === '(' || $x === '[') {
                $depth++;
            } else if ($x === ')' || $x === ']') {
                $depth--;
            } else if ($x === ';' && $depth <= 0) {
                return $i;
            }
        }
        return $i;
    }

    /**
     * Read the plugin types and their folders from the Moodle code.
     */
    private function load_plugin_types(): void {
        $cj = $this->root . '/lib/components.json';
        if (!is_file($cj)) {
            $cj = $this->webroot . '/lib/components.json';
        }
        $comp = json_decode(ms_read($cj, 4194304), true) ?: [];
        foreach (($comp['plugintypes'] ?? []) as $type => $rel) {
            $abs = $this->type_dir((string) $type, $rel, true);
            if ($abs !== null) {
                $this->plugintypes[$type] = $abs;
            }
        }
        // Subplugin types declared by plugins. "plugintypes" paths are relative to the web root;
        // "subplugintypes" (Moodle 5.0+) paths are relative to the plugin's own folder.
        foreach ($this->plugintypes as $type => $dir) {
            foreach (glob($dir . '/*/db/subplugins.json') ?: [] as $sj) {
                $s = json_decode(ms_read($sj, 1048576), true) ?: [];
                $types = is_array($s['plugintypes'] ?? null) ? $s['plugintypes'] : [];
                $plugrel = substr(dirname($sj, 2), strlen($this->webroot) + 1);
                foreach ((is_array($s['subplugintypes'] ?? null) ? $s['subplugintypes'] : []) as $st => $rel) {
                    if (!isset($types[$st]) && is_string($rel) && ms_starts(dirname($sj, 2) . '/', $this->webroot . '/')) {
                        $types[$st] = $plugrel . '/' . $rel;
                    }
                }
                foreach ($types as $st => $rel) {
                    if (isset($this->plugintypes[$st])) {
                        continue;
                    }
                    $abs = $this->type_dir((string) $st, $rel, false);
                    if ($abs !== null) {
                        $this->plugintypes[$st] = $abs;
                    }
                }
            }
        }
        $pj = $this->root . '/lib/plugins.json';
        if (!is_file($pj)) {
            $pj = $this->webroot . '/lib/plugins.json';
        }
        $p = json_decode(ms_read($pj, 4194304), true) ?: [];
        $this->standard = $p['standard'] ?? [];
    }

    /**
     * The folder of one plugin type, or null when the site's metadata names a path Site Shield will not use.
     *
     * The path comes from files the web server may be able to change, so it must be a plain relative path
     * that stays inside this Moodle site, and must not be or pass through a link.
     *
     * @param string $type plugin type name
     * @param mixed $rel path from components.json or subplugins.json
     * @param bool $core whether it came from lib/components.json (relative to the code root)
     * @return string|null
     */
    private function type_dir(string $type, $rel, bool $core): ?string {
        $rel = is_string($rel) ? $rel : '';
        if (
            !preg_match('/^[a-z][a-z0-9_]*$/', $type)
                || !preg_match('#^[a-z0-9_]+(?:/[a-z0-9_]+)*$#', $rel) || strlen($rel) > 200
        ) {
            $this->rejectedtypes[$type] = $rel;
            return null;
        }
        $cands = $core ? [$this->root . '/' . $rel, $this->webroot . '/' . preg_replace('#^public/#', '', $rel)]
            : [$this->webroot . '/' . preg_replace('#^public/#', '', $rel)];
        foreach ($cands as $abs) {
            if (!is_dir($abs)) {
                continue;
            }
            $real = realpath($abs);
            if ($real !== $abs || !ms_starts($real . '/', $this->root . '/')) {
                // A link, or a path that resolves somewhere outside the site.
                $this->rejectedtypes[$type] = $rel;
                return null;
            }
            return $abs;
        }
        return $cands[count($cands) - 1];
    }

    /**
     * All installed plugin directories: [component => [type, name, dir, standard]]
     *
     * @return array
     */
    public function plugins(): array {
        $out = [];
        foreach ($this->plugintypes as $type => $dir) {
            foreach (glob($dir . '/*', GLOB_ONLYDIR) ?: [] as $pd) {
                $name = basename($pd);
                // Same folders Moodle's core_component ignores in plugin type directories.
                if (
                    !preg_match('/^[a-z][a-z0-9_]*$/', $name) || in_array(
                        $name,
                        ['amd', 'classes', 'simpletest', 'tests', 'templates', 'yui'],
                        true
                    )
                ) {
                    continue;
                }
                // Skip directories that are themselves plugin type roots (e.g. mod/assign/submission).
                if (in_array($pd, $this->plugintypes, true)) {
                    continue;
                }
                if (is_link($pd)) {
                    // A plugin folder that is a link could send root anywhere: report it, never follow it.
                    $this->linkedplugins[$pd] = $pd;
                    continue;
                }
                $std = in_array($name, $this->standard[$type] ?? [], true);
                $out[$type . '_' . $name] = ['type' => $type, 'name' => $name, 'dir' => $pd, 'standard' => $std];
            }
        }
        return $out;
    }
}

// Database (read-only, PDO).

/**
 * Read-only connection to the Moodle database.
 *
 * @package    tool_siteshield
 */
final class MS_DB {
    /** @var PDO */
    public $pdo;
    /** @var string Table prefix. */
    public $prefix;
    /** @var string PDO driver name. */
    public $driver;

    /**
     * Connect read-only with the credentials from config.php.
     *
     * @param MS_Moodle $m
     * @param MS_Report $r
     * @return self|null
     */
    public static function connect(MS_Moodle $m, MS_Report $r): ?self {
        $c = $m->cfg;
        [$now] = ms_db_endpoint($c, []);
        $end = $now;
        if (ms_root_run()) {
            // Root connects only to the database recorded at enrolment, never to one config.php now names.
            if (!is_array($m->enrolled['db'] ?? null)) {
                $r->add(
                    'high',
                    'siteshield_dbnotenrolled',
                    [
                        'root' => $m->root,
                        'dataroot' => $m->dataroot(),
                        'webuser' => (string) ($m->enrolled['webuser'] ?? 'www-data'),
                    ]
                );
                ms_gap(ms_t('gap_dbnotenrolled'));
                return null;
            }
            $end = array_merge($now, array_intersect_key($m->enrolled['db'], $now));
            $changed = [];
            foreach (['type', 'host', 'port', 'socket', 'name', 'prefix'] as $k) {
                if ((string) $end[$k] !== (string) $now[$k]) {
                    $changed[] = $k;
                }
            }
            if ($changed) {
                $r->add('high', 'config_dbchanged', ['settings' => implode(', ', $changed)]);
            }
        }
        $type = (string) $end['type'];
        $host = (string) $end['host'];
        $port = (string) $end['port'];
        $sock = (string) $end['socket'];
        $name = (string) $end['name'];
        if (in_array($type, ['mysqli', 'mariadb', 'auroramysql'], true)) {
            if (!extension_loaded('pdo_mysql')) {
                $r->note('db_nomysql');
                return null;
            }
            $dsn = 'mysql:dbname=' . $name . ';charset=utf8mb4;' . (
                $sock && $sock !== '1' ? 'unix_socket=' . $sock : 'host=' . $host . ($port ? ';port=' . $port : '')
            );
            $driver = 'mysql';
        } else if ($type === 'pgsql') {
            if (!extension_loaded('pdo_pgsql')) {
                $r->note('db_nopgsql');
                return null;
            }
            $h = ($sock && $sock !== '1') ? $sock : $host;
            $dsn = 'pgsql:dbname=' . $name . ';host=' . $h . ($port ? ';port=' . $port : '');
            $driver = 'pgsql';
        } else {
            $r->note('db_unsupported', ['type' => $type]);
            return null;
        }
        if ($name === '' || !array_key_exists('dbpass', $c) || $c['dbpass'] === null) {
            $r->note('db_nosettings');
            return null;
        }
        try {
            $pdo = new \PDO($dsn, (string) ($c['dbuser'] ?? ''), (string) $c['dbpass'], [
                \PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION,
                \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC,
                \PDO::ATTR_TIMEOUT => 10,
            ]);
            if ($driver === 'pgsql') {
                $pdo->exec('SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY');
            } else {
                @$pdo->exec('SET SESSION TRANSACTION READ ONLY');
            }
        } catch (\Throwable $e) {
            $r->note(
                'db_noconnection',
                ['error' => preg_replace('/password=\S+/i', 'password=***', $e->getMessage())]
            );
            return null;
        }
        $db = new self();
        $db->pdo = $pdo;
        $db->prefix = (string) $end['prefix'];
        if (!preg_match('/^[a-z0-9_]{0,40}$/i', $db->prefix)) {
            $r->note('db_badprefix');
            return null;
        }
        $db->driver = $driver;
        return $db;
    }

    /**
     * All rows for a query with placeholders.
     *
     * @param string $sql
     * @param array $params
     * @return array
     */
    public function all(string $sql, array $params = []): array {
        $sql = str_replace('{', $this->prefix, str_replace('}', '', $sql));
        try {
            $st = $this->pdo->prepare($sql);
            $st->execute($params);
            return $st->fetchAll();
        } catch (\Throwable $e) {
            // A failed query is not the same as "nothing found": the check it served is incomplete.
            $error = substr(preg_replace('/\s+/', ' ', ms_redact($e->getMessage())), 0, 160);
            ms_gap(ms_t('gap_dbquery', ['error' => $error]));
            return [];
        }
    }
    /**
     * The first row for a query with placeholders.
     *
     * @param string $sql
     * @param array $params
     * @return mixed
     */
    public function one(string $sql, array $params = []) {
        $r = $this->all($sql, $params);
        return $r ? reset($r[0]) : null;
    }
    /**
     * A setting from the config or config_plugins table.
     *
     * @param string $name
     * @param string $plugin
     * @return mixed
     */
    public function config(string $name, string $plugin = '') {
        if ($plugin === '') {
            return $this->one('SELECT value FROM {config} WHERE name = ?', [$name]);
        }
        return $this->one('SELECT value FROM {config_plugins} WHERE plugin = ? AND name = ?', [$plugin, $name]);
    }
}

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

// Host checks: the PHP runtime (PHP2Shell), host persistence, IoCs and logs.

/**
 * Find the user the web server / PHP workers run as.
 *
 * @param MS_Moodle|null $m
 * @return string
 */
function ms_web_user(?MS_Moodle $m): string {
    static $cached = null;
    if ($cached !== null) {
        return $cached;
    }
    $ps = ms_cmd('ps -eo user:32,comm');
    $counts = [];
    foreach (explode("\n", $ps) as $line) {
        if (
            preg_match(
                '/^(\S+)\s+(php-fpm\S*|apache2|httpd|nginx|lsphp\S*|php-cgi\S*|litespeed|frankenphp)$/',
                trim($line),
                $mm
            ) && $mm[1] !== 'root'
        ) {
            $counts[$mm[1]] = ($counts[$mm[1]] ?? 0) + (ms_starts($mm[2], 'php') || ms_starts($mm[2], 'lsphp') ? 2 : 1);
        }
    }
    if ($counts) {
        arsort($counts);
        return $cached = (string) array_key_first($counts);
    }
    if ($m && $m->dataroot() && is_dir($m->dataroot())) {
        $u = ms_user_name((int) @fileowner($m->dataroot()));
        if ($u !== 'root') {
            return $cached = $u;
        }
    }
    foreach (['www-data', 'apache', 'nginx', 'nobody'] as $u) {
        if (function_exists('posix_getpwnam') && @posix_getpwnam($u)) {
            return $cached = $u;
        }
    }
    return $cached = 'www-data';
}

/**
 * Return [upstreamVersion, packageVersion|null, cveInChangelog bool|null] for a PHP branch.
 *
 * @param string $branch
 * @return array
 */
function ms_php_package_info(string $branch): array {
    $pkgver = null;
    $patched = null;
    if (!ms_can_exec()) {
        // Inside Moodle no commands are run: read the Debian/Ubuntu package database and changelog directly.
        foreach (["php{$branch}-common", 'php-common'] as $pkg) {
            $cl = "/usr/share/doc/{$pkg}/changelog.Debian.gz";
            if (!is_readable($cl)) {
                continue;
            }
            $txt = '';
            if ($gz = @gzopen($cl, 'rb')) {
                $txt = (string) gzread($gz, 400000);
                gzclose($gz);
            }
            if (preg_match('/^\S+ \(([^)]+)\)/', $txt, $mm)) {
                $pkgver = $mm[1];
            }
            $patched = ms_contains($txt, 'CVE-2026-109618') && ms_contains($txt, 'CVE-2026-109619');
            break;
        }
        return [$pkgver, $patched];
    }
    if (ms_which('dpkg-query')) {
        foreach (["php{$branch}-common", 'php-common'] as $pkg) {
            $v = trim(ms_cmd('dpkg-query -W -f=\'${Version}\' ' . escapeshellarg($pkg)));
            if ($v !== '') {
                $pkgver = $v;
                $cl = "/usr/share/doc/{$pkg}/changelog.Debian.gz";
                if (is_file($cl)) {
                    $txt = ms_cmd('zcat ' . escapeshellarg($cl) . ' | head -c 400000');
                    $patched = ms_contains($txt, 'CVE-2026-109618') && ms_contains($txt, 'CVE-2026-109619');
                }
                break;
            }
        }
    } else if (ms_which('rpm')) {
        $line = trim(
            ms_cmd(
                'rpm -qa --qf "%{NAME} %{VERSION}-%{RELEASE}\n" | grep -E "^(php|php' . preg_replace('/\D/', '', $branch)
                    . '[a-z-]*)-common " | head -1'
            )
        );
        if ($line !== '') {
            [$name, $pkgver] = explode(' ', $line, 2);
            $txt = ms_cmd('rpm -q --changelog ' . escapeshellarg($name) . ' | head -c 400000');
            $patched = $txt !== '' ? (ms_contains($txt, 'CVE-2026-109618') && ms_contains($txt, 'CVE-2026-109619')) : null;
        }
    }
    return [$pkgver, $patched];
}

/**
 * Whether every folder above a file belongs to root and cannot be changed by anyone else.
 *
 * @param string $path
 * @return bool
 */
function ms_owned_by_root_up(string $path): bool {
    for ($p = dirname($path); $p !== '' && $p !== '.'; $p = dirname($p)) {
        $st = @stat($p);
        if (!$st || $st['uid'] !== 0 || ($st['mode'] & 0022)) {
            return false;
        }
        if ($p === '/') {
            break;
        }
    }
    return true;
}

/**
 * Find PHP runtimes on the box: list of [label, version, sapi, path].
 *
 * @return array
 */
function ms_php_runtimes(): array {
    $found = [];
    $seen = [];
    $bins = array_merge(
        glob('/usr/sbin/php-fpm*') ?: [],
        glob('/usr/bin/php[0-9]*') ?: [],
        glob('/usr/bin/php-cgi*') ?: [],
        glob('/usr/local/sbin/php-fpm*') ?: [],
        glob('/usr/local/bin/php') ?: [],
        glob('/opt/remi/php*/root/usr/sbin/php-fpm') ?: [],
        glob('/opt/cpanel/ea-php*/root/usr/sbin/php-fpm') ?: [],
        glob('/opt/alt/php*/usr/bin/php') ?: [],
        glob('/opt/plesk/php/*/sbin/php-fpm') ?: [],
        glob('/usr/local/lsws/lsphp*/bin/lsphp') ?: []
    );
    foreach ($bins as $b) {
        if (!is_executable($b) || is_dir($b)) {
            continue;
        }
        $real = realpath($b) ?: $b;
        if (isset($seen[$real])) {
            continue;
        }
        $seen[$real] = true;
        // Root only runs programs that root owns and nobody else can change.
        $st = @stat($real);
        if (ms_is_root() && (!$st || $st['uid'] !== 0 || ($st['mode'] & 0022) || !ms_owned_by_root_up($real))) {
            $found[] = [
                'label' => $b . ' (not run: not owned by root, or writable by others)',
                'version' => '?',
                'sapi' => 'unknown',
                'path' => $b,
            ];
            continue;
        }
        $v = ms_cmd(escapeshellarg($b) . ' -v');
        if (preg_match('/PHP (\d+\.\d+\.\d+)\S* \(([a-z-]+)\)/', $v, $mm)) {
            $found[] = ['label' => $b, 'version' => $mm[1], 'sapi' => $mm[2], 'path' => $b];
        }
    }
    // Apache mod_php.
    foreach (
        array_merge(
            glob('/usr/lib/apache2/modules/libphp*.so') ?: [],
            glob('/usr/lib64/httpd/modules/libphp*.so') ?: [],
            glob('/usr/lib/httpd/modules/libphp*.so') ?: []
        ) as $so
    ) {
        $enabled = false;
        foreach (
            array_merge(
                glob('/etc/apache2/mods-enabled/php*.load') ?: [],
                glob('/etc/httpd/conf.modules.d/*php*.conf') ?: []
            ) as $load
        ) {
            if (ms_contains((string) @file_get_contents($load), basename($so))) {
                $enabled = true;
            }
        }
        $branch = preg_match('/libphp(\d+\.\d+)\.so/', $so, $mm) ? $mm[1] : '';
        $ver = '';
        // The CLI of the same branch is the best proxy for the module build.
        foreach ($found as $f) {
            if (ms_starts($f['version'], $branch . '.')) {
                $ver = $f['version'];
            }
        }
        if ($ver === '') {
            $s = ms_cmd('strings ' . escapeshellarg($so) . ' | grep -m1 -E "^X-Powered-By: PHP/|^PHP/[0-9]"');
            if (preg_match('/(\d+\.\d+\.\d+)/', $s, $mm)) {
                $ver = $mm[1];
            }
        }
        $found[] = [
            'label' => $so . ($enabled ? ' (enabled in Apache)' : ' (installed, not enabled)'),
            'version' => $ver ?: ($branch ? $branch . '.?' : '?'),
            'sapi' => 'apache2handler',
            'path' => $so,
            'enabled' => $enabled,
        ];
    }
    if (!$found) {
        $found[] = ['label' => PHP_BINARY, 'version' => PHP_VERSION, 'sapi' => 'cli', 'path' => PHP_BINARY];
    }
    return $found;
}

/**
 * Effective value of a php.ini directive for a SAPI ini directory set; null if unknown.
 *
 * @param array $files
 * @param string $key
 * @return string|null
 */
function ms_ini_effective(array $files, string $key): ?string {
    $val = null;
    foreach ($files as $f) {
        $ini = @parse_ini_file($f, false, INI_SCANNER_RAW);
        if (is_array($ini) && array_key_exists($key, $ini)) {
            $val = (string) $ini[$key];
        }
    }
    return $val;
}

/**
 * Whether a php.ini value means on.
 *
 * @param string|null $v
 * @param bool $default
 * @return bool
 */
function ms_ini_is_on(?string $v, bool $default): bool {
    if ($v === null) {
        return $default;
    }
    return in_array(strtolower(trim($v, " \"'")), ['1', 'on', 'yes', 'true'], true);
}

/**
 * List PHP configuration scopes we can read: name => ordered ini files (+ pool overrides).
 *
 * @return array
 */
function ms_php_ini_scopes(): array {
    $scopes = [];
    foreach (glob('/etc/php/*/{fpm,apache2,cgi,cli}', GLOB_ONLYDIR | GLOB_BRACE) ?: [] as $d) {
        $files = array_merge([$d . '/php.ini'], glob($d . '/conf.d/*.ini') ?: []);
        $scopes['PHP ' . basename(dirname($d)) . ' ' . basename($d)] = [
            'files' => array_filter($files, 'is_file'),
            'pools' => glob($d . '/pool.d/*.conf') ?: [],
        ];
    }
    if (is_file('/etc/php.ini')) {
        $scopes['PHP (/etc/php.ini)'] = [
            'files' => array_merge(['/etc/php.ini'], glob('/etc/php.d/*.ini') ?: []),
            'pools' => glob('/etc/php-fpm.d/*.conf') ?: [],
        ];
    }
    foreach (glob('/opt/remi/php*/root/etc/php.ini') ?: [] as $f) {
        $base = dirname($f);
        $scopes['PHP ' . $f] = [
            'files' => array_merge([$f], glob($base . '/php.d/*.ini') ?: []),
            'pools' => glob($base . '/php-fpm.d/*.conf') ?: [],
        ];
    }
    foreach (glob('/opt/cpanel/ea-php*/root/etc/php.ini') ?: [] as $f) {
        $base = dirname($f);
        $scopes['PHP ' . $f] = [
            'files' => array_merge([$f], glob($base . '/php.d/*.ini') ?: []),
            'pools' => glob($base . '/php-fpm.d/*.conf') ?: [],
        ];
    }
    return $scopes;
}

/**
 * Look in FPM pools and Apache config for per-site overrides of a directive.
 *
 * @param array $pools
 * @param string $key
 * @return string|null
 */
function ms_pool_override(array $pools, string $key): ?string {
    $val = null;
    foreach ($pools as $p) {
        $txt = (string) @file_get_contents($p);
        if (preg_match_all('/^\s*php_(?:admin_)?(?:value|flag)\[' . preg_quote($key, '/') . '\]\s*=\s*(\S+)/mi', $txt, $mm)) {
            $val = end($mm[1]);
        }
    }
    return $val;
}

/**
 * Check the PHP versions and settings on the server.
 *
 * @param MS_Report $r
 */
function ms_check_php(MS_Report $r): void {
    MS_CLI::section('PHP runtime (PHP2Shell and friends)');
    $runtimes = ms_php_runtimes();
    $modphpenabled = false;
    $vulnerable = [];
    foreach ($runtimes as $rt) {
        $v = $rt['version'];
        $branch = preg_match('/^(\d+\.\d+)/', $v, $mm) ? $mm[1] : '';
        [$pkgver, $patched] = $branch ? ms_php_package_info($branch) : [null, null];
        $label = $rt['label'] . ' — PHP ' . $v . ($pkgver ? ' (package ' . $pkgver . ')' : '');
        if (($rt['sapi'] === 'apache2handler') && !empty($rt['enabled'])) {
            $modphpenabled = true;
        }
        if ($patched === true) {
            $r->pass('php_patchedbuild', ['build' => $label]);
            continue;
        }
        if ($branch !== '' && version_compare($branch, '8.2', '<')) {
            $r->add('critical', 'php_eol', ['branch' => $branch, 'build' => $label], [$label]);
            $vulnerable[] = $rt;
            continue;
        }
        $safe = MS_PHP_SAFE[$branch] ?? null;
        if ($safe === null || !preg_match('/^\d+\.\d+\.\d+$/', $v)) {
            $r->add('info', 'php_unknown', ['build' => $label]);
            continue;
        }
        if (version_compare($v, $safe, '>=')) {
            $r->pass('php_fixed', ['version' => $v, 'build' => $label]);
            continue;
        }
        $distro = $pkgver && preg_match(
            '/ubuntu|deb\d|\.el\d|\.amzn|\.fc\d/',
            $pkgver
        ) && !preg_match('/\+ubuntu\d|\+deb\d|sury/', $pkgver);
        if ($distro && $patched === null) {
            $r->add('high', 'php_distrobuild', ['build' => $label], [$label]);
            continue;
        }
        $sev = 'critical';
        $r->add($sev, 'php_vulnerable', ['version' => $v, 'build' => $label, 'safe' => $safe], [$label]);
        $vulnerable[] = $rt;
    }
    if ($modphpenabled) {
        $r->add($vulnerable ? 'critical' : 'high', 'php_modphp');
    }

    // Upload progress: the PHP2Shell trigger.
    $scopes = ms_php_ini_scopes();
    $anyon = false;
    foreach ($scopes as $name => $s) {
        if (ms_ends($name, ' cli')) {
            continue;
        }
        $v = ms_pool_override(
            $s['pools'],
            'session.upload_progress.enabled'
        ) ?? ms_ini_effective($s['files'], 'session.upload_progress.enabled');
        if (ms_ini_is_on($v, true)) {
            $anyon = true;
            $r->add('high', 'php_uploadprogress', ['scope' => $name]);
        }
        $pre = ms_ini_effective($s['files'], 'auto_prepend_file');
        $app = ms_ini_effective($s['files'], 'auto_append_file');
        foreach (['auto_prepend_file' => $pre, 'auto_append_file' => $app] as $k => $val) {
            $val = trim((string) $val, " \"'");
            if ($val !== '' && strtolower($val) !== 'none') {
                $r->add('high', 'php_autofile', ['setting' => $k, 'scope' => $name, 'value' => $val], [$val]);
            }
        }
        foreach (['allow_url_include' => false, 'expose_php' => true, 'display_errors' => false] as $k => $def) {
            $val = ms_ini_effective($s['files'], $k);
            if (ms_ini_is_on($val, $def)) {
                $sev = $k === 'allow_url_include' ? 'high' : 'low';
                $r->add($sev, 'php_inion', ['setting' => $k, 'scope' => $name]);
            }
        }
    }
    if (!$scopes) {
        $r->note('php_noini');
    } else if (!$anyon) {
        $r->pass('php_uploadprogressoff');
    }
}

/**
 * Whether a string ends with another string.
 *
 * @param string $h
 * @param string $n
 * @return bool
 */
function ms_ends(string $h, string $n): bool {
    return $n === '' || substr($h, -strlen($n)) === $n;
}

/**
 * Why a piece of shell text looks like a backdoor, or null.
 *
 * @param string $txt
 * @return array|null a phrase that says what it does, or null
 */
function ms_suspicious_shell_text(string $txt): ?array {
    $pats = [
        '/base64\s+(?:-d|--decode)/' => 'shell_base64',
        '/(?:curl|wget)[^\n|;]*\|\s*(?:ba|da)?sh/' => 'shell_pipe',
        '/\/dev\/tcp\//' => 'shell_devtcp',
        ms_b64('L2dzLW5ldGNhdHxnc29ja2V0fEdTX0FSR1N8ZGVmdW5jdFwuZGF0fFxiZGVmdW5jdFxiLw==') => 'shell_globalsocket',
        '/\bnc(?:at)?\s+[^\n]*-e\s/' => 'shell_netcat',
        '/python[0-9.]*\s+-c\s+[\'"][^\n]*socket/' => 'shell_python',
        '/perl\s+-e\s+[\'"][^\n]*socket/i' => 'shell_perl',
        '/(?:\/tmp|\/dev\/shm|\/var\/tmp)\/\.?[a-z0-9._-]+/i' => 'shell_temp',
        '/xmrig|minerd|stratum\+tcp/i' => 'shell_miner',
        '/eval\s*\(\s*\$\(/' => 'shell_eval',
    ];
    foreach ($pats as $re => $why) {
        if (preg_match($re, $txt, $mm)) {
            return ms_t($why, ['code' => substr(trim($mm[0]), 0, 80)]);
        }
    }
    return null;
}

/**
 * Look for cron jobs, services, keys and shell start-up files that keep an attacker in.
 *
 * @param MS_Report $r
 * @param MS_Moodle|null $m
 */
function ms_check_persistence(MS_Report $r, ?MS_Moodle $m): void {
    MS_CLI::section('Server backdoors and persistence');
    $webuser = ms_web_user($m);
    $root = ms_is_root();
    if (!$root) {
        $r->note('host_notroot');
    }
    $pw = function_exists('posix_getpwnam') ? @posix_getpwnam($webuser) : false;
    $home = $pw ? $pw['dir'] : '/var/www';
    $shell = $pw ? $pw['shell'] : '';

    // Known IoC files.
    $hits = 0;
    foreach (MS_IOC_FILES as $f => $why) {
        if (file_exists($f)) {
            $hits++;
            $r->add('critical', 'backdoors_attackfile', ['file' => $f, 'why' => ms_t($why)], [$f]);
        }
    }

    // Web user SSH keys (PHP2Shell persistence).
    foreach ([$home . '/.ssh/authorized_keys', '/var/www/.ssh/authorized_keys'] as $ak) {
        if (is_file($ak) && filesize($ak) > 0) {
            $hits++;
            $r->add('critical', 'backdoors_sshkeys', ['file' => $ak], [$ak]);
            break;
        }
    }
    if ($shell && !preg_match('#/(nologin|false)$#', $shell)) {
        $r->add('low', 'backdoors_loginshell', ['user' => $webuser, 'shell' => $shell]);
    }

    // Shell start-up files of the web user.
    foreach (['.bashrc', '.profile', '.bash_profile', '.bash_login', '.zshrc'] as $rc) {
        $f = $home . '/' . $rc;
        if (is_file($f)) {
            $why = ms_suspicious_shell_text(ms_read($f, 1048576));
            if ($why) {
                $hits++;
                $r->add('critical', 'backdoors_startupfile', ['file' => $f, 'why' => $why], [$f]);
            }
        }
    }

    // Crontabs.
    $crons = array_merge(
        ['/etc/crontab'],
        glob('/etc/cron.d/*') ?: [],
        glob('/var/spool/cron/crontabs/*') ?: [],
        glob('/var/spool/cron/*') ?: [],
        glob('/etc/cron.hourly/*') ?: [],
        glob('/etc/cron.daily/*') ?: []
    );
    foreach ($crons as $c) {
        if (!is_file($c) || !is_readable($c)) {
            continue;
        }
        $txt = (string) @file_get_contents($c);
        $owner = in_array(dirname($c), ['/var/spool/cron/crontabs', '/var/spool/cron'], true) ? basename($c) : 'root';
        $lines = array_filter(array_map('trim', explode("\n", $txt)), function ($l) {
            return $l !== '' && $l[0] !== '#';
        });
        $why = ms_suspicious_shell_text(implode("\n", $lines));
        if ($why) {
            $hits++;
            $r->add('critical', 'backdoors_cron', ['file' => $c, 'why' => $why], [$c]);
        } else if ($owner === $webuser) {
            foreach ($lines as $l) {
                if (!preg_match('/^[A-Z_]+=/', $l) && !preg_match('#admin/cli/(cron|scheduled_task|adhoc_task)\.php#', $l)) {
                    $r->add(
                        'high',
                        'backdoors_cronunexpected',
                        ['user' => $webuser, 'command' => substr($l, 0, 200)],
                        [$c]
                    );
                }
            }
        }
    }

    // Processes started by the web user that should not exist.
    $ps = ms_cmd('ps -eo user:32,pid,ppid,etimes,comm,args --no-headers');
    $bad = [];
    foreach (explode("\n", $ps) as $line) {
        if (!preg_match('/^(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(.*)$/', trim($line), $mm) || $mm[1] !== $webuser) {
            continue;
        }
        [, $u, $pid, $ppid, $age, $comm, $args] = $mm;
        $exe = @readlink('/proc/' . $pid . '/exe');
        $reasons = [];
        if (
            preg_match(
                // phpcs:ignore moodle.Files.LineLength -- pattern kept on one line so it can be reviewed.
                '/^(sh|bash|dash|zsh|ksh|nc|ncat|netcat|socat|telnet|perl|python[0-9.]*|ruby|ssh|sshd|gs-net[c]at|defunct|xmrig|kworker.*|kthreadd|\[.*\])$/',
                $comm
            )
        ) {
            $reasons['comm'] = ms_t('process_runs', ['program' => $comm]);
        }
        if ($exe && ms_contains($exe, '(deleted)')) {
            $reasons['deleted'] = ms_t('process_deleted');
        }
        if ($exe && preg_match('#^(/tmp|/dev/shm|/var/tmp|/run/user)/#', $exe)) {
            $reasons['temp'] = ms_t('process_temp', ['program' => $exe]);
        }
        if ($m && $exe && $m->dataroot() && ms_starts($exe, $m->dataroot() . '/')) {
            $reasons['data'] = ms_t('process_data');
        }
        if (
            preg_match(
                // phpcs:ignore moodle.Files.LineLength -- pattern kept on one line so it can be reviewed.
                '#admin/cli/|cron\.php|clamdscan|clamscan|/usr/bin/(convert|gs|latex|dvips|dvisvgm|pdftoppm|du|aspell|dot|python3?\s+.*moodle)#',
                $args
            )
        ) {
            unset($reasons['comm'], $reasons['temp'], $reasons['data']); // Programs Moodle itself starts.
        }
        if ($reasons) {
            $bad[] = ms_t('process', [
                'pid' => $pid,
                'why' => ms_list('; ', array_values($reasons)),
                'command' => substr($args, 0, 160),
            ]);
        }
    }
    if ($bad) {
        $hits++;
        $r->add('critical', 'backdoors_processes', ['count' => count($bad)], $bad);
    }

    // Listening ports owned by the web user.
    $ss = ms_cmd('ss -ltnpH');
    $listen = [];
    foreach (explode("\n", $ss) as $line) {
        if (preg_match('/users:\(\("([^"]+)",pid=(\d+)/', $line, $mm)) {
            $owner = ms_user_name((int) @fileowner('/proc/' . $mm[2]));
            if ($owner === $webuser && !preg_match('/^(php-fpm|php|lsphp|apache2|httpd|nginx)/', $mm[1])) {
                $listen[] = trim(preg_replace('/\s+/', ' ', $line));
            }
        }
    }
    if ($listen) {
        $r->add('critical', 'backdoors_listening', [], $listen);
    }

    // System-level persistence.
    if (is_file('/etc/ld.so.preload') && trim((string) @file_get_contents('/etc/ld.so.preload')) !== '') {
        $r->add('critical', 'backdoors_ldpreload', [], [trim((string) file_get_contents('/etc/ld.so.preload'))]);
    }
    if (
        is_file('/etc/pam.d/su') && preg_match('/^\s*auth\s+\S+\s+pam_permit\.so/m', (string) @file_get_contents('/etc/pam.d/su'))
    ) {
        $r->add('critical', 'backdoors_pamsu');
    }
    $uid0 = [];
    foreach (explode("\n", (string) @file_get_contents('/etc/passwd')) as $l) {
        $p = explode(':', $l);
        if (count($p) > 3 && $p[2] === '0' && $p[0] !== 'root') {
            $uid0[] = $p[0];
        }
    }
    if ($uid0) {
        $r->add('critical', 'backdoors_uid0', [], $uid0);
    }
    foreach (array_merge(['/etc/sudoers'], glob('/etc/sudoers.d/*') ?: []) as $sf) {
        $t = (string) @file_get_contents($sf);
        if ($t !== '' && preg_match('/^\s*' . preg_quote($webuser, '/') . '\s+ALL/m', $t)) {
            $r->add('critical', 'backdoors_sudo', ['file' => $sf], [$sf]);
        }
    }
    foreach (
        array_merge(
            glob('/etc/systemd/system/*.service') ?: [],
            glob('/etc/systemd/system/*/*.service') ?: [],
            glob('/lib/systemd/system/*.service') ?: [],
            ['/etc/rc.local']
        ) as $u
    ) {
        if (!is_file($u) || is_link($u)) {
            continue;
        }
        $t = (string) @file_get_contents($u);
        $why = ms_suspicious_shell_text($t);
        if ($why && !preg_match('#^/lib/systemd/system/(systemd-|tmp|apt|dpkg|snap|cloud|plymouth)#', $u)) {
            $r->add('critical', 'backdoors_service', ['file' => $u, 'why' => $why], [$u]);
        }
    }

    // Executables dropped in temp folders by the web user.
    $drops = [];
    foreach (['/tmp', '/var/tmp', '/dev/shm'] as $d) {
        foreach (ms_walk($d, [], false, true) as $f) {
            if (count($drops) > 30) {
                break 2;
            }
            if (!is_file($f) || ms_user_name((int) @fileowner($f)) !== $webuser) {
                continue;
            }
            $h = ms_head($f, 4);
            if ($h === "\x7fELF" || (is_executable($f) && ms_starts($h, '#!'))) {
                $drops[] = $f . ' (' . ms_human_bytes((int) filesize($f)) . ', ' . date('Y-m-d H:i', (int) filemtime($f)) . ')';
            }
        }
    }
    if ($drops) {
        $r->add('critical', 'backdoors_tempprograms', [], $drops);
    }
    $mounts = (string) @file_get_contents('/proc/mounts');
    foreach (['/tmp', '/dev/shm'] as $mp) {
        if (preg_match('#^\S+\s+' . preg_quote($mp, '#') . '\s+\S+\s+(\S+)#m', $mounts, $mm) && !ms_contains($mm[1], 'noexec')) {
            $r->add('low', 'hardening_noexec', ['folder' => $mp]);
        }
    }
    if (!$hits && !$bad && !$drops) {
        $r->pass('backdoors_none');
    }
}

// Log hunting.

/**
 * Web server access logs to read.
 *
 * @param array $opts
 * @return array
 */
function ms_log_files(array $opts): array {
    if (!empty($opts['logs'])) {
        $files = [];
        foreach (explode(',', $opts['logs']) as $g) {
            $files = array_merge($files, glob(trim($g)) ?: []);
        }
        return $files;
    }
    $globs = ['/var/log/apache2/*.log*', '/var/log/httpd/*log*', '/var/log/nginx/*.log*', '/var/log/php*fpm*.log*',
        '/var/log/php-fpm/*.log*',
        '/var/log/lsws/*.log*', '/usr/local/lsws/logs/*.log*', '/var/log/virtualmin/*_log*', '/var/www/vhosts/*/logs/*log*'];
    $files = [];
    foreach ($globs as $g) {
        $files = array_merge($files, glob($g) ?: []);
    }
    // Newest first, at most 30 files and 2 GB in total.
    usort($files, function ($a, $b) {
        return filemtime($b) <=> filemtime($a);
    });
    $out = [];
    $total = 0;
    foreach (array_unique($files) as $f) {
        if (!is_file($f) || !is_readable($f)) {
            continue;
        }
        $total += filesize($f);
        if (count($out) >= 30 || $total > 2 * 1024 ** 3) {
            break;
        }
        $out[] = $f;
    }
    return $out;
}

/**
 * Look in web server logs for known exploit requests.
 *
 * @param MS_Report $r
 * @param array $opts
 */
function ms_check_logs(MS_Report $r, array $opts): void {
    MS_CLI::section('Web and PHP logs');
    $files = ms_log_files($opts);
    if (!$files) {
        $r->note('logs_notfound');
        return;
    }
    $err = ['oom' => [], 'heap' => [], 'sessid' => [], 'segv' => []];
    $iocpaths = [];
    $iocips = [];
    $bursts = [];
    $addon = [];
    $scan = 0;
    $window = [];
    $iplist = array_flip(MS_IOC_IPS);
    $shellre = ms_b64(
        // phpcs:ignore moodle.Files.LineLength -- pattern kept on one line so it can be reviewed.
        'Iy8oPzpsb2NhbC9tb29kbGVfd2Vic2hlbGwvfHdlYnNoZWxsXC5waHB8d3NvXC5waHB8YWxmYVx3KlwucGhwfHNoZWxsXC5waHB8Yzk5XC5waHB8cjU3XC5waHB8YjM3NGt8aW5kb3hwbG9pdHx1cFwucGhwfHhsZWV0fHdwLWxvZ2luXC5waHBcP2NtZCkjaQ=='
    );
    foreach ($files as $f) {
        $h = ms_ends($f, '.gz') ? @gzopen($f, 'rb') : @fopen($f, 'rb');
        if (!$h) {
            continue;
        }
        $gz = ms_ends($f, '.gz');
        $n = 0;
        while (!($gz ? gzeof($h) : feof($h))) {
            $line = $gz ? gzgets($h, 16384) : fgets($h, 16384);
            if ($line === false) {
                break;
            }
            if (++$n > 5000000) {
                break;
            }
            // Error log signals for PHP2Shell.
            if (
                ms_contains($line, 'exhausted') && preg_match(
                    '/Allowed memory size of \d+ bytes exhausted.*in Unknown on line 0/',
                    $line
                )
            ) {
                $err['oom'][] = $f . ': ' . trim(substr($line, 0, 220));
                continue;
            }
            if (ms_contains($line, 'zend_mm_heap corrupted')) {
                $err['heap'][] = $f . ': ' . trim(substr($line, 0, 220));
                continue;
            }
            if (ms_contains($line, 'Session ID is too long or contains illegal characters')) {
                $err['sessid'][] = $f . ': ' . trim(substr($line, 0, 220));
                continue;
            }
            if (preg_match('/exit signal Segmentation fault|SIGSEGV|signal 11/', $line)) {
                $err['segv'][] = $f . ': ' . trim(substr($line, 0, 220));
                continue;
            }
            // Access log lines (combined format).
            if (!preg_match('/^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) \S+(?: "[^"]*" "([^"]*)")?/', $line, $mm)) {
                continue;
            }
            $scan++;
            [, $ip, $ts, $method, $uri, $status] = $mm;
            $ua = $mm[6] ?? '';
            if (isset($iplist[$ip])) {
                $iocips[$ip] = ($iocips[$ip] ?? 0) + 1;
            }
            if (preg_match($shellre, $uri)) {
                $iocpaths[] = [$ip, $ts, $method, $uri, $status];
            }
            if ($method === 'POST' && preg_match('#/admin/tool/installaddon/#', $uri)) {
                $addon[] = $ip . ' ' . $ts . ' ' . $uri . ' ' . $status;
            }
            // PHP2Shell: several multipart POSTs to / or /index.php within seconds, no User-Agent.
            if ($method === 'POST' && preg_match('#^/(?:index\.php)?(?:\?|$)#', $uri) && ($ua === '' || $ua === '-')) {
                $t = strtotime(str_replace('/', ' ', preg_replace('/:/', ' ', $ts, 1)));
                $window[$ip][] = $t;
                $window[$ip] = array_values(array_filter($window[$ip], function ($x) use ($t) {
                    return $t - $x <= 10;
                }));
                if (count($window[$ip]) >= 3) {
                    $bursts[$ip] = $ts;
                }
            }
        }
        $gz ? gzclose($h) : fclose($h);
    }

    $hit200 = array_filter($iocpaths, function ($x) {
        return $x[4][0] === '2' || $x[4][0] === '3';
    });
    if ($hit200) {
        $ev = array_map(function ($x) {
            return implode(' ', $x);
        }, array_slice($hit200, 0, 25));
        $r->add('critical', 'logs_webshellhit', [], $ev);
    } else if ($iocpaths) {
        $r->add('info', 'logs_webshellprobes', ['count' => count($iocpaths)]);
    }
    if ($bursts) {
        $ev = [];
        foreach ($bursts as $ip => $ts) {
            $ev[] = ms_t('log_iptime', ['ip' => $ip, 'time' => $ts]);
        }
        $r->add('high', 'logs_bursts', [], array_slice($ev, 0, 25));
    }
    if ($iocips) {
        $ev = [];
        foreach ($iocips as $ip => $c) {
            $ev[] = ms_t('log_ipcount', ['ip' => $ip, 'count' => $c]);
        }
        $r->add('high', 'logs_badips', [], $ev);
    }
    if ($err['oom'] || $err['heap']) {
        $r->add('high', 'logs_memory', [], array_slice(array_merge($err['oom'], $err['heap']), 0, 20));
    }
    if ($err['sessid']) {
        $r->add('medium', 'logs_sessionid', [], array_slice($err['sessid'], 0, 10));
    }
    if (count($err['segv']) > 3) {
        $r->add('medium', 'logs_segfaults', ['count' => count($err['segv'])], array_slice($err['segv'], 0, 10));
    }
    if ($addon) {
        $r->add('medium', 'logs_pluginupload', [], array_slice($addon, 0, 20));
    }
    $r->note('logs_read', ['files' => count($files), 'lines' => number_format($scan)]);
    if (!$hit200 && !$bursts && !$iocips && !$err['oom'] && !$err['heap']) {
        $r->pass('logs_clean');
    }
}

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

// Moodle checks: version, config.php, file permissions, moodledata, database.

/**
 * True if Moodle $release (e.g. "4.5.10+") is older than the fix for its branch in $fixed.
 *
 * @param string $release
 * @param array $fixed
 * @return bool
 */
function ms_release_before(string $release, array $fixed): bool {
    if (!preg_match('/^(\d+)\.(\d+)(?:\.(\d+))?/', $release, $m)) {
        return false;
    }
    $mm = $m[1] . '.' . $m[2];
    $ver = $mm . '.' . ($m[3] ?? '0');
    $branches = [];
    foreach ($fixed as $f) {
        [$a, $b] = explode('.', $f);
        $branches[$a . '.' . $b] = $f;
        if ($a . '.' . $b === $mm) {
            return version_compare($ver, $f, '<');
        }
    }
    // Branch not listed: vulnerable if older than every fixed branch's major.minor and below the newest listed.
    $min = min(array_keys($branches));
    return version_compare($mm, $min, '<');
}

/**
 * Folder for downloaded clean copies of Moodle and plugins. It decides what counts as "official", so it
 * must belong to the engine's user alone: never a shared folder another account could fill first.
 *
 * Inside Moodle the plugin gives both folders ("cache" in moodledata, and "tempdir", a function that makes a
 * Moodle temporary folder), and the engine never uses the system's temporary folder.
 *
 * @param array $opts
 * @return string|null null when there is no safe folder: the caller skips the online check
 */
function ms_cache_dir(array $opts): ?string {
    static $fallback = null;
    $library = defined('SITESHIELD_LIBRARY');
    $d = '';
    if (!empty($opts['cache'])) {
        $d = rtrim((string) $opts['cache'], '/');
        @mkdir($d, 0700, true);
    } else if (!$library) {
        $uid = function_exists('posix_geteuid') ? posix_geteuid() : 0;
        $d = ms_is_root() ? '/var/cache/site-shield' : sys_get_temp_dir() . '/site-shield-cache-' . $uid;
        ms_secure_dir($d, 0700);
    }
    clearstatcache(true, $d);
    $st = $d === '' ? false : @lstat($d);
    $uid = function_exists('posix_geteuid') ? posix_geteuid() : ($st['uid'] ?? 0);
    // A folder the caller chose (the plugin uses its own folder in moodledata) only has to be ours; the shared.
    // Default must also be closed to everyone else.
    $closed = $st && (!empty($opts['cache']) ? !($st['mode'] & 0002) : !($st['mode'] & 0077));
    if ($st && !is_link($d) && is_dir($d) && $st['uid'] === $uid && $closed) {
        return $d;
    }
    // Someone else owns it or can read or write it: use a private folder for this run only.
    if ($library) {
        if (!is_callable($opts['tempdir'] ?? null)) {
            return null;
        }
        if ($fallback === null || !is_dir($fallback)) {
            $fallback = (string) $opts['tempdir']();
        }
        return $fallback;
    }
    if ($fallback === null) {
        $fallback = sys_get_temp_dir() . '/site-shield-' . bin2hex(random_bytes(8));
        @mkdir($fallback, 0700);
    }
    return $fallback;
}

/**
 * The moodledata folder to leave out of code scans, or '' to scan everything.
 *
 * moodledata is only skipped when it is outside the web root and Site Shield is sure where it is (root
 * enrolled it, or config.php sets it plainly and it holds Moodle's filedir). A config.php that claims
 * a code folder is moodledata must not hide that folder from the scan.
 *
 * @param MS_Moodle $m
 * @return string
 */
function ms_dataroot_skip(MS_Moodle $m): string {
    $real = realpath($m->dataroot()) ?: '';
    if ($real === '' || !is_dir($real) || ms_starts($real . '/', rtrim($m->webroot, '/') . '/')) {
        return '';
    }
    if ($m->enrolled !== null) {
        return $real;
    }
    $sure = !isset($m->uncertain_keys()['dataroot']) && is_dir($real . '/filedir');
    return $sure ? $real : '';
}

/**
 * Check the Moodle release against the latest security releases.
 *
 * @param MS_Report $r
 * @param MS_Moodle $m
 * @param array $opts
 * @param MS_DB|null $db
 */
function ms_check_version(MS_Report $r, MS_Moodle $m, array $opts, ?MS_DB $db): void {
    MS_CLI::section('Moodle version');
    $rel = $m->short_release();
    $branch = $m->branch;
    $r->meta['moodle_release'] = $m->release;
    $r->meta['moodle_branch'] = $branch;
    $info = MS_MOODLE_BRANCHES[$branch] ?? null;
    $latest = $info ? $info[0] : null;
    $supported = $info ? $info[1] : false;

    // Online: ask moodle.org which updates exist for this exact version (same API Moodle uses).
    if (empty($opts['offline']) && isset($m->version['version'])) {
        $url = 'https://download.moodle.org/api/1.3/updates.php?format=json&version=' . rawurlencode(
            (string) $m->version['version']
        ) . '&branch=' . rawurlencode($branch);
        $json = json_decode((string) ms_http_get($url, 20), true);
        if (is_array($json) && isset($json['updates'])) {
            $best = null;
            foreach (($json['updates']['core'] ?? []) as $u) {
                if ((int) ($u['maturity'] ?? 0) >= 200 && (string) ($u['branch'] ?? $branch) === $branch) {
                    if (
                        !$best || version_compare(
                            preg_replace('/[^\d.].*$/', '', $u['release']),
                            preg_replace('/[^\d.].*$/', '', $best['release']),
                            '>'
                        )
                    ) {
                        $best = $u;
                    }
                }
            }
            if ($best && preg_match('/^(\d+\.\d+(?:\.\d+)?)/', $best['release'], $mm)) {
                $latest = $mm[1];
            } else if ($best === null && $latest && version_compare(rtrim($rel, '+'), $latest, '<')) {
                $latest = rtrim($rel, '+'); // Moodle.org reports nothing newer: trust it.
            }
            $r->note('moodle_infolive');
        } else {
            $r->note('moodle_infobuiltin', ['date' => MS_DATA_DATE]);
        }
    }

    if (!$info) {
        $old = version_compare($rel, '4.5', '<');
        $r->add(
            $old ? 'critical' : 'info',
            $old ? 'moodle_outdated' : 'moodle_unknownbranch',
            ['release' => $m->release, 'branch' => $branch]
        );
    } else if (!$supported) {
        $r->add('high', 'moodle_unsupported', ['branch' => $info[2], 'release' => $m->release]);
    } else if ($latest && version_compare(rtrim($rel, '+'), $latest, '<')) {
        $r->add('high', 'moodle_update', ['current' => $rel, 'latest' => $latest, 'release' => $m->release]);
    } else {
        $r->pass('moodle_latest', ['release' => $m->release]);
    }

    // Specific 2026 issues that are only exploitable when a component is in use.
    if ($db) {
        $auth = (string) $db->config('auth');
        $repogoogle = $db->one("SELECT visible FROM {repository} WHERE type = 'googledocs'");
        if (ms_release_before($rel, ['5.1.4', '5.0.7', '4.5.11']) && $repogoogle !== null && (int) $repogoogle === 1) {
            $r->add('critical', 'moodle_googledrive');
        }
        if (ms_release_before($rel, ['5.1.4', '5.0.7', '4.5.11']) && preg_match('/(^|,)db(,|$)/', $auth)) {
            $r->add('high', 'moodle_authdb');
        }
        if (ms_release_before($rel, ['5.3.1', '5.2.5', '5.1.9', '4.5.16'])) {
            $enrol = (string) $db->config('enrol_plugins_enabled');
            if (preg_match('/(^|,)database(,|$)/', $enrol)) {
                $r->add('high', 'moodle_enroldatabase');
            }
        }
    }
}

/**
 * Check config.php for risky settings and code a reader cannot follow.
 *
 * @param MS_Report $r
 * @param MS_Moodle $m
 */
function ms_check_config(MS_Report $r, MS_Moodle $m): void {
    MS_CLI::section('config.php hardening');
    $c = $m->cfg;
    if (($c['disableupdateautodeploy'] ?? false) !== true) {
        $r->add('high', 'config_webinstall');
    } else {
        $r->pass('config_webinstalloff');
    }
    if (($c['preventexecpath'] ?? false) !== true) {
        $r->add('medium', 'config_execpaths');
    } else {
        $r->pass('config_execpathslocked');
    }
    $perm = $c['directorypermissions'] ?? null;
    if (is_int($perm) && ($perm & 0002)) {
        $r->add('medium', 'config_dirpermissions', ['mode' => sprintf('0%o', $perm)]);
    }
    if (!empty($c['debugdisplay']) || (isset($c['debug']) && (int) $c['debug'] >= 32767)) {
        $r->add('medium', 'config_debug');
    }
    $dr = $m->dataroot();
    if ($dr === '') {
        $r->note('config_nodataroot');
    } else {
        $real = realpath($dr) ?: $dr;
        if (ms_starts($real . '/', rtrim($m->webroot, '/') . '/')) {
            $r->add('critical', 'files_dataweb', ['path' => $real]);
        } else if (ms_starts($real . '/', rtrim($m->root, '/') . '/') && ms_dataroot_skip($m) === '') {
            $r->add('high', 'files_datacode', ['path' => $real, 'root' => $m->root]);
        }
    }
    // Config.php is read, never run. Report anything that could make Moodle's real settings differ from what was read.
    $uncertain = $m->uncertain_keys();
    if ($uncertain) {
        $ev = [];
        foreach ($uncertain as $k => $why) {
            $ev[] = ms_t('uncertain_key', ['setting' => '$CFG->' . $k, 'why' => $why]);
        }
        $r->add('high', 'config_uncertain', [], $ev);
    }
    $dyn = array_values(array_filter($m->cfgdynamic, function ($x) {
        return $x !== ms_t('dynamic_include'); // Reported on its own below.
    }));
    if ($dyn) {
        $r->add('high', 'config_dynamic', ['code' => ms_list(', ', $dyn)], $dyn);
    }
    // Things in config.php beyond the normal assignments.
    $hits = ms_scan_text($m->configtext, ['critical', 'high']);
    foreach ($hits as $h) {
        $r->add('critical', 'config_suspicious', ['what' => $h[2]], [$h[3]]);
    }
    if (preg_match_all('/(?:require|include)(?:_once)?\s*\(?\s*([^;]+);/', $m->configtext, $mm)) {
        foreach ($mm[1] as $inc) {
            if (!preg_match('#lib/setup\.php#', $inc)) {
                $r->add('medium', 'config_include', ['file' => trim($inc)], [trim($inc)]);
            }
        }
    }
}

/**
 * Check who owns and can write the Moodle code and moodledata.
 *
 * @param MS_Report $r
 * @param MS_Moodle $m
 */
function ms_check_permissions(MS_Report $r, MS_Moodle $m): void {
    MS_CLI::section('File permissions');
    $webuser = ms_web_user($m);
    $pw = function_exists('posix_getpwnam') ? @posix_getpwnam($webuser) : false;
    $wuid = $pw ? $pw['uid'] : -1;
    $wgid = $pw ? $pw['gid'] : -1;
    $dr = ms_dataroot_skip($m);
    $total = 0;
    $writable = 0;
    $worldw = 0;
    $examples = [];
    $skip = array_filter([$dr, $m->root . '/.git', $m->root . '/node_modules']);
    foreach (ms_walk($m->root, $skip) as $f) {
        $st = @lstat($f);
        if (!$st || is_link($f)) {
            continue; // A symlink's own mode is always 0777; its target is checked where it lives.
        }
        $total++;
        $mode = $st['mode'];
        $w = ($st['uid'] === $wuid && ($mode & 0200)) || ($st['gid'] === $wgid && ($mode & 0020)) || ($mode & 0002);
        if ($mode & 0002) {
            $worldw++;
        }
        if ($w) {
            $writable++;
            if (count($examples) < 5) {
                $examples[] = ms_rel($f, $m->root);
            }
        }
    }
    $r->meta['code_files'] = $total;
    if ($writable > 0) {
        $pct = $total ? round($writable * 100 / $total) : 0;
        $r->add(
            'high',
            'files_codewritable',
            ['writable' => $writable, 'total' => $total, 'percent' => $pct, 'user' => $webuser],
            $examples
        );
    } else {
        $r->pass('files_codereadonly');
    }
    if ($worldw > 0) {
        $r->add('medium', 'files_worldwritable', ['count' => $worldw]);
    }
    $cfgf = $m->root . '/config.php';
    $st = @stat($cfgf);
    if ($st) {
        if ($st['mode'] & 0004) {
            $r->add('medium', 'files_configreadable', ['user' => $webuser]);
        }
        if (($st['uid'] === $wuid && ($st['mode'] & 0200)) || ($st['mode'] & 0002)) {
            $r->add('high', 'files_configwritable', ['user' => $webuser]);
        }
    }
    if ($dr && is_dir($dr)) {
        $st = stat($dr);
        if ($st['mode'] & 0007) {
            $r->add('medium', 'files_dataopen', ['mode' => sprintf('%o', $st['mode'] & 0777), 'path' => $dr]);
        }
    }
}

// Code scanning helpers.

/**
 * Scan text with signatures. Returns list of [id, severity, description, place]; the last two are phrases.
 *
 * @param string $txt
 * @param array $levels
 * @return array
 */
function ms_scan_text(string $txt, array $levels): array {
    static $sigs = null;
    if ($sigs === null) {
        $sigs = ms_signatures();
    }
    $hits = [];
    if ($txt === '') {
        return $hits;
    }
    foreach ($sigs as [$id, $sev, $re, $desc]) {
        if (!in_array($sev, $levels, true)) {
            continue;
        }
        $res = @preg_match($re, $txt, $mm, PREG_OFFSET_CAPTURE);
        if ($res === false) {
            // A regex engine limit was hit: say so, rather than calling the file clean.
            $hits[] = ['scan-error', in_array('high', $levels, true) ? 'high' : $levels[0],
                ms_t('hit_scanerror', ['error' => preg_last_error_msg(), 'check' => $id]), ''];
            continue;
        }
        if ($res) {
            $off = $mm[0][1];
            $line = substr_count(substr($txt, 0, $off), "\n") + 1;
            $snip = trim(preg_replace('/\s+/', ' ', substr($txt, max(0, $off - 20), 140)));
            $hits[] = [$id, $sev, ms_t($desc), ms_t('hit_line', ['line' => $line, 'code' => $snip])];
        }
    }
    return $hits;
}

/**
 * Scan one file with signatures.
 *
 * @param string $f
 * @param array $levels
 * @param int $max
 * @return array
 */
function ms_scan_file(string $f, array $levels, int $max = 8388608): array {
    static $self = null;
    if ($self === null) {
        $self = (string) @sha1_file(__FILE__);
    }
    if (is_link($f) || !is_file($f)) {
        return []; // Links are reported where they are found, never followed.
    }
    $size = @filesize($f);
    // The scanner's own file holds the signatures it looks for; skip it only if it is byte-identical.
    if ($size > 100000 && $self !== '' && @sha1_file($f) === $self) {
        return [];
    }
    if ($size === false || !is_readable($f)) {
        ms_gap(ms_t('gap_file', ['path' => $f]));
        return [];
    }
    if ($size > $max) {
        // Too big to read whole: check the start and the end, where code usually sits, and say so.
        ms_gap(ms_t('gap_filesize', ['size' => round($size / 1048576, 1), 'path' => $f]));
        $tail = '';
        if (($h = @fopen($f, 'rb')) !== false) {
            @fseek($h, -min(1048576, $size), SEEK_END);
            $tail = (string) fread($h, 1048576);
            fclose($h);
        }
        return array_merge(ms_scan_text(ms_read($f, $max), $levels), ms_scan_text($tail, $levels));
    }
    $txt = ms_read($f, $max);
    if ($txt === '' && $size > 0) {
        ms_gap(ms_t('gap_file', ['path' => $f]));
    }
    return ms_scan_text($txt, $levels);
}

/**
 * Signature hits as evidence for a finding.
 *
 * @param array $hits
 * @return array phrases
 */
function ms_hit_evidence(array $hits): array {
    return array_map(function ($h) {
        return $h[3] ? ms_t('hit', ['what' => $h[2], 'where' => $h[3]]) : $h[2];
    }, $hits);
}

/**
 * Worst severity in a list of hits.
 *
 * @param array $hits
 * @return string
 */
function ms_worst(array $hits): string {
    $w = 'info';
    foreach ($hits as $h) {
        if (MS_Report::ORDER[$h[1]] < MS_Report::ORDER[$w]) {
            $w = $h[1];
        }
    }
    return $w;
}

// Moodledata checks.

/**
 * PHP files that Moodle itself writes into moodledata (caches, compiled templates, language packs).
 *
 * @return string[] regular expressions matched against the path relative to moodledata
 */
function ms_moodledata_generated(): array {
    return [
        '#^\.htaccess$#', '#^temp/\.htaccess$#',
        '#^(?:cache|localcache)/bootstrap\.php$#', '#^muc/config\.php$#',
        '#^localcache/mustache/[^/]+/[^/]+/__Mustache_[0-9a-f]{32}\.php$#',
        '#^(?:cache|localcache)/core_component\.php$#',
        '#^(?:cache|localcache)/hookcallbacks\.php$#',
        '#^localcache/di/CompiledContainer\.php$#',
        '#^lang/[a-z][a-z0-9_]*/[a-z][a-z0-9_]*\.php$#',
        '#^lang/[a-z][a-z0-9_]*/langconfig\.php$#',
    ];
}

/**
 * Whether a moodledata path is one Moodle rebuilds itself.
 *
 * @param string $rel path relative to moodledata
 * @return bool
 */
function ms_is_moodledata_generated(string $rel): bool {
    foreach (ms_moodledata_generated() as $re) {
        if (preg_match($re, $rel)) {
            return true;
        }
    }
    return false;
}

/**
 * Look for PHP and other planted files in moodledata.
 *
 * @param MS_Report $r
 * @param MS_Moodle $m
 * @param array $opts
 */
function ms_check_moodledata(MS_Report $r, MS_Moodle $m, array $opts): void {
    MS_CLI::section('moodledata');
    $dr = realpath($m->dataroot());
    if (!$dr || !is_dir($dr)) {
        $r->note('data_unreadable', ['path' => $m->dataroot()]);
        return;
    }
    $allowed = ms_moodledata_generated();
    $skip = [$dr . '/filedir', $dr . '/trashdir', $dr . '/sessions'];
    $deep = !empty($opts['deep']);
    if ($deep) {
        $skip = [];
    }
    $bad = [];
    $elf = [];
    $links = [];
    $count = 0;
    foreach (ms_walk($dr, $skip) as $f) {
        $count++;
        $rel = ms_rel($f, $dr);
        if (is_link($f)) {
            // Moodle never creates links in moodledata. A link to a root-only file is a way to make a root scan read it.
            $links[] = $rel . ' -> ' . (string) @readlink($f);
            continue;
        }
        $isfiledir = ms_starts($rel, 'filedir/') || ms_starts($rel, 'trashdir/');
        if (!$isfiledir && !is_link($f) && ms_head($f, 4) === "\x7fELF") {
            $elf[] = $rel;
            continue;
        }
        $phpish = ms_is_php_like($f);
        if ($isfiledir) {
            // Deep mode: uploaded content with PHP code inside.
            if (@filesize($f) < 2097152 && ms_contains(ms_head($f, 65536), '<?php')) {
                $hits = ms_scan_file($f, ['critical', 'high']);
                if ($hits) {
                    $bad[] = ['critical', $rel, $hits];
                }
            }
            continue;
        }
        if (!$phpish) {
            continue;
        }
        $ok = false;
        foreach ($allowed as $re) {
            if (preg_match($re, $rel)) {
                $ok = true;
                break;
            }
        }
        $txt = ms_read($f, 4194304);
        if ($ok) {
            $hits = ms_scan_text($txt, ['critical', 'high', 'medium']);
            // Structure checks for files Moodle includes and runs.
            if (
                preg_match('#^lang/#', $rel) && preg_match(
                    // phpcs:ignore moodle.Files.LineLength -- pattern kept on one line so it can be reviewed.
                    '/\b(?:eval|assert|system|exec|passthru|shell_exec|popen|proc_open|file_put_contents|fopen|include|require|curl_exec|base64_decode)\s*\(/i',
                    $txt,
                    $mm
                )
            ) {
                $hits[] = [
                    'lang-code',
                    'critical',
                    ms_t('hit_langcode', ['code' => $mm[0]]),
                    '',
                ];
            }
            if (
                ms_contains($rel, '__Mustache_') && !preg_match(
                    '/^<\?php\s+class __Mustache_[0-9a-f]{32} extends \\\\?Mustache[\\\\_]Template\b/',
                    $txt
                )
            ) {
                $hits[] = [
                    'mustache',
                    'critical',
                    ms_t('hit_mustache'),
                    '',
                ];
            }
            if (ms_ends($rel, 'hookcallbacks.php') && ($txt === '' || $txt[0] !== '{')) {
                $hits[] = [
                    'hookcache',
                    'critical',
                    ms_t('hit_hookcache'),
                    '',
                ];
            }
            if (
                ms_ends($rel, 'CompiledContainer.php') && !preg_match(
                    '/^<\?php\s+\/\*\*\s+\* This class has been auto-generated by PHP-DI\./',
                    $txt
                )
            ) {
                $hits[] = [
                    'dicache',
                    'critical',
                    ms_t('hit_dicache'),
                    '',
                ];
            }
            if (preg_match('#\.htaccess$#', $rel) && !preg_match('/^\s*deny from all/i', $txt)) {
                $hits[] = ['htaccess', 'high', ms_t('hit_htaccess'), ''];
            }
            if ($hits) {
                $bad[] = [ms_worst($hits), $rel, $hits];
            }
            continue;
        }
        $hits = ms_scan_text($txt, ['critical', 'high', 'medium']);
        $bad[] = [
            $hits ? 'critical' : 'high',
            $rel,
            $hits ?: [['php-in-data', 'high', ms_t('hit_phpindata'), '']],
        ];
    }
    foreach ($bad as [$sev, $rel, $hits]) {
        $ev = ms_hit_evidence($hits);
        $r->add($sev, 'moodledata_suspicious', ['file' => $rel], $ev);
    }
    if ($elf) {
        $r->add('critical', 'moodledata_programs', [], array_slice($elf, 0, 30));
    }
    if ($links) {
        $r->add('medium', 'moodledata_links', ['count' => count($links)], array_slice($links, 0, 30));
    }
    $r->meta['moodledata_files_checked'] = $count;
    if (!$bad && !$elf && !$links) {
        $r->pass($deep ? 'moodledata_cleandeep' : 'moodledata_clean');
    }
}

// Database checks.

/**
 * Check administrators, tokens and risky settings in the database.
 *
 * @param MS_Report $r
 * @param MS_Moodle $m
 * @param MS_DB $db
 * @param array $opts
 */
function ms_check_db(MS_Report $r, MS_Moodle $m, MS_DB $db, array $opts): void {
    MS_CLI::section('Moodle settings and accounts (database, read-only)');
    $days = (int) ($opts['days'] ?? 30);
    $since = time() - $days * 86400;

    // Site administrators.
    $ids = array_filter(array_map('intval', explode(',', (string) $db->config('siteadmins'))));
    if ($ids) {
        $in = implode(',', $ids);
        $admins = $db->all(
            "SELECT id, username, auth, suspended, deleted, timecreated, lastlogin, lastip FROM {user} WHERE id IN ($in)"
        );
        $list = [];
        $new = [];
        foreach ($admins as $a) {
            $r->user((int) $a['id'], (string) $a['username'], (string) $a['lastip']);
            $list[] = $a['lastlogin'] ? ms_t('admin', [
                'user' => $a['username'],
                'auth' => $a['auth'],
                'date' => date('Y-m-d', (int) $a['lastlogin']),
                'ip' => $a['lastip'],
            ]) : ms_t('admin_nologin', ['user' => $a['username'], 'auth' => $a['auth']]);
            if ((int) $a['timecreated'] > $since) {
                $new[] = ms_t('admin_created', ['user' => $a['username'], 'date' => date('Y-m-d H:i', (int) $a['timecreated'])]);
            }
        }
        $r->meta['site_admins'] = array_map('tool_siteshield\engine\ms_render', $list);
        if ($new) {
            $r->add('high', 'accounts_newadmins', ['days' => $days], $new);
        }
        if (count($admins) > 3) {
            $r->add('low', 'accounts_manyadmins', ['count' => count($admins)], $list);
        }
    }
    // Recently installed plugins (from Moodle's own upgrade log).
    $inst = $db->all(
        "SELECT plugin, version, timemodified FROM {upgrade_log} WHERE info = 'Plugin installed' AND timemodified > ? ORDER BY "
            . "timemodified DESC",
        [$since]
    );
    $coreinst = (int) $db->one("SELECT MIN(timemodified) FROM {upgrade_log} WHERE info = 'Core installed'");
    $inst = array_filter($inst, function ($x) use ($coreinst) {
        return (int) $x['timemodified'] > $coreinst + 3600;
    });
    if ($inst) {
        $ev = array_map(function ($x) {
            return ms_t('plugin_installed', [
                'plugin' => $x['plugin'],
                'version' => $x['version'],
                'date' => date('Y-m-d H:i', (int) $x['timemodified']),
            ]);
        }, $inst);
        $r->add('medium', 'plugins_recent', ['count' => count($ev), 'days' => $days], $ev);
    }

    // Program paths that Moodle runs (CVE-2026-26046 and friends).
    $paths = [];
    foreach (['pathtophp', 'pathtodu', 'aspellpath', 'pathtodot', 'pathtogs', 'pathtopdftoppm', 'pathtopython'] as $k) {
        $v = $m->cfg[$k] ?? $db->config($k);
        if ($v) {
            $paths[$k] = (string) $v;
        }
    }
    foreach (
        $db->all("SELECT plugin, name, value FROM {config_plugins} WHERE (plugin = 'filter_tex' AND name LIKE 'path%') OR (plugin "
            . "= 'antivirus_clamav' AND name = 'pathtoclam') OR (plugin = 'assignfeedback_editpdf' AND name = 'gspath') OR (plugin "
                . "= "
            . "'fileconverter_unoconv' AND name = 'pathtounoconv')") as $row
    ) {
        if ($row['value'] !== '') {
            $paths[$row['plugin'] . '/' . $row['name']] = $row['value'];
        }
    }
    foreach ($paths as $k => $v) {
        if (
            preg_match('/[;&|\x60$<>(){}\n\\\\]|\s-/', $v) || preg_match('#^(/tmp|/dev/shm|/var/tmp)#', $v) || (
                $m->dataroot() && ms_starts($v, $m->dataroot())
            )
        ) {
            $r->add('critical', 'settings_programpath', ['setting' => $k, 'value' => $v], [$k . ' = ' . $v]);
        }
    }

    // TeX filter + ImageMagick (CVE-2026-26046).
    $tex = $db->one("SELECT active FROM {filter_active} WHERE filter = 'tex' AND contextid = 1");
    if ($tex !== null && (int) $tex === 1) {
        $conv = $paths['filter_tex/pathconvert'] ?? '';
        $r->add($conv ? 'medium' : 'low', $conv ? 'settings_teximagemagick' : 'settings_tex');
    }

    // Who can restore course backups (CVE-2026-26045: crafted .mbz restore leads to code execution).
    $caps = $db->all(
        "SELECT DISTINCT r.shortname FROM {role_capabilities} rc JOIN {role} r ON r.id = rc.roleid WHERE rc.capability IN "
            . "('moodle/restore:restorecourse','moodle/restore:uploadfile','moodle/restore:restoreactivity') AND rc.permission = 1 "
                . "AND "
            . "rc.contextid = 1"
    );
    $roles = array_column($caps, 'shortname');
    if ($roles) {
        $in = implode(',', array_fill(0, count($roles), '?'));
        $users = (int) $db->one(
            // phpcs:ignore moodle.Files.LineLength -- pattern kept on one line so it can be reviewed.
            "SELECT COUNT(DISTINCT ra.userid) FROM {role_assignments} ra JOIN {role} r ON r.id = ra.roleid WHERE r.shortname IN ($in)",
            $roles
        );
        $sev = $users > 25 ? 'medium' : 'low';
        if ($users > 0) {
            $r->add($sev, 'settings_restore', ['count' => $users, 'roles' => implode(', ', $roles)]);
        }
    }

    // Web service tokens that give admin-level API access.
    if ((int) $db->config('enablewebservices') === 1 && $ids) {
        $in = implode(',', $ids);
        $tok = $db->all(
            // phpcs:ignore moodle.Files.LineLength -- pattern kept on one line so it can be reviewed.
            "SELECT t.id, u.id AS userid, u.username, t.iprestriction, t.validuntil, t.timecreated, t.lastaccess FROM {external_tokens} t JOIN {user} u ON u.id = t.userid WHERE t.userid IN ($in) AND t.tokentype = 0"
        );
        $ev = [];
        foreach ($tok as $t) {
            $r->user((int) $t['userid'], (string) $t['username']);
            $ev[] = ms_t('token', [
                'id' => $t['id'],
                'user' => $t['username'],
                'created' => date('Y-m-d', (int) $t['timecreated']),
                'iplimit' => $t['iprestriction'] ?: ms_t('token_noiplimit'),
                'expires' => (int) $t['validuntil'] ? date('Y-m-d', (int) $t['validuntil']) : ms_t('token_neverexpires'),
            ]);
        }
        if ($ev) {
            $r->add('high', 'accounts_admintokens', ['count' => count($ev)], $ev);
        }
    }

    // Login protection (credential stuffing hit Moodle sites worldwide in 2025).
    if ((int) $db->config('lockoutthreshold') === 0) {
        $r->add('low', 'settings_lockout');
    }
    $mfa = $db->config('enabled', 'tool_mfa');
    if ((int) $mfa !== 1) {
        $r->add('medium', 'accounts_nomfa');
    }
    if ((int) $db->config('cronclionly') !== 1) {
        $r->add('low', 'settings_webcron');
    }
    $dbg = (int) $db->config('debug');
    if ($dbg >= 32767 && (int) $db->config('debugdisplay') === 1) {
        $r->add('medium', 'settings_debug');
    }
    $av = (string) $db->config('antiviruses');
    if ($av === '') {
        $r->add('low', 'settings_noantivirus');
    }
    $r->pass('settings_dbdone', ['count' => count($ids)]);
}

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

// Extra Moodle and server checks.

/**
 * Accounts, roles, authentication and session settings that open a way in.
 *
 * @param MS_Report $r
 * @param MS_Moodle $m
 * @param MS_DB $db
 */
function ms_check_moodle_access(MS_Report $r, MS_Moodle $m, MS_DB $db): void {
    MS_CLI::section('Authentication, roles and sessions');
    $auths = array_filter(array_map('trim', explode(',', (string) $db->config('auth'))));
    if (in_array('none', $auths, true)) {
        $r->add('critical', 'accounts_noauth');
    }
    $known = [
        'manual',
        'nologin',
        'email',
        'oauth2',
        'saml2',
        'ldap',
        'cas',
        'db',
        'lti',
        'mnet',
        'shibboleth',
        'webservice',
        'none',
    ];
    $odd = array_diff($auths, $known);
    if ($odd) {
        $r->add('medium', 'accounts_oddauth', ['plugins' => implode(', ', $odd)], array_values($odd));
    }
    $register = (string) $db->config('registerauth');
    if ($register !== '') {
        $captcha = (string) $db->config('recaptchapublickey') !== '';
        $r->add(
            $captcha ? 'low' : 'medium',
            $captcha ? 'accounts_selfregistercaptcha' : 'accounts_selfregister',
            ['method' => $register]
        );
    }
    if ((int) $db->config('autologinguests') === 1) {
        $r->add('low', 'accounts_autoguest');
    }
    $www = (string) ($m->cfg['wwwroot'] ?? '');
    if (ms_starts($www, 'https://')) {
        $secure = $m->cfg['cookiesecure'] ?? $db->config('cookiesecure');
        if ((string) $secure === '0') {
            $r->add('medium', 'sessions_insecurecookie');
        }
    }
    if ((string) ($m->cfg['cookiehttponly'] ?? $db->config('cookiehttponly')) === '0') {
        $r->add('medium', 'sessions_scriptcookie');
    }
    if ((int) $db->config('allowframembedding') === 1) {
        $r->add('low', 'sessions_framing');
    }
    // Dangerous capabilities given to everyday roles.
    $risky = ['moodle/site:config', 'moodle/role:assign', 'moodle/role:manage', 'moodle/role:override', 'moodle/user:loginas',
        'moodle/user:update', 'moodle/user:create', 'moodle/webservice:createtoken', 'tool/installaddon:installaddons',
        'moodle/site:uploadusers', 'moodle/restore:restorecourse', 'moodle/site:approvecourse'];
    $marks = implode(',', array_fill(0, count($risky), '?'));
    $rows = $db->all("SELECT r.shortname, r.archetype, rc.capability FROM {role_capabilities} rc JOIN {role} r ON r.id = rc.roleid
        WHERE rc.permission = 1 AND rc.contextid = 1 AND rc.capability IN ($marks)
        AND r.archetype IN ('user', 'guest', 'frontpage', 'student')", $risky);
    if ($rows) {
        $r->add(
            'critical',
            'accounts_riskyroles',
            [],
            array_map(function ($x) {
                return $x['shortname'] . ': ' . $x['capability'];
            }, $rows)
        );
    }
    $loginas = $db->all("SELECT r.shortname FROM {role_capabilities} rc JOIN {role} r ON r.id = rc.roleid
        WHERE rc.permission = 1 AND rc.capability = 'moodle/user:loginas' AND rc.contextid = 1 AND r.archetype <> 'manager'");
    if ($loginas) {
        $r->add('medium', 'accounts_loginas', [], array_column($loginas, 'shortname'));
    }
    // Web services: tokens that never expire and tokens unused for months.
    if ((int) $db->config('enablewebservices') === 1) {
        $never = (int) ($db->one("SELECT COUNT(1) AS n FROM {external_tokens} WHERE validuntil = 0 AND tokentype = 0")['n'] ?? 0);
        $stale = (int) ($db->one(
            'SELECT COUNT(1) AS n FROM {external_tokens} WHERE tokentype = 0 AND (lastaccess IS NULL OR lastaccess < ?)',
            [time() - 180 * 86400]
        )['n'] ?? 0);
        if ($never > 0 || $stale > 0) {
            $r->add('medium', 'accounts_oldtokens', ['never' => $never, 'stale' => $stale]);
        }
    }
    // Scheduled tasks that were changed from their defaults or set to run very often.
    $custom = $db->all('SELECT classname FROM {task_scheduled} WHERE customised = 1');
    if ($custom) {
        $r->add(
            'info',
            'settings_customtasks',
            ['count' => count($custom)],
            array_slice(array_column($custom, 'classname'), 0, 30)
        );
    }
}

/**
 * Backups, dumps, environment files and old copies of config.php that the web server may hand out.
 *
 * @param MS_Report $r
 * @param MS_Moodle $m
 */
function ms_check_exposed_files(MS_Report $r, MS_Moodle $m): void {
    MS_CLI::section('Files the web server could hand out');
    $web = rtrim($m->webroot, '/');
    $bad = [];
    $critical = [];
    // phpcs:ignore moodle.Files.LineLength -- pattern kept on one line so it can be reviewed.
    $pattern = '/(\.(sql|sql\.gz|sql\.bz2|sql\.zip|dump|bak|old|orig|save|swp|tar|tar\.gz|tgz|zip|7z|rar|log)$|^\.env(\..*)?$|^config\.php.+$|'
        . '~$)/i';
    $dr = ms_dataroot_skip($m);
    foreach (ms_walk($web, array_filter([$dr, $web . '/node_modules', $web . '/.git'])) as $f) {
        $rel = ms_rel($f, $web);
        if (substr_count($rel, '/') > 3) {
            continue;
        }
        $b = basename($f);
        $depth = substr_count($rel, '/');
        if (
            (preg_match('/^(adminer[\w.-]*|phpmyadmin)\.php$/i', $b) && $depth <= 1 && !ms_starts($rel, 'local/adminer/'))
                || (preg_match('/^(phpinfo|info|test)\.php$/i', $b) && $depth === 0)
        ) {
            $critical[] = $rel;
        } else if (
            preg_match($pattern, $b) && !preg_match('#(^|/)(tests?|fixtures|amd|yui|lib/[^/]+/tests)/#', $rel)
                && !preg_match('#^(public/)?lib/dml/[a-z_]+\.sql$#', $rel)
        ) {
            $bad[] = $rel;
        }
    }
    if (is_dir($web . '/.git')) {
        $r->add('medium', 'files_git');
    }
    if ($critical) {
        $r->add('critical', 'files_tools', [], $critical);
    }
    if ($bad) {
        $r->add('high', 'files_backups', ['count' => count($bad)], array_slice($bad, 0, 40));
    } else {
        $r->pass('files_nobackups');
    }
}

/**
 * Disk space, operating system support and network services that should not face the internet.
 *
 * @param MS_Report $r
 * @param MS_Moodle $m
 */
function ms_check_server_health(MS_Report $r, MS_Moodle $m): void {
    MS_CLI::section('Server health');
    $dr = $m->dataroot();
    if ($dr !== '' && is_dir($dr)) {
        $free = @disk_free_space($dr);
        $total = @disk_total_space($dr);
        if ($free !== false && $total) {
            $pct = $free / $total * 100;
            if ($pct < 3) {
                $r->add('high', 'server_diskfull', ['percent' => round($pct, 1)]);
            } else if ($pct < 10) {
                $r->add('medium', 'server_disklow', ['percent' => round($pct, 1)]);
            }
        }
    }
    if (is_readable('/etc/os-release')) {
        $os = parse_ini_file('/etc/os-release') ?: [];
        $id = strtolower((string) ($os['ID'] ?? ''));
        $ver = (string) ($os['VERSION_ID'] ?? '');
        $eol = ['ubuntu' => '22.04', 'debian' => '11', 'centos' => '99', 'rhel' => '8', 'rocky' => '8', 'almalinux' => '8'];
        $name = (string) ($os['PRETTY_NAME'] ?? ($id . ' ' . $ver));
        if ($id === 'centos' || (isset($eol[$id]) && $ver !== '' && version_compare($ver, $eol[$id], '<'))) {
            $r->add('high', 'server_osold', ['system' => $name]);
        }
    }
    $ss = ms_cmd('ss -ltnH');
    if ($ss !== '') {
        $services = [6379 => 'Redis', 11211 => 'Memcached', 5432 => 'PostgreSQL', 3306 => 'MySQL/MariaDB', 9200 => 'Elasticsearch',
            27017 => 'MongoDB', 2375 => 'Docker API'];
        $open = [];
        foreach (explode("\n", $ss) as $line) {
            if (preg_match('/\s(0\.0\.0\.0|\*|\[::\]):(\d+)\s/', $line, $mm) && isset($services[(int) $mm[2]])) {
                $open[$mm[2]] = ms_t('service', ['name' => $services[(int) $mm[2]], 'port' => $mm[2]]);
            }
        }
        if ($open) {
            $r->add('high', 'server_openservices', [], array_values($open));
        }
    }
}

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

// Code integrity: compare the site's code with a clean copy of the same Moodle
// release, then verify third-party plugins against the Moodle plugins directory.

/**
 * Locate or fetch a clean copy of this Moodle release. Returns its root dir or null.
 *
 * @param MS_Moodle $m
 * @param array $opts
 * @param MS_Report $r
 * @return string|null
 */
function ms_reference(MS_Moodle $m, array $opts, MS_Report $r): ?string {
    if (!empty($opts['reference'])) {
        $ref = rtrim($opts['reference'], '/');
        if (is_file($ref . '/version.php') || is_file($ref . '/public/version.php')) {
            return $ref;
        }
        $r->note('code_badreference', ['path' => $ref]);
    }
    if (!empty($opts['offline'])) {
        return null;
    }
    if (!preg_match('/^(\d+\.\d+)(?:\.(\d+))?/', $m->release, $mm)) {
        return null;
    }
    $tag = 'v' . $mm[1] . '.' . ($mm[2] ?? '0');
    $cachedir = ms_cache_dir($opts);
    if ($cachedir === null) {
        $r->note('code_noreference', ['tag' => $tag]);
        return null;
    }
    $cache = $cachedir . '/moodle-' . $tag;
    if (is_file($cache . '/.complete')) {
        return $cache;
    }
    MS_CLI::say(
        '  Downloading clean Moodle ' . $tag . ' from github.com/moodle/moodle to compare files (one time, about 100 MB)...'
    );
    @mkdir($cache, 0700, true);
    $tgz = $cache . '.tar.gz';
    $ok = false;
    if (ms_which('tar') && ms_http_get('https://codeload.github.com/moodle/moodle/tar.gz/refs/tags/' . $tag, 900, $tgz)) {
        ms_cmd('tar -xzf ' . escapeshellarg($tgz) . ' -C ' . escapeshellarg($cache) . ' --strip-components=1');
        @unlink($tgz);
        $ok = is_file($cache . '/version.php') || is_file($cache . '/public/version.php');
    }
    if (!$ok && class_exists('ZipArchive')) {
        // Inside Moodle there is no shell: fetch the ZIP of the same tag and unpack it with PHP.
        $zipf = $cache . '.zip';
        if (ms_http_get('https://codeload.github.com/moodle/moodle/zip/refs/tags/' . $tag, 900, $zipf)) {
            $ok = ms_extract_zip($zipf, $cache, true, 60000, 1536 * 1024 * 1024)
                && (is_file($cache . '/version.php') || is_file($cache . '/public/version.php'));
        }
        @unlink($zipf);
    }
    if (!$ok && ms_which('git')) {
        ms_cmd(
            'rm -rf ' . escapeshellarg($cache) . ' && git -c advice.detachedHead=false clone -q --depth 1 --branch '
                . escapeshellarg($tag) . ' https://github.com/moodle/moodle.git ' . escapeshellarg($cache) . ' && rm -rf '
                . escapeshellarg($cache . '/.git')
        );
        $ok = is_file($cache . '/version.php') || is_file($cache . '/public/version.php');
    }
    if (!$ok) {
        $r->note('code_noreference', ['tag' => $tag]);
        return null;
    }
    touch($cache . '/.complete');
    return $cache;
}

/**
 * Unpack a ZIP safely: regular files only, no absolute or parent paths, no links, and limits on the number
 * of files and their total size (a small archive can expand to fill the disk).
 *
 * @param string $zipf the archive
 * @param string $dest folder to unpack into
 * @param bool $strip drop the single top-level folder
 * @param int $maxfiles
 * @param int $maxbytes total uncompressed size allowed
 * @return bool
 */
function ms_extract_zip(string $zipf, string $dest, bool $strip, int $maxfiles, int $maxbytes): bool {
    $z = new \ZipArchive();
    if ($z->open($zipf) !== true) {
        return false;
    }
    if ($z->numFiles > $maxfiles) {
        $z->close();
        return false;
    }
    $total = 0;
    for ($i = 0; $i < $z->numFiles; $i++) {
        $st = $z->statIndex($i);
        $total += (int) ($st['size'] ?? 0);
        if ($total > $maxbytes) {
            $z->close();
            return false;
        }
    }
    @mkdir($dest, 0700, true);
    for ($i = 0; $i < $z->numFiles; $i++) {
        $name = (string) $z->getNameIndex($i);
        $z->getExternalAttributesIndex($i, $os, $attr);
        $islink = $os === \ZipArchive::OPSYS_UNIX && (($attr >> 16) & 0170000) === 0120000;
        if (
            $name === '' || $islink || ms_contains($name, '..') || $name[0] === '/' || ms_contains($name, '\\')
                || substr($name, -1) === '/'
        ) {
            continue;
        }
        if ($strip) {
            $cut = strpos($name, '/');
            if ($cut === false) {
                continue;
            }
            $name = substr($name, $cut + 1);
            if ($name === '') {
                continue;
            }
        }
        $out = $dest . '/' . $name;
        @mkdir(dirname($out), 0700, true);
        $in = $z->getStream($z->getNameIndex($i));
        $fh = $in ? @fopen($out, 'xb') : false;
        if (!$in || !$fh) {
            continue;
        }
        stream_copy_to_stream($in, $fh, $maxbytes);
        fclose($fh);
        fclose($in);
    }
    $z->close();
    return true;
}

/**
 * Use the clean copy's own list of standard plugins, not the site's (which an attacker can edit to
 * make a planted plugin look like part of Moodle).
 *
 * @param MS_Moodle $m
 * @param string $ref
 * @return void
 */
function ms_use_reference_plugin_list(MS_Moodle $m, string $ref): void {
    foreach ([$ref . '/lib/plugins.json', $ref . '/public/lib/plugins.json'] as $pj) {
        $p = json_decode(ms_read($pj, 4194304), true);
        if (is_array($p['standard'] ?? null)) {
            $m->standard = $p['standard'];
            return;
        }
    }
}

/**
 * Map of rel path => [size, path] for every file under $root (minus skips).
 *
 * @param string $root
 * @param array $skip
 * @return array
 */
function ms_index(string $root, array $skip): array {
    $idx = [];
    foreach (ms_walk($root, $skip) as $f) {
        $idx[ms_rel($f, $root)] = $f;
    }
    return $idx;
}

/**
 * Whether two files have different content.
 *
 * @param string $a
 * @param string $b
 * @return bool
 */
function ms_files_differ(string $a, string $b): bool {
    if (is_link($a) || is_link($b)) {
        return !(is_link($a) && is_link($b) && readlink($a) === readlink($b));
    }
    $sa = @filesize($a);
    $sb = @filesize($b);
    if ($sa !== $sb) {
        return true;
    }
    return sha1_file($a) !== sha1_file($b);
}

/**
 * Compare the Moodle code with a clean copy of the same release.
 *
 * @param MS_Report $r
 * @param MS_Moodle $m
 * @param array $opts
 */
function ms_check_integrity(MS_Report $r, MS_Moodle $m, array $opts): void {
    MS_CLI::section('Moodle code integrity');
    $ref = ms_reference($m, $opts, $r);
    if ($ref) {
        ms_use_reference_plugin_list($m, $ref);
    } else {
        $r->note('code_ownlist');
    }
    $plugins = $m->plugins();
    foreach ($m->rejectedtypes as $type => $rel) {
        $r->add('high', 'plugins_typeoutside', ['type' => $type, 'folder' => $rel]);
    }
    foreach ($m->linkedplugins as $pd) {
        $r->add(
            'high',
            'plugins_link',
            ['folder' => ms_rel($pd, $m->root), 'target' => (string) @readlink($pd)],
            [$pd]
        );
    }
    $addon = [];
    foreach ($plugins as $comp => $p) {
        if (!$p['standard']) {
            $addon[$comp] = $p;
        }
    }
    $r->meta['addon_plugins'] = array_keys($addon);

    // Known-bad and suspicious directories first.
    foreach (MS_IOC_DIRS as $rel => $why) {
        if (is_dir($m->webroot . '/' . $rel)) {
            $r->add('critical', 'plugins_backdoor', ['folder' => $rel, 'why' => ms_t($why)], [$m->webroot . '/' . $rel]);
        }
    }
    foreach (MS_REVIEW_DIRS as $rel => $why) {
        if (is_dir($m->webroot . '/' . $rel)) {
            $r->add('medium', 'plugins_review', ['folder' => $rel, 'why' => ms_t($why)], [$m->webroot . '/' . $rel]);
        }
    }
    foreach ($addon as $comp => $p) {
        if (!is_file($p['dir'] . '/version.php')) {
            $r->add('high', 'plugins_noversion', ['folder' => ms_rel($p['dir'], $m->root)], [$p['dir']]);
        }
    }

    // Exclusions: data inside the code tree, VCS, node modules, add-on plugin folders (handled separately).
    $dr = ms_dataroot_skip($m);
    $skip = array_filter([$dr, $m->root . '/.git', $m->root . '/node_modules', $m->webroot . '/node_modules']);
    $addondirs = array_map(function ($p) {
        return $p['dir'];
    }, $addon);
    $skip = array_merge($skip, array_values($addondirs));

    $plus = ms_contains($m->release, '+');
    $site = ms_index($m->root, $skip);
    $added = [];
    $modified = [];
    $scanned = 0;
    $sigfound = [];
    if ($ref) {
        $refskip = [$ref . '/.git', $ref . '/node_modules'];
        $refidx = ms_index($ref, $refskip);
        // Moodle's release packages include composer's vendor/ folder; the GitHub tag does not.
        $refvendor = is_dir($ref . '/vendor');
        $vendor = [];
        foreach ($site as $rel => $abs) {
            if ($rel === 'config.php' || $rel === '.complete') {
                continue;
            }
            if (!$refvendor && ms_starts($rel, 'vendor/')) {
                $vendor[$rel] = $abs;
                continue;
            }
            if (!isset($refidx[$rel])) {
                $added[$rel] = $abs;
            } else if (ms_files_differ($abs, $refidx[$rel])) {
                $modified[$rel] = $abs;
            }
        }
        foreach ($vendor as $rel => $abs) {
            if (ms_is_php_like($abs) && ($hits = ms_scan_file($abs, ['critical', 'high']))) {
                $sigfound[$rel] = $hits;
            }
        }
        if ($vendor) {
            $r->note('code_vendor', ['count' => count($vendor)]);
        }
        $r->meta['integrity_reference'] = $ref;
        $r->meta['integrity_files_compared'] = count($site);
        // Added / modified files get the full signature set.
        foreach ($added + $modified as $rel => $abs) {
            if (!ms_is_php_like($abs) && !preg_match('/\.(js|sh|py|pl|cgi)$/', $rel) && ms_head($abs, 4) !== "\x7fELF") {
                continue;
            }
            $scanned++;
            $hits = ms_scan_file($abs, ['critical', 'high', 'medium', 'low']);
            if (ms_head($abs, 4) === "\x7fELF") {
                $hits[] = ['elf', 'critical', ms_t('hit_elf'), ''];
            }
            if ($hits) {
                $sigfound[$rel] = $hits;
            }
        }
        $addedphp = array_filter(array_keys($added), function ($rel) {
            return ms_is_php_like($rel);
        });
        $modphp = array_filter(array_keys($modified), function ($rel) {
            return ms_is_php_like($rel);
        });
        foreach ($sigfound as $rel => $hits) {
            $sev = ms_worst($hits);
            $code = isset($added[$rel]) ? 'code_coreadded' : (isset($vendor[$rel]) ? 'code_corelibrary' : 'code_corechanged');
            $ev = ms_hit_evidence($hits);
            $r->add(
                $sev === 'low' ? 'medium' : $sev,
                $code,
                ['file' => $rel, 'release' => $m->short_release()],
                $ev
            );
        }
        $overrides = array_filter($addedphp, function ($rel) {
            return in_array(basename($rel), ['.user.ini', '.htaccess', 'php.ini'], true);
        });
        $addedclean = array_values(array_diff($addedphp, array_keys($sigfound), $overrides));
        $modclean = array_values(array_diff($modphp, array_keys($sigfound)));
        if ($addedclean) {
            $r->add(
                $plus ? 'medium' : 'high',
                $plus ? 'code_addedfilesweekly' : 'code_addedfiles',
                ['count' => count($addedclean)] + ($plus ? ['build' => $m->release, 'release' => $m->short_release()] : []),
                array_slice($addedclean, 0, 40)
            );
        }
        if ($modclean) {
            $r->add(
                $plus ? 'low' : 'high',
                $plus ? 'code_changedfilesweekly' : 'code_changedfiles',
                ['count' => count($modclean)] + ($plus ? ['build' => $m->release] : []),
                array_slice($modclean, 0, 40)
            );
        }
        $otheradded = array_diff(array_keys($added), $addedphp);
        $hidden = array_filter($otheradded, function ($rel) {
            return (bool) preg_match(
                // phpcs:ignore moodle.Files.LineLength -- pattern kept on one line so it can be reviewed.
                '#(^|/)\.(?!git|github|eslint|stylelint|jshint|shifter|nvmrc|grunt|travis|upgradenotes|editorconfig|gherkin|phpcs)#',
                $rel
            );
        });
        if ($hidden) {
            $r->add(
                'medium',
                'code_hiddenfiles',
                ['count' => count($hidden)],
                array_slice(array_values($hidden), 0, 30)
            );
        }
        if (!$sigfound && !$addedclean && !$modclean) {
            $r->pass('code_matches', ['release' => $m->short_release(), 'count' => count($site)]);
        }
    } else {
        // No reference: signature scan of all code (high-confidence signatures only).
        foreach ($site as $rel => $abs) {
            if (!ms_is_php_like($abs) || $rel === 'config.php') {
                continue;
            }
            $scanned++;
            $hits = ms_scan_file($abs, ['critical', 'high']);
            if ($hits) {
                $sigfound[$rel] = $hits;
            }
        }
        foreach ($sigfound as $rel => $hits) {
            $ev = ms_hit_evidence($hits);
            $r->add(ms_worst($hits), 'code_suspicious', ['file' => $rel], $ev);
        }
        if (!$sigfound) {
            $r->pass('code_nopatterns', ['count' => $scanned]);
        }
    }

    // Web-server override files anywhere in the web root.
    foreach ($site as $rel => $abs) {
        $b = basename($rel);
        if ($b === '.user.ini' || $b === '.htaccess' || $b === 'php.ini') {
            $txt = ms_read($abs, 1048576);
            if (
                preg_match(
                    // phpcs:ignore moodle.Files.LineLength -- pattern kept on one line so it can be reviewed.
                    '/auto_(?:prepend|append)_file|AddType\s+application\/x-httpd-php|AddHandler\s+\S*php|SetHandler\s+\S*php|php_value\s+auto_/i',
                    $txt,
                    $mm
                )
            ) {
                $r->add('critical', 'code_override', ['file' => $rel, 'code' => $mm[0]], [$abs]);
            } else if ($b !== '.htaccess' && !ms_starts($rel, 'vendor/')) {
                $r->add('medium', 'code_phpini', ['file' => $rel], [$abs]);
            }
        }
    }

    ms_check_addons($r, $m, $addon, $opts);
}

/**
 * Verify add-on plugins: compare with the official ZIP from moodle.org where possible, else signature scan.
 *
 * @param MS_Report $r
 * @param MS_Moodle $m
 * @param array $addon
 * @param array $opts
 */
function ms_check_addons(MS_Report $r, MS_Moodle $m, array $addon, array $opts): void {
    if (!$addon) {
        return;
    }
    MS_CLI::section('Add-on plugins (' . count($addon) . ')');
    $pluglist = null;
    if (empty($opts['offline'])) {
        $cachedir = ms_cache_dir($opts);
        $cachef = $cachedir . '/pluglist.json';
        if ($cachedir !== null && (!is_file($cachef) || filemtime($cachef) < time() - 86400)) {
            $json = ms_http_get('https://download.moodle.org/api/1.3/pluglist.php', 120);
            if ($json && json_decode($json, true)) {
                file_put_contents($cachef, $json);
            }
        }
        if ($cachedir !== null && is_file($cachef)) {
            $pl = json_decode((string) file_get_contents($cachef), true);
            foreach (($pl['plugins'] ?? []) as $p) {
                if (!empty($p['component'])) {
                    $pluglist[$p['component']] = $p;
                }
            }
        }
        if ($pluglist === null) {
            $r->note('plugins_nodirectory');
        }
    }
    $unknown = [];
    $verified = 0;
    $limit = (int) ($opts['max-plugin-downloads'] ?? 60);
    foreach ($addon as $comp => $p) {
        $vtext = ms_read($p['dir'] . '/version.php', 1048576);
        $pv = MS_Moodle::parse_assignments($vtext, 'plugin');
        $declared = (string) ($pv['component'] ?? '');
        $version = (string) ($pv['version'] ?? '');
        if ($declared !== '' && $declared !== $comp) {
            $r->add(
                'high',
                'plugins_wrongname',
                ['folder' => ms_rel($p['dir'], $m->root), 'declared' => $declared, 'expected' => $comp],
                [$p['dir']]
            );
        }
        $official = null;
        if ($pluglist !== null) {
            $entry = $pluglist[$comp] ?? null;
            if (!$entry) {
                $unknown[] = $comp;
            } else {
                foreach (($entry['versions'] ?? []) as $ver) {
                    if ((string) ($ver['version'] ?? '') === $version && !empty($ver['downloadurl'])) {
                        $official = $ver;
                    }
                }
                if (!$official) {
                    $r->add('low', 'plugins_unpublished', ['plugin' => $comp, 'version' => $version]);
                }
            }
        }
        $diffs = null;
        if ($official && $limit-- > 0 && class_exists('ZipArchive')) {
            $diffs = ms_compare_plugin_zip(
                $p['dir'],
                $comp,
                $version,
                $official['downloadurl'],
                $opts,
                (string) ($official['downloadmd5'] ?? '')
            );
        }
        if (is_array($diffs)) {
            $verified++;
            foreach ($diffs as [$rel, $kind]) {
                $abs = $p['dir'] . '/' . $rel;
                if (!ms_is_php_like($abs) && ms_head($abs, 4) !== "\x7fELF") {
                    continue;
                }
                $hits = ms_scan_file($abs, ['critical', 'high', 'medium', 'low']);
                $sev = $hits ? (in_array(ms_worst($hits), ['critical', 'high'], true) ? 'critical' : 'high') : 'high';
                $ev = ms_hit_evidence($hits);
                $r->add(
                    $sev,
                    $kind === 'Added' ? 'plugins_fileadded' : 'plugins_filechanged',
                    ['plugin' => $comp, 'version' => $version, 'file' => $rel],
                    $ev
                );
            }
            continue;
        }
        // Signature scan.
        foreach (ms_walk($p['dir']) as $f) {
            if (!ms_is_php_like($f)) {
                continue;
            }
            $hits = ms_scan_file($f, ['critical', 'high']);
            if ($hits) {
                $ev = ms_hit_evidence($hits);
                $r->add(
                    ms_worst($hits),
                    'plugins_suspicious',
                    ['plugin' => $comp, 'file' => ms_rel($f, $p['dir'])],
                    $ev
                );
            }
        }
    }
    if ($unknown) {
        $r->add('medium', 'plugins_unlisted', ['count' => count($unknown)], $unknown);
    }
    if ($verified) {
        $r->note('plugins_compared', ['count' => $verified]);
    }
}

/**
 * Download the official plugin ZIP (cached) and diff. Returns list of [relpath, 'Added'|'Changed'] or null on failure.
 *
 * @param string $dir
 * @param string $comp
 * @param string $version
 * @param string $url
 * @param array $opts
 * @param string $md5
 * @return array|null
 */
function ms_compare_plugin_zip(string $dir, string $comp, string $version, string $url, array $opts, string $md5 = ''): ?array {
    $cachedir = ms_cache_dir($opts);
    if ($cachedir === null) {
        return null;
    }
    $cache = $cachedir . '/plugins/' . $comp . '-' . $version;
    if (!is_file($cache . '/.complete')) {
        @mkdir($cache, 0700, true);
        $zipf = $cache . '.zip';
        if (!ms_http_get($url, 300, $zipf)) {
            return null;
        }
        if ($md5 !== '' && !hash_equals(strtolower($md5), (string) md5_file($zipf))) {
            @unlink($zipf);
            return null; // Not the package moodle.org published.
        }
        $ok = ms_extract_zip($zipf, $cache, false, 20000, 512 * 1024 * 1024);
        @unlink($zipf);
        if (!$ok) {
            return null;
        }
        touch($cache . '/.complete');
    }
    $top = glob($cache . '/*', GLOB_ONLYDIR);
    if (count($top) !== 1) {
        return null;
    }
    $refidx = ms_index($top[0], []);
    $out = [];
    foreach (ms_index($dir, []) as $rel => $abs) {
        if (!isset($refidx[$rel])) {
            $out[] = [$rel, 'Added'];
        } else if (ms_files_differ($abs, $refidx[$rel])) {
            $out[] = [$rel, 'Changed'];
        }
    }
    return $out;
}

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

// External probe (safe GET requests to your own site) and the hardening kit.

/**
 * Request a URL and return its status, headers and the start of its body.
 *
 * @param string $url
 * @param string $method
 * @return array
 */
function ms_http_probe(string $url, string $method = 'GET'): array {
    if (defined('SITESHIELD_LIBRARY') || !function_exists('curl_init')) {
        return [0, [], '']; // The outside checks run from the command line only.
    }
    $ch = curl_init($url);
    $headers = [];
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_TIMEOUT => 15,
        CURLOPT_USERAGENT => 'site-shield/' . MS_VERSION . ' (self-check)',
        CURLOPT_CUSTOMREQUEST => $method,
        CURLOPT_NOBODY => $method === 'HEAD',
        CURLOPT_HEADERFUNCTION => function ($c, $h) use (&$headers) {
            $p = explode(':', $h, 2);
            if (count($p) === 2) {
                $headers[strtolower(trim($p[0]))] = trim($p[1]);
            }
            return strlen($h);
        },
    ]);
    $body = (string) curl_exec($ch);
    $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    return [$code, $headers, substr($body, 0, 65536)];
}

/**
 * Check what the public website exposes.
 *
 * @param MS_Report $r
 * @param MS_Moodle|null $m
 * @param string $url
 */
function ms_check_web(MS_Report $r, ?MS_Moodle $m, string $url): void {
    MS_CLI::section('From the outside: ' . $url);
    $url = rtrim($url, '/');
    [$code, $h, $body] = ms_http_probe($url . '/');
    if ($code === 0) {
        $r->note('web_unreachable', ['url' => $url]);
        return;
    }
    $leaks = [];
    foreach (['server', 'x-powered-by'] as $k) {
        if (!empty($h[$k]) && preg_match('/\d+\.\d+/', $h[$k])) {
            $leaks[] = $k . ': ' . $h[$k];
        }
    }
    if ($leaks) {
        $r->add('low', 'webserver_versions', [], $leaks);
    }
    if (ms_starts($url, 'https://') && empty($h['strict-transport-security'])) {
        $r->add('low', 'webserver_nohsts');
    }
    if (ms_starts($url, 'http://')) {
        $r->add('medium', 'webserver_nohttps');
    }
    $probes = [
        ['/config.php', function ($c, $b) {
            return $c === 200 && trim($b) !== '';
        }, 'high', 'webserver_configoutput'],
        ['/.git/HEAD', function ($c, $b) {
            return $c === 200 && ms_starts($b, 'ref:');
        }, 'high', 'webserver_gitpublic'],
        ['/composer.json', function ($c, $b) {
            return $c === 200 && ms_contains($b, '"name"');
        }, 'low', 'webserver_developerfiles'],
        ['/lib/upgrade.txt', function ($c, $b) {
            return $c === 200 && strlen($b) > 50;
        }, 'low', 'webserver_versionfiles'],
        ['/admin/environment.xml', function ($c, $b) {
            return $c === 200 && ms_contains($b, '<COMPATIBILITY_MATRIX');
        }, 'low', 'webserver_environment'],
        ['/admin/cli/cron.php', function ($c, $b) {
            return $c === 200;
        }, 'medium', 'webserver_cliscripts'],
        ['/local/moodle_webshell/webshell.php', function ($c, $b) {
            return $c === 200;
        }, 'critical', 'webserver_webshell'],
        ['/vendor/composer/installed.json', function ($c, $b) {
            return $c === 200;
        }, 'low', 'webserver_vendorfiles'],
    ];
    foreach ($probes as [$path, $test, $sev, $code]) {
        [$c, , $b] = ms_http_probe($url . $path);
        if ($test($c, $b)) {
            $r->add($sev, $code, [], [$url . $path . ' → HTTP ' . $c]);
        }
    }
    // Moodledata reachable over the web?
    if ($m && $m->dataroot()) {
        $dr = realpath($m->dataroot()) ?: '';
        if ($dr && ms_starts($dr . '/', $m->webroot . '/')) {
            $rel = ms_rel($dr, $m->webroot);
            [$c, , $b] = ms_http_probe($url . '/' . $rel . '/filedir/warning.txt');
            if ($c === 200) {
                $r->add('critical', 'webserver_moodledata', [], [$url . '/' . $rel . '/filedir/warning.txt']);
            }
        }
    }
    $r->pass('webserver_done', ['url' => $url]);
}

// Hardening kit generator.

/**
 * Write the hardening kit.
 *
 * The kit contains scripts that admins run as root, so every path and name written into it is checked:
 * plain absolute paths outside system folders, and a plain user name. Values come from root's enrolled
 * site file when there is one, and root only builds a kit for an enrolled site. Root writes the kit into a
 * new folder that only root can open, so nobody can place links in it first. A kit built from config.php
 * (only the dashboard's read-only snippets are) says so in every script, and the scripts check the values
 * again before they change anything.
 *
 * @param MS_Moodle $m
 * @param array $opts
 * @return string folder written, or '' when root refused to write it
 */
function ms_harden(MS_Moodle $m, array $opts): string {
    $out = rtrim($opts['out'] ?? (ms_is_root() ? '/root/site-shield-hardening' : getcwd() . '/site-shield-hardening'), '/');
    if (ms_is_root() && !defined('SITESHIELD_LIBRARY')) {
        if (file_exists($out) || is_link($out)) {
            MS_CLI::say('Refusing: ' . $out . ' already exists. Give a new folder with --out=/root/new-folder.');
            return '';
        }
        $plain = preg_match('#^/[A-Za-z0-9._/@+-]+$#', $out) && !preg_match('#(^|/)\.\.?(/|$)|//#', $out);
        if (!$plain || !ms_secure_dir($out, 0700)) {
            MS_CLI::say('Refusing: ' . $out . ' could not be created as a folder only root can use.');
            return '';
        }
    }
    $enrolled = $m->enrolled !== null;
    $webuser = $enrolled ? (string) $m->enrolled['webuser'] : ms_web_user($m);
    $root = $m->root;
    $web = $m->webroot;
    $data = $m->dataroot() ?: '/var/moodledata';
    $public = $web !== $root;
    $problems = array_values(array_filter([
        ms_path_problem($root, 'The Moodle folder'),
        ms_path_problem($web, 'The web root'),
        ms_path_problem($data, 'moodledata'),
        ms_valid_user($webuser) ? null : 'The web server user is not a plain user name',
        (
            ms_starts($data . '/', $root . '/') || ms_starts($root . '/', $data . '/')
        ) ? 'moodledata and the Moodle folder contain each other' : null,
        (!$enrolled && isset($m->uncertain_keys()['dataroot'])) ? 'config.php does not set $CFG->dataroot plainly' : null,
    ]));
    if ($problems) {
        // Never write a value that failed the checks into a file root will run or load.
        $root = '/path/to/moodle';
        $web = $public ? '/path/to/moodle/public' : '/path/to/moodle';
        $data = '/path/to/moodledata';
        $webuser = 'www-data';
    }
    $source = $enrolled ? 'root\'s enrolled site file' : 'config.php (read by ' . (ms_is_root() ? 'root' : 'the web server') . ')';
    $siteid = ms_site_id_for($m);
    foreach (['php', 'nginx', 'apache', 'modsecurity', 'moodle', 'scripts', 'firewall', 'systemd'] as $d) {
        @mkdir($out . '/' . $d, 0755, true);
    }
    $stamp = '; Generated by Site Shield ' . MS_VERSION . ' on ' . date('Y-m-d') . " for $root\n";

    // 1. PHP.
    // phpcs:disable moodle.Files.LineLength -- generated config or page text, kept as written.
    file_put_contents($out . '/php/99-site-shield.ini', $stamp . <<<INI
; Copy to your PHP conf.d folder(s) for the web (fpm and/or apache2), e.g.
;   /etc/php/8.3/fpm/conf.d/99-site-shield.ini
; then restart PHP-FPM / Apache. Do NOT rely on .user.ini for these.

; PHP2Shell (CVE-2026-109618/-109619): the upload-progress feature is the trigger.
; Moodle core does not use it.
session.upload_progress.enabled = 0

; Shrink the memory-exhaustion surface used by PHP2Shell without breaking Moodle.
max_input_nesting_level = 32
max_input_vars = 5000
max_file_uploads = 20

; No remote code, no version banner, no error output to visitors.
allow_url_include = Off
expose_php = Off
display_errors = Off
display_startup_errors = Off
log_errors = On

; Make stolen session cookies harder to use.
session.cookie_httponly = 1
session.use_strict_mode = 1

; Never let a stray file inject code into every request.
auto_prepend_file =
auto_append_file =

; Optional, stricter: Moodle core works without these, but some plugins and
; features (e.g. TeX/ImageMagick, Ghostscript PDF annotation, unoconv, ClamAV
; command-line mode) shell out. Test on staging first, then uncomment.
; disable_functions = pcntl_exec,proc_nice,posix_kill,posix_setuid,posix_setgid,dl,pfsockopen,show_source,system,passthru,shell_exec,popen
INI
    );
    // phpcs:enable moodle.Files.LineLength
    file_put_contents($out . '/php/fpm-pool-snippet.conf', <<<FPM
; Add to the PHP-FPM pool that serves Moodle (e.g. /etc/php/8.3/fpm/pool.d/moodle.conf)
; Pool values cannot be changed by the application.
php_admin_flag[session.upload_progress.enabled] = off
php_admin_value[open_basedir] = $root:$data:/var/lib/site-shield/reports/$siteid:/tmp:/usr/bin:/usr/share/php
php_admin_flag[allow_url_include] = off
; PHP's own stop-gap for CVE-2026-129481 until the fixed build is installed (costs some speed):
; pm.max_requests = 1
FPM
    );

    // 2. nginx.
    // phpcs:disable moodle.Files.LineLength -- generated config or page text, kept as written.
    $deny = <<<NGX
# Site Shield: nginx rules. Include inside the Moodle server { } block, before
# your main "location ~ \\.php" block:   include /etc/nginx/snippets/site-shield.conf;

# Hide versions.
server_tokens off;
add_header X-Content-Type-Options nosniff always;
add_header Referrer-Policy strict-origin-when-cross-origin always;
add_header Strict-Transport-Security "max-age=31536000" always;

# Dot-files (.git, .env, .htaccess, .user.ini ...)
location ~ /\\.(?!well-known) { deny all; return 404; }

# Files that should never be served.
location ~ (?:/vendor/|/node_modules/|composer\\.(json|lock)|/\\.git|/(?:README|UPGRADING|CHANGES|INSTALL)\\.(?:md|txt)|/upgrade\\.txt|/environment\\.xml|/install\\.xml|/db/[^/]+\\.php|/cli/|/tests/|/classes/|/amd/src/|/behat\\.yml|/phpunit\\.xml|/fixtures/) { deny all; return 404; }

# Known webshell paths: never let them run, even if a file appears.
location ~* (?:/local/moodle_webshell/|/webshell\\.php|/wso\\.php|/alfa[^/]*\\.php|/c99\\.php|/r57\\.php|/b37[4]k) { deny all; return 404; }

# No PHP from folders that only hold static files or uploads.
location ~* /(?:pix|fonts|yui|lib/(?:jquery|amd|yuilib|requirejs|polyfills)|theme/[^/]+/(?:pix|fonts|scss|style|templates)|temp)/.*\\.(?:php\\d?|phtml|phar|pht)$ { deny all; return 404; }

# PHP2Shell shape: POSTs with no User-Agent to the front page.
# Moodle never posts to / or /index.php. Needs the map in site-shield-http.conf.
if (\$site_shield_block) { return 403; }
NGX;
    // phpcs:enable moodle.Files.LineLength
    file_put_contents($out . '/nginx/site-shield.conf', $deny . "\n");
    file_put_contents($out . '/nginx/site-shield-http.conf', <<<'NGX'
# Site Shield: put in the http { } context, e.g. /etc/nginx/conf.d/site-shield-http.conf
map "$request_method:$uri:$http_user_agent" $site_shield_block {
    default 0;
    "~^POST:/(index\.php)?:$" 1;
}
NGX
    );

    // 3. Apache.
    file_put_contents($out . '/apache/site-shield.conf', <<<APACHE
# Site Shield: Apache rules. Put in the Moodle <VirtualHost> or conf-enabled.
# Requires mod_rewrite and mod_headers.
ServerTokens Prod
ServerSignature Off
Header always set X-Content-Type-Options "nosniff"
Header always set Strict-Transport-Security "max-age=31536000"

<Directory "$web">
    # Stop .htaccess files (planted or not) from changing PHP handling.
    AllowOverride None
    Options -Indexes -Includes -ExecCGI +FollowSymLinks
</Directory>

RewriteEngine On
# Dot-files and developer files
RewriteRule "(^|/)\.(?!well-known)" - [F,L]
RewriteRule "(?:^|/)(?:vendor|node_modules|tests|fixtures|cli|classes|amd/src)/" - [F,L]
RewriteRule "(?:composer\.(json|lock)|upgrade\.txt|environment\.xml|install\.xml|behat\.yml|phpunit\.xml)$" - [F,L]
RewriteRule "/db/[^/]+\.php$" - [F,L]
# Known webshell paths
RewriteRule "(?i)(?:local/moodle_webshell/|webshell\.php|wso\.php|alfa[^/]*\.php|c99\.php|r57\.php|b37[4]k)" - [F,L]
# No PHP in static/upload folders
RewriteRule "(?i)/(?:pix|fonts|yui|theme/[^/]+/(?:pix|fonts|scss|style|templates))/.*\.(?:php\d?|phtml|phar|pht)$" - [F,L]
# PHP2Shell shape: multipart POST to the front page
RewriteCond %{REQUEST_METHOD} =POST
RewriteCond %{HTTP:Content-Type} multipart/form-data [NC]
RewriteRule "^/(?:index\.php)?$" - [F,L]

# Strongly recommended: run PHP through PHP-FPM, not mod_php (all confirmed
# PHP2Shell web compromises ran mod_php):
#   a2dismod php8.3 mpm_prefork && a2enmod mpm_event proxy_fcgi setenvif && a2enconf php8.3-fpm
APACHE
    );

    // 4. ModSecurity.
    // phpcs:disable moodle.Files.LineLength -- generated config or page text, kept as written.
    file_put_contents($out . '/modsecurity/site-shield.conf', <<<'MODSEC'
# Site Shield: ModSecurity v2/v3 (or Coraza) rules. IDs 1931000-1931099.
# Load after the OWASP CRS. Test in DetectionOnly first if you prefer.

# PHP2Shell: the session upload-progress field in a multipart body.
SecRule REQUEST_HEADERS:Content-Type "@contains multipart/form-data" \
    "id:1931001,phase:2,deny,status:403,log,msg:'Site Shield: PHP2Shell upload-progress field',chain"
    SecRule ARGS_NAMES|REQUEST_BODY "@rx (?i)PHP_SESSION_UPLOAD_PROGRESS" "t:none"

# PHP2Shell public exploit: boundary of repeated C characters and no User-Agent.
SecRule REQUEST_HEADERS:Content-Type "@rx boundary=C{10}\b" \
    "id:1931002,phase:1,deny,status:403,log,msg:'Site Shield: PHP2Shell exploit boundary'"
SecRule REQUEST_METHOD "@streq POST" \
    "id:1931003,phase:1,deny,status:403,log,msg:'Site Shield: multipart POST to front page without User-Agent',chain"
    SecRule REQUEST_FILENAME "@rx ^/(?:index\.php)?$" "chain"
    SecRule &REQUEST_HEADERS:User-Agent "@eq 0"

# Overlong session IDs (seen during exploitation).
SecRule REQUEST_COOKIES:/^(PHPSESSID|MoodleSession.*)$/ "@rx ^.{129,}$" \
    "id:1931004,phase:1,deny,status:403,log,msg:'Site Shield: oversized session id'"

# Known webshell paths and parameters.
SecRule REQUEST_FILENAME "@rx (?i)(?:/local/moodle_webshell/|/webshell\.php|/wso\.php|/alfa[^/]*\.php|/c99\.php|/r57\.php|/b37[4]k)" \
    "id:1931010,phase:1,deny,status:404,log,msg:'Site Shield: webshell path'"

# Block uploading plugin ZIPs from the web (use the CLI instead).
SecRule REQUEST_FILENAME "@beginsWith /admin/tool/installaddon/" \
    "id:1931020,phase:1,deny,status:403,log,msg:'Site Shield: web plugin install blocked',chain"
    SecRule REQUEST_METHOD "@streq POST"
MODSEC
    );
    // phpcs:enable moodle.Files.LineLength

    // 5. Moodle config.php additions.
    file_put_contents($out . '/moodle/config-additions.php', <<<CFG
<?php
// Site Shield: add these lines to config.php ABOVE the require_once(... lib/setup.php) line.

// Stop plugin ZIP uploads from the web. This is how "local/moodle_webshell" style backdoors get in.
// Install and update plugins from the command line (admin/cli/upgrade.php) instead.
\$CFG->disableupdateautodeploy = true;

// Admins can no longer point Moodle at arbitrary programs (CVE-2026-26046 style abuse).
\$CFG->preventexecpath = true;
// If you need them, set the paths here instead, e.g.:
// \$CFG->pathtogs = '/usr/bin/gs';
// \$CFG->pathtodu = '/usr/bin/du';

// moodledata folders: no access for other users on the server.
\$CFG->directorypermissions = 02770;

// No debug output to visitors.
\$CFG->debug = 0;
\$CFG->debugdisplay = 0;

// Optional: lock key security settings so a hijacked admin session cannot relax them.
\$CFG->forced_plugin_settings = [
    // 'filter_tex' => ['pathconvert' => ''],   // stop TeX -> ImageMagick if unused
];
CFG
    );

    // 6. Permission scripts. Values are quoted for the shell and checked again when the script runs.
    $q = function (string $v): string {
        return escapeshellarg($v);
    };
    // phpcs:disable moodle.Files.LineLength -- generated config or page text, kept as written.
    $guard = <<<'SH'
fail() { echo "Refusing: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail "run this as root"
for p in "$CODE" "$DATA"; do
  case "$p" in
    /|/bin|/boot|/dev|/etc|/home|/lib|/lib32|/lib64|/media|/mnt|/opt|/proc|/root|/run|/sbin|/srv|/sys|/tmp|/usr|/var|/var/lib|/var/log|/var/www)
      fail "$p is a system folder" ;;
    /bin/*|/boot/*|/dev/*|/etc/*|/lib/*|/lib32/*|/lib64/*|/proc/*|/root/*|/run/*|/sbin/*|/sys/*|/usr/*|/var/log/*|/var/spool/*)
      fail "$p is inside a system folder" ;;
    /path/to/*) fail "edit the paths at the top of this script first" ;;
    *[!A-Za-z0-9._/@+-]*|*/../*|*/./*|*//*) fail "$p is not a plain path" ;;
  esac
  [ -d "$p" ] && [ ! -L "$p" ] || fail "$p is not a real folder"
done
[ -f "$CODE/config.php" ] || fail "$CODE has no config.php"
[ -d "$DATA/filedir" ] || fail "$DATA does not look like moodledata (it has no filedir folder)"
case "$DATA/" in "$CODE"/*) fail "moodledata is inside the Moodle folder" ;; esac
case "$CODE/" in "$DATA"/*) fail "the Moodle folder is inside moodledata" ;; esac
case "$WEBUSER" in root|*[!A-Za-z0-9_.-]*|'') fail "web user \"$WEBUSER\" is not a plain user name" ;; esac
id "$WEBUSER" >/dev/null 2>&1 || fail "there is no user $WEBUSER"
WEBGROUP="$(id -gn "$WEBUSER")"
SH;
    // phpcs:enable moodle.Files.LineLength
    $header = "# Values below came from $source on " . date('Y-m-d') . ".\n"
        . ($enrolled ? '' : "# This kit was not built from root's enrolled site file: CHECK THESE VALUES before running as root.\n")
        . ($problems ? "# Site Shield refused the values it found (" . implode('; ', $problems) . "). Edit them first.\n" : '')
        . 'CODE=' . $q($root) . "\nDATA=" . $q($data) . "\nWEBUSER=" . $q($webuser) . "\n";
    $lock = "#!/bin/sh\n# Site Shield: make Moodle code read-only for the web server.\n"
        . "# Code: owned by root, readable by the web server. moodledata: owned by the web server only.\n"
        . "# Run again after every upgrade. Use unlock-for-upgrade.sh while upgrading from the web.\nset -eu\n"
        . $header . $guard . <<<'SH'

echo "Locking code in $CODE ..."
# -h and find -P: links are changed themselves and never followed.
chown -hR root:"$WEBGROUP" "$CODE"
find -P "$CODE" -type d -exec chmod 0755 {} +
find -P "$CODE" -type f -exec chmod 0644 {} +
chmod 0640 "$CODE/config.php"

echo "Locking moodledata in $DATA ..."
chown -hR "$WEBUSER":"$WEBGROUP" "$DATA"
find -P "$DATA" -type d -exec chmod u+rwx,g+rx,g-w,o-rwx {} +
find -P "$DATA" -type f -exec chmod u+rw,g+r,g-w,o-rwx {} +

echo "Done. The web server can read Moodle's code but no longer change it."
SH;
    file_put_contents($out . '/scripts/lock-permissions.sh', $lock . "\n");
    $unlock = "#!/bin/sh\n# Site Shield: TEMPORARILY let the web server write Moodle code (only for a web-based upgrade).\n"
        . "# Prefer command-line upgrades: sudo -u <web user> php <moodle>/admin/cli/upgrade.php\nset -eu\n"
        . $header . $guard . <<<'SH'

chown -hR "$WEBUSER" "$CODE"
echo "Code is writable by $WEBUSER. Run lock-permissions.sh as soon as the upgrade is done."
SH;
    file_put_contents($out . '/scripts/unlock-for-upgrade.sh', $unlock . "\n");
    chmod($out . '/scripts/lock-permissions.sh', 0755);
    chmod($out . '/scripts/unlock-for-upgrade.sh', 0755);

    // 7. Egress firewall.
    $uid = function_exists('posix_getpwnam') && ($p = @posix_getpwnam($webuser)) ? $p['uid'] : 33;
    file_put_contents($out . '/firewall/web-egress.nft', <<<NFT
#!/usr/sbin/nft -f
# Site Shield: limit what the web server user can connect OUT to.
# Reverse shells, Global Socket tunnels and payload downloads all need outbound access.
# Allows DNS, HTTPS (Moodle updates, OAuth, AI providers), SMTP submission and local services.
# Review the allowed ports for your site (database on another host? add it), then:
#   nft -f web-egress.nft
table inet site_shield {
  chain output {
    type filter hook output priority 0; policy accept;
    meta skuid $uid ct state established,related accept
    meta skuid $uid oifname "lo" accept
    meta skuid $uid udp dport 53 accept
    meta skuid $uid tcp dport { 53, 443, 587, 465, 3306, 5432, 6379, 11211 } accept
    meta skuid $uid log prefix "site-shield-egress-drop " drop
  }
}
NFT
    );

    // 8. Monitoring.
    $self = realpath($_SERVER['argv'][0] ?? __FILE__) ?: __FILE__;
    $installed = '/usr/local/sbin/site-shield';
    file_put_contents($out . '/systemd/site-shield-watch.service', <<<UNIT
[Unit]
Description=Site Shield change watch for $root

[Service]
Type=oneshot
ExecStart=/usr/bin/php $installed watch --moodle=$root --quiet --publish
# Alerts go to the e-mail or webhook saved by "site-shield enroll".
UNIT
    );
    file_put_contents($out . '/systemd/site-shield-watch.timer', <<<UNIT
[Unit]
Description=Run Site Shield watch every 15 minutes

[Timer]
OnBootSec=5min
OnUnitActiveSec=15min

[Install]
WantedBy=timers.target
UNIT
    );

    // 9. README.
    $warning = $enrolled ? '' : "**Check before running anything as root.** This kit was built from config.php, which the web "
        . "server may be able "
        . "to change. Read the values at the top of each script in the scripts folder. For a kit you can trust, run \"site-shield "
            . "enroll\" and "
        . "\"site-shield harden\" as root on the server.\n";
    if ($problems) {
        $warning .= "\n**Site Shield refused the paths it found:** " . implode('; ', $problems)
            . ". The files use placeholders; edit them first.\n";
    }
    // phpcs:disable moodle.Files.LineLength -- generated config or page text, kept as written.
    $steps = <<<MD
# Site Shield hardening kit

Generated for `$root` (web root `$web`, data `$data`, web user `$webuser`).
Values came from $source.

$warning
Apply in this order. Each step says what attack it closes.

| # | Do this | Closes |
|---|---------|--------|
| 1 | Update PHP to 8.2.36 / 8.3.37 / 8.4.28 / 8.5.13 or later and restart PHP | PHP2Shell pre-auth RCE (actively exploited) |
| 2 | Copy `php/99-site-shield.ini` into the web PHP conf.d and restart PHP | PHP2Shell trigger, code-injection settings |
| 3 | If Apache uses mod_php, switch to PHP-FPM (see `apache/site-shield.conf`) | Every confirmed PHP2Shell web compromise |
| 4 | Add `moodle/config-additions.php` lines to config.php | Webshell plugin uploads, program-path abuse |
| 5 | Run `scripts/lock-permissions.sh` as root | Backdoors written into core code |
| 6 | Include `nginx/site-shield.conf` or `apache/site-shield.conf` | Webshell paths, leaked files, PHP2Shell request shape |
| 7 | Load `modsecurity/site-shield.conf` if you run ModSecurity/Coraza | PHP2Shell payloads, web plugin installs |
| 8 | Load `firewall/web-egress.nft` (review ports first) | Reverse shells, Global Socket, payload downloads |
| 9 | Install the engine from the GitHub release (check its SHA-256 there), run `site-shield enroll --email=you@example.com` once, then `site-shield baseline` and enable `systemd/site-shield-watch.timer` | Alerts within 15 minutes of any new PHP file, admin or plugin, from root, where the web server cannot silence them |
| 10 | Upgrade Moodle to the latest release for your branch, keep MFA on for admins | Known Moodle holes, credential stuffing |

Test on a staging copy first. Nothing here changes your site until you copy it in place.
MD;
    // phpcs:enable moodle.Files.LineLength
    file_put_contents($out . '/README.md', $steps . "\n");
    return $out;
}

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

// Protecting Site Shield itself: signed reports, safe writes, safe install.

/**
 * Write a file atomically without following a symlink an attacker may have planted.
 * The directory may be writable by the web server (moodledata), so the temporary file is
 * created with O_EXCL under a random name and then renamed over the target.
 *
 * @param string $file
 * @param string $data
 * @param int $mode
 * @param int|null $gid group to give the file before it appears
 * @return bool
 */
function ms_atomic_write(string $file, string $data, int $mode = 0644, ?int $gid = null): bool {
    $dir = dirname($file);
    if (is_link($dir) || !is_dir($dir)) {
        return false;
    }
    $tmp = $dir . '/.' . basename($file) . '.' . bin2hex(random_bytes(8));
    $fh = @fopen($tmp, 'x');
    if (!$fh) {
        return false;
    }
    $ok = fwrite($fh, $data) === strlen($data);
    fflush($fh);
    fclose($fh);
    if (!$ok || ($gid !== null && !@chgrp($tmp, $gid)) || !@chmod($tmp, $mode) || !@rename($tmp, $file)) {
        @unlink($tmp);
        return false;
    }
    return true;
}

/**
 * The group id of the site's web server user, for the published reports.
 *
 * @param MS_Moodle $m
 * @return int|null
 */
function ms_web_gid(MS_Moodle $m): ?int {
    $user = (string) ($m->enrolled['webuser'] ?? '');
    if (!ms_is_root()) {
        return function_exists('posix_getegid') ? posix_getegid() : null;
    }
    if ($user === '' || !function_exists('posix_getpwnam') || !($pw = @posix_getpwnam($user)) || (int) $pw['gid'] === 0) {
        return null;
    }
    return (int) $pw['gid'];
}

/**
 * Create a directory if needed; refuse one that is a symlink.
 *
 * @param string $dir
 * @param int $mode
 * @return bool
 */
function ms_safe_mkdir(string $dir, int $mode): bool {
    if (is_link($dir)) {
        return false;
    }
    if (!is_dir($dir) && !@mkdir($dir, $mode, true)) {
        return false;
    }
    return !is_link($dir) && is_dir($dir);
}

/**
 * Where the signing key lives: root-only, outside Moodle and moodledata.
 *
 * @param array $opts
 * @return string
 */
function ms_key_dir(array $opts): string {
    return rtrim((string) ($opts['keys'] ?? '/etc/site-shield'), '/');
}

/**
 * Load or create the Ed25519 key that signs published reports.
 *
 * @return array|null [secret key, public key] or null when signing is unavailable
 * @param array $opts
 * @param bool $create
 */
function ms_signing_key(array $opts, bool $create = true): ?array {
    if (!function_exists('sodium_crypto_sign_keypair')) {
        return null;
    }
    $dir = ms_key_dir($opts);
    $file = $dir . '/signing.key';
    if (!is_file($file)) {
        if (!$create || !ms_safe_mkdir($dir, 0700)) {
            return null;
        }
        @chmod($dir, 0700);
        $pair = sodium_crypto_sign_keypair();
        if (!ms_atomic_write($file, base64_encode($pair) . "\n", 0600)) {
            return null;
        }
    }
    // The key must belong to whoever runs the engine and be readable by nobody else.
    $st = @stat($file);
    if (!$st || is_link($file) || ($st['mode'] & 0077) || (function_exists('posix_geteuid') && $st['uid'] !== posix_geteuid())) {
        MS_CLI::say('Refusing to use ' . $file . ': it must be owned by this user with mode 0600.');
        return null;
    }
    $pair = base64_decode(trim((string) file_get_contents($file)), true);
    if ($pair === false || strlen($pair) !== SODIUM_CRYPTO_SIGN_KEYPAIRBYTES) {
        return null;
    }
    return [sodium_crypto_sign_secretkey($pair), sodium_crypto_sign_publickey($pair)];
}

/**
 * Short, readable fingerprint of a public key, for comparing the CLI with the dashboard.
 *
 * @param string $public
 * @return string
 */
function ms_key_fingerprint(string $public): string {
    return trim(chunk_split(strtoupper(substr(hash('sha256', $public), 0, 20)), 4, ' '));
}

/**
 * Wrap a payload in a signed envelope.
 *
 * @param array $payload
 * @param array $opts
 * @return array
 */
function ms_sign_envelope(array $payload, array $opts): array {
    $json = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    $env = ['format' => 'site-shield-signed/1', 'alg' => 'none', 'payload' => base64_encode((string) $json)];
    if ($key = ms_signing_key($opts)) {
        [$secret, $public] = $key;
        $env['alg'] = 'ed25519';
        $env['key'] = base64_encode($public);
        $env['sig'] = base64_encode(sodium_crypto_sign_detached((string) $json, $secret));
    }
    return $env;
}

/**
 * Check a signed envelope.
 *
 * @param mixed $env decoded JSON
 * @param string|null $pinned base64 public key the reader trusts, if any
 * @return array ['status' => valid|unsigned|badsig|unknownkey|malformed|nosodium, 'payload' => ?array, 'key' => ?string]
 */
function ms_verify_envelope($env, ?string $pinned): array {
    $out = ['status' => 'malformed', 'payload' => null, 'key' => null];
    if (!is_array($env) || ($env['format'] ?? '') !== 'site-shield-signed/1' || !is_string($env['payload'] ?? null)) {
        return $out;
    }
    $json = base64_decode($env['payload'], true);
    $payload = $json === false ? null : json_decode($json, true);
    if (!is_array($payload)) {
        return $out;
    }
    if (($env['alg'] ?? '') !== 'ed25519') {
        $out['status'] = 'unsigned';
        return $out;
    }
    if (!function_exists('sodium_crypto_sign_verify_detached')) {
        $out['status'] = 'nosodium';
        return $out;
    }
    $key = base64_decode((string) ($env['key'] ?? ''), true);
    $sig = base64_decode((string) ($env['sig'] ?? ''), true);
    if (
        $key === false || $sig === false || strlen($key) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES
            || strlen($sig) !== SODIUM_CRYPTO_SIGN_BYTES
    ) {
        return $out;
    }
    $out['key'] = base64_encode($key);
    if (!sodium_crypto_sign_verify_detached($sig, $json, $key)) {
        $out['status'] = 'badsig';
        return $out;
    }
    if ($pinned !== null && $pinned !== '' && !hash_equals($pinned, $out['key'])) {
        $out['status'] = 'unknownkey';
        return $out;
    }
    $out['status'] = 'valid';
    $out['payload'] = $payload;
    return $out;
}

/**
 * When run as root, the engine file and every folder above it must be root-owned and not writable
 * by anyone else. Otherwise the web server could change the code that root is about to run.
 *
 * @return string|null the problem, or null when the install is safe
 */
function ms_unsafe_install(): ?string {
    if (!ms_is_root()) {
        return null;
    }
    $path = realpath(__FILE__) ?: __FILE__;
    for ($p = $path; $p !== '' && $p !== '.'; $p = dirname($p)) {
        $st = @stat($p);
        if (!$st) {
            return 'cannot read ' . $p;
        }
        if ($st['uid'] !== 0) {
            return $p . ' is not owned by root';
        }
        if ($st['mode'] & 0022) {
            return $p . ' can be changed by users other than root';
        }
        if ($p === '/' || dirname($p) === $p) {
            break;
        }
    }
    return null;
}

/**
 * Remove secrets from text before it goes into a report.
 *
 * @param string $s
 * @return string
 */
function ms_redact(string $s): string {
    $s = preg_replace(
        // phpcs:ignore moodle.Files.LineLength -- pattern kept on one line so it can be reviewed.
        '/((?:pass(?:word|wd)?|secret|token|api[_-]?key|private[_-]?key|dbpass|sesskey)\s*(?:[\'"]\s*\]?)?\s*(?:=>|=|:)\s*[\'"]?)([^\'"\s,;]{3,})/i',
        '$1[redacted]',
        $s
    ) ?? $s;
    // Long random-looking strings are keys or tokens: keep only a short prefix. File names.
    // (which follow "/", "_", "." or "-") are left alone so evidence still points somewhere.
    $s = preg_replace_callback('/(?<![\/_.\-A-Za-z0-9])[A-Za-z0-9+]{32,}={0,2}(?![A-Za-z0-9_.\-\/])/', function ($m) {
        $v = $m[0];
        if (!preg_match('/\d/', $v) || !preg_match('/[A-Za-z]/', $v)) {
            return $v;
        }
        return substr($v, 0, 6) . '...[redacted]';
    }, $s) ?? $s;
    return $s;
}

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

// Site enrolment: the paths root acts on come from root, not from config.php.

/** Folders that are never a Moodle code folder or moodledata, and never get a recursive chown. */

/**
 * Folders that are never a Moodle code folder or moodledata, and never get a recursive chown.
 */
const MS_SYSTEM_DIRS = ['/', '/bin', '/boot', '/dev', '/etc', '/home', '/lib', '/lib32', '/lib64', '/libx32', '/media', '/mnt',
    '/opt', '/proc', '/root', '/run', '/sbin', '/snap', '/srv', '/sys', '/tmp', '/usr', '/var', '/var/backups', '/var/cache',
    '/var/lib', '/var/local', '/var/log', '/var/mail', '/var/opt', '/var/run', '/var/spool', '/var/tmp', '/var/www'];

/**
 * Trees nothing of Moodle's may live in.
 */
const MS_SYSTEM_TREES = ['/bin/', '/boot/', '/dev/', '/etc/', '/lib/', '/lib32/', '/lib64/', '/libx32/', '/proc/', '/root/',
    '/run/', '/sbin/', '/sys/', '/usr/', '/var/lib/site-shield/', '/var/log/', '/var/spool/'];

/**
 * Why a path is not safe for root to act on, or null when it is.
 *
 * Root writes these paths into shell scripts and service files, and changes owners below them,
 * so they must be plain absolute paths outside the system folders.
 *
 * @param string $path
 * @param string $what what the path is, for the message
 * @return string|null
 */
function ms_path_problem(string $path, string $what): ?string {
    if ($path === '') {
        return $what . ' is not known';
    }
    if (!preg_match('#^/[A-Za-z0-9._/@+-]*$#', $path) || strlen($path) > 255) {
        return $what . ' contains characters Site Shield does not accept in a path (only letters, digits and . _ / @ + -)';
    }
    if (preg_match('#(^|/)\.\.?(/|$)|//#', $path)) {
        return $what . ' is not a plain path (it contains . or .. or //)';
    }
    $p = rtrim($path, '/');
    if (in_array($p === '' ? '/' : $p, MS_SYSTEM_DIRS, true)) {
        return $what . ' is a system folder (' . ($p === '' ? '/' : $p) . ')';
    }
    foreach (MS_SYSTEM_TREES as $tree) {
        if (ms_starts($p . '/', $tree)) {
            return $what . ' is inside a system folder (' . rtrim($tree, '/') . ')';
        }
    }
    return null;
}

/**
 * Whether a user name is safe to write into a script.
 *
 * @param string $user
 * @return bool
 */
function ms_valid_user(string $user): bool {
    return (bool) preg_match('/^[a-z_][a-z0-9_.-]{0,31}$/i', $user) && $user !== 'root';
}

/**
 * The id that binds a signed report to one site: its code folder and its moodledata.
 *
 * The plugin computes the same id from its own paths and refuses a report made for another site.
 *
 * @param string $root real path of the folder with config.php
 * @param string $dataroot real path of moodledata
 * @return string
 */
function ms_site_id(string $root, string $dataroot): string {
    return substr(hash('sha256', "site-shield-site/1\n" . rtrim($root, '/') . "\n" . rtrim($dataroot, '/')), 0, 32);
}

/**
 * The site id for a Moodle as the engine sees it.
 *
 * @param MS_Moodle $m
 * @return string
 */
function ms_site_id_for(MS_Moodle $m): string {
    $dr = $m->dataroot();
    return ms_site_id($m->root, (realpath($dr) ?: $dr));
}

/**
 * Root-owned file that records a site's paths.
 *
 * @param array $opts
 * @param string $root
 * @return string
 */
function ms_site_file(array $opts, string $root): string {
    return ms_key_dir($opts) . '/sites.d/' . substr(hash('sha256', rtrim($root, '/')), 0, 16) . '.json';
}

/**
 * Whether a file or folder may be trusted by the user running the engine: owned by that user,
 * not a link, and not writable by group or others.
 *
 * @param string $path
 * @return bool
 */
function ms_owned_safely(string $path): bool {
    $st = @lstat($path);
    if (!$st || is_link($path)) {
        return false;
    }
    $uid = function_exists('posix_geteuid') ? posix_geteuid() : $st['uid'];
    return $st['uid'] === $uid && !($st['mode'] & 0022);
}

/**
 * Load the enrolment for this site, if there is one, and make the engine use its paths.
 *
 * @param MS_Moodle $m
 * @param array $opts
 * @return array|null the site record
 */
function ms_load_site(MS_Moodle $m, array $opts): ?array {
    $file = ms_site_file($opts, $m->root);
    if (!is_file($file)) {
        return null;
    }
    if (!ms_owned_safely($file) || !ms_owned_safely(dirname($file))) {
        MS_CLI::say('Ignoring ' . $file . ': it must be owned by this user and writable by nobody else.');
        return null;
    }
    $site = json_decode((string) file_get_contents($file), true);
    if (
        !is_array($site) || ($site['format'] ?? '') !== 'site-shield-site/1' || ($site['root'] ?? '') !== $m->root
            || ms_path_problem((string) ($site['dataroot'] ?? ''), 'moodledata') !== null
    ) {
        MS_CLI::say('Ignoring ' . $file . ': it is not a Site Shield site file for ' . $m->root . '.');
        return null;
    }
    $m->enrolled = $site;
    return $site;
}

/**
 * Record a site's paths in a root-owned file. Run once, at install, by root.
 *
 * The moodledata path and the web server user must be given (--dataroot, --webuser): config.php may have
 * been changed by the web server, so its values are only shown as a suggestion for the administrator to check.
 * The database endpoint (type, host, port, socket, name, prefix) is recorded too, so root never connects
 * to a different server just because config.php now says so. The password still comes from config.php.
 *
 * @param MS_Moodle $m
 * @param array $opts
 * @return array [bool ok, string message]
 */
function ms_enroll(MS_Moodle $m, array $opts): array {
    if (($p = ms_path_problem($m->root, 'The Moodle folder')) !== null) {
        return [false, $p . '.'];
    }
    $given = is_string($opts['dataroot'] ?? null) ? (rtrim($opts['dataroot'], '/') ?: '/') : '';
    if ($given === '' || !is_string($opts['webuser'] ?? null)) {
        $suggest = rtrim((string) ($m->cfg['dataroot'] ?? ''), '/');
        return [false, 'Give the moodledata folder and the web server user yourself, for example:' . "\n"
            . '  site-shield enroll --moodle=' . $m->root . ' --dataroot=' . ($given ?: ($suggest ?: '/path/to/moodledata'))
            . ' --webuser=' . (is_string($opts['webuser'] ?? null) ? $opts['webuser'] : ms_web_user($m))
            . ' --email=you@example.com'
            . "\n" . 'The values shown come from config.php and the running web server. Check them before you use them: '
            . 'the web server may be able to change config.php.'];
    }
    $real = realpath($given);
    if ($real === false || !is_dir($real) || is_link($given)) {
        return [false, 'moodledata ' . $given . ' is not an existing folder.'];
    }
    if (($p = ms_path_problem($real, 'moodledata')) !== null) {
        return [false, $p . '.'];
    }
    if (ms_starts($real . '/', $m->root . '/') || ms_starts($m->root . '/', $real . '/')) {
        return [false, 'moodledata and the Moodle code folder must not contain each other.'];
    }
    $webuser = (string) $opts['webuser'];
    if (!ms_valid_user($webuser)) {
        return [false, 'The web server user "' . $webuser . '" is not a plain user name. Pass --webuser=NAME.'];
    }
    $www = (string) ($m->cfg['wwwroot'] ?? '');
    $site = [
        'format' => 'site-shield-site/1',
        'root' => $m->root,
        'dataroot' => $real,
        'webuser' => $webuser,
        'wwwroot' => preg_match('#^https?://[A-Za-z0-9.:/_~%-]+$#', $www) ? $www : '',
        'enrolled' => time(),
    ];
    [$db, $dberror] = ms_db_endpoint($m->cfg, $opts);
    if ($dberror !== null) {
        return [false, $dberror];
    }
    $site['db'] = $db;
    // The unprivileged account that reads the site for root (1.1). --reader=none leaves root reading it itself.
    $reader = is_string($opts['reader'] ?? null) ? (string) $opts['reader'] : MS_READER_DEFAULT;
    $readertext = 'no reader account';
    if ($reader !== 'none' && ms_is_root()) {
        if (!ms_valid_user($reader) || $reader === $webuser) {
            return [false, 'The reader account must be a plain user name, and not the web server user. Pass --reader=NAME.'];
        }
        [$ok, $readertext] = ms_ensure_reader($reader, $webuser);
        if (!$ok) {
            return [false, $readertext . ' Pass --reader=NAME for an existing account, or --reader=none.'];
        }
        $site['reader'] = $reader;
    }
    if (!empty($opts['ping'])) {
        if (!preg_match('#^https://[^\s\'"]+$#', (string) $opts['ping'])) {
            return [false, 'The monitor ping address must be an https:// address.'];
        }
        $site['ping'] = (string) $opts['ping'];
    }
    if (!empty($opts['email'])) {
        if (!filter_var($opts['email'], FILTER_VALIDATE_EMAIL) || preg_match('/[\r\n]/', (string) $opts['email'])) {
            return [false, 'The alert e-mail address is not valid.'];
        }
        $site['email'] = (string) $opts['email'];
    }
    if (!empty($opts['webhook'])) {
        if (!preg_match('#^https://[^\s\'"]+$#', (string) $opts['webhook'])) {
            return [false, 'The alert webhook must be an https:// address.'];
        }
        $site['webhook'] = (string) $opts['webhook'];
    }
    $dir = dirname(ms_site_file($opts, $m->root));
    if (!ms_secure_dir(ms_key_dir($opts), 0700) || !ms_secure_dir($dir, 0700)) {
        return [false, 'Could not create ' . $dir . ' safely (it must be owned by this user and writable by nobody else).'];
    }
    $file = ms_site_file($opts, $m->root);
    if (!ms_atomic_write($file, (string) json_encode($site, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n", 0600)) {
        return [false, 'Could not write ' . $file . '.'];
    }
    $m->enrolled = $site;
    $dbtext = $db['type'] === '' ? 'no database' : 'database ' . $db['type'] . ' ' . $db['name'] . ' on '
        . ($db['socket'] !== '' ? $db['socket'] : $db['host'] . ($db['port'] !== '' ? ':' . $db['port'] : ''));
    return [true, 'Enrolled ' . $m->root . ' (moodledata ' . $real . ', web user ' . $webuser . ', ' . $readertext . ', ' . $dbtext
        . ') in ' . $file
        . '. Check the database: if it is not the one this site uses, enroll again with --dbhost, --dbport, --dbsocket '
        . 'or --dbname.'];
}

/**
 * The database endpoint to record at enrolment: config.php's values unless overridden, each checked to be plain.
 *
 * @param array $cfg literal $CFG values
 * @param array $opts --dbhost, --dbport, --dbsocket, --dbname overrides
 * @return array [endpoint, error or null]
 */
function ms_db_endpoint(array $cfg, array $opts): array {
    $dbopts = is_array($cfg['dboptions'] ?? null) ? $cfg['dboptions'] : [];
    $sock = (string) ($opts['dbsocket'] ?? ($dbopts['dbsocket'] ?? ''));
    $db = [
        'type' => (string) ($cfg['dbtype'] ?? ''),
        'host' => (string) ($opts['dbhost'] ?? ($cfg['dbhost'] ?? 'localhost')),
        'port' => (string) ($opts['dbport'] ?? ($dbopts['dbport'] ?? '')),
        'socket' => ($sock === '1' || $sock === '0') ? '' : $sock,
        'name' => (string) ($opts['dbname'] ?? ($cfg['dbname'] ?? '')),
        'prefix' => (string) ($cfg['prefix'] ?? 'mdl_'),
    ];
    // PostgreSQL also takes a socket folder as its host (for example '/var/run/postgresql').
    if ($db['host'] !== '' && $db['host'][0] === '/' && !isset($opts['dbhost'])) {
        if ($db['socket'] === '') {
            $db['socket'] = $db['host'];
        }
        $db['host'] = 'localhost';
    }
    if ($db['type'] !== '' && !preg_match('/^[a-z]{2,20}$/', $db['type'])) {
        return [$db, 'The database type in config.php is not a plain name.'];
    }
    if (!preg_match('/^[A-Za-z0-9.:_-]{1,253}$/', $db['host']) && !preg_match('/^\[[0-9a-f:]+\]$/i', $db['host'])) {
        return [$db, 'The database host is not a plain host name or address. Pass --dbhost=NAME.'];
    }
    if ($db['port'] !== '' && !preg_match('/^\d{1,5}$/', $db['port'])) {
        return [$db, 'The database port is not a number. Pass --dbport=NUMBER.'];
    }
    if (
        $db['socket'] !== '' && ms_path_problem($db['socket'], 'The database socket') !== null
            && !preg_match('#^/(var/)?run/(mysqld|postgresql|mysql)(/[A-Za-z0-9._-]+)?$#', $db['socket'])
    ) {
        return [$db, 'The database socket is not a plain path. Pass --dbsocket=/path/to/socket.'];
    }
    if (!preg_match('/^[A-Za-z0-9_$-]{0,64}$/', $db['name']) || !preg_match('/^[a-z0-9_]{0,40}$/i', $db['prefix'])) {
        return [$db, 'The database name or table prefix in config.php is not a plain name. Pass --dbname=NAME.'];
    }
    return [$db, null];
}

/**
 * Create a folder (and its parents) that only the engine's user can change, refusing links and folders
 * owned by someone else at every level.
 *
 * @param string $dir absolute path
 * @param int $mode mode for the last folder
 * @return bool
 */
function ms_secure_dir(string $dir, int $mode): bool {
    if ($dir === '' || $dir[0] !== '/') {
        return false;
    }
    $path = '';
    foreach (array_values(array_filter(explode('/', $dir), 'strlen')) as $part) {
        $path .= '/' . $part;
        if (!file_exists($path) && !is_link($path) && !@mkdir($path, 0700)) {
            return false;
        }
        $st = @lstat($path);
        if (!$st || is_link($path) || !is_dir($path)) {
            return false;
        }
        // Every level must belong to root or to us. Nobody else may write to it, except a sticky.
        // Root-owned folder such as /tmp, where others cannot rename or remove what is ours.
        $uid = function_exists('posix_geteuid') ? posix_geteuid() : $st['uid'];
        if ($st['uid'] !== 0 && $st['uid'] !== $uid) {
            return false;
        }
        if (($st['mode'] & 0022) && !($st['uid'] === 0 && ($st['mode'] & 01000) && $path !== $dir)) {
            return false;
        }
    }
    if (!ms_owned_safely($dir)) {
        return false;
    }
    return @chmod($dir, $mode);
}

/**
 * Where root publishes reports for the dashboard: root-owned, readable, outside moodledata.
 */
const MS_PUBLISH_ROOT = '/var/lib/site-shield/reports';

/**
 * The folder a site's reports are published to.
 *
 * Root publishes into a root-owned folder that the web server can read but not change. A copy of the
 * engine run as another user (for testing) publishes into moodledata/siteshield, as before.
 *
 * @param MS_Moodle $m
 * @param array $opts
 * @return string
 */
function ms_publish_dir(MS_Moodle $m, array $opts): string {
    if (ms_is_root() || !empty($opts['publish-root'])) {
        $base = rtrim((string) ($opts['publish-root'] ?? MS_PUBLISH_ROOT), '/');
        return $base . '/' . ms_site_id_for($m);
    }
    return $m->dataroot() . '/siteshield';
}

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

// Baseline / watch (continuous monitoring).

/**
 * Where the baseline for a site is kept. Root keeps it in a root-owned folder.
 *
 * @param array $opts
 * @param MS_Moodle $m
 * @return string
 */
function ms_state_file(array $opts, MS_Moodle $m): string {
    if (isset($opts['state'])) {
        $dir = rtrim((string) $opts['state'], '/');
        @mkdir($dir, 0700, true);
    } else if (ms_is_root()) {
        $dir = '/var/lib/site-shield';
        ms_secure_dir($dir, 0711); // Traversable, so the web server can reach its published reports below.
    } else if (defined('SITESHIELD_LIBRARY')) {
        throw new \RuntimeException('Inside Moodle the state folder must be given.');
    } else {
        $dir = (getenv('HOME') ?: sys_get_temp_dir()) . '/.site-shield';
        @mkdir($dir, 0700, true);
    }
    return $dir . '/baseline-' . substr(sha1($m->root), 0, 10) . '.json';
}

/**
 * Record the state that watch compares against.
 *
 * @param MS_Moodle $m
 * @param array $opts
 * @return array
 */
function ms_snapshot(MS_Moodle $m, array $opts): array {
    ms_offline(!empty($opts['offline']));
    $snap = [
        'time' => time(),
        'root' => $m->root,
        'release' => $m->release,
        'code' => [],
        'data' => [],
        'admins' => [],
        'plugins' => [],
        'cron' => [],
        'config' => '',
    ];
    $dr = realpath($m->dataroot()) ?: '';
    foreach (ms_walk($m->root, array_filter([ms_dataroot_skip($m), $m->root . '/.git', $m->root . '/node_modules'])) as $f) {
        if (ms_is_php_like($f) || ms_head($f, 4) === "\x7fELF") {
            $snap['code'][ms_rel($f, $m->root)] = ms_fingerprint($f);
        }
    }
    if ($dr && is_dir($dr)) {
        foreach (ms_walk($dr, [$dr . '/filedir', $dr . '/trashdir', $dr . '/sessions', $dr . '/cache/cachestore_file']) as $f) {
            $rel = ms_rel($f, $dr);
            if (ms_starts($rel, 'localcache/mustache/')) {
                continue; // Rebuilt constantly; still scanned by "check".
            }
            if (ms_is_php_like($f) || ms_head($f, 4) === "\x7fELF") {
                $snap['data'][$rel] = ms_fingerprint($f);
            }
        }
    }
    $snap['config'] = sha1($m->configtext);
    $snap['plugins'] = array_keys($m->plugins());
    $r = new MS_Report();
    $db = MS_DB::connect($m, $r);
    if ($db) {
        $ids = array_filter(array_map('intval', explode(',', (string) $db->config('siteadmins'))));
        $rows = $ids ? $db->all('SELECT id, username FROM {user} WHERE id IN (' . implode(',', $ids) . ')') : [];
        $snap['admins'] = array_column($rows, 'username');
        $snap['adminids'] = array_column($rows, 'id', 'username');
        sort($snap['admins']);
    }
    // Root's own part (cron, SSH, web server and PHP configuration) is read by root, before the reader starts.
    $host = is_array($opts['_host'] ?? null) ? $opts['_host'] : ms_snapshot_host($m);
    $snap['cron'] = $host['cron'];
    $snap['sys'] = $host['sys'];
    return $snap;
}

/**
 * The part of the baseline that only root can read: cron, SSH, sudo, web server and PHP configuration.
 *
 * @param MS_Moodle $m
 * @return array [cron => [file => sha1], sys => [file => sha1]]
 */
function ms_snapshot_host(MS_Moodle $m): array {
    $snap = ['cron' => [], 'sys' => []];
    foreach (
        array_merge(
            ['/etc/crontab'],
            glob('/etc/cron.d/*') ?: [],
            glob('/var/spool/cron/crontabs/*') ?: [],
            glob('/var/spool/cron/*') ?: []
        ) as $c
    ) {
        if (is_file($c) && is_readable($c)) {
            $snap['cron'][$c] = sha1_file($c);
        }
    }
    // Server configuration attackers change to keep access: SSH, the web server and PHP.
    $snap['sys'] = [];
    $sysglobs = ['/etc/ssh/sshd_config', '/etc/ssh/sshd_config.d/*', '/root/.ssh/authorized_keys', '/etc/sudoers',
        '/etc/sudoers.d/*',
        '/etc/pam.d/su', '/etc/pam.d/sshd', '/etc/ld.so.preload', '/etc/nginx/nginx.conf', '/etc/nginx/conf.d/*',
        '/etc/nginx/sites-enabled/*',
        '/etc/apache2/apache2.conf', '/etc/apache2/conf-enabled/*', '/etc/apache2/sites-enabled/*', '/etc/httpd/conf/httpd.conf',
        '/etc/httpd/conf.d/*', '/etc/php/*/*/php.ini', '/etc/php/*/*/conf.d/*', '/etc/php/*/fpm/pool.d/*', '/etc/php.ini',
        '/etc/php.d/*',
        '/etc/systemd/system/*.service', '/etc/systemd/system/*.timer'];
    foreach ($sysglobs as $g) {
        foreach (glob($g) ?: [] as $f) {
            if (is_file($f) && is_readable($f)) {
                $snap['sys'][$f] = (string) @sha1_file($f);
            }
        }
    }
    $webuser = (string) ($m->enrolled['webuser'] ?? ms_web_user($m));
    $home = function_exists('posix_getpwnam') && ($p = @posix_getpwnam($webuser)) ? $p['dir'] : '/var/www';
    foreach (['.bashrc', '.profile', '.ssh/authorized_keys'] as $f) {
        if (is_file($home . '/' . $f) || is_link($home . '/' . $f)) {
            // The web user owns these: never follow a link they planted.
            $snap['cron'][$home . '/' . $f] = ms_fingerprint($home . '/' . $f);
        }
    }
    return $snap;
}

// Privilege separation: root reads the site through an unprivileged reader account.

/**
 * Name of the reader account "enroll" creates when none is given.
 */
const MS_READER_DEFAULT = 'site-shield';

/**
 * Whether PHP can start a process as another account (pcntl and posix, standard in the PHP command line).
 *
 * @return bool
 */
function ms_reader_supported(): bool {
    foreach (
        ['pcntl_fork', 'pcntl_waitpid', 'posix_setuid', 'posix_setgid', 'posix_initgroups', 'posix_kill',
        'stream_socket_pair'] as $fn
    ) {
        if (!function_exists($fn)) {
            return false;
        }
    }
    return true;
}

/**
 * The enrolled reader account, checked: a real account that is neither root nor the web server.
 *
 * @param MS_Moodle $m
 * @return array|null [name, uid, gid]
 */
function ms_reader_account(MS_Moodle $m): ?array {
    $name = (string) ($m->enrolled['reader'] ?? '');
    if ($name === '' || !ms_valid_user($name) || !function_exists('posix_getpwnam')) {
        return null;
    }
    $pw = @posix_getpwnam($name);
    if (!$pw || (int) $pw['uid'] === 0 || (int) $pw['gid'] === 0) {
        return null;
    }
    $web = @posix_getpwnam((string) ($m->enrolled['webuser'] ?? ''));
    if ($web && (int) $web['uid'] === (int) $pw['uid']) {
        return null;
    }
    return ['name' => $name, 'uid' => (int) $pw['uid'], 'gid' => (int) $pw['gid']];
}

/**
 * Whether root should read this site through its reader account.
 *
 * @param MS_Moodle $m
 * @return bool
 */
function ms_use_reader(MS_Moodle $m): bool {
    return ms_is_root() && !defined('SITESHIELD_LIBRARY') && $m->enrolled !== null && ms_reader_supported()
        && ms_reader_account($m) !== null;
}

/**
 * Say why root is reading the site itself, when it is.
 *
 * @param MS_Report $r
 * @param MS_Moodle $m
 * @return void
 */
function ms_reader_notice(MS_Report $r, MS_Moodle $m): void {
    if (!ms_is_root() || defined('SITESHIELD_LIBRARY') || $m->enrolled === null) {
        return;
    }
    $why = !ms_reader_supported() ? ms_t('reader_unsupported')
        : ((string) ($m->enrolled['reader'] ?? '') === '' ? ms_t('reader_none')
        : ms_t('reader_unusable', ['reader' => $m->enrolled['reader']]));
    $r->add(
        'medium',
        'siteshield_rootreads',
        [
            'why' => $why,
            'root' => $m->root,
            'dataroot' => $m->dataroot(),
            'webuser' => (string) ($m->enrolled['webuser'] ?? 'www-data'),
        ]
    );
}

/**
 * Make sure the reader account exists and can read the site (it joins the web server's group). Root only.
 *
 * @param string $reader
 * @param string $webuser
 * @return array [bool ok, string message]
 */
function ms_ensure_reader(string $reader, string $webuser): array {
    if (!function_exists('posix_getpwnam') || !ms_can_exec()) {
        return [false, 'Cannot manage accounts here (PHP posix or shell commands are not available).'];
    }
    $web = @posix_getpwnam($webuser);
    if (!$web) {
        return [false, 'There is no web server user "' . $webuser . '".'];
    }
    $webgroup = (string) ((@posix_getgrgid((int) $web['gid']))['name'] ?? '');
    if ($webgroup === '' || (int) $web['gid'] === 0) {
        return [false, 'The web server user\'s group could not be found, or it is root\'s group.'];
    }
    $pw = @posix_getpwnam($reader);
    if (!$pw) {
        $nologin = ms_which('nologin') ?: '/bin/false';
        ms_cmd('useradd --system --user-group --no-create-home --home-dir / --shell ' . escapeshellarg($nologin) . ' '
            . escapeshellarg($reader));
        $pw = @posix_getpwnam($reader);
        if (!$pw) {
            return [false, 'Could not create the reader account "' . $reader . '" (useradd failed).'];
        }
    }
    if ((int) $pw['uid'] === 0 || (int) $pw['uid'] === (int) $web['uid'] || (int) $pw['gid'] === 0) {
        return [false, 'The reader account "' . $reader . '" must not be root or the web server user.'];
    }
    $members = (array) ((@posix_getgrgid((int) $web['gid']))['members'] ?? []);
    if ((int) $pw['gid'] !== (int) $web['gid'] && !in_array($reader, $members, true)) {
        ms_cmd('usermod -a -G ' . escapeshellarg($webgroup) . ' ' . escapeshellarg($reader));
        $members = (array) ((@posix_getgrgid((int) $web['gid']))['members'] ?? []);
        if (!in_array($reader, $members, true)) {
            return [false, 'Could not add the reader account "' . $reader . '" to the group ' . $webgroup . ' (usermod failed).'];
        }
    }
    return [true, 'reader account ' . $reader . ' (group ' . $webgroup . ')'];
}

/**
 * Run a job as the reader account in a child process, and return what it sent back.
 *
 * The child drops every root privilege before the job starts, so code or files planted in the site
 * can never be opened by root. The parent waits no longer than $timeout and accepts at most 256 MB.
 *
 * @param array $acct [name, uid, gid] from ms_reader_account()
 * @param callable $job returns an array
 * @param int $timeout seconds
 * @return array [array|null result, string|null error]
 */
function ms_as_reader(array $acct, callable $job, int $timeout): array {
    $pair = @stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
    if (!$pair) {
        return [null, ms_t('reader_nochannel')];
    }
    // Anything buffered now would otherwise be written twice, once by each process.
    fflush(STDOUT);
    fflush(STDERR);
    $pid = pcntl_fork();
    if ($pid === -1) {
        fclose($pair[0]);
        fclose($pair[1]);
        return [null, ms_t('reader_nostart')];
    }
    if ($pid === 0) {
        fclose($pair[0]);
        $dropped = @posix_initgroups($acct['name'], $acct['gid']) && @posix_setgid($acct['gid']) && @posix_setuid($acct['uid'])
            && posix_getuid() === $acct['uid'] && posix_geteuid() === $acct['uid'] && posix_getgid() === $acct['gid']
            && posix_getegid() === $acct['gid'] && !@posix_setuid(0);
        if (!$dropped) {
            $out = ['error' => ms_t('reader_noswitch', ['reader' => $acct['name']])];
        } else {
            @chdir('/');
            umask(077);
            putenv('HOME=/');
            try {
                $out = ['ok' => $job()];
            } catch (\Throwable $e) {
                $out = ['error' => get_class($e) . ': ' . $e->getMessage()];
            }
        }
        $json = (string) json_encode($out, JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR);
        for ($off = 0, $len = strlen($json); $off < $len;) {
            $n = @fwrite($pair[1], substr($json, $off, 1048576));
            if (!$n) {
                break;
            }
            $off += $n;
        }
        fclose($pair[1]);
        exit($dropped ? 0 : 97);
    }
    fclose($pair[1]);
    stream_set_blocking($pair[0], false);
    $buf = '';
    $error = null;
    $deadline = time() + max(60, $timeout);
    while (true) {
        $left = $deadline - time();
        if ($left <= 0) {
            $error = ms_t('reader_timeout', ['minutes' => round(max(60, $timeout) / 60)]);
            break;
        }
        $rd = [$pair[0]];
        $wr = null;
        $ex = null;
        $n = @stream_select($rd, $wr, $ex, min($left, 5));
        if ($n === false || $n === 0) {
            continue;
        }
        $chunk = fread($pair[0], 1048576);
        if ($chunk === false || ($chunk === '' && feof($pair[0]))) {
            break;
        }
        $buf .= $chunk;
        if (strlen($buf) > 268435456) {
            $error = ms_t('reader_toomuch');
            break;
        }
    }
    fclose($pair[0]);
    if ($error !== null) {
        @posix_kill($pid, 9);
    }
    pcntl_waitpid($pid, $status);
    if ($error !== null) {
        return [null, $error];
    }
    $data = json_decode($buf, true);
    if (!is_array($data)) {
        return [null, ms_t('reader_stopped', ['status' => pcntl_wifexited($status) ? pcntl_wexitstatus($status) : 'signal'])];
    }
    if (isset($data['error'])) {
        return [null, ms_clean_text($data['error'])];
    }
    return [is_array($data['ok'] ?? null) ? $data['ok'] : [], null];
}

/**
 * Run part of a scan as the reader account and add what it found to the report.
 *
 * @param MS_Report $r
 * @param MS_Moodle $m the site as root knows it (enrolled paths; not read)
 * @param array $opts
 * @param callable $job function (MS_Report $r, MS_Moodle $m): array, run as the reader
 * @param int $timeout seconds
 * @return array|null what the job returned, or null when it failed
 */
function ms_reader_job(MS_Report $r, MS_Moodle $m, array $opts, callable $job, int $timeout): ?array {
    $acct = ms_reader_account($m);
    [$data, $err] = ms_as_reader($acct, function () use ($m, $job) {
        ms_root_run(true);
        ms_gap(null, true);
        $site = new MS_Moodle($m->root);
        $site->enrolled = $m->enrolled;
        $rr = new MS_Report();
        $extra = $job($rr, $site);
        return ['findings' => $rr->findings, 'notes' => $rr->notetexts, 'meta' => $rr->meta,
            'gaps' => array_merge($rr->gaps, ms_gap(null, true)), 'extra' => $extra];
    }, $timeout);
    if ($data === null) {
        $r->add('high', 'siteshield_readerfailed', ['reader' => $acct['name'], 'error' => $err]);
        ms_gap(ms_t('gap_reader', ['reader' => $acct['name'], 'error' => $err]));
        return null;
    }
    ms_import_reader($r, $data);
    return is_array($data['extra'] ?? null) ? $data['extra'] : [];
}

/**
 * Add what the reader process found to root's report, keeping only well-formed, bounded values.
 *
 * @param MS_Report $r
 * @param array $data
 * @return void
 */
function ms_import_reader(MS_Report $r, array $data): void {
    $str = function ($v, int $max): string {
        return is_scalar($v) ? substr((string) $v, 0, $max) : '';
    };
    $clean = function ($v, int $depth = 0) use (&$clean, $str) {
        if (!is_array($v)) {
            return $str($v, 4000);
        }
        if ($depth > 2) {
            return '';
        }
        $out = [];
        foreach (array_slice($v, 0, 20000, true) as $k => $item) {
            $out[is_int($k) ? $k : $str($k, 500)] = $clean($item, $depth + 1);
        }
        return $out;
    };
    $quiet = MS_CLI::$quiet;
    MS_CLI::$quiet = true; // The reader already showed these as it found them.
    foreach (array_slice(is_array($data['findings'] ?? null) ? $data['findings'] : [], 0, 5000) as $f) {
        // The texts are root's own: the reader only names the finding and gives its values.
        if (
            !is_array($f) || !isset(MS_Report::ORDER[$f['severity'] ?? ''])
                || !is_string($f['code'] ?? null) || !isset(ms_finding_texts()[$f['code']])
        ) {
            continue;
        }
        $params = [];
        foreach (array_slice(is_array($f['params'] ?? null) ? $f['params'] : [], 0, 20, true) as $k => $v) {
            $params[$str($k, 50)] = ms_clean_text($v, 8000);
        }
        $ev = [];
        foreach (array_slice(is_array($f['evidence'] ?? null) ? $f['evidence'] : [], 0, 500, true) as $k => $e) {
            $ev[] = ms_clean_text($f['evidencetexts'][$k] ?? $e);
        }
        $r->add((string) $f['severity'], $f['code'], $params, $ev);
    }
    MS_CLI::$quiet = $quiet;
    foreach (array_slice(is_array($data['notes'] ?? null) ? $data['notes'] : [], 0, 200) as $n) {
        $n = ms_clean_text($n);
        if (is_array($n) && ms_starts($n['t'] ?? '', 'note_')) {
            $r->note(substr($n['t'], 5), $n['a']);
        }
    }
    foreach (array_slice(is_array($data['gaps'] ?? null) ? $data['gaps'] : [], 0, 500) as $g) {
        ms_gap(ms_clean_text($g));
    }
    $meta = is_array($data['meta'] ?? null) ? $data['meta'] : [];
    foreach (
        ['site', 'addon_plugins', 'code_files', 'integrity_files_compared', 'integrity_reference', 'moodle_branch',
        'moodle_release', 'moodledata_files_checked', 'site_admins'] as $k
    ) {
        if (array_key_exists($k, $meta)) {
            $r->meta[$k] = $clean($meta[$k]);
        }
    }
    foreach (array_slice(is_array($meta['userrefs'] ?? null) ? $meta['userrefs'] : [], 0, 1000) as $u) {
        if (is_array($u) && isset($u['id']) && is_numeric($u['id'])) {
            $r->user((int) $u['id'], $str($u['username'] ?? '', 100), $str($u['ip'] ?? '', 64));
        }
    }
}

/**
 * The site's part of a baseline, read by the reader account, checked, with root's own part added.
 *
 * @param MS_Moodle $m
 * @param array $opts
 * @param MS_Report $r where a failure is reported
 * @return array|null
 */
function ms_reader_snapshot(MS_Moodle $m, array $opts, MS_Report $r): ?array {
    $host = ms_snapshot_host($m);
    $snap = ms_reader_job($r, $m, $opts, function (MS_Report $rr, MS_Moodle $mm) use ($opts, $host) {
        return ms_snapshot($mm, ['_host' => $host] + $opts);
    }, (int) ($opts['max-time'] ?? 10800));
    if ($snap === null) {
        return null;
    }
    $fp = function ($v): string {
        return is_string($v) && preg_match('/^(link:)?[0-9a-f]{40}$|^$/', $v) ? $v : '';
    };
    $out = ['time' => time(), 'root' => $m->root, 'release' => substr((string) ($snap['release'] ?? ''), 0, 200), 'code' => [],
        'data' => [], 'admins' => [], 'adminids' => [], 'plugins' => [], 'cron' => $host['cron'], 'sys' => $host['sys'],
        'config' => $fp($snap['config'] ?? '')];
    foreach (['code', 'data'] as $k) {
        foreach (is_array($snap[$k] ?? null) ? $snap[$k] : [] as $rel => $sum) {
            if (is_string($rel) && strlen($rel) < 4096 && count($out[$k]) < 2000000) {
                $out[$k][$rel] = $fp($sum);
            }
        }
    }
    foreach (['admins', 'plugins'] as $k) {
        foreach (is_array($snap[$k] ?? null) ? $snap[$k] : [] as $v) {
            if (is_scalar($v)) {
                $out[$k][] = substr((string) $v, 0, 200);
            }
        }
    }
    foreach (is_array($snap['adminids'] ?? null) ? $snap['adminids'] : [] as $name => $id) {
        $out['adminids'][substr((string) $name, 0, 200)] = (int) $id;
    }
    return $out;
}

/**
 * Compare the site with the baseline, reading the site as the reader account when root has one.
 *
 * @param MS_Moodle $m
 * @param array $opts
 * @param MS_Report $r
 * @return void
 */
function ms_watch_site(MS_Moodle $m, array $opts, MS_Report $r): void {
    if (!ms_use_reader($m)) {
        ms_reader_notice($r, $m);
        $m->parse();
        ms_check_enrolment($r, $m);
        ms_watch($m, $opts, $r);
        return;
    }
    $opts['_baseline'] = ms_read_baseline(ms_state_file($opts, $m));
    $opts['_host'] = ms_snapshot_host($m);
    ms_reader_job($r, $m, $opts, function (MS_Report $rr, MS_Moodle $mm) use ($opts) {
        ms_check_enrolment($rr, $mm);
        ms_watch($mm, $opts, $rr);
        return [];
    }, (int) ($opts['max-time'] ?? 1800));
}

/**
 * The text of a baseline file, or null when there is none.
 *
 * @param string $sf
 * @return string|null
 */
function ms_read_baseline(string $sf): ?string {
    if (is_link($sf) || !is_file($sf)) {
        return null;
    }
    return ms_read($sf, 268435456);
}

/**
 * Compare the site with the recorded baseline and report changes.
 *
 * @param MS_Moodle $m
 * @param array $opts
 * @param MS_Report $r
 */
function ms_watch(MS_Moodle $m, array $opts, MS_Report $r): void {
    ms_offline(!empty($opts['offline']));
    $sf = ms_state_file($opts, $m);
    // Root reads its own baseline and hands it to the reader, which cannot open root's state folder.
    $base = array_key_exists('_baseline', $opts) ? $opts['_baseline'] : ms_read_baseline($sf);
    if ($base === null) {
        $r->add('high', 'watch_nobaseline');
        return;
    }
    $old = json_decode((string) $base, true);
    if (!is_array($old) || !isset($old['code'], $old['data'], $old['release'])) {
        $r->add('high', 'watch_badbaseline', ['file' => $sf]);
        return;
    }
    $new = ms_snapshot($m, $opts);
    $upgraded = $old['release'] !== $new['release'];
    // Many files changing or vanishing at once outside an upgrade: ransomware, a wiper or a bad deploy.
    $churn = count(array_diff_key($old['code'], $new['code']));
    foreach (array_intersect_key($new['code'], $old['code']) as $rel => $h) {
        $churn += $old['code'][$rel] !== $h ? 1 : 0;
    }
    if (!$upgraded && $churn >= 200) {
        $r->add('critical', 'watch_churn', ['count' => $churn]);
    }
    $gone = array_keys(array_diff_key($old['code'], $new['code']));
    if ($gone && !$upgraded && $churn < 200) {
        $r->add('medium', 'watch_deleted', ['count' => count($gone)], array_slice($gone, 0, 30));
    }
    foreach ($new['sys'] ?? [] as $f => $h) {
        if (isset($old['sys']) && ($old['sys'][$f] ?? null) !== $h) {
            $r->add('high', isset($old['sys'][$f]) ? 'watch_systemchanged' : 'watch_systemnew', ['file' => $f]);
        }
    }
    foreach (['code' => ms_t('place_code'), 'data' => ms_t('place_data')] as $k => $label) {
        $added = array_diff_key($new[$k], $old[$k]);
        $changed = [];
        foreach (array_intersect_key($new[$k], $old[$k]) as $rel => $h) {
            if ($old[$k][$rel] !== $h) {
                $changed[] = $rel;
            }
        }
        $base = $k === 'code' ? $m->root : $m->dataroot();
        if ($k === 'data') {
            // Moodle rebuilds its own caches (after a purge or upgrade): only their content matters.
            $regen = array_filter(array_merge(array_keys($added), $changed), 'tool_siteshield\engine\ms_is_moodledata_generated');
            foreach ($regen as $rel) {
                $hits = ms_scan_file($base . '/' . $rel, ['critical', 'high']);
                if ($hits) {
                    $r->add(
                        'critical',
                        'watch_cachecode',
                        ['file' => $rel],
                        ms_hit_evidence($hits)
                    );
                }
            }
            $added = array_diff_key($added, array_flip($regen));
            $changed = array_values(array_diff($changed, $regen));
        }
        $plain = [];
        foreach (array_keys($added) as $rel) {
            $hits = ms_scan_file($base . '/' . $rel, ['critical', 'high', 'medium']);
            if (!$hits) {
                $plain[] = $rel;
                continue;
            }
            $r->add(
                'critical',
                'watch_newshellfile',
                ['place' => $label, 'file' => $rel],
                ms_hit_evidence($hits)
            );
        }
        // New files without webshell patterns: one finding per file while there are few, one summary when there are many.
        $sev = $k === 'data' ? 'high' : ($upgraded ? 'info' : 'high');
        if (count($plain) > 5) {
            $r->add($sev, 'watch_newfiles', ['count' => count($plain), 'place' => $label], array_slice($plain, 0, 40));
        } else {
            foreach ($plain as $rel) {
                $r->add($sev, 'watch_newfile', ['place' => $label, 'file' => $rel]);
            }
        }
        if ($changed) {
            $r->add(
                $upgraded ? 'info' : 'high',
                $upgraded ? 'watch_changedupgraded' : 'watch_changed',
                ['count' => count($changed), 'place' => $label],
                array_slice($changed, 0, 30)
            );
        }
    }
    if ($new['config'] !== $old['config']) {
        $r->add('high', 'watch_config');
    }
    $na = array_diff($new['admins'], $old['admins'] ?? []);
    if ($na) {
        foreach ($na as $u) {
            if (isset($new['adminids'][$u])) {
                $r->user((int) $new['adminids'][$u], (string) $u);
            }
        }
        $r->add('critical', 'watch_newadmins', ['names' => implode(', ', $na)]);
    }
    $np = array_diff($new['plugins'], $old['plugins']);
    if ($np) {
        $r->add('high', 'watch_newplugins', ['names' => implode(', ', $np)]);
    }
    foreach ($new['cron'] as $f => $h) {
        if (($old['cron'][$f] ?? null) !== $h) {
            $r->add('high', isset($old['cron'][$f]) ? 'watch_cronchanged' : 'watch_cronnew', ['file' => $f]);
        }
    }
    // Fast host checks every run.
    foreach (MS_IOC_FILES as $f => $why) {
        if (file_exists($f)) {
            $r->add('critical', 'watch_attackfile', ['file' => $f, 'why' => ms_t($why)]);
        }
    }
    if (!$r->findings) {
        $r->pass('watch_nochanges', ['date' => date('Y-m-d H:i', (int) $old['time'])]);
    }
}

/**
 * Send root's own alert for new critical or high findings, by e-mail and/or webhook.
 *
 * Each destination keeps its own record of what it was told. A finding only counts as sent once that
 * destination accepted it (mail() returned true, or the webhook answered 2xx), so a failed send is tried
 * again on the next run, and the failure itself is added to the report.
 *
 * @param MS_Report $r
 * @param array $opts
 * @param MS_Moodle $m
 * @return void
 */
function ms_alert(MS_Report $r, array $opts, MS_Moodle $m): void {
    $email = (string) ($opts['email'] ?? ($m->enrolled['email'] ?? ''));
    $hook = (string) ($opts['webhook'] ?? ($m->enrolled['webhook'] ?? ''));
    $dests = [];
    if ($email !== '') {
        $dests['email'] = $email;
    }
    if ($hook !== '') {
        $dests['webhook'] = $hook;
    }
    if (!$dests) {
        return;
    }
    $serious = array_values(array_filter($r->sorted(), function ($f) {
        return in_array($f['severity'], ['critical', 'high'], true);
    }));
    $statefile = dirname(ms_state_file($opts, $m)) . '/alerts-' . substr(sha1($m->root), 0, 10) . '.json';
    $state = is_file($statefile) && !is_link($statefile) ? (json_decode(ms_read($statefile, 1048576), true) ?: []) : [];
    if (isset($state['ids'])) {
        // Format before 1.0.4: one record for every destination.
        $state = ['email' => $state, 'webhook' => $state];
    }
    $ids = array_column($serious, 'id');
    sort($ids);
    $c = $r->counts();
    $host = (string) gethostname();
    $subject = '[Site Shield] ' . $r->verdict() . ' on ' . $host . ' (' . $c['critical'] . ' critical, ' . $c['high'] . ' high)';
    $subject = preg_replace('/[\r\n]+/', ' ', $subject);
    $failed = [];
    $changed = false;
    foreach ($dests as $kind => $to) {
        $known = $state[$kind]['ids'] ?? [];
        $new = array_diff($ids, $known);
        $due = $serious && ($new || time() - (int) ($state[$kind]['time'] ?? 0) >= 86400);
        if (!$due) {
            if (!$serious && ($known || !empty($state[$kind]['failed']))) {
                $state[$kind] = ['ids' => [], 'time' => 0];
                $changed = true;
            }
            continue;
        }
        $error = $kind === 'email' ? ms_send_mail($to, $subject, ms_render_text($r, false))
            : ms_send_webhook($to, $subject, $host, $m, $serious, $r);
        if ($error === null) {
            $state[$kind] = ['ids' => $ids, 'time' => time()];
        } else {
            $failed[] = ms_t($kind === 'email' ? 'alert_email' : 'alert_webhook', ['error' => $error]);
            $state[$kind] = ['ids' => $known, 'time' => (int) ($state[$kind]['time'] ?? 0), 'failed' => time(),
                'error' => ms_render($error)];
        }
        $changed = true;
    }
    if ($changed && !ms_atomic_write($statefile, (string) json_encode($state), 0600)) {
        $failed[] = ms_t('alert_notsaved', ['file' => $statefile]);
    }
    if ($failed) {
        $r->add('high', 'siteshield_alertfailed', ['errors' => ms_list('; ', $failed)]);
    }
}

/**
 * Hand an alert to the local mail system.
 *
 * @param string $to
 * @param string $subject
 * @param string $body
 * @return array|null error (a phrase), or null when the mail system accepted it
 */
function ms_send_mail(string $to, string $subject, string $body): ?array {
    if (!filter_var($to, FILTER_VALIDATE_EMAIL)) {
        return ms_t('alert_badaddress');
    }
    if (!function_exists('mail')) {
        return ms_t('alert_nomail');
    }
    return @mail($to, $subject, $body) ? null : ms_t('alert_mailrefused');
}

/**
 * Post an alert to a webhook. Account names are taken out of the titles, as the Moodle plugin does.
 *
 * @param string $hook
 * @param string $subject
 * @param string $host
 * @param MS_Moodle $m
 * @param array $serious findings
 * @param MS_Report $r
 * @return array|null error (a phrase), or null when the webhook answered 2xx
 */
function ms_send_webhook(string $hook, string $subject, string $host, MS_Moodle $m, array $serious, MS_Report $r): ?array {
    if (!ms_starts($hook, 'https://')) {
        return ms_t('alert_nothttps');
    }
    if (!function_exists('curl_init')) {
        return ms_t('alert_nocurl');
    }
    $names = array_filter(array_column($r->meta['userrefs'] ?? [], 'username'), 'strlen');
    $items = array_map(function ($f) use ($names) {
        $title = $f['title'];
        foreach ($names as $name) {
            $pattern = '/(?<![A-Za-z0-9_.@-])' . preg_quote((string) $name, '/') . '(?![A-Za-z0-9_@-])/u';
            $title = preg_replace($pattern, '[account]', $title) ?? $title;
        }
        return ['severity' => $f['severity'], 'area' => $f['area'], 'title' => $title];
    }, $serious);
    $ch = curl_init($hook);
    curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 15,
        CURLOPT_PROTOCOLS => CURLPROTO_HTTPS, CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_HTTPHEADER => ['Content-Type: application/json'],
        CURLOPT_POSTFIELDS => json_encode(['text' => $subject, 'host' => $host, 'site' => $m->root, 'findings' => $items])]);
    $res = curl_exec($ch);
    $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $err = curl_error($ch);
    curl_close($ch);
    if ($res === false) {
        return ms_t('alert_unreachable', ['error' => $err ?: ms_t('alert_noanswer')]);
    }
    return ($code >= 200 && $code < 300) ? null : ms_t('alert_httpcode', ['code' => $code]);
}

/**
 * Tell an outside monitor (a "dead man's switch" such as Healthchecks or Uptime Kuma) that this run finished.
 *
 * The monitor alerts when the pings stop, which catches what root's own alerts cannot: a scan that no
 * longer runs, crashes or is killed. The URL is given with --ping or saved by "enroll".
 *
 * @param MS_Report $r
 * @param array $opts
 * @param MS_Moodle $m
 * @param string $cmd check or watch
 * @return void
 */
function ms_ping(MS_Report $r, array $opts, MS_Moodle $m, string $cmd): void {
    $url = (string) ($opts['ping'] ?? ($m->enrolled['ping'] ?? ''));
    if ($url === '') {
        return;
    }
    if (!ms_starts($url, 'https://') || !function_exists('curl_init')) {
        $r->add('medium', 'siteshield_pingsetup');
        return;
    }
    $ch = curl_init($url . (ms_contains($url, '?') ? '&' : '?') . 'kind=' . $cmd);
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 10, CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
        CURLOPT_FOLLOWLOCATION => false]);
    $res = curl_exec($ch);
    $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    if ($res === false || $code < 200 || $code >= 300) {
        if ($res === false) {
            $r->add('medium', 'siteshield_pingfailed');
        } else {
            $r->add('medium', 'siteshield_pingrefused', ['code' => $code]);
        }
    }
}

// Rendering.

/**
 * The report as terminal text.
 *
 * @param MS_Report $r
 * @param bool $color
 * @return string
 */
function ms_render_text(MS_Report $r, bool $color = true): string {
    $c = $r->counts();
    $o = "\nSite Shield " . MS_VERSION . " — " . ($r->meta['site'] ?? '') . "\n";
    $o .= str_repeat('─', 72) . "\n";
    $o .= sprintf(
        "Verdict: %s   Score: %d/100   Critical %d · High %d · Medium %d · Low %d\n",
        $r->verdict(),
        $r->score(),
        $c['critical'],
        $c['high'],
        $c['medium'],
        $c['low']
    );
    $o .= str_repeat('─', 72) . "\n";
    foreach ($r->sorted() as $f) {
        if ($f['severity'] === 'pass') {
            continue;
        }
        $badge = $color ? MS_CLI::badge($f['severity']) : strtoupper(str_pad($f['severity'], 8));
        $o .= "\n" . $badge . ' [' . $f['area'] . '] ' . $f['title'] . "\n";
        if ($f['detail']) {
            $o .= '  ' . wordwrap($f['detail'], 96, "\n  ") . "\n";
        }
        foreach (array_slice($f['evidence'], 0, 12) as $e) {
            $o .= '    • ' . $e . "\n";
        }
        if (count($f['evidence']) > 12) {
            $o .= '    • … and ' . (count($f['evidence']) - 12) . " more\n";
        }
        if ($f['fix']) {
            $o .= '  Fix: ' . wordwrap($f['fix'], 96, "\n       ") . "\n";
        }
    }
    $passes = array_filter($r->findings, function ($f) {
        return $f['severity'] === 'pass';
    });
    if ($passes) {
        $o .= "\nPassed\n";
        foreach ($passes as $f) {
            $o .= '  ✓ ' . $f['title'] . "\n";
        }
    }
    if ($r->notes) {
        $o .= "\nNotes\n";
        foreach ($r->notes as $n) {
            $o .= '  · ' . $n . "\n";
        }
    }
    return $o . "\n";
}

/**
 * Escape text for HTML.
 *
 * @param string $s
 * @return string
 */
function ms_h(string $s): string {
    return htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
}

/**
 * The report as a standalone HTML page.
 *
 * @param MS_Report $r
 * @return string
 */
function ms_render_html(MS_Report $r): string {
    $c = $r->counts();
    $score = $r->score();
    $verdict = $r->verdict();
    $tone = $c['critical'] ? 'danger' : ($c['high'] ? 'warn' : ($c['medium'] ? 'caution' : 'ok'));
    $site = ms_h($r->meta['site'] ?? '');
    $when = date('j M Y, H:i T');
    $circ = 2 * M_PI * 52;
    $dash = round($circ * $score / 100, 1);
    $rows = '';
    $areas = [];
    foreach ($r->sorted() as $i => $f) {
        $areas[$f['area']] = true;
        $ev = '';
        if ($f['evidence']) {
            $ev = '<ul class="ev">' . implode('', array_map(function ($e) {
                return '<li><code>' . ms_h($e) . '</code></li>';
            }, array_slice($f['evidence'], 0, 40))) . '</ul>';
        }
        $body = ($f['detail'] ? '<p>' . ms_h($f['detail']) . '</p>' : '') . $ev . (
            $f['fix'] ? '<div class="fix"><span>How to fix</span>' . ms_h($f['fix']) . '</div>' : ''
        );
        $open = in_array($f['severity'], ['critical', 'high'], true) ? ' open' : '';
        $rows .= '<details class="f s-' . $f['severity'] . '" data-sev="' . $f['severity'] . '"' . $open
            . '><summary><span class="pill">' . (
            $f['severity'] === 'pass' ? 'OK' : ucfirst($f['severity'])
        ) . '</span><span class="t">' . ms_h($f['title']) . '</span><span class="a">' . ms_h($f['area']) . '</span></summary>' . (
            $body ? '<div class="b">' . $body . '</div>' : ''
        ) . '</details>';
    }
    $notes = $r->notes ? '<section class="card notes"><h2>Notes</h2><ul>' . implode('', array_map(function ($n) {
        return '<li>' . ms_h($n) . '</li>';
    }, $r->notes)) . '</ul></section>' : '';
    $meta = '';
    foreach (
        [
            'moodle_release' => 'Moodle',
            'php' => 'Scanner PHP',
            'host' => 'Server',
            'web_user' => 'Web user',
            'code_files' => 'Code files checked',
        ] as $k => $label
    ) {
        if (isset($r->meta[$k])) {
            $meta .= '<div><dt>' . $label . '</dt><dd>' . ms_h((string) $r->meta[$k]) . '</dd></div>';
        }
    }
    $tiles = '';
    foreach (
        ['critical' => 'Critical', 'high' => 'High', 'medium' => 'Medium', 'low' => 'Low', 'pass' => 'Passed'] as $k => $label
    ) {
        $tiles .= '<button class="tile k-' . $k . '" data-filter="' . $k . '"><span class="n">' . $c[$k]
            . '</span><span class="l">' . $label . '</span></button>';
    }
    $ver = MS_VERSION;
    // phpcs:disable moodle.Files.LineLength -- generated config or page text, kept as written.
    return <<<HTML
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Site Shield report · $site</title>
<style>
:root{--bg:#f7f8fa;--card:#fff;--ink:#0f172a;--mute:#64748b;--line:#e5e7eb;--brand:#4f46e5;--danger:#dc2626;--warn:#ea580c;--caution:#ca8a04;--low:#0891b2;--ok:#16a34a;--shadow:0 1px 2px rgba(15,23,42,.04),0 8px 24px rgba(15,23,42,.06)}
@media (prefers-color-scheme:dark){:root{--bg:#0b0d12;--card:#12151c;--ink:#e5e7eb;--mute:#94a3b8;--line:#232836;--shadow:0 1px 2px rgba(0,0,0,.3),0 8px 24px rgba(0,0,0,.35)}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;-webkit-font-smoothing:antialiased}
.wrap{max-width:1040px;margin:0 auto;padding:48px 24px 96px}
header{display:flex;align-items:center;gap:12px;margin-bottom:32px}.logo{width:36px;height:36px;border-radius:10px;background:linear-gradient(135deg,#6366f1,#4338ca);display:grid;place-items:center;color:#fff}
header h1{font-size:18px;font-weight:600;letter-spacing:-.01em;margin:0}header p{margin:0;color:var(--mute);font-size:13px}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;box-shadow:var(--shadow);padding:24px}
.hero{display:grid;grid-template-columns:auto 1fr;gap:32px;align-items:center;margin-bottom:24px}
.ring{position:relative;width:132px;height:132px}.ring svg{transform:rotate(-90deg)}.ring .v{position:absolute;inset:0;display:grid;place-items:center;text-align:center}.ring b{font-size:32px;font-weight:600;letter-spacing:-.02em;display:block;line-height:1}.ring small{color:var(--mute);font-size:12px}
.verdict{font-size:32px;font-weight:600;letter-spacing:-.02em;margin:0 0 4px}.tone-danger .verdict{color:var(--danger)}.tone-warn .verdict{color:var(--warn)}.tone-caution .verdict{color:var(--caution)}.tone-ok .verdict{color:var(--ok)}
.sub{color:var(--mute);margin:0 0 16px}dl{display:flex;flex-wrap:wrap;gap:8px 24px;margin:0}dl div{min-width:120px}dt{font-size:12px;color:var(--mute)}dd{margin:0;font-size:13px;font-weight:500}
.tiles{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin-bottom:24px}.tile{all:unset;cursor:pointer;background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px;min-height:44px;transition:transform .15s ease-out,border-color .15s}
.tile:hover,.tile:focus-visible,.tile.on{border-color:var(--brand);transform:translateY(-1px)}.tile:focus-visible{outline:2px solid var(--brand);outline-offset:2px}.tile .n{display:block;font-size:24px;font-weight:600;letter-spacing:-.02em}.tile .l{font-size:13px;color:var(--mute)}
.k-critical .n{color:var(--danger)}.k-high .n{color:var(--warn)}.k-medium .n{color:var(--caution)}.k-low .n{color:var(--low)}.k-pass .n{color:var(--ok)}
h2{font-size:15px;font-weight:600;margin:0 0 12px;letter-spacing:-.01em}
details.f{background:var(--card);border:1px solid var(--line);border-radius:12px;margin-bottom:8px;overflow:hidden}details.f[hidden]{display:none}
summary{display:flex;align-items:center;gap:12px;padding:14px 16px;cursor:pointer;list-style:none;min-height:44px}summary::-webkit-details-marker{display:none}summary:focus-visible{outline:2px solid var(--brand);outline-offset:-2px}
.pill{font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.04em;padding:3px 8px;border-radius:999px;flex:none;min-width:72px;text-align:center}
.s-critical .pill{background:color-mix(in srgb,var(--danger) 14%,transparent);color:var(--danger)}.s-high .pill{background:color-mix(in srgb,var(--warn) 14%,transparent);color:var(--warn)}.s-medium .pill{background:color-mix(in srgb,var(--caution) 16%,transparent);color:var(--caution)}.s-low .pill{background:color-mix(in srgb,var(--low) 14%,transparent);color:var(--low)}.s-info .pill{background:var(--line);color:var(--mute)}.s-pass .pill{background:color-mix(in srgb,var(--ok) 14%,transparent);color:var(--ok)}
.s-critical{border-left:3px solid var(--danger)!important}.t{flex:1;font-weight:500}.a{font-size:12px;color:var(--mute);flex:none}
.b{padding:0 16px 16px 100px;color:var(--ink)}.b p{margin:0 0 12px;color:var(--mute)}.ev{margin:0 0 12px;padding:0;list-style:none}.ev li{margin-bottom:4px}code{font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:2px 6px;word-break:break-all}
.fix{background:color-mix(in srgb,var(--brand) 7%,transparent);border:1px solid color-mix(in srgb,var(--brand) 20%,transparent);border-radius:10px;padding:12px 14px;font-size:14px}.fix span{display:block;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.04em;color:var(--brand);margin-bottom:4px}
.notes{margin-top:24px}.notes ul{margin:0;padding-left:18px;color:var(--mute);font-size:14px}footer{margin-top:48px;color:var(--mute);font-size:12px;text-align:center}
@media (max-width:720px){.hero{grid-template-columns:1fr}.tiles{grid-template-columns:repeat(3,1fr)}.b{padding-left:16px}.a{display:none}}
</style></head><body><div class="wrap">
<header><div class="logo"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg></div><div><h1>Site Shield</h1><p>Server compromise &amp; hardening report · $when</p></div></header>
<section class="card hero tone-$tone"><div class="ring"><svg width="132" height="132"><circle cx="66" cy="66" r="52" fill="none" stroke="var(--line)" stroke-width="12"/><circle cx="66" cy="66" r="52" fill="none" stroke="var(--$tone)" stroke-width="12" stroke-linecap="round" stroke-dasharray="$dash $circ"/></svg><div class="v"><div><b>$score</b><small>of 100</small></div></div></div>
<div><p class="verdict">$verdict</p><p class="sub">$site</p><dl>$meta</dl></div></section>
<div class="tiles">$tiles</div>
<section><h2>Findings</h2>$rows</section>
$notes
<footer>Site Shield $ver · read-only scan, no site code was executed · Fix critical items first</footer>
</div>
<script>
document.querySelectorAll('.tile').forEach(function(t){t.addEventListener('click',function(){var on=t.classList.toggle('on');document.querySelectorAll('.tile').forEach(function(o){if(o!==t)o.classList.remove('on')});var k=t.dataset.filter;document.querySelectorAll('details.f').forEach(function(d){d.hidden=on&&d.dataset.sev!==k})})});
</script></body></html>
HTML;
    // phpcs:enable moodle.Files.LineLength
}

// Main.

/**
 * Print the command line help.
 */
function ms_help(): void {
    $v = MS_VERSION;
    echo <<<TXT
Site Shield $v — find and close the ways Moodle servers are being hacked.

Usage: php site-shield.php <command> [options]

Commands
  check       Full scan: PHP (PHP2Shell), server backdoors, logs, Moodle version,
              config.php, permissions, code integrity, plugins, moodledata, settings.
  harden      Write a hardening kit (php.ini, nginx/Apache, ModSecurity, config.php,
              permission scripts, egress firewall, monitoring timer) to --out.
  enroll      Record this site's paths in a root-owned file (run once, as root, at
              install). Root never takes moodledata from config.php after this.
  key         Show the report signing key's fingerprint, to confirm it in Moodle.
  baseline    Record the current state (run after a clean "check").
  watch       Compare with the baseline and alert on new PHP files, admins, plugins,
              cron jobs. Run every 15 minutes from systemd or cron.
  help        This text.

Options
  --moodle=PATH        Moodle folder (the one with config.php). Auto-detected if omitted.
  --url=https://...    Also check the site from the outside (safe GET requests only).
  --reference=PATH     Clean copy of the same Moodle release to compare against.
                       Without it, Site Shield downloads the release tag from GitHub.
  --offline            No internet: no downloads, built-in version data only.
  --deep               Also scan uploaded files in moodledata/filedir for PHP code.
  --days=N             Look-back window for new admins / plugins (default 30).
  --logs=GLOB[,GLOB]   Log files to hunt in (default: common Apache/nginx/PHP-FPM logs).
  --skip=a,b           Skip parts: php,host,logs,version,config,perms,integrity,data,db,web
  --format=text|json   Output format on stdout (default text).
  --html=FILE          Also write a shareable HTML report.
  --publish            Save the signed result in /var/lib/site-shield/reports/<site>/
                       so the Site Shield dashboard in Moodle shows this server scan.
  --dataroot=PATH      enroll (required): the moodledata folder. Check it yourself.
  --webuser=NAME       enroll (required): the user the web server runs as.
  --dbhost=, --dbport=, --dbsocket=, --dbname=
                       enroll: the database root may read, if not the one in config.php.
  --ping=URL           enroll, check, watch: https address of an outside monitor (a "dead
                       man's switch") that alerts when the pings stop. Saved by enroll.
  --server-only        check: only check the server, without a Moodle site.
  --reader=NAME        enroll: the unprivileged account that reads the site for root
                       (default site-shield, created if missing and added to the web
                       server's group). --reader=none makes root read the site itself.
  --max-time=SECONDS   check, watch, baseline: stop the site scan after this long
                       (default 10800 for check and baseline, 1800 for watch).
  --out=DIR            Where "harden" writes the kit (root: a new folder, default
                       /root/site-shield-hardening).
  --email=ADDR         check, watch: e-mail alerts (uses the server's mail()). Saved by
                       enroll, so cron lines do not need it.
  --webhook=URL        check, watch: POST JSON alerts (Slack/Teams/Discord "text").
  --no-color, --quiet

Exit codes: 0 nothing above low · 1 high/medium findings · 2 critical findings · 3 error.
Run as root for full coverage. Site Shield never runs your site's code and never writes
to your site, its moodledata or its database. Root's e-mail or webhook alert is the
trusted channel: someone who controls the web server can also control the dashboard.

TXT;
}

/**
 * Run the full check and return the report. Also used by the Site Shield Moodle plugin.
 *
 * @param MS_Moodle|null $m
 * @param array $opts
 * @return MS_Report
 */
function ms_run_check(?MS_Moodle $m, array $opts): MS_Report {
    ms_offline(!empty($opts['offline']));
    ms_gap(null, true);
    $r = new MS_Report();
    $r->meta['host'] = gethostname();
    $r->meta['php'] = PHP_VERSION;
    $r->meta['scanner'] = MS_VERSION;
    $r->meta['time'] = time();
    $r->meta['root'] = ms_is_root();
    $skip = array_flip(array_map('trim', explode(',', (string) ($opts['skip'] ?? ''))));
    if ($m) {
        $r->meta['site'] = ($m->enrolled['wwwroot'] ?? ($m->cfg['wwwroot'] ?? '')) . ' (' . $m->root . ')';
        $r->meta['web_user'] = (string) ($m->enrolled['webuser'] ?? ms_web_user($m));
    } else {
        $r->meta['site'] = 'no Moodle found';
        if (isset($opts['moodle'])) {
            $r->note('host_nomoodleat', ['path' => $opts['moodle']]);
        } else {
            $r->note('host_nomoodle');
        }
    }
    if (!isset($skip['php'])) {
        ms_check_php($r);
    }
    if (!isset($skip['host'])) {
        ms_check_persistence($r, $m);
    }
    if (!isset($skip['logs'])) {
        ms_check_logs($r, $opts);
    }
    if ($m) {
        if (ms_use_reader($m)) {
            // The site's files and database are read by the unprivileged reader account, never by root.
            ms_reader_job($r, $m, $opts, function (MS_Report $rr, MS_Moodle $mm) use ($opts, $skip) {
                ms_site_checks($rr, $mm, $opts, $skip);
                return [];
            }, (int) ($opts['max-time'] ?? 10800));
        } else {
            ms_reader_notice($r, $m);
            $m->parse();
            ms_site_checks($r, $m, $opts, $skip);
        }
        if (!isset($skip['host'])) {
            ms_check_server_health($r, $m);
        }
    }
    if (!empty($opts['url']) && !isset($skip['web'])) {
        ms_check_web($r, $m, (string) $opts['url']);
    }
    return $r;
}

/**
 * The checks that read the Moodle site itself: its code, moodledata, config.php and database.
 *
 * @param MS_Report $r
 * @param MS_Moodle $m
 * @param array $opts
 * @param array $skip parts to skip
 * @return void
 */
function ms_site_checks(MS_Report $r, MS_Moodle $m, array $opts, array $skip): void {
    ms_check_enrolment($r, $m);
    $db = isset($skip['db']) ? null : MS_DB::connect($m, $r);
    if (!isset($skip['version'])) {
        ms_check_version($r, $m, $opts, $db);
    }
    if (!isset($skip['config'])) {
        ms_check_config($r, $m);
    }
    if (!isset($skip['perms'])) {
        ms_check_permissions($r, $m);
    }
    if (!isset($skip['integrity'])) {
        ms_check_integrity($r, $m, $opts);
    }
    if (!isset($skip['data'])) {
        ms_check_moodledata($r, $m, $opts);
    }
    if (!isset($skip['files'])) {
        ms_check_exposed_files($r, $m);
    }
    if ($db) {
        ms_check_db($r, $m, $db, $opts);
        ms_check_moodle_access($r, $m, $db);
    }
}

/**
 * Report on how root knows this site's paths.
 *
 * @param MS_Report $r
 * @param MS_Moodle $m
 * @return void
 */
function ms_check_enrolment(MS_Report $r, MS_Moodle $m): void {
    if (!ms_root_run()) {
        return;
    }
    if ($m->enrolled === null) {
        $r->add('high', 'siteshield_notenrolled', ['root' => $m->root]);
        return;
    }
    $cfgdr = rtrim((string) ($m->cfg['dataroot'] ?? ''), '/');
    $real = $cfgdr === '' ? '' : (realpath($cfgdr) ?: $cfgdr);
    if ($real !== '' && $real !== $m->enrolled['dataroot']) {
        $r->add('critical', 'config_datamoved', ['enrolled' => $m->enrolled['dataroot'], 'now' => $cfgdr]);
    }
}

/**
 * Areas whose findings describe the whole server rather than this site.
 */
const MS_HOST_AREAS = ['Logs', 'Backdoors'];

/**
 * What the web tier is allowed to see of a report. Host-wide evidence (other sites' log lines, process
 * arguments, cron lines) stays with root and goes out only through root's own alerts.
 *
 * @param array $payload
 * @return array
 */
function ms_scope_for_dashboard(array $payload): array {
    foreach ($payload['findings'] as &$f) {
        if (in_array($f['area'], MS_HOST_AREAS, true) && $f['severity'] !== 'pass' && $f['evidence']) {
            $f['evidencetexts'] = [ms_t('evidence_onserver')];
            $f['evidence'] = [ms_render(ms_t('evidence_onserver'))];
        }
    }
    unset($f);
    unset($payload['meta']['root']);
    return $payload;
}

/**
 * Save a signed server scan (or heartbeat) where the Site Shield plugin's dashboard can read it.
 *
 * Root writes into a root-owned folder (/var/lib/site-shield/reports/<site>), never into moodledata,
 * which the web server controls. The signed payload names its kind and the site it belongs to, so a
 * heartbeat cannot stand in for a scan, and one site's report cannot stand in for another's.
 *
 * @param MS_Report $r
 * @param MS_Moodle $m
 * @param array $opts
 * @param string $name server-report.json or heartbeat.json
 * @return bool
 */
function ms_publish(MS_Report $r, MS_Moodle $m, array $opts, string $name = 'server-report.json'): bool {
    if ($m->dataroot() === '') {
        return false;
    }
    $dir = ms_publish_dir($m, $opts);
    if (ms_is_root() || !empty($opts['publish-root'])) {
        if (ms_is_root() && $m->enrolled === null && empty($opts['publish-root'])) {
            MS_CLI::say('Not publishing: root has not enrolled this site. Run once: site-shield enroll --moodle=' . $m->root);
            return false;
        }
        $base = dirname($dir);
        // Only root and this site's web server group may read the reports: other accounts on a shared server may not.
        $gid = ms_web_gid($m);
        $ok = $gid !== null && ms_secure_dir(dirname($base), 0711) && ms_secure_dir($base, 0711) && ms_secure_dir($dir, 0750)
            && @chgrp($dir, $gid) && @chmod($dir, 0750);
    } else {
        $ok = $m->dataroot() !== '' && is_dir($m->dataroot()) && ms_safe_mkdir($dir, 0755);
    }
    if (!$ok) {
        MS_CLI::say('Not publishing: ' . $dir . ' could not be created safely.');
        return false;
    }
    $payload = ms_report_array($r);
    $payload['kind'] = $name === 'heartbeat.json' ? 'heartbeat' : 'check';
    $payload['site'] = ms_site_id_for($m);
    $payload['meta']['time'] = (int) ($payload['meta']['time'] ?? time());
    $payload['engine'] = ['version' => MS_VERSION, 'sha256' => (string) @hash_file('sha256', __FILE__)];
    $payload = ms_scope_for_dashboard($payload);
    $env = ms_sign_envelope($payload, $opts);
    if ($env['alg'] !== 'ed25519') {
        MS_CLI::say('Warning: the report is not signed (PHP sodium is missing or the key folder is not usable).');
    }
    $root = ms_is_root() || !empty($opts['publish-root']);
    if (
        !ms_atomic_write(
            $dir . '/' . $name,
            (string) json_encode($env, JSON_UNESCAPED_SLASHES),
            $root ? 0640 : 0644,
            $root ? $gid : null
        )
    ) {
        MS_CLI::say('Could not write ' . $dir . '/' . $name);
        return false;
    }
    MS_CLI::say('Published for the Site Shield dashboard: ' . $dir . '/' . $name);
    return true;
}

/**
 * The report as an array for JSON output.
 *
 * @param MS_Report $r
 * @return array
 */
function ms_report_array(MS_Report $r): array {
    $r->finish();
    return [
        'scanner' => 'site-shield',
        'version' => MS_VERSION,
        'incomplete' => count($r->gaps),
        'verdict' => $r->verdict(),
        'score' => $r->score(),
        'counts' => $r->counts(),
        'meta' => $r->meta,
        'findings' => $r->sorted(),
        'notes' => $r->notes,
        'notetexts' => $r->notetexts,
    ];
}

/**
 * Run the command line and return the exit code.
 *
 * @param array $argv
 * @return int
 */
function ms_main(array $argv): int {
    [$cmd, $opts] = ms_parse_args($argv);
    MS_CLI::$format = ($opts['format'] ?? 'text') === 'json' ? 'json' : 'text';
    MS_CLI::$quiet = !empty($opts['quiet']);
    MS_CLI::$color = empty($opts['no-color']) && function_exists('posix_isatty') && @posix_isatty(STDERR);
    if (in_array($cmd, ['help', '-h', '--help'], true) || isset($opts['help'])) {
        ms_help();
        return 0;
    }
    if (isset($opts['version'])) {
        echo MS_VERSION . "\n";
        return 0;
    }
    if (($problem = ms_unsafe_install()) !== null && empty($opts['allow-unsafe-install'])) {
        fwrite(STDERR, "Refusing to run as root: $problem.\n" .
            "Root must only run a copy that nobody else can change. Install it like this:\n" .
            "  sudo install -o root -g root -m 0700 " . (realpath(__FILE__) ?: __FILE__) . " /usr/local/sbin/site-shield\n" .
            "  sudo php /usr/local/sbin/site-shield check --moodle=/path/to/moodle --publish\n");
        return 3;
    }
    $root = MS_Moodle::locate(is_string($opts['moodle'] ?? null) ? $opts['moodle'] : null);
    // Root does not read the site before it knows whether its reader account will do it.
    $m = ($root && empty($opts['server-only'])) ? new MS_Moodle($root, !ms_is_root()) : null;
    if ($m) {
        ms_load_site($m, $opts);
        if (!in_array($cmd, ['check', 'scan', 'watch', 'baseline'], true) || !ms_use_reader($m)) {
            $m->parse();
        }
    }
    // Root only works on a site whose paths root itself recorded: config.php may have been changed by the web server.
    if ($m && $m->enrolled === null && ms_is_root() && in_array($cmd, ['check', 'scan', 'watch', 'baseline', 'harden'], true)) {
        fwrite(STDERR, "Refusing: root has not enrolled " . $m->root . ", so it does not know which paths it can trust.\n"
            . "Run once: site-shield enroll --moodle=" . $m->root . " --dataroot=/path/to/moodledata --webuser=www-data"
            . " --email=you@example.com\n"
            . "To check only the server, without a Moodle site, add --server-only.\n");
        return 3;
    }
    $r = new MS_Report();
    $r->meta['host'] = gethostname();
    $r->meta['php'] = PHP_VERSION;
    $r->meta['scanner'] = MS_VERSION;
    $skip = array_flip(array_map('trim', explode(',', (string) ($opts['skip'] ?? ''))));

    switch ($cmd) {
        case 'enroll':
            if (!$m) {
                fwrite(STDERR, "Could not find Moodle. Pass --moodle=/path/to/moodle\n");
                return 3;
            }
            if (!ms_is_root() && empty($opts['keys'])) {
                fwrite(STDERR, "Run enroll as root, so the site file belongs to root.\n");
                return 3;
            }
            [$ok, $msg] = ms_enroll($m, $opts);
            fwrite($ok ? STDOUT : STDERR, $msg . "\n");
            if ($ok) {
                echo 'Site id for the dashboard: ' . ms_site_id_for($m) . "\n";
                echo 'Reports will be published to ' . ms_publish_dir($m, $opts) . "\n";
            }
            return $ok ? 0 : 3;

        case 'harden':
            if (!$m) {
                fwrite(STDERR, "Could not find Moodle. Pass --moodle=/path/to/moodle\n");
                return 3;
            }
            $dir = ms_harden($m, $opts);
            if ($dir === '') {
                return 3;
            }
            echo "Hardening kit written to $dir\nStart with $dir/README.md\n";
            return 0;

        case 'baseline':
            if (!$m) {
                fwrite(STDERR, "Could not find Moodle. Pass --moodle=/path/to/moodle\n");
                return 3;
            }
            // Never record a compromised site as "known good": verify it first.
            if (empty($opts['accept-risk'])) {
                MS_CLI::$quiet = true;
                $chk = ms_run_check($m, ['skip' => 'logs,web,php'] + $opts);
                MS_CLI::$quiet = !empty($opts['quiet']);
                if ($chk->counts()['critical'] > 0) {
                    fwrite(STDERR, "Not saving a baseline: this site has critical findings, and a baseline would treat them as "
                        . "normal.\n" .
                        "Run \"check\", fix what it reports, then try again (or add --accept-risk if you are certain).\n");
                    return 2;
                }
            }
            $snap = ms_use_reader($m) ? ms_reader_snapshot($m, $opts, $chk ?? new MS_Report()) : ms_snapshot($m, $opts);
            if ($snap === null) {
                fwrite(STDERR, "Not saving a baseline: the reader account could not read the site. Run \"check\" to see why.\n");
                return 3;
            }
            $sf = ms_state_file($opts, $m);
            if (!ms_atomic_write($sf, (string) json_encode($snap), 0600)) {
                fwrite(STDERR, "Could not write $sf\n");
                return 3;
            }
            echo 'Baseline saved: ' . count($snap['code']) . ' code files, ' . count($snap['data']) . ' moodledata scripts, '
                . count($snap['admins']) . ' admins, ' . count($snap['plugins']) . " plugins → $sf\n";
            return 0;

        case 'watch':
            if (!$m) {
                fwrite(STDERR, "Could not find Moodle. Pass --moodle=/path/to/moodle\n");
                return 3;
            }
            $r->meta['site'] = $m->root;
            $r->meta['time'] = time();
            ms_gap(null, true);
            ms_watch_site($m, $opts, $r);
            $r->finish();
            ms_alert($r, $opts, $m);
            ms_ping($r, $opts, $m, 'watch');
            if (!empty($opts['publish'])) {
                ms_publish($r, $m, $opts, 'heartbeat.json');
            }
            break;

        case 'key':
            $key = ms_signing_key($opts);
            if (!$key) {
                fwrite(STDERR, "No signing key: PHP sodium is missing or " . ms_key_dir($opts) . " is not usable.\n");
                return 3;
            }
            echo 'Site Shield report key fingerprint: ' . ms_key_fingerprint($key[1]) . "\n";
            echo 'Public key (paste into the plugin settings to pin it): ' . base64_encode($key[1]) . "\n";
            return 0;

        case 'check':
        case 'scan':
            $r = ms_run_check($m, $opts);
            $r->finish();
            if ($m) {
                ms_alert($r, $opts, $m);
                ms_ping($r, $opts, $m, 'check');
            }
            if (!empty($opts['publish']) && $m && $m->dataroot()) {
                ms_publish($r, $m, $opts);
            }
            break;

        default:
            fwrite(STDERR, "Unknown command \"$cmd\". Try: php site-shield.php help\n");
            return 3;
    }

    if (MS_CLI::$format === 'json') {
        echo json_encode(ms_report_array($r), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE) . "\n";
    } else if (!MS_CLI::$quiet || $r->counts()['critical'] + $r->counts()['high'] > 0) {
        echo ms_render_text($r, MS_CLI::$color);
    }
    if (!empty($opts['html'])) {
        file_put_contents($opts['html'], ms_render_html($r));
        MS_CLI::say('HTML report: ' . $opts['html']);
    }
    $c = $r->counts();
    return $c['critical'] ? 2 : (($c['high'] + $c['medium']) ? 1 : 0);
}

// Run as a command unless included as a library (the Site Shield Moodle plugin defines SITESHIELD_LIBRARY).
if (!defined('SITESHIELD_LIBRARY')) {
    exit(ms_main($argv));
}
