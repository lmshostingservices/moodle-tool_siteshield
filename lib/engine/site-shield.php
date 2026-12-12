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
 * It never loads or runs your Moodle code (a backdoored site cannot hide from it):
 * config.php and version.php are read with PHP's tokenizer, the database is queried
 * read-only with PDO, and files are compared with a clean copy of the same release.
 *
 * Usage: php site-shield.php <command> [options]     (run "help" for details)
 *
 * @package    tool_siteshield
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

namespace tool_siteshield\engine;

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

const MS_VERSION = '1.0.2';
const MS_DATA_DATE = '2026-12-12';

// ---------------------------------------------------------------------------
// Threat data. Updated with each Site Shield release; "update-intel" refreshes
// the Moodle part online where possible.
// ---------------------------------------------------------------------------

/** Minimum PHP releases that fix the whole PHP2Shell family (19 Nov 2026 releases). */
const MS_PHP_SAFE = [
    '8.2' => '8.2.36',
    '8.3' => '8.3.37',
    '8.4' => '8.4.28',
    '8.5' => '8.5.13',
];

/** Latest known Moodle security releases per branch, and whether the branch still gets security fixes. */
const MS_MOODLE_BRANCHES = [
    // branch => [latest security release known, security-supported?, label]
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

/** Directories (relative to the web root) seen on compromised Moodle sites. */
const MS_IOC_DIRS = [
    'local/moodle_webshell' => 'Public "Moodle webshell" plugin used by attackers; Imperva saw mass scanning for local/moodle_webshell/webshell.php',
    'mod/lanciau'           => 'Rogue activity module found on a hacked Moodle 5.0 site that redirected to gambling pages',
    'theme/lanciau'         => 'Rogue theme found on a hacked Moodle 5.0 site that redirected to gambling pages',
    'lib/mlbackend/lmswithaipython' => 'Non-standard directory found on a hacked Moodle 5.0 site',
    'local/webshell'        => 'Generic webshell plugin name',
    'local/shell'           => 'Generic webshell plugin name',
    'local/cmd'             => 'Generic webshell plugin name',
    'theme/shell'           => 'Generic webshell plugin name',
    'blocks/rce'            => 'Public proof-of-concept RCE block plugin name',
];

/** Plugins seen alongside compromises that may also be legitimate. Flag for review, not as proof. */
const MS_REVIEW_DIRS = [
    'payment/gateway/duitku' => 'Found on a hacked site together with rogue plugins. It may be a real payment gateway, so confirm you installed it on purpose.',
];

/** Host files and paths from PHP2Shell, Global Socket and gambling-spam campaigns. */
const MS_IOC_FILES = [
    '/tmp/nfs' => 'PHP2Shell post-exploitation tool drop',
    '/tmp/.s2' => 'PHP2Shell post-exploitation tool drop',
    '/tmp/collect.sh' => 'PHP2Shell credential collection script',
    '/tmp/x1' => 'PHP2Shell post-exploitation tool drop',
    '/var/www/html/p1' => 'PHP2Shell dropped file in web root',
    '/var/log/apache2/.j' => 'Hidden sshd directory used for PHP2Shell persistence',
    '/var/log/httpd/.j' => 'Hidden sshd directory used for PHP2Shell persistence',
    '/tmp/CPconfigdaemon' => 'PHP2Shell follow-on implant (Check Point chain)',
    '/tmp/.p_sock' => 'PHP2Shell follow-on implant socket',
];

/** IPs reported as confirmed successful PHP2Shell exploitation / operator infrastructure. */
const MS_IOC_IPS = [
    '162.35.99.94', '15.204.59.70', '2.59.133.151', '23.234.81.67', '185.65.134.250',
    '206.245.153.56', '92.118.112.100',
];

/** Domains used by campaigns hitting PHP / Moodle sites. */
// Stored encoded so the engine's own source never matches its signatures (or antivirus rules).
const MS_IOC_DOMAINS_B64 = 'WyJwa3RvdG8uY2MiLCJnb2RvZnRodW5kZXIuc3QiLCJnc29ja2V0LmlvIiwiZ3MudGhjLm9yZyJd';

// ---------------------------------------------------------------------------
// Signatures for code scanning. Each: [id, severity, regex, description].
// Critical/high ones are written to give no hits on clean Moodle 4.5 - 5.3 code.
// ---------------------------------------------------------------------------
/** Decode a signature stored in base64 (see MS_IOC_DOMAINS_B64). */
function ms_b64(string $s): string {
    return (string) base64_decode($s, true);
}

/** Domains used by the campaigns Site Shield looks for. */
function ms_ioc_domains(): array {
    return json_decode(ms_b64(MS_IOC_DOMAINS_B64), true) ?: [];
}

function ms_signatures(): array {
    $input = '\$_(?:GET|POST|REQUEST|COOKIE|SERVER\s*\[\s*[\'"]HTTP_|FILES)';
    return [
        ['eval-decode', 'critical', '/\b(?:eval|assert)\s*\(\s*(?:@\s*)?(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|hex2bin|rawurldecode|convert_uudecode|strrev)\s*\(/i',
            'Runs hidden (encoded) code: the classic webshell loader'],
        ['exec-input', 'critical', '/\b(?:eval|assert|system|exec|passthru|shell_exec|popen|proc_open|pcntl_exec)\s*\(\s*(?:@\s*)?(?:stripslashes\s*\(\s*|trim\s*\(\s*|urldecode\s*\(\s*|base64_decode\s*\(\s*)?' . $input . '/i',
            'Runs a command or code taken straight from the web request'],
        ['call-input', 'critical', '/' . $input . '\s*\[[^\]]{1,40}\]\s*\(/i',
            'Calls a function whose name comes from the web request'],
        ['backtick-input', 'critical', '/`[^`\n]{0,40}' . $input . '/i',
            'Runs a shell command (backticks) built from the web request'],
        ['preg-e', 'high', '/preg_replace\s*\(\s*([\'"])(.).{0,200}?\2[imsxuADSUX]*e[imsxuADSUX]*\1\s*,/',
            'preg_replace with the /e flag executes code'],
        ['create-function', 'high', '/\bcreate_function\s*\(\s*[\'"][^\'"]*[\'"]\s*,\s*(?:base64_decode|' . $input . ')/i',
            'create_function with encoded or request-supplied code'],
        ['shell-names', 'critical', ms_b64('Lyg/OlxiRmlsZXNNYW5cYnxcYmIzNzRrXGJ8Yzk5c2hlbGx8cjU3c2hlbGx8SW5kb1hwbG9pdHxBbGZhLT9TaGVsbHxcYldTTyBbMC05XVwuWzAtOV18V2ViU2hlbGxPcmJ8R0lGODlhOz9ccyo8XD9waHB8VGlueSBGaWxlIE1hbmFnZXIgYnkpLw=='),
            'Text from a well-known webshell'],
        ['gs-backdoor', 'critical', ms_b64('Lyg/OmdzLW5ldGNhdHxnc29ja2V0fEdTX0FSR1N8R1NPQ0tFVF9BUkdTfGRlZnVuY3RcLmRhdHxnc1wudGhjXC5vcmcpL2k='),
            'Global Socket backdoor (used to keep access to hacked Moodle servers)'],
        ['gambling-seo', 'critical', ms_b64('Lyg/OnNsb3RccypnYWNvcnxzaXR1c1xzKig/OnNsb3R8dG90b3xqdWRpKXxqdWRpXHMqb25saW5lfHRvZ2VsXHMqb25saW5lfHBrdG90b3xtYXh3aW58YmFuZGFyXHMqdG9nZWx8cnRwXHMqc2xvdHxzY2F0dGVyXHMqaGl0YW0pL2k='),
            'Gambling SEO spam text (seen on hacked Moodle sites)'],
        ['bot-cloak', 'high', ms_b64('L0hUVFBfVVNFUl9BR0VOVC57MCwzMDB9KD86Z29vZ2xlYm90fGJpbmdib3R8Z29vZ2xlLWluc3BlY3Rpb250b29sfHlhbmRleCkuezAsNjAwfSg/OmhlYWRlclxzKlwoXHMqWyciXUxvY2F0aW9ufGZpbGVfZ2V0X2NvbnRlbnRzXHMqXChccypbJyJdaHR0cHM/OnxjdXJsX2V4ZWMpL2lz'),
            'Shows different content to search engines (SEO cloaking)'],
        ['upload-raw', 'high', '/move_uploaded_file\s*\(\s*\$_FILES\s*\[[^\]]+\]\s*\[\s*[\'"]tmp_name[\'"]\s*\]\s*,\s*(?:\$_(?:GET|POST|REQUEST)|[\'"][^\'"]*\.php)/i',
            'Saves an uploaded file to a path the requester controls'],
        ['write-input', 'high', '/\b(?:file_put_contents|fwrite|fputs)\s*\([^;]{0,120}' . $input . '/i',
            'Writes data from the web request into a file'],
        ['include-input', 'critical', '/(?:^|[;{}):]\s*)(?:@\s*)?(?:include|require)(?:_once)?\s*\(?\s*(?:@\s*)?' . $input . '/i',
            'Includes a file chosen by the web request'],
        ['remote-include', 'high', '/(?:^|[;{}):]\s*)(?:@\s*)?(?:include|require)(?:_once)?\s*\(?\s*[\'"](?:https?|ftp|data|php):\/\//im',
            'Includes code from a remote URL or stream'],
        ['obf-chars', 'medium', '/(?:\\\\x[0-9a-f]{2}){24,}|(?:chr\s*\(\s*\d+\s*\)\s*\.\s*){12,}/i',
            'Heavily character-encoded code (obfuscation)'],
        ['long-b64', 'medium', '/[\'"][A-Za-z0-9+\/]{2000,}={0,2}[\'"]/',
            'Very long base64 string inside PHP code'],
        ['hide-errors', 'low', '/error_reporting\s*\(\s*0\s*\).{0,200}set_time_limit\s*\(\s*0\s*\)|set_time_limit\s*\(\s*0\s*\).{0,200}error_reporting\s*\(\s*0\s*\)/is',
            'Silences errors and removes the time limit (common in webshells)'],
    ];
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

function ms_contains(string $h, string $n): bool { return $n === '' || strpos($h, $n) !== false; }
function ms_starts(string $h, string $n): bool { return strncmp($h, $n, strlen($n)) === 0; }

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

/** Run a shell command (only fixed strings and escaped arguments are ever passed in). */
function ms_cmd(string $cmd): string {
    if (!ms_can_exec()) {
        return '';
    }
    $out = @shell_exec($cmd . ' 2>/dev/null');
    return is_string($out) ? $out : '';
}

function ms_which(string $bin): string {
    return trim(ms_cmd('command -v ' . escapeshellarg($bin)));
}

function ms_is_root(): bool {
    return function_exists('posix_geteuid') ? posix_geteuid() === 0 : trim(ms_cmd('id -u')) === '0';
}

function ms_user_name(int $uid): string {
    if (function_exists('posix_getpwuid')) {
        $p = @posix_getpwuid($uid);
        if ($p) {
            return $p['name'];
        }
    }
    return (string) $uid;
}

function ms_rel(string $path, string $base): string {
    $base = rtrim($base, '/') . '/';
    return ms_starts($path, $base) ? substr($path, strlen($base)) : $path;
}

function ms_human_bytes(int $b): string {
    $u = ['B', 'KB', 'MB', 'GB'];
    $i = 0;
    while ($b >= 1024 && $i < 3) { $b /= 1024; $i++; }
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

/** Fetch a URL over HTTPS. Returns null on failure. */
function ms_http_get(string $url, int $timeout = 30, ?string $saveto = null): ?string {
    if (ms_offline()) {
        return null; // Online checks are off: never touch the network.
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
    $ctx = stream_context_create(['http' => ['timeout' => $timeout, 'user_agent' => 'site-shield/' . MS_VERSION]]);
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

/** Recursively list files under $dir. Skips listed directory names. Yields absolute paths. */
function ms_walk(string $dir, array $skipdirs = [], bool $followlinks = false): \Generator {
    $stack = [$dir];
    while ($stack) {
        $d = array_pop($stack);
        $h = @opendir($d);
        if (!$h) {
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

/** Read the start of a file safely. */
function ms_head(string $file, int $bytes = 4096): string {
    if (!is_file($file)) {
        return ''; // Folders, sockets and broken links have no content to read.
    }
    $h = @fopen($file, 'rb');
    if (!$h) {
        return '';
    }
    $s = (string) fread($h, $bytes);
    fclose($h);
    return $s;
}

function ms_is_php_like(string $path): bool {
    $b = strtolower(basename($path));
    return (bool) preg_match('/\.(php\d?|phtml|pht|phar|phps|inc|module|shtml)$/', $b)
        || $b === '.htaccess' || $b === '.user.ini' || $b === 'php.ini';
}

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------

final class MS_Report {
    /** @var array<int,array> */
    public $findings = [];
    public $meta = [];
    public $notes = [];

    const ORDER = ['critical' => 0, 'high' => 1, 'medium' => 2, 'low' => 3, 'info' => 4, 'pass' => 5];

    public function add(string $severity, string $area, string $title, string $detail = '', string $fix = '', array $evidence = []): void {
        // Reports leave the server (dashboard, e-mail, webhook): never let a secret ride along.
        $detail = ms_redact($detail);
        array_walk_recursive($evidence, function (&$v) {
            if (is_string($v)) {
                $v = ms_redact($v);
            }
        });
        $this->findings[] = compact('severity', 'area', 'title', 'detail', 'fix', 'evidence');
        if (!MS_CLI::$quiet && MS_CLI::$format === 'text' && $severity !== 'pass') {
            fwrite(STDERR, '  ' . MS_CLI::badge($severity) . ' ' . $title . "\n");
        }
    }
    public function pass(string $area, string $title, string $detail = ''): void {
        $this->add('pass', $area, $title, $detail);
    }
    public function note(string $msg): void {
        $this->notes[] = $msg;
    }
    public function counts(): array {
        $c = array_fill_keys(array_keys(self::ORDER), 0);
        foreach ($this->findings as $f) {
            $c[$f['severity']]++;
        }
        return $c;
    }
    public function sorted(): array {
        $f = $this->findings;
        usort($f, function ($a, $b) {
            return self::ORDER[$a['severity']] <=> self::ORDER[$b['severity']];
        });
        return $f;
    }
    /** 0-100 score; anything critical caps the score. */
    public function score(): int {
        $c = $this->counts();
        $s = 100 - $c['critical'] * 30 - $c['high'] * 10 - $c['medium'] * 4 - $c['low'] * 1;
        if ($c['critical'] > 0) {
            $s = min($s, 25);
        }
        return max(0, min(100, $s));
    }
    public function verdict(): string {
        $c = $this->counts();
        if ($c['critical'] > 0) {
            return 'Action needed now';
        }
        if ($c['high'] > 0) {
            return 'Exposed';
        }
        if ($c['medium'] > 0) {
            return 'Needs hardening';
        }
        return 'Well protected';
    }
}

// ---------------------------------------------------------------------------
// CLI and output
// ---------------------------------------------------------------------------

final class MS_CLI {
    public static $format = 'text';
    public static $quiet = false;
    public static $color = true;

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
    public static function section(string $title): void {
        if (!self::$quiet && self::$format === 'text') {
            fwrite(STDERR, "\n" . (self::$color ? "\033[1m" : '') . '▸ ' . $title . (self::$color ? "\033[0m" : '') . "\n");
        }
    }
    public static function say(string $msg): void {
        if (!self::$quiet) {
            fwrite(STDERR, $msg . "\n");
        }
    }
}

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

// ---------------------------------------------------------------------------
// Reading Moodle without running it
// ---------------------------------------------------------------------------

final class MS_Moodle {
    public $root;      // directory with config.php
    public $webroot;   // directory served by the web server (root, or root/public on 5.1+)
    public $cfg = [];  // literal $CFG values from config.php
    public $version = [];
    public $branch = '';
    public $release = '';
    public $pluginTypes = [];   // type => absolute dir
    public $standard = [];      // type => [names]
    public $configText = '';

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

    public function __construct(string $root) {
        $this->root = realpath($root) ?: $root;
        $this->webroot = is_file($this->root . '/public/version.php') ? $this->root . '/public' : $this->root;
        $this->configText = (string) @file_get_contents($this->root . '/config.php');
        $this->cfg = self::parse_assignments($this->configText, 'CFG');
        $vtext = (string) @file_get_contents($this->webroot . '/version.php');
        $this->version = self::parse_vars($vtext);
        $this->branch = (string) ($this->version['branch'] ?? '');
        $this->release = (string) ($this->version['release'] ?? '');
        $this->load_plugin_types();
    }

    /** Short version like 4.5.17 or 4.5.17+ */
    public function short_release(): string {
        return preg_match('/^(\d+\.\d+(?:\.\d+)?\+?)/', $this->release, $m) ? $m[1] : $this->release;
    }

    public function dataroot(): string {
        return rtrim((string) ($this->cfg['dataroot'] ?? ''), '/');
    }

    /** Extract literal "$<var>->prop = value;" assignments using the tokenizer. */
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
                $out[$prop] = null; // set, but not to a plain literal
            }
            $i = $end;
        }
        return $out;
    }

    /** Extract "$name = literal;" top-level variables (version.php). */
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

    private static function skip_ws(array $t, int $i): int {
        $n = count($t);
        while ($i < $n && is_array($t[$i]) && in_array($t[$i][0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
            $i++;
        }
        return $i;
    }

    /** Returns [value, lastIndex]; value === self::class when not a literal. */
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

    private function load_plugin_types(): void {
        $cj = $this->root . '/lib/components.json';
        if (!is_file($cj)) {
            $cj = $this->webroot . '/lib/components.json';
        }
        $comp = json_decode((string) @file_get_contents($cj), true) ?: [];
        foreach (($comp['plugintypes'] ?? []) as $type => $rel) {
            $abs = $this->root . '/' . $rel;
            if (!is_dir($abs)) {
                $abs = $this->webroot . '/' . preg_replace('#^public/#', '', $rel);
            }
            $this->pluginTypes[$type] = $abs;
        }
        // Subplugin types declared by plugins (paths are relative to the web root).
        foreach ($this->pluginTypes as $type => $dir) {
            foreach (glob($dir . '/*/db/subplugins.json') ?: [] as $sj) {
                $s = json_decode((string) @file_get_contents($sj), true) ?: [];
                foreach (($s['plugintypes'] ?? []) as $st => $rel) {
                    $this->pluginTypes[$st] = $this->webroot . '/' . preg_replace('#^public/#', '', $rel);
                }
            }
        }
        $pj = $this->root . '/lib/plugins.json';
        if (!is_file($pj)) {
            $pj = $this->webroot . '/lib/plugins.json';
        }
        $p = json_decode((string) @file_get_contents($pj), true) ?: [];
        $this->standard = $p['standard'] ?? [];
    }

    /** All installed plugin directories: [component => [type, name, dir, standard]] */
    public function plugins(): array {
        $out = [];
        foreach ($this->pluginTypes as $type => $dir) {
            foreach (glob($dir . '/*', GLOB_ONLYDIR) ?: [] as $pd) {
                $name = basename($pd);
                // Same folders Moodle's core_component ignores in plugin type directories.
                if (!preg_match('/^[a-z][a-z0-9_]*$/', $name) || in_array($name, ['amd', 'classes', 'simpletest', 'tests', 'templates', 'yui'], true)) {
                    continue;
                }
                // Skip directories that are themselves plugin type roots (e.g. mod/assign/submission).
                if (in_array($pd, $this->pluginTypes, true)) {
                    continue;
                }
                $std = in_array($name, $this->standard[$type] ?? [], true);
                $out[$type . '_' . $name] = ['type' => $type, 'name' => $name, 'dir' => $pd, 'standard' => $std];
            }
        }
        return $out;
    }
}

// ---------------------------------------------------------------------------
// Database (read-only, PDO)
// ---------------------------------------------------------------------------

final class MS_DB {
    /** @var PDO */
    public $pdo;
    public $prefix;
    public $driver;

    public static function connect(MS_Moodle $m, MS_Report $r): ?self {
        $c = $m->cfg;
        $type = (string) ($c['dbtype'] ?? '');
        $opts = is_array($c['dboptions'] ?? null) ? $c['dboptions'] : [];
        $host = (string) ($c['dbhost'] ?? 'localhost');
        $port = (string) ($opts['dbport'] ?? '');
        $sock = (string) ($opts['dbsocket'] ?? '');
        $name = (string) ($c['dbname'] ?? '');
        if (in_array($type, ['mysqli', 'mariadb', 'auroramysql'], true)) {
            if (!extension_loaded('pdo_mysql')) {
                $r->note('Database checks skipped: the pdo_mysql PHP extension is not installed for the CLI.');
                return null;
            }
            $dsn = 'mysql:dbname=' . $name . ';charset=utf8mb4;' . ($sock && $sock !== '1' ? 'unix_socket=' . $sock : 'host=' . $host . ($port ? ';port=' . $port : ''));
            $driver = 'mysql';
        } else if ($type === 'pgsql') {
            if (!extension_loaded('pdo_pgsql')) {
                $r->note('Database checks skipped: the pdo_pgsql PHP extension is not installed for the CLI.');
                return null;
            }
            $h = ($sock && $sock !== '1') ? $sock : $host;
            $dsn = 'pgsql:dbname=' . $name . ';host=' . $h . ($port ? ';port=' . $port : '');
            $driver = 'pgsql';
        } else {
            $r->note('Database checks skipped: database type "' . $type . '" is not supported by Site Shield yet (MySQL, MariaDB and PostgreSQL are).');
            return null;
        }
        if ($name === '' || !array_key_exists('dbpass', $c) || $c['dbpass'] === null) {
            $r->note('Database checks skipped: could not read literal database settings from config.php.');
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
            $r->note('Database checks skipped: could not connect (' . preg_replace('/password=\S+/i', 'password=***', $e->getMessage()) . ').');
            return null;
        }
        $db = new self();
        $db->pdo = $pdo;
        $db->prefix = (string) ($c['prefix'] ?? 'mdl_');
        $db->driver = $driver;
        return $db;
    }

    public function all(string $sql, array $params = []): array {
        $sql = str_replace('{', $this->prefix, str_replace('}', '', $sql));
        try {
            $st = $this->pdo->prepare($sql);
            $st->execute($params);
            return $st->fetchAll();
        } catch (\Throwable $e) {
            return [];
        }
    }
    public function one(string $sql, array $params = []) {
        $r = $this->all($sql, $params);
        return $r ? reset($r[0]) : null;
    }
    public function config(string $name, string $plugin = '') {
        if ($plugin === '') {
            return $this->one('SELECT value FROM {config} WHERE name = ?', [$name]);
        }
        return $this->one('SELECT value FROM {config_plugins} WHERE plugin = ? AND name = ?', [$plugin, $name]);
    }
}

// ---------------------------------------------------------------------------
// Host checks: the PHP runtime (PHP2Shell), host persistence, IoCs and logs.
// ---------------------------------------------------------------------------

/** Find the user the web server / PHP workers run as. */
function ms_web_user(?MS_Moodle $m): string {
    static $cached = null;
    if ($cached !== null) {
        return $cached;
    }
    $ps = ms_cmd('ps -eo user:32,comm');
    $counts = [];
    foreach (explode("\n", $ps) as $line) {
        if (preg_match('/^(\S+)\s+(php-fpm\S*|apache2|httpd|nginx|lsphp\S*|php-cgi\S*|litespeed|frankenphp)$/', trim($line), $mm) && $mm[1] !== 'root') {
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

/** Return [upstreamVersion, packageVersion|null, cveInChangelog bool|null] for a PHP branch. */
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
        $line = trim(ms_cmd('rpm -qa --qf "%{NAME} %{VERSION}-%{RELEASE}\n" | grep -E "^(php|php' . preg_replace('/\D/', '', $branch) . '[a-z-]*)-common " | head -1'));
        if ($line !== '') {
            [$name, $pkgver] = explode(' ', $line, 2);
            $txt = ms_cmd('rpm -q --changelog ' . escapeshellarg($name) . ' | head -c 400000');
            $patched = $txt !== '' ? (ms_contains($txt, 'CVE-2026-109618') && ms_contains($txt, 'CVE-2026-109619')) : null;
        }
    }
    return [$pkgver, $patched];
}

/** Find PHP runtimes on the box: list of [label, version, sapi, path]. */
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
        $v = ms_cmd(escapeshellarg($b) . ' -v');
        if (preg_match('/PHP (\d+\.\d+\.\d+)\S* \(([a-z-]+)\)/', $v, $mm)) {
            $found[] = ['label' => $b, 'version' => $mm[1], 'sapi' => $mm[2], 'path' => $b];
        }
    }
    // Apache mod_php
    foreach (array_merge(glob('/usr/lib/apache2/modules/libphp*.so') ?: [], glob('/usr/lib64/httpd/modules/libphp*.so') ?: [], glob('/usr/lib/httpd/modules/libphp*.so') ?: []) as $so) {
        $enabled = false;
        foreach (array_merge(glob('/etc/apache2/mods-enabled/php*.load') ?: [], glob('/etc/httpd/conf.modules.d/*php*.conf') ?: []) as $load) {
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
        $found[] = ['label' => $so . ($enabled ? ' (enabled in Apache)' : ' (installed, not enabled)'), 'version' => $ver ?: ($branch ? $branch . '.?' : '?'), 'sapi' => 'apache2handler', 'path' => $so, 'enabled' => $enabled];
    }
    if (!$found) {
        $found[] = ['label' => PHP_BINARY, 'version' => PHP_VERSION, 'sapi' => 'cli', 'path' => PHP_BINARY];
    }
    return $found;
}

/** Effective value of a php.ini directive for a SAPI ini directory set; null if unknown. */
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

function ms_ini_is_on(?string $v, bool $default): bool {
    if ($v === null) {
        return $default;
    }
    return in_array(strtolower(trim($v, " \"'")), ['1', 'on', 'yes', 'true'], true);
}

/** List PHP configuration scopes we can read: name => ordered ini files (+ pool overrides). */
function ms_php_ini_scopes(): array {
    $scopes = [];
    foreach (glob('/etc/php/*/{fpm,apache2,cgi,cli}', GLOB_ONLYDIR | GLOB_BRACE) ?: [] as $d) {
        $files = array_merge([$d . '/php.ini'], glob($d . '/conf.d/*.ini') ?: []);
        $scopes['PHP ' . basename(dirname($d)) . ' ' . basename($d)] = ['files' => array_filter($files, 'is_file'), 'pools' => glob($d . '/pool.d/*.conf') ?: []];
    }
    if (is_file('/etc/php.ini')) {
        $scopes['PHP (/etc/php.ini)'] = ['files' => array_merge(['/etc/php.ini'], glob('/etc/php.d/*.ini') ?: []), 'pools' => glob('/etc/php-fpm.d/*.conf') ?: []];
    }
    foreach (glob('/opt/remi/php*/root/etc/php.ini') ?: [] as $f) {
        $base = dirname($f);
        $scopes['PHP ' . $f] = ['files' => array_merge([$f], glob($base . '/php.d/*.ini') ?: []), 'pools' => glob($base . '/php-fpm.d/*.conf') ?: []];
    }
    foreach (glob('/opt/cpanel/ea-php*/root/etc/php.ini') ?: [] as $f) {
        $base = dirname($f);
        $scopes['PHP ' . $f] = ['files' => array_merge([$f], glob($base . '/php.d/*.ini') ?: []), 'pools' => glob($base . '/php-fpm.d/*.conf') ?: []];
    }
    return $scopes;
}

/** Look in FPM pools and Apache config for per-site overrides of a directive. */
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

function ms_check_php(MS_Report $r): void {
    MS_CLI::section('PHP runtime (PHP2Shell and friends)');
    $runtimes = ms_php_runtimes();
    $modphpEnabled = false;
    $vulnerable = [];
    foreach ($runtimes as $rt) {
        $v = $rt['version'];
        $branch = preg_match('/^(\d+\.\d+)/', $v, $mm) ? $mm[1] : '';
        [$pkgver, $patched] = $branch ? ms_php_package_info($branch) : [null, null];
        $label = $rt['label'] . ' — PHP ' . $v . ($pkgver ? ' (package ' . $pkgver . ')' : '');
        if (($rt['sapi'] === 'apache2handler') && !empty($rt['enabled'])) {
            $modphpEnabled = true;
        }
        if ($patched === true) {
            $r->pass('PHP', 'PHP2Shell fixes are in this build', $label . ': the package changelog lists CVE-2026-109618 and CVE-2026-109619.');
            continue;
        }
        if ($branch !== '' && version_compare($branch, '8.2', '<')) {
            $r->add('critical', 'PHP', 'End-of-life PHP ' . $branch . ' has no upstream PHP2Shell fix', $label,
                'PHP ' . $branch . ' gets no upstream security releases. Unless your vendor backported the PHP2Shell fixes, this server can be taken over without a password. Upgrade PHP (and Moodle if it needs it) or isolate the site.',
                [$label]);
            $vulnerable[] = $rt;
            continue;
        }
        $safe = MS_PHP_SAFE[$branch] ?? null;
        if ($safe === null || !preg_match('/^\d+\.\d+\.\d+$/', $v)) {
            $r->add('info', 'PHP', 'Could not determine PHP2Shell status', $label, 'Check this PHP build against your vendor\'s notice for CVE-2026-109618 / -109619.');
            continue;
        }
        if (version_compare($v, $safe, '>=')) {
            $r->pass('PHP', 'PHP ' . $v . ' includes all PHP2Shell fixes', $label);
            continue;
        }
        $distro = $pkgver && preg_match('/ubuntu|deb\d|\.el\d|\.amzn|\.fc\d/', $pkgver) && !preg_match('/\+ubuntu\d|\+deb\d|sury/', $pkgver);
        if ($distro && $patched === null) {
            $r->add('high', 'PHP', 'Distribution PHP build: confirm PHP2Shell backport', $label,
                'Your distribution keeps an older version number and backports fixes. Check its security notice for CVE-2026-109618, CVE-2026-109619 and the 19 Nov follow-up fixes, then run "apt list --upgradable" / "dnf check-update" and update.', [$label]);
            continue;
        }
        $sev = 'critical';
        $r->add($sev, 'PHP', 'PHP ' . $v . ' is vulnerable to PHP2Shell (pre-auth remote code execution)', $label,
            'Update to PHP ' . $safe . ' or later (the 19 Nov 2026 release; the 21 Oct releases were incomplete), then restart every PHP-FPM pool and Apache. CISA lists CVE-2026-109618 as actively exploited.',
            [$label]);
        $vulnerable[] = $rt;
    }
    if ($modphpEnabled) {
        $r->add($vulnerable ? 'critical' : 'high', 'PHP', 'Apache mod_php is enabled', 'Every confirmed PHP2Shell web-server compromise so far ran on Apache mod_php: the bug fires before any PHP script runs, and PHP runs inside the Apache process.',
            'Switch Apache to PHP-FPM (mpm_event + proxy_fcgi) with a dedicated pool user for Moodle. This also stops one site\'s PHP from reading another\'s files.');
    }

    // upload progress: the PHP2Shell trigger.
    $scopes = ms_php_ini_scopes();
    $anyOn = false;
    foreach ($scopes as $name => $s) {
        if (ms_ends($name, ' cli')) {
            continue;
        }
        $v = ms_pool_override($s['pools'], 'session.upload_progress.enabled') ?? ms_ini_effective($s['files'], 'session.upload_progress.enabled');
        if (ms_ini_is_on($v, true)) {
            $anyOn = true;
            $r->add('high', 'PHP', 'session.upload_progress is ON for ' . $name, 'Session upload progress is the entry point PHP2Shell uses and it is on by default. Moodle core does not use it.',
                'Set session.upload_progress.enabled = 0 in php.ini (or the FPM pool) and restart PHP. Run "site-shield harden" to generate the file.');
        }
        $pre = ms_ini_effective($s['files'], 'auto_prepend_file');
        $app = ms_ini_effective($s['files'], 'auto_append_file');
        foreach (['auto_prepend_file' => $pre, 'auto_append_file' => $app] as $k => $val) {
            $val = trim((string) $val, " \"'");
            if ($val !== '' && strtolower($val) !== 'none') {
                $r->add('high', 'PHP', $k . ' is set for ' . $name, $k . ' = ' . $val . '. This injects code into every PHP request and is a favourite way to persist a backdoor.',
                    'Confirm you set this on purpose (some WAFs use it). If not, remove it, restart PHP and treat the server as compromised.', [$val]);
            }
        }
        foreach (['allow_url_include' => false, 'expose_php' => true, 'display_errors' => false] as $k => $def) {
            $val = ms_ini_effective($s['files'], $k);
            if (ms_ini_is_on($val, $def)) {
                $sev = $k === 'allow_url_include' ? 'high' : 'low';
                $r->add($sev, 'PHP', $k . ' is on for ' . $name, '', 'Set ' . $k . ' = Off.');
            }
        }
    }
    if (!$scopes) {
        $r->note('No system php.ini directories found; PHP settings for the web were not checked. Check session.upload_progress.enabled in /admin/phpinfo.php.');
    } else if (!$anyOn) {
        $r->pass('PHP', 'session.upload_progress is off for web PHP');
    }
}

function ms_ends(string $h, string $n): bool {
    return $n === '' || substr($h, -strlen($n)) === $n;
}

// ---------------------------------------------------------------------------

function ms_suspicious_shell_text(string $txt): ?string {
    $pats = [
        '/base64\s+(?:-d|--decode)/' => 'decodes base64',
        '/(?:curl|wget)[^\n|;]*\|\s*(?:ba|da)?sh/' => 'pipes a download into a shell',
        '/\/dev\/tcp\//' => 'opens a reverse shell (/dev/tcp)',
        ms_b64('L2dzLW5ldGNhdHxnc29ja2V0fEdTX0FSR1N8ZGVmdW5jdFwuZGF0fFxiZGVmdW5jdFxiLw==') => 'Global Socket backdoor',
        '/\bnc(?:at)?\s+[^\n]*-e\s/' => 'netcat with -e (reverse shell)',
        '/python[0-9.]*\s+-c\s+[\'"][^\n]*socket/' => 'python reverse shell',
        '/perl\s+-e\s+[\'"][^\n]*socket/i' => 'perl reverse shell',
        '/(?:\/tmp|\/dev\/shm|\/var\/tmp)\/\.?[a-z0-9._-]+/i' => 'runs something from a temp folder',
        '/xmrig|minerd|stratum\+tcp/i' => 'cryptominer',
        '/eval\s*\(\s*\$\(/' => 'evaluates generated shell code',
    ];
    foreach ($pats as $re => $why) {
        if (preg_match($re, $txt, $mm)) {
            return $why . ': "' . substr(trim($mm[0]), 0, 80) . '"';
        }
    }
    return null;
}

function ms_check_persistence(MS_Report $r, ?MS_Moodle $m): void {
    MS_CLI::section('Server backdoors and persistence');
    $webuser = ms_web_user($m);
    $root = ms_is_root();
    if (!$root) {
        $r->note('Not running as root: crontabs, other users\' files and some process details could not be checked. Run with sudo for a full scan.');
    }
    $pw = function_exists('posix_getpwnam') ? @posix_getpwnam($webuser) : false;
    $home = $pw ? $pw['dir'] : '/var/www';
    $shell = $pw ? $pw['shell'] : '';

    // Known IoC files
    $hits = 0;
    foreach (MS_IOC_FILES as $f => $why) {
        if (file_exists($f)) {
            $hits++;
            $r->add('critical', 'Backdoors', 'Known attack file present: ' . $f, $why, 'Treat the server as compromised: isolate it, keep a copy for investigation, and rebuild from clean sources.', [$f]);
        }
    }

    // Web user SSH keys (PHP2Shell persistence)
    foreach ([$home . '/.ssh/authorized_keys', '/var/www/.ssh/authorized_keys'] as $ak) {
        if (is_file($ak) && filesize($ak) > 0) {
            $hits++;
            $r->add('critical', 'Backdoors', 'The web server user has SSH keys: ' . $ak, 'Attackers using PHP2Shell add their SSH key to the web user (/var/www/.ssh/authorized_keys) to come back later.',
                'Unless you put it there on purpose, remove the file, rotate all secrets and investigate.', [$ak]);
            break;
        }
    }
    if ($shell && !preg_match('#/(nologin|false)$#', $shell)) {
        $r->add('low', 'Backdoors', 'Web user "' . $webuser . '" has a login shell (' . $shell . ')', '', 'usermod -s /usr/sbin/nologin ' . $webuser);
    }

    // Shell start-up files of the web user
    foreach (['.bashrc', '.profile', '.bash_profile', '.bash_login', '.zshrc'] as $rc) {
        $f = $home . '/' . $rc;
        if (is_file($f)) {
            $why = ms_suspicious_shell_text((string) @file_get_contents($f));
            if ($why) {
                $hits++;
                $r->add('critical', 'Backdoors', 'Backdoor in ' . $f, 'The file ' . $why . '. Global Socket campaigns against Moodle put a base64 re-installer here.', 'Remove the lines, kill the processes it started, and investigate how it got there.', [$f]);
            }
        }
    }

    // Crontabs
    $crons = array_merge(['/etc/crontab'], glob('/etc/cron.d/*') ?: [], glob('/var/spool/cron/crontabs/*') ?: [], glob('/var/spool/cron/*') ?: [],
        glob('/etc/cron.hourly/*') ?: [], glob('/etc/cron.daily/*') ?: []);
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
            $r->add('critical', 'Backdoors', 'Suspicious scheduled task in ' . $c, 'The cron entry ' . $why . '.', 'Remove it and investigate. Rebuilding the server is safest.', [$c]);
        } else if ($owner === $webuser) {
            foreach ($lines as $l) {
                if (!preg_match('/^[A-Z_]+=/', $l) && !preg_match('#admin/cli/(cron|scheduled_task|adhoc_task)\.php#', $l)) {
                    $r->add('high', 'Backdoors', 'Unexpected cron job for the web user', 'Crontab of "' . $webuser . '" runs: ' . substr($l, 0, 200), 'The web user should only run Moodle cron. Remove anything else unless you know what it is.', [$c]);
                }
            }
        }
    }

    // Processes started by the web user that should not exist
    $ps = ms_cmd('ps -eo user:32,pid,ppid,etimes,comm,args --no-headers');
    $bad = [];
    foreach (explode("\n", $ps) as $line) {
        if (!preg_match('/^(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(.*)$/', trim($line), $mm) || $mm[1] !== $webuser) {
            continue;
        }
        [, $u, $pid, $ppid, $age, $comm, $args] = $mm;
        $exe = @readlink('/proc/' . $pid . '/exe');
        $reasons = [];
        if (preg_match('/^(sh|bash|dash|zsh|ksh|nc|ncat|netcat|socat|telnet|perl|python[0-9.]*|ruby|ssh|sshd|gs-net[c]at|defunct|xmrig|kworker.*|kthreadd|\[.*\])$/', $comm)) {
            $reasons[] = 'runs ' . $comm;
        }
        if ($exe && ms_contains($exe, '(deleted)')) {
            $reasons[] = 'its program file was deleted after starting';
        }
        if ($exe && preg_match('#^(/tmp|/dev/shm|/var/tmp|/run/user)/#', $exe)) {
            $reasons[] = 'runs from a temp folder (' . $exe . ')';
        }
        if ($m && $exe && $m->dataroot() && ms_starts($exe, $m->dataroot() . '/')) {
            $reasons[] = 'runs a program stored in moodledata';
        }
        if (preg_match('#admin/cli/|cron\.php|clamdscan|clamscan|/usr/bin/(convert|gs|latex|dvips|dvisvgm|pdftoppm|du|aspell|dot|python3?\s+.*moodle)#', $args)) {
            $reasons = array_filter($reasons, function ($x) {
                return !ms_starts($x, 'runs ');
            });
        }
        if ($reasons) {
            $bad[] = 'PID ' . $pid . ' (' . implode('; ', $reasons) . '): ' . substr($args, 0, 160);
        }
    }
    if ($bad) {
        $hits++;
        $r->add('critical', 'Backdoors', count($bad) . ' suspicious process(es) running as the web user', 'A web server user does not normally run shells, network tools or deleted programs. This is how webshells and PHP2Shell payloads look while active.',
            'Note the details, then isolate the server. Do not just kill them: they usually come back from cron or .bashrc.', $bad);
    }

    // Listening ports owned by the web user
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
        $r->add('critical', 'Backdoors', 'The web user is listening on a network port', 'Bind shells and tunnels listen like this.', 'Identify and stop the process, then investigate.', $listen);
    }

    // System-level persistence
    if (is_file('/etc/ld.so.preload') && trim((string) @file_get_contents('/etc/ld.so.preload')) !== '') {
        $r->add('critical', 'Backdoors', '/etc/ld.so.preload is in use', 'Libraries listed here load into every program. Rootkits use it to hide.', 'Check every library listed. If you did not add them, the server is rooted: rebuild it.', [trim((string) file_get_contents('/etc/ld.so.preload'))]);
    }
    if (is_file('/etc/pam.d/su') && preg_match('/^\s*auth\s+\S+\s+pam_permit\.so/m', (string) @file_get_contents('/etc/pam.d/su'))) {
        $r->add('critical', 'Backdoors', '/etc/pam.d/su lets anyone become root', 'pam_permit.so in the su auth stack is the Fragnesia (CVE-2026-46300) privilege escalation seen after PHP2Shell.', 'The server is rooted. Rebuild it and update the kernel.');
    }
    $uid0 = [];
    foreach (explode("\n", (string) @file_get_contents('/etc/passwd')) as $l) {
        $p = explode(':', $l);
        if (count($p) > 3 && $p[2] === '0' && $p[0] !== 'root') {
            $uid0[] = $p[0];
        }
    }
    if ($uid0) {
        $r->add('critical', 'Backdoors', 'Extra accounts with root powers (UID 0)', '', 'Remove them and investigate.', $uid0);
    }
    foreach (array_merge(['/etc/sudoers'], glob('/etc/sudoers.d/*') ?: []) as $sf) {
        $t = (string) @file_get_contents($sf);
        if ($t !== '' && preg_match('/^\s*' . preg_quote($webuser, '/') . '\s+ALL/m', $t)) {
            $r->add('critical', 'Backdoors', 'The web user can use sudo (' . $sf . ')', 'Anyone who gets a webshell becomes root.', 'Remove the sudo rule.', [$sf]);
        }
    }
    foreach (array_merge(glob('/etc/systemd/system/*.service') ?: [], glob('/etc/systemd/system/*/*.service') ?: [], glob('/lib/systemd/system/*.service') ?: [], ['/etc/rc.local']) as $u) {
        if (!is_file($u) || is_link($u)) {
            continue;
        }
        $t = (string) @file_get_contents($u);
        $why = ms_suspicious_shell_text($t);
        if ($why && !preg_match('#^/lib/systemd/system/(systemd-|tmp|apt|dpkg|snap|cloud|plymouth)#', $u)) {
            $r->add('critical', 'Backdoors', 'Suspicious start-up service: ' . $u, 'It ' . $why . '. PHP2Shell operators persisted with systemd units and rc.local.', 'Disable it and investigate.', [$u]);
        }
    }

    // Executables dropped in temp folders by the web user
    $drops = [];
    foreach (['/tmp', '/var/tmp', '/dev/shm'] as $d) {
        foreach (ms_walk($d) as $f) {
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
        $r->add('critical', 'Backdoors', 'Programs saved in temp folders by the web user', 'Webshells and PHP2Shell payloads drop tools in /tmp, /var/tmp and /dev/shm.', 'Keep copies for investigation, then remove them. Mount /tmp and /dev/shm with noexec.', $drops);
    }
    $mounts = (string) @file_get_contents('/proc/mounts');
    foreach (['/tmp', '/dev/shm'] as $mp) {
        if (preg_match('#^\S+\s+' . preg_quote($mp, '#') . '\s+\S+\s+(\S+)#m', $mounts, $mm) && !ms_contains($mm[1], 'noexec')) {
            $r->add('low', 'Hardening', $mp . ' allows running programs', 'Mounting it with noexec stops many dropped payloads from running.', 'Add noexec,nosuid,nodev to ' . $mp . ' in /etc/fstab.');
        }
    }
    if (!$hits && !$bad && !$drops) {
        $r->pass('Backdoors', 'No known server backdoors found');
    }
}

// ---------------------------------------------------------------------------
// Log hunting
// ---------------------------------------------------------------------------

function ms_log_files(array $opts): array {
    if (!empty($opts['logs'])) {
        $files = [];
        foreach (explode(',', $opts['logs']) as $g) {
            $files = array_merge($files, glob(trim($g)) ?: []);
        }
        return $files;
    }
    $globs = ['/var/log/apache2/*.log*', '/var/log/httpd/*log*', '/var/log/nginx/*.log*', '/var/log/php*fpm*.log*', '/var/log/php-fpm/*.log*',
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

function ms_check_logs(MS_Report $r, array $opts): void {
    MS_CLI::section('Web and PHP logs');
    $files = ms_log_files($opts);
    if (!$files) {
        $r->note('No readable web server logs found. Pass --logs=/path/to/access.log,/path/to/error.log to hunt in them.');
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
    $shellre = ms_b64('Iy8oPzpsb2NhbC9tb29kbGVfd2Vic2hlbGwvfHdlYnNoZWxsXC5waHB8d3NvXC5waHB8YWxmYVx3KlwucGhwfHNoZWxsXC5waHB8Yzk5XC5waHB8cjU3XC5waHB8YjM3NGt8aW5kb3hwbG9pdHx1cFwucGhwfHhsZWV0fHdwLWxvZ2luXC5waHBcP2NtZCkjaQ==');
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
            if (ms_contains($line, 'exhausted') && preg_match('/Allowed memory size of \d+ bytes exhausted.*in Unknown on line 0/', $line)) {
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
        $r->add('critical', 'Logs', 'Webshell addresses answered successfully', 'Requests for known webshell paths returned a success status, so a webshell was very likely present and used.', 'Check each path on disk, then treat the site as compromised.', $ev);
    } else if ($iocpaths) {
        $r->add('info', 'Logs', count($iocpaths) . ' probes for known webshell paths (all failed)', 'Bots constantly scan for webshells such as local/moodle_webshell/webshell.php. None of these succeeded.', '');
    }
    if ($bursts) {
        $ev = [];
        foreach ($bursts as $ip => $ts) {
            $ev[] = $ip . ' at ' . $ts;
        }
        $r->add('high', 'Logs', 'PHP2Shell-style request bursts seen', 'Groups of 3+ POST requests to / or /index.php within 10 seconds and with no User-Agent. The public PHP2Shell chain sends four such requests.',
            'If PHP was unpatched at that time, hunt for compromise from that date and consider rebuilding.', array_slice($ev, 0, 25));
    }
    if ($iocips) {
        $ev = [];
        foreach ($iocips as $ip => $c) {
            $ev[] = $ip . ' (' . $c . ' requests)';
        }
        $r->add('high', 'Logs', 'Requests from IP addresses tied to PHP2Shell attacks', '', 'Block these addresses and review what they requested.', $ev);
    }
    if ($err['oom'] || $err['heap']) {
        $r->add('high', 'Logs', 'PHP memory-corruption errors in the logs', '"Allowed memory size ... in Unknown on line 0" and "zend_mm_heap corrupted" are the error traces left by PHP2Shell exploit attempts.',
            'Match the times against your PHP patch date. If they came before the patch, look for webshells and new admin users from that time.', array_slice(array_merge($err['oom'], $err['heap']), 0, 20));
    }
    if ($err['sessid']) {
        $r->add('medium', 'Logs', 'Malformed session ID warnings', '"Session ID is too long or contains illegal characters" appears during PHP2Shell exploitation (and sometimes from scanners).', 'Correlate with the other signals.', array_slice($err['sessid'], 0, 10));
    }
    if (count($err['segv']) > 3) {
        $r->add('medium', 'Logs', count($err['segv']) . ' PHP/Apache segmentation faults', 'Crashing PHP workers are a sign of memory-corruption exploit attempts.', 'Correlate times with other signals.', array_slice($err['segv'], 0, 10));
    }
    if ($addon) {
        $r->add('medium', 'Logs', 'Plugins were uploaded through the web interface', 'Uploading a plugin ZIP is how webshell plugins (local/moodle_webshell) get installed by anyone who gets admin access.',
            'Confirm each upload was you. Then set $CFG->disableupdateautodeploy = true; in config.php.', array_slice($addon, 0, 20));
    }
    $r->note('Log hunt read ' . count($files) . ' log file(s), ' . number_format($scan) . ' access-log lines.');
    if (!$hit200 && !$bursts && !$iocips && !$err['oom'] && !$err['heap']) {
        $r->pass('Logs', 'No signs of PHP2Shell or webshell use in the logs');
    }
}

// ---------------------------------------------------------------------------
// Moodle checks: version, config.php, file permissions, moodledata, database.
// ---------------------------------------------------------------------------

/** True if Moodle $release (e.g. "4.5.10+") is older than the fix for its branch in $fixed. */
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

function ms_cache_dir(array $opts): string {
    $d = $opts['cache'] ?? (ms_is_root() ? '/var/cache/site-shield' : sys_get_temp_dir() . '/site-shield-cache');
    @mkdir($d, 0700, true);
    return $d;
}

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
        $url = 'https://download.moodle.org/api/1.3/updates.php?format=json&version=' . rawurlencode((string) $m->version['version']) . '&branch=' . rawurlencode($branch);
        $json = json_decode((string) ms_http_get($url, 20), true);
        if (is_array($json) && isset($json['updates'])) {
            $best = null;
            foreach (($json['updates']['core'] ?? []) as $u) {
                if ((int) ($u['maturity'] ?? 0) >= 200 && (string) ($u['branch'] ?? $branch) === $branch) {
                    if (!$best || version_compare(preg_replace('/[^\d.].*$/', '', $u['release']), preg_replace('/[^\d.].*$/', '', $best['release']), '>')) {
                        $best = $u;
                    }
                }
            }
            if ($best && preg_match('/^(\d+\.\d+(?:\.\d+)?)/', $best['release'], $mm)) {
                $latest = $mm[1];
            } else if ($best === null && $latest && version_compare(rtrim($rel, '+'), $latest, '<')) {
                $latest = rtrim($rel, '+'); // moodle.org reports nothing newer: trust it.
            }
            $r->note('Moodle update information came live from download.moodle.org.');
        } else {
            $r->note('Could not reach download.moodle.org; Moodle versions were compared with Site Shield\'s built-in list (' . MS_DATA_DATE . ').');
        }
    }

    if (!$info) {
        $r->add(version_compare($rel, '4.5', '<') ? 'critical' : 'info', 'Moodle', 'Moodle ' . $m->release . ' (branch ' . $branch . ')',
            version_compare($rel, '4.5', '<') ? 'This Moodle version no longer gets security fixes, and many known holes are public.' : 'Branch not in Site Shield\'s list yet.',
            'Upgrade to a supported Moodle release (4.5 LTS or newer).');
    } else if (!$supported) {
        $r->add('high', 'Moodle', 'Moodle ' . $info[2] . ' no longer gets security fixes', 'Installed: ' . $m->release . '. Security fixes published since support ended are public but will never reach this version.',
            'Upgrade to Moodle 4.5 LTS or a current 5.x release.');
    } else if ($latest && version_compare(rtrim($rel, '+'), $latest, '<')) {
        $r->add('high', 'Moodle', 'Moodle security update available: ' . $rel . ' → ' . $latest, 'Installed: ' . $m->release . '. Every point release closes published security holes (2026 alone: SQL injections, an RCE in the Google Drive repository, auth bypasses, file read).',
            'Upgrade to ' . $latest . ' (git pull or replace the code, then php admin/cli/upgrade.php).');
    } else {
        $r->pass('Moodle', 'Moodle ' . $m->release . ' is on the latest security release for its branch');
    }

    // Specific 2026 issues that are only exploitable when a component is in use.
    if ($db) {
        $auth = (string) $db->config('auth');
        $repoGoogle = $db->one("SELECT visible FROM {repository} WHERE type = 'googledocs'");
        if (ms_release_before($rel, ['5.1.4', '5.0.7', '4.5.11']) && $repoGoogle !== null && (int) $repoGoogle === 1) {
            $r->add('critical', 'Moodle', 'Google Drive repository is enabled on a version with a known RCE (CVE-2026-7275)', '', 'Upgrade Moodle, or disable the Google Drive repository until you can.');
        }
        if (ms_release_before($rel, ['5.1.4', '5.0.7', '4.5.11']) && preg_match('/(^|,)db(,|$)/', $auth)) {
            $r->add('high', 'Moodle', 'External database authentication is enabled on a version with SQL injection (CVE-2026-7274)', '', 'Upgrade Moodle.');
        }
        if (ms_release_before($rel, ['5.3.1', '5.2.5', '5.1.9', '4.5.16'])) {
            $enrol = (string) $db->config('enrol_plugins_enabled');
            if (preg_match('/(^|,)database(,|$)/', $enrol)) {
                $r->add('high', 'Moodle', 'External database enrolment is enabled on a version with SQL injection (MSA-26-0049)', '', 'Upgrade Moodle.');
            }
        }
    }
}

function ms_check_config(MS_Report $r, MS_Moodle $m): void {
    MS_CLI::section('config.php hardening');
    $c = $m->cfg;
    if (($c['disableupdateautodeploy'] ?? false) !== true) {
        $r->add('high', 'Moodle config', 'Plugins can be installed from the web interface', 'Anyone who gets an admin session (stolen cookie, XSS, a rogue admin, or a server bug) can upload a ZIP that is a webshell. This is exactly how "local/moodle_webshell" and similar backdoors are planted.',
            'Add to config.php:  $CFG->disableupdateautodeploy = true;   Install plugins from the command line instead.');
    } else {
        $r->pass('Moodle config', 'Web-based plugin installation is disabled');
    }
    if (($c['preventexecpath'] ?? false) !== true) {
        $r->add('medium', 'Moodle config', 'Admins can change paths to server programs from the web', 'Settings like pathtophp, pathtogs, aspellpath and the TeX filter\'s convert path are run as commands. An attacker with admin access can point them at anything (see CVE-2026-26046).',
            'Add to config.php:  $CFG->preventexecpath = true;   and set those paths in config.php if you need them.');
    } else {
        $r->pass('Moodle config', 'Executable paths are locked in config.php');
    }
    $perm = $c['directorypermissions'] ?? null;
    if (is_int($perm) && ($perm & 0002)) {
        $r->add('medium', 'Moodle config', 'New moodledata folders are world-writable (' . sprintf('0%o', $perm) . ')', 'The installer default 02777 lets any local account or other site on the server write into moodledata.',
            'Set $CFG->directorypermissions = 02770; in config.php (and fix existing folders, see the lock-permissions script).');
    }
    if (!empty($c['debugdisplay']) || (isset($c['debug']) && (int) $c['debug'] >= 32767)) {
        $r->add('medium', 'Moodle config', 'Debug output is forced on in config.php', 'Debug messages reveal file paths, SQL and versions to visitors.', 'Remove $CFG->debug / $CFG->debugdisplay from config.php on production.');
    }
    $dr = $m->dataroot();
    if ($dr === '') {
        $r->note('Could not read $CFG->dataroot from config.php.');
    } else {
        $real = realpath($dr) ?: $dr;
        if (ms_starts($real . '/', rtrim($m->webroot, '/') . '/')) {
            $r->add('critical', 'Files', 'moodledata is inside the web root', $real . ' can be reached from the web. Uploaded files and caches could be downloaded or, with a server bug, executed.',
                'Move moodledata outside the web root (for example /var/moodledata) and update $CFG->dataroot.');
        }
    }
    // Things in config.php beyond the normal assignments.
    $hits = ms_scan_text($m->configText, ['critical', 'high']);
    foreach ($hits as $h) {
        $r->add('critical', 'Moodle config', 'config.php contains suspicious code: ' . $h[2], 'Attackers edit config.php because it runs on every page.', 'Compare config.php with your backup and remove anything you did not add.', [$h[3]]);
    }
    if (preg_match_all('/(?:require|include)(?:_once)?\s*\(?\s*([^;]+);/', $m->configText, $mm)) {
        foreach ($mm[1] as $inc) {
            if (!preg_match('#lib/setup\.php#', $inc)) {
                $r->add('medium', 'Moodle config', 'config.php loads another file', 'config.php includes: ' . trim($inc) . '. Make sure you know what this file is.', 'Review the included file for injected code.', [trim($inc)]);
            }
        }
    }
    if (!empty($c['sslproxy']) && empty($c['reverseproxy'])) {
        // fine
    }
}

function ms_check_permissions(MS_Report $r, MS_Moodle $m): void {
    MS_CLI::section('File permissions');
    $webuser = ms_web_user($m);
    $pw = function_exists('posix_getpwnam') ? @posix_getpwnam($webuser) : false;
    $wuid = $pw ? $pw['uid'] : -1;
    $wgid = $pw ? $pw['gid'] : -1;
    $dr = realpath($m->dataroot()) ?: '';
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
        $r->add('high', 'Files', 'The web server can change Moodle\'s code (' . $writable . ' of ' . $total . ' files, ' . $pct . '%)',
            'User "' . $webuser . '" can write to the code. A single webshell or PHP bug then becomes a permanent backdoor in core files, and survives "cleaning" the database.',
            'Make the code owned by root and read-only for "' . $webuser . '". Run the lock-permissions script from "site-shield harden", and its unlock script only while upgrading.', $examples);
    } else {
        $r->pass('Files', 'Moodle code is read-only for the web server');
    }
    if ($worldw > 0) {
        $r->add('medium', 'Files', $worldw . ' code files or folders are world-writable', '', 'chmod o-w on the Moodle code (the lock-permissions script does this).');
    }
    $cfgf = $m->root . '/config.php';
    $st = @stat($cfgf);
    if ($st) {
        if ($st['mode'] & 0004) {
            $r->add('medium', 'Files', 'config.php is readable by every user on the server', 'It holds the database password.', 'chown root:' . $webuser . ' config.php && chmod 640 config.php');
        }
        if (($st['uid'] === $wuid && ($st['mode'] & 0200)) || ($st['mode'] & 0002)) {
            $r->add('high', 'Files', 'The web server can rewrite config.php', 'config.php runs on every request, so whoever can write it owns the site.', 'chown root:' . $webuser . ' config.php && chmod 640 config.php');
        }
    }
    if ($dr && is_dir($dr)) {
        $st = stat($dr);
        if ($st['mode'] & 0007) {
            $r->add('medium', 'Files', 'moodledata is open to other users on the server (' . sprintf('%o', $st['mode'] & 0777) . ')', '', 'chmod -R o-rwx ' . $dr);
        }
    }
}

// ---------------------------------------------------------------------------
// Code scanning helpers
// ---------------------------------------------------------------------------

/** Scan text with signatures. Returns list of [id, severity, description, snippet]. */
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
        if (@preg_match($re, $txt, $mm, PREG_OFFSET_CAPTURE)) {
            $off = $mm[0][1];
            $line = substr_count(substr($txt, 0, $off), "\n") + 1;
            $snip = trim(preg_replace('/\s+/', ' ', substr($txt, max(0, $off - 20), 140)));
            $hits[] = [$id, $sev, $desc, 'line ' . $line . ': ' . $snip];
        }
    }
    return $hits;
}

function ms_scan_file(string $f, array $levels, int $max = 8388608): array {
    static $self = null;
    if ($self === null) {
        $self = (string) @sha1_file(__FILE__);
    }
    $size = @filesize($f);
    // The scanner's own file holds the signatures it looks for; skip it only if it is byte-identical.
    if ($size > 100000 && $self !== '' && @sha1_file($f) === $self) {
        return [];
    }
    if ($size === false || $size > $max) {
        return [];
    }
    return ms_scan_text((string) @file_get_contents($f), $levels);
}

/** Worst severity in a list of hits. */
function ms_worst(array $hits): string {
    $w = 'info';
    foreach ($hits as $h) {
        if (MS_Report::ORDER[$h[1]] < MS_Report::ORDER[$w]) {
            $w = $h[1];
        }
    }
    return $w;
}

// ---------------------------------------------------------------------------
// moodledata
// ---------------------------------------------------------------------------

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

function ms_check_moodledata(MS_Report $r, MS_Moodle $m, array $opts): void {
    MS_CLI::section('moodledata');
    $dr = realpath($m->dataroot());
    if (!$dr || !is_dir($dr)) {
        $r->note('moodledata (' . $m->dataroot() . ') was not readable; it was not scanned.');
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
    $count = 0;
    foreach (ms_walk($dr, $skip) as $f) {
        $count++;
        $rel = ms_rel($f, $dr);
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
        $txt = (string) @file_get_contents($f, false, null, 0, 4194304);
        if ($ok) {
            $hits = ms_scan_text($txt, ['critical', 'high', 'medium']);
            // Structure checks for files Moodle includes and runs.
            if (preg_match('#^lang/#', $rel) && preg_match('/\b(?:eval|assert|system|exec|passthru|shell_exec|popen|proc_open|file_put_contents|fopen|include|require|curl_exec|base64_decode)\s*\(/i', $txt, $mm)) {
                $hits[] = ['lang-code', 'critical', 'Language pack file contains code (' . $mm[0] . '); language files should only hold strings', ''];
            }
            if (ms_contains($rel, '__Mustache_') && !preg_match('/^<\?php\s+class __Mustache_[0-9a-f]{32} extends \\\\?Mustache[\\\\_]Template\b/', $txt)) {
                $hits[] = ['mustache', 'critical', 'Compiled template cache file does not look like a Moodle template (possible planted code)', ''];
            }
            if (ms_ends($rel, 'hookcallbacks.php') && ($txt === '' || $txt[0] !== '{')) {
                $hits[] = ['hookcache', 'critical', 'Hook cache file should be JSON but contains something else (possible planted code)', ''];
            }
            if (ms_ends($rel, 'CompiledContainer.php') && !preg_match('/^<\?php\s+\/\*\*\s+\* This class has been auto-generated by PHP-DI\./', $txt)) {
                $hits[] = ['dicache', 'critical', 'Compiled container cache does not look like Moodle\'s own (possible planted code)', ''];
            }
            if (preg_match('#\.htaccess$#', $rel) && !preg_match('/^\s*deny from all/i', $txt)) {
                $hits[] = ['htaccess', 'high', '.htaccess in moodledata was changed from Moodle\'s "deny from all"', ''];
            }
            if ($hits) {
                $bad[] = [ms_worst($hits), $rel, $hits];
            }
            continue;
        }
        $hits = ms_scan_text($txt, ['critical', 'high', 'medium']);
        $bad[] = [$hits ? 'critical' : 'high', $rel, $hits ?: [['php-in-data', 'high', 'Executable file type stored in moodledata', '']]];
    }
    foreach ($bad as [$sev, $rel, $hits]) {
        $ev = array_map(function ($h) {
            return $h[2] . ($h[3] ? ' — ' . $h[3] : '');
        }, $hits);
        $r->add($sev, 'moodledata', 'Suspicious file in moodledata: ' . $rel, 'Moodle never stores runnable PHP here (except its own caches and language packs). Attackers hide webshells and loaders in moodledata because people only clean the code folder.',
            'Inspect the file. If you did not expect it, the site is compromised: keep a copy, remove it, and look for how it was written.', $ev);
    }
    if ($elf) {
        $r->add('critical', 'moodledata', 'Program files (ELF) stored in moodledata', 'Backdoor binaries such as Global Socket\'s "defunct" are hidden in writable data folders.', 'Keep a copy, remove them and investigate.', array_slice($elf, 0, 30));
    }
    $r->meta['moodledata_files_checked'] = $count;
    if (!$bad && !$elf) {
        $r->pass('moodledata', 'No runnable files hidden in moodledata' . ($deep ? ' (including uploaded files)' : ''));
    }
}

// ---------------------------------------------------------------------------
// Database checks
// ---------------------------------------------------------------------------

function ms_check_db(MS_Report $r, MS_Moodle $m, MS_DB $db, array $opts): void {
    MS_CLI::section('Moodle settings and accounts (database, read-only)');
    $days = (int) ($opts['days'] ?? 30);
    $since = time() - $days * 86400;

    // Site administrators.
    $ids = array_filter(array_map('intval', explode(',', (string) $db->config('siteadmins'))));
    if ($ids) {
        $in = implode(',', $ids);
        $admins = $db->all("SELECT id, username, email, auth, suspended, deleted, timecreated, lastlogin, lastip FROM {user} WHERE id IN ($in)");
        $list = [];
        $new = [];
        foreach ($admins as $a) {
            $list[] = $a['username'] . ' (auth=' . $a['auth'] . ', last login ' . ($a['lastlogin'] ? date('Y-m-d', (int) $a['lastlogin']) . ' from ' . $a['lastip'] : 'never');
            if ((int) $a['timecreated'] > $since) {
                $new[] = $a['username'] . ' created ' . date('Y-m-d H:i', (int) $a['timecreated']);
            }
        }
        $r->meta['site_admins'] = $list;
        if ($new) {
            $r->add('high', 'Accounts', 'New site administrator(s) in the last ' . $days . ' days', 'Attackers add an admin account so they can return after a webshell is removed.', 'Confirm each one. Remove any you do not recognise and check what they changed (Site admin > Reports > Logs).', $new);
        }
        if (count($admins) > 3) {
            $r->add('low', 'Accounts', count($admins) . ' site administrators', 'Every admin is a way in. Keep the list short.', 'Review Site administration > Users > Permissions > Site administrators.', $list);
        }
    }
    // Recently installed plugins (from Moodle's own upgrade log).
    $inst = $db->all("SELECT plugin, version, timemodified FROM {upgrade_log} WHERE info = 'Plugin installed' AND timemodified > ? ORDER BY timemodified DESC", [$since]);
    $coreinst = (int) $db->one("SELECT MIN(timemodified) FROM {upgrade_log} WHERE info = 'Core installed'");
    $inst = array_filter($inst, function ($x) use ($coreinst) {
        return (int) $x['timemodified'] > $coreinst + 3600;
    });
    if ($inst) {
        $ev = array_map(function ($x) {
            return $x['plugin'] . ' ' . $x['version'] . ' installed ' . date('Y-m-d H:i', (int) $x['timemodified']);
        }, $inst);
        $r->add('medium', 'Plugins', count($ev) . ' plugin(s) installed in the last ' . $days . ' days', 'Check that you installed each of these.', 'Uninstall anything unknown and treat it as a compromise.', $ev);
    }

    // Program paths that Moodle runs (CVE-2026-26046 and friends).
    $paths = [];
    foreach (['pathtophp', 'pathtodu', 'aspellpath', 'pathtodot', 'pathtogs', 'pathtopdftoppm', 'pathtopython'] as $k) {
        $v = $m->cfg[$k] ?? $db->config($k);
        if ($v) {
            $paths[$k] = (string) $v;
        }
    }
    foreach ($db->all("SELECT plugin, name, value FROM {config_plugins} WHERE (plugin = 'filter_tex' AND name LIKE 'path%') OR (plugin = 'antivirus_clamav' AND name = 'pathtoclam') OR (plugin = 'assignfeedback_editpdf' AND name = 'gspath') OR (plugin = 'fileconverter_unoconv' AND name = 'pathtounoconv')") as $row) {
        if ($row['value'] !== '') {
            $paths[$row['plugin'] . '/' . $row['name']] = $row['value'];
        }
    }
    foreach ($paths as $k => $v) {
        if (preg_match('/[;&|`$<>(){}\n\\\\]|\s-/', $v) || preg_match('#^(/tmp|/dev/shm|/var/tmp)#', $v) || ($m->dataroot() && ms_starts($v, $m->dataroot()))) {
            $r->add('critical', 'Moodle settings', 'Program path setting looks tampered: ' . $k, $k . ' = "' . $v . '". Moodle runs this as a command, so shell symbols or a path in a temp/data folder means an attacker can run code (this is how CVE-2026-26046 is abused).',
                'Reset it to the real program path, set $CFG->preventexecpath = true, and investigate admin activity.', [$k . ' = ' . $v]);
        }
    }

    // TeX filter + ImageMagick (CVE-2026-26046).
    $tex = $db->one("SELECT active FROM {filter_active} WHERE filter = 'tex' AND contextid = 1");
    if ($tex !== null && (int) $tex === 1) {
        $conv = $paths['filter_tex/pathconvert'] ?? '';
        $r->add($conv ? 'medium' : 'low', 'Moodle settings', 'TeX notation filter is enabled' . ($conv ? ' with ImageMagick' : ''), 'CVE-2026-26046: TeX filter settings reach ImageMagick on the command line, giving admin-to-server code execution.',
            'Turn the filter off if you do not use it, or use MathJax instead. Set $CFG->preventexecpath = true.');
    }

    // Who can restore course backups (CVE-2026-26045: crafted .mbz restore leads to code execution).
    $caps = $db->all("SELECT DISTINCT r.shortname FROM {role_capabilities} rc JOIN {role} r ON r.id = rc.roleid WHERE rc.capability IN ('moodle/restore:restorecourse','moodle/restore:uploadfile','moodle/restore:restoreactivity') AND rc.permission = 1 AND rc.contextid = 1");
    $roles = array_column($caps, 'shortname');
    if ($roles) {
        $in = implode(',', array_fill(0, count($roles), '?'));
        $users = (int) $db->one("SELECT COUNT(DISTINCT ra.userid) FROM {role_assignments} ra JOIN {role} r ON r.id = ra.roleid WHERE r.shortname IN ($in)", $roles);
        $sev = $users > 25 ? 'medium' : 'low';
        if ($users > 0) $r->add($sev, 'Moodle settings', $users . ' user(s) can restore course backups', 'Roles allowed: ' . implode(', ', $roles) . '. CVE-2026-26045: a crafted .mbz backup restored by such a user can run code on the server. One phished teacher account is enough.',
            'Install Moodle\'s fix as soon as it is out. Until then, consider removing moodle/restore:uploadfile and moodle/restore:restorecourse from the teacher role and letting managers restore.');
    }

    // Web service tokens that give admin-level API access.
    if ((int) $db->config('enablewebservices') === 1 && $ids) {
        $in = implode(',', $ids);
        $tok = $db->all("SELECT t.id, u.username, t.iprestriction, t.validuntil, t.timecreated, t.lastaccess FROM {external_tokens} t JOIN {user} u ON u.id = t.userid WHERE t.userid IN ($in) AND t.tokentype = 0");
        $ev = [];
        foreach ($tok as $t) {
            $ev[] = 'token ' . $t['id'] . ' for ' . $t['username'] . ', created ' . date('Y-m-d', (int) $t['timecreated']) . ', IP limit: ' . ($t['iprestriction'] ?: 'none') . ', expires: ' . ((int) $t['validuntil'] ? date('Y-m-d', (int) $t['validuntil']) : 'never');
        }
        if ($ev) {
            $r->add('high', 'Accounts', count($ev) . ' web service token(s) belong to site administrators', 'A leaked admin token gives full API access without 2FA.', 'Delete tokens you do not need, give the rest a dedicated non-admin user, an IP restriction and an expiry date.', $ev);
        }
    }

    // Login protection (credential stuffing hit Moodle sites worldwide in 2025).
    if ((int) $db->config('lockoutthreshold') === 0) {
        $r->add('low', 'Moodle settings', 'Account lockout is off', 'Credential-stuffing botnets hit Moodle login pages worldwide in 2025.', 'Set Site admin > Security > Site security settings > Account lockout threshold (e.g. 10).');
    }
    $mfa = $db->config('enabled', 'tool_mfa');
    if ((int) $mfa !== 1) {
        $r->add('medium', 'Accounts', 'Multi-factor authentication (tool_mfa) is not enabled', '', 'Enable MFA at least for administrators and managers.');
    }
    if ((int) $db->config('cronclionly') !== 1) {
        $r->add('low', 'Moodle settings', 'Cron can be started from the web', '', 'Enable "Cron execution via command line only".');
    }
    $dbg = (int) $db->config('debug');
    if ($dbg >= 32767 && (int) $db->config('debugdisplay') === 1) {
        $r->add('medium', 'Moodle settings', 'Developer debug messages are shown to visitors', 'Error output reveals paths and SQL to attackers.', 'Site admin > Development > Debugging: set to "None" or turn off "Display debug messages".');
    }
    $av = (string) $db->config('antiviruses');
    if ($av === '') {
        $r->add('low', 'Moodle settings', 'No antivirus scans uploaded files', 'ClamAV can stop known webshells and malware in uploads.', 'Install ClamAV and enable the ClamAV antivirus plugin.');
    }
    $r->pass('Moodle settings', 'Database checks completed (' . count($ids) . ' site admins)');
}

// ---------------------------------------------------------------------------
// Extra Moodle and server checks
// ---------------------------------------------------------------------------

/** Accounts, roles, authentication and session settings that open a way in. */
function ms_check_moodle_access(MS_Report $r, MS_Moodle $m, MS_DB $db): void {
    MS_CLI::section('Authentication, roles and sessions');
    $auths = array_filter(array_map('trim', explode(',', (string) $db->config('auth'))));
    if (in_array('none', $auths, true)) {
        $r->add('critical', 'Accounts', 'The "No authentication" plugin is enabled',
            'Anyone can create an account and sign in with any password. It exists only for testing.',
            'Site admin > Plugins > Authentication > Manage authentication: disable "No authentication".');
    }
    $known = ['manual', 'nologin', 'email', 'oauth2', 'saml2', 'ldap', 'cas', 'db', 'lti', 'mnet', 'shibboleth', 'webservice', 'none'];
    $odd = array_diff($auths, $known);
    if ($odd) {
        $r->add('medium', 'Accounts', 'Uncommon authentication plugin(s) enabled: ' . implode(', ', $odd),
            'An authentication plugin decides who gets in. A rogue one is a perfect backdoor.',
            'Confirm you installed and configured each one.', array_values($odd));
    }
    $register = (string) $db->config('registerauth');
    if ($register !== '') {
        $captcha = (string) $db->config('recaptchapublickey') !== '';
        $r->add($captcha ? 'low' : 'medium', 'Accounts', 'Anyone can create an account (self-registration: ' . $register . ')',
            $captcha ? 'Self-registration is on, with reCAPTCHA.' : 'Self-registration is on without reCAPTCHA, so bots can create accounts.',
            'Turn off self-registration if you do not need it, or add reCAPTCHA and an allowed e-mail domain list.');
    }
    if ((int) $db->config('autologinguests') === 1) {
        $r->add('low', 'Accounts', 'Visitors are signed in as guest automatically', '', 'Turn off "Auto-login guests" unless you need it.');
    }
    $www = (string) ($m->cfg['wwwroot'] ?? '');
    if (ms_starts($www, 'https://')) {
        $secure = $m->cfg['cookiesecure'] ?? $db->config('cookiesecure');
        if ((string) $secure === '0') {
            $r->add('medium', 'Sessions', 'Session cookies can be sent without HTTPS',
                'A session cookie sent over plain HTTP can be stolen and replayed: no password or 2FA needed.',
                'Turn on "Secure cookies only" (cookiesecure).');
        }
    }
    if ((string) ($m->cfg['cookiehttponly'] ?? $db->config('cookiehttponly')) === '0') {
        $r->add('medium', 'Sessions', 'Session cookies can be read by JavaScript',
            'Any cross-site scripting bug then becomes a full session takeover.', 'Turn on "Only HTTP cookies" (cookiehttponly).');
    }
    if ((int) $db->config('allowframembedding') === 1) {
        $r->add('low', 'Sessions', 'The site can be embedded in other websites', 'Framing allows clickjacking of admin pages.',
            'Turn off "Allow frame embedding" unless an LMS integration needs it.');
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
        $r->add('critical', 'Accounts', 'Everyday roles hold admin-level permissions',
            'Every signed-in user, guest or student gets these. Attackers grant them to keep control without an admin account.',
            'Site admin > Users > Permissions > Define roles: remove these permissions from the roles listed.',
            array_map(function ($x) {
                return $x['shortname'] . ': ' . $x['capability'];
            }, $rows));
    }
    $loginas = $db->all("SELECT r.shortname FROM {role_capabilities} rc JOIN {role} r ON r.id = rc.roleid
        WHERE rc.permission = 1 AND rc.capability = 'moodle/user:loginas' AND rc.contextid = 1 AND r.archetype <> 'manager'");
    if ($loginas) {
        $r->add('medium', 'Accounts', 'Roles other than manager can log in as other users',
            '"Log in as" skips the other person\'s password and 2FA.', 'Limit moodle/user:loginas to roles that truly need it.',
            array_column($loginas, 'shortname'));
    }
    // Web services: tokens that never expire and tokens unused for months.
    if ((int) $db->config('enablewebservices') === 1) {
        $never = (int) ($db->one("SELECT COUNT(1) AS n FROM {external_tokens} WHERE validuntil = 0 AND tokentype = 0")['n'] ?? 0);
        $stale = (int) ($db->one('SELECT COUNT(1) AS n FROM {external_tokens} WHERE tokentype = 0 AND (lastaccess IS NULL OR lastaccess < ?)',
            [time() - 180 * 86400])['n'] ?? 0);
        if ($never > 0 || $stale > 0) {
            $r->add('medium', 'Accounts', 'Web service tokens without expiry or unused for 6 months',
                $never . ' never expire, ' . $stale . ' have not been used in 6 months. Tokens skip 2FA.',
                'Site admin > Server > Web services > Manage tokens: delete unused tokens, give the rest an expiry date and an IP restriction.');
        }
    }
    // Scheduled tasks that were changed from their defaults or set to run very often.
    $custom = $db->all('SELECT classname FROM {task_scheduled} WHERE customised = 1');
    if ($custom) {
        $r->add('info', 'Moodle settings', count($custom) . ' scheduled task(s) changed from their defaults', '',
            'Check that each change was made on purpose.', array_slice(array_column($custom, 'classname'), 0, 30));
    }
}

/** Backups, dumps, environment files and old copies of config.php that the web server may hand out. */
function ms_check_exposed_files(MS_Report $r, MS_Moodle $m): void {
    MS_CLI::section('Files the web server could hand out');
    $web = rtrim($m->webroot, '/');
    $bad = [];
    $critical = [];
    $pattern = '/(\.(sql|sql\.gz|sql\.bz2|sql\.zip|dump|bak|old|orig|save|swp|tar|tar\.gz|tgz|zip|7z|rar|log)$|^\.env(\..*)?$|^config\.php.+$|'
        . '~$)/i';
    $dr = realpath($m->dataroot()) ?: '';
    foreach (ms_walk($web, array_filter([$dr, $web . '/node_modules', $web . '/.git'])) as $f) {
        $rel = ms_rel($f, $web);
        if (substr_count($rel, '/') > 3) {
            continue;
        }
        $b = basename($f);
        $depth = substr_count($rel, '/');
        if ((preg_match('/^(adminer[\w.-]*|phpmyadmin)\.php$/i', $b) && $depth <= 1 && !ms_starts($rel, 'local/adminer/'))
                || (preg_match('/^(phpinfo|info|test)\.php$/i', $b) && $depth === 0)) {
            $critical[] = $rel;
        } else if (preg_match($pattern, $b) && !preg_match('#(^|/)(tests?|fixtures|amd|yui|lib/[^/]+/tests)/#', $rel)
                && !preg_match('#^(public/)?lib/dml/[a-z_]+\.sql$#', $rel)) {
            $bad[] = $rel;
        }
    }
    if (is_dir($web . '/.git')) {
        $r->add('medium', 'Files', 'A .git folder is inside the web root',
            'If the web server hands it out, anyone can download your code history, including any secrets ever committed.',
            'Make sure the web server refuses /.git (the hardening kit does), or deploy without it.');
    }
    if ($critical) {
        $r->add('critical', 'Files', 'Database or server tools are in the web root',
            'Tools like Adminer and phpinfo pages are among the first things attack bots request.',
            'Delete them from the web root.', $critical);
    }
    if ($bad) {
        $r->add('high', 'Files', count($bad) . ' backup, dump or environment file(s) in the web root',
            'Database dumps, ZIP backups and old copies of config.php can be downloaded by anyone who guesses the name, including the database password.',
            'Move them out of the web root, and block these extensions in the web server (the hardening kit does this).',
            array_slice($bad, 0, 40));
    } else {
        $r->pass('Files', 'No backups, dumps or old config files in the web root');
    }
}

/** Disk space, operating system support and network services that should not face the internet. */
function ms_check_server_health(MS_Report $r, MS_Moodle $m): void {
    MS_CLI::section('Server health');
    $dr = $m->dataroot();
    if ($dr !== '' && is_dir($dr)) {
        $free = @disk_free_space($dr);
        $total = @disk_total_space($dr);
        if ($free !== false && $total) {
            $pct = $free / $total * 100;
            if ($pct < 3) {
                $r->add('high', 'Server', 'moodledata disk is almost full (' . round($pct, 1) . '% free)',
                    'A full disk stops uploads, sessions and logging, and hides what an attacker does next.', 'Free space or grow the disk now.');
            } else if ($pct < 10) {
                $r->add('medium', 'Server', 'moodledata disk is getting full (' . round($pct, 1) . '% free)', '', 'Plan more space.');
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
            $r->add('high', 'Server', 'The operating system is out of standard support: ' . $name,
                'Unsupported systems stop getting security fixes for the kernel, OpenSSL, SSH and PHP.',
                'Upgrade to a supported release, or confirm you have paid extended security maintenance.');
        }
    }
    $ss = ms_cmd('ss -ltnH');
    if ($ss !== '') {
        $services = [6379 => 'Redis', 11211 => 'Memcached', 5432 => 'PostgreSQL', 3306 => 'MySQL/MariaDB', 9200 => 'Elasticsearch',
            27017 => 'MongoDB', 2375 => 'Docker API'];
        $open = [];
        foreach (explode("\n", $ss) as $line) {
            if (preg_match('/\s(0\.0\.0\.0|\*|\[::\]):(\d+)\s/', $line, $mm) && isset($services[(int) $mm[2]])) {
                $open[] = $services[(int) $mm[2]] . ' on port ' . $mm[2];
            }
        }
        if ($open) {
            $r->add('high', 'Server', 'Database or cache services listen on every network interface',
                'If the firewall ever slips, these are reachable from the internet. Redis and Memcached have no password by default.',
                'Bind them to 127.0.0.1 or a private network, and require a password for Redis.', array_values(array_unique($open)));
        }
    }
}

// ---------------------------------------------------------------------------
// Code integrity: compare the site's code with a clean copy of the same Moodle
// release, then verify third-party plugins against the Moodle plugins directory.
// ---------------------------------------------------------------------------

/** Locate or fetch a clean copy of this Moodle release. Returns its root dir or null. */
function ms_reference(MS_Moodle $m, array $opts, MS_Report $r): ?string {
    if (!empty($opts['reference'])) {
        $ref = rtrim($opts['reference'], '/');
        if (is_file($ref . '/version.php') || is_file($ref . '/public/version.php')) {
            return $ref;
        }
        $r->note('--reference ' . $ref . ' does not look like a Moodle code folder; ignored.');
    }
    if (!empty($opts['offline'])) {
        return null;
    }
    if (!preg_match('/^(\d+\.\d+)(?:\.(\d+))?/', $m->release, $mm)) {
        return null;
    }
    $tag = 'v' . $mm[1] . '.' . ($mm[2] ?? '0');
    $cache = ms_cache_dir($opts) . '/moodle-' . $tag;
    if (is_file($cache . '/.complete')) {
        return $cache;
    }
    MS_CLI::say('  Downloading clean Moodle ' . $tag . ' from github.com/moodle/moodle to compare files (one time, about 100 MB)...');
    @mkdir($cache, 0700, true);
    $tgz = $cache . '.tar.gz';
    $ok = false;
    if (ms_which('tar') && ms_http_get('https://codeload.github.com/moodle/moodle/tar.gz/refs/tags/' . $tag, 900, $tgz)) {
        ms_cmd('tar -xzf ' . escapeshellarg($tgz) . ' -C ' . escapeshellarg($cache) . ' --strip-components=1');
        @unlink($tgz);
        $ok = is_file($cache . '/version.php') || is_file($cache . '/public/version.php');
    }
    if (!$ok && ms_which('git')) {
        ms_cmd('rm -rf ' . escapeshellarg($cache) . ' && git -c advice.detachedHead=false clone -q --depth 1 --branch ' . escapeshellarg($tag) . ' https://github.com/moodle/moodle.git ' . escapeshellarg($cache) . ' && rm -rf ' . escapeshellarg($cache . '/.git'));
        $ok = is_file($cache . '/version.php') || is_file($cache . '/public/version.php');
    }
    if (!$ok) {
        $r->note('Could not download a clean copy of Moodle ' . $tag . ' (no internet access?). Core files were checked with signatures only. Pass --reference=/path/to/clean/moodle for a full comparison.');
        return null;
    }
    touch($cache . '/.complete');
    return $cache;
}

/** Map of rel path => [size, path] for every file under $root (minus skips). */
function ms_index(string $root, array $skip): array {
    $idx = [];
    foreach (ms_walk($root, $skip) as $f) {
        $idx[ms_rel($f, $root)] = $f;
    }
    return $idx;
}

function ms_files_differ(string $a, string $b): bool {
    $sa = @filesize($a);
    $sb = @filesize($b);
    if ($sa !== $sb) {
        return true;
    }
    return sha1_file($a) !== sha1_file($b);
}

function ms_check_integrity(MS_Report $r, MS_Moodle $m, array $opts): void {
    MS_CLI::section('Moodle code integrity');
    $plugins = $m->plugins();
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
            $r->add('critical', 'Plugins', 'Known backdoor plugin present: ' . $rel, $why . '.', 'The site is compromised. Take it offline, keep a copy, remove the plugin, then follow the clean-up steps in the README.', [$m->webroot . '/' . $rel]);
        }
    }
    foreach (MS_REVIEW_DIRS as $rel => $why) {
        if (is_dir($m->webroot . '/' . $rel)) {
            $r->add('medium', 'Plugins', 'Review plugin: ' . $rel, $why, 'If you did not install it, treat the site as compromised.', [$m->webroot . '/' . $rel]);
        }
    }
    foreach ($addon as $comp => $p) {
        if (!is_file($p['dir'] . '/version.php')) {
            $r->add('high', 'Plugins', 'Folder in a plugin location has no version.php: ' . ms_rel($p['dir'], $m->root), 'Real plugins always have version.php. Attackers drop webshell folders into local/, theme/ or mod/.', 'Inspect and remove it if you do not know it.', [$p['dir']]);
        }
    }

    // Exclusions: data inside the code tree, VCS, node modules, add-on plugin folders (handled separately).
    $dr = realpath($m->dataroot()) ?: '';
    $skip = array_filter([$dr, $m->root . '/.git', $m->root . '/node_modules', $m->webroot . '/node_modules']);
    $addondirs = array_map(function ($p) {
        return $p['dir'];
    }, $addon);
    $skip = array_merge($skip, array_values($addondirs));

    $ref = ms_reference($m, $opts, $r);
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
            $r->note(count($vendor) . ' files in vendor/ (composer libraries) are not in the GitHub release, so they were checked with signatures instead.');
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
                $hits[] = ['elf', 'critical', 'Program (ELF binary) inside the Moodle code', ''];
            }
            if ($hits) {
                $sigfound[$rel] = $hits;
            }
        }
        $addedPhp = array_filter(array_keys($added), function ($rel) {
            return ms_is_php_like($rel);
        });
        $modPhp = array_filter(array_keys($modified), function ($rel) {
            return ms_is_php_like($rel);
        });
        foreach ($sigfound as $rel => $hits) {
            $sev = ms_worst($hits);
            $kind = isset($added[$rel]) ? 'Added' : (isset($vendor[$rel]) ? 'Library' : 'Changed');
            $ev = array_map(function ($h) {
                return $h[2] . ($h[3] ? ' — ' . $h[3] : '');
            }, $hits);
            $r->add($sev === 'low' ? 'medium' : $sev, 'Code', $kind . ' core file with suspicious code: ' . $rel, 'This file is not identical to Moodle ' . $m->short_release() . ' and contains patterns used by webshells and backdoors.',
                'Compare it with the official file. If you did not change it, the site is compromised.', $ev);
        }
        $overrides = array_filter($addedPhp, function ($rel) {
            return in_array(basename($rel), ['.user.ini', '.htaccess', 'php.ini'], true);
        });
        $addedClean = array_values(array_diff($addedPhp, array_keys($sigfound), $overrides));
        $modClean = array_values(array_diff($modPhp, array_keys($sigfound)));
        if ($addedClean) {
            $r->add($plus ? 'medium' : 'high', 'Code', count($addedClean) . ' PHP file(s) added to Moodle core folders', ($plus ? 'Your site runs a weekly build (' . $m->release . '), so some of these may be legitimate fixes added after the ' . $m->short_release() . ' release. ' : '') . 'Backdoors are often added as harmless-looking PHP files next to core files.',
                'Review each file. For an exact comparison, pass --reference with the matching Moodle package, or upgrade to the latest release.', array_slice($addedClean, 0, 40));
        }
        if ($modClean) {
            $r->add($plus ? 'low' : 'high', 'Code', count($modClean) . ' Moodle core PHP file(s) differ from the official release', $plus ? 'Expected on a weekly build (' . $m->release . ').' : 'Core files should be identical to the release unless you patched Moodle yourself.',
                'Review the changes (diff against the official file).', array_slice($modClean, 0, 40));
        }
        $otherAdded = array_diff(array_keys($added), $addedPhp);
        $hidden = array_filter($otherAdded, function ($rel) {
            return (bool) preg_match('#(^|/)\.(?!git|github|eslint|stylelint|jshint|shifter|nvmrc|grunt|travis|upgradenotes|editorconfig|gherkin|phpcs)#', $rel);
        });
        if ($hidden) {
            $r->add('medium', 'Code', count($hidden) . ' hidden file(s) added to the Moodle code', 'Hidden files (starting with a dot) are a common hiding place.', 'Review them.', array_slice(array_values($hidden), 0, 30));
        }
        if (!$sigfound && !$addedClean && !$modClean) {
            $r->pass('Code', 'Moodle core code matches the official ' . $m->short_release() . ' release (' . count($site) . ' files)');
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
            $ev = array_map(function ($h) {
                return $h[2] . ($h[3] ? ' — ' . $h[3] : '');
            }, $hits);
            $r->add(ms_worst($hits), 'Code', 'Suspicious code in ' . $rel, 'Matches patterns used by webshells and backdoors.', 'Compare with the official Moodle file; if you did not change it, the site is compromised.', $ev);
        }
        if (!$sigfound) {
            $r->pass('Code', 'No webshell patterns found in Moodle core code (' . $scanned . ' PHP files; signature scan only)');
        }
    }

    // Web-server override files anywhere in the web root.
    foreach ($site as $rel => $abs) {
        $b = basename($rel);
        if ($b === '.user.ini' || $b === '.htaccess' || $b === 'php.ini') {
            $txt = (string) @file_get_contents($abs);
            if (preg_match('/auto_(?:prepend|append)_file|AddType\s+application\/x-httpd-php|AddHandler\s+\S*php|SetHandler\s+\S*php|php_value\s+auto_/i', $txt, $mm)) {
                $r->add('critical', 'Code', 'Web server override that runs extra PHP: ' . $rel, 'It contains "' . $mm[0] . '". Attackers use this to execute images or prepend a backdoor to every page.', 'Remove it and look for the file it points to.', [$abs]);
            } else if ($b !== '.htaccess' && !ms_starts($rel, 'vendor/')) {
                $r->add('medium', 'Code', 'PHP settings override file in the code: ' . $rel, '', 'Remove it unless you added it.', [$abs]);
            }
        }
    }

    ms_check_addons($r, $m, $addon, $opts);
}

/** Verify add-on plugins: compare with the official ZIP from moodle.org where possible, else signature scan. */
function ms_check_addons(MS_Report $r, MS_Moodle $m, array $addon, array $opts): void {
    if (!$addon) {
        return;
    }
    MS_CLI::section('Add-on plugins (' . count($addon) . ')');
    $pluglist = null;
    if (empty($opts['offline'])) {
        $cachef = ms_cache_dir($opts) . '/pluglist.json';
        if (!is_file($cachef) || filemtime($cachef) < time() - 86400) {
            $json = ms_http_get('https://download.moodle.org/api/1.3/pluglist.php', 120);
            if ($json && json_decode($json, true)) {
                file_put_contents($cachef, $json);
            }
        }
        if (is_file($cachef)) {
            $pl = json_decode((string) file_get_contents($cachef), true);
            foreach (($pl['plugins'] ?? []) as $p) {
                if (!empty($p['component'])) {
                    $pluglist[$p['component']] = $p;
                }
            }
        }
        if ($pluglist === null) {
            $r->note('Could not reach the Moodle plugins directory; add-on plugins were checked with signatures only.');
        }
    }
    $unknown = [];
    $verified = 0;
    $limit = (int) ($opts['max-plugin-downloads'] ?? 60);
    foreach ($addon as $comp => $p) {
        $vtext = (string) @file_get_contents($p['dir'] . '/version.php');
        $pv = MS_Moodle::parse_assignments($vtext, 'plugin');
        $declared = (string) ($pv['component'] ?? '');
        $version = (string) ($pv['version'] ?? '');
        if ($declared !== '' && $declared !== $comp) {
            $r->add('high', 'Plugins', 'Plugin folder name does not match its component: ' . ms_rel($p['dir'], $m->root), 'version.php says "' . $declared . '" but the folder means "' . $comp . '". Copies of other plugins are used to disguise backdoors.', 'Inspect it.', [$p['dir']]);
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
                    $r->add('low', 'Plugins', $comp . ' ' . $version . ' is not a version published on moodle.org', 'It may be a development copy or modified. It was scanned with signatures instead.', 'Install the official release from moodle.org/plugins.');
                }
            }
        }
        $diffs = null;
        if ($official && $limit-- > 0 && class_exists('ZipArchive')) {
            $diffs = ms_compare_plugin_zip($p['dir'], $comp, $version, $official['downloadurl'], $opts);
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
                $ev = $hits ? array_map(function ($h) {
                    return $h[2] . ($h[3] ? ' — ' . $h[3] : '');
                }, $hits) : [];
                $r->add($sev, 'Plugins', $kind . ' file in plugin ' . $comp . ': ' . $rel, 'This file is not in the official ' . $comp . ' ' . $version . ' package from moodle.org. Trojanised plugins are a quiet way to keep a backdoor.',
                    'Reinstall the plugin from moodle.org and find out how the file got there.', $ev);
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
                $ev = array_map(function ($h) {
                    return $h[2] . ($h[3] ? ' — ' . $h[3] : '');
                }, $hits);
                $r->add(ms_worst($hits), 'Plugins', 'Suspicious code in plugin ' . $comp . ': ' . ms_rel($f, $p['dir']), '', 'Compare with the plugin\'s official release.', $ev);
            }
        }
    }
    if ($unknown) {
        $r->add('medium', 'Plugins', count($unknown) . ' add-on plugin(s) are not in the Moodle plugins directory', 'They could be your own or a vendor\'s, but backdoor plugins are never listed. These were checked with signatures only.',
            'Confirm where each came from.', $unknown);
    }
    if ($verified) {
        $r->note($verified . ' add-on plugin(s) were compared file-by-file with their official moodle.org packages.');
    }
}

/** Download the official plugin ZIP (cached) and diff. Returns list of [relpath, 'Added'|'Changed'] or null on failure. */
function ms_compare_plugin_zip(string $dir, string $comp, string $version, string $url, array $opts): ?array {
    $cache = ms_cache_dir($opts) . '/plugins/' . $comp . '-' . $version;
    if (!is_file($cache . '/.complete')) {
        @mkdir($cache, 0700, true);
        $zipf = $cache . '.zip';
        if (!ms_http_get($url, 300, $zipf)) {
            return null;
        }
        $z = new \ZipArchive();
        if ($z->open($zipf) !== true) {
            @unlink($zipf);
            return null;
        }
        // Extract safely: only regular entries, no path traversal.
        for ($i = 0; $i < $z->numFiles; $i++) {
            $name = $z->getNameIndex($i);
            if ($name === false || ms_contains($name, '..') || $name[0] === '/' || substr($name, -1) === '/') {
                continue;
            }
            $dest = $cache . '/' . $name;
            @mkdir(dirname($dest), 0700, true);
            file_put_contents($dest, $z->getFromIndex($i));
        }
        $z->close();
        @unlink($zipf);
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

// ---------------------------------------------------------------------------
// External probe (safe GET requests to your own site) and the hardening kit.
// ---------------------------------------------------------------------------

function ms_http_probe(string $url, string $method = 'GET'): array {
    if (!function_exists('curl_init')) {
        return [0, [], ''];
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

function ms_check_web(MS_Report $r, ?MS_Moodle $m, string $url): void {
    MS_CLI::section('From the outside: ' . $url);
    $url = rtrim($url, '/');
    [$code, $h, $body] = ms_http_probe($url . '/');
    if ($code === 0) {
        $r->note('Could not reach ' . $url . ' for the outside checks.');
        return;
    }
    $leaks = [];
    foreach (['server', 'x-powered-by'] as $k) {
        if (!empty($h[$k]) && preg_match('/\d+\.\d+/', $h[$k])) {
            $leaks[] = $k . ': ' . $h[$k];
        }
    }
    if ($leaks) {
        $r->add('low', 'Web server', 'Server and PHP versions are advertised', 'Mass scanners use these headers to pick targets for bugs like PHP2Shell.', 'Set expose_php = Off, ServerTokens Prod (Apache) or server_tokens off (nginx).', $leaks);
    }
    if (ms_starts($url, 'https://') && empty($h['strict-transport-security'])) {
        $r->add('low', 'Web server', 'No HSTS header', '', 'Add Strict-Transport-Security: max-age=31536000 (see the generated web server config).');
    }
    if (ms_starts($url, 'http://')) {
        $r->add('medium', 'Web server', 'Site is checked over plain HTTP', 'Passwords and session cookies can be captured.', 'Serve Moodle over HTTPS only.');
    }
    $probes = [
        ['/config.php', function ($c, $b) { return $c === 200 && trim($b) !== ''; }, 'high', 'config.php returns content', 'It should return an empty page. Output here can mean a PHP error leaking paths or an injected backdoor.'],
        ['/.git/HEAD', function ($c, $b) { return $c === 200 && ms_starts($b, 'ref:'); }, 'high', 'The .git folder can be downloaded', 'Attackers can download your whole code history and any secrets committed to it.'],
        ['/composer.json', function ($c, $b) { return $c === 200 && ms_contains($b, '"name"'); }, 'low', 'Developer files are public (composer.json)', 'These reveal your exact versions.'],
        ['/lib/upgrade.txt', function ($c, $b) { return $c === 200 && strlen($b) > 50; }, 'low', 'Version-revealing text files are public (lib/upgrade.txt)', ''],
        ['/admin/environment.xml', function ($c, $b) { return $c === 200 && ms_contains($b, '<COMPATIBILITY_MATRIX'); }, 'low', 'admin/environment.xml is public', 'Reveals your Moodle version range.'],
        ['/admin/cli/cron.php', function ($c, $b) { return $c === 200; }, 'medium', 'Command-line scripts are reachable from the web', 'Moodle refuses to run them, but nothing in admin/cli should be served.'],
        ['/local/moodle_webshell/webshell.php', function ($c, $b) { return $c === 200; }, 'critical', 'A known webshell answers on your site', 'local/moodle_webshell/webshell.php responded with 200.'],
        ['/vendor/composer/installed.json', function ($c, $b) { return $c === 200; }, 'low', 'vendor/ files are public', ''],
    ];
    foreach ($probes as [$path, $test, $sev, $title, $detail]) {
        [$c, , $b] = ms_http_probe($url . $path);
        if ($test($c, $b)) {
            $r->add($sev, 'Web server', $title, $detail, 'Block the path in the web server (see the generated config).', [$url . $path . ' → HTTP ' . $c]);
        }
    }
    // moodledata reachable over the web?
    if ($m && $m->dataroot()) {
        $dr = realpath($m->dataroot()) ?: '';
        if ($dr && ms_starts($dr . '/', $m->webroot . '/')) {
            $rel = ms_rel($dr, $m->webroot);
            [$c, , $b] = ms_http_probe($url . '/' . $rel . '/filedir/warning.txt');
            if ($c === 200) {
                $r->add('critical', 'Web server', 'moodledata files can be downloaded from the web', 'Every uploaded file and the session data are exposed.', 'Move moodledata outside the web root now.', [$url . '/' . $rel . '/filedir/warning.txt']);
            }
        }
    }
    // Is PHP execution blocked in places it should never run?
    [$c] = ms_http_probe($url . '/theme/boost/pix/site-shield-test.php');
    if ($c === 404 || $c === 403) {
        // expected
    }
    $r->pass('Web server', 'Outside checks completed against ' . $url);
}

// ---------------------------------------------------------------------------
// Hardening kit generator
// ---------------------------------------------------------------------------

function ms_harden(MS_Moodle $m, array $opts): string {
    $out = rtrim($opts['out'] ?? (getcwd() . '/site-shield-hardening'), '/');
    $webuser = ms_web_user($m);
    $root = $m->root;
    $web = $m->webroot;
    $data = $m->dataroot() ?: '/var/moodledata';
    $public = $web !== $root;
    foreach (['php', 'nginx', 'apache', 'modsecurity', 'moodle', 'scripts', 'firewall', 'systemd'] as $d) {
        @mkdir($out . '/' . $d, 0755, true);
    }
    $stamp = '; Generated by Site Shield ' . MS_VERSION . ' on ' . date('Y-m-d') . " for $root\n";

    // 1. PHP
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
    file_put_contents($out . '/php/fpm-pool-snippet.conf', <<<FPM
; Add to the PHP-FPM pool that serves Moodle (e.g. /etc/php/8.3/fpm/pool.d/moodle.conf)
; Pool values cannot be changed by the application.
php_admin_flag[session.upload_progress.enabled] = off
php_admin_value[open_basedir] = $root:$data:/tmp:/usr/bin:/usr/share/php
php_admin_flag[allow_url_include] = off
; PHP's own stop-gap for CVE-2026-129481 until the fixed build is installed (costs some speed):
; pm.max_requests = 1
FPM
    );

    // 2. nginx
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
    file_put_contents($out . '/nginx/site-shield.conf', $deny . "\n");
    file_put_contents($out . '/nginx/site-shield-http.conf', <<<'NGX'
# Site Shield: put in the http { } context, e.g. /etc/nginx/conf.d/site-shield-http.conf
map "$request_method:$uri:$http_user_agent" $site_shield_block {
    default 0;
    "~^POST:/(index\.php)?:$" 1;
}
NGX
    );

    // 3. Apache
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

    // 4. ModSecurity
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

    // 5. Moodle config.php additions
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

    // 6. Permission scripts
    $lock = <<<SH
#!/bin/sh
# Site Shield: make Moodle code read-only for the web server.
# Code: owned by root, readable by "$webuser". moodledata: owned by "$webuser" only.
# Run again after every upgrade. Use unlock-for-upgrade.sh while upgrading from the web.
set -eu
CODE="$root"
DATA="$data"
WEBUSER="$webuser"
WEBGROUP="\$(id -gn "\$WEBUSER")"

echo "Locking code in \$CODE ..."
chown -R root:"\$WEBGROUP" "\$CODE"
find "\$CODE" -path "\$DATA" -prune -o -type d -exec chmod 0755 {} +
find "\$CODE" -path "\$DATA" -prune -o -type f -exec chmod 0644 {} +
chown root:"\$WEBGROUP" "\$CODE/config.php"
chmod 0640 "\$CODE/config.php"

echo "Locking moodledata in \$DATA ..."
chown -R "\$WEBUSER":"\$WEBGROUP" "\$DATA"
chmod -R u+rwX,g+rX,g-w,o-rwx "\$DATA"

echo "Done. The web server can read Moodle's code but no longer change it."
SH;
    file_put_contents($out . '/scripts/lock-permissions.sh', $lock . "\n");
    file_put_contents($out . '/scripts/unlock-for-upgrade.sh', <<<SH
#!/bin/sh
# Site Shield: TEMPORARILY let the web server write Moodle code (only for a web-based upgrade).
# Prefer CLI upgrades: sudo -u $webuser php $root/admin/cli/upgrade.php
set -eu
chown -R $webuser "$root"
echo "Code is writable by $webuser. Run lock-permissions.sh as soon as the upgrade is done."
SH
    );
    chmod($out . '/scripts/lock-permissions.sh', 0755);
    chmod($out . '/scripts/unlock-for-upgrade.sh', 0755);

    // 7. Egress firewall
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

    // 8. Monitoring
    $self = realpath($_SERVER['argv'][0] ?? __FILE__) ?: __FILE__;
    $installed = '/usr/local/bin/site-shield';
    file_put_contents($out . '/systemd/site-shield-watch.service', <<<UNIT
[Unit]
Description=Site Shield change watch for $root

[Service]
Type=oneshot
ExecStart=/usr/bin/php $installed watch --moodle=$root --quiet
# Add --email=you@example.com and/or --webhook=https://... for alerts.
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

    // 9. README
    $steps = <<<MD
# Site Shield hardening kit

Generated for `$root` (web root `$web`, data `$data`, web user `$webuser`).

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
| 9 | `site-shield baseline`, then enable `systemd/site-shield-watch.timer` | Alerts within 15 minutes of any new PHP file, admin or plugin |
| 10 | Upgrade Moodle to the latest release for your branch, keep MFA on for admins | Known Moodle holes, credential stuffing |

Test on a staging copy first. Nothing here changes your site until you copy it in place.
MD;
    file_put_contents($out . '/README.md', $steps . "\n");
    return $out;
}

// ---------------------------------------------------------------------------
// Protecting Site Shield itself: signed reports, safe writes, safe install
// ---------------------------------------------------------------------------

/**
 * Write a file atomically without following a symlink an attacker may have planted.
 * The directory may be writable by the web server (moodledata), so the temporary file is
 * created with O_EXCL under a random name and then renamed over the target.
 */
function ms_atomic_write(string $file, string $data, int $mode = 0644): bool {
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
    if (!$ok || !@chmod($tmp, $mode) || !@rename($tmp, $file)) {
        @unlink($tmp);
        return false;
    }
    return true;
}

/** Create a directory if needed; refuse one that is a symlink. */
function ms_safe_mkdir(string $dir, int $mode): bool {
    if (is_link($dir)) {
        return false;
    }
    if (!is_dir($dir) && !@mkdir($dir, $mode, true)) {
        return false;
    }
    return !is_link($dir) && is_dir($dir);
}

/** Where the signing key lives: root-only, outside Moodle and moodledata. */
function ms_key_dir(array $opts): string {
    return rtrim((string) ($opts['keys'] ?? '/etc/site-shield'), '/');
}

/**
 * Load or create the Ed25519 key that signs published reports.
 *
 * @return array|null [secret key, public key] or null when signing is unavailable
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

/** Short, readable fingerprint of a public key, for comparing the CLI with the dashboard. */
function ms_key_fingerprint(string $public): string {
    return trim(chunk_split(strtoupper(substr(hash('sha256', $public), 0, 20)), 4, ' '));
}

/** Wrap a payload in a signed envelope. */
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
    if ($key === false || $sig === false || strlen($key) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES
            || strlen($sig) !== SODIUM_CRYPTO_SIGN_BYTES) {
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

/** Remove secrets from text before it goes into a report. */
function ms_redact(string $s): string {
    $s = preg_replace(
        '/((?:pass(?:word|wd)?|secret|token|api[_-]?key|private[_-]?key|dbpass|sesskey)\s*(?:[\'"]\s*\]?)?\s*(?:=>|=|:)\s*[\'"]?)([^\'"\s,;]{3,})/i',
        '$1[redacted]',
        $s
    ) ?? $s;
    // Long random-looking strings are keys or tokens: keep only a short prefix. File names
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

// ---------------------------------------------------------------------------
// Baseline / watch (continuous monitoring)
// ---------------------------------------------------------------------------

function ms_state_file(array $opts, MS_Moodle $m): string {
    $dir = $opts['state'] ?? (ms_is_root() ? '/var/lib/site-shield' : (getenv('HOME') ?: sys_get_temp_dir()) . '/.site-shield');
    @mkdir($dir, 0700, true);
    return $dir . '/baseline-' . substr(sha1($m->root), 0, 10) . '.json';
}

function ms_snapshot(MS_Moodle $m, array $opts): array {
    ms_offline(!empty($opts['offline']));
    $snap = ['time' => time(), 'root' => $m->root, 'release' => $m->release, 'code' => [], 'data' => [], 'admins' => [], 'plugins' => [], 'cron' => [], 'config' => ''];
    $dr = realpath($m->dataroot()) ?: '';
    foreach (ms_walk($m->root, array_filter([$dr, $m->root . '/.git', $m->root . '/node_modules'])) as $f) {
        if (ms_is_php_like($f) || ms_head($f, 4) === "\x7fELF") {
            $snap['code'][ms_rel($f, $m->root)] = @sha1_file($f) ?: '';
        }
    }
    if ($dr && is_dir($dr)) {
        foreach (ms_walk($dr, [$dr . '/filedir', $dr . '/trashdir', $dr . '/sessions', $dr . '/cache/cachestore_file']) as $f) {
            $rel = ms_rel($f, $dr);
            if (ms_starts($rel, 'localcache/mustache/')) {
                continue; // rebuilt constantly; still scanned by "check"
            }
            if (ms_is_php_like($f) || ms_head($f, 4) === "\x7fELF") {
                $snap['data'][$rel] = @sha1_file($f) ?: '';
            }
        }
    }
    $snap['config'] = sha1($m->configText);
    $snap['plugins'] = array_keys($m->plugins());
    $r = new MS_Report();
    $db = MS_DB::connect($m, $r);
    if ($db) {
        $ids = array_filter(array_map('intval', explode(',', (string) $db->config('siteadmins'))));
        $snap['admins'] = $ids ? array_column($db->all('SELECT username FROM {user} WHERE id IN (' . implode(',', $ids) . ')'), 'username') : [];
        sort($snap['admins']);
    }
    foreach (array_merge(['/etc/crontab'], glob('/etc/cron.d/*') ?: [], glob('/var/spool/cron/crontabs/*') ?: [], glob('/var/spool/cron/*') ?: []) as $c) {
        if (is_file($c) && is_readable($c)) {
            $snap['cron'][$c] = sha1_file($c);
        }
    }
    // Server configuration attackers change to keep access: SSH, the web server and PHP.
    $snap['sys'] = [];
    $sysglobs = ['/etc/ssh/sshd_config', '/etc/ssh/sshd_config.d/*', '/root/.ssh/authorized_keys', '/etc/sudoers', '/etc/sudoers.d/*',
        '/etc/pam.d/su', '/etc/pam.d/sshd', '/etc/ld.so.preload', '/etc/nginx/nginx.conf', '/etc/nginx/conf.d/*', '/etc/nginx/sites-enabled/*',
        '/etc/apache2/apache2.conf', '/etc/apache2/conf-enabled/*', '/etc/apache2/sites-enabled/*', '/etc/httpd/conf/httpd.conf',
        '/etc/httpd/conf.d/*', '/etc/php/*/*/php.ini', '/etc/php/*/*/conf.d/*', '/etc/php/*/fpm/pool.d/*', '/etc/php.ini', '/etc/php.d/*',
        '/etc/systemd/system/*.service', '/etc/systemd/system/*.timer'];
    foreach ($sysglobs as $g) {
        foreach (glob($g) ?: [] as $f) {
            if (is_file($f) && is_readable($f)) {
                $snap['sys'][$f] = (string) @sha1_file($f);
            }
        }
    }
    $home = function_exists('posix_getpwnam') && ($p = @posix_getpwnam(ms_web_user($m))) ? $p['dir'] : '/var/www';
    foreach (['.bashrc', '.profile', '.ssh/authorized_keys'] as $f) {
        if (is_file($home . '/' . $f)) {
            $snap['cron'][$home . '/' . $f] = @sha1_file($home . '/' . $f);
        }
    }
    return $snap;
}

function ms_watch(MS_Moodle $m, array $opts, MS_Report $r): void {
    ms_offline(!empty($opts['offline']));
    $sf = ms_state_file($opts, $m);
    if (!is_file($sf)) {
        $r->add('high', 'Watch', 'No baseline yet', 'Run "site-shield check" until it is clean, then "site-shield baseline".', '');
        return;
    }
    $old = json_decode((string) file_get_contents($sf), true);
    $new = ms_snapshot($m, $opts);
    $upgraded = $old['release'] !== $new['release'];
    // Many files changing or vanishing at once outside an upgrade: ransomware, a wiper or a bad deploy.
    $churn = count(array_diff_key($old['code'], $new['code']));
    foreach (array_intersect_key($new['code'], $old['code']) as $rel => $h) {
        $churn += $old['code'][$rel] !== $h ? 1 : 0;
    }
    if (!$upgraded && $churn >= 200) {
        $r->add('critical', 'Watch', $churn . ' code files changed or deleted since the baseline',
            'This many changes outside an upgrade is what ransomware, a wiper or a hijacked deployment looks like.',
            'Check the server now. Restore from a clean backup if you did not make these changes.');
    }
    $gone = array_keys(array_diff_key($old['code'], $new['code']));
    if ($gone && !$upgraded && $churn < 200) {
        $r->add('medium', 'Watch', count($gone) . ' code file(s) deleted since the baseline', '', 'Confirm the deletions were intended.',
            array_slice($gone, 0, 30));
    }
    foreach ($new['sys'] ?? [] as $f => $h) {
        if (isset($old['sys']) && ($old['sys'][$f] ?? null) !== $h) {
            $r->add('high', 'Watch', (isset($old['sys'][$f]) ? 'Server configuration changed: ' : 'New server configuration file: ') . $f,
                'SSH, web server, PHP and service settings are changed by attackers to keep access.', 'Confirm the change was yours.');
        }
    }
    foreach (['code' => 'Moodle code', 'data' => 'moodledata'] as $k => $label) {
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
                    $r->add('critical', 'Watch', 'Moodle cache file contains webshell code: ' . $rel,
                        'Moodle writes this file itself, but it now holds patterns used by backdoors.',
                        'Purge all caches, then find out how the code got there.', array_map(function ($h) {
                            return $h[2] . ' — ' . $h[3];
                        }, $hits));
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
            $r->add('critical', 'Watch', 'New file in ' . $label . ': ' . $rel, 'It contains webshell patterns.', 'Check who added it.',
                array_map(function ($h) {
                    return $h[2] . ' — ' . $h[3];
                }, $hits));
        }
        // New files without webshell patterns: one finding per file while there are few, one summary when there are many.
        $sev = $k === 'data' ? 'high' : ($upgraded ? 'info' : 'high');
        if (count($plain) > 5) {
            $r->add($sev, 'Watch', count($plain) . ' new files in ' . $label,
                'Usually a plugin install or deployment. Backdoors also arrive as new files.',
                'Confirm you added them, then record a new baseline.', array_slice($plain, 0, 40));
        } else {
            foreach ($plain as $rel) {
                $r->add($sev, 'Watch', 'New file in ' . $label . ': ' . $rel, '', 'Check who added it.');
            }
        }
        if ($changed) {
            $sevc = $upgraded ? 'info' : 'high';
            $r->add($sevc, 'Watch', count($changed) . ' file(s) changed in ' . $label, $upgraded ? 'Moodle was upgraded since the baseline; run "baseline" again once checked.' : 'Nobody should change code outside an upgrade.', 'Review the changes.', array_slice($changed, 0, 30));
        }
    }
    if ($new['config'] !== $old['config']) {
        $r->add('high', 'Watch', 'config.php changed', '', 'Review config.php.');
    }
    $na = array_diff($new['admins'], $old['admins']);
    if ($na) {
        $r->add('critical', 'Watch', 'New site administrator(s): ' . implode(', ', $na), '', 'Confirm or remove immediately.');
    }
    $np = array_diff($new['plugins'], $old['plugins']);
    if ($np) {
        $r->add('high', 'Watch', 'New plugin folder(s): ' . implode(', ', $np), '', 'Confirm you installed them.');
    }
    foreach ($new['cron'] as $f => $h) {
        if (($old['cron'][$f] ?? null) !== $h) {
            $r->add('high', 'Watch', (isset($old['cron'][$f]) ? 'Changed: ' : 'New: ') . $f, 'Scheduled tasks and the web user\'s start-up files are where backdoors re-install themselves.', 'Review the file.');
        }
    }
    // Fast host checks every run.
    foreach (MS_IOC_FILES as $f => $why) {
        if (file_exists($f)) {
            $r->add('critical', 'Watch', 'Known attack file present: ' . $f, $why, 'Isolate the server.');
        }
    }
    if (!$r->findings) {
        $r->pass('Watch', 'No changes since the baseline of ' . date('Y-m-d H:i', (int) $old['time']));
    }
}

function ms_alert(MS_Report $r, array $opts, MS_Moodle $m): void {
    $c = $r->counts();
    if ($c['critical'] + $c['high'] === 0) {
        return;
    }
    $host = gethostname();
    $subject = '[Site Shield] ' . $r->verdict() . ' on ' . $host . ' (' . $c['critical'] . ' critical, ' . $c['high'] . ' high)';
    $body = ms_render_text($r, false);
    if (!empty($opts['email']) && filter_var($opts['email'], FILTER_VALIDATE_EMAIL)) {
        @mail($opts['email'], $subject, $body);
    }
    if (!empty($opts['webhook']) && function_exists('curl_init') && ms_starts($opts['webhook'], 'https://')) {
        $ch = curl_init($opts['webhook']);
        curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 15,
            CURLOPT_HTTPHEADER => ['Content-Type: application/json'],
            CURLOPT_POSTFIELDS => json_encode(['text' => $subject, 'host' => $host, 'site' => $m->root, 'findings' => array_values(array_filter($r->sorted(), function ($f) {
                return in_array($f['severity'], ['critical', 'high'], true);
            }))])]);
        curl_exec($ch);
        curl_close($ch);
    }
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

function ms_render_text(MS_Report $r, bool $color = true): string {
    $c = $r->counts();
    $o = "\nSite Shield " . MS_VERSION . " — " . ($r->meta['site'] ?? '') . "\n";
    $o .= str_repeat('─', 72) . "\n";
    $o .= sprintf("Verdict: %s   Score: %d/100   Critical %d · High %d · Medium %d · Low %d\n", $r->verdict(), $r->score(), $c['critical'], $c['high'], $c['medium'], $c['low']);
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

function ms_h(string $s): string {
    return htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
}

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
        $body = ($f['detail'] ? '<p>' . ms_h($f['detail']) . '</p>' : '') . $ev . ($f['fix'] ? '<div class="fix"><span>How to fix</span>' . ms_h($f['fix']) . '</div>' : '');
        $open = in_array($f['severity'], ['critical', 'high'], true) ? ' open' : '';
        $rows .= '<details class="f s-' . $f['severity'] . '" data-sev="' . $f['severity'] . '"' . $open . '><summary><span class="pill">' . ($f['severity'] === 'pass' ? 'OK' : ucfirst($f['severity'])) . '</span><span class="t">' . ms_h($f['title']) . '</span><span class="a">' . ms_h($f['area']) . '</span></summary>' . ($body ? '<div class="b">' . $body . '</div>' : '') . '</details>';
    }
    $notes = $r->notes ? '<section class="card notes"><h2>Notes</h2><ul>' . implode('', array_map(function ($n) {
        return '<li>' . ms_h($n) . '</li>';
    }, $r->notes)) . '</ul></section>' : '';
    $meta = '';
    foreach (['moodle_release' => 'Moodle', 'php' => 'Scanner PHP', 'host' => 'Server', 'web_user' => 'Web user', 'code_files' => 'Code files checked'] as $k => $label) {
        if (isset($r->meta[$k])) {
            $meta .= '<div><dt>' . $label . '</dt><dd>' . ms_h((string) $r->meta[$k]) . '</dd></div>';
        }
    }
    $tiles = '';
    foreach (['critical' => 'Critical', 'high' => 'High', 'medium' => 'Medium', 'low' => 'Low', 'pass' => 'Passed'] as $k => $label) {
        $tiles .= '<button class="tile k-' . $k . '" data-filter="' . $k . '"><span class="n">' . $c[$k] . '</span><span class="l">' . $label . '</span></button>';
    }
    $ver = MS_VERSION;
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
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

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
  --publish            Save the result into moodledata/siteshield/ so the Site Shield
                       dashboard in Moodle shows this root-level server scan.
  --out=DIR            Where "harden" writes the kit (default ./site-shield-hardening).
  --email=ADDR         watch: email alerts (uses the server's mail()).
  --webhook=URL        watch: POST JSON alerts (Slack/Teams/Discord-compatible "text").
  --no-color, --quiet

Exit codes: 0 nothing above low · 1 high/medium findings · 2 critical findings · 3 error.
Run as root for full coverage. Site Shield never runs your site's code and never writes
to your site or database.

TXT;
}

/**
 * Run the full check and return the report. Also used by the Site Shield Moodle plugin.
 */
function ms_run_check(?MS_Moodle $m, array $opts): MS_Report {
    ms_offline(!empty($opts['offline']));
    $r = new MS_Report();
    $r->meta['host'] = gethostname();
    $r->meta['php'] = PHP_VERSION;
    $r->meta['scanner'] = MS_VERSION;
    $r->meta['time'] = time();
    $r->meta['root'] = ms_is_root();
    $skip = array_flip(array_map('trim', explode(',', (string) ($opts['skip'] ?? ''))));
    if ($m) {
        $r->meta['site'] = ($m->cfg['wwwroot'] ?? '') . ' (' . $m->root . ')';
        $r->meta['web_user'] = ms_web_user($m);
    } else {
        $r->meta['site'] = 'no Moodle found';
        $r->note('No Moodle installation found' . (isset($opts['moodle']) ? ' at ' . $opts['moodle'] : '') . '. Only server checks were run. Pass --moodle=/path/to/moodle.');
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
        if (!isset($skip['host'])) {
            ms_check_server_health($r, $m);
        }
        if ($db) {
            ms_check_db($r, $m, $db, $opts);
            ms_check_moodle_access($r, $m, $db);
        }
    }
    if (!empty($opts['url']) && !isset($skip['web'])) {
        ms_check_web($r, $m, (string) $opts['url']);
    }
    return $r;
}

/**
 * Save a signed server scan (or heartbeat) where the Site Shield plugin's dashboard can read it.
 * Moodle can read it but cannot forge it: only root holds the signing key.
 */
function ms_publish(MS_Report $r, MS_Moodle $m, array $opts, string $name = 'server-report.json'): bool {
    $data = $m->dataroot();
    if ($data === '' || !is_dir($data)) {
        return false;
    }
    $dir = $data . '/siteshield';
    if (!ms_safe_mkdir($dir, 0755)) {
        MS_CLI::say('Not publishing: ' . $dir . ' is not a normal folder.');
        return false;
    }
    $payload = ms_report_array($r);
    $payload['kind'] = $name === 'heartbeat.json' ? 'heartbeat' : 'check';
    $payload['meta']['time'] = (int) ($payload['meta']['time'] ?? time());
    $payload['engine'] = ['version' => MS_VERSION, 'sha256' => (string) @hash_file('sha256', __FILE__)];
    $env = ms_sign_envelope($payload, $opts);
    if ($env['alg'] !== 'ed25519') {
        MS_CLI::say('Warning: the report is not signed (PHP sodium is missing or the key folder is not usable).');
    }
    if (!ms_atomic_write($dir . '/' . $name, (string) json_encode($env, JSON_UNESCAPED_SLASHES), 0644)) {
        MS_CLI::say('Could not write ' . $dir . '/' . $name);
        return false;
    }
    MS_CLI::say('Published for the Site Shield dashboard: ' . $dir . '/' . $name);
    return true;
}

function ms_report_array(MS_Report $r): array {
    return ['scanner' => 'site-shield', 'version' => MS_VERSION, 'verdict' => $r->verdict(), 'score' => $r->score(), 'counts' => $r->counts(), 'meta' => $r->meta, 'findings' => $r->sorted(), 'notes' => $r->notes];
}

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
    $m = $root ? new MS_Moodle($root) : null;
    $r = new MS_Report();
    $r->meta['host'] = gethostname();
    $r->meta['php'] = PHP_VERSION;
    $r->meta['scanner'] = MS_VERSION;
    $skip = array_flip(array_map('trim', explode(',', (string) ($opts['skip'] ?? ''))));

    switch ($cmd) {
        case 'harden':
            if (!$m) {
                fwrite(STDERR, "Could not find Moodle. Pass --moodle=/path/to/moodle\n");
                return 3;
            }
            $dir = ms_harden($m, $opts);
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
                    fwrite(STDERR, "Not saving a baseline: this site has critical findings, and a baseline would treat them as normal.\n" .
                        "Run \"check\", fix what it reports, then try again (or add --accept-risk if you are certain).\n");
                    return 2;
                }
            }
            $snap = ms_snapshot($m, $opts);
            $sf = ms_state_file($opts, $m);
            if (!ms_atomic_write($sf, (string) json_encode($snap), 0600)) {
                fwrite(STDERR, "Could not write $sf\n");
                return 3;
            }
            echo 'Baseline saved: ' . count($snap['code']) . ' code files, ' . count($snap['data']) . ' moodledata scripts, ' . count($snap['admins']) . ' admins, ' . count($snap['plugins']) . " plugins → $sf\n";
            return 0;

        case 'watch':
            if (!$m) {
                fwrite(STDERR, "Could not find Moodle. Pass --moodle=/path/to/moodle\n");
                return 3;
            }
            $r->meta['site'] = $m->root;
            ms_watch($m, $opts, $r);
            ms_alert($r, $opts, $m);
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
