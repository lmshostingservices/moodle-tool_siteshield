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

namespace tool_siteshield\output;

use moodle_url;
use tool_siteshield\local\engine;
use tool_siteshield\local\serverlink;
use tool_siteshield\local\store;
use tool_siteshield\local\texts;

/**
 * Builds template data for Site Shield's pages.
 *
 * @package    tool_siteshield
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class dashboard {
    /** @var string where the root-owned copy of the engine lives */
    const ROOT_ENGINE = '/usr/local/sbin/site-shield';

    /** @var array Severity order. */
    const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info', 'pass'];

    /** @var \renderer_base */
    protected $output;

    /** @var bool Has the user proved who they are recently enough to see details? */
    protected $fresh = true;

    /** @var bool Can the user act (scan, baseline, download)? */
    protected $canmanage;

    /**
     * Constructor.
     *
     * @param \renderer_base $output
     * @param bool $canmanage
     * @param bool $fresh false when only the summary may be shown (see \tool_siteshield\local\stepup)
     */
    public function __construct(\renderer_base $output, bool $canmanage, bool $fresh = true) {
        $this->output = $output;
        $this->canmanage = $canmanage;
        $this->fresh = $fresh;
    }

    /**
     * Page URL.
     *
     * @param string $view
     * @param array $params
     * @return moodle_url
     */
    public static function url(string $view = 'overview', array $params = []): moodle_url {
        return new moodle_url('/admin/tool/siteshield/index.php', ['view' => $view] + $params);
    }

    /**
     * Shorthand for a string.
     *
     * @param string $id
     * @param mixed $a
     * @return string
     */
    protected static function str(string $id, $a = null): string {
        return get_string($id, 'tool_siteshield', $a);
    }

    /**
     * Available reports: source => report.
     *
     * @return array
     */
    public static function reports(): array {
        $out = [];
        $link = serverlink::read();
        if ($link['report']) {
            $out['server'] = serverlink::merge($link['report'], $link['issues']);
        }
        if ($insite = store::latest('scan')) {
            // Problems with the server engine show here too, so a silent engine never looks like a pass.
            $out['insite'] = serverlink::merge($insite, $link['issues']);
        }
        return $out;
    }

    /**
     * Pick the report to lead with: a root server scan from the last 8 days beats the in-site scan.
     *
     * @param array $reports
     * @param string|null $wanted
     * @return array [source, report] or [null, null]
     */
    public static function pick(array $reports, ?string $wanted = null): array {
        if ($wanted && isset($reports[$wanted])) {
            return [$wanted, $reports[$wanted]];
        }
        if (isset($reports['server']) && $reports['server']['meta']['time'] > time() - 8 * DAYSECS) {
            return ['server', $reports['server']];
        }
        if (isset($reports['insite'])) {
            return ['insite', $reports['insite']];
        }
        if (isset($reports['server'])) {
            return ['server', $reports['server']];
        }
        return [null, null];
    }

    /**
     * Frame around every page.
     *
     * @param string $active
     * @param bool $withtabs false on the sign-in page, which shows nothing from the scans
     * @return array
     */
    public function shell(string $active, bool $withtabs = true): array {
        $tabs = [];
        $badge = 0;
        if ($withtabs) {
            [, $report] = self::pick(self::reports());
            $badge = $report ? ($report['counts']['critical'] + $report['counts']['high']) : 0;
        }
        foreach ($withtabs ? ['overview', 'findings', 'harden', 'monitor'] : [] as $key) {
            $tabs[] = [
                'key' => $key,
                'name' => self::str('tab_' . $key),
                'url' => self::url($key)->out(false),
                'active' => $key === $active,
                'badge' => $key === 'findings' && $badge ? $badge : null,
                'icon' => ['overview' => 'fa-gauge', 'findings' => 'fa-list-check', 'harden' => 'fa-shield-halved',
                    'monitor' => 'fa-satellite-dish'][$key],
            ];
        }
        return [
            'tabs' => $tabs,
            'hastabs' => !empty($tabs),
            'logourl' => $this->output->image_url('lmslabs', 'tool_siteshield')->out(false),
            'settingsurl' => has_capability('moodle/site:config', \context_system::instance())
                ? (new moodle_url('/admin/settings.php', ['section' => 'tool_siteshield_settings']))->out(false) : null,
            'version' => engine::version(),
            'promo' => $withtabs && promo::enabled() && $active !== 'overview' ? promo::data($this->output) : null,
        ];
    }

    /**
     * Severity metadata for templates.
     *
     * @param string $sev
     * @return array
     */
    protected static function sev(string $sev): array {
        return ['severity' => $sev, 'sevlabel' => self::str('sev_' . $sev),
            'sevicon' => ['critical' => 'fa-circle-exclamation', 'high' => 'fa-triangle-exclamation', 'medium' => 'fa-circle-info',
                'low' => 'fa-circle-info', 'info' => 'fa-circle-info', 'pass' => 'fa-circle-check'][$sev] ?? 'fa-circle-info'];
    }

    /**
     * Turn engine findings into template rows, in the reader's language.
     *
     * @param array $findings
     * @param string|null $only severity filter
     * @return array
     */
    protected static function rows(array $findings, ?string $only = null): array {
        $rows = [];
        foreach ($findings as $i => $f) {
            if ($only && $f['severity'] !== $only) {
                continue;
            }
            $f = texts::finding($f);
            $evidence = array_map(function ($e) {
                return ['text' => (string) $e];
            }, array_slice($f['evidence'] ?? [], 0, 40));
            $more = max(0, count($f['evidence'] ?? []) - 40);
            $rows[] = self::sev($f['severity']) + [
                'id' => 'f' . $i,
                'title' => $f['title'],
                'area' => $f['area'],
                'detail' => $f['detail'],
                'fix' => $f['fix'],
                'evidence' => $evidence,
                'hasevidence' => !empty($evidence),
                'more' => $more ? self::str('evidence_more', $more) : '',
                'open' => in_array($f['severity'], ['critical', 'high'], true),
                'hasbody' => $f['detail'] !== '' || $f['fix'] !== '' || $evidence,
            ];
        }
        return $rows;
    }

    /**
     * Score ring geometry and tone.
     *
     * @param array $report
     * @return array
     */
    protected static function hero(array $report): array {
        $c = $report['counts'];
        $tone = $c['critical'] ? 'danger' : ($c['high'] ? 'warning' : ($c['medium'] ? 'caution' : 'success'));
        // A scan that could not check everything never reads as "well protected".
        $key = (!$c['critical'] && !$c['high'] && !empty($report['incomplete'])) ? 'incomplete' : $tone;
        if ($key === 'incomplete') {
            $tone = 'caution';
        }
        $r = 52;
        $circ = round(2 * M_PI * $r, 1);
        return [
            'score' => (int) $report['score'],
            'verdict' => self::str('verdict_' . $key),
            'verdictdesc' => self::str('verdict_' . $key . '_desc'),
            'tone' => $tone,
            'circ' => $circ,
            'dash' => round($circ * $report['score'] / 100, 1),
        ];
    }

    /**
     * KPI tiles.
     *
     * @param array $report
     * @param string|null $source
     * @param string|null $active
     * @return array
     */
    protected static function tiles(array $report, ?string $source, ?string $active = null): array {
        $tiles = [];
        foreach (['critical', 'high', 'medium', 'low', 'pass'] as $sev) {
            $params = ['sev' => $sev];
            if ($source) {
                $params['source'] = $source;
            }
            $tiles[] = self::sev($sev) + [
                'count' => (int) ($report['counts'][$sev] ?? 0),
                'url' => self::url('findings', $params)->out(false),
                'active' => $active === $sev,
            ];
        }
        return $tiles;
    }

    /**
     * Overview page.
     *
     * @return array
     */
    public function overview(): array {
        $reports = self::reports();
        [$source, $report] = self::pick($reports);
        $data = ['hasreport' => (bool) $report, 'canmanage' => $this->canmanage, 'sesskey' => sesskey(),
            'actionurl' => self::url('overview')->out(false)];
        $data['queued'] = (int) get_config('tool_siteshield', 'scanrequested') > 0;
        if ($report) {
            $data['hero'] = self::hero($report);
            $data['source'] = self::str('source_' . $source);
            $data['sourcetime'] = userdate($report['meta']['time'], get_string('strftimedatetimeshort', 'langconfig'));
            $data['tiles'] = self::tiles($report, $source);
            $serious = array_values(array_filter($report['findings'], function ($f) {
                return in_array($f['severity'], ['critical', 'high'], true);
            }));
            // Details of what is wrong only after a recent sign-in; the summary is always shown.
            $data['top'] = $this->fresh ? self::rows(array_slice($serious, 0, 5)) : [];
            $data['hastop'] = !empty($data['top']);
            $data['locked'] = !$this->fresh && !empty($serious);
            // Without the root engine, "no findings" only covers what Moodle itself can see.
            $data['partial'] = empty($reports['server']);
            $data['moreserious'] = count($serious) > 5 ? self::str('more_serious', count($serious) - 5) : '';
            $data['findingsurl'] = self::url('findings', ['source' => $source])->out(false);
        }
        // Status cards.
        $insite = $reports['insite'] ?? null;
        $server = $reports['server'] ?? null;
        $fmt = get_string('strftimedatetimeshort', 'langconfig');
        $data['insite'] = [
            'done' => (bool) $insite,
            'when' => $insite ? userdate($insite['meta']['time'], $fmt) : '',
            'score' => $insite ? $insite['score'] : null,
        ];
        $data['server'] = [
            'done' => (bool) $server,
            'when' => $server ? userdate($server['meta']['time'], $fmt) : '',
            'score' => $server ? $server['score'] : null,
            'stale' => $server && $server['meta']['time'] < time() - serverlink::REPORT_MAX_AGE,
            'command' => self::root_command(),
            'fingerprint' => serverlink::read()['fingerprint'],
        ];
        $baseline = engine::baseline_time();
        $lastwatch = (int) get_config('tool_siteshield', 'lastwatch');
        $data['watch'] = [
            'on' => $baseline > 0,
            'baseline' => $baseline ? userdate($baseline, $fmt) : '',
            'last' => $lastwatch ? userdate($lastwatch, $fmt) : '',
            'serious' => (int) get_config('tool_siteshield', 'lastwatchserious'),
        ];
        $data['threats'] = [];
        foreach (['php2shell', 'webshell', 'adminrce', 'outdated'] as $t) {
            $data['threats'][] = ['title' => self::str('threat_' . $t), 'text' => self::str('threat_' . $t . '_desc'),
                'tag' => self::str('threat_' . $t . '_tag')];
        }
        $data['monitorurl'] = self::url('monitor')->out(false);
        $data['hardenurl'] = self::url('harden')->out(false);
        $data['promo'] = promo::enabled() ? promo::data($this->output) : null;
        return $data;
    }

    /**
     * The command that runs the full root scan and publishes it to this dashboard.
     *
     * @return string
     */
    public static function root_command(): string {
        return 'sudo php ' . self::ROOT_ENGINE . ' check --moodle=' . self::moodle_root() . ' --publish';
    }

    /**
     * Commands that install a root-owned copy of the engine, outside Moodle, and run it.
     *
     * Root never runs the copy inside the plugin, and never trusts a hash this page shows: someone who can
     * change the plugin's files can change this page too. The engine comes from the GitHub release, and its
     * SHA-256 is checked against the one on the release page.
     *
     * @return string
     */
    public static function root_install(): string {
        $tmp = '/tmp/site-shield.php';
        return 'curl -fsSLo ' . $tmp . ' ' . \tool_siteshield\local\release::engine_url() . "\n" .
            'sha256sum ' . $tmp . '   # must match the SHA-256 on ' . \tool_siteshield\local\release::release_url() . "\n" .
            'sudo install -o root -g root -m 0700 ' . $tmp . ' ' . self::ROOT_ENGINE . "\n" .
            '# Check the moodledata folder and web server user below yourself before you run this.' . "\n" .
            'sudo php ' . self::ROOT_ENGINE . ' enroll --moodle=' . self::moodle_root() . ' --dataroot=' . self::dataroot()
                . ' --webuser=' . self::web_user() . ' --email=you@example.com' . "\n" .
            self::root_command() . "\n" .
            'sudo php ' . self::ROOT_ENGINE . ' key';
    }

    /**
     * The account the web server runs as, for the command line examples.
     *
     * @return string
     */
    protected static function web_user(): string {
        if (function_exists('posix_getpwuid') && function_exists('posix_geteuid')) {
            $info = posix_getpwuid(posix_geteuid());
            if (!empty($info['name']) && $info['name'] !== 'root') {
                return $info['name'];
            }
        }
        return 'www-data';
    }

    /**
     * Moodle's root folder (above public/ on Moodle 5.1 and later).
     *
     * @return string
     */
    protected static function moodle_root(): string {
        global $CFG;
        return isset($CFG->root) ? $CFG->root : $CFG->dirroot;
    }

    /**
     * The moodledata folder, for the command line examples (the administrator checks it before use).
     *
     * @return string
     */
    protected static function dataroot(): string {
        global $CFG;
        return $CFG->dataroot;
    }

    /**
     * Findings page.
     *
     * @param string|null $source
     * @param string|null $sev
     * @return array
     */
    public function findings(?string $source, ?string $sev): array {
        $reports = self::reports();
        [$source, $report] = self::pick($reports, $source);
        if (!$report) {
            return ['hasreport' => false, 'canmanage' => $this->canmanage, 'sesskey' => sesskey(),
                'actionurl' => self::url('overview')->out(false)];
        }
        $sources = [];
        foreach (['server', 'insite'] as $s) {
            if (isset($reports[$s])) {
                $sources[] = ['name' => self::str('source_' . $s), 'active' => $s === $source,
                    'url' => self::url('findings', ['source' => $s])->out(false)];
            }
        }
        $rows = self::rows($report['findings'], $sev);
        $notes = array_map(function ($n) {
            return ['text' => $n];
        }, texts::notes($report));
        return [
            'hasreport' => true,
            'sources' => $sources,
            'hassources' => count($sources) > 1,
            'tiles' => self::tiles($report, $source, $sev),
            'rows' => $rows,
            'hasrows' => !empty($rows),
            'filtered' => $sev !== null,
            'clearurl' => self::url('findings', ['source' => $source])->out(false),
            'notes' => $notes,
            'hasnotes' => !empty($notes),
            'when' => userdate($report['meta']['time'], get_string('strftimedatetimeshort', 'langconfig')),
            'source' => self::str('source_' . $source),
            'sourcedesc' => self::str('source_' . $source . '_desc'),
        ];
    }

    /**
     * Hardening plan: each step with its status from the latest findings.
     *
     * @return array
     */
    public function harden(): array {
        [, $report] = self::pick(self::reports());
        // The engine's own English titles, which every engine version publishes: compared, never shown.
        $titles = [];
        foreach ($report['findings'] ?? [] as $f) {
            $titles[] = [$f['severity'], $f['title']];
        }
        $has = function (array $needles, bool $passonly = false) use ($titles): bool {
            foreach ($titles as [$sev, $t]) {
                if ($passonly !== ($sev === 'pass')) {
                    continue;
                }
                foreach ($needles as $n) {
                    if (stripos($t, $n) !== false) {
                        return true;
                    }
                }
            }
            return false;
        };
        $steps = [
            'php' => [['vulnerable to PHP2Shell', 'End-of-life PHP', 'confirm PHP2Shell backport'], ['includes all PHP2Shell fixes',
                'PHP2Shell fixes are in this build'], ''],
            'uploadprogress' => [['session.upload_progress is ON'], ['session.upload_progress is off'], 'php/99-site-shield.ini'],
            'modphp' => [['mod_php is enabled'], [], ''],
            'config' => [
                ['installed from the web interface', 'paths to server programs'],
                ['Web-based plugin installation is disabled'],
                'moodle/config-additions.php',
            ],
            'perms' => [['can change Moodle\'s code', 'can rewrite config.php'], ['read-only for the web server'],
                'scripts/lock-permissions.sh'],
            'webserver' => [[], [], 'nginx/site-shield.conf'],
            'waf' => [[], [], 'modsecurity/site-shield.conf'],
            'egress' => [[], [], 'firewall/web-egress.nft'],
            'watch' => [[], [], ''],
            'moodle' => [['security update available', 'no longer gets security fixes'], ['latest security release'], ''],
        ];
        $snippets = engine::hardening_snippets();
        $out = [];
        $n = 0;
        $done = 0;
        foreach ($steps as $key => [$bad, $good, $file]) {
            $n++;
            if ($key === 'watch') {
                $status = engine::baseline_time() ? 'done' : 'todo';
            } else if ($report && $bad && $has($bad)) {
                $status = 'todo';
            } else if ($report && $good && $has($good, true)) {
                $status = 'done';
            } else if ($key === 'modphp' && $report && !$has(['mod_php is enabled'])) {
                $status = 'done';
            } else {
                $status = 'manual';
            }
            if ($status === 'done') {
                $done++;
            }
            $out[] = [
                'number' => $n,
                'key' => $key,
                'title' => self::str('step_' . $key),
                'text' => self::str('step_' . $key . '_desc'),
                'closes' => self::str('step_' . $key . '_closes'),
                'status' => $status,
                'statuslabel' => self::str('status_' . $status),
                'isdone' => $status === 'done',
                'file' => $file,
                'snippet' => $file && isset($snippets[$file]) ? $snippets[$file] : '',
                'hassnippet' => $file && isset($snippets[$file]),
                'open' => $status === 'todo',
            ];
        }
        return [
            'steps' => $out,
            'done' => $done,
            'total' => $n,
            'percent' => (int) round($done * 100 / $n),
            'canmanage' => $this->canmanage,
            // Root builds the kit itself: a kit served by the web server could have been changed by whoever controls it.
            'kitcommand' => 'sudo php ' . self::ROOT_ENGINE . ' harden --moodle=' . self::moodle_root()
                . ' --out=/root/site-shield-hardening',
            'hasreport' => (bool) $report,
        ];
    }

    /**
     * Monitoring page.
     *
     * @return array
     */
    public function monitor(): array {
        $fmt = get_string('strftimedatetimeshort', 'langconfig');
        $baseline = engine::baseline_time();
        $watch = store::latest('watch');
        $rows = $watch ? self::rows(array_values(array_filter($watch['findings'], function ($f) {
            return $f['severity'] !== 'pass';
        }))) : [];
        $history = [];
        foreach (store::history('scan', 30) as $h) {
            $history[] = ['when' => userdate($h->timecreated, $fmt), 'score' => (int) $h->score,
                'height' => max(4, (int) $h->score), 'serious' => (int) $h->critical + (int) $h->high,
                'tone' => $h->critical ? 'danger' : ($h->high ? 'warning' : 'success')];
        }
        $hook = trim((string) get_config('tool_siteshield', 'webhook'));
        return [
            'baseline' => $baseline ? userdate($baseline, $fmt) : '',
            'hasbaseline' => $baseline > 0,
            'lastwatch' => ($t = (int) get_config('tool_siteshield', 'lastwatch')) ? userdate($t, $fmt) : '',
            'watchwhen' => $watch ? userdate($watch['meta']['time'], $fmt) : '',
            'rows' => $rows,
            'hasrows' => !empty($rows),
            'history' => $history,
            'hashistory' => count($history) > 1,
            'notify' => (bool) get_config('tool_siteshield', 'notifyadmins'),
            'webhook' => $hook !== '',
            'canmanage' => $this->canmanage,
            'sesskey' => sesskey(),
            'actionurl' => self::url('monitor')->out(false),
            'settingsurl' => has_capability('moodle/site:config', \context_system::instance())
                ? (new moodle_url('/admin/settings.php', ['section' => 'tool_siteshield_settings']))->out(false) : null,
            'rootcommand' => self::root_command(),
            'rootinstall' => self::root_install(),
            'cronline' => '17 3 * * * root ' . preg_replace('/^sudo /', '', self::root_command()) . ' --quiet' . "\n" .
                '*/15 * * * * root php ' . self::ROOT_ENGINE . ' watch --moodle=' . self::moodle_root()
                    . ' --publish --quiet' . "\n" .
                '# Alerts go to the e-mail saved by "enroll". Add --email=... or --webhook=https://... to change it.',
            'releaseurl' => \tool_siteshield\local\release::release_url(),
            'enginechanged' => !\tool_siteshield\local\release::engine_matches(),
            'candidate' => serverlink::read()['candidate'],
            'clibaseline' => 'sudo -u ' . self::web_user() . ' php ' . \core_component::get_component_directory('tool_siteshield') .
                '/cli/baseline.php',
            'fingerprint' => serverlink::read()['fingerprint'],
            'pinned' => ($p = serverlink::read()['pinned']) ? userdate($p, $fmt) : '',
        ];
    }
}
