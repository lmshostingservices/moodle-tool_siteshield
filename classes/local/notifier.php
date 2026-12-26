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
 * Tells administrators about new critical and high findings.
 *
 * Only findings that were not in the previous alert are sent, so an open problem does not repeat every 15 minutes.
 *
 * @package    tool_siteshield
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class notifier {
    /**
     * Send alerts for new serious findings.
     *
     * @param array $report
     * @param string $source scan or watch
     * @return int number of new findings alerted
     */
    public static function process(array $report, string $source): int {
        $serious = array_values(array_filter($report['findings'] ?? [], function ($f) {
            return in_array($f['severity'], ['critical', 'high'], true);
        }));
        $seen = json_decode((string) get_config('tool_siteshield', 'alerted'), true) ?: [];
        $new = [];
        $keep = [];
        foreach ($serious as $f) {
            // The engine gives each problem a stable id (titles with counts change; evidence changes matter).
            $key = (string) ($f['id'] ?? sha1($f['severity'] . '|' . $f['title']));
            $keep[$key] = $seen[$key] ?? time();
            if (!isset($seen[$key])) {
                $new[] = $f;
            }
        }
        // Remember open findings only; a fixed problem that comes back alerts again.
        if ($source === 'scan') {
            set_config('alerted', json_encode($keep), 'tool_siteshield');
        } else {
            set_config('alerted', json_encode($seen + $keep), 'tool_siteshield');
        }
        if (!$new) {
            return 0;
        }
        $new = array_map([texts::class, 'finding'], $new);
        if (get_config('tool_siteshield', 'notifyadmins')) {
            self::message($new, $source);
        }
        $hook = trim((string) get_config('tool_siteshield', 'webhook'));
        if ($hook !== '' && strpos($hook, 'https://') === 0) {
            $names = array_column($report['meta']['userrefs'] ?? [], 'username');
            self::webhook($hook, $new, $names);
        }
        return count($new);
    }

    /**
     * Tell every site administrator that a Site Shield setting was changed, and by whom.
     *
     * @param string $setting the setting's visible name
     * @return void
     */
    public static function setting_changed(string $setting): void {
        global $SITE, $USER;
        $a = (object) [
            'setting' => $setting,
            'user' => fullname($USER) . ' (' . $USER->username . ')',
            'ip' => getremoteaddr(),
            'site' => format_string($SITE->fullname),
            'url' => (new \moodle_url('/admin/settings.php', ['section' => 'tool_siteshield_settings']))->out(false),
        ];
        foreach (get_admins() as $admin) {
            $msg = new \core\message\message();
            $msg->component = 'tool_siteshield';
            $msg->name = 'alert';
            $msg->userfrom = \core_user::get_noreply_user();
            $msg->userto = $admin;
            $msg->subject = get_string('setting_changed_subject', 'tool_siteshield', $a);
            $msg->fullmessage = get_string('setting_changed_body', 'tool_siteshield', $a);
            $msg->fullmessageformat = FORMAT_PLAIN;
            $msg->fullmessagehtml = '';
            $msg->smallmessage = $msg->subject;
            $msg->notification = 1;
            $msg->contexturl = $a->url;
            $msg->contexturlname = get_string('settings_page', 'tool_siteshield');
            message_send($msg);
        }
    }

    /**
     * Moodle message to every site administrator.
     *
     * @param array $findings
     * @param string $source
     * @return void
     */
    protected static function message(array $findings, string $source): void {
        global $SITE;
        $crit = count(array_filter($findings, function ($f) {
            return $f['severity'] === 'critical';
        }));
        $url = new \moodle_url('/admin/tool/siteshield/index.php', ['view' => 'findings']);
        $lines = [];
        foreach (array_slice($findings, 0, 10) as $f) {
            $lines[] = '- [' . strtoupper($f['severity']) . '] ' . $f['title'];
        }
        $a = (object) ['site' => format_string($SITE->fullname), 'count' => count($findings), 'critical' => $crit,
            'list' => implode("\n", $lines), 'url' => $url->out(false)];
        foreach (get_admins() as $admin) {
            $msg = new \core\message\message();
            $msg->component = 'tool_siteshield';
            $msg->name = 'alert';
            $msg->userfrom = \core_user::get_noreply_user();
            $msg->userto = $admin;
            $msg->subject = get_string('alert_subject', 'tool_siteshield', $a);
            $msg->fullmessage = get_string('alert_body', 'tool_siteshield', $a);
            $msg->fullmessageformat = FORMAT_PLAIN;
            $msg->fullmessagehtml = '';
            $msg->smallmessage = $msg->subject;
            $msg->notification = 1;
            $msg->contexturl = $a->url;
            $msg->contexturlname = get_string('pluginname', 'tool_siteshield');
            message_send($msg);
        }
    }

    /**
     * Post a JSON alert (Slack, Teams and Discord accept the "text" field).
     *
     * @param string $url
     * @param array $findings
     * @param string[] $names account names to keep out of the message
     * @return void
     */
    protected static function webhook(string $url, array $findings, array $names = []): void {
        global $CFG, $SITE;
        require_once($CFG->libdir . '/filelib.php');
        $lines = [];
        $items = [];
        foreach (array_slice($findings, 0, 10) as $f) {
            // Only the severity and title leave the site, and account names are taken out of the title.
            $title = $f['title'];
            foreach (array_filter($names, 'strlen') as $name) {
                $pattern = '/(?<![A-Za-z0-9_.@-])' . preg_quote($name, '/') . '(?![A-Za-z0-9_@-])/u';
                $title = preg_replace($pattern, '[account]', $title)
                    ?? $title;
            }
            $lines[] = '[' . strtoupper($f['severity']) . '] ' . $title;
            $items[] = ['severity' => $f['severity'], 'title' => $title];
        }
        $a = (object) ['count' => count($findings), 'site' => format_string($SITE->fullname)];
        $payload = [
            'text' => get_string('webhook_text', 'tool_siteshield', $a) . "\n" . implode("\n", $lines) . "\n" .
                (new \moodle_url('/admin/tool/siteshield/index.php'))->out(false),
            'site' => $CFG->wwwroot,
            'findings' => $items,
        ];
        $curl = new \curl();
        $curl->setHeader(['Content-Type: application/json']);
        $curl->post($url, json_encode($payload), ['CURLOPT_TIMEOUT' => 15]);
    }
}
