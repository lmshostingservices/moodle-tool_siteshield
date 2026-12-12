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
 * Site Shield dashboard.
 *
 * @package    tool_siteshield
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

require(__DIR__ . '/../../../config.php');
require_once($CFG->libdir . '/adminlib.php');

use tool_siteshield\local\stepup;
use tool_siteshield\output\dashboard;

$view = optional_param('view', 'overview', PARAM_ALPHA);
$action = optional_param('action', '', PARAM_ALPHA);
if (!in_array($view, ['overview', 'findings', 'harden', 'monitor'], true)) {
    $view = 'overview';
}

require_login(null, false);
admin_externalpage_setup('tool_siteshield', '', ['view' => $view], '', ['pagelayout' => 'admin']);
$context = context_system::instance();
require_capability('tool/siteshield:view', $context);
$canmanage = has_capability('tool/siteshield:manage', $context);

// Someone logged in as another user never sees the server's weak spots.
if (\core\session\manager::is_loggedinas()) {
    throw new moodle_exception('noaccessloginas', 'tool_siteshield');
}

// Step-up: the summary needs a normal admin session; details, downloads and every action need
// proof of identity from the last few minutes (see \tool_siteshield\local\stepup).
$needfresh = stepup::needed($USER);
if ($needfresh && $action === 'reauth' && data_submitted() && confirm_sesskey()) {
    stepup::reauthenticate(dashboard::url($view));
}
if ($needfresh && $action === 'reauthpassword' && data_submitted() && confirm_sesskey()) {
    // Passwords are checked exactly as typed, so no cleaning is applied.
    // phpcs:disable moodle.Commenting.InlineComment.NotCapital
    $password = required_param('password', PARAM_RAW); // pipeline-ignore: PARAM_RAW — password checked as typed.
    // phpcs:enable moodle.Commenting.InlineComment.NotCapital
    if (stepup::method($USER) === 'password' && stepup::confirm_password($password)) {
        redirect(dashboard::url($view));
    }
    $reauthfailed = true;
}
if ($needfresh && ($view !== 'overview' || $action !== '')) {
    $PAGE->set_title(get_string('reauth_title', 'tool_siteshield'));
    echo $OUTPUT->header();
    $dash = new dashboard($OUTPUT, false);
    $shell = $dash->shell($view, false);
    $method = stepup::method($USER);
    $shell['content'] = $OUTPUT->render_from_template('tool_siteshield/reauth', [
        'actionurl' => dashboard::url($view)->out(false),
        'sesskey' => sesskey(),
        'minutes' => (int) round(stepup::window() / MINSECS),
        'password' => $method === 'password',
        'signin' => $method === 'signin',
        'mfa' => (bool) get_config('tool_mfa', 'enabled'),
        'failed' => !empty($reauthfailed),
    ]);
    echo $OUTPUT->render_from_template('tool_siteshield/shell', $shell);
    echo $OUTPUT->footer();
    die();
}

if ($action !== '') {
    require_sesskey();
    require_capability('tool/siteshield:manage', $context);
    if ($action === 'kit') {
        $zip = \tool_siteshield\local\engine::hardening_zip();
        send_file($zip, 'site-shield-hardening.zip', 0, 0, false, true, 'application/zip');
        die();
    }
    if (!data_submitted()) {
        throw new moodle_exception('invalidrequest');
    }
    if ($action === 'scan') {
        $task = new \tool_siteshield\task\scan_now();
        $task->set_userid($USER->id);
        \core\task\manager::queue_adhoc_task($task, true);
        set_config('scanrequested', time(), 'tool_siteshield');
        redirect(
            dashboard::url('overview'),
            get_string('scan_queued', 'tool_siteshield'),
            null,
            \core\output\notification::NOTIFY_SUCCESS
        );
    }
    if ($action === 'pin') {
        $ok = \tool_siteshield\local\serverlink::pin(required_param('fingerprint', PARAM_TEXT));
        redirect(
            dashboard::url('monitor'),
            get_string($ok ? 'monitor_pinned' : 'monitor_pin_changed', 'tool_siteshield'),
            null,
            $ok ? \core\output\notification::NOTIFY_SUCCESS : \core\output\notification::NOTIFY_ERROR
        );
    }
    if ($action === 'unpin') {
        \tool_siteshield\local\serverlink::unpin();
        redirect(
            dashboard::url('monitor'),
            get_string('monitor_unpinned', 'tool_siteshield'),
            null,
            \core\output\notification::NOTIFY_SUCCESS
        );
    }
    throw new moodle_exception('invalidrequest');
}

$dash = new dashboard($OUTPUT, $canmanage, !$needfresh);
switch ($view) {
    case 'findings':
        $sev = optional_param('sev', '', PARAM_ALPHA);
        $data = $dash->findings(
            optional_param('source', '', PARAM_ALPHA) ?: null,
            in_array($sev, dashboard::SEVERITIES, true) ? $sev : null
        );
        break;
    case 'harden':
        $data = $dash->harden();
        break;
    case 'monitor':
        $data = $dash->monitor();
        break;
    default:
        $data = $dash->overview();
}

$PAGE->set_title(get_string('pagetitle', 'tool_siteshield', get_string('tab_' . $view, 'tool_siteshield')));
$PAGE->add_body_class('tool-siteshield-page');

echo $OUTPUT->header();
$shell = $dash->shell($view);
$shell['content'] = $OUTPUT->render_from_template('tool_siteshield/' . $view, $data);
echo $OUTPUT->render_from_template('tool_siteshield/shell', $shell);
echo $OUTPUT->footer();
