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

namespace tool_siteshield\admin;

use tool_siteshield\local\notifier;
use tool_siteshield\local\stepup;

/**
 * Makes a Site Shield setting need the same fresh sign-in as the dashboard, and tells every
 * administrator when it changes.
 *
 * Step-up exists to stop a stolen or idle admin session. Without this, that same session could turn
 * step-up off, forget the trusted server key or silence alerts from the settings page. The strongest
 * lock is still config.php: $CFG->forced_plugin_settings['tool_siteshield'] cannot be changed from the web.
 *
 * @package    tool_siteshield
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
trait stepup_guard {
    /**
     * Save the setting only when the session is fresh enough, and announce the change.
     *
     * @param mixed $data
     * @return string empty when saved, otherwise the error
     */
    public function write_setting($data) {
        $current = $this->get_setting();
        if ($current === null || (string) $current === (string) $data) {
            // First install, or nothing changed: nothing to protect.
            return parent::write_setting($data);
        }
        if (($error = self::stepup_error()) !== '') {
            return $error;
        }
        $result = parent::write_setting($data);
        if ($result === '') {
            notifier::setting_changed($this->visiblename);
        }
        return $result;
    }

    /**
     * Why the current session may not change this setting, or '' when it may.
     *
     * @return string
     */
    public static function stepup_error(): string {
        global $USER;
        // Install, upgrade and command-line scripts run without a signed-in user.
        if (during_initial_install() || !isloggedin() || isguestuser()) {
            return '';
        }
        if (!stepup::needed($USER)) {
            return '';
        }
        $url = new \moodle_url('/admin/tool/siteshield/index.php', ['view' => 'monitor']);
        return get_string('settings_stepup_required', 'tool_siteshield', $url->out(false));
    }
}
