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

defined('MOODLE_INTERNAL') || die();

require_once($CFG->libdir . '/adminlib.php');

/**
 * The alert webhook address. It is a secret (anyone who has it can post to the channel), so it is masked,
 * and only https:// addresses are accepted, because the alert sender refuses anything else.
 *
 * @package    tool_siteshield
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class setting_webhook extends \admin_setting_configpasswordunmask {
    use stepup_guard;

    /**
     * Accept an empty value or an https:// address.
     *
     * @param string $data
     * @return mixed true or an error string
     */
    public function validate($data) {
        $data = trim((string) $data);
        if ($data === '') {
            return true;
        }
        if (!preg_match('#^https://[^\s"\'<>]+$#', $data) || clean_param($data, PARAM_URL) !== $data) {
            return get_string('settings_webhook_https', 'tool_siteshield');
        }
        return true;
    }
}
