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
 * Admin pages and settings for Site Shield.
 *
 * @package    tool_siteshield
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

defined('MOODLE_INTERNAL') || die();

if ($hassiteconfig || has_capability('tool/siteshield:view', context_system::instance())) {
    $ADMIN->add('security', new admin_externalpage(
        'tool_siteshield',
        get_string('pluginname', 'tool_siteshield'),
        new moodle_url('/admin/tool/siteshield/index.php'),
        'tool/siteshield:view'
    ));
}

if ($hassiteconfig) {
    $settings = new admin_settingpage('tool_siteshield_settings', get_string('settings_page', 'tool_siteshield'));
    $ADMIN->add('security', $settings);

    if ($ADMIN->fulltree) {
        // Every setting that weakens Site Shield needs a fresh sign-in to change, and all admins are told.
        // To lock them completely, set them in config.php: $CFG->forced_plugin_settings['tool_siteshield'].
        $settings->add(new \tool_siteshield\admin\setting_select(
            'tool_siteshield/reauthminutes',
            get_string('settings_reauth', 'tool_siteshield'),
            get_string('settings_reauth_desc', 'tool_siteshield'),
            \tool_siteshield\local\stepup::DEFAULT_MINUTES,
            \tool_siteshield\local\stepup::choices()
        ));
        $settings->add(new \tool_siteshield\admin\setting_text(
            'tool_siteshield/serverkey',
            get_string('settings_serverkey', 'tool_siteshield'),
            get_string('settings_serverkey_desc', 'tool_siteshield'),
            '',
            '/^([A-Za-z0-9+\/]{43}=)?$/',
            60
        ));
        $settings->add(new \tool_siteshield\admin\setting_checkbox(
            'tool_siteshield/notifyadmins',
            get_string('settings_notifyadmins', 'tool_siteshield'),
            get_string('settings_notifyadmins_desc', 'tool_siteshield'),
            1
        ));
        $settings->add(new \tool_siteshield\admin\setting_webhook(
            'tool_siteshield/webhook',
            get_string('settings_webhook', 'tool_siteshield'),
            get_string('settings_webhook_desc', 'tool_siteshield'),
            ''
        ));
        $settings->add(new \tool_siteshield\admin\setting_checkbox(
            'tool_siteshield/online',
            get_string('settings_online', 'tool_siteshield'),
            get_string('settings_online_desc', 'tool_siteshield'),
            1
        ));
        $settings->add(new admin_setting_configcheckbox(
            'tool_siteshield/showpromo',
            get_string('settings_showpromo', 'tool_siteshield'),
            get_string('settings_showpromo_desc', 'tool_siteshield'),
            1
        ));
    }
}
