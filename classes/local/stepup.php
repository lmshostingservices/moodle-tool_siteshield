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
 * Step-up sign-in for the Site Shield dashboard.
 *
 * The dashboard is a map of the server's weak spots, so a stolen or long-idle admin session must
 * not be enough to read its details or act on it. The summary stays visible; findings, the hardening
 * kit and every action need proof of identity from the last few minutes: the Moodle password again,
 * or, when multi-factor authentication is on or the account uses single sign-on, a full sign-in.
 *
 * @package    tool_siteshield
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class stepup {
    /** @var int default window, in minutes, used when the setting has never been saved */
    const DEFAULT_MINUTES = 15;

    /** @var int wrong passwords allowed before the session is ended */
    const MAX_FAILS = 5;

    /**
     * Allowed windows for the setting, in minutes (0 turns the check off).
     *
     * @return array minutes => label
     */
    public static function choices(): array {
        $out = [0 => get_string('reauth_off', 'tool_siteshield')];
        foreach ([5, 10, 15, 30] as $m) {
            $out[$m] = get_string('numminutes', 'moodle', $m);
        }
        return $out;
    }

    /**
     * The window in seconds, or 0 when the check is off.
     *
     * @return int
     */
    public static function window(): int {
        $minutes = get_config('tool_siteshield', 'reauthminutes');
        $minutes = $minutes === false ? self::DEFAULT_MINUTES : (int) $minutes;
        return max(0, $minutes) * MINSECS;
    }

    /**
     * Whether the current session is too old to open Site Shield.
     *
     * Fresh means: signed in within the window, or proved the password again within the window.
     *
     * @param \stdClass $user the signed-in user
     * @param int|null $now current time, for tests
     * @param int|null $confirmed when the password was last re-entered (defaults to this session's record)
     * @return bool
     */
    public static function needed(\stdClass $user, ?int $now = null, ?int $confirmed = null): bool {
        global $SESSION;
        $window = self::window();
        if ($window === 0) {
            return false;
        }
        $now = $now ?? time();
        $confirmed = $confirmed ?? (int) ($SESSION->tool_siteshield_stepup ?? 0);
        $since = max((int) ($user->currentlogin ?? 0), $confirmed);
        return $since <= 0 || ($now - $since) > $window;
    }

    /**
     * How this person proves it is them again.
     *
     * With multi-factor authentication on, only a full sign-in counts, because it asks for the second
     * factor again. Without it, accounts with a Moodle password re-enter it here. Single sign-on
     * accounts sign in again at their identity provider.
     *
     * @param \stdClass $user
     * @return string 'signin' or 'password'
     */
    public static function method(\stdClass $user): string {
        if (get_config('tool_mfa', 'enabled')) {
            return 'signin';
        }
        $auth = get_auth_plugin($user->auth ?? 'manual');
        return $auth->is_internal() ? 'password' : 'signin';
    }

    /**
     * Check a re-entered password. Too many wrong attempts end the session.
     *
     * @param string $password
     * @return bool true when it matched
     */
    public static function confirm_password(string $password): bool {
        global $DB, $SESSION, $USER;
        $record = $DB->get_record('user', ['id' => $USER->id, 'deleted' => 0, 'suspended' => 0], '*', MUST_EXIST);
        if ($password !== '' && validate_internal_user_password($record, $password)) {
            $SESSION->tool_siteshield_stepup = time();
            unset($SESSION->tool_siteshield_fails);
            return true;
        }
        // A wrong password here counts like a failed sign-in: it is logged, and it counts towards
        // Moodle's account lockout, so this form cannot be used to guess the password.
        self::record_failure($record);
        $SESSION->tool_siteshield_fails = (int) ($SESSION->tool_siteshield_fails ?? 0) + 1;
        if ($SESSION->tool_siteshield_fails >= self::MAX_FAILS) {
            self::reauthenticate(new \moodle_url('/admin/tool/siteshield/index.php'));
        }
        return false;
    }

    /**
     * Log a wrong step-up password as a failed sign-in and count it towards the account lockout.
     *
     * @param \stdClass $user
     * @return void
     */
    protected static function record_failure(\stdClass $user): void {
        global $CFG;
        require_once($CFG->libdir . '/authlib.php');
        $event = \core\event\user_login_failed::create([
            'userid' => $user->id,
            'other' => ['username' => $user->username, 'reason' => AUTH_LOGIN_FAILED],
        ]);
        $event->trigger();
        login_attempt_failed($user);
    }

    /**
     * Sign the person out and send them to the login page, coming back to $returnurl afterwards.
     *
     * @param \moodle_url $returnurl
     * @return void never returns
     */
    public static function reauthenticate(\moodle_url $returnurl): void {
        global $SESSION;
        require_logout();
        // The old session is gone; remember where to come back to in the new one.
        $SESSION->wantsurl = $returnurl->out(false);
        redirect(get_login_url());
    }
}
