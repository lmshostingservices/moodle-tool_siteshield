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
 * Facts about this release, fixed when it is built.
 *
 * Root installs the engine from the GitHub release, not from this plugin's folder (the web server may be
 * able to change that copy). The dashboard shows where to get it and warns when the local copy differs.
 *
 * @package    tool_siteshield
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class release {
    /** @var string git tag of this release */
    const TAG = 'v1.0.4';

    /** @var string SHA-256 of lib/engine/site-shield.php in this release */
    const ENGINE_SHA256 = '0b696ad4eaa536acd3c389864309d52ba307cfdc0e547741eee864f97a0c2b57';

    /** @var string the public repository */
    const REPO = 'https://github.com/lmshostingservices/moodle-tool_siteshield';

    /**
     * Where to download the engine for this release.
     *
     * @return string
     */
    public static function engine_url(): string {
        return 'https://raw.githubusercontent.com/lmshostingservices/moodle-tool_siteshield/' . self::TAG
            . '/lib/engine/site-shield.php';
    }

    /**
     * The release page, which lists the engine's SHA-256.
     *
     * @return string
     */
    public static function release_url(): string {
        return self::REPO . '/releases/tag/' . self::TAG;
    }

    /**
     * Whether the plugin's own copy of the engine is the released one.
     *
     * @return bool
     */
    public static function engine_matches(): bool {
        return hash_equals(self::ENGINE_SHA256, (string) hash_file('sha256', engine::path()));
    }
}
