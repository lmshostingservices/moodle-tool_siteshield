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

/**
 * "From LMS Labs" panel on Site Shield's own pages.
 *
 * Shown only to people who can open Site Shield, only on its pages, with every image shipped in the plugin
 * (nothing is loaded from other servers). It can be switched off in the settings.
 *
 * @package    tool_siteshield
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class promo {
    /** @var string LMS Labs website. */
    public const WEBSITE = 'https://lms-labs.com/';

    /** @var string LMS Labs on the Moodle Marketplace. */
    public const MARKETPLACE = 'https://marketplace.moodle.com/user/31';

    /** @var string All LMS Labs plugins: the Moodle Marketplace listing, never a vendor sales page. */
    public const PLUGINS = self::MARKETPLACE;

    /** @var string LMS Hosting Services on YouTube. */
    public const YOUTUBE = 'https://www.youtube.com/@LMSHostingServices';

    /** @var array Featured plugins: string key => [Font Awesome icon, colour class, link]. */
    public const FEATURED = [
        'visuallearning' => ['fa-shapes', 'c1', 'https://lms-labs.com/docs/ai-visual-learning'],
        'essaygrader' => ['fa-pen-nib', 'c2', 'https://lms-labs.com/docs/ai-grader'],
        'fastgrade' => ['fa-bolt', 'c3', 'https://lms-labs.com/docs/fast-grade'],
        'interactivevideo' => ['fa-circle-play', 'c4', 'https://lms-labs.com/docs/ai-interactive-video'],
        'contentcreator' => ['fa-wand-magic-sparkles', 'c5', 'https://lms-labs.com/docs/ai-content-creator'],
        'essayguard' => ['fa-user-shield', 'c6', 'https://marketplace.moodle.com/plugins/plagiarism_essayguard'],
        'learningactivities' => ['fa-puzzle-piece', 'c7', 'https://lms-labs.com/docs/ai-learning-activities'],
        'knowledgecheck' => ['fa-circle-question', 'c8', 'https://lms-labs.com/docs/ai-knowledge-check'],
    ];

    /**
     * Whether the panel is switched on. It is off unless an administrator turns it on.
     *
     * @return bool
     */
    public static function enabled(): bool {
        return !empty(get_config('tool_siteshield', 'showpromo'));
    }

    /**
     * Template data.
     *
     * @param \renderer_base $output
     * @return array
     */
    public static function data(\renderer_base $output): array {
        $tiles = [];
        foreach (self::FEATURED as $key => [$icon, $colour, $url]) {
            $tiles[] = [
                'name' => get_string('promo_p_' . $key, 'tool_siteshield'),
                'text' => get_string('promo_p_' . $key . '_desc', 'tool_siteshield'),
                'icon' => $icon,
                'colour' => $colour,
                'url' => $url,
            ];
        }
        return [
            'logourl' => $output->image_url('lmslabs', 'tool_siteshield')->out(false),
            'website' => self::WEBSITE,
            'plugins' => self::PLUGINS,
            'marketplace' => self::MARKETPLACE,
            'youtube' => self::YOUTUBE,
            'tiles' => $tiles,
        ];
    }
}
