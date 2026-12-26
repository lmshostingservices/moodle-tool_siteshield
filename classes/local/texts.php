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
 * Shows the engine's findings and notes in the reader's language.
 *
 * The engine runs outside Moodle too, so it cannot call get_string(). It gives every finding an identifier
 * and its values, and this class builds the texts from the plugin's language strings. Reports from an older
 * or newer root engine can hold texts this plugin does not know: those are shown as the engine wrote them.
 *
 * @package    tool_siteshield
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class texts {
    /** @var int how deep phrases may sit inside each other */
    const MAX_DEPTH = 8;

    /**
     * A finding with its area, title, explanation, fix and evidence in the current language.
     *
     * @param array $finding as stored or published by the engine
     * @return array
     */
    public static function finding(array $finding): array {
        $code = $finding['code'] ?? '';
        if (!is_string($code) || $code === '') {
            return $finding; // Already in the reader's language (raised by Moodle), or from an older engine.
        }
        $params = (array) ($finding['params'] ?? []);
        $title = self::get('finding_' . $code, $params);
        if ($title !== null) {
            $finding['title'] = $title;
            $finding['detail'] = self::get('finding_' . $code . '_desc', $params) ?? '';
            $finding['fix'] = self::get('finding_' . $code . '_fix', $params) ?? '';
        }
        $finding['area'] = self::get('area_' . strtok($code, '_'), []) ?? ($finding['area'] ?? '');
        foreach ((array) ($finding['evidencetexts'] ?? []) as $i => $item) {
            if (isset($finding['evidence'][$i])) {
                $finding['evidence'][$i] = self::text($item) ?? $finding['evidence'][$i];
            }
        }
        return $finding;
    }

    /**
     * The notes of a report in the current language.
     *
     * @param array $report
     * @return string[]
     */
    public static function notes(array $report): array {
        $notes = [];
        foreach ((array) ($report['notes'] ?? []) as $i => $note) {
            $notes[] = (isset($report['notetexts'][$i]) ? self::text($report['notetexts'][$i]) : null) ?? (string) $note;
        }
        return $notes;
    }

    /**
     * A plain value, phrase or list from the engine as text.
     *
     * @param mixed $value
     * @param int $depth
     * @return string|null null when it holds something this plugin has no string for
     */
    protected static function text($value, int $depth = 0): ?string {
        if (!is_array($value)) {
            return (string) $value;
        }
        if ($depth > self::MAX_DEPTH) {
            return null;
        }
        if (isset($value['list']) && is_array($value['list'])) {
            $items = [];
            foreach ($value['list'] as $item) {
                $text = self::text($item, $depth + 1);
                if ($text === null) {
                    return null;
                }
                $items[] = $text;
            }
            return implode((string) ($value['sep'] ?? ', '), $items);
        }
        if (!isset($value['t']) || !is_string($value['t'])) {
            return null;
        }
        return self::get('phrase_' . $value['t'], (array) ($value['a'] ?? []), $depth + 1);
    }

    /**
     * A language string filled with the engine's values.
     *
     * @param string $id
     * @param array $params
     * @param int $depth
     * @return string|null null when there is no such string, or a value for it is missing
     */
    protected static function get(string $id, array $params, int $depth = 0): ?string {
        if (!preg_match('/^[a-z0-9_]+$/', $id) || !get_string_manager()->string_exists($id, 'tool_siteshield')) {
            return null;
        }
        $a = [];
        foreach ($params as $name => $value) {
            $a[$name] = self::text($value, $depth);
            if ($a[$name] === null) {
                return null;
            }
        }
        $wanted = [];
        preg_match_all('/\{\$a->(\w+)\}/', get_string($id, 'tool_siteshield'), $wanted);
        if (array_diff($wanted[1], array_keys($a))) {
            return null;
        }
        return get_string($id, 'tool_siteshield', (object) $a);
    }
}
