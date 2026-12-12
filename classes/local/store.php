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
 * Saves and reads scan results.
 *
 * @package    tool_siteshield
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class store {
    /** @var int How many results of each kind to keep. */
    const KEEP = 60;

    /**
     * Save a report.
     *
     * @param string $kind scan or watch
     * @param array $report
     * @return int id
     */
    public static function save(string $kind, array $report): int {
        global $DB;
        $c = $report['counts'] ?? [];
        $id = $DB->insert_record('tool_siteshield_scan', (object) [
            'kind' => $kind,
            'timecreated' => time(),
            'score' => (int) ($report['score'] ?? 0),
            'critical' => (int) ($c['critical'] ?? 0),
            'high' => (int) ($c['high'] ?? 0),
            'medium' => (int) ($c['medium'] ?? 0),
            'low' => (int) ($c['low'] ?? 0),
            'data' => json_encode($report, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE),
        ]);
        // Accounts the scan names (new administrators, token owners), so a privacy request can find them.
        foreach ($report['meta']['userrefs'] ?? [] as $ref) {
            if (!empty($ref['id']) && isset($ref['username'])) {
                $DB->insert_record('tool_siteshield_user', (object) [
                    'scanid' => $id,
                    'userid' => (int) $ref['id'],
                    'username' => \core_text::substr((string) $ref['username'], 0, 100),
                    'ip' => \core_text::substr((string) ($ref['ip'] ?? ''), 0, 45),
                ]);
            }
        }
        // Keep the table small.
        $old = array_keys($DB->get_records_sql(
            'SELECT id FROM {tool_siteshield_scan} WHERE kind = ? ORDER BY timecreated DESC, id DESC',
            [$kind],
            self::KEEP,
            1000
        ));
        if ($old) {
            $DB->delete_records_list('tool_siteshield_user', 'scanid', $old);
            $DB->delete_records_list('tool_siteshield_scan', 'id', $old);
        }
        return $id;
    }

    /**
     * Latest report of a kind, decoded, or null.
     *
     * @param string $kind
     * @return array|null
     */
    public static function latest(string $kind): ?array {
        global $DB;
        $recs = $DB->get_records('tool_siteshield_scan', ['kind' => $kind], 'timecreated DESC, id DESC', '*', 0, 1);
        if (!$recs) {
            return null;
        }
        $rec = reset($recs);
        $data = json_decode($rec->data, true) ?: [];
        $data['meta']['time'] = (int) $rec->timecreated;
        return $data;
    }

    /**
     * Score history for the sparkline: list of [time, score].
     *
     * @param string $kind
     * @param int $limit
     * @return array
     */
    public static function history(string $kind, int $limit = 30): array {
        global $DB;
        $recs = $DB->get_records(
            'tool_siteshield_scan',
            ['kind' => $kind],
            'timecreated DESC, id DESC',
            'id, timecreated, score, critical, high',
            0,
            $limit
        );
        return array_reverse(array_values($recs));
    }
}
