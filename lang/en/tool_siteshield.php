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
 * English strings for Site Shield.
 *
 * @package    tool_siteshield
 * @copyright  2026 LMS Hosting Services <https://lms-labs.com>
 * @license    https://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

defined('MOODLE_INTERNAL') || die();

$string['alert_body'] = 'Site Shield found {$a->count} new serious security finding(s) on {$a->site} ({$a->critical} critical):

{$a->list}

Open Site Shield for details and fixes: {$a->url}';
$string['alert_subject'] = 'Site Shield: {$a->count} new security finding(s) on {$a->site}';
$string['area'] = 'Area';
$string['baseline_accept'] = 'Record a new baseline';
$string['baseline_accept_desc'] = 'After an upgrade or a plugin install you made yourself, run this on the server once a scan is clean. Only the very first clean scan records a baseline by itself; after that it only works from the command line, so a stolen admin session or a deleted file cannot make a planted file look normal.';
$string['baseline_changed'] = 'The watch baseline was changed outside Site Shield';
$string['baseline_missing'] = 'The watch baseline was deleted';
$string['baseline_none'] = 'No baseline yet. The first clean scan records one.';
$string['baseline_notsaved'] = 'The baseline could not be saved to {$a}.';
$string['baseline_saved'] = 'Baseline saved: {$a->code} code files, {$a->data} moodledata scripts, {$a->admins} administrators, {$a->plugins} plugins.';
$string['baseline_tampered_desc'] = 'Site Shield keeps the baseline\'s fingerprint in the database. The file in moodledata no longer matches it, so the 15-minute watch cannot be trusted. Deleting or editing the baseline is how an attacker would make the watch go quiet, or make their own files look normal.';
$string['baseline_tampered_fix'] = 'Find out who changed moodledata/siteshield/state. Run a full scan, then record a new baseline from the command line (admin/tool/siteshield/cli/baseline.php).';
$string['baseline_title'] = 'Baseline';
$string['broughtby'] = 'Brought to you by';
$string['cli_baseline_checking'] = 'Checking the site before recording a baseline...';
$string['cli_baseline_help'] = 'Records the baseline that Site Shield\'s 15-minute watch compares with.

Options:
--accept-risk   Record it even though critical findings are open (not recommended)
-h, --help      Show this help

Example:
sudo -u www-data php admin/tool/siteshield/cli/baseline.php';
$string['cli_baseline_refused'] = 'Not recording a baseline: {$a} critical finding(s) are open, and a baseline would treat them as normal. Fix them first.';
$string['empty_desc'] = 'Site Shield scans every night. Run the first scan now: it takes a minute or two and runs in the background with cron.';
$string['empty_title'] = 'No scan yet';
$string['evidence'] = 'Evidence';
$string['evidence_more'] = '… and {$a} more';
$string['filter_clear'] = 'Show all';
$string['findings_none'] = 'Nothing at this level. Nice.';
$string['fix'] = 'How to fix';
$string['history'] = 'Score history';
$string['kit_root'] = 'Build the hardening kit on the server, as root';
$string['kit_root_desc'] = 'Root makes every file below for this server\'s enrolled paths, in a folder only root can read. The kit is not offered as a download from Moodle: if the web server has been changed by an attacker, a downloaded script could be too. The snippets below are for reading; use the files root writes.';
$string['lmslabs'] = 'LMS Labs';
$string['locked_button'] = 'Sign in again to see details';
$string['locked_desc'] = 'The details show where this server could be attacked, so they need a recent sign-in.';
$string['locked_title'] = 'Details are locked';
$string['messageprovider:alert'] = 'Site Shield security alerts';
$string['monitor_alerts'] = 'Alerts';
$string['monitor_alerts_admins'] = 'Site administrators get a Moodle notification and email for every new critical or high finding.';
$string['monitor_alerts_off'] = 'Administrator alerts are off.';
$string['monitor_alerts_webhook'] = 'Alerts are also posted to your webhook.';
$string['monitor_changes'] = 'Changes found by the last watch';
$string['monitor_engine_changed'] = 'This plugin\'s copy of the engine is not the released file. Do not copy it to the server; download it from the release page instead, and find out who changed the plugin\'s files.';
$string['monitor_key'] = 'Server report key';
$string['monitor_key_candidate'] = 'Signed server reports are waiting, but they are not trusted until you confirm the key. Run "sudo php /usr/local/sbin/site-shield key" on the server. Only if it prints exactly this fingerprint, trust it.';
$string['monitor_key_desc'] = 'Moodle only accepts server reports signed with this key (trusted since {$a}). Run "sudo php /usr/local/sbin/site-shield key" on the server: the fingerprint must match.';
$string['monitor_key_none'] = 'No signed server report yet. Run the engine as root (steps above); then confirm its key here.';
$string['monitor_lastwatch'] = 'Last check';
$string['monitor_nochanges'] = 'No changes since the baseline.';
$string['monitor_pin'] = 'Trust this key';
$string['monitor_pin_changed'] = 'The key waiting on the server changed before you confirmed it. Compare the fingerprint again.';
$string['monitor_pinned'] = 'The server key is trusted. Signed reports from the server are shown from now on.';
$string['monitor_root'] = 'Full server scan (as root)';
$string['monitor_root_desc'] = 'Moodle runs as the web server user, which cannot see everything: other users\' scheduled jobs, root-owned files, every log. The server engine runs as root outside Moodle, never runs Moodle code, takes this site\'s paths from a root-owned file instead of config.php, and signs what it publishes. Its e-mail or webhook alert is the channel to trust: someone who controls the web server can also control this dashboard.';
$string['monitor_root_install'] = '1. Install a root-only copy and check it';
$string['monitor_root_install_desc'] = 'Download the engine from the GitHub release, not from this plugin\'s folder, and compare its SHA-256 with the one on the release page: {$a}';
$string['monitor_root_schedule'] = '2. Schedule it (add to /etc/crontab, or use the systemd timers in the hardening kit)';
$string['monitor_unpin'] = 'Forget this key';
$string['monitor_unpinned'] = 'The server key was forgotten. Reports are not trusted until you confirm a key again.';
$string['monitor_watch'] = 'Live watch';
$string['monitor_watch_desc'] = 'Every 15 minutes Site Shield compares Moodle\'s code, scripts in moodledata, site administrators, plugins and cron jobs with the baseline. A new PHP file or admin raises an alert straight away.';
$string['more_serious'] = '{$a} more serious finding(s)';
$string['next_scan'] = 'Next scheduled scan tonight';
$string['noaccessloginas'] = 'Site Shield cannot be opened while you are logged in as another user.';
$string['notes'] = 'Notes';
$string['pagetitle'] = 'Site Shield: {$a}';
$string['pluginname'] = 'Site Shield';
$string['privacy:metadata:scan'] = 'Results of security scans of the site.';
$string['privacy:metadata:scan:data'] = 'The findings, which can name site administrator accounts and their last IP address.';
$string['privacy:metadata:scan:timecreated'] = 'When the scan ran.';
$string['privacy:metadata:user'] = 'Accounts named in a stored scan (for example a new site administrator), so they can be exported or erased.';
$string['privacy:metadata:user:ip'] = 'The last IP address the scan shows for the account.';
$string['privacy:metadata:user:userid'] = 'The account named in the scan.';
$string['privacy:metadata:user:username'] = 'The account\'s user name, as it appears in the scan.';
$string['privacy:metadata:webhook'] = 'If a webhook is set, new serious findings are posted to it.';
$string['privacy:metadata:webhook:findings'] = 'The severity and title of each new serious finding. Account names are replaced, and file details are not sent.';
$string['promo_allplugins'] = 'All LMS Labs plugins';
$string['promo_headline'] = 'Secure today. Smarter tomorrow.';
$string['promo_label'] = 'More from LMS Labs';
$string['promo_lead'] = 'Site Shield is free from LMS Labs, the team behind the most-installed AI plugins for Moodle.';
$string['promo_marketplace'] = 'Moodle Marketplace';
$string['promo_p_contentcreator'] = 'AI Content Creator';
$string['promo_p_contentcreator_desc'] = 'Lessons and pages from a prompt';
$string['promo_p_essaygrader'] = 'AI Essay Grader';
$string['promo_p_essaygrader_desc'] = 'Rubric-based marking in seconds';
$string['promo_p_essayguard'] = 'Essay Guard';
$string['promo_p_essayguard_desc'] = 'Spot AI-written and copied work';
$string['promo_p_fastgrade'] = 'AI Fast Grade';
$string['promo_p_fastgrade_desc'] = 'Clear the marking queue fast';
$string['promo_p_interactivevideo'] = 'AI Interactive Video';
$string['promo_p_interactivevideo_desc'] = 'Questions inside any video';
$string['promo_p_knowledgecheck'] = 'AI Knowledge Check';
$string['promo_p_knowledgecheck_desc'] = 'Quick checks from your content';
$string['promo_p_learningactivities'] = 'AI Learning Activities';
$string['promo_p_learningactivities_desc'] = 'Games and practice, auto-built';
$string['promo_p_visuallearning'] = 'AI Visual Learning';
$string['promo_p_visuallearning_desc'] = 'Diagrams and visuals for any topic';
$string['promo_seeall'] = 'See all plugins';
$string['promo_strip'] = 'Site Shield is free from LMS Labs. See what else we make for Moodle.';
$string['promo_website'] = 'lms-labs.com';
$string['promo_youtube'] = 'YouTube tutorials';
$string['reauth_button'] = 'Sign in again';
$string['reauth_confirm'] = 'Confirm';
$string['reauth_desc'] = 'Site Shield shows where this server could be attacked, so details and actions need proof that it is you from the last {$a} minutes.';
$string['reauth_off'] = 'Off (not recommended)';
$string['reauth_signin_mfa'] = 'You will be signed out and asked to sign in again, including your second factor, then brought straight back here.';
$string['reauth_signin_sso'] = 'You will be signed out and sent to your sign-in provider. If it signs you in without asking, set it to require a fresh sign-in, or turn on multi-factor authentication in Moodle.';
$string['reauth_title'] = 'Sign in again to open Site Shield';
$string['reauth_wrong'] = 'That password is not right.';
$string['scan_now'] = 'Scan now';
$string['scan_queued'] = 'Scan queued. It runs with the next cron run, usually within a minute or two.';
$string['scan_running'] = 'Scan queued, results appear here when cron has run it.';
$string['serverlink_area'] = 'Site Shield engine';
$string['serverlink_badsig'] = 'A server report failed its signature check ({$a})';
$string['serverlink_badsig_desc'] = 'The file was changed after root signed it. Someone who can write the report folder may be trying to hide findings.';
$string['serverlink_badsig_fix'] = 'Run the server scan again as root, then find out who changed the file.';
$string['serverlink_missing'] = 'The server scan report is missing';
$string['serverlink_missing_desc'] = 'The root engine has published reports before, but there is none now. It may have stopped, or the report was deleted.';
$string['serverlink_missing_fix'] = 'Check the root schedule on the server and run the scan by hand.';
$string['serverlink_nosodium'] = 'Server reports cannot be checked ({$a})';
$string['serverlink_nosodium_desc'] = 'PHP\'s sodium extension is missing for the web server, so signatures cannot be verified.';
$string['serverlink_nosodium_fix'] = 'Install or enable the PHP sodium extension.';
$string['serverlink_notpinned'] = 'Server reports are not trusted yet (key {$a})';
$string['serverlink_notpinned_desc'] = 'The root engine is publishing signed reports, but no administrator has confirmed its key. Until then the reports are not shown, because anyone who can write the report folder could have signed them with a key of their own.';
$string['serverlink_notpinned_fix'] = 'On the Monitoring page, compare the fingerprint with "sudo php /usr/local/sbin/site-shield key" on the server, then trust it.';
$string['serverlink_nowatch'] = 'The server watch has never checked in';
$string['serverlink_nowatch_desc'] = 'The server key was trusted over an hour ago, but no 15-minute watch heartbeat has ever reached this site. Without it, new backdoors can go unnoticed until the next daily scan.';
$string['serverlink_nowatch_fix'] = 'Schedule the watch on the server (the cron lines below), and consider an outside monitor with --ping.';
$string['serverlink_oldengine'] = 'The server engine is out of date ({$a})';
$string['serverlink_oldengine_desc'] = 'This report does not say which site and which kind of report it is. Older engines did not, which let a heartbeat be passed off as the daily scan. It is ignored.';
$string['serverlink_oldengine_fix'] = 'Install the current engine from the GitHub release on the server, run "site-shield enroll" once, then the scan.';
$string['serverlink_replay'] = 'An old or future-dated server report was put in place ({$a})';
$string['serverlink_replay_desc'] = 'A genuinely signed report is older than one already seen, or dated in the future. Swapping in an old clean report is a way to hide new findings.';
$string['serverlink_replay_fix'] = 'Run the server scan again as root and check who could write the report folder.';
$string['serverlink_stale'] = 'The server scan has not run since {$a}';
$string['serverlink_stale_desc'] = 'The daily root scan is late. Attackers stop security tools before they do anything else.';
$string['serverlink_stale_fix'] = 'Check the root schedule on the server and run the scan by hand. Since 1.0.3, root only publishes for sites it has enrolled: run "sudo php /usr/local/sbin/site-shield enroll --moodle=/path/to/moodle --dataroot=/path/to/moodledata --webuser=www-data" once.';
$string['serverlink_unknownkey'] = 'A server report was signed with an unknown key ({$a})';
$string['serverlink_unknownkey_desc'] = 'It does not match the key this site trusts. Either the engine was reinstalled, or someone is forging reports.';
$string['serverlink_unknownkey_fix'] = 'Run "site-shield key" on the server. If you reinstalled it, forget the old key on the Monitoring page; otherwise investigate.';
$string['serverlink_unsigned'] = 'A server report is not signed ({$a})';
$string['serverlink_unsigned_desc'] = 'Unsigned reports are ignored: anyone who can write the report folder could have written them.';
$string['serverlink_unsigned_fix'] = 'Make sure PHP sodium is installed for the command line and run the scan as root.';
$string['serverlink_watchstopped'] = 'The server watch has stopped (last seen {$a})';
$string['serverlink_watchstopped_desc'] = 'The 15-minute root watch has not checked in for over an hour.';
$string['serverlink_watchstopped_fix'] = 'Check the root schedule on the server.';
$string['serverlink_wrongkind'] = 'A server report was replaced with a different kind of report ({$a})';
$string['serverlink_wrongkind_desc'] = 'The file holds a genuinely signed report of the wrong kind, for example the 15-minute heartbeat in place of the daily scan. That would hide what the daily scan found.';
$string['serverlink_wrongkind_fix'] = 'Run the server scan as root, and find out who could write the report folder.';
$string['serverlink_wrongsite'] = 'A server report made for another site was put in place ({$a})';
$string['serverlink_wrongsite_desc'] = 'The report is genuinely signed, but for a different Moodle site or moodledata folder. Copying another site\'s clean report is a way to hide findings.';
$string['serverlink_wrongsite_fix'] = 'Run the server scan as root, and find out who could write the report folder.';
$string['setting_changed_body'] = 'The Site Shield setting "{$a->setting}" was changed by {$a->user} from {$a->ip}.

If this was not you or another administrator, treat the account as compromised.

{$a->url}';
$string['setting_changed_subject'] = 'Site Shield setting changed on {$a->site}: {$a->setting}';
$string['settings'] = 'Settings';
$string['settings_notifyadmins'] = 'Alert site administrators';
$string['settings_notifyadmins_desc'] = 'Send a Moodle notification and email to every site administrator when a new critical or high finding appears.';
$string['settings_online'] = 'Use online checks';
$string['settings_online_desc'] = 'Check moodle.org for the latest Moodle release, compare core code with the official release from GitHub (downloaded once, about 100 MB) and verify add-on plugins against moodle.org. Nothing about your site is sent.';
$string['settings_page'] = 'Site Shield settings';
$string['settings_reauth'] = 'Fresh sign-in to open Site Shield';
$string['settings_reauth_desc'] = 'People must have signed in within this time to see findings, run scans or change Site Shield. Older sessions are asked to sign in again, through your normal login and multi-factor authentication.';
$string['settings_serverkey'] = 'Server report key';
$string['settings_serverkey_desc'] = 'The public key printed by "sudo php /usr/local/sbin/site-shield key". Moodle only accepts server reports signed with it. You can also confirm it on the Monitoring page.';
$string['settings_showpromo'] = 'Show "More from LMS Labs"';
$string['settings_showpromo_desc'] = 'Show a small panel about other LMS Labs plugins on Site Shield\'s own pages. Off by default. Nothing is loaded from other servers.';
$string['settings_stepup_required'] = 'This setting protects Site Shield, so changing it needs a fresh sign-in. Open the Site Shield dashboard ({$a}), confirm it is you, then save again.';
$string['settings_webhook'] = 'Alert webhook';
$string['settings_webhook_desc'] = 'Optional HTTPS address (Slack, Microsoft Teams, Discord or your monitoring) to post new critical and high findings to. It is a secret, so it is hidden here.';
$string['settings_webhook_https'] = 'Enter an https:// address, or leave it empty.';
$string['sev_critical'] = 'Critical';
$string['sev_high'] = 'High';
$string['sev_info'] = 'Info';
$string['sev_low'] = 'Low';
$string['sev_medium'] = 'Medium';
$string['sev_pass'] = 'Passed';
$string['siteshield:manage'] = 'Run Site Shield scans and manage its server link';
$string['siteshield:view'] = 'View Site Shield security reports';
$string['source_insite'] = 'In-site scan';
$string['source_insite_desc'] = 'Run by Moodle\'s cron as the web server user.';
$string['source_server'] = 'Server scan (root)';
$string['source_server_desc'] = 'Run as root outside Moodle: the most complete view.';
$string['status_done'] = 'Done';
$string['status_manual'] = 'Check yourself';
$string['status_todo'] = 'To do';
$string['step_config'] = 'Lock down config.php';
$string['step_config_closes'] = 'Closes: webshell plugin uploads, program-path abuse';
$string['step_config_desc'] = 'Stop plugin ZIP uploads from the web and lock the paths to server programs. Webshell "plugins" get in through the upload page.';
$string['step_egress'] = 'Limit outgoing connections';
$string['step_egress_closes'] = 'Closes: reverse shells, backdoor tunnels, payload downloads';
$string['step_egress_desc'] = 'A hacked web server has to call out to its attacker. Only let the web user reach DNS, HTTPS, mail and your database.';
$string['step_modphp'] = 'Run PHP-FPM, not Apache mod_php';
$string['step_modphp_closes'] = 'Closes: every confirmed PHP2Shell web compromise so far';
$string['step_modphp_desc'] = 'With mod_php, PHP2Shell fires inside Apache before any script runs. PHP-FPM with its own pool user also stops one site reading another.';
$string['step_moodle'] = 'Keep Moodle on the latest release';
$string['step_moodle_closes'] = 'Closes: published Moodle holes (SQL injection, RCE, file read)';
$string['step_moodle_desc'] = 'Every point release fixes published security issues. 2026 alone brought an RCE in the Google Drive repository and several SQL injections.';
$string['step_perms'] = 'Make Moodle\'s code read-only';
$string['step_perms_closes'] = 'Closes: backdoors written into core files';
$string['step_perms_desc'] = 'If the web server can write the code, one bug becomes a permanent backdoor. Code owned by root, moodledata owned by the web user only.';
$string['step_php'] = 'Update PHP';
$string['step_php_closes'] = 'Closes: PHP2Shell remote code execution (actively exploited)';
$string['step_php_desc'] = 'Install PHP 8.2.36, 8.3.37, 8.4.28, 8.5.13 or a vendor build with the fixes, then restart PHP-FPM and Apache. The October releases were incomplete.';
$string['step_uploadprogress'] = 'Turn off session upload progress';
$string['step_uploadprogress_closes'] = 'Closes: the PHP2Shell trigger';
$string['step_uploadprogress_desc'] = 'Moodle does not use it and it is on by default. Set it in php.ini or the PHP-FPM pool, not .user.ini.';
$string['step_waf'] = 'Add the firewall rules';
$string['step_waf_closes'] = 'Closes: PHP2Shell request patterns, webshell paths, web plugin uploads';
$string['step_waf_desc'] = 'If you run ModSecurity or Coraza, load the Site Shield rules after the OWASP core rule set.';
$string['step_watch'] = 'Turn on the live watch';
$string['step_watch_closes'] = 'Closes: the hours or days a backdoor goes unnoticed';
$string['step_watch_desc'] = 'Record a baseline so Site Shield can alert you within 15 minutes of any new PHP file, administrator, plugin or cron job.';
$string['step_webserver'] = 'Add the web server rules';
$string['step_webserver_closes'] = 'Closes: known webshell addresses, leaked files, PHP in upload folders';
$string['step_webserver_desc'] = 'Blocks dot-files, developer files, known webshell paths and the PHP2Shell request shape before PHP sees them.';
$string['steps_done'] = '{$a->done} of {$a->total} done';
$string['tab_findings'] = 'Findings';
$string['tab_harden'] = 'Harden';
$string['tab_monitor'] = 'Monitoring';
$string['tab_overview'] = 'Overview';
$string['tagline'] = 'Finds and closes the ways Moodle servers are being hacked';
$string['task_scan'] = 'Site Shield security scan';
$string['task_watch'] = 'Site Shield live watch';
$string['threat_adminrce'] = 'Admin to server takeover';
$string['threat_adminrce_desc'] = 'Crafted course backups (CVE-2026-26045), the TeX filter (CVE-2026-26046), plugin uploads and program paths turn one stolen admin or teacher session into control of the server.';
$string['threat_adminrce_tag'] = 'Needs a login';
$string['threat_outdated'] = 'Old Moodle and PHP';
$string['threat_outdated_desc'] = 'Unsupported versions keep every published hole open, and bots scan for them within days.';
$string['threat_outdated_tag'] = 'Mass scanning';
$string['threat_php2shell'] = 'PHP2Shell';
$string['threat_php2shell_desc'] = 'Remote code execution in PHP itself (CVE-2026-109618 / 109619). No password, no Moodle bug needed. Actively exploited since October 2026.';
$string['threat_php2shell_tag'] = 'No login needed';
$string['threat_webshell'] = 'Webshell plugins and backdoors';
$string['threat_webshell_desc'] = 'Fake plugins such as local/moodle_webshell, rogue themes, and scripts hidden in moodledata, kept alive by cron jobs and gambling spam pages.';
$string['threat_webshell_tag'] = 'Seen on Moodle sites';
$string['threats_title'] = 'What attackers are doing right now';
$string['top_title'] = 'Fix these first';
$string['verdict_caution'] = 'Needs hardening';
$string['verdict_caution_desc'] = 'No sign of compromise. Close the remaining gaps when you can.';
$string['verdict_danger'] = 'Action needed now';
$string['verdict_danger_desc'] = 'Signs of compromise or an open door attackers are using. Start with the critical items.';
$string['verdict_incomplete'] = 'Scan incomplete';
$string['verdict_incomplete_desc'] = 'No serious findings in what was checked, but parts of the scan could not be completed. See the finding that lists them.';
$string['verdict_partial'] = 'This covers what Moodle itself can see. Set up the server scan for the full picture.';
$string['verdict_success'] = 'Well protected';
$string['verdict_success_desc'] = 'No serious findings. Site Shield keeps watching.';
$string['verdict_warning'] = 'Exposed';
$string['verdict_warning_desc'] = 'No sign of compromise, but there are serious gaps attackers look for.';
$string['view_all'] = 'View all findings';
$string['watch_off'] = 'Off';
$string['watch_on'] = 'On';
$string['webhook_text'] = 'Site Shield: {$a->count} new security finding(s) on {$a->site}';
