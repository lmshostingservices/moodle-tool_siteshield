# Changelog

## [1.2.0] - 2026-12-26

Translations and online checks, from the Moodle Marketplace review. Nothing to do after upgrading: the next nightly scan (or "Scan now") uses the new texts.

- Every scan finding on the dashboard, with its explanation, fix, evidence and notes, now comes from Moodle's language strings, so it can be translated and changed like any other text in Moodle. Alerts to administrators use the same strings. The command line output of the root engine stays English.
- Online checks inside Moodle (the latest Moodle release, clean copies of Moodle and plugins) now use Moodle's own connection settings, so the site's proxy and its blocked hosts and ports apply.
- Inside Moodle, downloads for those checks are only ever kept in moodledata or a Moodle temporary folder, never in the server's shared temporary folder.
- If you run the root engine, installing the copy from this release lets its findings be shown in your language too (its SHA-256 has changed). The 1.1.x engine keeps working, in English. There is no need to enroll again.
- Unit tests: the plugin's own tests no longer link to the system temporary folder. Moodle's test clean-up follows links, so running the tests could empty that folder. Live sites were never affected.

## [1.1.2] - 2026-12-16

Moodle Marketplace terms for free plugins. Nothing to do after upgrading, and the root engine is unchanged (no need to reinstall or enroll again).

- The "More from LMS Labs" panel is now off by default. Sites that already show it keep their choice; turn it on or off under Site Shield settings (Show "More from LMS Labs").
- The panel no longer links to LMS Labs sales pages: "See all" and the Essay Guard tile now open the Moodle Marketplace.

## [1.1.1] - 2026-12-13

Bug fix release. If you run the root engine, install it from this release (its SHA-256 has changed). There is no need to enroll again.

- Fixed false "Plugin folder name does not match its component" alerts on Moodle 5.0 and later. Since 1.0.4, Site Shield read the subplugin folders in `db/subplugins.json` ("subplugintypes") as if they were relative to the web root, not to their plugin, so standard subplugins such as `forumreport_summary` were looked for in the wrong folder. A clean Moodle 5.3 site showed about 63 high findings, a score of 0 and "Exposed", and root e-mailed them on every run. A new test checks every plugin and subplugin folder against Moodle's own list.
- In /tmp, /var/tmp and /dev/shm, folders that belong to other accounts and cannot be opened (such as systemd's private folders, or the reader account's own cache) no longer make the in-site scan "Scan incomplete". A folder of the scanning account's own that cannot be opened is still reported.
- `enroll` accepts a PostgreSQL socket folder given as the database host in config.php (for example `/var/run/postgresql`).

## [1.1.0] - 2026-12-13

Privilege separation for the root engine. After upgrading, install the root engine from this release and run `enroll` again: it creates the `site-shield` reader account.

- Root no longer opens anything in the Moodle site. For `check`, `watch` and `baseline` it starts a process that drops all of root's privileges and becomes an unprivileged reader account before it reads the code, `config.php`, moodledata, the plugin lists, the database or the Moodle downloads used for comparison. Root checks what comes back (known severities, bounded sizes, expected fields only) before it adds it to the report.
- `enroll` creates the reader account (`site-shield`, or `--reader=NAME`), with no shell and no home folder, and adds it to the web server's group so it can read the site. It is never root or the web server account. `--reader=none` keeps the old behaviour, and every report then says root read the site itself.
- Root keeps only what needs root: PHP and server checks, cron, SSH, sudo and web server configuration, logs, the baseline, signing, publishing and alerts.
- New `--max-time`: a site scan that runs too long is stopped and reported as a high finding, so a flood of files cannot keep the scan from finishing quietly (3 hours for `check`, 30 minutes for `watch` by default).
- Files in the web server account's home folder are recorded without following links.

## [1.0.4] - 2026-12-13

Security release: fixes from an independent review of 1.0.3. After upgrading, install the root engine from this release and run `enroll` again (it now needs `--dataroot` and `--webuser`, and records the database), then trust the key again only if its fingerprint changed (it should not).

- Root no longer follows plugin folders from Moodle's own lists (`lib/components.json`, `db/subplugins.json`) that are links or lead outside the site. They, and plugin folders that are links, are reported as high findings.
- The hardening kit is no longer offered as a download from Moodle. Root builds it on the server with `site-shield harden`, in a new folder only root can open. The Hardening page still shows the snippets to read.
- Root's own alerts only count as sent when the mail system or webhook (HTTP 2xx) accepts them. Failed alerts are tried again on the next run and shown as a finding. Account names are removed from root's webhook, as they already were from Moodle's.
- New `--ping=https://...` (saved by `enroll`): root pings an outside monitor after every check and watch, so you find out if the root engine stops running. Moodle also reports a watch that has never checked in.
- Files too large or unreadable to scan, folders that cannot be opened and failed database queries are listed in a "Parts of the scan could not be completed" finding. The verdict then says "Scan incomplete", never "Well protected". The end of a very large file is still scanned.
- Root refuses to check, watch, baseline or harden a Moodle site it has not enrolled (use `--server-only` for a server check without Moodle). `enroll` needs `--dataroot` and `--webuser`, and shows `config.php`'s values only as a suggestion.
- `enroll` records the database endpoint, and root connects only to it. If `config.php` later names a different database, that is a high finding.
- Published reports can be read only by root and the web server's group (folder 0750, files 0640), not by every account on a shared server.

## [1.0.3] - 2026-12-12

Security release: fixes every issue from an independent review of 1.0.2 (1 critical, 7 high, 8 medium, 9 low). 1.0.2 was never served to clients. Upgrade, then reinstall the root engine from the GitHub release and run `enroll` once (the Monitoring page shows the commands), and confirm the server key on the Monitoring page.

- Root no longer trusts `config.php`. A new `enroll` command records the site's paths and alert address in a root-only file, and every root action uses those. The hardening scripts check their paths before they change anything, and refuse system folders.
- Server reports are signed for one site and one kind (daily check or heartbeat), so a heartbeat can no longer stand in for the daily report, and one site's report is refused by another. An administrator must confirm the server key before Moodle accepts any report.
- Root publishes to `/var/lib/site-shield/reports/`, which the web server can read but not change, and never writes into moodledata. Only this site's findings are published.
- `config.php` code the engine cannot read with certainty (dynamic values, extra includes, `eval`) is reported instead of trusted.
- Root follows no symbolic links when it scans, and runs no PHP binary that is not owned by root.
- Changing Site Shield's settings now needs the same fresh sign-in as its findings, and every change is messaged to all administrators. Webhooks must use https and the URL is stored as a secret.
- The watch baseline is checked: a missing or changed baseline raises a high finding instead of being recorded again.
- The root engine sends its own de-duplicated e-mail and webhook alerts, repeated daily while a problem is open.
- Core and add-on comparisons now work inside Moodle without a shell (ZIP download, size limits, moodle.org MD5 check), and the standard plugin list comes from the clean copy.
- A file that cannot be scanned is reported, not treated as clean. Wrong step-up passwords are logged and count toward account lockout.
- Privacy: scans that name an account are linked to it, so they can be exported and erased.
- The engine now passes Moodle's coding standards and is checked by CI like the rest of the plugin. CI actions are pinned to commit SHAs.

## [1.0.2] - 2026-12-12

Fixes for false alarms found while filming the tutorial. There is nothing to do after upgrading. If you run the root engine, install the new copy from the Monitoring page.

- Live watch: after a cache purge, the cache files Moodle rebuilds itself no longer show as new or changed high findings. Their contents are still scanned, and webshell code in one of them is critical.
- Baseline: no more "Is a directory" notice.
- Code check: Moodle's composer `vendor/` folder is not in the GitHub release used for comparison, so it is now checked with signatures instead of being listed as added files. Its bundled `php.ini` is no longer flagged.
- Symbolic links are no longer counted as world-writable files.
- With online checks turned off, the engine now refuses every download, as a second safeguard.

## [1.0.1] - 2026-12-12

Packaging fixes from the LMS Labs release checks. Nothing changes for site administrators, and there is nothing to do after upgrading.

- The root engine file carries the standard GPL header and `@package`, `@copyright` and `@license` tags.
- The privacy provider states the request methods: scan results are not linked to users, so there is nothing to export or delete per user.
- The step-up password field documents why it is read unmodified.

## [1.0.0] - 2026-12-12

First release.

- In-site scan, 15-minute watch and alerts for site administrators, with a dashboard under Site administration > Security.
- Standalone root engine: PHP2Shell and PHP runtime checks, webshell and backdoor detection, core and add-on integrity against the official releases, persistence (cron, SSH, shell start-up files, systemd, PAM, ld.so.preload), exposed backups and dumps, risky roles, authentication and session settings, web service tokens, Redis and database ports, operating system support, disk space and mass file changes.
- Signed server reports and heartbeat, with a pinned key; forged, replayed or late reports raise their own findings.
- Step-up sign-in for details and actions, site administrators only by default.
- Hardening kit: PHP, PHP-FPM, nginx, Apache, ModSecurity, Moodle config, permission scripts, an outbound firewall for the web user, and systemd timers.
- No AI is used, so the EU AI Act does not apply.
