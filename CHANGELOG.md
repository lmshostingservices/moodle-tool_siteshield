# Changelog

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
