# Site Shield for Moodle™ (tool_siteshield)

Site Shield finds and closes the ways Moodle servers are being broken into right now. It looks at the server, not just the login page: webshell plugins, backdoors hidden in moodledata, tampered core files, PHP itself (PHP2Shell), persistence in cron and SSH, exposed backups, risky settings and permissions.

It is free, uses no AI and sends nothing to LMS Labs. Everything is checked on your own server.

## Two parts, kept apart on purpose

1. **The Moodle plugin** (this folder) adds a dashboard under *Site administration > Security > Site Shield*. It runs a daily in-site scan and a 15-minute watch for new PHP files, administrators, plugins and cron jobs, and alerts site administrators.
2. **The server engine** (`lib/engine/site-shield.php`) is one PHP file that root runs from the command line, outside Moodle. It never loads Moodle's code, so a hacked site cannot hide from it. It signs every report it publishes, and Moodle refuses reports that are forged, replayed, made for another site or signed with a key an administrator has not confirmed. Moodle can never send the engine an instruction.

## Requirements

- Moodle 4.5 to 5.3 (tested on 4.5.17, 5.2.6 and 5.3.2), PostgreSQL or MySQL/MariaDB.
- PHP sodium (standard in PHP 7.2 and later) to sign and check server reports.
- For the server engine: root access on the server. Everything else works without it.

## Install

1. Install the plugin like any other (we recommend from the command line, and turning off web-based plugin installation afterwards: Site Shield will tell you how).
2. Open *Site administration > Security > Site Shield* and run the first scan.
3. On the *Monitoring* page, follow the commands to install the server engine as root. They download the engine from this release on GitHub, not from the plugin folder (the web server may be able to change that copy):

```
curl -fsSLo /tmp/site-shield.php https://raw.githubusercontent.com/lmshostingservices/moodle-tool_siteshield/v1.1.0/lib/engine/site-shield.php
sha256sum /tmp/site-shield.php   # must match the SHA-256 on the GitHub release page
sudo install -o root -g root -m 0700 /tmp/site-shield.php /usr/local/sbin/site-shield
sudo php /usr/local/sbin/site-shield enroll --moodle=/path/to/moodle --dataroot=/path/to/moodledata --webuser=www-data --email=you@example.com
sudo php /usr/local/sbin/site-shield check --moodle=/path/to/moodle --publish
sudo php /usr/local/sbin/site-shield key
```

4. Back on the *Monitoring* page, compare the key fingerprint with the one `key` printed and choose **Trust this key**. Moodle accepts no server report until an administrator has done this.

`enroll` records the site's code and moodledata folders, the web server account, the database endpoint and the alert address in a root-only file (`/etc/site-shield/sites.d/`). You give the moodledata folder and web server account yourself: Site Shield shows what `config.php` says, but does not take it on trust, because the web server may be able to change `config.php`. Root refuses to scan, watch or harden a Moodle site it has not enrolled.

After enrolment, root writes, publishes and builds the hardening kit only with the enrolled paths, and connects only to the enrolled database. If `config.php` later points moodledata or the database somewhere else, the engine raises a finding.

**Root never reads the site itself.** `enroll` also creates an unprivileged reader account (`site-shield` by default, or `--reader=NAME`) and adds it to the web server's group. For `check`, `watch` and `baseline`, root starts a separate process that drops all of root's privileges and becomes that account before it opens anything in the site: the Moodle code, `config.php`, moodledata, the plugin lists, the database and the Moodle downloads used for comparison. Root only checks what the reader sends back, and keeps for itself the server checks that need root (PHP, cron, SSH, sudo, logs, the web server's configuration), the baseline, signing and alerts. The reader is not the web server account, so code planted in the site cannot tamper with it either. If the reader cannot read part of the site, the scan says "Scan incomplete" and lists what it missed; the `lock-permissions` script in the hardening kit makes the code, `config.php` and moodledata readable by the web server's group. Use `--reader=none` only if you cannot add an account: root then reads the site itself, and every report says so.

Then schedule it: a daily `check --publish` and a 15-minute `watch --publish` (the Monitoring page shows the exact lines, and the hardening kit includes systemd timers). Root sends its own e-mail or webhook alerts to the address saved by `enroll`. An alert only counts as sent when the mail system or webhook accepts it; if not, it is tried again on the next run and the failure shows in the report. To find out if the root engine stops running altogether, give `enroll` a `--ping=https://...` address from an outside monitor (a "dead man's switch" such as Healthchecks or Uptime Kuma): root pings it after every run, and the monitor alerts you when the pings stop.

Reports are published to `/var/lib/site-shield/reports/<site>/`, which only root can write and only root and the web server's group can read. The engine refuses to run as root from any folder that another user could change.

The hardening kit is built by root on the server (`sudo php /usr/local/sbin/site-shield harden --moodle=/path/to/moodle`), in a new folder only root can open. Moodle shows the snippets to read, but does not offer the kit as a download: if the web server had been taken over, a downloaded script could have been changed too.

## Security model

- Only site administrators can open Site Shield by default (`tool/siteshield:view`, `tool/siteshield:manage`).
- The summary needs a normal admin session. Findings, the hardening steps, every action and every change to Site Shield's own settings need proof of identity from the last 15 minutes (configurable: 5, 10, 15 or 30): the Moodle password again or, when multi-factor authentication is on or the account uses single sign-on, a full new sign-in. Wrong passwords are logged and count toward Moodle's account lockout. Every settings change is messaged to all site administrators.
- To lock the settings completely, set them in `config.php` with `$CFG->forced_plugin_settings['tool_siteshield']`.
- Inside Moodle, Site Shield never runs shell commands. Deep server checks run only in the root engine.
- The first daily scan records the watch baseline once, if none exists. After that it can only be recorded again from the command line (`admin/tool/siteshield/cli/baseline.php`), never while critical findings are open. If the baseline file goes missing or is changed outside Site Shield, the watch raises a high finding and alerts administrators instead of quietly starting again.
- Core code is compared with the official Moodle release downloaded from GitHub, and add-ons with their official ZIP from moodle.org (checked against its published MD5). The list of standard plugins comes from that clean copy, not from the site. When online checks are off or the download fails, the report says so and those files are checked with signatures only, which a determined attacker can get past.
- Anything Site Shield cannot check completely (a file too large or unreadable, a folder it cannot open, a pattern that hits PHP's limits, a failed database query) is listed in a "Parts of the scan could not be completed" finding, and the verdict says "Scan incomplete" instead of "Well protected".
- Secrets (passwords, tokens, keys) are removed from reports. Webhooks must use https and receive only the severity and title of new serious findings, with account names taken out.
- A missing, late, unsigned, tampered or replayed server report is itself raised as a finding: the dashboard never shows green just because nothing was reported. Reports dated up to five minutes ahead are accepted, to allow for clock differences. A watch that has never checked in is reported too.

What it cannot do: an attacker who already has root, or full control of the web server account and database, can interfere with anything running on the same server. Use the engine's own e-mail or webhook alerts as an independent channel.

## Privacy

Site Shield stores scan results in its own table and keeps the newest 60 of each kind. Results can name site administrator accounts and their last IP address; which accounts each scan names is recorded, so those scans can be exported or erased through Moodle's privacy tools. Server reports carry only this site's findings and host facts in summary, never other sites' data. If you set a webhook, the severity and title of new serious findings are posted to it, without account names. Nothing is sent to LMS Labs.

## Support

- Issues: https://github.com/lmshostingservices/moodle-tool_siteshield/issues
- Security reports: see SECURITY.md
- More from LMS Labs: https://lms-labs.com/

Moodle™ is a registered trademark of Moodle Pty Ltd. Site Shield is not affiliated with or endorsed by Moodle Pty Ltd.

## Licence

GNU GPL v3 or later. Copyright 2026 LMS Hosting Services.
