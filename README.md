# Site Shield for Moodle™ (tool_siteshield)

Site Shield finds and closes the ways Moodle servers are being broken into right now. It looks at the server, not just the login page: webshell plugins, backdoors hidden in moodledata, tampered core files, PHP itself (PHP2Shell), persistence in cron and SSH, exposed backups, risky settings and permissions.

It is free, uses no AI and sends nothing to LMS Labs. Everything is checked on your own server.

## Two parts, kept apart on purpose

1. **The Moodle plugin** (this folder) adds a dashboard under *Site administration > Security > Site Shield*. It runs a daily in-site scan and a 15-minute watch for new PHP files, administrators, plugins and cron jobs, and alerts site administrators.
2. **The server engine** (`lib/engine/site-shield.php`) is one PHP file that root runs from the command line, outside Moodle. It never loads Moodle's code, so a hacked site cannot hide from it. It signs every report it publishes, and Moodle refuses reports that are forged, replayed or signed with another key. Moodle can never send the engine an instruction.

## Requirements

- Moodle 4.5 to 5.3 (tested on 4.5.17, 5.2.6 and 5.3.2), PostgreSQL or MySQL/MariaDB.
- PHP sodium (standard in PHP 7.2 and later) to sign and check server reports.
- For the server engine: root access on the server. Everything else works without it.

## Install

1. Install the plugin like any other (we recommend from the command line, and turning off web-based plugin installation afterwards: Site Shield will tell you how).
2. Open *Site administration > Security > Site Shield* and run the first scan.
3. On the *Monitoring* page, follow the three commands to install the server engine as root:

```
sudo install -o root -g root -m 0700 /path/to/moodle/admin/tool/siteshield/lib/engine/site-shield.php /usr/local/sbin/site-shield
sudo php /usr/local/sbin/site-shield check --moodle=/path/to/moodle --publish
sudo php /usr/local/sbin/site-shield key
```

Then schedule it: a daily `check --publish` and a 15-minute `watch --publish` (the Monitoring page shows the exact lines, and the hardening kit includes systemd timers). Add `--email` or `--webhook` to the root schedule as well, so alerts reach you even if Moodle itself is down.

The engine refuses to run as root from any folder that another user could change.

## Security model

- Only site administrators can open Site Shield by default (`tool/siteshield:view`, `tool/siteshield:manage`).
- The summary needs a normal admin session. Findings, the hardening kit and every action need proof of identity from the last 15 minutes (configurable: 5, 10, 15 or 30): the Moodle password again or, when multi-factor authentication is on or the account uses single sign-on, a full new sign-in.
- Inside Moodle, Site Shield never runs shell commands. Deep server checks run only in the root engine.
- The watch baseline can only be recorded from the command line (`admin/tool/siteshield/cli/baseline.php`), and never while critical findings are open. Core and add-on code is always checked against the official Moodle releases and plugin downloads, so a file is never trusted just because it was there when Site Shield was installed.
- Secrets (passwords, tokens, keys) are removed from reports. Webhooks receive only the severity and title of new serious findings.
- A missing, late, unsigned, tampered or replayed server report is itself raised as a finding: the dashboard never shows green just because nothing was reported.

What it cannot do: an attacker who already has root, or full control of the web server account and database, can interfere with anything running on the same server. Use the engine's own e-mail or webhook alerts as an independent channel.

## Privacy

Site Shield stores scan results (which can name site administrator accounts) in its own table and keeps the newest 60 of each kind. If you set a webhook, the severity and title of new serious findings are posted to it. Nothing is sent to LMS Labs.

## Support

- Issues: https://github.com/lmshostingservices/moodle-tool_siteshield/issues
- Security reports: see SECURITY.md
- More from LMS Labs: https://lms-labs.com/

Moodle™ is a registered trademark of Moodle Pty Ltd. Site Shield is not affiliated with or endorsed by Moodle Pty Ltd.

## Licence

GNU GPL v3 or later. Copyright 2026 LMS Hosting Services.
