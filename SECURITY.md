# Security policy

Site Shield is a security tool, so we treat reports about it seriously.

## Reporting a vulnerability

Please report it privately through GitHub: open the **Security** tab of this repository and choose **Report a vulnerability**. Do not open a public issue.

Include the version, what you found, and how to reproduce it. We aim to reply within 3 working days and to release a fix for confirmed issues within 30 days, sooner for anything that could expose a server. We will credit you in the release notes unless you would rather not be named.

## Supported versions

Only the latest release receives security fixes.

## Verifying a download

Each GitHub release lists the SHA-256 of its plugin ZIP and of the root engine (`lib/engine/site-shield.php`). Install the engine as root only from the release on GitHub, and check its SHA-256 against the release page before running it: the copy inside your Moodle folder may have been changed by anyone who controls the web server. The Monitoring page warns when the plugin's own copy differs from the released engine.
