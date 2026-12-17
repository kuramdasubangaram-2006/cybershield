# CyberShield

CyberShield KB is a Flask security workspace for reviewing files, URLs, security logs, vulnerability scanner exports, and selected endpoint events. The hosted site is [cybershield-kb.onrender.com](https://cybershield-kb.onrender.com).

## Features

- Admin and User accounts. Admins can review all accounts and scans; users can view only their own scans.
- Users can hide scans from their own account history while Admins retain visibility until the 24-hour expiry or Admin deletion. Admins can separately clear all User scans or all Admin scans.
- Users can change their password; Admins can set a temporary password for User accounts.
- URL structure checks plus a bounded, read-only request for public page metadata. The scanner does not run page scripts, submit forms, crawl links, or download linked files.
- File metadata and signature checks performed in memory.
- Log Analysis parses supported event formats, extracts available fields, maps configured signals to candidate MITRE ATT&CK techniques, and imports Nessus XML findings with their source CVE/CVSS data. ATT&CK mappings are candidates and are not proof of an attack.
- Windows, Linux, and macOS endpoint agents report selected event metadata to the Agent dashboard. Windows uses selected Event Log IDs; Linux uses systemd journal and auditd when available; macOS uses Unified Logging and OpenBSM where permitted. Agent feeds are not full endpoint vulnerability scans.
- The Web Filtering page sends exact-hostname policies to enrolled devices. Windows agent v1.8.2 has branded block and warning pages using loopback listeners on ports 80/443 and a per-user trusted CyberShield certificate; warning policies provide a temporary 10-minute continue option. Linux agent v1.7.2 serves branded block and warning pages on loopback HTTP/HTTPS listeners for configured exact hostnames. After explicit TRUST approval, it installs its local root certificate into system trust and Firefox policy; warning continuation temporarily removes that hostname from the hosts file and policy enforcement resumes after ten minutes. A policy revision change (such as Warning to Block) invalidates the temporary continuation immediately. macOS blocks through the hosts file without a branded page and does not support warning pages. This is not category/content inspection, wildcard/path filtering, or guaranteed control of browsers using encrypted DNS.
- Agent dashboard charts, event tables, platform filters, search, event-source health, alerts, and PDF reports use the data the agents actually report.
- Scan history, alerts, and downloadable reports.
- Saved scans open a detailed view with local indicators, checked facts, and suggested next steps.
- Scan detail pages can be downloaded as a single-scan PDF report.
- Scan submissions are limited to five per account per UTC minute window.
- Administrators can review a private activity log for successful sign-ins, account changes, scan-history clearing, and report exports.
- Users and Admins can reset a forgotten password using a one-time email code; the code expires after 10 minutes and allows at most five attempts.
- Risk labels are Normal, Low, High, and Critical. Critical is reserved for strong confirmed evidence and is not currently assigned by local-only checks.

These tools provide basic local indicators. They do not perform live threat-intelligence lookups, antivirus scans, or a complete security analysis. `Normal` means only that these limited checks found no warning; it does not confirm that an item is safe. A reproducible EMBER 2018 byte-histogram research baseline is included under `scripts/`, but it is not enabled in file verdicts because its held-out evaluation did not meet the activation gate. Static heuristic matches are review indicators, not malware confirmations.

## Technology

- Python and Flask
- PostgreSQL on Supabase for hosted data; SQLite can be used for local development
- HTML templates, CSS, and JavaScript
- Render Blueprint for deployment

## Run locally on Windows

From the project folder, use PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
.\.venv\Scripts\python.exe app.py
```

Open `http://127.0.0.1:5000/`. If the selected database has no administrator account, follow the setup page to create one. Admins can create User accounts from **Users**.

By default, local development uses SQLite in `instance/cybershield.sqlite3`. To use Supabase locally, set `DATABASE_URL` in `.env` to the PostgreSQL connection string and apply `supabase_schema.sql` in the Supabase SQL Editor first. Keep `.env` private; it is excluded by `.gitignore`.

Forgot-password email delivery uses the Brevo transactional email API over HTTPS. Set `BREVO_API_KEY` and `BREVO_SENDER_EMAIL` in the local `.env` or Render's private environment settings. Use a verified Brevo sender and keep the API key private; never commit it. Render's free web services block outbound SMTP ports, so SMTP credentials cannot be used from the free service. Existing hosted databases also need `supabase_password_reset.sql` run once before deploying the password-recovery update.

Google sign-in uses OpenID Connect through Authlib. Create a Google OAuth client with the **Web application** type, add `https://cybershield-kb.onrender.com` as an authorized JavaScript origin and `https://cybershield-kb.onrender.com/auth/google/callback` as an authorized redirect URI, then add `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` to the Render service's private environment settings. Keep the secret private. The Google button stays disabled until both values are configured; a verified Google email signs into its matching account or creates a standard User account on first use.

The URL Scanner and File Analyzer can show VirusTotal vendor results when `VIRUSTOTAL_API_KEY` is configured in Render's private environment settings. Existing reports are looked up using the URL or SHA-256. A new URL or file is sent only when the user checks the explicit submit option; VirusTotal may retain and share submitted indicators/files, so the UI warns against private data. If no report exists, vendor counts are unavailable and no safe verdict is inferred. VirusTotal's public API is limited to non-commercial/academic use and a low shared request quota; do not use it as a commercial service or antivirus replacement. See [VirusTotal API use cases and limits](https://docs.virustotal.com/docs/difference-public-private).

For an existing hosted CyberShield Supabase database, run `supabase_app_controls.sql` once in the SQL Editor before deploying updates. It creates the private admin activity and scan-limit tables.

For hosted 24-hour retention, run `supabase_retention.sql` in the Supabase SQL Editor. It replaces the named schedule and removes scan history and endpoint event records (including event-based alerts) older than 24 hours every five minutes. Local SQLite development performs the same cleanup when requests arrive. Admin audit activity is retained separately.

Before deploying multi-platform endpoint agents to an existing Supabase database, run `supabase_multiplatform_agents.sql` once in the Supabase SQL Editor. Existing devices default to Windows. The Agents page then provides Windows, Linux, and macOS setup options. The Linux agent runs as a systemd service; the macOS installer requires `sudo` and installs a system LaunchDaemon. Agents collect only configured event types and selected metadata. Network details appear only when the source operating-system records contain them. Authentication events generally do not include destination endpoints; a related firewall event may be correlated when the device, source address, and time window match.

For existing Web Filtering policies, run `supabase_web_filter_actions.sql` once before deploying the Allow/Warning/Block choices. Existing policies remain Block. The newest matching policy wins per hostname and device. Windows agent v1.8.0+ and Linux agent v1.7.2+ display a warning interstitial with a temporary 10-minute continue option; macOS does not support Warning policies. Windows branded pages require approval of a local CA during installation. Linux installs its approved CA into system trust and Firefox policy. The local pages serve only configured hostnames and do not forward page content. Uninstalling the agents removes their system-managed certificate and policy entries. Firefox, certificate-pinned apps, DNS-over-HTTPS, and nonstandard web ports may bypass or fail to show the page. macOS uses hosts-file blocking only.

## Hosted deployment

The live app is deployed from the `master` branch of the public GitHub repository through the root `render.yaml` Blueprint. Render stores `DATABASE_URL` as a secret environment variable; the app uses Supabase PostgreSQL for durable account and scan data.

To deploy updates, push changes to `master`. Render syncs the Blueprint and redeploys the web service.

## Data and privacy

- Passwords are stored as hashes, not plain text.
- Password changes and administrator resets invalidate existing login sessions for that account.
- The administrator activity log records administrator actions but never stores passwords or password values.
- Scan limits are counted per signed-in account; temporary rate-limit counters older than one day are removed during scan requests.
- User scan history is scoped to the signed-in account. Admin pages are protected on the Flask server.
- Responses include browser security headers, and signed-in pages are marked not to be cached.
- Uploaded files are checked in memory and are not saved or executed. Their name, hash, type, size, and findings are stored in account history. Pasted log text is not stored; only summarized counts and findings are saved.
- URL scans contact the submitted public site and may be recorded by that site. Only selected response metadata is stored; the fetched page body is not retained.
- `.env`, virtual environments, temporary EMBER training data, and `instance/` are excluded from Git.

## Configuration

See `.env.example` for local environment variable names. Production secrets belong in the Render service's environment settings, never in source files or commits.
