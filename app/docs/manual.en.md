# SAMAUDIT – Manual

SAMAUDIT assesses the security of your Active Directory (Windows AD or Samba AD). It reads the domain with the rights of a **normal** user account, applies 120 checks and presents the result as a risk score, a detailed report with remediation advice, and a PDF.

The manual has two parts: **Part A** for auditors who use SAMAUDIT in the browser, **Part B** for running it on the server.

## Part A – Using SAMAUDIT

### Signing in

1. Open SAMAUDIT in the browser, e.g. `https://samaudit.firma.local:9400`.
2. The sign-in box shows which **domain** you are signing in to.
3. Sign in with your **normal** domain account – as `user`, `DOMAIN\user` or `user@domain`.

Only members of the auditor group (default `SAMAUDIT-Users`) may sign in.

> **Admin accounts are always rejected** – even if they are in the auditor group. This is deliberate: the password of a highly privileged account is never typed into a web interface. Use your normal work account.

Your password is not stored. It is kept encrypted in memory only while you are signed in, so a scan can run with your rights. After 30 minutes of inactivity (configurable), or after 12 hours at the latest, you are signed out. To sign out, use the arrow button next to your name at the bottom left.

### Overview

The start page shows the **latest scan**: overall score, the four areas, the most important findings and – from the second scan on – the trend. **Start scan** begins a new assessment.

### Running a scan

1. **Overview** → **Start scan**.
2. Progress is shown (a few seconds to a few minutes, depending on the size of the domain).
3. The report then opens automatically.

Before every scan SAMAUDIT checks again that you still belong to the auditor group. Only one scan runs at a time; if someone else starts one, you see its progress.

### Reading the report

**Risk score (0–100):** 0 means no findings, 100 a very high risk. Each of the four areas has its own score (at most 100); the overall score is the **highest** area score – so a single serious weakness determines the overall picture.

| Score | Rating |
|---|---|
| 0–14 | Very good |
| 15–34 | Good |
| 35–59 | Action needed |
| 60–100 | Critical |

**The four areas:**

| Area | What it covers |
|---|---|
| Stale objects | inactive accounts and computers, old operating systems, passwords that never expire, old functional levels |
| Privileged accounts | admin groups, delegation, dangerous permissions, DCSync, AD Certificate Services (ESC1–ESC15) |
| Trusts | trusts to other domains, SID filtering, outdated trusts |
| Anomalies | policies, GPOs, password policy, auditing, scripts containing passwords, DNS, backup |

**A finding**, when expanded, shows what the problem is, how to fix it (often with a PowerShell example and a **Copy** button), the affected objects (with a filter box for long lists) and references. The colour on the left stands for the **severity** (Critical, High, Medium, Low, Info), `+points` for the contribution to the area score.

**new** marks findings that did not occur in the previous scan. **Resolved since previous scan** lists items that have been fixed.

**Not checkable** does not mean "passed": the information was not available – usually because a normal account may not read it, SYSVOL was not reachable via SMB, or the check does not apply to this domain type (Windows/Samba). The reason is shown next to it.

### PDF export

In the report, top right: **Download PDF**. The PDF contains a cover page, summary, domain overview, all findings with remediation and the appendix. It is generated in the currently selected language.

> Reports and PDFs describe the weaknesses of your domain. Treat them as confidential and store them only in protected places.

### Reports

**Reports** lists all scans with date, scores and number of findings. Individual reports can be **deleted** (not while a scan is running). Reports are also deleted automatically after the configured retention period (default 365 days).

### Check catalogue

All 120 checks with ID, area, severity and description. IDs start with `STL-` (stale objects), `PRV-` (privileged accounts), `TRS-` (trusts) and `ANM-` (anomalies).

### Connection

- **Troubleshooting – Test connection:** checks every DC from `DC_HOSTS`: name resolution, ports 636/389/88/445, the certificate (does it match the pinned one? does it expire?) and the clock (Kerberos accepts at most 5 minutes difference). Every problem comes with what to do. No password is sent and nothing is changed. Next to it: the diagnostics package and this help.
- **Domain and DCs:** domain name, detected type (Windows AD / Samba AD), domain controllers used, LDAPS mode.
- **HTTPS certificate of the web interface:** shows the active certificate (source, issuer, expiry date, fingerprint) and warnings (expired, expiring soon, server name missing from the certificate).
  - **Upload your own certificate:** select a PFX file (e.g. exported from a Windows CA) with its password **or** certificate + private key → **Upload and activate**. It becomes active immediately, without a restart; reload the page afterwards. Before installing, SAMAUDIT checks that certificate and key match, that it is valid and that the key is strong enough (RSA at least 2048 bits).
  - **Remove uploaded certificate** restores the previous one.
- **Trusted DC certificates:** SAMAUDIT remembers each DC's certificate and DNS name on first contact and later rejects a foreign certificate (protection against man-in-the-middle) – including one the same enterprise CA issued for another computer or user. A further address of the same name (second DC) is only adopted with a certificate of that CA for a known DC (known from the last scan, from `DC_HOSTS` or the domain name itself) and is noted in the activity log. With self-signed DC certificates (Samba) a further DC waits for **approval**: it is listed here under "Waiting for approval" with its fingerprint – compare it and click **Approve** (or `docker exec samaudit python -m app.pins approve "<entry>"`). `PIN_NEW_DC=auto` trusts on first contact as before. The top of the section also shows how SAMAUDIT is connected to the DC (LDAPS, StartTLS, Kerberos or NTLM) and – if Kerberos was not used – why. Normal renewals stay valid. After an **intended** certificate or CA change (or a new DC), reset it – for security reasons on the server: `docker exec samaudit python -m app.pins reset <DC>`. With `PIN_RESET_WEB=true` in `.env` the **Reset** button here works as well.

- **DC without a certificate:** if a Windows DC offers no LDAPS (no enterprise CA), SAMAUDIT tries StartTLS and then **Kerberos on port 389** – encrypted ("sign and seal"). If the DC has proven itself with a certificate before, SAMAUDIT does not use port 389 for security reasons (message "DC no longer offers LDAPS"; removed on purpose: `pins reset`). For this the DC must be listed by its DNS name in `DC_HOSTS` (not an IP), port 88 must be open and the clock must be right (at most 5 minutes apart). If Kerberos does not work, the sign-in page and this page name the reason. Last resort: `LDAP_NTLM=true` – encrypted too, but without authenticating the DC. A certificate for the DC remains the simplest (instructions in the README, section "DC without a certificate").

### Activity log

All sign-ins (including rejected ones), scans, PDF exports, deletions, certificate changes and blocked network connections with time, user and IP address. Entries are deleted automatically after the configured retention period (default 90 days).

**Diagnostics package:** the button at the top right shows an anonymous troubleshooting package and downloads it as a JSON file. It contains the program state, settings (without names, only values such as ports and periods), reachability of the DCs, certificate state, the last five scans (per check only result, severity, points and count) and the latest warnings and errors. Names, addresses and IDs are replaced by placeholders (`domain-1`, `dc-1`, `ip-1`, `user-1` …), consistently within the package. Passwords, certificates and the contents of findings are never included. Before producing it, SAMAUDIT checks the package again for all known real names; if one is left, no package is produced. Still, look through it before passing it on. The download is recorded in the activity log.

### What's new

Bottom left, **What's new** lists what changed with each version: new **features**, **security** improvements, **fixes** and **notices** about new Active Directory risks (e.g. deprecations by Microsoft). If there is something you have not seen yet, a small dot appears next to it (orange for security topics) and the overview shows a slim line once. **×** or visiting the page clears both. The news ships with the update – SAMAUDIT loads nothing from the internet for it. Only a cookie in your browser remembers which version you last saw.

**Newer version?** If the running version is older than 60 days, the overview shows "Check for updates" with a link to the releases on GitHub. If your operator has switched on the online check, it shows "Version x.y.z available" instead as soon as there is a newer one. **×** dismisses the hint (the age hint for 30 days, the new-version hint until the next one). Updating is up to the operator – SAMAUDIT never updates itself.

### Language, appearance, privacy

Bottom left: **DE / EN** switches the language, **System / Light / Dark** the appearance (default: as the operating system is set; the browser remembers the choice). **Privacy** shows which data SAMAUDIT processes, how long it is kept and who is responsible – this page is available without signing in.

### Sign-in messages

| Message | Meaning / remedy |
|---|---|
| Wrong username or password | Check your input. After several failed attempts sign-in is blocked briefly (default 5 attempts / 15 minutes). |
| Access denied: not a member of the auditor group | Have the account added to `SAMAUDIT-Users`, then sign in again. |
| Admin accounts may not sign in | Use a normal account (see above). |
| The auditor group does not exist | Create the group in the domain (operations, Part B). |
| The account is locked / disabled / must change its password | Resolve in the domain (e.g. change the password on a PC). |
| No domain controller reachable | Check network and `DC_HOSTS` (Part B). |
| The domain controller's certificate has changed | Possible attack **or** intended certificate change / new DC. If intended: on the server `docker exec samaudit python -m app.pins reset <DC>`. |
| No encrypted connection possible (LDAPS/StartTLS) | The DC has no certificate: Kerberos needs the DC name in `DC_HOSTS`, port 88 and the right clock (the **Connection** page names the reason) – or give the DC a certificate (README "DC without a certificate"). |
| The DC used to have a verified certificate but no longer offers LDAPS/StartTLS | Possible attack **or** the DC's certificate is gone/expired. Check the certificate on the DC; if it was removed on purpose: `docker exec samaudit python -m app.pins reset <DC>`. |
| New DC waits for approval | Compare the fingerprint on the **Connection** page and approve. |
| Session expired | Sign in again. |

## Part B – Operations

### Requirements

- Server or NAS with Docker and Docker Compose (or a container manager such as Dockhand or Portainer).
- From the server to the DCs: TCP 636 (LDAPS), TCP 445 (SMB/SYSVOL), DNS.
- A group **`SAMAUDIT-Users`** in the domain containing the auditors' normal accounts:
  - Windows: `New-ADGroup SAMAUDIT-Users -GroupScope Global` and `Add-ADGroupMember SAMAUDIT-Users -Members max.muster`
  - Samba: `samba-tool group add SAMAUDIT-Users` and `samba-tool group addmembers SAMAUDIT-Users max.muster`

### Installation

The server only holds `docker-compose.yml`, `.env` and the data folder – the program lives in the image.

```bash
mkdir -p /opt/samaudit && cd /opt/samaudit
curl -fsSLO https://github.com/soleil0815/samaudit/releases/latest/download/docker-compose.yml
curl -fsSL -o .env https://github.com/soleil0815/samaudit/releases/latest/download/env.example
nano .env            # enter at least DOMAIN_FQDN (English UI: DEFAULT_LANG=en)
docker compose up -d
```

Without `curl`, copy the files out of the image: `docker run --rm --entrypoint cat ghcr.io/soleil0815/samaudit:latest /app/dist/docker-compose.yml > docker-compose.yml` (and `/app/dist/.env.example > .env`). Then open `https://<PUBLIC_HOSTNAME>:9400` in the browser. On first access the browser warns about the self-signed certificate – upload your own certificate under **Connection**.

**With Dockhand, Portainer & co.:** create a stack from the content of `docker-compose.yml`, store the settings of `.env` with the stack and replace the paths `./data` and `./certs` with a fixed folder (e.g. `/opt/samaudit/data`).

**DCs not resolvable via DNS?** Put a file `docker-compose.override.yml` next to `docker-compose.yml` – Compose reads it automatically:

```yaml
services:
  samaudit:
    dns: [10.0.10.10]
    extra_hosts: ["dc01.firma.local:10.0.10.10"]
```

**Try it without a domain:** set `DEMO_MODE=true` in `.env` and sign in with `demo` / `demo`.

### Settings (`.env`)

All settings live in the `.env` file (annotated template: `.env.example`). After a change: `docker compose up -d`. The most important ones:

| Setting | Default | Meaning |
|---|---|---|
| `DOMAIN_FQDN` | – | DNS name of the domain (required) |
| `DC_HOSTS` | `DOMAIN_FQDN` | fixed DCs, separated by `;` |
| `PIN_NEW_DC` | `approve` | further DC with a self-signed certificate only after approval (`auto` = trust at once) |
| `LDAP_KERBEROS` | `true` | Windows DC without a certificate: sign in with Kerberos on port 389 (encrypted); never for a DC that already had a certificate; also for SYSVOL |
| `LDAP_NTLM` | `false` | last resort without Kerberos: NTLM on port 389 (encrypted, DC not authenticated); also for SYSVOL – without it and without Kerberos the SYSVOL checks are "not checkable" |
| `ALLOWED_GROUPS` | `SAMAUDIT-Users` | auditor group(s); without the setting `SAMAUDIT-Benutzer` is accepted as well |
| `DENIED_GROUPS` | – | additionally blocked groups |
| `PUBLIC_HOSTNAME` | – | name used to open SAMAUDIT |
| `PORT` | `9400` | port of the web interface on the server |
| `SAMAUDIT_VERSION` | `latest` | image version, e.g. `2.0.0` |
| `LDAP_CERT_MODE` | `auto` | pin the DC certificate (`auto`), always trust (`trust`), verify against a CA (`verify`) |
| `INACTIVE_DAYS` | `180` | when an account counts as inactive |
| `SMB_CHECKS` | `true` | SYSVOL checks via SMB |
| `REPORT_RETENTION_DAYS` | `365` | delete reports automatically after … days (0 = never) |
| `AUDIT_RETENTION_DAYS` | `90` | delete the activity log automatically after … days (0 = never) |
| `PRIVACY_CONTACT` | – | contact shown on the privacy page |
| `UPDATE_HINT_DAYS` | `60` | "Check for updates" hint when this version is older (no internet; 0 = off) |
| `UPDATE_CHECK` | `false` | ask GitHub once a day for a newer version |
| `DEFAULT_LANG` | `de` | default language |

The complete list is in the README.

### Update

**How do I know there is an update?** Without a container manager the overview shows "Check for updates" after 60 days (`UPDATE_HINT_DAYS`). With `UPDATE_CHECK=true` in `.env`, SAMAUDIT asks GitHub once a day for the latest version number and reports "Version x.y.z available" – security updates (`-s<n>`) included. The server needs internet access on port 443 to `api.github.com` for this; see *Outbound connections*.

**With a container manager (recommended):** Dockhand, Watchtower, Tugtainer or similar keep the container `samaudit` up to date. Recommendation: schedule updates **at night** – a restart aborts a scan that is running.

**By hand:**

```bash
docker compose pull && docker compose up -d
```

or `sh update.sh`: remembers the running version, checks the new one and starts the previous one again on problems; brings a newer `docker-compose.yml` along if needed – as `docker-compose.yml.neu`, installed only after an explicit "y" at a terminal (never with `-y`), because it decides the container's rights on the host (the previous one is kept as `docker-compose.yml.alt` and comes back on a rollback). Also runs on a NAS. If the repository is private, run `docker login ghcr.io` once on the server (password: a GitHub token with `read:packages`).

**On every version change** SAMAUDIT itself backs up the database on first start to `data/backups/samaudit-vor-<version>-<time>.db` (the last 5 are kept) – however the update arrived.

**Pinning a version:** set `SAMAUDIT_VERSION=2.0.0` in `.env` (or a security update such as `2.0.0-s1`), then `docker compose up -d`. Back to the newest: `SAMAUDIT_VERSION=latest`.

**Going back to an older version:** an older version does not start on the database of a newer one but names the backup to restore in the log (`docker compose logs`). Order:

```bash
docker compose stop
docker compose run --rm samaudit restore    # choose a backup, e.g. "samaudit-vor-2.1.0-…" to go back from 2.1.0
nano .env                                   # SAMAUDIT_VERSION=2.0.0
docker compose up -d
```

Or in one step: `sh update.sh --restore --version=2.0.0`.

**Without internet:** get the image file (`samaudit-<version>-amd64.tar.gz`, on ARM `-arm64`) and `SHA256SUMS` from the GitHub release, copy them into the SAMAUDIT folder and run `sh update.sh --load samaudit-<version>-amd64.tar.gz`.

**Switching from version 1.x** (previously `update.sh` with ZIP or `--pull`):

1. Get the new `update.sh`: `docker pull ghcr.io/soleil0815/samaudit:latest` and `docker run --rm --entrypoint cat ghcr.io/soleil0815/samaudit:latest /app/dist/update.sh > update.sh`
2. `sh update.sh` – switches to Docker Compose once (data stay, `DOCKER_DNS`/`DOCKER_EXTRA_HOSTS` are moved into `docker-compose.override.yml`).
3. `sh update.sh --cleanup` – lists the files of earlier versions that are no longer needed and deletes them after asking. Data, backups, `.env`, Compose files and mounted folders are never touched.

### Security updates and versions

Every component of the image has a pinned version: the base image (Debian 13 "trixie", Python 3.13) with its checksum, the Debian packages and the Python packages. Early on patch day – the second Tuesday of every month – GitHub checks whether there are newer packages within this base – and also right away as soon as the daily check finds a fixable HIGH/CRITICAL vulnerability in the published image. If so, it rebuilds without cache, tests inside the image and scans with Trivy. Only if everything passes is a security update published with the version `<version>-s<n>`, e.g. `2.0.0-s1`, and as `latest`. **What's new** gets its own entry for it (e.g. "v2.0.0-s1") naming the changed packages, marked as unread like a new version; the exact versions are listed in `CHANGELOG-SECURITY.md`. If there is nothing new, nothing happens. The running version is shown bottom left and at `/healthz` (field `image`).

Anyone using `latest` (container manager or `docker compose pull && docker compose up -d`) gets the update. To stay on a version, specify it explicitly.

In addition, the published image is scanned daily, and every week it is checked how long Python 3.13 and Debian 13 still receive security updates: less than 12 months gives a notice, less than 6 months a red run. Python and Debian are never moved to a new major release automatically.

**When a run is red:** GitHub sends an email. Nothing was published; running installations stay on the last checked state. The reason is shown briefly at the top of the run:

| Reason | What to do |
|---|---|
| Trivy: *temporary exception* (warning) | A newly known finding (HIGH up to 14, CRITICAL up to 7 days after publication) does not block yet; its end date is shown. Nothing to do. |
| Trivy reports CRITICAL/HIGH | The finding is older than the temporary exception. The fix usually arrives within days – the daily check then starts the security update again by itself; or rerun via *Actions → Security update → Run workflow*. If it stays red: have the package raised specifically, or assess the finding and add it to `.trivyignore` with a reason and an expiry date. |
| *Security update: versions not determinable* / *Build failed* | Usually a source was briefly unreachable – rerun. If it stays red, have it checked. |
| *Tests in the image failed* | A new package version does not fit – have it checked. |
| Lift the base soon / now | Plan and deliberately carry out the move to the next Python or Debian release (`tools/lock-policy.env`, `tools/update-locks.sh --major`, new program version). |
| Daily scan red | Fixable HIGH/CRITICAL vulnerability in the published image (the daily scan has no temporary exception) – the daily check starts the security update by itself; if it stays red, as for Trivy. |

### Outbound connections

SAMAUDIT itself only connects to the domain controllers (LDAP, LDAPS, Global Catalog, SMB). Any other connection attempt is rejected and recorded in the **activity log** (`EGRESS_GUARD`, on by default). If you also want to isolate the container at network level, use your own firewall (Docker network `samaudit-net`, bridge `br-samaudit`).

The only exception, and only if you switch it on: the update check (`UPDATE_CHECK=true`). The guard then additionally allows exactly `api.github.com` on port 443. Only the request for the latest version is sent – no domain, no names; GitHub sees the IP address of your connection. Proxies from the environment are not used. If the check fails, the interface stays silent; time and result of the last check are in the diagnostics package from the interface (section `update`; created by command it is empty, because the state only lives in the running program).

### Data, backup and restore

Everything SAMAUDIT stores is in the `data/` folder: the database `samaudit.db` (reports, activity log, remembered DC certificates), under `backups/` the automatic backups before every version change and under `tls/` the web UI certificates.

**Restoring a backup:**

```bash
docker compose stop
docker compose run --rm samaudit restore    # list of backups, choose a number
docker compose up -d
```

The database from before the restore is kept as `samaudit-ersetzt-<time>.db`. **Full backup** (e.g. before moving): `docker compose stop`, `sudo tar czf samaudit-backup.tgz data .env`, `docker compose start`.

### Privacy

SAMAUDIT sends no data to third parties, loads nothing from the internet (the optional update check only asks for a version number) and deletes reports and the activity log automatically. **Record of processing activities (Art. 30 GDPR):** open **Privacy** at the bottom left and there **Form for the record of processing** (signed in only).

1. Fill in the outlined fields, e.g. controller, data protection officer and legal basis. SAMAUDIT enters the other text from the settings of this installation.
2. Look at lines marked "Please check": there, for example, a protection or the automatic deletion is switched off.
3. Choose **Print or save as PDF**. What you type stays in the browser window and is not saved.

`ORG_NAME` and `PRIVACY_CONTACT` are prefilled in the form. More material for the data protection officer and works council is in `DATENSCHUTZ.md` (German).

### Troubleshooting

| Problem | Solution |
|---|---|
| Container does not start, log: "START REFUSED: The database comes from SAMAUDIT …" | An older version runs on the database of a newer one – restore the backup named there (see above) or use the newer version again. |
| Note "docker-compose.yml is outdated" | Get the current file (`sh update.sh` or `/app/dist/docker-compose.yml` from the image), own additions into `docker-compose.override.yml`, `docker compose up -d`. |
| Unclear what is wrong | Page **Connection → Test connection**: shows name resolution, ports, certificate and clock per DC, each with a hint.
| No DC reachable | DNS inside the container: add `dns`/`extra_hosts` in `docker-compose.override.yml` (see Installation), then `docker compose up -d`. |
| Many checks "not checkable (SMB)" | Allow TCP 445 to the DCs or set `SMB_CHECKS=false`. |
| View logs | `docker compose logs -f` |
| Diagnostics package without the web interface | `docker compose run --rm -T samaudit diag > samaudit-diagnose.json` – with the server log: `docker compose logs --no-color --tail 500 samaudit \| docker compose run --rm -T samaudit diag --log - > samaudit-diagnose.json` |
| Check version | `curl -k https://localhost:9400/healthz` |

---

SAMAUDIT is free software under the GNU AGPL-3.0-or-later and is provided without warranty. Scores are indications and do not replace expert review. Website: [helfi.space](https://helfi.space)
