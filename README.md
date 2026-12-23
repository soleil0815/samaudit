# SAMAUDIT – Active Directory security assessment

**English** · [Deutsch](README.de.md) · [Manual](app/docs/manual.en.md) · [Changelog](CHANGELOG.md)

<a href="https://buymeacoffee.com/soleil0815"><img src="docs/images/bmc-button.svg" alt="Buy me a coffee" width="180"></a>

Self-hosted web application that reads a Windows or Samba AD domain, runs **120 security checks** and presents the result as a risk score (0–100), a detailed report with remediation advice, and a PDF export – in English or German. It runs as a single Docker container, signs in with a normal (non-admin) domain account and sends no data anywhere.

> **Status: beta – built for my own use, use at your own responsibility.** I built SAMAUDIT primarily for myself, because I wanted exactly this kind of tool for my own environment. I use it myself, so I usually notice bugs quickly and fix them promptly. It has mainly been tested with test data – results may be incomplete or wrong and do not replace expert review. If you would like to use SAMAUDIT too: you are welcome to – at your own responsibility. There is no warranty and no liability (sections 15 and 16 of the [license](LICENSE)). Bug reports and suggestions for improvement are welcome – preferably as an [issue](https://github.com/soleil0815/samaudit/issues); please report security vulnerabilities privately (see [SECURITY.md](SECURITY.md)). I cannot promise support or response times.

![Overview: risk score, rating of the four areas and the most important findings](docs/images/en-overview.webp)
*Overview after a scan – risk score, the four areas and the findings to address first*

![Expanded finding with explanation, recommended action, affected objects and references](docs/images/en-finding.webp)
*Finding in the report – what it is about, what to do, which objects are affected*

![PDF report: cover page with summary and list of findings](docs/images/en-pdf.webp)
*PDF export – cover page with summary and list of all findings*

All images show demo mode with made-up sample data (`DEMO_MODE=true`).

## Quick start

You need a Linux server (or NAS) with Docker and Docker Compose that can reach your domain controllers on TCP 636 (LDAPS) and 445 (SMB).

**1. Get two files**

```bash
mkdir -p /opt/samaudit && cd /opt/samaudit
curl -fsSLO https://github.com/soleil0815/samaudit/releases/latest/download/docker-compose.yml
curl -fsSL -o .env https://github.com/soleil0815/samaudit/releases/latest/download/env.example
```

**2. Enter your domain** – open `.env` (e.g. `nano .env`) and set the one required value:

```ini
DOMAIN_FQDN=yourdomain.local
DEFAULT_LANG=en
```

`DEFAULT_LANG=en` makes English the default language (it can also be switched in the interface). Everything else has sensible defaults and is explained in the file.

**3. Start**

```bash
docker compose up -d
```

Open `https://<server>:9400`. On first start SAMAUDIT creates a self-signed certificate, so the browser warns once ([use your own certificate](#your-own-https-certificate)).

**Before the first sign-in** create the auditor group `SAMAUDIT-Users` in AD and add the *normal* user accounts that may see the reports – admin accounts are always rejected, by design ([details](#who-may-sign-in)):

```powershell
New-ADGroup -Name "SAMAUDIT-Users" -GroupScope Global -GroupCategory Security
Add-ADGroupMember -Identity "SAMAUDIT-Users" -Members "j.doe"
```

**Just want to look?** Set `DEMO_MODE=true` in `.env`, run `docker compose up -d` and sign in with `demo` / `demo` – no domain needed. Set it back to `false` for real use.

**Updates:** `docker compose pull && docker compose up -d` – or let a container manager (Dockhand, Watchtower, Portainer …) do it. Your settings and data stay; SAMAUDIT backs up its database before every version change.

<details>
<summary><b>More: Dockhand/Portainer, DNS problems, which file belongs to whom</b></summary>

**With Dockhand, Portainer & co.:** create a stack from the content of `docker-compose.yml`, store the settings from `.env` as the stack's environment file and replace the paths `./data` and `./certs` with a fixed folder, e.g. `/opt/samaudit/data`.

**What lives where?**

| File | Belongs to | On updates |
|---|---|---|
| `.env` | you – all settings | kept |
| `docker-compose.override.yml` | you – own additions (optional) | kept |
| `data/` | you – database, backups (`data/backups/`), web UI certificates | kept |
| `certs/` | you – own HTTPS certificate (optional) | kept |
| `docker-compose.yml` | SAMAUDIT – do not edit | may be replaced by a newer one |
| `update.sh` | SAMAUDIT – optional, for updating by hand | |

After changing `.env`: `docker compose up -d`.

**Own additions** – e.g. if the container cannot resolve the DC names – go into `docker-compose.override.yml` next to `docker-compose.yml`; Compose reads it automatically:

```yaml
services:
  samaudit:
    dns: [10.0.10.10, 10.0.10.11]
    extra_hosts: ["dc01.firma.local:10.0.10.10", "dc02.firma.local:10.0.10.11"]
```

Without `curl`: the two files are also attached to every [release](https://github.com/soleil0815/samaudit/releases) (save `env.example` as `.env`), or copy them out of the image: `docker run --rm --entrypoint cat ghcr.io/soleil0815/samaudit:latest /app/dist/docker-compose.yml > docker-compose.yml` (and `/app/dist/.env.example > .env`).

</details>

## At a glance

| | |
|---|---|
| **Sign-in** | With your own **normal** domain account directly against the domain controller (LDAPS). **No service account, no admin account.** |
| **Access** | Only members of the auditor group (`ALLOWED_GROUPS`, default `SAMAUDIT-Users`). Privileged accounts are always rejected. Checked via the effective groups (`tokenGroups`, including nesting). |
| **Scan** | Started manually with the rights of the signed-in auditor. Authorisation is re-checked before every scan. |
| **Domain type** | Windows AD or Samba AD is detected automatically. |
| **Scoring** | Four areas (stale objects, privileged accounts, trusts, anomalies), 0–100 points each. Overall score = highest area score. |
| **Report** | Findings with explanation, remediation, PowerShell example, affected objects and references. Comparison with the previous scan (new / resolved). |
| **Export** | PDF with cover page, summary, domain overview, all findings and appendix. |
| **Troubleshooting** | Page **Connection → Test connection**: name resolution, ports, DC certificate and clock per DC, each with what to do (no password, changes nothing). Next to it the anonymous diagnostics package. |
| **Interface** | German and English, light and dark, on phones with a folding menu. |
| **Storage** | SQLite (WAL mode) in the `data` folder inside the SAMAUDIT folder. |

## LDAPS: automatic trust

The default is `LDAP_CERT_MODE=auto` – **no CA certificate needs to be imported**:

1. On first contact with a DC, SAMAUDIT reads its certificate chain and remembers the topmost verifiable issuer (usually your enterprise CA; for Samba, its self-generated certificate).
2. Every later connection must chain back to that pinned certificate – checked **before** the password is sent.
3. If the CA renews the DC certificate, trust is kept. If someone presents a certificate from a different CA (man-in-the-middle), the sign-in is aborted and logged.

The first contact should happen in your normal network, because at that moment the certificate is necessarily trusted without verification.

If a name points to several DCs (e.g. the domain name without `DC_HOSTS`), each DC is trusted individually; entries are then called "firma.local [10.0.0.10]".

- **With an enterprise CA (Windows):** a further DC is adopted when its certificate comes from the same CA and names a known DC – and it is recorded in the activity log.
- **With self-signed certificates (Samba):** anyone can put any name into such a certificate, so a further DC waits for **approval**: it appears under **Connection → Waiting for approval** with its fingerprint (compare it with the certificate on the DC first) or via `docker exec samaudit python -m app.pins approve "<entry>"`. Until then SAMAUDIT signs in through the DCs it already knows. For the old behaviour (trust on first contact) set `PIN_NEW_DC=auto`. If you list your DCs individually in `DC_HOSTS`, no approval is needed – each DC is pinned on first contact.

The pinned certificates are listed under **Connection**. After an intentional CA change, reset them there or via the command line:

```bash
docker exec samaudit python -m app.pins list
docker exec samaudit python -m app.pins reset                  # all
docker exec samaudit python -m app.pins reset dc01.firma.local # one DC
```

Other modes: `trust` (always trust, no check – test labs only) and `verify` (classic validation against `LDAP_CA_FILE`, e.g. `ca.pem` in the `certs` folder). Unencrypted LDAP binds are blocked.

### DC without a certificate (Windows without an enterprise CA)

A Windows DC only offers LDAPS once it has a certificate – with an enterprise CA it gets one automatically, without a CA it does not. SAMAUDIT tries **LDAPS (636)**, **StartTLS (389)** and then **port 389 with Kerberos** – encrypted with "sign and seal", like the Windows admin tools (RSAT). The method used is shown under **Connection** and in the report.

- **Kerberos** (`LDAP_KERBEROS=true`, default): the data is encrypted with AES, and it also works in domains in which NTLM is switched off. Without a keytab, however, Kerberos does not prove to SAMAUDIT that it is talking to the real DC (someone in between who answers with an own KDC could accept any password) – a certificate (LDAPS) protects better. That is why port 389 is **never** used for a DC that has already proven itself with a certificate (pinned, or `LDAP_CERT_MODE=verify`): if its LDAPS/StartTLS is missing, the sign-in is refused (message "DC no longer offers LDAPS"). If the certificate was removed on purpose: `docker exec samaudit python -m app.pins reset`. Requirements:
  - the DC is listed by its **DNS name** in `DC_HOSTS` (e.g. `dc01.firma.local`, not an IP – the ticket is issued for this name; a name from the network is deliberately not used),
  - **port 88 (TCP)** from the container to the DC is open,
  - the **clocks** of the Docker host and the DC differ by at most 5 minutes,
  - sign-in with the user name or `user@<DOMAIN_FQDN>`.

  SAMAUDIT writes the Kerberos settings itself (AES only, no DNS search for KDCs). The ticket only lives in memory and is deleted after the sign-in or after the scan. If the DC refuses a password, SAMAUDIT does not try it with NTLM as well (it would count twice towards the account lockout). If Kerberos does not work, the sign-in page and **Connection** name the reason (e.g. clock, port 88, DC listed by IP).
- **NTLM** (`LDAP_NTLM=true`, last resort only): encrypted too, but the DC is not authenticated – someone in between could capture the sign-in and try to crack it offline. Never for a DC that already had a certificate, after a certificate error, or once Kerberos has worked with that DC (blocking port 88 must not force NTLM; SAMAUDIT keeps this in its database, so it also holds after a restart or update; `python -m app.pins reset <DC>` forgets it too). If Kerberos fails once, SAMAUDIT uses NTLM directly for 10 minutes instead of waiting each time.
- **LDAPS remains the simplest:** give the DC a certificate – even without a CA. On the DC in an admin PowerShell:
  ```powershell
  New-SelfSignedCertificate -DnsName "dc1.firma.local","firma.local" -CertStoreLocation Cert:\LocalMachine\My `
    -KeyAlgorithm RSA -KeyLength 2048 -NotAfter (Get-Date).AddYears(5) `
    -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.1")
  ```
  After a restart (or a few minutes) the DC serves LDAPS with this certificate; SAMAUDIT pins it on first contact.

**SYSVOL (SMB)** is read with **Kerberos** when possible (with the ticket of the scan, without sending the password again) and SMB signing. NTLM is used only with `LDAP_NTLM=true`, then to exactly the address whose certificate LDAPS has just checked – not via a new DNS lookup – and never once Kerberos has worked with the DC. Without Kerberos and with `LDAP_NTLM=false` (default) SYSVOL is not read: the SYSVOL checks then say "not checkable" and the report names the reason (DC name, port 88, clock). The report names the method.

## Your own HTTPS certificate

No reverse proxy needed – SAMAUDIT serves HTTPS itself. The easiest way is the web interface:

1. Open **Connection** → section **HTTPS certificate of the web interface**.
2. Under **Upload your own certificate**, select the file(s):
   - a **PFX file** (e.g. exported from a Windows CA) + password, **or**
   - **certificate + private key** (PEM or DER; an encrypted key needs the password).
3. **Upload and activate** – the certificate is active immediately, without a restart. Reload the page if needed.

Before installing, SAMAUDIT checks that certificate and key match, that the certificate has not expired and that it loads as a server certificate; if not, the current one stays active and the page shows the reason. Issuer, expiry date, fingerprint and warnings (expiring soon, `PUBLIC_HOSTNAME` missing from the certificate) are shown. **Remove uploaded certificate** reverts to the previous one. Uploads and removals are recorded in the activity log.

- The certificate must contain the name used to open SAMAUDIT; set `PUBLIC_HOSTNAME` in `.env` to that name.
- It is stored in `data/tls/custom/` (chain + key without password, readable only by the program user) – like the self-signed certificate. The password is not stored. Backups of the `data` folder therefore contain the key.
- Renewal: simply upload the new certificate.

**Alternative without the web interface:** put the files into the `certs` folder inside the SAMAUDIT folder (for PFX set `TLS_PFX_PASSWORD`, for an encrypted key `TLS_KEY_PASSWORD` in `.env`) and run `docker compose restart`. An uploaded certificate takes precedence. Details: `certs/README.txt`.

## Network requirements

| From container to DC | Purpose |
|---|---|
| TCP 636 (LDAPS) – or 389 with StartTLS | Sign-in and data collection |
| TCP 389 and TCP 88 (Kerberos) | only for DCs without a certificate (Kerberos, see [DC without a certificate](#dc-without-a-certificate-windows-without-an-enterprise-ca)); 88 also for SYSVOL with Kerberos |
| TCP 445 (SMB) | SYSVOL/NETLOGON: GPOs, GPP passwords, scripts, audit and security policies. Can be disabled with `SMB_CHECKS=false` (these checks then show as "not checkable"). |
| DNS | The container must be able to resolve the DC names (otherwise `dns` / `extra_hosts` in `docker-compose.override.yml`, see [Quick start](#quick-start)). |

## Outbound connections

SAMAUDIT only connects to the domain controllers. The in-app guard (`EGRESS_GUARD=true`, default) only allows connections to the DC addresses on the LDAP/SMB/Kerberos ports (Kerberos requests to port 88 are made by the MIT library itself – only to the DCs from `DC_HOSTS`, which SAMAUDIT writes into its settings); any other attempt is rejected and recorded in the activity log as "Outbound connection blocked". Allow further targets with `EGRESS_ALLOW` if needed (IP, network or name, separated by `;`). If you want to isolate the container at network level as well, use your own firewall (Docker network `samaudit-net`, bridge `br-samaudit`). The only exception is the update check, which you have to switch on yourself (next section).

## Newer version available?

For installations without automatic updates (Dockhand, Watchtower): if the running version is older than 60 days (`UPDATE_HINT_DAYS`, `0` = off), the overview shows a slim hint with a link to the releases on GitHub. This works without internet – the release date ships with the program.

If you want SAMAUDIT to really check, set `UPDATE_CHECK=true` (default `false`). Once a day the server then asks the GitHub API for the number of the latest version and shows "Version x.y.z available" on the overview.

![Overview with the hint "Version 2.6.0 available" and a link to the releases on GitHub](docs/images/en-update.webp)

Only the request itself is sent – no domain, no names, no statistics; GitHub sees the server's IP address. The egress guard then additionally allows exactly `api.github.com` on port 443; proxies from the environment are not used. If the check fails (no internet), it stays silent; the diagnostics package shows when it last ran. SAMAUDIT never updates itself – that remains the job of Dockhand, Watchtower or `update.sh`.

## Privacy (GDPR)

SAMAUDIT sends no data to third parties, loads nothing from the internet (the optional update check only asks for a version number), sets only strictly necessary cookies and deletes reports and audit log entries automatically (`REPORT_RETENTION_DAYS`, `AUDIT_RETENTION_DAYS`). The **Privacy** page (`/privacy`, reachable without sign-in) informs auditors and employees; set the responsible contact in `PRIVACY_CONTACT`.

Responsibility for GDPR-compliant use remains with the operator. For the record of processing activities (Art. 30 GDPR) the **Privacy** page offers a form to fill in and print; SAMAUDIT enters the types of data, retention periods and protective measures from its own settings. [`DATENSCHUTZ.md`](DATENSCHUTZ.md) (German) contains a template for the record of processing activities, the technical and organisational measures and a checklist (data protection officer, works council, retention).

## Who may sign in?

SAMAUDIT is deliberately **not** used with admin accounts. Signing in to a web application with a Domain Admin account means typing the most valuable password of the domain on a system that is not a domain controller (a violation of the tier model). Normal read permissions are sufficient for the assessment.

**1. Create the auditor group** and add the normal user accounts of the people who may see the reports (e.g. the IT manager's everyday account – not their admin account).

Windows AD:
```powershell
New-ADGroup -Name "SAMAUDIT-Users" -GroupScope Global -GroupCategory Security -Description "May use SAMAUDIT"
Add-ADGroupMember -Identity "SAMAUDIT-Users" -Members "j.doe"
```

Samba AD:
```bash
samba-tool group add "SAMAUDIT-Users" --description="May use SAMAUDIT"
samba-tool group addmembers "SAMAUDIT-Users" j.doe
```

The group name can be changed with `ALLOWED_GROUPS` (e.g. `SAMAUDIT-Users`).

**2. Sign-in rules**

| Check | Result |
|---|---|
| Account is in a privileged group (including nested): Domain, Enterprise, Schema Admins, Administrators, Account/Server/Print/Backup Operators, Group Policy Creator Owners, (Enterprise) Key Admins, DnsAdmins, Domain Controllers, Read-only Domain Controllers – or is the built-in Administrator account | **rejected** |
| Account is in `ALLOWED_GROUPS` | signed in |
| otherwise | rejected |

Groups are identified by RID/SID, so detection works regardless of the domain language. `DENIED_GROUPS` blocks additional groups (e.g. your own Tier 0 groups); the built-in blocks cannot be disabled.

Further protection: lockout after 5 failed attempts per user or 15 per IP, 30-minute session timeout, CSRF protection, `HttpOnly` / `Secure` cookies (sign-in and session cookie `SameSite=Strict`, language/notices `Lax`), Content Security Policy, and an activity log of all sign-ins (including rejected ones), scans and certificate events.

**What happens to the password?** After sign-in it is kept encrypted (key held in memory only) for the duration of the session, so that a scan can run with your rights. It is never written to the database, to disk or to logs.

## Windows AD or Samba AD – automatic detection

With `DOMAIN_TYPE=auto` (default), SAMAUDIT reads the DC's rootDSE when connecting. Samba identifies itself there with `vendorName: Samba Team`; the operating system of the DC objects is checked as well. The detected type is shown under **Connection** and in the report and controls which Windows-specific checks are run. You can force it with `windows` or `samba` if needed.

`DC_HOSTS` is optional: without it the domain name is used, which resolves to all DCs in both AD and Samba. With **several Samba DCs**, each with its own self-signed certificate, set `DC_HOSTS` to the individual DC names so that automatic LDAPS trust works per DC.

## Check catalogue (120 checks)

The full catalogue with descriptions and points is available in the application under **Check catalogue**.

**Stale objects (22):** inactive users and computers, "password never expires", PASSWD_NOTREQD, reversible encryption, DES (flag and encryption types), AS-REP roasting, Kerberoasting, unsupported operating systems (including Windows 10 since 14 Oct 2025, Server 2016 from 01/2027), SID history, hidden membership via primary group, userPassword attributes, LAPS coverage, orphaned adminCount flags, machine passwords not rotated, replication conflicts (CNF), missing AD subnets, accounts still depending on Kerberos RC4, weak certificate mappings (altSecurityIdentities).

**Privileged accounts (42):** number of admins, Schema/Enterprise Admins, operator groups, Key Admins / GPO creators, broad groups (Everyone, Domain Users …) in admin groups, admins with SPN or without pre-authentication, delegation protection / Protected Users, inactive, disabled and old admin accounts, shadow credentials, DCSync rights, write permissions on the domain object, AdminSDHolder, the "Domain Controllers" OU and critical GPOs, owner of DC objects, RODC password replication, DnsAdmins, unconstrained / constrained / resource-based delegation (including delegation to krbtgt), "Pre-Windows 2000" group, Entra ID Seamless SSO, AD CS: ESC1, ESC2, ESC3, ESC4, ESC5, ESC8, ESC9, ESC13, ESC15, ESC17, Certighost (CVE-2026-54121), delegated managed service accounts (dMSA, "BadSuccessor"), read access to the KDS root key (Golden gMSA/dMSA), gMSA password retrieval by too many, password age of privileged accounts reset without a real password change ("fake password change").

**Trusts (7):** SID filtering, TGT delegation, inactive/broken trusts, downlevel trusts, missing AES, foreign principals in admin groups, missing selective authentication.

**Anomalies (49):** password policy (length, lockout, complexity, history, minimum age, reversible) and PSOs, krbtgt password age (including RODC krbtgt), guest account, MachineAccountQuota, AD Recycle Bin, functional level, DC operating systems, number/state/location of DCs, AD backup, tombstone lifetime, SYSVOL replication (FRS), dSHeuristics (anonymous access, AdminSDHolder exclusions), DNS (insecure updates, ADIDNS permissions), CA certificates (SHA-1/MD5, key length, expiry), GPP passwords and autologon, passwords in logon scripts, and based on group policies: LDAP signing and channel binding, NTLMv1/LM hashes, SMB signing (server and client), print spooler on DCs, audit policy on DCs, dangerous user rights on DCs, ZeroLogon exceptions, RefusePasswordChange, Kerberos encryption types, WDigest, AlwaysInstallElevated, WSUS over HTTP, LLMNR, PowerShell logging, LSA protection, Credential Guard, blank passwords and anonymous access via GPO, GPOs switching off NTLM signing or the NTLMv1 single sign-on block (also via Group Policy Preferences registry items); DNS host names not matching the computer account (Certifried traces); Samba release series past their end of life (hint only); manipulable UPN/SPN (invisible characters, name collisions, duplicates, uniqueness checks).

Checks that cannot be performed in an environment (e.g. Windows-specific items on Samba, or SYSVOL without SMB access) are listed under "Not checkable" and do not count towards the risk score.

## Limitations

- The scan runs with normal user rights. A few data items are not readable then (fine-grained password policies, passwords cached on RODCs, confidential attributes such as `unixUserPassword`). The affected checks show as "not checkable", never as "passed".
- The report is an automated snapshot and does not replace a penetration test.
- Settings that are only visible in the local registry or via RPC are not queried live. Signing, NTLM level, print spooler, user rights and auditing are derived from the GPOs linked to the domain and the "Domain Controllers" OU; domain-wide settings (LLMNR, WSUS …) from all linked GPOs.
- The check rules, texts and scoring were written independently and are based on publicly documented attack techniques (MITRE ATT&CK, Microsoft guidance, BSI, SpecterOps "Certified Pre-Owned").
- The user interface and PDF are available in German and English; the default language is set with `DEFAULT_LANG` and can be switched in the interface.

## Operations

```bash
docker compose ps                         # state (healthy = ready)
docker compose logs -f                    # logs
docker compose up -d                      # after changing .env
docker compose restart                    # after changes in the certs/ folder
curl -k https://localhost:9400/healthz    # version and state
```

### Update

**With a container manager (recommended):** let Dockhand, Watchtower, Tugtainer or similar update the container `samaudit`. With `SAMAUDIT_VERSION=latest` every new version and every monthly security update (patch day) arrives automatically. **Recommendation: schedule updates at night** (e.g. 03:00) – a restart aborts a scan that is running (it is marked as aborted and can be started again).

**By hand:**

```bash
docker compose pull && docker compose up -d
```

or `sh update.sh` – which additionally remembers the running version as `previous`, waits for the health check and starts the previous version again on problems (after asking, automatically with `-y`). If the `docker-compose.yml` inside the image is newer, it saves it as `docker-compose.yml.neu` and only installs it after an explicit "y" at a terminal (never with `-y`) – it decides the container's rights on the host. The previous one is then kept as `docker-compose.yml.alt` and comes back if the update is rolled back. `update.sh` runs with `/bin/sh`, also on a NAS (e.g. Synology), and needs Docker with Compose.

**On every version change – however the update arrives –** SAMAUDIT backs up the database on first start to `data/backups/samaudit-vor-<version>-<time>.db` and only then adapts the database. Backups of the last 5 versions are kept (`BACKUP_KEEP`); like the reports, they are deleted after the shorter of the two retention periods at the latest. If `docker-compose.yml` is outdated, a notice appears in the log and on the overview.

### Pinning a version and going back

To use a specific version: set e.g. `SAMAUDIT_VERSION=2.0.0` in `.env` (or one of its security updates, e.g. `2.0.0-s1`; the versions are listed under *Releases* on GitHub), then `docker compose up -d` – or `sh update.sh --version=2.0.0`. Back to the newest version: `SAMAUDIT_VERSION=latest`.

**Going back to an older version:** an older version does not start on the database of a newer one but states in the log which backup to restore. So in this order:

```bash
docker compose stop
docker compose run --rm samaudit restore      # list backups, choose a number
# e.g. from 2.1.0 back to 2.0.0: choose the backup "samaudit-vor-2.1.0-…"
# (state before 2.1.0 took over the database)
nano .env                                     # SAMAUDIT_VERSION=2.0.0
docker compose up -d
```

With `update.sh` in one step: `sh update.sh --restore --version=2.0.0` (lists the backups, restores the chosen one and then starts 2.0.0). The database from before the restore is kept as `samaudit-ersetzt-<time>.db`. Reports created after the backup are gone afterwards. Versions before 2.0 do not have this check yet – before going back to 1.x always restore the backup `samaudit-vor-2.0.0-…` first.

### Without internet

1. On a computer with internet, download from the GitHub release: the image file for the server (`samaudit-<version>-amd64.tar.gz`; server/NAS with an ARM processor: `…-arm64.tar.gz`) and `SHA256SUMS`, for a new installation also `docker-compose.yml`, `env.example` (save as `.env.example`) and `update.sh`.
2. Copy the files into the SAMAUDIT folder on the server.
3. `sh update.sh --load samaudit-<version>-amd64.tar.gz` – checks the checksum, loads the image (`docker load`), writes `SAMAUDIT_VERSION` into `.env`, starts and checks. Without `update.sh`: `docker load -i <file>`, `SAMAUDIT_VERSION=<version>` in `.env`, `docker compose up -d`.

### Switching from version 1.x

Up to 1.9, `update.sh` started the container itself (`docker run`), with ZIP packages and program files in the folder. Switch once:

1. Get the new `update.sh` (replaces the old one):
   ```bash
   cd /opt/samaudit
   docker pull ghcr.io/soleil0815/samaudit:latest
   docker run --rm --entrypoint cat ghcr.io/soleil0815/samaudit:latest /app/dist/update.sh > update.sh
   ```
2. `sh update.sh` – detects the old installation, creates `docker-compose.yml`, moves `DOCKER_DNS`/`DOCKER_EXTRA_HOSTS` into `docker-compose.override.yml`, replaces the old container (the data stay), SAMAUDIT backs up the database (`samaudit-vor-2.0.0-…`) and starts. If the new version does not start, the old one runs again.
3. `sh update.sh --cleanup` – lists the files of earlier versions that are no longer needed (program files, ZIP packages, unpacked version folders, leftovers, the host firewall of older versions, locally built images), asks, and deletes only those. Never touched: `.env`, `docker-compose*.yml`, `data/`, `backups/`, `certs/`, `update.sh` and anything a container mounts – not even via symbolic links.
4. From now on: container manager or `docker compose pull && docker compose up -d`. The old backups in `backups/` stay and can be deleted by hand if needed.

**Is the container already managed as a stack in Dockhand/Portainer?** Then replace the stack content with the new `docker-compose.yml` (adjust the paths, add `dns`/`extra_hosts` if needed) and restart the stack – `update.sh` is not needed for that and does not touch foreign stacks.

### Data folder and backup

Everything SAMAUDIT stores is in `./data`:

| File | Content |
|---|---|
| `samaudit.db` + `-wal`/`-shm` | reports, audit log, remembered DC certificates |
| `backups/samaudit-vor-<version>-<time>.db` | automatic backup before every version change (oldest and newest per version for the last 5 versions; deleted after the shorter retention period at the latest) |
| `tls/cert.pem`, `tls/key.pem` | self-signed web UI certificate |
| `tls/custom/` | certificate uploaded via the web UI (chain + key) |

A full backup is the whole folder – for a consistent copy stop the container briefly:

```bash
docker compose stop
sudo tar czf samaudit-backup-$(date +%F).tgz data .env
docker compose start
```

While running, the folder belongs to the program user (UID 10001) and is readable only by it; use `sudo` to look at it on the host. Database, backups and PDF exports contain vulnerabilities of your domain – treat them as confidential.

**Building it yourself (developers):** `docker build -t samaudit:dev .` in the source, then `SAMAUDIT_IMAGE=samaudit` and `SAMAUDIT_VERSION=dev` in `.env` and `docker compose up -d`.

## All settings

All values are set in `.env` (format `NAME=value`, annotated template: `.env.example`). Unset values use the default.

| Variable | Default | Description |
|---|---|---|
| `DOMAIN_FQDN` | – | DNS name of the domain (required) |
| `DOMAIN_TYPE` | `auto` | `auto` (detect), `windows` or `samba` |
| `DOMAIN_NETBIOS` | automatic | NetBIOS name |
| `DC_HOSTS` | `DOMAIN_FQDN` | DCs separated by `;` (the first reachable one is used) |
| `LDAP_SSL` / `LDAP_PORT` | `true` / `636` | LDAPS |
| `LDAP_STARTTLS` | `false` | StartTLS on 389 instead of LDAPS |
| `LDAP_CERT_MODE` | `auto` | `auto` (trust automatically and pin), `trust`, `verify` |
| `LDAP_ALLOW_PLAIN` | `false` | allow unencrypted LDAP sign-in – tests only, the password then crosses the network in clear text |
| `PIN_RESET_WEB` | `false` | allow resetting remembered DC certificates in the web interface (otherwise only `docker exec samaudit python -m app.pins reset`) |
| `PIN_NEW_DC` | `approve` | further DC with a self-signed certificate: `approve` = only after approval, `auto` = trust on first contact |
| `LDAP_KERBEROS` | `true` | without LDAPS/StartTLS, sign in with Kerberos on port 389, encrypted; also for SYSVOL (needs the DC name in `DC_HOSTS`, port 88, correct time) |
| `LDAP_NTLM` | `false` | last resort: sign in with NTLM on port 389, encrypted but without authenticating the DC; also allows NTLM for SYSVOL |
| `LDAP_CA_FILE` | – | CA certificate (PEM) in the `certs` folder, only for `verify` |
| `LDAP_TIMEOUT` | `10` | seconds |
| `ALLOWED_GROUPS` | `SAMAUDIT-Users` | auditor group(s): name, DN, SID or `RID:x`. Without the setting, the former name `SAMAUDIT-Benutzer` is accepted as well. |
| `DENIED_GROUPS` | – | additional blocked groups (the built-in blocks always apply) |
| `PORT` | `9400` | port of the web interface on the server (always 9400 inside the container) |
| `TLS_ENABLED` | `true` | HTTPS inside the container. Behind a reverse proxy: `false`, `TRUSTED_PROXIES=<proxy IP>`, `COOKIE_SECURE=true` |
| `TLS_PFX_PASSWORD` | – | password of the PFX file in the `certs` folder |
| `TLS_KEY_PASSWORD` | – | password of an encrypted private key |
| `TLS_PFX` / `TLS_CERT` / `TLS_KEY` | automatic | only needed if the `certs` folder holds several certificates (file name) |
| `PUBLIC_HOSTNAME` | container name | name in the self-signed certificate |
| `TZ` | `Europe/Berlin` | time zone for views, PDF and logs |
| `SESSION_TIMEOUT_MIN` | `30` | inactivity until sign-out |
| `MAX_LOGIN_ATTEMPTS` / `LOCKOUT_MIN` | `5` / `15` | lockout after failed attempts |
| `INACTIVE_DAYS` | `180` | when accounts count as inactive |
| `ADMIN_INACTIVE_DAYS` | `90` | same for admins |
| `KRBTGT_MAX_DAYS` | `180` | maximum age of the krbtgt password |
| `SMB_CHECKS` / `SMB_TIMEOUT` | `true` / `15` | SYSVOL/NETLOGON checks |
| `DEFAULT_LANG` | `de` | `de` or `en` (can be switched in the interface) |
| `DEMO_MODE` | `false` | sample data, sign-in demo/demo |
| `EGRESS_GUARD` | `true` | in-app outbound lock (DCs only) |
| `EGRESS_ALLOW` | – | additional allowed targets (IP, network, name; `;`-separated) – on the LDAP/SMB ports only |
| `UPDATE_HINT_DAYS` | `60` | hint on the overview when this version is older (days, no internet; `0` = off) |
| `UPDATE_CHECK` | `false` | daily online check for a newer version (GitHub API, port 443) |
| `REPORT_RETENTION_DAYS` | `365` | delete reports after x days (`0` = never) |
| `AUDIT_RETENTION_DAYS` | `90` | delete audit log after x days (`0` = never) |
| `PRIVACY_CONTACT` | – | contact shown on the privacy page |
| `LOG_LEVEL` | `INFO` | |
| `SAMAUDIT_VERSION` | `latest` | image version (e.g. `2.0.0` or `2.0.0-s1`) |
| `SAMAUDIT_IMAGE` | `ghcr.io/soleil0815/samaudit` | other image, e.g. a fork |
| `BACKUP_KEEP` | `5` | number of automatic backups before version changes (`0` = keep all) |

## Security updates and versions

**Pinned versions.** Everything that goes into the image is recorded in the repository: base image with version and digest (`Dockerfile`, `ARG PYTHON_IMAGE`), the Debian package state as a snapshot.debian.org date (`ARG DEBIAN_SNAPSHOT`) with the expected package list (`locks/os-packages.txt`), every Python package with version and hashes (`requirements.txt`, test tools in `requirements-dev.txt`). Only ready-made packages are installed – except gssapi and krb5 (Kerberos): there are no ready-made Linux packages for them, so a separate stage in the `Dockerfile` builds them from their hash-checked sources; compiler and build tools (`requirements-build.txt`, also with hashes) do not end up in the image. The wanted packages are listed in `requirements.in`; `tools/update-locks.sh` recomputes everything from it.

**The base** is defined in `tools/lock-policy.env`: Debian 13 "trixie" (part of the base image name, never a tag that changes silently) and Python 3.13. It is never changed automatically.

**Security update on patch day** (`.github/workflows/security-update.yml`, once a month on the second Tuesday – like Microsoft's Patch Tuesday, the same day in all programs – 03:17 UTC; manually at any time via *Actions → Security update → Run workflow*; and right away when the daily check finds a fixable HIGH/CRITICAL vulnerability in the published image – then the cooldown is lifted only for the kind of package with the finding):

1. determine new versions, **only within the base**: newest Python 3.13 release on Debian 13, all Debian packages as of that day (including those of the base image), every Python package within its major version – before 1.0 within its minor version. Calendar versions (tzdata, certifi) have no limit.
2. Nothing changed: stop, nothing is published.
3. build without cache, remove pip and apt, tests inside the finished image, Trivy scan.
4. Only if everything passed: build the image, check exactly that image and publish it as `<version>-s<n>` and `latest`, add an entry with the changed packages to [CHANGELOG-SECURITY.md](CHANGELOG-SECURITY.md) and a short entry under **What's new** in the program, git tag and GitHub release. The counter `n` starts at 1 again with every new program version (`1.9.7-s1`, `1.9.7-s2`, … `1.9.8-s1`).

**Trivy** is downloaded as a fixed version with a verified SHA-256 checksum (no Trivy GitHub Action – its tags were compromised in March 2026, CVE-2026-33634). Only **CRITICAL/HIGH findings with an available fix** stop a release; everything else is listed in the report (summary and artifact `trivy-report`). **Temporary exception:** a finding of that kind that became known only recently – HIGH up to 14 days, CRITICAL up to 7 days after its publication – does not block yet, because the fix often reaches Debian or our pinned package state only days later. It is shown as a warning with its end date; afterwards it blocks again and the daily check turns red. Findings without a publication date and a failed scan never get an exception. The security update first tries the newest packages for a finding – lifting the cooldown only for the kind of package affected (Debian or Python) – and uses the exception only after that. New files (hashes) for an unchanged package version are shown as a warning, and the Debian snapshot never goes back. Deliberately accepted findings are listed in `.trivyignore`, each with a reason and an expiry date (`CVE-… exp:YYYY-MM-DD  # reason`); after that date Trivy reports them again.

**Daily checks** (`scan-published.yml`, 05:43 UTC): scans the published `latest` again – strictly, without the temporary exception, so every fixable HIGH/CRITICAL finding shows at once –, because vulnerabilities often become known after the build, and checks like an anonymous user that the image can be pulled (amd64 and arm64) and the quick-start files can be downloaded from the latest release.

**ZAP scan in the code audit** (`zap-scan.yml`): Once a month, one week before patch day (Tuesday 01:43 UTC; by hand at any time: *Actions → ZAP scan → Run workflow*), GitHub starts the program in a throwaway container with test data and lets [ZAP](https://www.zaproxy.org/) crawl and attack it without logging in (passive and active scan, never against real servers). The code audit two days later checks every finding against the code and fixes confirmed vulnerabilities before patch day. The scan does not run on normal pull requests.

**Base warning** (every Monday, in the security update workflow): asks endoflife.date until when Python 3.13 and Debian 13 receive security updates. Less than 12 months: a notice at the run. Less than 6 months: the run turns red.

**When a run is red** – GitHub then sends an email (to the account that last changed the schedule). Nothing was published, `latest` stays on the last checked state; the reason is shown at the top of the run (annotation and summary).

| Message | What to do |
|---|---|
| *Trivy found CRITICAL/HIGH vulnerabilities* | The finding is older than the temporary exception (HIGH 14, CRITICAL 7 days). Debian or the package often ships the fix within days – the daily check starts the security update again every day until it is fixed, or start the run manually. If it stays red: raise the affected package specifically (new program version) or, after assessing it, add the finding to `.trivyignore` with a reason and an expiry date. |
| *Security update: versions not determinable* / build failed | Usually a source was briefly unreachable – rerun. If it stays red, a new package version does not fit; check it specifically. |
| Tests inside the image failed | A new package version behaves differently. Nothing published; check the package and limit it in `requirements.in` if needed. |
| *Lift the base soon* (notice) | Plan the move to the next Python or Debian release. |
| *Lift the base* (red) | Lift the base deliberately: change `tools/lock-policy.env`, run `tools/update-locks.sh --major`, test and publish as a new program version. |
| Warning *Trivy: temporary exception* | A newly known finding is under the temporary exception; its end date is shown. Nothing to do for a release – the daily check of the published image already shows it red until the security update brings the fix. |
| Daily checks red: *Trivy …* | The published image contains a fixable HIGH/CRITICAL vulnerability (the daily check has no temporary exception). If a fix exists, start the security update manually; otherwise as for Trivy above. |
| Daily checks red: *Image not publicly reachable* / *Release file missing* | The package or a release file is no longer public. Check *Packages → samaudit → Package settings → visibility* and the latest release; then start *Daily checks* manually. |

## GitHub: repository and container image

The container image is built on GitHub and published to the GitHub Container Registry (`.github/workflows/docker-image.yml` for program versions, `security-update.yml` and `scan-published.yml` see above):

| Event | Result |
|---|---|
| pull request, push to `main` | self-tests, build from the pinned versions, tests inside the image, a real run of the update path with Docker Compose (switching, rollback, restore, cleanup), Trivy – nothing is published. Pull requests are merged by the owner, never automatically. |
| manual start on `main` (*Actions → Container image → Run workflow*) | if `app/version.py` contains a new version: image `<version>` and `latest` (if it is the highest version), git tag `v<version>`, GitHub release (text from `app/docs/news.json`) with image files for amd64/arm64, `SHA256SUMS`, `docker-compose.yml`, `env.example` and `update.sh`. A version that is already published is never rebuilt or overwritten. |
| patch day (2nd Tuesday of the month) 03:17 UTC, and after a daily check with a fixable finding | security update `<version>-s<n>` (see above) |
| daily 05:43 UTC | public access check and scan of the published `latest` |
| Tuesday one week before patch day 01:43 UTC | [ZAP](https://www.zaproxy.org/) scan without login against a throwaway container (`zap-scan.yml`); the code audit two days later checks the findings |

It builds for `linux/amd64` and `linux/arm64` without cache; the built image is first uploaded without a tag, exactly that image is checked (package list, tests, Trivy) and only then tagged. It carries SBOM and provenance attestations.

**Publishing a new version:** raise the version in `app/version.py`, add an entry to `app/docs/news.json`, merge the pull request – then start the run *Container image* on `main` by hand. After a few minutes image (`latest` and `<version>`), tag and release are ready. Security updates appear once a month on patch day without any action. Container managers watching `latest` pick up both by themselves.

## Support

SAMAUDIT is free and stays free. If it saves you time and you would like to say thanks, you can buy me a coffee: **[buymeacoffee.com/soleil0815](https://buymeacoffee.com/soleil0815)**. Bug reports and ideas are just as welcome – see [CONTRIBUTING.md](CONTRIBUTING.md).

**Diagnostics package:** for a bug report, attach the anonymous package from **Activity log → Diagnostics package** (or `docker compose run --rm -T samaudit diag > samaudit-diagnose.json`). Names, addresses and IDs are replaced by placeholders, passwords and report contents are never included – still, please look through it first.

## Licence and use

Website: [helfi.space](https://helfi.space)

SAMAUDIT is free software under the **GNU Affero General Public License v3.0 or later** (AGPL-3.0-or-later); licence text in `LICENSE`, copyright notice in `NOTICE`. Anyone who modifies SAMAUDIT and makes it available to others over a network must also provide the modified source code. Libraries and fonts used: `THIRD-PARTY-NOTICES.md`.

**Usage notice:** SAMAUDIT is an assessment tool for administrators and security staff. Only use it on domains you are explicitly authorised to assess. The software is provided **without any warranty**; scores are indications and do not replace expert review. No liability is accepted for damage caused by using it or misinterpreting its results (see sections 15 and 16 of the licence).

Microsoft, Windows and Active Directory are trademarks of Microsoft Corporation; Samba is a trademark of the Software Freedom Conservancy. SAMAUDIT is not affiliated with these companies or with other AD assessment tools.

**Security vulnerabilities:** please do not open a public issue; follow `SECURITY.md` instead.

## Structure

```
app/
  version.py     name and version
  main.py        web application (Starlette), routes, security headers
  auth.py        sessions, lockout after failed attempts, CSRF
  ruleids.py     rule IDs (STL/PRV/TRS/ANM) and mapping of old IDs
  ldapsrc.py     LDAP sign-in, authorisation check, data collection
  ldapseal.py    encrypted LDAP on port 389 without a certificate (Kerberos/NTLM, "sign and seal")
  kerberos.py    Kerberos settings and tickets (in memory only)
  pins.py        automatic LDAPS trust (pin and verify certificates)
  webcert.py     HTTPS certificate (your own from certs/ or self-signed)
  mdhelp.py      manual as help page
  docs/          manual (handbuch.de.md, manual.en.md)
  egress.py      outbound lock (connections to DCs only)
  updatecheck.py update hint (age without network, optional daily check with GitHub)
  sysvol.py      SYSVOL/NETLOGON via SMB (GPP incl. Registry.xml, GptTmpl.inf, Registry.pol, audit.csv, scripts)
  analysis.py    group resolution, privileged accounts, GPO mapping
  rules.py       check rules part 1, rules2.py part 2 (texts DE/EN)
  scanner.py     scan flow and scoring
  pdfreport.py   PDF export (ReportLab)
  db.py          SQLite
  i18n.py        UI texts DE/EN
  demo.py        sample domain for DEMO_MODE
  templates/ static/ pdf_fonts/
  datastate.py   backup before version changes, downgrade protection, Compose version check
  restore.py     restore a backup (docker compose run --rm samaudit restore)
docker-compose.yml                start with Docker Compose (ships with the image)
.env.example                      template for your settings (.env)
update.sh                         update by hand: previous, rollback, --load, --restore, --cleanup
requirements.in / requirements.txt  Python dependencies (wish list / pinned versions with hashes)
tools/clean-history.sh  rewrite the Git history without personal names/e-mail addresses (in place or into a new repository)
DATENSCHUTZ.md                    privacy documentation (German)
```

Fonts: Inter (web interface; the system font is used where available), Carlito, Poppins and DejaVu Sans Mono (PDF) – SIL Open Font License or other free licences; licence texts are included.
