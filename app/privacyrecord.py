# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Die SAMAUDIT-Autoren
"""Record of processing activities (Art. 30 GDPR) as a printable form: page /privacy/record.

SAMAUDIT fills in what it knows itself – data, retention, connections, protective measures – from the settings of
this installation; the operator only completes what no program can know (controller, data protection officer, legal
basis, signature). Those fields are typed in the browser only: they are not part of a form, never sent to the server
and never stored.

The text states what is configured, not what would be nice: a protection that is switched off is listed as such and
marked (Fact.attention), so that nobody signs something that is not true for this installation.
Keep the statements in line with DATENSCHUTZ.md and templates/privacy.html."""
from __future__ import annotations

from dataclasses import dataclass

from .config import settings


@dataclass(frozen=True)
class Fact:
    label: str
    text: str
    attention: bool = False


def _p(lang: str, de: str, en: str) -> str:
    return de if lang == "de" else en


def _days(lang: str, days: int, zero_de: str, zero_en: str) -> tuple[str, bool]:
    """(text, attention) for a retention period; 0 = never deleted automatically."""
    if days and days > 0:
        return _p(lang, f"{days} Tage, danach automatische Löschung", f"{days} days, then deleted automatically"), False
    return _p(lang, zero_de, zero_en), True


def data_facts(lang: str) -> list[Fact]:
    return [
        Fact(_p(lang, "Betroffene Personen", "Data subjects"),
             _p(lang, "Beschäftigte und sonstige Personen mit einem Konto im Active Directory; "
                      "Prüferinnen und Prüfer, die SAMAUDIT benutzen",
                "Employees and other people with an account in Active Directory; auditors who use SAMAUDIT")),
        Fact(_p(lang, "Daten aus dem Active Directory", "Data from Active Directory"),
             _p(lang, "Konto- und Anzeigename, Ablageort im Verzeichnis (Organisationseinheit), Gruppenmitgliedschaften "
                      "und Berechtigungen, Zeitpunkt der letzten Anmeldung und der letzten Kennwortänderung, "
                      "Konto-Einstellungen, Computernamen und Betriebssysteme. In Berichten stehen Konten mit einem "
                      "Befund und die Mitglieder privilegierter Gruppen.",
                "Account and display name, location in the directory (organisational unit), group memberships and "
                "permissions, time of the last logon and last password change, account settings, computer names and "
                "operating systems. Reports contain accounts with a finding and the members of privileged groups.")),
        Fact(_p(lang, "Daten der Prüfer", "Auditor data"),
             _p(lang, "Benutzername, IP-Adresse und Zeitpunkt von Anmeldungen und Aktionen (Protokoll). Das Kennwort "
                      "liegt nur während der Sitzung verschlüsselt im Arbeitsspeicher.",
                "User name, IP address and time of sign-ins and actions (activity log). The password is only kept "
                "encrypted in memory during the session.")),
        Fact(_p(lang, "Nicht verarbeitet", "Not processed"),
             _p(lang, "Kennwörter und Kennwort-Hashes aus dem Active Directory, LAPS-Kennwörter, E-Mail-Inhalte, "
                      "Telefonnummern. Besondere Kategorien nach Art. 9 DSGVO werden nicht gezielt erhoben; Namen von "
                      "Gruppen oder Konten können im Einzelfall Rückschlüsse zulassen (z. B. „Betriebsrat“).",
                "Passwords and password hashes from Active Directory, LAPS passwords, e-mail content, phone numbers. "
                "Special categories under Art. 9 GDPR are not collected on purpose; names of groups or accounts may "
                "allow conclusions in individual cases (e.g. “works council”).")),
    ]


def recipient_facts(lang: str) -> list[Fact]:
    groups = ", ".join(settings.accepted_groups) or "–"
    out = [
        Fact(_p(lang, "Zugriff", "Access"),
             _p(lang, f"Nur Mitglieder der Prüfer-Gruppe ({groups}); Administrator-Konten werden abgewiesen. Wer "
                      "den Server verwaltet, kann die gespeicherten Daten technisch lesen.",
                f"Only members of the auditor group ({groups}); administrator accounts are rejected. Whoever "
                "administers the server can technically read the stored data.")),
        Fact(_p(lang, "Datenquelle", "Data source"),
             _p(lang, "Domänencontroller: ", "Domain controllers: ") + (", ".join(settings.dc_hosts) or "–")),
    ]
    if settings.update_check:
        out.append(Fact(
            _p(lang, "Übermittlung in Drittländer", "Transfers to third countries"),
            _p(lang, "Keine Daten aus dem Active Directory. Die Online-Update-Prüfung ist eingeschaltet: Einmal am Tag "
                     "fragt der Server bei GitHub (USA) nach der neuesten Version; GitHub sieht dabei die IP-Adresse "
                     "des Internetanschlusses.",
               "No data from Active Directory. The online update check is switched on: once a day the server asks "
               "GitHub (USA) for the latest version; GitHub sees the IP address of the internet connection."), True))
    else:
        out.append(Fact(_p(lang, "Übermittlung in Drittländer", "Transfers to third countries"),
                        _p(lang, "Keine. SAMAUDIT gibt keine Daten an Dritte weiter.",
                           "None. SAMAUDIT passes no data on to third parties.")))
    return out


def retention_facts(lang: str) -> list[Fact]:
    rep, rep_att = _days(lang, settings.report_retention_days,
                         "Keine automatische Löschung eingestellt (REPORT_RETENTION_DAYS=0) – nur von Hand",
                         "No automatic deletion configured (REPORT_RETENTION_DAYS=0) – manual deletion only")
    aud, aud_att = _days(lang, settings.audit_retention_days,
                         "Keine automatische Löschung eingestellt (AUDIT_RETENTION_DAYS=0)",
                         "No automatic deletion configured (AUDIT_RETENTION_DAYS=0)")
    periods = [d for d in (settings.report_retention_days, settings.audit_retention_days) if d and d > 0]
    if periods:
        bak = _p(lang, f"Sicherungen vor Versionswechseln: spätestens nach {min(periods)} Tagen gelöscht",
                 f"Backups before version changes: deleted after {min(periods)} days at the latest")
    else:
        bak = _p(lang, "Sicherungen vor Versionswechseln: keine Löschung nach Zeit",
                 "Backups before version changes: no deletion by age")
    return [
        Fact(_p(lang, "Berichte", "Reports"), rep, rep_att),
        Fact(_p(lang, "Protokoll", "Activity log"), aud, aud_att),
        Fact(_p(lang, "Automatische Sicherungen", "Automatic backups"), bak, not periods),
        Fact(_p(lang, "Sitzungen", "Sessions"),
             _p(lang, f"Ende nach {settings.session_timeout_min} Minuten ohne Aktivität, spätestens nach 12 Stunden",
                f"End after {settings.session_timeout_min} minutes of inactivity, after 12 hours at the latest")),
    ]


def _dc_connection(lang: str) -> Fact:
    ways = []
    if settings.ldap_ssl:
        ways.append("LDAPS")
    if settings.ldap_starttls or (settings.ldap_ssl and settings.ldap_port == 636):
        ways.append("StartTLS")
    if settings.ldap_kerberos:
        ways.append(_p(lang, "Kerberos (verschlüsselt)", "Kerberos (encrypted)"))
    if settings.ldap_ntlm:
        ways.append(_p(lang, "NTLM (verschlüsselt, ohne Prüfung des DC)", "NTLM (encrypted, DC not verified)"))
    text = _p(lang, "Zugelassen: ", "Allowed: ") + (", ".join(ways) or "–") + "."
    attention = False
    if settings.ldap_cert_mode == "trust":
        text += _p(lang, " Das Zertifikat des DC wird nicht geprüft (LDAP_CERT_MODE=trust).",
                   " The DC's certificate is not checked (LDAP_CERT_MODE=trust).")
        attention = True
    if settings.ldap_allow_plain:
        text += _p(lang, " Unverschlüsselte Verbindungen sind erlaubt (LDAP_ALLOW_PLAIN=true).",
                   " Unencrypted connections are allowed (LDAP_ALLOW_PLAIN=true).")
        attention = True
    return Fact(_p(lang, "Verbindung zum Domänencontroller", "Connection to the domain controller"), text,
                attention or settings.ldap_ntlm)


def measure_facts(lang: str) -> list[Fact]:
    """Technical and organisational measures (Art. 32 GDPR) – as configured here."""
    if settings.tls_enabled:
        web = Fact(_p(lang, "Verbindung zum Browser", "Connection to the browser"),
                   _p(lang, "Verschlüsselt (HTTPS)", "Encrypted (HTTPS)"))
    else:
        web = Fact(_p(lang, "Verbindung zum Browser", "Connection to the browser"),
                   _p(lang, "HTTPS ist in SAMAUDIT ausgeschaltet (TLS_ENABLED=false) – die Verschlüsselung muss ein "
                            "vorgeschalteter Reverse-Proxy übernehmen",
                      "HTTPS is switched off in SAMAUDIT (TLS_ENABLED=false) – a reverse proxy in front has to "
                      "provide the encryption"), True)
    if settings.egress_guard:
        text = _p(lang, "Ausgehende Verbindungen des Programms nur zu den Domänencontrollern",
                  "Outgoing connections of the program only to the domain controllers")
        if settings.egress_allow:
            text += _p(lang, "; zusätzlich erlaubt: ", "; additionally allowed: ") + ", ".join(settings.egress_allow)
        if settings.update_check:
            text += _p(lang, "; dazu api.github.com für die Update-Prüfung", "; plus api.github.com for the update check")
        egress = Fact(_p(lang, "Ausgangssperre", "Egress guard"), text)
    else:
        egress = Fact(_p(lang, "Ausgangssperre", "Egress guard"),
                      _p(lang, "Ausgeschaltet (EGRESS_GUARD=false)", "Switched off (EGRESS_GUARD=false)"), True)
    return [
        web,
        _dc_connection(lang),
        egress,
        Fact(_p(lang, "Anmeldung", "Sign-in"),
             _p(lang, f"Mit dem eigenen AD-Konto; Sperre für {settings.lockout_min} Minuten nach "
                      f"{settings.max_login_attempts} Fehlversuchen",
                f"With the auditor's own AD account; locked for {settings.lockout_min} minutes after "
                f"{settings.max_login_attempts} failed attempts")),
        Fact(_p(lang, "Nachvollziehbarkeit", "Traceability"),
             _p(lang, "Anmeldungen (auch abgewiesene), Prüfungen, PDF-Exporte und Löschungen werden protokolliert",
                "Sign-ins (including rejected ones), scans, PDF exports and deletions are logged")),
        Fact(_p(lang, "Betrieb", "Operation"),
             _p(lang, "Eigener Server; mit der mitgelieferten docker-compose.yml läuft der Container schreibgeschützt "
                      "und ohne zusätzliche Rechte. Die Datenbank ist selbst nicht verschlüsselt.",
                "Own server; with the supplied docker-compose.yml the container runs read-only and without extra "
                "privileges. The database itself is not encrypted.")),
    ]


def legal_bases(lang: str) -> list[str]:
    """Usual options to tick – the decision is the controller's, therefore nothing is preselected."""
    return [
        _p(lang, "Art. 6 Abs. 1 lit. c i. V. m. Art. 32 DSGVO (Pflicht zur Sicherheit der Verarbeitung)",
           "Art. 6(1)(c) in conjunction with Art. 32 GDPR (obligation to ensure security of processing)"),
        _p(lang, "Art. 6 Abs. 1 lit. f DSGVO (berechtigtes Interesse an der IT-Sicherheit)",
           "Art. 6(1)(f) GDPR (legitimate interest in IT security)"),
        _p(lang, "Betriebs- oder Dienstvereinbarung", "Works or service agreement"),
    ]


def checklist(lang: str) -> list[str]:
    return [
        _p(lang, "Datenschutzbeauftragte/r eingebunden, Zweck und Rechtsgrundlage festgelegt",
           "Data protection officer involved, purpose and legal basis determined"),
        _p(lang, "Betriebs- oder Personalrat beteiligt (SAMAUDIT zeigt u. a. Zeitpunkte der letzten Anmeldung)",
           "Works or staff council involved (SAMAUDIT shows, among other things, last logon times)"),
        _p(lang, "Notwendigkeit einer Datenschutz-Folgenabschätzung geprüft (Art. 35 DSGVO) und Ergebnis dokumentiert",
           "Need for a data protection impact assessment examined (Art. 35 GDPR) and result documented"),
        _p(lang, "Löschfristen passen zum eigenen Löschkonzept, auch für PDF-Exporte und eigene Sicherungen",
           "Retention periods match your own deletion policy, also for PDF exports and your own backups"),
        _p(lang, "Prüfer-Gruppe ist klein und wird regelmäßig überprüft",
           "Auditor group is small and reviewed regularly"),
        _p(lang, "Datenträger des Servers verschlüsselt, Zugriff auf den Server beschränkt",
           "Server storage encrypted, access to the server restricted"),
        _p(lang, "Falls ein Dienstleister den Server betreibt: Vertrag zur Auftragsverarbeitung (Art. 28 DSGVO)",
           "If a service provider runs the server: data processing agreement (Art. 28 GDPR)"),
    ]


def build(lang: str) -> dict:
    return {"data": data_facts(lang), "recipients": recipient_facts(lang), "retention": retention_facts(lang),
            "measures": measure_facts(lang), "legal": legal_bases(lang), "checklist": checklist(lang)}
