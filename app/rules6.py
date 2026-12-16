# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Die SAMAUDIT-Autoren
"""Rule catalogue part 6 (since v2.8): Group Policies that switch off Windows' new NTLM protections
(NTLM signing per KB5135557, blocking of NTLMv1 single sign-on) and privileged accounts whose password age was
reset without a real password change ("fake password change")."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from .adutil import fmt_date
from .analysis import Ctx
from .rules import Hit, NotApplicable, acc, check_gpos_readable, need_sysvol, rule
from .rules2 import as_num, gpo_values

MS = "https://learn.microsoft.com"
KB = "https://support.microsoft.com/help"


# ===========================================================================
# Helpers
# ===========================================================================

def gpp_registry_values(ctx: Ctx, guids: list[str], key: str, scope: str = "machine") -> list[tuple[str, object, bool]]:
    """DWORD values set in HKLM by GPP registry items of the given GPOs and part ("machine"/"user"):
    [(guid, value, filtered)]. Deleted, disabled and non-DWORD items are skipped; "filtered" = item-level targeting
    (applies to some computers/users only). A GPO whose Registry.xml could not be evaluated → "not checkable"."""
    sv = need_sysvol(ctx)
    check_gpos_readable(ctx, guids)
    errors = {g.upper() for g in sv.get("gppreg_errors") or []}
    if errors & {g.upper() for g in guids}:
        raise NotApplicable("na_gpo_unreadable")
    key = key.lower().strip("\\")
    out = []
    gpp = sv.get("gppreg") or {}
    for g in guids:
        for it in gpp.get(g) or gpp.get(g.upper()) or []:
            if (it.get("scope") or "machine") != scope:
                continue
            k = str(it.get("key") or "")
            if not (k == key or k.endswith("\\" + key)):
                continue
            if it.get("disabled") or it.get("action") == "D":
                continue
            if (it.get("type") or "REG_DWORD") not in ("REG_DWORD", "REG_QWORD"):
                continue                       # LSA reads these values as DWORD only
            out.append((g, it.get("value"), bool(it.get("filtered"))))
    return out


def user_part_guids(ctx: Ctx) -> list[str]:
    """Linked GPOs whose user part is enabled (GPP registry items there run as SYSTEM by default)."""
    ctx.gpo_guids("all")                       # raises "not checkable" if the link sections failed
    links = ctx.m.get("gpo_links") or {}
    base = list(links.get("all", [])) or list(links.get("domain", [])) + list(links.get("dc_ou", []))
    off = {g["guid"].upper() for g in ctx.m.get("gpos", []) if int(g.get("flags") or 0) & 1}
    out: list[str] = []
    for lk in base:
        g = str(lk.get("guid") or "").upper()
        if g and lk.get("enabled") and g not in off and g not in out:
            out.append(g)
    return out


def _dt(v) -> datetime | None:
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    if isinstance(v, str) and v:
        try:
            d = datetime.fromisoformat(v.replace("Z", "+00:00"))
            return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


# ===========================================================================
# ANOMALIES
# ===========================================================================

MSV = r"Control\Lsa\MSV1_0"
# (value name, weakening value, detail code, severe)
NTLM_OPT_OUTS = (
    ("ClientAllowUnsignedNtlm", 1, "v_ntlm_client_unsigned", True),
    ("ServerRequireNtlmSign", 0, "v_ntlm_server_nosign", True),
    ("BlockNtlmv1SSO", 0, "v_ntlmv1_sso_allowed", False),
)


@rule(id="A-NtlmHardeningOptOut", category="anomalies", severity="medium", points=5,
      title={"de": "Gruppenrichtlinie schaltet neue NTLM-Schutzfunktionen ab",
             "en": "Group Policy switches off new NTLM protections"},
      desc={"de": "Seit November 2026 bieten Windows-Clients bei NTLM-Anmeldungen eine Signierung an (KB5135557); ab "
                  "Mai 2027 verlangen Windows-Server sie standardmäßig. Signierte NTLM-Nachrichten lassen sich nicht "
                  "mehr unbemerkt an einen anderen Dienst weiterreichen (NTLM-Relay). Seit Oktober 2026 blockiert "
                  "Windows außerdem Single Sign-on mit NTLMv1-abgeleiteten Anmeldedaten (BlockNtlmv1SSO). Microsoft "
                  "bietet für beides Registry-Werte als befristete Ausnahme für Altanwendungen an. Diese Prüfung meldet "
                  "verknüpfte Gruppenrichtlinien, die diese Ausnahmen setzen – über administrative Vorlagen, "
                  "Sicherheitsvorlagen oder Gruppenrichtlinien-Einstellungen (GPP-Registrierung). "
                  "ClientAllowUnsignedNtlm=1 und ServerRequireNtlmSign=0 öffnen NTLM-Relay wieder (mittel), "
                  "BlockNtlmv1SSO=0 erlaubt wieder knackbare NTLMv1-Anmeldungen per Single Sign-on (niedrig). "
                  "Lokal oder per Intune gesetzte Werte sind per LDAP/SYSVOL nicht sichtbar.",
            "en": "Since November 2026 Windows clients offer signing for NTLM logons (KB5135557); from May 2027 Windows "
                  "servers require it by default. Signed NTLM messages can no longer be passed on to another service "
                  "unnoticed (NTLM relay). Since October 2026 Windows also blocks single sign-on with NTLMv1-derived "
                  "credentials (BlockNtlmv1SSO). Microsoft offers registry values for both as a temporary exception "
                  "for legacy applications. This check reports linked Group Policies that set these exceptions – via "
                  "administrative templates, security templates or Group Policy Preferences (registry items). "
                  "ClientAllowUnsignedNtlm=1 and ServerRequireNtlmSign=0 reopen NTLM relay (medium), "
                  "BlockNtlmv1SSO=0 allows crackable NTLMv1 logons via single sign-on again (low). Values set "
                  "locally or via Intune are not visible via LDAP/SYSVOL."},
      fix={"de": "Die Ausnahme nur so eng und so kurz wie nötig einsetzen: die GPO auf die betroffenen Computer "
                 "beschränken (eigene OU oder Zielgruppenadressierung) und die Anwendung beim Hersteller aktualisieren "
                 "oder auf Kerberos umstellen. Welche Geräte ohne Signierung bzw. mit NTLMv1 anmelden, zeigen die "
                 "Ereignisse 4020–4025 im Protokoll Microsoft-Windows-NTLM/Operational. Danach das Registry-Element "
                 "entfernen bzw. mit der Aktion „Löschen“ ausrollen – Microsoft kann die Ausnahmen mit einem späteren "
                 "Update ohnehin entfernen.",
           "en": "Use the exception as narrowly and briefly as possible: limit the GPO to the affected computers (own OU "
                 "or item-level targeting) and update the application with its vendor or move it to Kerberos. Events "
                 "4020–4025 in the Microsoft-Windows-NTLM/Operational log show which devices sign in without signing "
                 "or with NTLMv1. Then remove the registry item or roll it out with the action 'Delete' – Microsoft "
                 "may remove the exceptions with a later update anyway."},
      code="# auf einem Computer: gesetzte Ausnahmen anzeigen\n"
           "Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0' |\n"
           "  Select-Object ClientAllowUnsignedNtlm, ServerRequireNtlmSign, BlockNtlmv1SSO\n"
           "Get-WinEvent -LogName 'Microsoft-Windows-NTLM/Operational' -MaxEvents 50 |\n"
           "  Where-Object Id -in 4020,4021,4022,4023,4024,4025",
      columns=["gpo", "detail", "value", "source"], platforms=("windows",),
      refs=[("Microsoft: NTLM signing changes (KB5135557)", f"{KB}/5135557"),
            ("Microsoft: Blocking NTLMv1 single sign-on (KB5066470)", f"{KB}/5066470"),
            ("Microsoft: NTLM overview", f"{MS}/windows-server/security/kerberos/ntlm-overview")])
def _ntlm_opt_out(ctx: Ctx):
    need_sysvol(ctx)
    items, severe, unreadable = [], False, None

    def add(g: str, name: str, weak: int, detail: str, is_severe: bool, found) -> None:
        nonlocal severe
        for v, src, flt in found:
            if as_num(v) == weak:
                items.append({"gpo": ctx.gpo_name(g), "detail": f"@{detail}_filtered" if flt else f"@{detail}",
                              "value": f"{name}={weak}", "source": src})
                severe = severe or is_severe

    for g in ctx.gpo_guids("all"):             # computer part
        for name, weak, detail, is_severe in NTLM_OPT_OUTS:
            key = f"{MSV}\\{name}"
            try:
                found = [(v, "Registry.pol / GptTmpl.inf", False) for _, v in gpo_values(ctx, [g], key)]
                found += [(v, "GPP Registry.xml", flt) for _, v, flt in gpp_registry_values(ctx, [g], key)]
            except NotApplicable as e:     # e.g. GPO with security filtering – still evaluate the others
                unreadable = e
                break
            add(g, name, weak, detail, is_severe, found)
    for g in user_part_guids(ctx):             # user part: GPP registry items writing HKLM as SYSTEM
        for name, weak, detail, is_severe in NTLM_OPT_OUTS:
            try:
                found = [(v, "GPP Registry.xml (User)", flt)
                         for _, v, flt in gpp_registry_values(ctx, [g], f"{MSV}\\{name}", scope="user")]
            except NotApplicable as e:
                unreadable = e
                break
            add(g, name, weak, detail, is_severe, found)
    if not items:
        if unreadable is not None:
            raise unreadable
        return None
    return Hit(items) if severe else Hit(items, severity="low", points=3)


# ===========================================================================
# PRIVILEGED ACCOUNTS
# ===========================================================================

FAKE_PWD_GAP = timedelta(days=1)


@rule(id="P-FakePwdChange", category="privileged", severity="medium", points=5,
      title={"de": "Kennwortalter privilegierter Konten ohne echte Kennwortänderung zurückgesetzt",
             "en": "Password age of privileged accounts reset without a real password change"},
      desc={"de": "Setzt man bei einem Konto „Benutzer muss Kennwort bei der nächsten Anmeldung ändern“ und nimmt den "
                  "Haken gleich wieder heraus, steht pwdLastSet auf „jetzt“ – das Kennwort selbst bleibt aber das alte. "
                  "Prüfungen auf alte Kennwörter und die Kennwortablaufrichtlinie werden so ausgehebelt, ein bekanntes "
                  "oder erbeutetes Kennwort bleibt gültig. SAMAUDIT vergleicht dazu in den Replikations-Metadaten den "
                  "Zeitpunkt der letzten Änderung von pwdLastSet mit dem des Kennworts (unicodePwd) – gelesen werden "
                  "nur diese Zeitpunkte, nie ein Kennwort oder Hash. Geprüft werden aktive privilegierte Konten.",
            "en": "Ticking 'User must change password at next logon' and unticking it right away sets pwdLastSet to "
                  "'now' – but the password itself stays the old one. Checks for old passwords and the password "
                  "expiry policy are bypassed, and a known or stolen password stays valid. SAMAUDIT compares the time "
                  "of the last change of pwdLastSet with that of the password (unicodePwd) in the replication "
                  "metadata – only these timestamps are read, never a password or hash. Enabled privileged accounts "
                  "are checked."},
      fix={"de": "Für die gemeldeten Konten ein neues Kennwort setzen (bzw. den Inhaber eines vergeben lassen) und "
                 "klären, wer pwdLastSet zurückgesetzt hat und warum. Bei Dienstkonten möglichst auf gMSA umstellen.",
           "en": "Set a new password for the reported accounts (or have the owner choose one) and find out who reset "
                 "pwdLastSet and why. Move service accounts to gMSA where possible."},
      code="repadmin /showobjmeta <DC> \"CN=adm.beispiel,OU=Admins,DC=firma,DC=local\" | "
           "Select-String 'pwdLastSet|unicodePwd'",
      columns=["account", "pwd_last_set", "pwd_changed", "detail"],
      refs=[("Microsoft: msDS-ReplAttributeMetaData",
             f"{MS}/windows/win32/adschema/a-msds-replattributemetadata"),
            ("Microsoft: Password must meet complexity / maximum password age",
             f"{MS}/windows/security/threat-protection/security-policy-settings/maximum-password-age")])
def _fake_pwd_change(ctx: Ctx):
    checked, uncovered, items = 0, 0, []
    for a in ctx.privileged_users:
        if not a.get("enabled") or a.get("is_gmsa"):
            continue
        pm = a.get("pwd_meta") or {}
        p, u = _dt(pm.get("pwdlastset")), _dt(pm.get("unicodepwd"))
        if p is None or u is None:          # metadata not visible (e.g. Samba) or account not read
            uncovered += 1
            continue
        checked += 1
        if a.get("pwd_last_set") is None:   # pwdLastSet = 0 ("must change at next logon"): nothing is hidden
            continue
        if p - u > FAKE_PWD_GAP:
            items.append(acc(a, pwd_changed=fmt_date(u), detail="@v_fake_pwd"))
    if not checked:
        raise NotApplicable("na_pwd_meta")
    if items:
        return Hit(items, note="@n_pwd_meta_partial") if uncovered else Hit(items)
    if uncovered:                           # never "passed" while privileged accounts were left out
        raise NotApplicable("na_pwd_meta_partial")
    return None
