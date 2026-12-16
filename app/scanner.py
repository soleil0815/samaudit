# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Die SAMAUDIT-Autoren
"""Runs a scan: collect data → evaluate rules → store."""
from __future__ import annotations

import logging
import threading
import time
from typing import Any
from collections import Counter

from . import db
from .adutil import classify_os, fmt_date
from .analysis import Ctx
from .config import settings
from .rules import CATEGORIES, RULES, Hit, NotApplicable
from .i18n import code

log = logging.getLogger("samaudit.scan")
_scan_lock = threading.Lock()
MAX_ITEMS = 2000

LEVEL_NAMES = {0: "2000", 1: "2003 Interim", 2: "2003", 3: "2008", 4: "2008 R2", 5: "2012", 6: "2012 R2",
               7: "2016", 10: "2025"}


class ScanBusy(Exception):
    pass


# Collected data sections → dependent rules (internal names). If reading a section failed,
# these rules count as "not checkable" – empty data must never result in "passed".
SECTION_RULES = {
    "trusts": ("T-",),
    "pki_cas": ("P-ADCS-", "A-CAWeakCrypto", "P-Certighost"),
    "pki_templates": ("P-ADCS-", "P-Certighost"),
    "pki_oids": ("P-ADCS-ESC13",),
    "gmsa": ("P-GMSAReaders",),
    "pki_obj": ("P-ADCS-ESC5", "A-CAWeakCrypto"),
    "psos": ("A-WeakPSO",),
    "gpos": ("P-GPOWrite",),
    "dc_owner": ("P-DCOwner",),
    "dc_ou": ("P-DCOUACL",),
    "adminsdholder": ("P-AdminSDHolder",),
    "dsheuristics": ("A-AnonymousAccess", "A-DSHeuristicsSDProp", "A-UPNSPNUniqueness", "A-Tombstone"),
    "recyclebin": ("A-RecycleBin",),
    "userpassword": ("S-UserPassword",),
    "laps_schema": ("S-LAPS",),
    "root_groups": ("P-SchemaEnterpriseAdmins",),
    "pwd_meta": ("P-FakePwdChange",),
}


# Rules that match a prefix above but do not use that section (T-ForeignAdmins only reads group memberships)
SECTION_EXEMPT = {"trusts": ("T-ForeignAdmins",)}


def _blocked(rule, failed: set[str]) -> bool:
    lid = getattr(rule, "legacy_id", rule.id)
    return any(lid.startswith(p) and lid not in SECTION_EXEMPT.get(sec, ())
               for sec in failed for p in SECTION_RULES.get(sec, ()))


def _remember_dc_names(model: dict) -> None:
    """Remember the DCs' DNS names – so LDAPS pinning recognises another DC (see pins.check)."""
    try:
        names = sorted({(c.get("dns") or "").lower() for c in model.get("computers", [])
                        if (c.get("is_dc") or c.get("is_rodc")) and c.get("dns")})
        if names:
            db.set_kv("dc_names", ",".join(names))
    except Exception as e:  # noqa: BLE001
        log.debug("dc_names: %s", e)


def evaluate(model: dict) -> tuple[list[dict], dict]:
    ctx = Ctx(model, settings)
    dtype = ctx.domain_type
    failed = set((model.get("meta") or {}).get("failed_sections") or [])
    results = []
    for r in RULES:
        res: dict[str, Any] = {"rule_id": r.id, "category": r.category, "state": "pass", "severity": r.severity,
               "points": 0, "count": 0, "items": [], "note": None}
        if dtype not in r.platforms:
            res.update(state="na", note="na_platform")
            results.append(res)
            continue
        if _blocked(r, failed):
            res.update(state="na", note="na_section")
            results.append(res)
            continue
        try:
            hit = r.check(ctx)
        except NotApplicable as e:
            res.update(state="na", note=str(e) or "na_unknown")
            results.append(res)
            continue
        except Exception as e:  # noqa: BLE001
            log.exception("Rule %s failed", r.id)
            res.update(state="na", note="na_error", items=[{"detail": str(e)[:200]}])
            results.append(res)
            continue
        if isinstance(hit, Hit):
            pts = r.points if hit.points is None else hit.points
            res.update(state="fail", severity=hit.severity or r.severity, points=pts,
                       count=hit.count if hit.count is not None else len(hit.items),
                       items=hit.items[:MAX_ITEMS], note=hit.note)
        results.append(res)
    scores = {c: min(100, sum(x["points"] for x in results if x["category"] == c and x["state"] == "fail"))
              for c in CATEGORIES}
    scores["global"] = max(scores.values()) if scores else 0
    return results, scores


def build_overview(model: dict) -> dict:
    ctx = Ctx(model, settings)
    d = ctx.domain
    users = [u for u in ctx.users if not u.get("is_gmsa")]
    en_users = [u for u in users if u.get("enabled")]
    en_comp = [c for c in ctx.computers if c.get("enabled")]
    active_comp = [c for c in en_comp if not ctx.inactive(c, settings.inactive_days)]
    os_counter = Counter((c.get("os") or "–") for c in active_comp)
    top = os_counter.most_common(8)
    rest = sum(os_counter.values()) - sum(n for _, n in top)
    if rest:
        top.append(("@other", rest))
    priv = []
    for pg in ctx.priv_groups:
        g = pg["group"]
        mem = ctx.members(g)
        priv.append({"name": g.get("sam"), "count": len(mem), "enabled": sum(1 for m in mem if m.get("enabled")),
                     "members": sorted(m["sam"] for m in mem)[:40]})
    sv = model.get("sysvol") or {}
    windows_targets = [c for c in active_comp if not (c.get("is_dc") or c.get("is_rodc"))
                       and classify_os(c.get("os")) not in ("samba", "other")]
    laps = sum(1 for c in windows_targets if c.get("laps"))
    return {
        "fqdn": d.get("fqdn"), "netbios": d.get("netbios"), "sid": d.get("sid"), "dn": d.get("dn"),
        "domain_type": ctx.domain_type, "dc_host": model.get("meta", {}).get("dc_host"),
        "ldap_mode": model.get("meta", {}).get("ldap_mode") or "",
        "domain_level": LEVEL_NAMES.get(d.get("domain_level"), d.get("domain_level")),
        "forest_level": LEVEL_NAMES.get(d.get("forest_level"), d.get("forest_level")),
        "created": fmt_date(d.get("created")), "is_root": d.get("is_root"),
        # "inactive" counts exactly what STL-01 / STL-02 count (without the built-in Administrator, DCs and
        # AZUREADSSOACC$), so overview, diagnostics and the checks never disagree
        "users": {"total": len(users), "enabled": len(en_users),
                  "inactive": sum(1 for u in en_users if u.get("rid") != 500 and ctx.inactive(u, settings.inactive_days))},
        "computers": {"total": len(ctx.computers), "enabled": len(en_comp),
                      "inactive": sum(1 for c in en_comp if not (c.get("is_dc") or c.get("is_rodc"))
                                      and (c.get("sam") or "").upper() != "AZUREADSSOACC$"
                                      and ctx.inactive(c, settings.inactive_days))},
        "groups": len(ctx.groups),
        "admins": len([a for a in ctx.admins if a.get("enabled")]),
        "laps": {"covered": laps, "total": len(windows_targets)},
        "dcs": [{"name": dc.get("dns") or dc["sam"], "os": dc.get("os"), "last_logon": fmt_date(dc.get("last_logon")),
                 "rodc": bool(dc.get("is_rodc"))} for dc in ctx.dcs],
        "os_dist": top,
        "trusts": [{"name": t["name"], "direction": t.get("direction"), "type": t.get("type"),
                    "attributes": t.get("attributes"), "changed": fmt_date(t.get("changed"))}
                   for t in model.get("trusts", [])],
        "policy": d.get("policy", {}), "maq": d.get("maq"),
        "priv_groups": priv,
        "sysvol": {"status": sv.get("status", "disabled"), "error": sv.get("error"),
                   "files": sv.get("files_scanned", 0), "auth": sv.get("auth"),
                   "kerberos_error": sv.get("kerberos_error")},
        "pki_cas": [c.get("name") for c in (model.get("pki") or {}).get("cas", [])],
        "warnings": model.get("meta", {}).get("warnings", []),
        "last_backup": (lambda lb: fmt_date(lb) if hasattr(lb, "year") else lb)((model.get("config") or {}).get("last_backup")),
        "dns_zones": len((model.get("config") or {}).get("dns_zones") or []),
        "demo": bool(model.get("meta", {}).get("demo")),
        "unprivileged": bool(model.get("meta", {}).get("unprivileged")),
        "vendor": model.get("meta", {}).get("vendor") or "",
    }


def _run(scan_id: int, bind_name: str, password: str) -> None:
    t0 = time.time()

    def progress(pct: int, phase: str):
        db.update_progress(scan_id, pct, phase)

    try:
        if settings.demo_mode:
            from . import demo
            for pct, ph in ((5, "phase_domain"), (20, "phase_users"), (40, "phase_computers"), (55, "phase_groups"),
                            (65, "phase_trusts"), (72, "phase_config"), (78, "phase_pki"), (82, "phase_gpo"),
                            (88, "phase_sysvol")):
                progress(pct, ph)
                time.sleep(0.35)
            model = demo.build()
        else:
            from . import ldapsrc, sysvol
            # Check authorisation again (group membership may have been revoked)
            ldapsrc.authenticate(bind_name, password)
            progress(3, "phase_start")
            conn = ldapsrc.open_connection(bind_name, password, keep_ticket=True)
            ticket = getattr(conn, "_samaudit_ticket", None)
            try:
                try:
                    model = ldapsrc.collect(conn, progress)
                    _remember_dc_names(model)
                finally:
                    try:
                        conn.unbind()
                    except Exception:  # noqa: BLE001
                        pass
                progress(88, "phase_sysvol")
                # SMB to the address whose certificate LDAPS has just checked (not a new DNS lookup) – or, with
                # Kerberos, to the DC's name from DC_HOSTS (the ticket is issued for that name; Kerberos checks the DC)
                smb_target = model["meta"].get("dc_addr") or model["meta"]["dc_host"]
                if ticket is None:
                    ticket = sysvol.kerberos_ticket(model["meta"]["dc_host"], bind_name, password)
                krb = {"ccache": ticket.name, "host": model["meta"]["dc_host"]} if ticket is not None else None
                model["sysvol"] = sysvol.scan(smb_target, model["domain"]["fqdn"], bind_name, password,
                                              model.get("gpos", []), model.get("gpo_links", {}), kerberos=krb)
            finally:
                from . import kerberos
                kerberos.destroy_ticket(ticket)
        password = ""  # noqa: F841 – drop the reference as early as possible
        progress(94, "phase_rules")
        results, scores = evaluate(model)
        overview = build_overview(model)
        db.finish_scan(scan_id, scores, overview, results, round(time.time() - t0, 1),
                       overview.get("fqdn") or settings.domain_fqdn)
        db.audit("act_scan_done", detail=code("audit_scan_done", f"#{scan_id}", scores["global"]))
    except Exception as e:  # noqa: BLE001
        log.exception("Scan %s failed", scan_id)
        # stored as a code the interface can explain; the technical details are in the server log (above)
        msg = getattr(e, "code", None) or "technical"
        db.fail_scan(scan_id, msg)
        db.audit("act_scan_error", detail=code("audit_scan_error", f"#{scan_id}", msg))
    finally:
        _scan_lock.release()


def start_scan(user_label: str, bind_name: str, password: str) -> int:
    if not _scan_lock.acquire(blocking=False):
        raise ScanBusy()
    try:
        dtype = settings.domain_type if settings.domain_type != "auto" else (db.get_kv("domain_type") or "auto")
        scan_id = db.create_scan(settings.domain_fqdn or "firma.local", dtype, user_label,
                                 settings.demo_mode)
    except Exception:
        _scan_lock.release()
        raise
    try:
        threading.Thread(target=_run, args=(scan_id, bind_name, password), daemon=True,
                         name=f"scan-{scan_id}").start()
    except Exception:
        db.fail_scan(scan_id, "thread_failed")
        _scan_lock.release()
        raise
    return scan_id
