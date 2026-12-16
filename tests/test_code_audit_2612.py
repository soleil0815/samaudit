# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Die SAMAUDIT-Autoren
"""Code audit 12/2026: confirmed findings, each test fails on the previous version.
(The sign-in tests for port 389 after a certificate are in test_dc_approval_ntlm.py.)"""
from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="samaudit-ca2612-"))

from app import auth, charts, db, diag, ldapseal, pins  # noqa: E402
from app.config import settings  # noqa: E402
from tests.test_code_audit_2611 import _audit_rows, _post  # noqa: E402
from tests.test_dc_approval_ntlm import self_signed  # noqa: E402


def _get(path: str, cookie: str = "", query: str = "") -> dict:
    from app.main import app
    out: dict = {"headers": {}, "body": b""}

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(msg):
        if msg["type"] == "http.response.start":
            out["status"] = msg["status"]
            out["headers"] = {k.decode().lower(): v.decode() for k, v in msg.get("headers", [])}
        elif msg["type"] == "http.response.body":
            out["body"] += msg.get("body", b"")

    headers = [(b"host", b"samaudit.firma.local")]
    if cookie:
        headers.append((b"cookie", cookie.encode()))
    scope = {"type": "http", "method": "GET", "path": path, "raw_path": path.encode(), "query_string": query.encode(),
             "headers": headers, "client": ("203.0.113.7", 50000), "server": ("127.0.0.1", 9400), "scheme": "http",
             "http_version": "1.1", "root_path": ""}
    asyncio.run(app(scope, receive, send))
    out["text"] = out["body"].decode("utf-8", "replace")
    return out


def _session():
    return auth.create("mmuster", "Max Mustermann", "mmuster@firma.local", "mmuster@firma.local",
                       ["SAMAUDIT-Users"], "x", "127.0.0.1")


SCORES = {"global": 50, "stale": 50, "privileged": 50, "trusts": 50, "anomalies": 50}


def _finding(rule: str, state: str) -> dict:
    return {"rule_id": rule, "category": "trusts", "state": state, "severity": "high" if state == "fail" else None,
            "points": 10 if state == "fail" else 0, "count": 1 if state == "fail" else 0, "items": []}


def _scan(states: dict, domain: str = "firma.local", demo: bool = False, overview: dict | None = None) -> int:
    sid = db.create_scan(domain, "windows", "t", demo)
    base = {"fqdn": domain, "users": {"enabled": 1}, "computers": {"enabled": 1}, "dcs": [], "admins": 0}
    db.finish_scan(sid, SCORES, {**base, **(overview or {})}, [_finding(r, s) for r, s in states.items()], 1.0, domain)
    return sid


class Base(unittest.TestCase):
    def setUp(self):
        db.init()
        with db.conn() as c:
            c.execute("DELETE FROM findings")
            c.execute("DELETE FROM scans")
        self._saved = (settings.demo_mode, settings.tls_enabled)
        settings.demo_mode, settings.tls_enabled = False, False

    def tearDown(self):
        settings.demo_mode, settings.tls_enabled = self._saved


class ResolvedAndNew(Base):
    """Logic: a finding that could not be checked is not "resolved", and is not "new" when it comes back."""

    def test_not_checkable_is_not_resolved_and_not_new_afterwards(self):
        from app.main import report_data
        _scan({"TRS-01": "fail"})
        s2 = _scan({"TRS-01": "na"})
        s3 = _scan({"TRS-01": "fail"})
        self.assertEqual([r.id for r in report_data(s2)["resolved"]], [])
        self.assertFalse([f for f in report_data(s3)["fails"] if f["new"]])

    def test_really_resolved_and_really_new(self):
        from app.main import report_data
        _scan({"TRS-01": "fail", "TRS-02": "pass"})
        s2 = _scan({"TRS-01": "pass", "TRS-02": "fail"})
        d = report_data(s2)
        self.assertEqual([r.id for r in d["resolved"]], ["TRS-01"])
        self.assertEqual([f["rule_id"] for f in d["fails"] if f["new"]], ["TRS-02"])

    def test_demo_scans_and_other_domains_are_no_basis(self):
        from app.main import report_data
        _scan({"TRS-01": "fail"}, demo=True)
        _scan({"TRS-01": "fail"}, domain="andere.local")
        s3 = _scan({"TRS-01": "pass"})
        d = report_data(s3)
        self.assertFalse(d["has_prev"])
        self.assertEqual(d["resolved"], [])


class TrendLabels(unittest.TestCase):
    def test_english_axis_shows_month_and_day(self):
        svg = charts.trend([("2026-11-05", 40, 1), ("2026-12-05", 60, 2)], "en")
        self.assertIn(">11-05<", svg)
        self.assertNotIn(">2026-<", svg)
        self.assertIn(">05.12<", charts.trend([("05.11.2026", 40, 1), ("05.12.2026", 60, 2)], "de"))


class TrendOnlySameDomain(Base):
    def test_dashboard_trend_ignores_demo_scans(self):
        _scan({"TRS-01": "fail"}, demo=True)
        _scan({"TRS-01": "fail"})
        _scan({"TRS-01": "fail"})
        s = _session()
        r = _get("/", f"samaudit_sid={s.sid}")
        self.assertEqual(r["status"], 200)
        self.assertEqual(r["text"].count('class="pt"'), 2)


class WebFixes(Base):
    def test_hidden_really_hides(self):
        css = (ROOT / "app/static/app.css").read_text(encoding="utf-8")
        self.assertRegex(css, r"\[hidden\]\s*\{\s*display:\s*none\s*!important")

    def test_narrow_grid_does_not_overflow(self):
        css = (ROOT / "app/static/app.css").read_text(encoding="utf-8")
        self.assertNotIn(".g-2 { grid-template-columns: 1fr; }", css)

    def test_expired_token_on_scan_start_is_explained(self):
        s = _session()
        from app.i18n import t
        r = _get("/", f"samaudit_sid={s.sid}", "e=csrf")
        self.assertIn(t("err_csrf", "de"), r["text"])

    def test_cross_origin_headers(self):
        r = _get("/login")
        self.assertEqual(r["headers"].get("cross-origin-opener-policy"), "same-origin")
        self.assertEqual(r["headers"].get("cross-origin-resource-policy"), "same-origin")
        self.assertEqual(r["headers"].get("cross-origin-embedder-policy"), "require-corp")


class SysvolKerberosReason(Base):
    def test_report_names_why_smb_used_ntlm(self):
        from app import demo, scanner
        from app.i18n import t
        model = demo.build()
        findings, scores = scanner.evaluate(model)
        ov = scanner.build_overview(model)
        ov["sysvol"] = {**(ov.get("sysvol") or {}), "auth": "ntlm", "kerberos_error": "skew"}
        sid = db.create_scan("firma.local", "windows", "t", False)
        db.finish_scan(sid, scores, ov, findings, 1.0, "firma.local")
        s = _session()
        r = _get(f"/report/{sid}", f"samaudit_sid={s.sid}")
        self.assertEqual(r["status"], 200)
        self.assertIn(t("kerberos_reason_skew", "de").split(" – ")[0], r["text"])


class ConfigCheck(unittest.TestCase):
    def test_kerberos_only_is_no_configuration_error(self):
        with mock.patch.multiple(settings, demo_mode=False, ldap_ssl=False, ldap_starttls=False, ldap_allow_plain=False,
                                 ldap_kerberos=True, ldap_ntlm=False):
            self.assertFalse([p for p in settings.validate() if "plain text" in p])
        with mock.patch.multiple(settings, demo_mode=False, ldap_ssl=False, ldap_starttls=False, ldap_allow_plain=False,
                                 ldap_kerberos=False, ldap_ntlm=False):
            self.assertTrue([p for p in settings.validate() if "plain text" in p])


class Approval(Base):
    def setUp(self):
        super().setUp()
        db.delete_pins()
        db.set_kv("pins_pending", "{}")

    def _waiting(self) -> str:
        pins.check("samba.lan [10.0.1.1]", [self_signed("samba.lan")])
        with self.assertRaises(pins.PinPending):
            pins.check("samba.lan [10.0.1.2]", [self_signed("dc2.samba.lan")])
        return pins.pending()["samba.lan [10.0.1.2]"]["fingerprint"]

    def test_old_waiting_entry_never_replaces_a_pin(self):
        fp = self._waiting()
        db.save_pin("samba.lan [10.0.1.2]", "cd" * 32, "CN=dc2", "2030-01-01", False, b"x", "dc2.samba.lan")
        self.assertFalse(pins.approve("samba.lan [10.0.1.2]", "t", fp))
        self.assertEqual(db.get_pin("samba.lan [10.0.1.2]")["fingerprint"], "cd" * 32)
        self.assertEqual(pins.pending(), {})

    def test_web_approval_needs_the_fingerprint_and_discard_is_logged(self):
        self._waiting()
        s = _session()
        ck = f"samaudit_sid={s.sid}"
        from app import ldapsrc
        with mock.patch.object(ldapsrc, "authenticate", return_value=mock.MagicMock()), \
             mock.patch("app.main.recheck", new=mock.AsyncMock(return_value=None)):
            _post("/connection/approve", {"csrf": s.csrf, "host": "samba.lan [10.0.1.2]"}, ck)
            self.assertIsNone(db.get_pin("samba.lan [10.0.1.2]"))
            before = _audit_rows("act_cert_discarded")
            _post("/connection/approve", {"csrf": s.csrf, "host": "samba.lan [10.0.1.2]", "action": "discard"}, ck)
        self.assertEqual(_audit_rows("act_cert_discarded"), before + 1)
        self.assertEqual(pins.pending(), {})


class KerberosSeenSurvivesRestart(Base):
    def test_kept_in_the_database(self):
        ldapseal.reset_state()
        ldapseal.remember_seen(ldapseal.SEEN_LDAP, "DC01.firma.local")
        self.assertIn("dc01.firma.local", db.get_kv(ldapseal.SEEN_LDAP))
        # a new process only has the database
        self.assertTrue(ldapseal.kerberos_seen("dc01.firma.local"))
        self.assertIn("kerberos_dcs", diag.KV_POLICY)
        self.assertEqual(diag.KV_POLICY["kerberos_dcs"], "sensitive")


class KerberosSeenAfterRestartAndReset(Base):
    def test_no_ntlm_after_restart_and_reset_forgets(self):
        from app import kerberos as krb
        ldapseal.reset_state()
        db.set_kv(ldapseal.SEEN_LDAP, "dc01.firma.local")      # written by an earlier process
        made = []
        with mock.patch.object(krb, "new_ticket", side_effect=OSError("port 88 blocked")), \
             mock.patch.object(krb, "destroy_ticket"), mock.patch.object(krb, "credential_error", return_value=None), \
             mock.patch.object(ldapseal, "_client_context", side_effect=lambda *a: made.append(a)):
            with self.assertRaises(ldapseal.SealError):
                ldapseal._start("pw", "dc01.firma.local",
                                {"principal": "anna@FIRMA.LOCAL", "target": "dc01.firma.local"}, "FIRMA\\anna")
        self.assertEqual(made, [], "no NTLM context")
        ldapseal.forget_seen("dc01.firma.local [10.0.10.1]")
        self.assertFalse(ldapseal.kerberos_seen("dc01.firma.local"))


class DiagOlderScanDc(Base):
    def test_dc_of_an_older_scan_is_replaced(self):
        _scan({"TRS-01": "fail"}, overview={"fqdn": "firma.local", "dc_host": "ad-alt.corp-intern.de",
                                           "sysvol": {"status": "error",
                                                      "error": "SMB Kerberos to ad-alt.corp-intern.de not possible"}})
        _scan({"TRS-01": "fail"}, overview={"fqdn": "firma.local", "dc_host": "dc01.firma.local"})
        pkg = diag.build(probe=False)
        import json
        self.assertNotIn("corp-intern", json.dumps(pkg))


class TrustModeIsNotChecked(unittest.TestCase):
    def test_trust_mode_is_not_shown_as_checked(self):
        import types

        from app import ldapsrc
        from tests.test_dc_approval_ntlm import _ldap3_standin
        conn = types.SimpleNamespace(socket=types.SimpleNamespace(getpeername=lambda: ("10.0.10.1", 636)))
        db.init()
        db.delete_pins()
        with mock.patch.dict(sys.modules, _ldap3_standin()), \
             mock.patch.object(ldapsrc, "_targets", lambda: [("dc1.firma.local", "dc1.firma.local", "dc1.firma.local")]), \
             mock.patch.object(ldapsrc, "_connect", lambda *a, **k: conn), \
             mock.patch.multiple(settings, ldap_cert_mode="trust", ldap_ssl=True, ldap_port=636):
            c = ldapsrc.open_connection("u@firma.local", "pw")
        self.assertEqual(c._samaudit_mode, "ldaps_unchecked")
        from app.i18n import T
        self.assertIn("ldap_mode_ldaps_unchecked", T)


class CooldownVisible(unittest.TestCase):
    def test_last_round_is_checked_and_fallback_is_annotated(self):
        sh = (ROOT / "tools/update-locks.sh").read_text(encoding="utf-8")
        self.assertIn("for round in 1 2 3 4", sh)
        self.assertEqual(sh.count("::warning title=Cooldown::"), 2)


class LogicRules(unittest.TestCase):
    """Logic audit 12/2026: no double counting, "not checkable" only where data is really missing."""

    @staticmethod
    def _rule(legacy: str):
        from app.rules import RULES
        return next(r for r in RULES if getattr(r, "legacy_id", r.id) == legacy)

    def _model(self):
        import copy

        from app import demo
        return copy.deepcopy(demo.build())

    def test_broad_group_in_domain_admins_is_listed_once_under_domain_admins(self):
        from app.analysis import Ctx
        m = self._model()
        dn = m["domain"]["dn"]
        da = next(g for g in m["groups"] if g.get("rid") == 512)
        da["members"] = list(da["members"]) + [f"CN=S-1-5-11,CN=ForeignSecurityPrincipals,{dn}"]
        hit = self._rule("P-BroadGroupInAdmins").check(Ctx(m, settings))
        adm = next(g for g in m["groups"] if g.get("rid") == 544)
        groups = [i["group"] for i in hit.items if "Authenti" in str(i["principal"]) or "S-1-5-11" in str(i["principal"])]
        self.assertIn(da.get("sam"), groups)
        self.assertNotIn(adm.get("sam"), groups, "not a second time under Administrators (via Domain Admins)")

    def test_foreign_principal_listed_once(self):
        from app.analysis import Ctx
        m = self._model()
        dn = m["domain"]["dn"]
        da = next(g for g in m["groups"] if g.get("rid") == 512)
        foreign = "S-1-5-21-1111111111-2222222222-3333333333-1105"
        da["members"] = list(da["members"]) + [f"CN={foreign},CN=ForeignSecurityPrincipals,{dn}"]
        hit = self._rule("T-ForeignAdmins").check(Ctx(m, settings))
        self.assertEqual([i["group"] for i in hit.items if i["principal"] == foreign], [da.get("sam")])

    def test_trs06_stays_checkable_without_trusts(self):
        from app import scanner
        m = self._model()
        m["meta"]["failed_sections"] = ["trusts"]
        f, _ = scanner.evaluate(m)
        self.assertNotEqual(next(x for x in f if x["rule_id"] == "TRS-06")["state"], "na")
        self.assertEqual(next(x for x in f if x["rule_id"] == "TRS-01")["state"], "na")

    def test_dc_gpo_checks_do_not_need_site_links(self):
        from app import scanner
        m = self._model()
        base, _ = scanner.evaluate(m)
        m["meta"]["failed_sections"] = ["site_links"]
        f, _ = scanner.evaluate(m)
        before = {x["rule_id"] for x in base if x["state"] != "na"}
        after = {x["rule_id"] for x in f if x["state"] != "na"}
        lost = before - after
        # only checks over all linked GPOs (scope "all") may become "not checkable"
        self.assertLessEqual(len(lost), 11, lost)     # before: these plus 21 checks of the DC path (11 since ANM-49)
        m["meta"]["failed_sections"] = ["dc_ou"]
        f, _ = scanner.evaluate(m)
        self.assertGreater(len(before - {x["rule_id"] for x in f if x["state"] != "na"}), len(lost))

    def test_failed_sections_of_2_5_1_are_not_a_pass(self):
        # 2.5.1: AdminSDHolder, dSHeuristics, DC OU → "not checkable" (was only tested for PKI/gMSA/trusts)
        from app import scanner
        from app.rules import canonical_id
        for section, legacy in (("adminsdholder", "P-AdminSDHolder"), ("dsheuristics", "A-AnonymousAccess"),
                                ("dc_ou", "P-DCOUACL")):
            m = self._model()
            m["meta"]["failed_sections"] = [section]
            f, _ = scanner.evaluate(m)
            self.assertEqual(next(x for x in f if x["rule_id"] == canonical_id(legacy))["state"], "na", section)

    def test_overview_counts_like_the_checks(self):
        from app import demo, scanner
        m = demo.build()
        ov = scanner.build_overview(m)
        f, _ = scanner.evaluate(m)
        stl02 = next(x for x in f if x["rule_id"] == "STL-02")
        stl01 = next(x for x in f if x["rule_id"] == "STL-01")
        self.assertEqual(ov["computers"]["inactive"], stl02["count"])
        self.assertEqual(ov["users"]["inactive"], stl01["count"])

    def test_no_unused_ldap_reads_left(self):
        src = (ROOT / "app/ldapsrc.py").read_text(encoding="utf-8")
        self.assertNotIn('safe("schema"', src)
        self.assertNotIn('out["sites"]', src)


class DemoLeavesNoTrace(Base):
    def test_demo_sign_in_does_not_store_the_domain_type(self):
        db.set_kv("domain_type", "")
        settings.demo_mode = True
        with mock.patch.object(settings, "domain_type", "auto"):
            r = _get("/login")
            tok = r["headers"].get("set-cookie", "").split("samaudit_lt=")[1].split(";")[0]
            res = _post("/login", {"username": "demo", "password": "demo", "csrf_token": tok}, f"samaudit_lt={tok}")
        self.assertEqual(res["headers"].get("location"), "/", "signed in")
        self.assertEqual(db.get_kv("domain_type") or "", "")


class DashboardAfterDelete(Base):
    def test_overview_works_when_the_latest_report_was_just_deleted(self):
        # 2.1.1: the overview crashed when the newest report had just been deleted
        _scan({"TRS-01": "fail"})
        s2 = _scan({"TRS-01": "fail"})
        db.delete_scan(s2)
        s = _session()
        self.assertEqual(_get("/", f"samaudit_sid={s.sid}")["status"], 200)


class UsabilityTexts(Base):
    def test_activity_log_in_the_readers_language(self):
        from app.i18n import audit_text, code
        d = code("audit_further_address", "firma.local [10.0.10.7]", "dc02.firma.local")
        self.assertEqual(audit_text(d, "en"), "firma.local [10.0.10.7]: further address, dc02.firma.local")
        self.assertIn("weitere Adresse", audit_text(d, "de"))
        self.assertIn("password", audit_text("bad_credentials", "en").lower())
        self.assertEqual(audit_text("CN=x bis 2027", "en"), "CN=x bis 2027", "entries of older versions as they are")
        self.assertIn("Technical error", audit_text(code("audit_scan_error", "#4", "technical"), "en"))

    def test_scan_error_is_a_code_not_exception_text(self):
        from app import scanner
        sid = db.create_scan("firma.local", "windows", "t", False)
        boom = OSError("connection reset by 10.0.10.1")
        with mock.patch("app.ldapsrc.open_connection", side_effect=boom), mock.patch.object(settings, "demo_mode", False):
            try:
                scanner._scan_lock.acquire()
                scanner._run(sid, "u@firma.local", "pw")
            finally:
                if scanner._scan_lock.locked():
                    scanner._scan_lock.release()
        self.assertEqual(db.get_scan(sid)["error"], "technical")

    def test_section_warning_is_translated(self):
        from app.i18n import code, tv
        self.assertIn("not readable", tv(code("warn_section", "trusts"), "en"))

    def test_english_commands_have_english_placeholders(self):
        from app.i18n import code_text
        self.assertEqual(code_text("Set-ADUser <Konto> -Replace x", "en"), "Set-ADUser <account> -Replace x")
        self.assertEqual(code_text("Set-ADUser <Konto>", "de"), "Set-ADUser <Konto>")


class SignInFlow(Base):
    def _token(self, query=""):
        r = _get("/login", query=query)
        return r, r["headers"].get("set-cookie", "").split("samaudit_lt=")[1].split(";")[0]

    def test_user_name_stays_and_wanted_page_is_kept(self):
        settings.demo_mode = True
        r = _get("/report/7")
        self.assertIn("next=%2Freport%2F7", r["headers"].get("location", ""))
        _r, tok = self._token("next=/report/7")
        res = _post("/login", {"username": "anna", "password": "x", "csrf_token": tok, "next": "/report/7"},
                    f"samaudit_lt={tok}")
        self.assertIn("next=%2Freport%2F7", res["headers"]["location"])
        self.assertIn("samaudit_lu=anna", res["headers"].get("set-cookie", ""))
        page = _get("/login", "samaudit_lu=anna", "e=bad_credentials&next=/report/7")
        self.assertIn('value="anna"', page["text"])
        self.assertIn('name="next" value="/report/7"', page["text"])
        _r, tok = self._token()
        ok = _post("/login", {"username": "demo", "password": "demo", "csrf_token": tok, "next": "/report/7"},
                   f"samaudit_lt={tok}")
        self.assertEqual(ok["headers"]["location"], "/report/7")
        _r, tok = self._token()
        evil = _post("/login", {"username": "demo", "password": "demo", "csrf_token": tok, "next": "//evil.example"},
                     f"samaudit_lt={tok}")
        self.assertEqual(evil["headers"]["location"], "/")

    def test_user_name_outside_latin1(self):
        settings.demo_mode = True
        _r, tok = self._token()
        res = _post("/login", {"username": "Łukasz", "password": "x", "csrf_token": tok}, f"samaudit_lt={tok}")
        self.assertEqual(res["status"], 303)
        cookie = res["headers"]["set-cookie"].split("samaudit_lu=")[1].split(";")[0]
        page = _get("/login", f"samaudit_lu={cookie}", "e=bad_credentials")
        self.assertIn('value="Łukasz"', page["text"])

    def test_error_page_has_the_security_headers(self):
        import asyncio

        from starlette.requests import Request as _Req

        from app import main
        req = _Req({"type": "http", "method": "GET", "path": "/", "headers": [], "query_string": b"",
                    "client": ("203.0.113.7", 1), "server": ("x", 1), "scheme": "http", "root_path": ""})
        resp = asyncio.run(main._server_error(req, RuntimeError("x")))
        self.assertEqual(resp.status_code, 500)
        self.assertIn("frame-ancestors 'none'", resp.headers.get("content-security-policy", ""))
        self.assertEqual(resp.headers.get("cache-control"), "no-store")

    def test_unknown_page_has_the_normal_layout(self):
        r = _get("/gibt-es-nicht")
        self.assertEqual(r["status"], 404)
        self.assertIn("<html", r["text"])
        self.assertIn("Seite gibt es nicht", r["text"])


class ConnectionTest(Base):
    def test_demo_results_on_the_connection_page(self):
        settings.demo_mode = True
        s = _session()
        before = _audit_rows("act_conn_test")
        bad = _post("/connection/test", {"csrf": "wrong"}, f"samaudit_sid={s.sid}")
        self.assertEqual(bad["status"], 400)
        self.assertEqual(_audit_rows("act_conn_test"), before)
        r = _post("/connection/test", {"csrf": s.csrf}, f"samaudit_sid={s.sid}")
        self.assertEqual((r["status"], r["headers"]["location"]), (303, "/connection?test=1#test"), "redirect after POST")
        self.assertEqual(_audit_rows("act_conn_test"), before + 1)
        page = _get("/connection", f"samaudit_sid={s.sid}", "test=1")
        self.assertIn("ct-table", page["text"])

    def test_repeated_clicks_get_the_last_result(self):
        from app import conntest
        conntest._last.clear()
        calls = []
        with mock.patch.object(conntest, "_one", side_effect=lambda h: calls.append(h) or {"host": h, "items": []}), \
             mock.patch.multiple(settings, demo_mode=False, dc_hosts=["dc01.firma.local"]):
            self.assertTrue(conntest.run()[1])
            self.assertFalse(conntest.run()[1])
        self.assertEqual(calls, ["dc01.firma.local"])
        conntest._last.clear()

    def test_another_dc_behind_the_name_is_no_alarm(self):
        from app import conntest, pins
        from tests.test_dc_approval_ntlm import self_signed
        db.delete_pins()
        pins.check("samba.lan [10.0.1.1]", [self_signed("samba.lan")])
        with mock.patch("ssl.SSLContext.wrap_socket"), mock.patch("socket.create_connection"), \
             mock.patch.object(pins, "peer_chain", return_value=[self_signed("dc2.samba.lan")]), \
             mock.patch.object(settings, "ldap_cert_mode", "auto"):
            item = conntest._certificate("samba.lan", "10.0.1.2", "samba.lan [10.0.1.2]")
        self.assertEqual((item["state"], item["hint"]), ("info", "ct_hint_cert_other_dc"))

    def test_one_dc_states_and_hints(self):
        import socket as _s

        from app import conntest
        with mock.patch.object(_s, "getaddrinfo", return_value=[(2, 1, 6, "", ("10.0.10.10", 0))]), \
             mock.patch.object(conntest, "_port", side_effect=lambda a, p: "refused" if p in (636, 88) else "ok"), \
             mock.patch.object(conntest, "_clock", return_value=conntest._item("ct_clock", "ok", "3 s")), \
             mock.patch.multiple(settings, ldap_kerberos=True, smb_checks=True):
            r = conntest._one("dc01.firma.local")
        by = {i["key"]: i for i in r["items"]}
        self.assertEqual(by["ct_port_636"]["state"], "warn")
        self.assertEqual(by["ct_port_88"]["hint"], "ct_hint_88")
        self.assertEqual(by["ct_port_445"]["state"], "ok")
        self.assertNotIn("ct_cert", by, "no certificate check without port 636")
        self.assertEqual(conntest.summary([r]), "warn")
        with mock.patch.object(_s, "getaddrinfo", side_effect=OSError("no name")):
            r = conntest._one("dc09.firma.local")
        self.assertEqual([(i["key"], i["state"]) for i in r["items"]], [("ct_dns", "fail")])

    def test_changed_certificate_is_a_problem_and_nothing_is_pinned(self):
        from app import conntest, pins
        from tests.test_dc_approval_ntlm import self_signed
        db.delete_pins()
        pins.check("dc01.firma.local", [self_signed("dc01.firma.local")])
        other = self_signed("dc01.firma.local")
        with mock.patch("ssl.SSLContext.wrap_socket"), mock.patch("socket.create_connection"), \
             mock.patch.object(pins, "peer_chain", return_value=[other]), mock.patch.object(settings, "ldap_cert_mode", "auto"):
            item = conntest._certificate("dc01.firma.local", "10.0.10.10", "dc01.firma.local")
        self.assertEqual((item["state"], item["hint"]), ("fail", "ct_hint_cert_changed"))
        self.assertEqual(len(db.list_pins()), 1, "the test never pins or replaces")

    def test_tls_at_least_1_2(self):
        import ssl

        from app import conntest
        for v in (False, True):
            self.assertEqual(conntest._context(v).minimum_version, ssl.TLSVersion.TLSv1_2)

    def test_server_commands_are_folded_away(self):
        from app.i18n import ops, t
        html = str(ops(t("err_cert_changed", "en"), "en"))
        self.assertIn("<details", html)
        self.assertIn("docker exec samaudit python -m app.pins reset", html)
        self.assertEqual(str(ops("<b>x</b>", "de")), "&lt;b&gt;x&lt;/b&gt;")


class SupplyChain(unittest.TestCase):
    def test_new_files_for_an_unchanged_version_are_reported(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import lockutil
        old = "foo==1.0 \\\n    --hash=sha256:" + "a" * 64 + "\n"
        new = old.rstrip("\n") + " \\\n    --hash=sha256:" + "b" * 64 + "\n"
        self.assertEqual(lockutil.new_hashes(old, new), ["foo==1.0: 1 new file(s)"])
        self.assertEqual(lockutil.new_hashes(old, old), [])
        sh = (ROOT / "tools/update-locks.sh").read_text(encoding="utf-8")
        self.assertIn("lockutil.py new-hashes", sh)

    def test_debian_snapshot_never_goes_back(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import lockutil
        self.assertEqual(lockutil.later_snapshot("20261203T000000Z", "20261128T000000Z"), "20261203T000000Z")
        self.assertEqual(lockutil.later_snapshot("20261123T190000Z", "20261128T000000Z"), "20261128T000000Z")
        self.assertIn("later-snapshot", (ROOT / "tools/update-locks.sh").read_text(encoding="utf-8"))

    def test_latest_upload_counts(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import inspect

        import lockutil
        self.assertIn("return max(", inspect.getsource(lockutil.uploaded_on_pypi))

    def test_daily_check_is_strict_and_relock_only_for_the_affected_kind(self):
        import yaml
        wf = yaml.safe_load((ROOT / ".github/workflows/scan-published.yml").read_text(encoding="utf-8"))
        steps = [s for j in wf["jobs"].values() for s in j.get("steps", [])]
        self.assertEqual([s.get("env", {}).get("TRIVY_STRICT") for s in steps if s.get("id") == "trivy"], ["1"])
        su = yaml.safe_load((ROOT / ".github/workflows/security-update.yml").read_text(encoding="utf-8"))
        relock = {s.get("id"): s for s in su["jobs"]["prepare"]["steps"]}["relock"]["run"]
        self.assertIn("blocking-kinds.txt", relock)
        self.assertIn('COOLDOWN_DEBIAN_DAYS="$deb"', relock)

    def test_trivy_names_the_kind_of_package(self):
        from tests.test_pipeline import TrivyGate
        g = TrivyGate("test_clean_passes")
        r = g.run_gate(3)
        self.assertEqual(r.returncode, 1)
        # the stand-in report has no "Class": counted as "other" (cooldown lifted for both kinds)
        self.assertEqual((g.tmp / "trivy-report" / "blocking-kinds.txt").read_text().split(), ["other"])


class ZapRules(unittest.TestCase):
    def test_rules_file_has_reasons(self):
        prev = ""
        for line in (ROOT / ".zap/rules.tsv").read_text(encoding="utf-8").splitlines():
            if line and not line.startswith("#"):
                rid, action, arg = line.split("\t")
                self.assertTrue(rid.isdigit() and action in ("IGNORE", "OUTOFSCOPE"))
                # IGNORE carries its reason, OUTOFSCOPE (only some URLs) has it in the comment line above
                self.assertTrue(len(arg) > 20 if action == "IGNORE" else prev.startswith(f"# {rid} "))
            prev = line


if __name__ == "__main__":
    unittest.main()
