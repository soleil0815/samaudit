# SPDX-License-Identifier: AGPL-3.0-or-later
"""Self-tests for the 2.8 checks: Group Policies switching off the new NTLM protections (NTLM signing,
NTLMv1 single sign-on block) incl. GPP registry items, and the fake password change of privileged accounts."""
from __future__ import annotations

import copy
import os
import sys
import tempfile
import types
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="samaudit-rules-"))

from app import demo, ldapsrc, sysvol  # noqa: E402
from app.adutil import now_utc  # noqa: E402
from app.analysis import Ctx  # noqa: E402
from app.config import settings  # noqa: E402
from app.ldapsrc import Entry  # noqa: E402
from app.rules import RULES, NotApplicable, canonical_id  # noqa: E402
from app.sysvol import parse_gpp_registry  # noqa: E402

BASE = demo.build()
GPO = "{0B7E3A55-3C1D-4E8B-A0D2-6F4C2B1E9D80}"
DEFAULT_DOMAIN_POLICY = "{31B2F340-016D-11D2-945F-00C04FB984F9}"
UNLINKED = "{11111111-2222-3333-4444-555555555555}"
MSV = "system\\currentcontrolset\\control\\lsa\\msv1_0\\"


def rule(rule_id: str):
    return next(r for r in RULES if canonical_id(r.id) == rule_id)


def run(rule_id: str, model: dict):
    return rule(rule_id).check(Ctx(model, settings))


def clean() -> dict:
    """Demo domain without the 2.8 findings (no GPP exception, real password changes only)."""
    m = copy.deepcopy(BASE)
    m["sysvol"]["gppreg"] = {}
    for u in m["users"]:
        if u.get("pwd_meta"):
            u["pwd_meta"]["unicodepwd"] = u["pwd_meta"]["pwdlastset"]
    return m


def gpp(m: dict, name: str, value, guid: str = GPO, **kw) -> dict:
    it = {"key": MSV + name.lower(), "value": value, "action": "U", "disabled": False, "filtered": False}
    it.update(kw)
    m["sysvol"].setdefault("gppreg", {}).setdefault(guid, []).append(it)
    return m


def xml(body: str, header: str = '<?xml version="1.0" encoding="utf-8"?>') -> bytes:
    return (header + '<RegistrySettings clsid="{A3CCFC41-DFDB-43a5-8D26-0FE8B954DA51}">' + body
            + "</RegistrySettings>").encode("utf-8")


def reg(name: str, value: str, hive: str = "HKEY_LOCAL_MACHINE", action: str = "U", typ: str = "REG_DWORD",
        extra: str = "", inner: str = "") -> str:
    return (f'<Registry clsid="{{9CD4B2F4-923D-47f5-A062-E897DD1DAD50}}" name="{name}" {extra}>'
            f'<Properties action="{action}" hive="{hive}" key="SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0" '
            f'name="{name}" type="{typ}" value="{value}"/>{inner}</Registry>')


class Catalogue(unittest.TestCase):
    def test_two_new_checks_with_numbers(self):
        ids = {canonical_id(r.id) for r in RULES}
        self.assertIn("ANM-49", ids)
        self.assertIn("PRV-42", ids)
        self.assertEqual(len(RULES), 120)

    def test_no_rule_crashes_on_demo(self):
        from app.scanner import evaluate
        results, _ = evaluate(copy.deepcopy(BASE))
        self.assertEqual([r["rule_id"] for r in results if r["note"] == "na_error"], [])
        by = {r["rule_id"]: r for r in results}
        self.assertEqual(by["ANM-49"]["state"], "fail")
        self.assertEqual(by["PRV-42"]["state"], "fail")

    def test_clean_domain_has_no_2_8_findings(self):
        self.assertIsNone(run("ANM-49", clean()))
        self.assertIsNone(run("PRV-42", clean()))

    def test_texts_and_columns_translated(self):
        from app.i18n import T
        for key in ("v_ntlm_client_unsigned", "v_ntlm_client_unsigned_filtered", "v_ntlm_server_nosign",
                    "v_ntlm_server_nosign_filtered", "v_ntlmv1_sso_allowed", "v_ntlmv1_sso_allowed_filtered",
                    "v_fake_pwd", "na_pwd_meta", "col_source", "col_pwd_changed"):
            self.assertTrue(T[key]["de"] and T[key]["en"], key)

    def test_diag_knows_the_item_keys(self):
        from app.diag import ITEM_KEYS
        self.assertEqual(ITEM_KEYS["source"], "safe")
        self.assertEqual(ITEM_KEYS["pwd_changed"], "safe")

    def test_ntlmv1_text_uses_the_real_value_name(self):
        r = next(x for x in RULES if getattr(x, "legacy_id", x.id) == "A-NTLMv1")
        text = r.desc["de"] + r.desc["en"] + r.fix["de"] + r.fix["en"]
        self.assertIn("BlockNtlmv1SSO", text)
        self.assertNotIn("BlockNtlmSSO", text)


class GppRegistryParser(unittest.TestCase):
    def test_dword_is_hex(self):
        out = parse_gpp_registry(xml(reg("ClientAllowUnsignedNtlm", "00000001")))
        self.assertEqual(out, [{"key": MSV + "clientallowunsignedntlm", "value": 1, "type": "REG_DWORD",
                                "action": "U", "disabled": False, "filtered": False}])
        self.assertEqual(parse_gpp_registry(xml(reg("X", "0000001a")))[0]["value"], 26)

    def test_utf8_bom_and_utf16(self):
        body = '<RegistrySettings>' + reg("BlockNtlmv1SSO", "00000000") + '</RegistrySettings>'
        self.assertEqual(parse_gpp_registry(b"\xef\xbb\xbf" + body.encode())[0]["value"], 0)
        u16 = ('<?xml version="1.0" encoding="utf-16"?>' + body).encode("utf-16")
        self.assertEqual(parse_gpp_registry(u16)[0]["value"], 0)

    def test_hkcu_and_default_values_skipped(self):
        out = parse_gpp_registry(xml(reg("A", "1", hive="HKEY_CURRENT_USER") + reg("", "1")))
        self.assertEqual(out, [])

    def test_disabled_filtered_and_collections(self):
        body = (reg("A", "1", extra='disabled="1"')
                + reg("B", "1", inner='<Filters><FilterComputer bool="AND" not="0" type="NETBIOS" name="PC-0001"/>'
                                      '</Filters>')
                + '<Collection clsid="{53B533F5-224C-47e3-B01B-CA3B3F3FF4BF}" name="x" disabled="1">'
                + '<Collection name="y">' + reg("C", "1") + '</Collection></Collection>'
                + '<Collection name="z"><Filters><FilterGroup name="FIRMA\\Gruppe"/></Filters>'
                + reg("D", "1") + '</Collection>')
        out = {i["key"].rsplit("\\", 1)[1]: i for i in parse_gpp_registry(xml(body))}
        self.assertTrue(out["a"]["disabled"])
        self.assertTrue(out["b"]["filtered"])
        self.assertTrue(out["c"]["disabled"], "disabled collection disables nested items")
        self.assertTrue(out["d"]["filtered"], "filters of a collection apply to its items")
        self.assertFalse(out["d"]["disabled"])

    def test_delete_action_kept_for_the_rule(self):
        self.assertEqual(parse_gpp_registry(xml(reg("A", "1", action="D")))[0]["action"], "D")

    def test_dtd_and_garbage_refused(self):
        bomb = (b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]>'
                b'<RegistrySettings>&b;</RegistrySettings>')
        self.assertIsNone(parse_gpp_registry(bomb))
        self.assertIsNone(parse_gpp_registry(bomb.decode().replace('version="1.0"', 'version="1.0" encoding="utf-16"')
                                             .encode("utf-16")), "DTD also refused in UTF-16 files")
        self.assertIsNone(parse_gpp_registry(b"<RegistrySettings><Registry"))
        self.assertIsNone(parse_gpp_registry(b"\x00\x01binary"))

    def test_bad_number_does_not_crash(self):
        self.assertIsNone(parse_gpp_registry(xml(reg("A", "zz")))[0]["value"])

    def test_scan_stores_items_and_marks_unparsable_gpo(self):
        files = {
            r"\\dc\SYSVOL\firma.local\Policies\{A}\GPT.INI": b"[General]",
            r"\\dc\SYSVOL\firma.local\Policies\{A}\Machine\Preferences\Registry\Registry.xml":
                xml(reg("ClientAllowUnsignedNtlm", "00000001")),
            r"\\dc\SYSVOL\firma.local\Policies\{B}\GPT.INI": b"[General]",
            r"\\dc\SYSVOL\firma.local\Policies\{B}\Machine\Preferences\Registry\Registry.xml": b"<broken",
            r"\\dc\SYSVOL\firma.local\Policies\{D}\GPT.INI": b"[General]",
            r"\\dc\SYSVOL\firma.local\Policies\{D}\Machine\Preferences\Registry\Registry.xml":
                xml(reg("Filler", "00000000", extra='descr="' + "x" * 2_100_000 + '"')
                    + reg("ServerRequireNtlmSign", "00000000")),
            r"\\dc\SYSVOL\firma.local\Policies\{C}\GPT.INI": b"[General]",
            r"\\dc\SYSVOL\firma.local\Policies\{C}\User\Preferences\Registry\Registry.xml":
                xml(reg("ClientAllowUnsignedNtlm", "00000001")),
        }
        lower = {k.lower(): v for k, v in files.items()}

        class Fh:
            def __init__(self, data):
                self.data = data

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n=-1):
                return self.data if n is None or n < 0 else self.data[:n]

        def open_file(p, mode="rb"):
            if p.lower() not in lower:
                raise FileNotFoundError(p)
            return Fh(lower[p.lower()])

        def isdir(p):
            pl = p.lower().rstrip("\\") + "\\"
            return any(k.startswith(pl) for k in lower)

        def walk(p):
            pl = p.lower().rstrip("\\") + "\\"
            dirs: dict[str, list[str]] = {}
            for k, orig in ((k, k0) for k0 in files for k in [k0.lower()]):
                if k.startswith(pl):
                    d, f = orig.rsplit("\\", 1)
                    dirs.setdefault(d, []).append(f)
            for d, fs in dirs.items():
                yield d, [], fs

        def scandir(p):
            names = sorted({k[len(p) + 1:].split("\\", 1)[0] for k in files if k.lower().startswith(p.lower() + "\\")})
            return iter([types.SimpleNamespace(name=n, is_dir=lambda: True) for n in names])

        fake = types.ModuleType("smbclient")
        fake.register_session = lambda server, **kw: None
        fake.scandir = scandir
        fake.delete_session = lambda s: None
        fake.reset_connection_cache = lambda **kw: None
        fake.walk = walk
        fake.open_file = open_file
        fake_path = types.ModuleType("smbclient.path")
        fake_path.isdir = isdir
        fake_path.isfile = lambda p: p.lower() in lower
        fake.path = fake_path
        with mock.patch.dict(sys.modules, {"smbclient": fake, "smbclient.path": fake_path}), \
             mock.patch.object(settings, "smb_checks", True), mock.patch.object(settings, "ldap_ntlm", True):
            res = sysvol.scan("dc", "firma.local", "u@firma.local", "pw", [], {})
        self.assertEqual(res["status"], "ok", res.get("error"))
        self.assertEqual([i["value"] for i in res["gppreg"]["{A}"]], [1])
        self.assertEqual([i["value"] for i in res["gppreg"]["{D}"]], [0, 0],
                         "files over the 2 MB default read limit are read whole (review finding)")
        self.assertIn("{B}", res["gppreg_errors"], "unparsable Registry.xml: not checkable, never 'not set'")
        self.assertNotIn("{B}", res["unreadable_gpos"], "the GPO's other settings stay checkable (review finding)")
        self.assertEqual([(i["scope"], i["value"]) for i in res["gppreg"]["{C}"]], [("user", 1)],
                         "user part: HKLM items running as SYSTEM are kept (review finding)")


class ReviewFindings(unittest.TestCase):
    """Findings of the independent review – each test fails on the first 2.8.0 draft."""

    def test_unparsable_registry_xml_only_blocks_anm49(self):
        from app.scanner import evaluate
        m = clean()
        m["sysvol"]["gppreg_errors"] = [DEFAULT_DOMAIN_POLICY]
        res = {r["rule_id"]: r for r in evaluate(m)[0]}
        self.assertEqual(res["ANM-49"]["state"], "na")
        self.assertNotEqual(res["ANM-17"]["state"], "na", "other GPO checks stay checkable")

    def test_item_cap_makes_file_not_evaluable(self):
        with mock.patch.object(sysvol, "MAX_GPP_REG_ITEMS", 2):
            self.assertIsNone(parse_gpp_registry(xml(reg("A", "1") + reg("B", "1") + reg("C", "1"))))
            self.assertEqual(len(parse_gpp_registry(xml(reg("A", "1") + reg("B", "1")))), 2)

    def test_dtd_refused_by_expat_even_without_the_regex(self):
        import re
        with mock.patch.object(sysvol, "_XML_DTD", re.compile(r"(?!x)x")):
            self.assertIsNone(parse_gpp_registry(
                b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa">]><RegistrySettings>&a;</RegistrySettings>'))

    def test_reg_sz_ignored(self):
        self.assertIsNone(run("ANM-49", gpp(clean(), "ClientAllowUnsignedNtlm", "1", type="REG_SZ")))

    def test_user_part_items_running_as_system(self):
        m = gpp(clean(), "ClientAllowUnsignedNtlm", 1, scope="user")
        hit = run("ANM-49", m)
        self.assertEqual(hit.items[0]["source"], "GPP Registry.xml (User)")
        for g in m["gpos"]:
            if g["guid"].upper() == GPO:
                g["flags"] = 1                                  # user part disabled
        self.assertIsNone(run("ANM-49", m))
        out = parse_gpp_registry(xml(reg("A", "1", extra='userContext="1"') + reg("B", "1")), user_part=True)
        self.assertEqual([i["key"].rsplit("\\", 1)[1] for i in out], ["b"])

    def test_uncovered_privileged_account_is_not_a_pass(self):
        m = clean()
        admin(m)["pwd_meta"] = None                             # e.g. beyond the cap or primaryGroupID only
        with self.assertRaises(NotApplicable):
            run("PRV-42", m)
        a = admin(m, "adm.weber")
        a["pwd_meta"]["unicodepwd"] = now_utc() - timedelta(days=500)
        hit = run("PRV-42", m)
        self.assertEqual(hit.note, "@n_pwd_meta_partial")

    def test_collector_covers_primary_group_and_dnsadmins(self):
        D = "DC=firma,DC=local"
        users = [{"dn": f"CN=pg,{D}", "enabled": True, "admin_count": 0, "is_gmsa": False, "primary_gid": 512},
                 {"dn": f"CN=dns,{D}", "enabled": True, "admin_count": 0, "is_gmsa": False, "primary_gid": 513}]
        groups = [{"dn": f"CN=DnsAdmins,CN=Users,{D}", "sam": "DnsAdmins", "rid": 1101, "members": [f"CN=dns,{D}"]}]
        with mock.patch.object(ldapsrc, "base_entry", lambda *a, **k: Entry("x", {})):
            out = ldapsrc._collect_pwd_meta(None, users, groups)
        self.assertEqual(sorted(out), [f"cn=dns,{D}".lower(), f"cn=pg,{D}".lower()])


class NtlmOptOut(unittest.TestCase):
    def test_gpp_client_unsigned_is_medium(self):
        hit = run("ANM-49", gpp(clean(), "ClientAllowUnsignedNtlm", 1))
        self.assertIsNone(hit.severity)                         # rule default: medium, 5 points
        self.assertEqual(rule("ANM-49").severity, "medium")
        self.assertEqual(hit.items[0]["detail"], "@v_ntlm_client_unsigned")
        self.assertEqual(hit.items[0]["source"], "GPP Registry.xml")

    def test_filtered_item_named(self):
        hit = run("ANM-49", gpp(clean(), "ServerRequireNtlmSign", 0, filtered=True))
        self.assertEqual(hit.items[0]["detail"], "@v_ntlm_server_nosign_filtered")

    def test_registry_pol_and_security_template(self):
        m = clean()
        m["sysvol"]["regpol"].setdefault(GPO, {}).setdefault("machine", {})[MSV + "serverrequirentlmsign"] = 0
        hit = run("ANM-49", m)
        self.assertEqual(hit.items[0]["value"], "ServerRequireNtlmSign=0")
        m = clean()
        m["sysvol"]["secedit"][GPO]["Registry Values"][
            r"MACHINE\System\CurrentControlSet\Control\Lsa\MSV1_0\ClientAllowUnsignedNtlm"] = "4,1"
        self.assertIsNotNone(run("ANM-49", m))

    def test_only_ntlmv1_sso_is_low(self):
        hit = run("ANM-49", gpp(clean(), "BlockNtlmv1SSO", 0))
        self.assertEqual((hit.severity, hit.points), ("low", 3))

    def test_secure_values_pass(self):
        m = gpp(clean(), "ClientAllowUnsignedNtlm", 0)
        gpp(m, "ServerRequireNtlmSign", 1)
        gpp(m, "BlockNtlmv1SSO", 1)
        self.assertIsNone(run("ANM-49", m))

    def test_deleted_disabled_and_unlinked_items_pass(self):
        m = gpp(clean(), "ClientAllowUnsignedNtlm", 1, action="D")
        gpp(m, "ClientAllowUnsignedNtlm", 1, disabled=True)
        gpp(m, "ClientAllowUnsignedNtlm", 1, guid=UNLINKED)
        self.assertIsNone(run("ANM-49", m))

    def test_other_key_with_same_value_name_ignored(self):
        m = clean()
        m["sysvol"]["gppreg"] = {GPO: [{"key": "software\\vendor\\clientallowunsignedntlm", "value": 1,
                                        "action": "U", "disabled": False, "filtered": False}]}
        self.assertIsNone(run("ANM-49", m))

    def test_unreadable_gpo_is_not_checkable_but_findings_elsewhere_count(self):
        m = clean()
        m["sysvol"]["unreadable_gpos"] = [DEFAULT_DOMAIN_POLICY]
        with self.assertRaises(NotApplicable):
            run("ANM-49", m)
        gpp(m, "ClientAllowUnsignedNtlm", 1)
        self.assertIsNotNone(run("ANM-49", m))

    def test_sysvol_disabled_or_older_scan_without_gppreg(self):
        m = clean()
        m["sysvol"]["status"] = "disabled"
        with self.assertRaises(NotApplicable):
            run("ANM-49", m)
        m = clean()
        del m["sysvol"]["gppreg"]                               # scan from an older version
        self.assertIsNone(run("ANM-49", m))

    def test_windows_only(self):
        self.assertEqual(rule("ANM-49").platforms, ("windows",))


def admin(m: dict, sam: str = "adm.mueller") -> dict:
    return next(u for u in m["users"] if u["sam"] == sam)


class FakePwdChange(unittest.TestCase):
    def test_demo_finds_the_reset_admin(self):
        hit = run("PRV-42", copy.deepcopy(BASE))
        self.assertEqual([i["account"] for i in hit.items], ["adm.fischer"])
        self.assertTrue(hit.items[0]["pwd_changed"])

    def test_gap_below_one_day_passes(self):
        m = clean()
        a = admin(m)
        a["pwd_meta"]["unicodepwd"] = a["pwd_meta"]["pwdlastset"] - timedelta(hours=20)
        self.assertIsNone(run("PRV-42", m))

    def test_must_change_at_next_logon_not_reported(self):
        m = clean()
        a = admin(m)
        a["pwd_meta"]["unicodepwd"] = now_utc() - timedelta(days=400)
        a["pwd_last_set"] = None
        self.assertIsNone(run("PRV-42", m))

    def test_unprivileged_and_disabled_accounts_ignored(self):
        m = clean()
        ctx = Ctx(m, settings)
        u = next(x for x in m["users"] if x.get("enabled") and not ctx.is_priv(x) and x["sam"].count(".") == 1)
        u["pwd_meta"] = {"pwdlastset": now_utc(), "unicodepwd": now_utc() - timedelta(days=500)}
        a = admin(m)
        a["enabled"] = False
        a["pwd_meta"]["unicodepwd"] = now_utc() - timedelta(days=500)
        self.assertIsNone(run("PRV-42", m))

    def test_string_dates_from_stored_scans(self):
        m = clean()
        a = admin(m)
        a["pwd_meta"] = {"pwdlastset": "2026-12-01T10:00:00Z", "unicodepwd": "2025-01-01T10:00:00+00:00"}
        self.assertEqual([i["account"] for i in run("PRV-42", m).items], ["adm.mueller"])

    def test_no_metadata_is_not_checkable(self):
        m = clean()
        for u in m["users"]:
            u.pop("pwd_meta", None)
        with self.assertRaises(NotApplicable):
            run("PRV-42", m)
        m = clean()
        for u in m["users"]:
            if u.get("pwd_meta"):
                u["pwd_meta"]["unicodepwd"] = None          # password metadata filtered for the reader
        with self.assertRaises(NotApplicable):
            run("PRV-42", m)

    def test_failed_section_is_not_checkable(self):
        from app.scanner import evaluate
        m = copy.deepcopy(BASE)
        m["meta"]["failed_sections"] = ["pwd_meta"]
        res = {r["rule_id"]: r for r in evaluate(m)[0]}
        self.assertEqual((res["PRV-42"]["state"], res["PRV-42"]["note"]), ("na", "na_section"))


class CollectPwdMeta(unittest.TestCase):
    META = ("<DS_REPL_ATTR_META_DATA><pszAttributeName>{a}</pszAttributeName><dwVersion>3</dwVersion>"
            "<ftimeLastOriginatingChange>{t}</ftimeLastOriginatingChange></DS_REPL_ATTR_META_DATA>")

    def setUp(self):
        D = "DC=firma,DC=local"
        self.users = [
            {"dn": f"CN=adm.a,{D}", "enabled": True, "admin_count": 0, "is_gmsa": False},
            {"dn": f"CN=adm.nested,{D}", "enabled": True, "admin_count": 0, "is_gmsa": False},
            {"dn": f"CN=protected,{D}", "enabled": True, "admin_count": 1, "is_gmsa": False},
            {"dn": f"CN=off,{D}", "enabled": False, "admin_count": 1, "is_gmsa": False},
            {"dn": f"CN=user,{D}", "enabled": True, "admin_count": 0, "is_gmsa": False},
        ]
        self.groups = [
            {"dn": f"CN=Domain Admins,{D}", "rid": 512, "members": [f"CN=adm.a,{D}", f"CN=Tier0,{D}"]},
            {"dn": f"CN=Tier0,{D}", "rid": 3001, "members": [f"CN=adm.nested,{D}", f"CN=Domain Admins,{D}"]},
            {"dn": f"CN=Staff,{D}", "rid": 3002, "members": [f"CN=user,{D}"]},
        ]

    def test_reads_only_privileged_enabled_accounts_and_parses_times(self):
        asked = []

        def be(conn, dn, attrs, sd=False, strict=False):
            asked.append((dn.split(",")[0], attrs, strict))
            return Entry(dn, {"msDS-ReplAttributeMetaData": [
                self.META.format(a="pwdLastSet", t="2026-12-01T10:00:00Z"),
                self.META.format(a="unicodePwd", t="2024-03-01T10:00:00Z")]})
        with mock.patch.object(ldapsrc, "base_entry", be):
            out = ldapsrc._collect_pwd_meta(None, self.users, self.groups)
        self.assertEqual(sorted(a[0] for a in asked), ["CN=adm.a", "CN=adm.nested", "CN=protected"])
        self.assertTrue(all(a[1] == ["msDS-ReplAttributeMetaData"] and a[2] for a in asked),
                        "only the metadata, strict (read errors fail the section)")
        m = out["cn=adm.a,dc=firma,dc=local"]
        self.assertEqual((m["pwdlastset"].year, m["unicodepwd"].year), (2026, 2024))

    def test_read_error_fails_the_section(self):
        def be(conn, dn, attrs, sd=False, strict=False):
            raise RuntimeError("insufficientAccessRights")
        with mock.patch.object(ldapsrc, "base_entry", be):
            with self.assertRaises(RuntimeError):
                ldapsrc._collect_pwd_meta(None, self.users, self.groups)

    def test_no_metadata_gives_none_times(self):
        with mock.patch.object(ldapsrc, "base_entry", lambda *a, **k: Entry("x", {})):
            out = ldapsrc._collect_pwd_meta(None, self.users, self.groups)
        self.assertEqual(out["cn=protected,dc=firma,dc=local"], {"pwdlastset": None, "unicodepwd": None})

    def test_collect_registers_section(self):
        from app.scanner import SECTION_RULES
        self.assertEqual(SECTION_RULES["pwd_meta"], ("P-FakePwdChange",))
        src = (ROOT / "app" / "ldapsrc.py").read_text(encoding="utf-8")
        self.assertIn('safe("pwd_meta"', src)


if __name__ == "__main__":
    unittest.main()
