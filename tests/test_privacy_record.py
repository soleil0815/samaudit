# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Die SAMAUDIT-Autoren
"""2.9.0: printable record of processing activities – states the real settings, stores nothing, signed-in only."""
import asyncio
import os
import re
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="samaudit-test-"))

from app import privacyrecord as pr  # noqa: E402
from app.config import Settings  # noqa: E402


def with_env(**env) -> Settings:
    base = {"DOMAIN_FQDN": "firma.local", "DC_HOSTS": "dc01.firma.local"}
    with mock.patch.dict(os.environ, {**base, **env}, clear=True):
        return Settings()


def build(lang="de", **env) -> dict:
    with mock.patch.object(pr, "settings", with_env(**env)):
        return pr.build(lang)


def marked(rec: dict) -> list[str]:
    return [f.label for k in ("data", "recipients", "retention", "measures") for f in rec[k] if f.attention]


def text(rec: dict) -> str:
    return "\n".join(f.text for k in ("data", "recipients", "retention", "measures") for f in rec[k])


class Facts(unittest.TestCase):
    def test_defaults_need_no_attention(self):
        for lang in ("de", "en"):
            self.assertEqual(marked(build(lang)), [])

    def test_retention_from_settings(self):
        t = text(build(REPORT_RETENTION_DAYS="100", AUDIT_RETENTION_DAYS="30"))
        self.assertIn("100 Tage, danach automatische Löschung", t)
        self.assertIn("spätestens nach 30 Tagen gelöscht", t)

    def test_no_automatic_deletion_is_marked(self):
        rec = build(REPORT_RETENTION_DAYS="0")
        self.assertEqual(marked(rec), ["Berichte"])
        self.assertIn("REPORT_RETENTION_DAYS=0", text(rec))
        self.assertIn("spätestens nach 90 Tagen", text(rec))       # backups: the period that is still set
        rec = build(REPORT_RETENTION_DAYS="0", AUDIT_RETENTION_DAYS="0")
        self.assertEqual(marked(rec), ["Berichte", "Protokoll", "Automatische Sicherungen"])

    def test_switched_off_protections_are_not_claimed(self):
        rec = build(EGRESS_GUARD="false", TLS_ENABLED="false")
        self.assertEqual(marked(rec), ["Verbindung zum Browser", "Ausgangssperre"])
        self.assertNotIn("nur zu den Domänencontrollern", text(rec))
        self.assertNotIn("Verschlüsselt (HTTPS)", text(rec))

    def test_weak_dc_connection_is_marked(self):
        for env in ({"LDAP_NTLM": "true"}, {"LDAP_ALLOW_PLAIN": "true"}, {"LDAP_CERT_MODE": "trust"}):
            self.assertEqual(marked(build(**env)), ["Verbindung zum Domänencontroller"], env)

    def test_update_check_and_extra_targets_are_named(self):
        rec = build("en", UPDATE_CHECK="true", EGRESS_ALLOW="10.0.10.9")
        self.assertIn("GitHub (USA)", text(rec))
        self.assertIn("10.0.10.9; plus api.github.com", text(rec))
        self.assertIn("Transfers to third countries", marked(rec))
        self.assertNotIn("GitHub", text(build("en")))

    def test_both_languages_have_the_same_shape(self):
        de, en = build("de"), build("en")
        self.assertEqual({k: len(v) for k, v in de.items()}, {k: len(v) for k, v in en.items()})


try:
    from app.main import app, templates
    HAVE_WEB = True
except ImportError:
    HAVE_WEB = False


@unittest.skipUnless(HAVE_WEB, "starlette missing")
class Page(unittest.TestCase):
    SESS = SimpleNamespace(display="Demo", groups=["SAMAUDIT-Users"], csrf="x")

    def html(self, name="privacy_record.html", lang="de", sess=SESS, **env) -> str:
        s = with_env(**env)
        with mock.patch.object(pr, "settings", s):
            return templates.env.get_template(name).render(
                sess=sess, path="/privacy/record", lang=lang, settings=s, news_unseen=[], request=None,
                rec=pr.build(lang), today=date(2026, 12, 23))

    def test_sign_in_required(self):
        out: dict = {}

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(msg):
            if msg["type"] == "http.response.start":
                out.update(status=msg["status"], headers=dict(msg["headers"]))

        scope = {"type": "http", "method": "GET", "path": "/privacy/record", "raw_path": b"/privacy/record",
                 "query_string": b"", "headers": [], "client": ("127.0.0.1", 1), "server": ("localhost", 9400),
                 "scheme": "https", "root_path": "", "http_version": "1.1"}
        asyncio.run(app(scope, receive, send))
        self.assertEqual(out["status"], 303)
        self.assertTrue(out["headers"][b"location"].startswith(b"/login"))

    def test_nothing_can_be_sent_or_is_preselected(self):
        body = self.html()
        sheet = body[body.index('<div class="rec">'):]
        self.assertNotIn("<form", sheet)
        self.assertNotRegex(sheet, r"\sname=")
        self.assertNotIn(" checked", sheet)
        self.assertIsNone(re.search(r"<[^>]+\sstyle=", body))

    def test_prefilled_and_escaped(self):
        body = self.html(ORG_NAME="Beispiel <b>GmbH</b>", PRIVACY_CONTACT="datenschutz@firma.local")
        self.assertIn("Beispiel &lt;b&gt;GmbH&lt;/b&gt;", body)
        self.assertIn(">datenschutz@firma.local</div>", body)

    def test_every_field_has_a_label(self):
        body = self.html(lang="en")
        ids = re.findall(r'aria-labelledby="([^"]+)"', body)
        self.assertGreaterEqual(len(ids), 10)
        self.assertEqual(len(ids), len(set(ids)))
        for i in ids:
            self.assertIn(f'<dt id="{i}">', body)

    def test_attention_mark_is_shown(self):
        self.assertIn("Bitte prüfen", self.html(EGRESS_GUARD="false"))
        self.assertNotIn("Bitte prüfen", self.html())

    def test_linked_from_privacy_page_when_signed_in(self):
        self.assertIn('href="/privacy/record"', self.html("privacy.html"))
        self.assertNotIn('href="/privacy/record"', self.html("privacy.html", sess=None))


if __name__ == "__main__":
    unittest.main()
