# SPDX-License-Identifier: AGPL-3.0-or-later
"""Smoke test for CI (no Docker, no domain): rules with demo data, PDF, pages, parsers, pinning.
Usage: python tests/smoke.py   – exit code ≠ 0 on errors."""
from __future__ import annotations

import asyncio
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.update(DEMO_MODE="true", DOMAIN_FQDN="firma.local", PUBLIC_HOSTNAME="localhost",
                  DATA_DIR=tempfile.mkdtemp(prefix="samaudit-test-"), TLS_ENABLED="false")

failures: list[str] = []


def check(cond: bool, msg: str) -> None:
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        failures.append(msg)
    if not cond and os.environ.get("GITHUB_ACTIONS"):
        print(f"::error title=Smoke test::{msg}")


def _annotate_crash(exc_type, exc, tb):  # an unexpected exception also shows up on the pull request
    import traceback
    text = "".join(traceback.format_exception(exc_type, exc, tb))[-3000:]
    if os.environ.get("GITHUB_ACTIONS"):
        print("::error title=Smoke test crashed::" + text.replace("%", "%25").replace("\n", "%0A"))
    sys.__excepthook__(exc_type, exc, tb)


sys.excepthook = _annotate_crash


# --- Rules --------------------------------------------------------------------
from app import db, demo, scanner  # noqa: E402
from app.rules import RULES  # noqa: E402

db.init()
findings, scores = scanner.evaluate(demo.build())
check(len(RULES) == len(findings) and len(RULES) >= 110, f"{len(RULES)} rules evaluated")
errors = [f["rule_id"] for f in findings if f["note"] == "na_error"]
check(not errors, f"no rule with an evaluation error {errors}")
check(len({r.id for r in RULES}) == len(RULES), "rule IDs unique")

# failed data section → not checkable instead of passed
m = demo.build()
m["meta"]["failed_sections"] = ["trusts"]
f2, _ = scanner.evaluate(m)
check(all(f["state"] == "na" for f in f2 if f["rule_id"].startswith("TRS-") and f["rule_id"] != "TRS-06"),
      "section failure → not checkable")
check(next(f for f in f2 if f["rule_id"] == "TRS-06")["state"] != "na", "TRS-06 (group members only) stays checkable")

# --- PDF ----------------------------------------------------------------------
from app import pdfreport  # noqa: E402
from app.main import report_data  # noqa: E402

model = demo.build()
sid = db.create_scan("firma.local", "windows", "test", True)
db.finish_scan(sid, scores, scanner.build_overview(model), findings, 1.0, "firma.local")
data = report_data(sid)
for lang in ("de", "en"):
    pdf = pdfreport.build_pdf(data, lang)
    check(pdf[:4] == b"%PDF", f"PDF generated ({lang})")

# --- Pages (ASGI directly, no HTTP client) --------------------------------------
from app.main import app  # noqa: E402


async def get(path: str, cookie: str = "") -> int:
    return (await fetch(path, cookie))[0]


async def fetch(path: str, cookie: str = "") -> tuple[int, str]:
    scope = {"type": "http", "method": "GET", "path": path, "raw_path": path.encode(), "query_string": b"",
             "headers": [(b"cookie", cookie.encode())] if cookie else [], "client": ("127.0.0.1", 1), "server": ("t", 80), "scheme": "http",
             "http_version": "1.1", "root_path": ""}
    status: dict = {"body": b""}

    sent = {"request": False}

    async def receive():   # first the (empty) request body, then a disconnect – like a real client
        if sent["request"]:
            await asyncio.sleep(0.05)
            return {"type": "http.disconnect"}
        sent["request"] = True
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(msg):
        if msg["type"] == "http.response.start":
            status["s"] = msg["status"]
        elif msg["type"] == "http.response.body":
            status["body"] += msg.get("body", b"")

    await app(scope, receive, send)
    return status.get("s", 0), status["body"].decode("utf-8", "replace")


for p in ("/login", "/help", "/news", "/privacy", "/healthz"):
    check(asyncio.run(get(p)) == 200, f"GET {p}")

# Donation link only on the help page, source code link (AGPL) on sign-in and help
from app.version import DONATE_URL, SOURCE_URL  # noqa: E402

_help = asyncio.run(fetch("/help"))[1]
_login = asyncio.run(fetch("/login"))[1]
check(DONATE_URL in _help and SOURCE_URL in _help, "help: source code and donation link")
check("/static/img/bmc-cup.svg" in _help and "buymeacoffee.com/buttons" not in _help,
      "help: local coffee button, nothing loaded from outside")
check(asyncio.run(get("/static/img/bmc-cup.svg")) == 200, "coffee button icon is served locally")
check(SOURCE_URL in _login and DONATE_URL not in _login, "sign-in: source code link, no donation link")
for _tpl in ("dashboard.html", "login.html"):
    _src = open(os.path.join(ROOT, "app", "templates", _tpl), encoding="utf-8").read()
    check("DONATE_URL" not in _src and "buymeacoffee" not in _src, f"no donation link in {_tpl}")

# coffee card at the bottom of every signed-in page, including the overview "/"; no longer in the sidebar
from types import SimpleNamespace  # noqa: E402

from app.main import templates  # noqa: E402

_sess = SimpleNamespace(display="Demo", groups=["SAMAUDIT-Users"], csrf="x")


def _page(path: str, lang: str = "en", sess=_sess) -> str:
    return templates.env.get_template("base.html").render(
        sess=sess, path=path, lang=lang, settings=settings, news_unseen=[], request=None)


from app.config import settings  # noqa: E402

for _p in ("/", "/scans", "/rules"):
    _html = _page(_p)
    _main = _html[_html.index("<main"):]
    check('class="coffee-card"' in _main and DONATE_URL in _main and "/static/img/bmc-cup.svg" in _main,
          f"coffee card at the bottom of {_p}")
    check(DONATE_URL not in _html[_html.index('<aside class="rail"'):_html.index("<main")], f"no coffee button in the sidebar on {_p}")
check("Einen Kaffee spendieren" in _page("/", "de") and "Gefällt Ihnen SAMAUDIT?" in _page("/", "de"), "coffee card: German text")
check("Buy me a coffee" in _page("/") and "Enjoying SAMAUDIT?" in _page("/"), "coffee card: English text")
check("coffee-card" not in _page("/connection", sess=None), "coffee card only for signed-in users (and the help page)")
check(_help.count('class="coffee-card"') == 1, "help: exactly one coffee card")
check(DONATE_URL == "https://buymeacoffee.com/soleil0815", "coffee link points to the current page")

# --- Parsers and protections -------------------------------------------------
from app import webcert  # noqa: E402
from app.sysvol import parse_gpttmpl  # noqa: E402

inf = parse_gpttmpl('[Service General Setting]\n"Spooler",4,""\n[privilege rights]\nSeDebugPrivilege = *S-1-1-0\njunk\n')
check(inf.get("Service General Setting", {}).get('"Spooler"', "").startswith("4"), "GptTmpl: lines without '='")
check(inf.get("Privilege Rights", {}).get("sedebugprivilege") == "*S-1-1-0", "GptTmpl: case-insensitive")
check(webcert._pem_key(b"xxxxxxxx-----BEGIN PRIVATE", None, "t") is None, "PEM: no endless loop")

# --- LDAPS pinning ---------------------------------------------------------------
import datetime as _dt  # noqa: E402

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402

from app import pins  # noqa: E402

_now = _dt.datetime.now(_dt.timezone.utc)
ca_key = ec.generate_private_key(ec.SECP256R1())
ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "FIRMA-CA")])
ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
      .serial_number(1).not_valid_before(_now).not_valid_after(_now + _dt.timedelta(days=30))
      .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(ca_key, hashes.SHA256()))


def leaf(name: str, eku) -> bytes:
    k = ec.generate_private_key(ec.SECP256R1())
    c = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
         .issuer_name(ca_name).public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(_now).not_valid_after(_now + _dt.timedelta(days=30))
         .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
         .add_extension(x509.ExtendedKeyUsage([eku]), critical=False).sign(ca_key, hashes.SHA256()))
    return c.public_bytes(serialization.Encoding.DER)


ca_der = ca.public_bytes(serialization.Encoding.DER)
SA, CA_ = ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH
check(pins.check("firma.local [10.0.0.1]", [leaf("dc01.firma.local", SA), ca_der])["first_use"], "pin: first contact")
check(not pins.check("firma.local [10.0.0.1]", [leaf("dc01.firma.local", SA), ca_der])["first_use"], "pin: renewal ok")


def rejected(host, chain) -> bool:
    try:
        pins.check(host, chain)
        return False
    except pins.PinMismatch:
        return True


check(rejected("firma.local [10.0.0.1]", [leaf("eve.firma.local", SA), ca_der]), "pin: foreign name from the same CA rejected")
check(rejected("firma.local [10.0.0.1]", [leaf("dc01.firma.local", CA_), ca_der]), "pin: client certificate rejected")
# before the first scan (no DC names known): another server certificate of the same CA must not pose as a DC
db.set_kv("dc_names", "")
check(rejected("firma.local [10.0.0.8]", [leaf("pc0815.firma.local", SA), ca_der]),
      "pin: before the first scan a workstation certificate of the CA is rejected for a new address")
check(not pins.check("firma.local [10.0.0.7]", [leaf("firma.local", SA), ca_der])["first_use"],
      "pin: before the first scan a certificate for the domain name itself is adopted")
with db.conn() as _c:
    _logged = _c.execute("SELECT COUNT(*) FROM audit_log WHERE action='act_cert_pinned' AND detail LIKE ?",
                         ("@audit_further_address|firma.local [10.0.0.7]|%",)).fetchone()[0]
check(_logged == 1, "pin: adopting a further address is noted in the activity log")
db.set_kv("dc_names", "dc01.firma.local,dc02.firma.local")     # known from the last scan
check(rejected("firma.local [10.0.0.9]", [leaf("eve.firma.local", SA), ca_der]), "pin: new address, not a DC → rejected")
check(not pins.check("firma.local [10.0.0.2]", [leaf("dc02.firma.local", SA), ca_der])["first_use"],
      "pin: second DC (first one down) adopted")
check(pins.check("samba.lan [10.0.1.1]", [leaf("dc1.samba.lan", SA)])["first_use"] is not None, "pin: Samba without a CA chain")
check(db.delete_pins("firma.local") >= 2, "pin: reset by name removes all addresses")

print(f"\n{len(failures)} errors")
sys.exit(1 if failures else 0)
