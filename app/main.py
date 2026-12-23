# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Die SAMAUDIT-Autoren
"""Web application (Starlette)."""
from __future__ import annotations

import asyncio
import time
import logging
import os
import re
from contextlib import asynccontextmanager
from datetime import datetime
from urllib.parse import parse_qs, quote, unquote, urlencode

from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
from starlette.templating import Jinja2Templates

from . import auth, datastate, db, scanner
from .charts import hbars, level_class, login_dial, seal, trend
from .config import settings
from .adutil import LOCAL_TZ
from .i18n import T, audit_text, code, code_text, level_key, ops, t, tv
from .rules import CATEGORIES, RULE_ALIASES, RULES, SEVERITIES, canonical_id
from .version import APP_NAME, DONATE_URL, IMAGE_VERSION, SOURCE_URL, VERSION

log = logging.getLogger("samaudit")
BASE = os.path.dirname(__file__)
SID_COOKIE = "samaudit_sid"
LOGIN_COOKIE = "samaudit_lt"
LAST_USER_COOKIE = "samaudit_lu"   # user name after a failed sign-in (5 minutes, sign-in page only)
LANG_COOKIE = "samaudit_lang"
RULE_BY_ID = {r.id: r for r in RULES}
RULE_BY_ID.update({old: RULE_BY_ID[new] for old, new in RULE_ALIASES.items()})

templates = Jinja2Templates(directory=os.path.join(BASE, "templates"))
templates.env.globals.update(t=t, tv=tv, audit_text=audit_text, code_text=code_text, ops=ops, settings=settings, CATEGORIES=CATEGORIES, SEVERITIES=SEVERITIES,
                             level_class=level_class, level_key=level_key, seal=seal,
                             login_dial=login_dial, APP_NAME=APP_NAME, VERSION=VERSION,
                             IMAGE_VERSION=IMAGE_VERSION, SOURCE_URL=SOURCE_URL, DONATE_URL=DONATE_URL,
                             UPDATE_RELEASES_URL=f"{SOURCE_URL}/releases")


def effective_domain_type() -> str | None:
    if settings.domain_type in ("windows", "samba"):
        return settings.domain_type
    if settings.demo_mode:
        return "windows"            # the demo domain – never stored, so it does not stick after the demo
    return db.get_kv("domain_type")


def fmt_dt(v: str | None, lang: str = "de") -> str:
    if not v:
        return "–"
    try:
        d = datetime.fromisoformat(v).astimezone(LOCAL_TZ)
    except ValueError:
        return v
    return d.strftime("%d.%m.%Y %H:%M") if lang == "de" else d.strftime("%Y-%m-%d %H:%M")


def fmt_date(v, lang: str = "de") -> str:
    return v.strftime("%d.%m.%Y") if lang == "de" else v.isoformat()


templates.env.filters["dt"] = fmt_dt
templates.env.filters["d_only"] = fmt_date
templates.env.globals["domain_type"] = effective_domain_type


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def lang_of(request: Request) -> str:
    v = request.cookies.get(LANG_COOKIE)
    return v if v in ("de", "en") else settings.default_lang


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "?"


def safe_next(nxt: str | None) -> str:
    """Only local paths as redirect targets (no //host, no /\\host, no control characters)."""
    nxt = nxt or "/"
    if (not nxt.startswith("/") or nxt.startswith("//") or "\\" in nxt
            or any(ord(c) < 32 or ord(c) == 127 for c in nxt) or len(nxt) > 200):
        return "/"
    return nxt


def session_of(request: Request) -> auth.Session | None:
    return auth.get(request.cookies.get(SID_COOKIE))


async def read_body(request: Request, limit: int) -> bytes | None:
    """Reads the request body up to at most `limit` bytes (chunked too); otherwise None."""
    try:
        if int(request.headers.get("content-length") or 0) > limit:
            return None
    except ValueError:
        return None
    buf = bytearray()
    async for chunk in request.stream():
        buf += chunk
        if len(buf) > limit:
            return None
    return bytes(buf)


async def form_of(request: Request) -> dict[str, str]:
    body = await read_body(request, 16_384)
    if body is None:
        return {}
    data = parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
    return {k: v[0] for k, v in data.items()}


def render(request: Request, name: str, ctx: dict, status: int = 200) -> Response:
    lang = lang_of(request)
    from . import news, updatecheck
    base = {"request": request, "lang": lang, "sess": session_of(request), "path": request.url.path,
            "news_unseen": news.unseen(request.cookies.get(news.COOKIE)), "news_headline": news.headline,
            "news_text": news.text, "compose_msg": datastate.compose_message(lang),
            "update_notice": updatecheck.notice(request.cookies.get(updatecheck.COOKIE)) if request.url.path == "/" else None}
    base.update(ctx)
    return templates.TemplateResponse(request, name, base, status_code=status)


def to_login(request: Request, reason: str | None = None) -> Response:
    q = {"e": reason} if reason else {}
    if request.method == "GET" and request.url.path not in ("/", "/login"):
        # back to the page the auditor wanted (e.g. a shared link to a report) after signing in
        q["next"] = safe_next(request.url.path + (f"?{request.url.query}" if request.url.query else ""))
    url = "/login" + ("?" + urlencode(q) if q else "")
    if request.headers.get("accept", "").startswith("application/json"):
        return JSONResponse({"error": "auth"}, status_code=401)
    return RedirectResponse(url, status_code=303)


ACCOUNT_GONE = ("bad_credentials", "not_allowed", "privileged_denied", "user_not_found", "account_unusable",
                "account_locked")


async def recheck(request: Request) -> Response | None:
    """Before consequential actions (certificate, deletion) check against AD again that the auditor is still
    authorised – removal from the group or a locked account takes effect immediately, not only when the session ends.
    Technical errors (DC unreachable) do not block the action."""
    if settings.demo_mode:
        return None
    s = request.state.sess
    from .ldapsrc import AuthError, authenticate
    try:
        await run_in_threadpool(authenticate, s.bind_name, s.password())
    except AuthError as e:
        if e.code in ACCOUNT_GONE:
            db.audit("act_session_revoked", s.user, client_ip(request), e.code)
            auth.destroy(s.sid)
            return to_login(request, e.code)
    except Exception as e:  # noqa: BLE001 – technical error (DC, network): as documented, not blocking
        log.warning("Re-check against AD not possible (%s) – action allowed", e.__class__.__name__)
    return None


def require(fn):
    async def wrapper(request: Request):
        s = session_of(request)
        if not s:
            return to_login(request, "session" if request.cookies.get(SID_COOKIE) else None)
        request.state.sess = s
        return await fn(request)
    wrapper.__name__ = fn.__name__
    return wrapper


async def multipart_of(request: Request, limit: int = 1_000_000) -> tuple[dict[str, str], list[tuple[str, bytes]]]:
    """Small multipart/form-data reader (standard library only) for the certificate upload."""
    from email import policy
    from email.parser import BytesParser
    from email.utils import collapse_rfc2231_value
    ctype = request.headers.get("content-type", "")
    if not ctype.startswith("multipart/form-data"):
        return {}, []
    body = await read_body(request, limit)
    if body is None:
        return {}, []
    msg = BytesParser(policy=policy.HTTP).parsebytes(b"Content-Type: " + ctype.encode("latin-1") + b"\r\n\r\n" + body)
    fields: dict[str, str] = {}
    files: list[tuple[str, bytes]] = []
    if not msg.is_multipart():
        return {}, []
    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition")
        if isinstance(name, tuple):                 # RFC 2231 (name*=utf-8''…)
            name = collapse_rfc2231_value(name)
        if not name:
            continue
        payload = part.get_payload(decode=True) or b""
        if not isinstance(payload, bytes):          # nested part – not expected in the form
            continue
        filename = part.get_filename()
        if filename is not None:
            if payload:
                files.append((filename, payload))
        else:
            fields[name] = payload.decode("utf-8", "replace")
    return fields, files


def _scan_id(request: Request) -> int:
    """Scan id from the path; values beyond SQLite's INTEGER become 0 (= not found) instead of an error."""
    v = int(request.path_params["id"])
    return v if 0 < v < 2**63 else 0


async def check_csrf(request: Request, form: dict) -> bool:
    s = request.state.sess
    return auth.check_token(s.csrf, form.get("csrf"))


# ---------------------------------------------------------------------------
# Sign-in
# ---------------------------------------------------------------------------

async def login_page(request: Request):
    if session_of(request):
        return RedirectResponse("/", status_code=303)
    token = auth.new_login_token()
    err = request.query_params.get("e")
    # the reason comes with this visitor's own failed sign-in (?r=), not from the database: nothing about the
    # infrastructure is shown to someone who did not just try to sign in; only fixed texts are shown
    reason = (request.query_params.get("r") or "") if err in ("kerberos_failed", "tls_failed") else ""
    resp = render(request, "login.html", {"token": token, "error": f"err_{err}" if err and f"err_{err}" in T else None,
                                          "kerberos_reason": reason if f"kerberos_reason_{reason}" in T else "",
                                          "config_problems": settings.validate(),
                                          "last_user": unquote(request.cookies.get(LAST_USER_COOKIE) or "")[:80] if err else "",
                                          "next": safe_next(request.query_params.get("next"))})
    resp.set_cookie(LOGIN_COOKIE, token, httponly=True, secure=settings.cookie_secure, samesite="strict", max_age=900)
    return resp


def _login_again(err: str, username: str, nxt: str, reason: str = "") -> Response:
    """Back to the sign-in page with the message – the user name stays in the field (short-lived cookie for the
    sign-in page only, never the password) and the wanted page is kept."""
    q = {"e": err}
    if reason:
        q["r"] = reason
    if nxt != "/":
        q["next"] = nxt
    resp = RedirectResponse("/login?" + urlencode(q), status_code=303)
    if username:
        resp.set_cookie(LAST_USER_COOKIE, quote(username[:80], safe=""), httponly=True, secure=settings.cookie_secure,
                        samesite="strict", max_age=300, path="/login")
    return resp


async def login_submit(request: Request):
    form = await form_of(request)
    ip = client_ip(request)
    username = (form.get("username") or "").strip()
    password = form.get("password") or ""
    nxt = safe_next(form.get("next"))
    if not auth.check_token(request.cookies.get(LOGIN_COOKIE), form.get("csrf_token")):
        return _login_again("csrf", username, nxt)
    mark = auth.reserve_attempt(username, ip)   # counts immediately – also for parallel requests
    if mark is None:
        if auth.should_log_locked(username, ip):
            db.audit("act_login_failed", username[:80], ip, "locked")
        return _login_again("locked", username, nxt)

    if settings.demo_mode:
        # demo mode only (fake data, no domain): the documented demo password is not a secret
        if username.lower() in ("admin", "administrator") and password == "demo":  # noqa: S105
            db.audit("act_login_failed", username[:80], ip, "privileged_denied")
            return _login_again("privileged_denied", username, nxt)
        ok = username.lower() == "demo" and password == "demo"  # noqa: S105
        if not ok:
            db.audit("act_login_failed", username[:80], ip, "demo")
            return _login_again("bad_credentials", username, nxt)
        auth.release_attempt(username, ip, mark)
        sess = auth.create("demo", "Demo-Prüfer" if lang_of(request) == "de" else "Demo auditor", "demo@firma.local",
                           "demo", ["SAMAUDIT-Users"], password, ip)
    else:
        from .ldapsrc import AuthError, authenticate
        try:
            res = await run_in_threadpool(authenticate, username, password)
        except AuthError as e:
            # invalid_user is chosen by the client – it counts, otherwise every request writes an audit row for free
            if e.code not in ACCOUNT_GONE + ("invalid_user",):
                auth.release_attempt(username, ip, mark)   # technical error, not a failed attempt
            log.warning("Login failed for %r from %s: %s %s", username[:80], ip, e.code, e.detail)
            db.audit("act_login_failed", username[:80], ip, e.code)
            shown = "bad_credentials" if e.code == "user_not_found" else e.code
            return _login_again(shown, username, nxt,
                                getattr(e, "reason", "") if shown in ("kerberos_failed", "tls_failed") else "")
        except Exception as e:  # noqa: BLE001 – technical error (DC, network): not a failed attempt
            auth.release_attempt(username, ip, mark)
            log.warning("Login failed for %r from %s: %s", username[:80], ip, e)
            db.audit("act_login_failed", username[:80], ip, "bind_failed")
            return _login_again("bind_failed", username, nxt)
        auth.release_attempt(username, ip, mark)
        auth.clear_failures(username, ip)
        sess = auth.create(res.sam, res.display_name, res.upn, res.bind_name, res.matched_groups, password, ip)
    if (old := request.cookies.get(SID_COOKIE)) and old != sess.sid:
        auth.destroy(old)                       # signing in again ends the previous session of this browser
    db.audit("act_login", sess.user, ip, ", ".join(sess.groups))
    resp = RedirectResponse(nxt, status_code=303)
    resp.set_cookie(SID_COOKIE, sess.sid, httponly=True, secure=settings.cookie_secure, samesite="strict",
                    path="/")
    resp.delete_cookie(LOGIN_COOKIE)
    resp.delete_cookie(LAST_USER_COOKIE, path="/login")
    return resp


@require
async def logout(request: Request):
    form = await form_of(request)
    if await check_csrf(request, form):
        db.audit("act_logout", request.state.sess.user, client_ip(request))
    auth.destroy(request.state.sess.sid)        # signing out is always allowed
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie(SID_COOKIE, path="/")
    return resp


async def set_lang(request: Request):
    code = request.path_params["code"]
    nxt = safe_next(request.query_params.get("next", "/"))
    resp = RedirectResponse(nxt, status_code=303)
    if code in ("de", "en"):
        resp.set_cookie(LANG_COOKIE, code, max_age=365 * 86400, httponly=True, samesite="lax", secure=settings.cookie_secure)
    return resp


# ---------------------------------------------------------------------------
# Overview & scans
# ---------------------------------------------------------------------------

@require
async def dashboard(request: Request):
    lang = lang_of(request)
    scans = db.list_scans(60)
    done = [s for s in scans if s["status"] == "done"]
    latest = done[0] if done else None
    # trend: only scans of the same domain and kind as the latest one (no demo values in a real trend)
    same = [s for s in done if latest and s["demo"] == latest["demo"]
            and (s["domain"] or "").lower() == (latest["domain"] or "").lower()]
    pts = [(fmt_dt(s["started_at"], lang)[:10], s["score_global"], s["id"]) for s in reversed(same[:20])]
    findings = db.get_findings(latest["id"]) if latest else []
    for f in findings:
        f["rule_id"] = canonical_id(f["rule_id"])
    fails = [f for f in findings if f["state"] == "fail"]
    sev_counts = {sv: sum(1 for f in fails if f["severity"] == sv) for sv in SEVERITIES}
    top = sorted(fails, key=lambda f: (-f["points"], SEVERITIES.index(f["severity"] or "info")))[:5]
    overview = ((db.get_scan(latest["id"]) or {}).get("overview") or {}) if latest else {}
    return render(request, "dashboard.html", {
        "scans": scans[:8], "latest": latest, "trend_svg": trend(pts, lang), "sev_counts": sev_counts,
        "top": top, "rules": RULE_BY_ID, "overview": overview, "running": db.running_scan(),
        "error": t("err_csrf", lang) if request.query_params.get("e") == "csrf" else "",
    })


@require
async def scan_start(request: Request):
    form = await form_of(request)
    if not await check_csrf(request, form):
        return RedirectResponse("/?e=csrf", status_code=303)
    s = request.state.sess
    try:
        scan_id = scanner.start_scan(s.display or s.user, s.bind_name, s.password())
    except scanner.ScanBusy:
        r = db.running_scan()
        return RedirectResponse(f"/scan/{r['id']}" if r else "/", status_code=303)
    db.audit("act_scan_start", s.user, client_ip(request), f"#{scan_id}")
    return RedirectResponse(f"/scan/{scan_id}", status_code=303)


@require
async def scan_view(request: Request):
    scan = db.get_scan(_scan_id(request))
    if not scan:
        return render(request, "error.html", {"msg": "not_found", "hint": "report_not_found_hint"}, 404)
    if scan["status"] == "done":
        return RedirectResponse(f"/report/{scan['id']}", status_code=303)
    return render(request, "progress.html", {"scan": scan})


@require
async def scan_status(request: Request):
    scan = db.get_scan(_scan_id(request))
    if not scan:
        return JSONResponse({"error": "not_found"}, status_code=404)
    lang = lang_of(request)
    err = scan.get("error")
    if err and f"err_{err}" in T:
        err = t(f"err_{err}", lang)
    return JSONResponse({"status": scan["status"], "progress": scan["progress"],
                         "phase": t(scan["phase"] or "phase_start", lang), "error": err})


@require
async def scans_page(request: Request):
    return render(request, "scans.html", {"scans": db.list_scans(500)})


@require
async def scan_delete(request: Request):
    form = await form_of(request)
    if await check_csrf(request, form):
        if (deny := await recheck(request)) is not None:
            return deny
        sid = _scan_id(request)
        if await run_in_threadpool(db.delete_scan, sid):
            db.audit("act_delete", request.state.sess.user, client_ip(request), f"#{sid}")
            await run_in_threadpool(db.compact)
    return RedirectResponse("/scans", status_code=303)


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def report_data(scan_id: int) -> dict | None:
    scan = db.get_scan(scan_id)
    if not scan or scan["status"] != "done":
        return None
    findings = db.get_findings(scan_id)
    for f in findings:
        f["rule_id"] = canonical_id(f["rule_id"])
    prev = db.previous_done_scan(scan_id)
    prev_state = {canonical_id(r): st for r, st in db.rule_states(prev).items()} if prev else {}
    for f in findings:
        f["rule"] = RULE_BY_ID.get(f["rule_id"])
        # "new" only if the rule had passed last time – not if it was not checkable or did not exist yet
        f["new"] = bool(prev) and f["state"] == "fail" and prev_state.get(f["rule_id"]) == "pass"
        if f["rule"]:
            present = set().union(*(i.keys() for i in f["items"])) if f["items"] else set()
            f["columns"] = [c for c in f["rule"].columns if c in present]
    findings = [f for f in findings if f["rule"]]
    fails = sorted([f for f in findings if f["state"] == "fail"],
                   key=lambda f: (SEVERITIES.index(f["severity"] or "info"), -f["points"], f["rule_id"]))
    by_cat = {c: [f for f in fails if f["category"] == c] for c in CATEGORIES}
    # "resolved" only if the rule passes now – a finding that could not be checked this time is not resolved
    cur_pass = {f["rule_id"] for f in findings if f["state"] == "pass"}
    resolved = [RULE_BY_ID[r] for r in sorted(r for r, st in prev_state.items() if st == "fail" and r in cur_pass)
                if r in RULE_BY_ID]
    sev_counts = {sv: sum(1 for f in fails if f["severity"] == sv) for sv in SEVERITIES}
    top = sorted(fails, key=lambda f: (-f["points"], SEVERITIES.index(f["severity"] or "info")))[:6]
    return {
        "scan": scan, "ov": scan["overview"], "fails": fails, "by_cat": by_cat,
        "passed": [f for f in findings if f["state"] == "pass"],
        "na": [f for f in findings if f["state"] == "na"],
        "resolved": resolved, "sev_counts": sev_counts, "top": top, "has_prev": bool(prev),
        "scores": {c: scan[f"score_{c}"] for c in CATEGORIES},
    }


@require
async def report_page(request: Request):
    data = report_data(_scan_id(request))
    if not data:
        return render(request, "error.html", {"msg": "not_found", "hint": "report_not_found_hint"}, 404)
    lang = lang_of(request)
    ov = data["ov"]
    os_rows = [(tv(n, lang) if n != "@other" else ("Andere" if lang == "de" else "Other"), c) for n, c in ov.get("os_dist", [])]
    data["os_svg"] = hbars(os_rows)
    return render(request, "report.html", data)


@require
async def report_pdf(request: Request):
    data = report_data(_scan_id(request))
    if not data:
        return render(request, "error.html", {"msg": "not_found", "hint": "report_not_found_hint"}, 404)
    from .pdfreport import build_pdf
    lang = lang_of(request)
    pdf = await run_in_threadpool(build_pdf, data, lang)
    db.audit("act_pdf", request.state.sess.user, client_ip(request), f"#{data['scan']['id']}")
    started = (data["scan"]["started_at"] or "")[:10]
    dom = re.sub(r"[^A-Za-z0-9._-]", "_", str(data["ov"].get("fqdn") or "domain"))[:80]
    fname = f"SAMAUDIT_{dom}_{re.sub(r'[^0-9-]', '', started)}.pdf"
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{fname}"'})


@require
async def rules_page(request: Request):
    return render(request, "rules.html", {"rules": RULES})


@require
async def audit_page(request: Request):
    return render(request, "audit.html", {"entries": db.audit_entries(500)})


async def _diag_package():
    from . import diag
    try:
        return await run_in_threadpool(diag.build, "web"), None
    except diag.LeakError as e:
        log.error("Diagnostics package not produced: %s", e)
        return None, "diag_leak"
    except Exception:  # noqa: BLE001
        log.exception("Diagnostics package failed")
        return None, "diag_failed"


@require
async def diag_page(request: Request):
    """Preview: shows exactly what the package contains before it is downloaded."""
    from . import diag
    pkg, err = await _diag_package()
    return render(request, "diag.html", {"diag_text": diag.dumps(pkg) if pkg else "", "diag_error": err})


@require
async def diag_download(request: Request):
    from . import diag
    pkg, err = await _diag_package()
    if not pkg:
        return render(request, "diag.html", {"diag_text": "", "diag_error": err}, 500)
    db.audit("act_diag", request.state.sess.user, client_ip(request), diag.filename(pkg))
    return Response(diag.dumps(pkg), media_type="application/json; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{diag.filename(pkg)}"'})


async def health(request: Request):
    return JSONResponse({"ok": True, "version": VERSION, "image": IMAGE_VERSION})


async def privacy_page(request: Request):
    return render(request, "privacy.html", {})


@require
async def privacy_record_page(request: Request):
    """Printable record of processing activities. Signed-in only: it names the DCs and the auditor group."""
    from . import privacyrecord
    return render(request, "privacy_record.html", {"rec": privacyrecord.build(lang_of(request)),
                                                   "today": datetime.now(LOCAL_TZ).date()})


def _mark_news_seen(resp: Response) -> Response:
    from . import news
    resp.set_cookie(news.COOKIE, IMAGE_VERSION, max_age=365 * 86400, samesite="lax", secure=settings.cookie_secure,
                    httponly=True)
    return resp


async def update_seen(request: Request):
    """Dismiss the update hint (cookie with the hint's key; comes back for the next newer version)."""
    from . import updatecheck
    if not session_of(request):
        return to_login(request)
    resp = RedirectResponse(safe_next(request.query_params.get("next", "/")), status_code=303)
    hint = updatecheck.notice(None)
    if hint:
        resp.set_cookie(updatecheck.COOKIE, hint["key"], max_age=(365 if hint["kind"] == "new" else 30) * 86400,
                        samesite="lax", secure=settings.cookie_secure, httponly=True)
    return resp


async def news_page(request: Request):
    from . import news
    resp = render(request, "news.html", {"entries": news.ENTRIES, "news_text": news.text,
                                         "news_new": {r["version"] for r in news.unseen(request.cookies.get(news.COOKIE))},
                                         "news_unseen": []})
    return _mark_news_seen(resp)


async def news_seen(request: Request):
    """Hide the notice on the overview (like the language switch, just a cookie)."""
    return _mark_news_seen(RedirectResponse(safe_next(request.query_params.get("next", "/")), status_code=303))


async def help_page(request: Request):
    from .mdhelp import manual
    html, toc = manual(lang_of(request))
    return render(request, "help.html", {"manual_html": html, "toc": toc})


@require
async def connection_page(request: Request):
    from . import conntest
    msg = request.query_params.get("c")
    test = conntest.last() if request.query_params.get("test") == "1" else None
    return _connection(request, cert_msg=msg if msg in ("cert_uploaded", "cert_removed") else None, test=test,
                       test_busy=request.query_params.get("test") == "busy")


def _connection(request: Request, cert_msg: str | None = None, cert_err: str | None = None, status: int = 200,
                test: list | None = None, test_busy: bool = False):
    from . import conntest, pins, webcert
    return render(request, "connection.html", {"pins": db.list_pins(), "webcert": webcert.INFO,
                                               "pending": pins.pending(), "ldap_mode": db.get_kv("ldap_mode") or "",
                                               "kerberos_reason": db.get_kv("kerberos_reason") or "",
                                               "cert_msg": cert_msg, "cert_err": cert_err, "test": test,
                                               "test_state": conntest.summary(test) if test else "",
                                               "test_busy": test_busy}, status=status)


@require
async def connection_test(request: Request):
    """"Test connection": DNS, ports, certificate and clock of every DC – read only, no password is sent."""
    from . import conntest
    form = await form_of(request)
    if not await check_csrf(request, form):
        return _connection(request, cert_err=t("err_csrf", lang_of(request)), status=400)
    results, ran = await run_in_threadpool(conntest.run)
    if results is None:
        return RedirectResponse("/connection?test=busy#test", status_code=303)
    if ran:
        db.audit("act_conn_test", request.state.sess.user, client_ip(request), conntest.summary(results))
    # redirect after the POST: reloading the page shows the result again instead of testing again
    return RedirectResponse("/connection?test=1#test", status_code=303)


@require
async def cert_upload(request: Request):
    from . import webcert
    fields, files = await multipart_of(request)
    if not await check_csrf(request, fields):
        return _connection(request, cert_err=t("err_csrf", lang_of(request)), status=400)
    if (deny := await recheck(request)) is not None:
        return deny
    if not settings.tls_enabled:
        return _connection(request, cert_err="TLS_ENABLED=false")
    user = request.state.sess.user
    try:
        info = await run_in_threadpool(webcert.install_upload, files, fields.get("password") or None, user)
    except webcert.CertError as e:
        db.audit("act_cert_failed", user, client_ip(request), code(e.key) if not e.kw and not e.folder else str(e)[:200])
        return _connection(request, cert_err=e.text(lang_of(request)), status=400)
    db.audit("act_cert_upload", user, client_ip(request),
             code("audit_cert_valid_until", info.get("subject"), (info.get("not_after") or "")[:10]))
    return RedirectResponse("/connection?c=cert_uploaded#webcert", status_code=303)


@require
async def cert_remove(request: Request):
    from . import webcert
    form = await form_of(request)
    if await check_csrf(request, form):
        if (deny := await recheck(request)) is not None:
            return deny
        await run_in_threadpool(webcert.remove_upload)
        db.audit("act_cert_removed", request.state.sess.user, client_ip(request), "")
        return RedirectResponse("/connection?c=cert_removed#webcert", status_code=303)
    return RedirectResponse("/connection", status_code=303)


@require
async def pin_approve(request: Request):
    """Approve or discard a DC that waits for approval (self-signed certificate, PIN_NEW_DC=approve)."""
    from . import pins
    form = await form_of(request)
    if await check_csrf(request, form):
        if (deny := await recheck(request)) is not None:
            return deny
        host = (form.get("host") or "").strip()
        fp = (form.get("fingerprint") or "").strip()
        if form.get("action") == "discard":
            pins.discard(host, request.state.sess.user, client_ip(request))
        # only exactly the certificate the auditor was shown (the fingerprint is part of the form)
        elif host and fp and pins.approve(host, request.state.sess.user, fp, client_ip(request)):
            log.warning("LDAPS: %s approved by %s", host, request.state.sess.user)
    return RedirectResponse("/connection#pins", status_code=303)


@require
async def pin_reset(request: Request):
    form = await form_of(request)
    if not settings.pin_reset_web:
        return RedirectResponse("/connection", status_code=303)
    if await check_csrf(request, form):
        if (deny := await recheck(request)) is not None:   # a revoked auditor must not reset DC trust
            return deny
        host = (form.get("host") or "").strip()
        if host:
            db.delete_pins(host)
            from . import ldapseal
            ldapseal.forget_seen(host)
            db.audit("act_pin_reset", request.state.sess.user, client_ip(request), host)
    return RedirectResponse("/connection", status_code=303)


# ---------------------------------------------------------------------------
# Middleware & App
# ---------------------------------------------------------------------------

def harden(request: Request, resp: Response) -> Response:
    """Security headers – for every answer, also the error page of the 500 handler (outside the middleware)."""
    h = resp.headers
    h["X-Frame-Options"] = "DENY"
    h["X-Content-Type-Options"] = "nosniff"
    h["Referrer-Policy"] = "same-origin"
    h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    # everything comes from this server: no cross-origin windows, embedding or reading of responses (ZAP 90004)
    h["Cross-Origin-Opener-Policy"] = "same-origin"
    h["Cross-Origin-Resource-Policy"] = "same-origin"
    h["Cross-Origin-Embedder-Policy"] = "require-corp"
    h["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data:; style-src 'self'; "
                                    "script-src 'self'; font-src 'self'; frame-ancestors 'none'; "
                                    "form-action 'self'; base-uri 'none'")
    if settings.cookie_secure:
        h["Strict-Transport-Security"] = "max-age=31536000"
    if not request.url.path.startswith("/static/"):
        h["Cache-Control"] = "no-store"  # never cache reports, activity log or connection data in the browser
    return resp


class SecurityHeaders(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        return harden(request, await call_next(request))


def _purge():
    from . import datastate
    res = db.purge_expired(settings.report_retention_days, settings.audit_retention_days)
    # backups hold reports and the activity log too: they go after the shorter of the two periods
    days = min([d for d in (settings.report_retention_days, settings.audit_retention_days) if d and d > 0] or [0])
    if (gone := datastate.prune_by_age(days)):
        db.audit("act_purge", detail=code("audit_purge_backups", gone, days))
    if res["scans"] or res["audit"]:
        log.info("Retention: deleted %s reports and %s activity log entries", res["scans"], res["audit"])
        db.audit("act_purge", detail=code("audit_purge", res["scans"], res["audit"]))


async def _janitor():
    from . import updatecheck
    last_purge = 0.0
    while True:
        auth.cleanup()
        if updatecheck.due():
            await run_in_threadpool(updatecheck.check_now)
        if time.time() - last_purge > 6 * 3600:
            last_purge = time.time()
            try:
                await run_in_threadpool(_purge)
            except Exception:  # noqa: BLE001
                log.exception("Could not apply retention periods")
        await asyncio.sleep(60)


@asynccontextmanager
async def lifespan(app):
    db.init()
    task = asyncio.create_task(_janitor())
    problems = settings.validate()
    for p in problems:
        log.error("Configuration: %s", p)
    if settings.demo_mode:
        log.warning("DEMO_MODE is active – sign in with demo/demo, no real domain!")
    yield
    task.cancel()


routes = [
    Route("/login", login_page, methods=["GET"]),
    Route("/login", login_submit, methods=["POST"]),
    Route("/logout", logout, methods=["POST"]),
    Route("/lang/{code}", set_lang),
    Route("/", dashboard),
    Route("/scan", scan_start, methods=["POST"]),
    Route("/scan/{id:int}", scan_view),
    Route("/api/scan/{id:int}", scan_status),
    Route("/scans", scans_page),
    Route("/report/{id:int}", report_page),
    Route("/report/{id:int}/pdf", report_pdf),
    Route("/report/{id:int}/delete", scan_delete, methods=["POST"]),
    Route("/rules", rules_page),
    Route("/audit", audit_page),
    Route("/audit/diag", diag_page),
    Route("/audit/diag.json", diag_download),
    Route("/healthz", health),
    Route("/connection", connection_page),
    Route("/privacy", privacy_page),
    Route("/privacy/record", privacy_record_page),
    Route("/help", help_page),
    Route("/news", news_page),
    Route("/news/seen", news_seen),
    Route("/update/seen", update_seen),
    Route("/connection/approve", pin_approve, methods=["POST"]),
    Route("/connection/test", connection_test, methods=["POST"]),
    Route("/connection/reset", pin_reset, methods=["POST"]),
    Route("/connection/cert", cert_upload, methods=["POST"]),
    Route("/connection/cert/remove", cert_remove, methods=["POST"]),
    Mount("/static", StaticFiles(directory=os.path.join(BASE, "static")), name="static"),
]

async def _not_found(request: Request, exc: Exception) -> Response:
    """Unknown address: the normal page with navigation instead of a bare "Not Found"."""
    if request.url.path.startswith(("/api/", "/static/")):
        return PlainTextResponse("Not Found", status_code=404)
    return render(request, "error.html", {"msg": "not_found", "hint": "not_found_hint"}, 404)


async def _server_error(request: Request, exc: Exception) -> Response:
    """Unexpected error: a readable page (details only in the server log – never on the page)."""
    try:
        return harden(request, render(request, "error.html", {"msg": "server_error", "hint": "server_error_hint"}, 500))
    except Exception:  # noqa: BLE001 – the error page itself must never fail
        return harden(request, PlainTextResponse("Internal Server Error", status_code=500))


app = Starlette(routes=routes, middleware=[Middleware(SecurityHeaders)], lifespan=lifespan,
                exception_handlers={404: _not_found, 500: _server_error})
