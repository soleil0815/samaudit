# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Die SAMAUDIT-Autoren
""""Test connection" on the Connection page: a quick look at what sign-in and scan need, per DC from DC_HOSTS.

Only to the DCs (the egress guard applies as always), no password is sent, nothing is changed: no pin is written
or replaced – a certificate is only compared with the pinned one. Results are codes (state + i18n key), so the page
shows them in the reader's language with a hint what to do.

Per DC: DNS name → addresses, TCP 636 / 389 / 88 (Kerberos, if on) / 445 (SMB, if on), the certificate on 636
(pinned? valid?) and the clock of the DC (anonymous RootDSE "currentTime" – Kerberos needs at most 5 minutes)."""
from __future__ import annotations

import datetime as dt
import logging
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from .config import settings

log = logging.getLogger("samaudit.conntest")

MAX_HOSTS = 8
TIMEOUT = 3.0
SKEW_LIMIT = 300                # seconds – Kerberos refuses more than 5 minutes
_busy = threading.Lock()


def _item(key: str, state: str, value: str = "", hint: str = "") -> dict:
    """state: ok | warn | fail | info. key/hint are i18n keys; value is shown as it is (addresses, minutes …)."""
    return {"key": key, "state": state, "value": value, "hint": hint}


def _port(addr: str, port: int) -> str:
    try:
        with socket.create_connection((addr, port), timeout=TIMEOUT):
            return "ok"
    except socket.timeout:
        return "timeout"
    except ConnectionRefusedError:
        return "refused"
    except OSError:
        return "error"


def _context(verify: bool) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2      # never TLS 1.0/1.1, like the sign-in
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED if verify else ssl.CERT_NONE
    return ctx


def _handshake(host: str, addr: str, ctx: ssl.SSLContext) -> list[bytes]:
    from . import pins
    with socket.create_connection((addr, 636), timeout=TIMEOUT) as raw, ctx.wrap_socket(raw, server_hostname=host) as s:
        return pins.peer_chain(s)


def _certificate(host: str, addr: str, pin_key: str) -> dict:
    """TLS on 636, judged like the sign-in judges it (LDAP_CERT_MODE) – but read only: no pin is written."""
    from . import db, pins
    ctx = _context(verify=False)                      # first only looking – judged below
    try:
        chain = _handshake(host, addr, ctx)
    except (OSError, ssl.SSLError):
        return _item("ct_cert", "warn", "", "ct_hint_no_tls")
    if not chain:
        return _item("ct_cert", "warn", "", "ct_hint_no_tls")
    try:
        path = pins.verified_prefix(chain)            # only the part that is really signed in a row
    except Exception:  # noqa: BLE001
        return _item("ct_cert", "fail", "", "ct_hint_cert_unreadable")
    leaf, anchor = path[0], path[-1]
    days = (leaf.not_valid_after_utc - dt.datetime.now(dt.timezone.utc)).days
    mode = settings.ldap_cert_mode
    if mode == "trust":
        return _item("ct_cert", "info", f"{days}", "ct_hint_cert_trust")
    if mode == "verify":
        vctx = _context(verify=True)
        try:
            import os
            if settings.ldap_ca_file and os.path.isfile(settings.ldap_ca_file):
                vctx.load_verify_locations(settings.ldap_ca_file)
            else:
                vctx.load_default_certs()
            _handshake(host, addr, vctx)
        except (OSError, ssl.SSLError):
            return _item("ct_cert", "fail", f"{days}", "ct_hint_cert_ca")
    else:
        fp = pins.fingerprint(anchor)
        pin = db.get_pin(pin_key)
        if pin is not None:
            if not pins._anchor_matches(pin, fp, path, anchor):
                return _item("ct_cert", "fail", f"{days}", "ct_hint_cert_changed")
        else:
            family = db.family_pins(host)
            if not family:
                return _item("ct_cert", "info", f"{days}", "ct_hint_cert_new")
            if not any(pins._anchor_matches(p, fp, path, anchor) for p in family):
                # another DC behind the same name: the sign-in decides (same CA / approval) – not an error here
                return _item("ct_cert", "info", f"{days}", "ct_hint_cert_other_dc")
    if days < 0:
        return _item("ct_cert", "fail", f"{days}", "ct_hint_cert_expired")
    if days < 30:
        return _item("ct_cert", "warn", f"{days}", "ct_hint_cert_soon")
    return _item("ct_cert", "ok", f"{days}", "")


def _clock(addr: str) -> dict:
    """Anonymous RootDSE read of currentTime on port 389 (no bind, no password) – the clock difference."""
    try:
        import ldap3
        server = ldap3.Server(addr, port=389, use_ssl=False, get_info=ldap3.NONE, connect_timeout=TIMEOUT)
        conn = ldap3.Connection(server, auto_bind=False, read_only=True, receive_timeout=TIMEOUT,
                                raise_exceptions=False)
        conn.open()
        try:
            conn.search("", "(objectClass=*)", search_scope=ldap3.BASE, attributes=["currentTime"])
            raw = conn.entries[0]["currentTime"].value if conn.entries else None
        finally:
            conn.unbind()
    except Exception as e:  # noqa: BLE001
        log.debug("connection test: clock not readable (%s)", e.__class__.__name__)
        return _item("ct_clock", "info", "", "ct_hint_clock_unknown")
    if isinstance(raw, str):
        try:
            raw = dt.datetime.strptime(raw.split(".")[0].rstrip("Z"), "%Y%m%d%H%M%S").replace(tzinfo=dt.timezone.utc)
        except ValueError:
            raw = None
    if not isinstance(raw, dt.datetime):
        return _item("ct_clock", "info", "", "ct_hint_clock_unknown")
    if raw.tzinfo is None:
        raw = raw.replace(tzinfo=dt.timezone.utc)
    skew = abs((dt.datetime.now(dt.timezone.utc) - raw).total_seconds())
    shown = f"{skew / 60:.1f} min" if skew >= 60 else f"{skew:.0f} s"
    if skew > SKEW_LIMIT:
        return _item("ct_clock", "fail", shown, "ct_hint_clock_skew")
    return _item("ct_clock", "ok", shown, "")


def _one(host: str) -> dict:
    from . import kerberos
    items: list[dict] = []
    out: dict = {"host": host, "items": items}
    try:
        addrs = sorted({str(i[4][0]) for i in socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)})
    except OSError:
        items.append(_item("ct_dns", "fail", "", "ct_hint_dns"))
        return out
    addr = addrs[0]
    shown = ", ".join(addrs[:4]) + (" …" if len(addrs) > 4 else "")
    if len(addrs) > 1:
        shown += f" – {addr}"          # the address the ports, certificate and clock below were tested on
    items.append(_item("ct_dns", "ok", shown, "ct_hint_dns_more" if len(addrs) > 1 else ""))
    pin_key = host if len(addrs) == 1 else f"{host} [{addr}]"
    ports = {636: "ct_hint_636", 389: "ct_hint_389"}
    if settings.ldap_port not in ports:
        ports[settings.ldap_port] = "ct_hint_ldap_port"
    if settings.ldap_kerberos:
        ports[88] = "ct_hint_88"
    if settings.smb_checks:
        ports[445] = "ct_hint_445"
    with ThreadPoolExecutor(len(ports)) as ex:
        res = dict(zip(ports, ex.map(lambda p: _port(addr, p), ports), strict=True))
    for port, hint in ports.items():
        state = "ok" if res[port] == "ok" else ("warn" if port in (636, 88) else "fail")
        key = f"ct_port_{port}" if port in (636, 389, 88, 445) else "ct_port_ldap"
        items.append(_item(key, state, res[port], "" if state == "ok" else hint))
    if res[636] == "ok":
        items.append(_certificate(host, addr, pin_key))
    if res[389] == "ok":
        items.append(_clock(addr))
    if settings.ldap_kerberos and not kerberos.is_dns_name(host):
        items.append(_item("ct_kerberos_name", "warn", "", "kerberos_reason_ip"))
    return out


def _demo() -> list[dict]:
    """Made-up results for the demo mode (no network)."""
    return [{"host": "dc01.firma.local", "items": [
        _item("ct_dns", "ok", "10.0.10.10"), _item("ct_port_636", "ok", "ok"), _item("ct_port_389", "ok", "ok"),
        _item("ct_port_88", "ok", "ok"), _item("ct_port_445", "ok", "ok"), _item("ct_cert", "ok", "312"),
        _item("ct_clock", "ok", "2 s")]},
        {"host": "dc02.firma.local", "items": [
            _item("ct_dns", "ok", "10.0.10.11"), _item("ct_port_636", "warn", "refused", "ct_hint_636"),
            _item("ct_port_389", "ok", "ok"), _item("ct_port_88", "ok", "ok"), _item("ct_port_445", "ok", "ok"),
            _item("ct_clock", "fail", "7.5 min", "ct_hint_clock_skew")]}]


MIN_INTERVAL = 10.0             # seconds between two real tests (repeated clicks get the last result)
KEEP_SECONDS = 900              # the last result is shown on the Connection page for this long
_last: dict = {}


def run() -> tuple[list[dict] | None, bool]:
    """(results per DC, ran) – ran=False: the result of a test a few seconds ago, or None if one is running."""
    if settings.demo_mode:
        return _demo(), True
    if _last and time.monotonic() - _last["at"] < MIN_INTERVAL:
        return _last["results"], False
    if not _busy.acquire(blocking=False):
        return None, False
    try:
        hosts = settings.dc_hosts[:MAX_HOSTS]
        with ThreadPoolExecutor(max(1, len(hosts))) as ex:
            results = list(ex.map(_one, hosts))
        _last.update(at=time.monotonic(), results=results)
        return results, True
    finally:
        _busy.release()


def last() -> list[dict] | None:
    """The last result while it is recent (shown after the redirect of the test form)."""
    if settings.demo_mode:
        return _demo()
    if _last and time.monotonic() - _last["at"] < KEEP_SECONDS:
        return _last["results"]
    return None


def summary(results: list[dict]) -> str:
    """ok | warn | fail – the worst state of all items."""
    states = {i["state"] for r in results for i in r["items"]}
    return "fail" if "fail" in states else "warn" if "warn" in states else "ok"
