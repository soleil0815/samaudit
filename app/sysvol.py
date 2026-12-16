# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Die SAMAUDIT-Autoren
"""SYSVOL analysis over SMB with the signed-in user's credentials:
- Group Policy Preferences with stored passwords (cpassword, autologon)
- security templates (GptTmpl.inf), administrative templates (Registry.pol),
  registry items of Group Policy Preferences that write HKLM (Registry.xml), advanced audit policy (audit.csv)
- logon scripts (NETLOGON, GPO scripts) with possible plain-text passwords"""
from __future__ import annotations

import logging
import errno
import re
import struct
from typing import Any

from .config import settings

log = logging.getLogger("samaudit.sysvol")

GPP_FILES = {"groups.xml", "services.xml", "scheduledtasks.xml", "datasources.xml", "drives.xml", "printers.xml",
             "registry.xml"}
_CPASS = re.compile(rb'cpassword="([^"]+)"', re.IGNORECASE)
_USER = re.compile(rb'(?:userName|accountName|runAs|newName)="([^"]*)"', re.IGNORECASE)
# bounded gaps keep the search linear – an unbounded [^>]* backtracks quadratically on crafted GPP files
_AUTOLOGON = re.compile(rb'name="DefaultPassword"[^>]{0,2048}?value="([^"]{1,4096})"', re.IGNORECASE)

SCRIPT_EXT = (".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".kix", ".js", ".wsf", ".ini", ".cfg", ".txt")
MAX_SCRIPT_FILES = 1500
SECRET_PATTERNS = [
    ("net use /user", re.compile(r"net\s+use\s+.*?/user:\S+\s+(?!\*)\S+", re.I)),
    ("ConvertTo-SecureString", re.compile(r"ConvertTo-SecureString\s+[\"'][^\"']{4,}[\"']\s+-AsPlainText", re.I)),
    ("password=", re.compile(r"\b(?:password|passwd|pwd|kennwort|passwort)\s*[=:]\s*[\"']?[^\s\"'$%{]{4,}", re.I)),
    ("runas /savecred", re.compile(r"runas\s+.*?/savecred", re.I)),
    ("-Password", re.compile(r"-(?:Password|Credential)\s+[\"'][^\"']{4,}[\"']", re.I)),
]


def _decode(data: bytes) -> str:
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", "replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


class CIDict(dict):
    """Dictionary with case-insensitive keys (like Windows for INF files)."""

    def __init__(self, *a, **kw):
        super().__init__()
        for k, v in dict(*a, **kw).items():
            self[k] = v

    def __setitem__(self, k, v):
        super().__setitem__(str(k).lower(), v)

    def __getitem__(self, k):
        return super().__getitem__(str(k).lower())

    def __contains__(self, k):
        return super().__contains__(str(k).lower())

    def get(self, k, default=None):
        return super().get(str(k).lower(), default)

    def setdefault(self, k, default=None):
        return super().setdefault(str(k).lower(), default)


def parse_gpttmpl(text: str) -> dict:
    """Read GptTmpl.inf line by line – as robust as Windows itself: lines without "=" (e.g. in
    [Service General Setting]: "Spooler",4,"") are read as name + rest after the first comma,
    instead of discarding the whole file. Sections and keys are case-insensitive."""
    out: CIDict = CIDict()
    sec: CIDict | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            sec = out.setdefault(line[1:-1].strip(), CIDict())
            continue
        if sec is None:
            continue
        if "=" in line:
            k, v = line.split("=", 1)
        elif "," in line:
            k, v = line.split(",", 1)
        else:
            k, v = line, ""
        sec[k.strip()] = v.strip()
    return out


def parse_registry_pol(b: bytes) -> dict:
    """Registry.pol (PReg) → {'key\\value' (lower case): data}."""
    out: dict[str, object] = {}
    if len(b) < 8 or b[:4] != b"PReg":
        return out
    i, n = 8, len(b)

    def read_str() -> str:
        nonlocal i
        j = i
        while j + 1 < n and b[j:j + 2] != b"\x00\x00":
            j += 2
        s = b[i:j].decode("utf-16-le", "replace")
        i = j + 2
        return s

    while i + 1 < n:
        if b[i:i + 2] != b"[\x00":
            i += 2
            continue
        i += 2
        try:
            key = read_str(); i += 2               # ;
            val = read_str(); i += 2               # ;
            typ = struct.unpack_from("<I", b, i)[0]; i += 6
            size = struct.unpack_from("<I", b, i)[0]; i += 6
            data = b[i:i + size]; i += size
            i += 2                                  # ]
        except struct.error:
            break
        if typ in (1, 2):
            v: object = data.decode("utf-16-le", "replace").rstrip("\x00")
        elif typ == 4 and len(data) >= 4:
            v = struct.unpack("<I", data[:4])[0]
        elif typ == 11 and len(data) >= 8:
            v = struct.unpack("<Q", data[:8])[0]
        elif typ == 7:
            v = [x for x in data.decode("utf-16-le", "replace").split("\x00") if x]
        else:
            v = data.hex()
        if val.startswith("**del.") or val.startswith("**Del."):
            continue
        out[f"{key}\\{val}".lower()] = v
    return out


MAX_GPP_REG_ITEMS = 20000
MAX_GPP_REG_BYTES = 16_000_000
_XML_DTD = re.compile(r"<!(?:DOCTYPE|ENTITY)", re.IGNORECASE)


def _refuse_dtd(text: str) -> bool:
    """True if expat sees a document type declaration or an entity declaration anywhere in the text."""
    import xml.parsers.expat as expat

    class Refused(Exception):
        pass

    def refuse(*_a):
        raise Refused

    p = expat.ParserCreate()
    p.StartDoctypeDeclHandler = refuse
    p.EntityDeclHandler = refuse
    p.ExternalEntityRefHandler = refuse
    try:
        p.Parse(text, True)
    except Refused:
        return True
    except expat.ExpatError:
        return False          # malformed – the ElementTree pass below rejects it
    return False


def parse_gpp_registry(data: bytes, user_part: bool = False) -> list[dict] | None:
    """GPP Registry.xml → [{"key": 'path\\name' (lower case, without hive), "value", "type", "action", "disabled",
    "filtered"}] for HKEY_LOCAL_MACHINE only. In the user part only items running as SYSTEM (not "Run in logged-on
    user's security context") are kept – only those can write HKLM. None if the file cannot be evaluated completely
    (unparsable, a DTD, more than MAX_GPP_REG_ITEMS items): the rules then say "not checkable" for this GPO."""
    import xml.etree.ElementTree as ET
    text = _decode(data)
    if _XML_DTD.search(text) or "\x00" in text:
        return None
    text = re.sub(r"^\s*<\?xml[^>]{0,200}\?>", "", text)   # the encoding declaration no longer applies to the str
    # No DTD is accepted (regex above and an expat pass that stops at any doctype/entity declaration), so no
    # entity can be declared or expanded; ElementTree never loads external resources.
    if _refuse_dtd(text):
        return None
    try:
        root = ET.fromstring(text)  # noqa: S314 – DTDs refused above
    except (ET.ParseError, ValueError):
        return None
    out: list[dict] = []

    def tag(el) -> str:
        return str(el.tag).rsplit("}", 1)[-1]

    def has_filters(el) -> bool:
        f = next((c for c in el if tag(c) == "Filters"), None)
        return f is not None and len(f) > 0

    def walk(el, disabled: bool, filtered: bool, depth: int) -> None:
        if depth > 32:
            return
        for ch in el:
            if len(out) > MAX_GPP_REG_ITEMS:
                return
            t = tag(ch)
            dis = disabled or (ch.get("disabled") or "").strip() == "1"
            flt = filtered or has_filters(ch)
            if t == "Registry":
                props = next((c for c in ch if tag(c) == "Properties"), None)
                if props is None:
                    continue
                if (props.get("hive") or "").strip().upper() not in ("HKEY_LOCAL_MACHINE", "HKLM"):
                    continue
                if user_part and (ch.get("userContext") or "").strip() == "1":
                    continue                            # runs as the user: cannot write HKLM
                name = (props.get("name") or "").strip()
                if not name:                            # "(Default)" value of a key – not used by any check
                    continue
                raw = (props.get("value") or "").strip()
                typ = (props.get("type") or "").strip().upper()
                val: object = raw
                if typ in ("REG_DWORD", "REG_QWORD"):
                    try:
                        val = int(raw, 16)              # GPP stores DWORD/QWORD as hex digits ("00000001")
                    except ValueError:
                        val = None
                key = (props.get("key") or "").strip().strip("\\")
                out.append({"key": f"{key}\\{name}".lower(), "value": val, "type": typ,
                            "action": (props.get("action") or "U").strip().upper()[:1] or "U",
                            "disabled": dis, "filtered": flt})
            elif t == "Collection":
                walk(ch, dis, flt, depth + 1)

    walk(root, False, False, 0)
    return None if len(out) > MAX_GPP_REG_ITEMS else out


def parse_audit_csv(text: str) -> dict:
    """audit.csv → {subcategory GUID (lower case) or name: Setting Value}."""
    import csv
    import io
    csv.field_size_limit(10_000_000)
    out = {}
    for row in csv.DictReader(io.StringIO(text)):
        guid = (row.get("Subcategory GUID") or "").strip().strip("{}").lower()
        name = (row.get("Subcategory") or "").strip()
        try:
            val = int((row.get("Setting Value") or "0").strip() or 0)
        except ValueError:
            val = 0
        if guid:
            out[guid] = val
        if name:
            out[name.lower()] = val
    return out


def _scan_script(data: bytes, path: str, found: list) -> None:
    text = _decode(data[:600_000])
    for no, line in enumerate(text.splitlines(), 1):
        if len(line) > 2000:
            continue
        stripped = line.strip()
        if stripped.startswith(("REM ", "rem ", "::", "#", "'")) and "net use" not in stripped.lower():
            continue
        for kind, rx in SECRET_PATTERNS:
            if rx.search(line):
                found.append({"file": path, "line": no, "kind": kind})
                break
        if len(found) > 300:
            return


def kerberos_ticket(host: str, bind_name: str, password: str):
    """Kerberos ticket for SMB when LDAP did not use Kerberos (e.g. LDAPS): the password has just been accepted by
    the DC, so this request cannot count towards the account lockout. None if Kerberos is not possible."""
    if not settings.smb_checks:
        return None
    from . import kerberos, ldapseal, ldapsrc
    target = ldapsrc.kerberos_target(host, bind_name)
    if not target or not target.get("principal") or ldapseal.kerberos_failed_recently(target["target"]):
        return None
    try:
        return kerberos.new_ticket(target["principal"], password)
    except Exception as e:  # noqa: BLE001
        log.info("SYSVOL: no Kerberos ticket (%s) – NTLM is used", kerberos.reason(e))
        return None


def _register(server: str, username: str, password: str, kerberos: dict | None, result: dict) -> str:
    """SMB session: Kerberos with the ticket of the scan (if any), else NTLM. Returns the server name to use.
    Never pyspnego's "negotiate": it would try Kerberos and then NTLM with the password on its own."""
    import smbclient
    if kerberos:
        host = str(kerberos["host"]).lower()
        try:
            import spnego
            smbclient.register_session(host, username=spnego.KerberosCCache(ccache=kerberos["ccache"]),
                                       password=None, connection_timeout=settings.smb_timeout,
                                       require_signing=True, auth_protocol="kerberos")
            from . import ldapseal
            ldapseal.remember_seen(ldapseal.SEEN_SMB, host)
            result["auth"] = "kerberos"
            return host
        except Exception as e:  # noqa: BLE001
            from . import kerberos as krb
            result["kerberos_error"] = krb.reason(e)
            try:
                smbclient.reset_connection_cache(fail_on_error=False)
            except Exception:  # noqa: BLE001
                pass
            from . import ldapseal
            if ldapseal.was_seen(ldapseal.SEEN_SMB, host):
                # it worked before: someone blocking port 88 must not be able to force NTLM
                log.warning("SYSVOL: Kerberos to %s not possible (it worked before) – no fallback to NTLM", host)
                raise RuntimeError("@err_smb_kerberos_lost") from None
            log.info("SYSVOL: Kerberos to %s not possible (%s) – NTLM is used", host, result["kerberos_error"])
    if not settings.ldap_ntlm:
        # NTLM does not authenticate the DC (and gives an attacker in between something to crack): only when the
        # operator switched it on (LDAP_NTLM=true). Otherwise SYSVOL is not read – the rules say "not checkable".
        result.setdefault("kerberos_error", "no_ticket" if not kerberos else "other")
        raise RuntimeError("@err_smb_no_ntlm")
    # NTLM: to the address LDAP has just verified, so NTLM goes to the checked DC, not to a new DNS answer
    result["auth"] = "ntlm"
    smbclient.register_session(server, username=username, password=password,
                               connection_timeout=settings.smb_timeout, require_signing=True,
                               auth_protocol="ntlm")
    return server


def scan(server: str, fqdn: str, username: str, password: str, gpos: list[dict], gpo_links: dict,
         kerberos: dict | None = None) -> dict:
    """kerberos: {"ccache": "MEMORY:…", "host": "dc01.firma.local"} – the ticket of the scan for SMB, or None."""
    result: dict[str, Any] = {"status": "ok", "error": None, "gpp_passwords": [], "secedit": {}, "regpol": {},
              "gppreg": {}, "gppreg_errors": [], "audit": {},
              "script_secrets": [], "files_scanned": 0, "unreadable_gpos": [], "limits": []}
    if not settings.smb_checks:
        result["status"] = "disabled"
        return result
    try:
        import smbclient
        from smbclient import path as smbpath
    except ImportError as e:
        result.update(status="error", error=f"@err_smb_missing|{e}")   # translated with tv() in the report
        return result

    try:
        server = _register(server, username, password, kerberos, result)
    except Exception as e:  # noqa: BLE001
        result.update(status="error", error=str(e)[:300])
        return result

    read_errors: set[str] = set()   # GUIDs with read errors other than "file does not exist"

    def read(path: str, limit: int = 2_000_000) -> bytes | None:
        try:
            with smbclient.open_file(path, mode="rb") as fh:
                result["files_scanned"] += 1
                return fh.read(limit)
        except FileNotFoundError:
            return None
        except Exception as e:  # noqa: BLE001 – access denied, connection lost …: not the same as "not configured"
            name = type(e).__name__
            # smbprotocol raises SMBOSError (an OSError) with errno ENOENT for missing files
            if getattr(e, "errno", None) == errno.ENOENT or "notfound" in name.lower():
                return None
            log.warning("SYSVOL: %s not readable (%s)", path, name)
            g = re.search(r"\{[0-9A-Fa-f-]{36}\}", path)
            if g:
                read_errors.add(g.group(0).upper())
            return None

    budget = {"gpo": MAX_SCRIPT_FILES, "netlogon": MAX_SCRIPT_FILES}

    def scan_scripts(folder: str, label: str, pool: str):
        try:
            if not smbpath.isdir(folder):
                return
            for dirpath, _dirs, files in smbclient.walk(folder):
                for f in files:
                    if not f.lower().endswith(SCRIPT_EXT):
                        continue
                    if budget[pool] <= 0:
                        if pool not in result["limits"]:
                            result["limits"].append(pool)
                        return
                    budget[pool] -= 1
                    full = rf"{dirpath}\{f}"
                    data = read(full, 600_000)
                    if data:
                        try:
                            _scan_script(data, label + full[len(folder):], result["script_secrets"])
                        except Exception as e:  # noqa: BLE001 – one broken file does not stop the rest
                            log.debug("script %s: %s", full, e)
        except Exception as e:  # noqa: BLE001
            log.debug("scripts %s: %s", folder, e)

    sysvol = rf"\\{server}\SYSVOL\{fqdn}"
    root = rf"{sysvol}\Policies"
    names = {g["guid"].upper(): g["name"] for g in gpos}

    def _scan_gpo(base: str, guid: str, gname: str) -> None:
        # 1) Group Policy Preferences
        for scope in ("Machine", "User"):
            pref = rf"{base}\{scope}\Preferences"
            if smbpath.isdir(pref):
                seen = 0
                for dirpath, _dirs, files in smbclient.walk(pref):
                    seen += len(files)
                    if seen > 5000:
                        result["limits"].append(f"gpp:{guid}")
                        if guid not in result["gppreg_errors"]:   # registry items possibly not all seen
                            result["gppreg_errors"].append(guid)
                        break
                    for f in files:
                        if f.lower() not in GPP_FILES:
                            continue
                        full = rf"{dirpath}\{f}"
                        data = read(full)
                        if not data:
                            continue
                        short = full.split("\\Policies\\", 1)[-1]
                        if _CPASS.search(data):
                            users = sorted({u.decode("utf-8", "replace") for u in _USER.findall(data) if u})
                            result["gpp_passwords"].append({"gpo": gname, "guid": guid, "file": short,
                                                            "accounts": ", ".join(users) or "–"})
                        if _AUTOLOGON.search(data):
                            result["gpp_passwords"].append({"gpo": gname, "guid": guid, "file": short,
                                                            "accounts": "Autologon (DefaultPassword)"})
                        if f.lower() == "registry.xml":
                            if len(data) >= 2_000_000:          # the default read limit: read it whole
                                data = read(full, MAX_GPP_REG_BYTES + 1) or b""
                            items = None if len(data) > MAX_GPP_REG_BYTES else \
                                parse_gpp_registry(data, user_part=scope == "User")
                            if items is None:
                                # only the GPP registry values are "not checkable" – not the GPO's other settings
                                log.warning("SYSVOL: %s not evaluable", short)
                                if guid not in result["gppreg_errors"]:
                                    result["gppreg_errors"].append(guid)
                            else:
                                for it in items:
                                    it["scope"] = scope.lower()
                                result["gppreg"].setdefault(guid, []).extend(items)
            # 2) Administrative templates
            pol = read(rf"{base}\{scope}\Registry.pol")
            if pol:
                result["regpol"].setdefault(guid, {})[scope.lower()] = parse_registry_pol(pol)
            # 3) Scripts in GPOs
            scan_scripts(rf"{base}\{scope}\Scripts", rf"{gname}\{scope}\Scripts", "gpo")
        # 4) Security template and advanced audit policy
        inf = read(rf"{base}\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf", 1_000_000)
        if inf:
            result["secedit"][guid] = parse_gpttmpl(_decode(inf))
        aud = read(rf"{base}\Machine\Microsoft\Windows NT\Audit\audit.csv", 500_000)
        if aud:
            result["audit"][guid] = parse_audit_csv(_decode(aud))

    def gpo_readable(base: str) -> bool:
        try:
            return smbpath.isfile(rf"{base}\GPT.INI") and read(rf"{base}\GPT.INI", 4096) is not None
        except Exception:  # noqa: BLE001
            return False

    try:
        for entry in smbclient.scandir(root):
            guid = entry.name.upper()
            if not entry.is_dir() or not guid.startswith("{"):
                continue
            base = rf"{root}\{entry.name}"
            gname = names.get(guid, guid)
            if not gpo_readable(base):
                result["unreadable_gpos"].append(guid)   # e.g. security filtering: do not count as "empty"
                continue
            try:
                _scan_gpo(base, guid, gname)
            except Exception as e:  # noqa: BLE001 – one GPO must not end the whole SYSVOL scan
                log.warning("GPO %s: %s", guid, e)
                result["unreadable_gpos"].append(guid)
        # 5) NETLOGON (separate budget)
        scan_scripts(rf"{sysvol}\scripts", "NETLOGON", "netlogon")
        for g in sorted(read_errors):            # read errors: the GPO counts as unreadable, not as "empty"
            if g not in result["unreadable_gpos"]:
                result["unreadable_gpos"].append(g)
    except Exception as e:  # noqa: BLE001
        result.update(status="error", error=str(e)[:300])
    finally:
        try:
            smbclient.delete_session(server)
        except Exception:  # noqa: BLE001
            pass
        try:
            smbclient.reset_connection_cache()
        except Exception:  # noqa: BLE001
            pass
    return result
