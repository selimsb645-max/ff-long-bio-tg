"""Garena flow for the FF LONG BIO bot: access token / guest account ->
session JWT -> set the profile bio -> verify it landed.

Two ways in, one back half:

* Access token path: token/inspect (token -> open_id) -> MajorLogin -> JWT.
* Guest path: guest100067.dat (guest_uid + guest_password, parsed in memory)
  -> oauth/guest/token/grant (uid + password -> access token) -> MajorLogin
  -> JWT.

The bio write is UpdateSocialBasicInfo on the client backend URL that
MajorLogin itself returned, Bearer JWT, AES-CBC protobuf body carrying the
bio text at field 8. The recipe is reimplemented cleanly here from the
endpoint shape; no seller backend, license gate or archiving code of any
inspected package is used.

Nothing secret is logged or written to disk: access tokens, guest
passwords and JWTs live in local variables only. Log lines carry stages
and the network route, never credential values or URLs that contain them.

Routing: Garena calls prefer the BD phone exit (BD_PROXY_URL, the chain
proxy on 127.0.0.1:8899) and fall back to a direct connection when the
proxy is down. The chosen route is logged, never silent.
"""

from __future__ import annotations

import importlib
import json
import logging
import os
import time

import httpx
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

log = logging.getLogger("ff_flow")

AES_KEY = b"Yg&tc%DEuh6%Zc^8"
AES_IV = b"6oyZDr22E3ychjM%"
RELEASE_VERSION = "OB55"

GRANT_URL = "https://100067.connect.garena.com/oauth/guest/token/grant"
INSPECT_URL = "https://100067.connect.garena.com/oauth/token/inspect"
# Public MSDK client identity for app 100067, the same constant the owner's
# own bots send with the guest grant.
GRANT_CLIENT_ID = "100067"
GRANT_CLIENT_SECRET = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"

GRANT_UA = "Dalvik/2.1.0 (Linux; U; Android 12; SM-G998B)"
INSPECT_UA = "GarenaMSDK/4.0.19P4(G011A ;Android 9;en;US;)"
API_UA = "Dalvik/2.1.0 (Linux; U; Android 9; ASUS_I005D Build/PI)"
BIO_UA = "Dalvik/2.1.0 (Linux; U; Android 11; SM-A305F Build/RP1A.200720.012)"


class FlowError(Exception):
    """A named stage of the flow failed. `stage` is one of:
    guestfile, grant, inspect, majorlogin, profile, setbio."""

    def __init__(self, stage: str, detail: str = ""):
        super().__init__(f"{stage}: {detail}")
        self.stage = stage
        self.detail = detail


# ---------------------------------------------------------------------------
# Routing
# ---------------------------------------------------------------------------

_route_cache: dict = {"proxy": None, "label": "", "checked": 0.0}
_ROUTE_TTL = 60.0


def current_route() -> tuple[str | None, str]:
    """Return (proxy_url_or_None, human label) for Garena calls.

    BD_PROXY_URL set and healthy (egress country BD) -> use it.
    BD_PROXY_URL set but dead -> direct. Unset -> direct.
    """
    px = (os.environ.get("BD_PROXY_URL") or "").strip()
    if not px:
        return None, "DIRECT (BD_PROXY_URL not set)"
    now = time.time()
    if _route_cache["checked"] and now - _route_cache["checked"] < _ROUTE_TTL:
        return _route_cache["proxy"], _route_cache["label"]
    healthy = False
    for attempt in range(2):
        try:
            r = httpx.get("https://ipinfo.io/json", proxy=px, timeout=8,
                          trust_env=False)
            d = r.json() if r.status_code == 200 else {}
            healthy = d.get("country") == "BD"
            if healthy:
                break
        except Exception:
            healthy = False
        time.sleep(1)
    if healthy:
        proxy, label = px, f"BD proxy {px} (exit country BD)"
    else:
        proxy, label = None, "DIRECT (BD proxy down)"
    _route_cache.update(proxy=proxy, label=label, checked=now)
    log.info("garena route: %s", label)
    return proxy, label


def _client(proxy: str | None) -> httpx.Client:
    return httpx.Client(trust_env=False, proxy=proxy, timeout=25,
                        verify=False, follow_redirects=False)


# ---------------------------------------------------------------------------
# Protobuf wire helpers (same minimal style as the owner's modules)
# ---------------------------------------------------------------------------

def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _f_varint(field: int, value: int) -> bytes:
    return _varint((field << 3) | 0) + _varint(int(value))


def _f_bytes(field: int, value: bytes) -> bytes:
    return _varint((field << 3) | 2) + _varint(len(value)) + value


def _f_str(field: int, value: str) -> bytes:
    return _f_bytes(field, value.encode("utf-8"))


def _enc(plain: bytes) -> bytes:
    return AES.new(AES_KEY, AES.MODE_CBC, AES_IV).encrypt(pad(plain, AES.block_size))


def _walk(buf: bytes) -> dict[int, list]:
    """Parse a protobuf buffer into {field: [(wire_type, value), ...]}."""
    out: dict[int, list] = {}
    i, n = 0, len(buf)
    while i < n:
        key = shift = 0
        while True:
            if i >= n:
                return out
            b = buf[i]
            i += 1
            key |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                break
        field, wt = key >> 3, key & 7
        if wt == 0:
            v = shift = 0
            while i < n:
                b = buf[i]
                i += 1
                v |= (b & 0x7F) << shift
                shift += 7
                if not b & 0x80:
                    break
            out.setdefault(field, []).append((wt, v))
        elif wt == 2:
            ln = shift = 0
            while i < n:
                b = buf[i]
                i += 1
                ln |= (b & 0x7F) << shift
                shift += 7
                if not b & 0x80:
                    break
            out.setdefault(field, []).append((wt, buf[i:i + ln]))
            i += ln
        elif wt == 5:
            out.setdefault(field, []).append((wt, buf[i:i + 4]))
            i += 4
        elif wt == 1:
            out.setdefault(field, []).append((wt, buf[i:i + 8]))
            i += 8
        else:
            break
    return out


def _first(fields: dict[int, list], num: int, wt: int | None = None):
    for w, v in fields.get(num, []):
        if wt is None or w == wt:
            return v
    return None


def _first_str(fields: dict[int, list], num: int) -> str | None:
    v = _first(fields, num, 2)
    if isinstance(v, bytes):
        try:
            return v.decode("utf-8")
        except UnicodeDecodeError:
            return None
    return None


def _scan_for_text(buf: bytes, text: str, depth: int = 0) -> bool:
    """True when any length-delimited field at any depth equals `text`."""
    if depth > 6:
        return False
    for _num, items in _walk(buf).items():
        for wt, v in items:
            if wt != 2 or not isinstance(v, bytes):
                continue
            try:
                if v.decode("utf-8") == text:
                    return True
            except UnicodeDecodeError:
                pass
            if len(v) > 2 and _scan_for_text(v, text, depth + 1):
                return True
    return False


# ---------------------------------------------------------------------------
# Guest file parsing (memory only)
# ---------------------------------------------------------------------------

def parse_guest_dat(raw: bytes) -> tuple[str, str]:
    """Parse guest100067.dat bytes -> (guest_uid, guest_password).

    The real file is plain JSON shaped
    {"guest_account_info": {"com.garena.msdk.guest_uid": "...",
                            "com.garena.msdk.guest_password": "..."}}.
    Flat variants with guest_uid/guest_password (or uid/password) keys are
    accepted too. Raises FlowError('guestfile', ...) on anything else.
    The parsed values are returned to the caller and never stored here.
    """
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        raise FlowError("guestfile", "file is not valid JSON")
    if not isinstance(data, dict):
        raise FlowError("guestfile", "unexpected JSON shape")
    candidates = [data]
    inner = data.get("guest_account_info")
    if isinstance(inner, dict):
        candidates.insert(0, inner)

    def pick(d: dict, names: tuple[str, ...]):
        for name in names:
            v = d.get(name)
            if v is not None and str(v).strip():
                return str(v).strip()
        return None

    uid = pw = None
    for cand in candidates:
        uid = uid or pick(cand, ("com.garena.msdk.guest_uid", "guest_uid", "uid"))
        pw = pw or pick(cand, ("com.garena.msdk.guest_password", "guest_password", "password"))
    if not uid or not pw:
        raise FlowError("guestfile", "guest_uid / guest_password not found")
    return uid, pw


# ---------------------------------------------------------------------------
# Token stages
# ---------------------------------------------------------------------------

def grant_access_token(uid: str, password: str) -> tuple[str, str, int]:
    """Guest grant: uid + password -> (open_id, access_token, platform).

    Same recipe as the guild bot's get_access_token. The password and the
    returned token are never logged.
    """
    proxy, _label = current_route()
    headers = {
        "User-Agent": GRANT_UA,
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept-Encoding": "gzip, deflate, br",
        "Connection": "close",
    }
    form = {
        "uid": uid,
        "password": password,
        "response_type": "token",
        "client_type": "2",
        "client_secret": GRANT_CLIENT_SECRET,
        "client_id": GRANT_CLIENT_ID,
    }
    last = "no answer"
    for attempt in range(4):
        try:
            with _client(proxy) as c:
                r = c.post(GRANT_URL, headers=headers, data=form)
            if r.status_code == 200:
                d = r.json()
                oid, at = d.get("open_id"), d.get("access_token")
                if oid and at:
                    log.info("grant ok (route %s)", _label)
                    return str(oid), str(at), int(d.get("platform", 4) or 4)
                last = "grant response missing open_id/access_token"
            elif r.status_code == 429:
                last = "HTTP 429 (rate limited)"
                time.sleep(1)
                continue
            else:
                last = f"HTTP {r.status_code}"
        except Exception as e:
            last = type(e).__name__
        time.sleep(0.5)
    raise FlowError("grant", last)


def inspect_token(access_token: str) -> tuple[str, int]:
    """Token inspect: access token -> (open_id, platform).

    The token travels in the query string to Garena's own host, exactly as
    the owner's proven flow does. The URL is never logged.
    """
    proxy, _label = current_route()
    try:
        with _client(proxy) as c:
            r = c.get(INSPECT_URL, params={"token": access_token},
                      headers={"User-Agent": INSPECT_UA})
        d = r.json()
    except Exception as e:
        raise FlowError("inspect", type(e).__name__)
    if not isinstance(d, dict) or "error" in d or not d.get("open_id"):
        raise FlowError("inspect", "token rejected by Garena")
    log.info("inspect ok (route %s)", _label)
    return str(d["open_id"]), int(d.get("platform", 4) or 4)


_ml_module = None
_ml_proxy: str | None = None


def _majorlogin(proxy: str | None):
    """Import (or reload) ff_majorlogin with BD_PROXY_URL set to the chosen
    route, because that module reads the proxy from the env at import time.
    The module itself is the owner's proven code, unmodified."""
    global _ml_module, _ml_proxy
    want = proxy or ""
    if _ml_module is not None and _ml_proxy == want:
        return _ml_module
    os.environ["BD_PROXY_URL"] = want
    if _ml_module is None:
        import ff_majorlogin as m
    else:
        import ff_majorlogin as m
        importlib.reload(m)
    _ml_module, _ml_proxy = m, want
    return m


def mint_jwt(uid_hint: str, open_id: str, access_token: str) -> dict:
    """MajorLogin -> {jwt, url, region, account_id, ...}. Raises
    FlowError('majorlogin', ...) when every payload/host is refused."""
    proxy, label = current_route()
    module = _majorlogin(proxy)
    try:
        res = module.major_login(uid_hint, open_id, access_token)
    except Exception as e:
        raise FlowError("majorlogin", type(e).__name__)
    if not res or not res.get("jwt") or not res.get("url"):
        raise FlowError("majorlogin", "login refused (no JWT returned)")
    log.info("majorlogin ok (route %s)", label)
    return res


def resolve_from_token(access_token: str) -> dict:
    """Access token -> MajorLogin result dict (with jwt/url/account_id)."""
    open_id, _pf = inspect_token(access_token)
    return mint_jwt(open_id, open_id, access_token)


def resolve_from_guest(uid: str, password: str) -> dict:
    """Guest uid + password -> MajorLogin result dict."""
    open_id, access_token, _pf = grant_access_token(uid, password)
    return mint_jwt(uid, open_id, access_token)


# ---------------------------------------------------------------------------
# Profile + bio
# ---------------------------------------------------------------------------

def _api_headers(jwt: str) -> dict:
    return {
        "User-Agent": API_UA,
        "Connection": "Keep-Alive",
        "Accept-Encoding": "gzip",
        "Authorization": f"Bearer {jwt}",
        "Content-Type": "application/x-www-form-urlencoded",
        "Expect": "100-continue",
        "X-Unity-Version": "2018.4.11f1",
        "X-GA": "v1 1",
        "X-GA-SV": str(int(time.time())),
        "ReleaseVersion": RELEASE_VERSION,
    }


def fetch_profile(base: str, jwt: str, account_id: int) -> dict:
    """GetPlayerPersonalShow -> {account_id, name, level, exp, likes, bio}.

    BasicInfo is field 1 of the reply (nickname 3, level 6, exp 7,
    likes 21). The social block is field 9 and the bio lives at its
    field 9. `bio` is None when the block cannot be parsed.
    """
    proxy, _label = current_route()
    body = _enc(_f_varint(1, int(account_id)) + _f_varint(2, 1))
    url = base.rstrip("/") + "/GetPlayerPersonalShow"
    try:
        with _client(proxy) as c:
            r = c.post(url, headers=_api_headers(jwt), data=body)
    except Exception as e:
        raise FlowError("profile", type(e).__name__)
    if r.status_code != 200:
        raise FlowError("profile", f"HTTP {r.status_code}")
    top = _walk(r.content)
    out: dict = {"account_id": int(account_id), "name": None, "level": None,
                 "exp": None, "likes": None, "bio": None}
    basic = _first(top, 1, 2)
    if isinstance(basic, bytes):
        bf = _walk(basic)
        out["name"] = _first_str(bf, 3)
        out["level"] = _first(bf, 6, 0)
        out["exp"] = _first(bf, 7, 0)
        out["likes"] = _first(bf, 21, 0)
    soc = _first(top, 9, 2)
    if isinstance(soc, bytes):
        out["bio"] = _first_str(_walk(soc), 9)
    return out


def bio_is_on_profile(base: str, jwt: str, account_id: int, text: str) -> bool:
    """Re-fetch the profile and confirm `text` is now on it, either via the
    parsed social field or an exact-match scan of the whole reply."""
    proxy, _label = current_route()
    body = _enc(_f_varint(1, int(account_id)) + _f_varint(2, 1))
    url = base.rstrip("/") + "/GetPlayerPersonalShow"
    try:
        with _client(proxy) as c:
            r = c.post(url, headers=_api_headers(jwt), data=body)
    except Exception:
        return False
    if r.status_code != 200:
        return False
    top = _walk(r.content)
    soc = _first(top, 9, 2)
    if isinstance(soc, bytes) and _first_str(_walk(soc), 9) == text:
        return True
    return _scan_for_text(r.content, text)


def set_bio(base: str, jwt: str, bio_text: str) -> None:
    """UpdateSocialBasicInfo with the bio text. Returns None on HTTP 200,
    raises FlowError('setbio', ...) otherwise.

    Body layout (the endpoint's own message): field 2 varint 17, empty
    submessages at 5, 6, 11 and 12, the bio string at field 8 and field 9
    varint 1, AES-CBC encrypted with the fixed client key.
    """
    proxy, label = current_route()
    payload = b"".join((
        _f_varint(2, 17),
        _f_bytes(5, b""),
        _f_bytes(6, b""),
        _f_str(8, bio_text),
        _f_varint(9, 1),
        _f_bytes(11, b""),
        _f_bytes(12, b""),
    ))
    body = _enc(payload)
    url = base.rstrip("/") + "/UpdateSocialBasicInfo"
    headers = {
        "Expect": "100-continue",
        "X-Unity-Version": "2018.4.11f1",
        "X-GA": "v1 1",
        "X-GA-SV": str(int(time.time())),
        "ReleaseVersion": RELEASE_VERSION,
        "Content-Type": "application/x-www-form-urlencoded",
        "User-Agent": API_UA,
        "Connection": "Keep-Alive",
        "Accept-Encoding": "gzip",
        "Authorization": f"Bearer {jwt}",
    }
    last = "no answer"
    for attempt in range(3):
        try:
            with _client(proxy) as c:
                r = c.post(url, headers=headers, data=body)
            if r.status_code == 200:
                log.info("setbio ok (route %s)", label)
                return
            snippet = (r.text or "")[:120].replace("\n", " ")
            last = f"HTTP {r.status_code} {snippet}".strip()
        except Exception as e:
            last = type(e).__name__
        log.warning("setbio attempt %d failed: %s", attempt + 1, last)
        time.sleep(0.6 * (attempt + 1))
    raise FlowError("setbio", last)
