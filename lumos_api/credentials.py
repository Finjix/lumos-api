"""The shared Lumos login (and other service keys), stored outside every repository, encrypted for the Windows user.

One file for every tool: `<home>/credentials.json` holds the long-lived refresh token, `<home>/token.json` the current
short-lived access token, so concurrent processes reuse the same token instead of each trading for its own.
Writes happen under the `credentials` lock.
"""
from __future__ import annotations

import base64
import os
import time
from dataclasses import dataclass, field
from pathlib import Path

from lumos_api.common import StoreError, event, home, locked, old_homes, read, write

# Tools that kept their own login before lumos-api: their stores are imported once into the shared one.
LEGACY_HOMES = (("VIDEO_RESKIN_HOME", "video-reskin"), ("VIDEO_BOOMER_HOME", "video-boomer"))
REFRESH_KEY = "lumos_refresh_token"


class MissingCredential(RuntimeError):
    """No usable login exists. Inaccessible storage raises StoreError instead."""


def path():
    return home() / "credentials.json"


def token_path():
    return home() / "token.json"


def _dpapi(data: bytes, protect: bool) -> bytes:
    """CryptProtectData/CryptUnprotectData for the current Windows user (other users and machines cannot read it)."""
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]
    source = Blob(len(data), ctypes.cast(ctypes.create_string_buffer(data, len(data)), ctypes.POINTER(ctypes.c_char)))
    result = Blob()
    function = ctypes.windll.crypt32.CryptProtectData if protect else ctypes.windll.crypt32.CryptUnprotectData
    if not function(ctypes.byref(source), None, None, None, None, 0x01, ctypes.byref(result)):
        raise OSError("Windows could not " + ("encrypt" if protect else "decrypt") + " the stored credential")
    try:
        return ctypes.string_at(result.pbData, result.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(result.pbData)


def _seal(text: str) -> str:
    raw = text.encode("utf-8")
    if os.name == "nt":
        return "dpapi:" + base64.b64encode(_dpapi(raw, True)).decode()
    return "plain:" + base64.b64encode(raw).decode()


def _open(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("invalid credential")
    kind, _, payload = value.partition(":")
    if kind not in ("dpapi", "plain") or not payload or (kind == "dpapi" and os.name != "nt"):
        raise ValueError("invalid or unsupported credential format")
    raw = base64.b64decode(payload, validate=True)
    return (_dpapi(raw, False) if kind == "dpapi" else raw).decode("utf-8")


def legacy_files() -> list[Path]:
    """Credential files of earlier stores: the per-tool ones, and lumos-api's own when it lived in %APPDATA% (as this
    process sees it, and each desktop app's redirected copy)."""
    files = [Path(os.environ[variable]) / "credentials.json" for variable, _ in LEGACY_HOMES if os.environ.get(variable)]
    files += [folder / "credentials.json" for folder in old_homes("lumos-api", *(name for _, name in LEGACY_HOMES))]
    return files


def _legacy_rows() -> dict:
    """Newest row per key across the earlier stores (only for the default home, never under LUMOS_API_HOME)."""
    rows: dict = {}
    for file in legacy_files():
        try:
            data = read(file)
        except (OSError, ValueError):
            continue
        for key, row in data.items():
            if isinstance(row, dict) and row.get("value") and str(row.get("saved_at", "")) >= str(rows.get(key, {}).get("saved_at", "")):
                rows[key] = {**row, "imported_from": str(file)}
    return rows


def _load() -> dict:
    try:
        data = read(path())
        if not isinstance(data, dict):
            raise ValueError("invalid credential file")
        return data
    except FileNotFoundError:
        if os.environ.get("LUMOS_API_HOME"):
            return {}
        with locked("credentials"):
            if path().exists():
                return _load()
            imported = _legacy_rows()
            if imported:
                write(path(), imported)
                event("import", sources=sorted({row["imported_from"] for row in imported.values()}))
            return imported
    except (OSError, ValueError) as error:
        # Never replace a temporarily unreadable file with an empty store.
        raise StoreError(path(), "read") from error


def _store(key: str, secret: str | None, **extra):
    with locked("credentials"):
        data = _load()
        if secret is None:
            data.pop(key, None)
        else:
            data[key] = {"value": _seal(secret), "saved_at": time.strftime("%Y-%m-%d %H:%M:%S"), **extra}
        write(path(), data)


def _get(key: str) -> tuple[str | None, dict]:
    data = _load()
    if key not in data:
        return None, {}
    row = data[key]
    try:
        return _open(row["value"]), row
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise StoreError(path(), "decrypt") from error


def get_secret(key: str) -> str | None:
    return _get(key)[0]


def save_secret(key: str, secret: str | None):
    _store(key, secret)


def lumos_refresh_token() -> str:
    value, _ = _get(REFRESH_KEY)
    if not value:
        raise MissingCredential("not logged in to Lumos yet: run login (the user scans a Feishu QR code)")
    return value


def lumos_user() -> dict:
    return _get(REFRESH_KEY)[1].get("user") or {}


def save_lumos_login(token: str, user: dict | None = None):
    """Store the refresh token; keeps the stored user name when `user` is not given."""
    with locked("token"), locked("credentials"):
        known = lumos_user() if user is None else {k: user.get(k) for k in ("user_id", "name")}
        forget_access_token()
        _store(REFRESH_KEY, token, user=known)


def update_lumos_user(user: dict):
    """Update only metadata. A concurrent refresh may have rotated the credential during the user lookup."""
    with locked("credentials"):
        data = _load()
        row = data.get(REFRESH_KEY)
        if row and user:
            known = {k: user.get(k) for k in ("user_id", "name")}
            if row.get("user") != known:
                row["user"] = known
                write(path(), data)


def forget_lumos_login():
    with locked("token"), locked("credentials"):
        forget_access_token()
        _store(REFRESH_KEY, None)


@dataclass(frozen=True)
class AccessToken:
    value: str = field(repr=False)
    expires: float
    revision: str


def cached_access() -> AccessToken | None:
    """One atomic snapshot. Old clients' files have no revision."""
    try:
        row = read(token_path())
        return AccessToken(_open(row["value"]), float(row["expires"]), row.get("revision", ""))
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise StoreError(token_path(), "read or decrypt") from error


def access_token() -> tuple[str | None, float]:
    """The shared access token and its expiry (epoch seconds), or (None, 0) if there is none."""
    cached = cached_access()
    return (cached.value, cached.expires) if cached else (None, 0.0)


def save_access_token(value: str, expires: float) -> AccessToken:
    # The server can return the same token string. Peers still need to recognize a completed refresh.
    cached = AccessToken(value, expires, os.urandom(8).hex())
    with locked("token"), locked("credentials"):
        write(token_path(), {"value": _seal(value), "expires": expires, "revision": cached.revision,
                             "saved_at": time.strftime("%Y-%m-%d %H:%M:%S"), "pid": os.getpid()})
    return cached


def forget_access_token():
    with locked("token"), locked("credentials"):
        try:
            token_path().unlink(missing_ok=True)
        except OSError as error:
            raise StoreError(token_path(), "clear") from error
