"""Shared Lumos login from the command line.

  python -m lumos_api login [--timeout 300] [--no-open]   Feishu QR login (reuses a stored login that still works)
  python -m lumos_api auth [--forget-login]               show (or drop) the stored login
  python -m lumos_api doctor                              check the local shared store without contacting Lumos
"""
from __future__ import annotations

import argparse
import os
import sys
import time

from lumos_api import common, credentials, lumos, net


def doctor() -> None:
    """Compare desktop environments without sending requests, displaying secrets or starting a login."""
    print(f"client: {common.client()}")
    print(f"python: {sys.executable}")
    print(f"module: {lumos.__file__}")
    print(f"shared folder: {common.home()} ({'LUMOS_API_HOME' if os.environ.get('LUMOS_API_HOME') else 'default'})")
    with common.locked("token", timeout=5):
        print("token lock: OK")
        try:
            credentials.path().stat()
        except FileNotFoundError:
            raise credentials.MissingCredential("no shared store yet. Check the folder on both desktops, then run auth") from None
        except OSError as error:
            raise common.StoreError(credentials.path(), "inspect") from error
        credentials.lumos_refresh_token()
        print("stored login: readable (offline check only)")
        value, expires = credentials.access_token()
        print("access token:", "cached" if value and time.time() < expires else "needs refresh")


def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(prog="python -m lumos_api", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    login = sub.add_parser("login", help="Feishu QR login to Lumos (opens the QR image on screen)")
    login.add_argument("--timeout", type=float, default=300, help="seconds to wait for the scan")
    login.add_argument("--no-open", action="store_true", help="only write the QR image, do not open it")
    auth = sub.add_parser("auth", help="check the stored Lumos login")
    auth.add_argument("--forget-login", action="store_true", help="drop the stored Lumos login")
    sub.add_parser("doctor", help="check local access to the shared login without contacting Lumos")
    args = parser.parse_args()
    try:
        if args.command == "doctor":
            doctor()
            return
        if args.command == "login":
            from lumos_api import login as qr
            user = qr.run(timeout=args.timeout, open_image=not args.no_open)
        else:
            print(f"credentials: {credentials.path()}")
            if args.forget_login:
                credentials.forget_lumos_login()
            user = lumos.user()
        print(f"lumos: logged in as {user.get('name')} ({user.get('user_id')})")
        code = 0
    except credentials.MissingCredential as error:
        print(f"login needed: {error}", file=sys.stderr); code = 2
    except (RuntimeError, net.HttpError, TimeoutError) as error:
        print(f"service error: {error}", file=sys.stderr); code = 3
    raise SystemExit(code)


if __name__ == "__main__":
    main()
