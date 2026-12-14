"""The shared per-user settings folder, JSON helpers and a cross-process lock.

Every tool on the machine that talks to Lumos goes through this one folder, so they share a single login and a single
access token instead of each logging in on its own and pushing the others out.
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path


class StoreError(RuntimeError):
    """The shared store is inaccessible. A fresh QR login would only disrupt other clients."""

    def __init__(self, path: Path, operation: str):
        super().__init__(f"cannot {operation} {path} in the shared Lumos store. Use the same Windows user and "
                         "system Python as the other desktop app, with read/write access to the shared folder. "
                         "Check LUMOS_API_HOME and sandbox permissions. Do not scan a new QR code.")


def home() -> Path:
    """Per-user Lumos settings (credentials, access token, login browser profile); LUMOS_API_HOME overrides it.

    Deliberately not under AppData: the Claude and Codex desktop apps are MSIX packages, and Windows redirects what
    their child processes write into %APPDATA% / %LOCALAPPDATA% to a private per-app copy
    (%LOCALAPPDATA%\\Packages\\<app>\\LocalCache\\...). A store there was really one store per app, so a login made from
    Codex never reached workflows started from Claude, and the newer login revoked the other. The user profile folder
    itself is not redirected, so every process on the account sees the same files."""
    configured = os.environ.get("LUMOS_API_HOME")
    if configured:
        return Path(configured).resolve()
    return Path.home() / ".lumos-api"


def appdata() -> Path:
    base = os.environ.get("APPDATA")
    return Path(base) if base else Path.home() / ".config"


def old_homes(*names: str) -> list[Path]:
    """Earlier per-user folders of these names: under %APPDATA% as this process sees it, and every packaged app's
    redirected copy (%LOCALAPPDATA%\\Packages\\*\\LocalCache\\Roaming\\<name>)."""
    found = [appdata() / name for name in names]
    packages = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData/Local") / "Packages"
    try:
        for package in sorted(packages.iterdir()):
            found.extend(package / "LocalCache" / "Roaming" / name for name in names)
    except OSError:
        pass
    return found


def read(path: Path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def write(path: Path, value) -> Path:
    """Atomic UTF-8 JSON write."""
    path = Path(path)
    temporary = path.with_name(path.name + f".{os.getpid()}.{threading.get_ident()}.partial")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary.write_text(json.dumps(value, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        for attempt in range(50):       # Windows refuses the replace while another process is reading the file
            try:
                os.replace(temporary, path)
                break
            except PermissionError:
                if attempt == 49:
                    raise
                time.sleep(.1)
    except OSError as error:
        raise StoreError(path, "write") from error
    return path


def log(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


EVENTS_LIMIT = 2 * 1024 * 1024


def client() -> str:
    """Best-effort origin for diagnostics. Never include arguments, prompts or environment values."""
    if "CLAUDECODE" in os.environ or "CLAUDE_CODE_ENTRYPOINT" in os.environ:
        return "claude"
    if "CODEX_THREAD_ID" in os.environ or "CODEX_SESSION_ID" in os.environ:
        return "codex"
    return "other"


def event(kind: str, **detail) -> None:
    """Append one line to <home>/events.log (logins, token trades, refusals) so a lost login can be traced to the
    process that caused it. Never raises."""
    try:
        path = home() / "events.log"
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() and path.stat().st_size > EVENTS_LIMIT:
            os.replace(path, path.with_suffix(".log.1"))
        script = Path(sys.argv[0])
        row = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "pid": os.getpid(), "event": kind,
               "client": client(), "command": script.parent.name if script.name == "__main__.py" else script.name,
               **detail}
        with path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(row, ensure_ascii=False) + "\n")
    except Exception:
        pass


class LockTimeout(RuntimeError):
    pass


_HELD: dict[str, int] = {}
_THREAD_LOCKS: dict[str, threading.RLock] = {}
_GUARD = threading.Lock()


@contextmanager
def locked(name: str, timeout: float = 120):
    """Exclusive across processes and threads, re-entrant within a thread; the OS drops it if the process dies."""
    deadline = time.monotonic() + timeout
    with _GUARD:
        thread_lock = _THREAD_LOCKS.setdefault(name, threading.RLock())
    if not thread_lock.acquire(timeout=timeout):
        raise LockTimeout(f"timed out waiting for the {name} lock")
    try:
        if _HELD.get(name):
            _HELD[name] += 1
            try:
                yield
            finally:
                _HELD[name] -= 1
            return
        path = home() / f"{name}.lock"
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            stream = path.open("a+b")
        except OSError as error:
            raise StoreError(path, "open") from error
        with stream:
            while True:
                try:
                    stream.seek(0)
                    if os.name == "nt":
                        import msvcrt
                        msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
                    else:
                        import fcntl
                        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise LockTimeout(f"timed out waiting for {path} (another process holds it)") from None
                    time.sleep(min(.1, remaining))
            _HELD[name] = 1
            try:
                yield
            finally:
                _HELD[name] = 0
                stream.seek(0)
                if os.name == "nt":
                    msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(stream, fcntl.LOCK_UN)
    finally:
        thread_lock.release()
