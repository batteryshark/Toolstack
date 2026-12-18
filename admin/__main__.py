"""``python3 -m admin``: run the admin web app or set its login password.

    python3 -m admin set-password         # set/replace the admin login password
    python3 -m admin rotate-session-key   # new session signing key; sessions survive 12h
    python3 -m admin rotate-session-key --hard   # ...and log every session out now
    python3 -m admin serve [--port 8780]  # serve on 127.0.0.1 (loopback only)

The server refuses to start until a password has been set (fail closed: there
are no default credentials). ``serve`` imports FastAPI/uvicorn lazily, so
``set-password`` works on a plain stdlib Python before the deps are installed.
"""

from __future__ import annotations

import logging
import os

import argparse
import getpass
import sys

from . import auth, settings


def _set_password(args) -> None:
    pw = getpass.getpass("New admin password: ")
    if not pw:
        raise SystemExit("password must not be empty")
    if pw != getpass.getpass("Confirm password: "):
        raise SystemExit("passwords did not match")
    settings.write_password_hash(auth.hash_password(pw))
    settings.rotate_session_key()  # a password change logs out existing sessions
    print(f"admin password set ({settings.password_hash_file()}); existing sessions invalidated "
          "on their next request.")


def _rotate_session_key(args) -> None:
    grace = 0 if args.hard else args.grace_seconds
    settings.rotate_session_key(grace)
    print("session key rotated; " + (f"existing sessions stay valid for up to {grace}s."
                                     if grace else "every session must log in again."))


def _serve(args) -> None:
    if settings.read_password_hash() is None:
        raise SystemExit("no admin password set; run: python3 -m admin set-password")
    from .server import create_app  # lazy: pulls in FastAPI/uvicorn
    import uvicorn

    # Loopback by default (mirroring the broker); reach it remotely over a tailnet /
    # SSH tunnel. TOOLSTACK_ADMIN_HOST overrides it ONLY for the in-container case, where
    # the boundary becomes Docker's publish-to-127.0.0.1 mapping. See settings.admin_host.
    uvicorn.run(create_app(), host=settings.admin_host(), port=args.port)


def main(argv: list[str] | None = None) -> None:
    logging.basicConfig(level=os.environ.get("TOOLSTACK_LOG_LEVEL", "INFO").upper(),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    parser = argparse.ArgumentParser(prog="admin")
    sub = parser.add_subparsers(required=True)

    p = sub.add_parser("set-password", help="set/replace the admin login password")
    p.set_defaults(func=_set_password)

    p = sub.add_parser("rotate-session-key", help="replace the session signing key")
    how = p.add_mutually_exclusive_group()
    how.add_argument("--grace-seconds", type=int, default=12 * 60 * 60,
                     help="how long sessions signed by the replaced key stay valid (default 12h)")
    how.add_argument("--hard", action="store_true",
                     help="log every session out now; also replaces an unreadable session.key")
    p.set_defaults(func=_rotate_session_key)

    p = sub.add_parser("serve", help="serve the admin web app on 127.0.0.1")
    p.add_argument("--port", type=int, default=8780)
    p.set_defaults(func=_serve)

    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main(sys.argv[1:])
