"""``python3 -m admin``: run the admin web app or set its login password.

    python3 -m admin set-password         # set/replace the admin login password
    python3 -m admin rotate-session-key   # new session signing key; sessions survive 12h
    python3 -m admin rotate-session-key --hard   # ...and log every session out now
    python3 -m admin set-nod URL          # the Nod server that delivers approvals; asks for the token
    python3 -m admin trust-device iphone  # accept approvals signed by that device
    python3 -m admin trusted-devices      # list them
    python3 -m admin forget-device iphone # stop accepting them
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
import re
import secrets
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


def _set_nod(args) -> None:
    from dataclasses import replace
    from . import broker_config, operator_audit
    current = broker_config.load()
    try:
        broker_config.validate_nod_url(args.url)
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
    token = getpass.getpass("Nod issuer token (empty keeps the current one): ").strip()
    updated = replace(current, nod_url=args.url, nod_token=token or current.nod_token,
                      nod_channel=current.nod_channel if args.channel is None else args.channel)
    operator_audit.save_config(current, updated, "host")
    print("Nod settings saved. Restart the broker to use them.")


def _surface():
    from . import broker_config
    surface = broker_config.load().build_surface()
    if surface is None:
        raise SystemExit("set the Nod URL and token first: python3 -m admin set-nod URL")
    return surface


def _trust_device(args) -> None:
    code = f"{secrets.randbelow(10 ** 6):06d}"
    print(f"Open the card \"Trust this device: {args.name}\" on that device and type {code} there.", flush=True)
    try:
        device = _surface().trust(args.name, code)
    except (OSError, ValueError) as exc:
        raise SystemExit(f"not trusted: {exc}") from None
    print(f"Approvals from {args.name} (user {device['user_id']}, device {device['device_id']}) count from now on.")


def _trusted_devices(args) -> None:
    from broker import nod_signature
    from . import broker_config
    for device in nod_signature.load_devices(nod_signature.devices_file(broker_config.load().db_path)):
        print(f"{device['name']}  user {device['user_id']}  device {device['device_id']}")


def _forget_device(args) -> None:
    from broker import nod_signature
    from . import broker_config
    path = nod_signature.devices_file(broker_config.load().db_path)
    devices = nod_signature.load_devices(path)
    kept = [d for d in devices if d["name"] != args.name]
    if len(kept) == len(devices):
        raise SystemExit(f"no trusted device is called {args.name}")
    nod_signature.save_devices(path, kept)
    print(f"Approvals from {args.name} no longer count.")
    if not kept:
        print("No device is trusted now, so the admin page stays locked until you trust one.")


def _device_name(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,39}", value):
        raise argparse.ArgumentTypeError("use 1 to 40 letters, digits, spaces, '.', '_' or '-'")
    return value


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

    p = sub.add_parser("set-nod", help="set the Nod server, its issuer token (asked for) and channel")
    p.add_argument("url")
    p.add_argument("--channel", help="the Nod channel's id; without it the current one stays")
    p.set_defaults(func=_set_nod)

    p = sub.add_parser("trust-device", help="accept Nod approvals signed by one device; asks for one on it")
    p.add_argument("name", type=_device_name, help="what to call it; the same name replaces the earlier key")
    p.set_defaults(func=_trust_device)

    p = sub.add_parser("trusted-devices", help="list the devices whose approvals count")
    p.set_defaults(func=_trusted_devices)

    p = sub.add_parser("forget-device", help="stop accepting one device's approvals")
    p.add_argument("name")
    p.set_defaults(func=_forget_device)

    p = sub.add_parser("serve", help="serve the admin web app on 127.0.0.1")
    p.add_argument("--port", type=int, default=8780)
    p.set_defaults(func=_serve)

    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main(sys.argv[1:])
