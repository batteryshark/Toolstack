#!/usr/bin/env python3
"""One-shot, offline: convert a version 1 (Fernet) SPS vault to version 2.

    SP_VAULT_PASSPHRASE=... migrate_vault_v1_to_v2.py --config /etc/toolstack/sps.env \
        --backup /var/lib/toolstack/sps.vault.v1.bak.json

Stop SPS first. The v1 envelope is copied to --backup (0600, never overwritten)
before the vault is replaced, and the new file is reopened through the runtime
reader to prove it holds the same data. Rerunning on a version 2 vault is a
no-op. This is the only place that still knows the Fernet format.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sps import config as cfgmod  # noqa: E402
from sps.paths import read_private  # noqa: E402
from sps.plugins import localfile  # noqa: E402


def _read_v1(envelope: dict, passphrase: str) -> dict:
    from cryptography.fernet import Fernet, InvalidToken
    if envelope.get("kdf") != "scrypt":
        raise SystemExit(f"unsupported v1 KDF {envelope.get('kdf')!r}")
    key = hashlib.scrypt(passphrase.encode("utf-8"), salt=base64.urlsafe_b64decode(envelope["salt"]),
                         n=int(envelope["n"]), r=int(envelope["r"]), p=int(envelope["p"]),
                         dklen=32, maxmem=128 * 1024 * 1024)
    try:
        plaintext = Fernet(base64.urlsafe_b64encode(key)).decrypt(envelope["ciphertext"].encode("ascii"))
    except InvalidToken:
        raise SystemExit("wrong passphrase or the v1 vault is corrupted; nothing changed") from None
    return json.loads(plaintext)


def migrate(vault_file: str | Path, passphrase: str, backup: str | Path) -> bool:
    """True when a v1 vault was converted, False when it was already v2."""
    path = Path(vault_file)
    with localfile._file_lock(path):
        blob = read_private(path)
        envelope = json.loads(blob)
        if envelope.get("version") == 2:
            return False
        if envelope.get("version") != 1:
            raise SystemExit(f"unsupported vault version {envelope.get('version')!r}")
        data = _read_v1(envelope, passphrase)
        salt = os.urandom(16)
        params = (localfile._SCRYPT_N, localfile._SCRYPT_R, localfile._SCRYPT_P)
        key = localfile._vault_key(passphrase, salt, *params)
        localfile._write_backup(backup, blob.encode("utf-8"))
        localfile._write_vault(path, salt, key, data, params)
    if localfile._Vault(path, passphrase)._data != data:
        raise SystemExit(f"verification failed; restore {backup} over {path}")
    return True


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    where = parser.add_mutually_exclusive_group(required=True)
    where.add_argument("--config", help="sps.env naming the localfile vault")
    where.add_argument("--vault", help="vault file path")
    parser.add_argument("--backup", required=True, help="where to keep the v1 envelope (must not exist)")
    args = parser.parse_args()
    vault_file = args.vault
    if args.config:
        cfg = cfgmod.load_config(args.config)
        if cfg.localfile is None:
            raise SystemExit("this config has no [localfile] vault")
        vault_file = cfg.localfile.vault_file
    if migrate(vault_file, localfile._vault_passphrase(), args.backup):
        print(f"migrated {vault_file} to version 2 (aes-256-gcm); v1 backup at {args.backup}")
    else:
        print(f"{vault_file} is already version 2; nothing to do")


if __name__ == "__main__":
    main()
