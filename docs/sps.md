# SPS — Secrets Procurement Service

SPS authorizes a registered tool's declared secret names and writable mappings.
The runner registers using SP_SECRET, subject to SPS's item grant policy; each tool receives an
E_SECRET capability for its registration. Broker channel credentials must be
separate from SPS capabilities: runner independently randomizes them and broker
reads dedicated channels.json without E_SECRET/private-state fallback. Trusted
same-account host processes still have file/memory access. See
[exact current bounds and pending gates](security-contracts.md).

## Protocol and storage

One JSON line in/out over verified TLS/TCP, not HTTP. Localfile uses scrypt and
AES-256-GCM authenticated encryption at rest. SPS decrypts values into memory and tools
cache plaintext. TLS protects transport, not endpoint memory. Registrations are
volatile; SPS restart needs runner re-registration and failed-recovery retries.
Revocation does not erase already cached values.

By default a registration can bind only its own tool id as the backend `item`
(omitting `item` has the same meaning). To authorize a shared item or provider
path, add an explicit allowlist to the private TOML configuration:

```toml
[grants]
my_tool = ["shared-service", "team/provider-path"]
```

These entries supplement the tool's own item; they are exact strings, not globs.
Unlisted cross-tool items return `Unauthorized`. Existing registrations remain
in memory until replaced, removed or SPS restarts; config is loaded at startup.
Keep the `[grants]` table after top-level settings and outside plugin tables.
SPS still trusts the registrar to choose fields and writable entries within
allowed items.

Supported release: dedicated Toolstack VM containing only Toolstack and trusted
tools under its account, agents outside the host reaching only the broker.
Same-machine/account agents are local/dev only; this is not hostile-code isolation.
See [matrix](runtime-matrix.md) for unsupported Docker/Seatbelt/native-helper paths.

## Bootstrap and provision

Use [deployment bootstrap](../deploy/README.md): `/etc/toolstack/sps.env` is private
TOML, not a shell/systemd env file. The deployment wrapper passes `sps init`
`--state-dir /var/lib/toolstack --audit-log /var/lib/toolstack/audit/sps.audit`.
Choose dedicated private immediate parents for vault, audit and boot identity;
unsafe existing paths are refused, never repaired by blind chmod. New nested
parents are 0700, vault/audit/lock 0600, nonsecret boot identity 0644 under its
private parent. Do not blindly chmod shared directories. TLS files/config remain under
`/etc`; writable vault/audit do not. For local fake tests supply temporary paths
instead. Never create `/etc` unprivileged, disable TLS verification, or commit values.

The localfile passphrase comes from `SP_VAULT_PASSPHRASE` or supported `_FILE`
configuration. systemd runtime env is separate `/etc/toolstack/sps-runtime.env`.
Use the same passphrase for offline provisioning and server startup. With SPS
**stopped**, initialize the vault and provision using the venv commands:

```sh
sps init-vault --config /path/to/private/sps.env
printf '%s\n' fake-only | sps vault-set --config /path/to/private/sps.env demo API_KEY
sps vault-get --config /path/to/private/sps.env demo API_KEY
```

`vault-get` reports presence, not the value. Do not directly provision a running
localfile backend as an operational precaution. Cooperating writers now lock and
reload; noncooperating writers remain unsafe. Runtime tool writes
use SPS writeback and require explicit writable grants. Response redaction is a
separate concern; storing a returned token does not automatically hide the response.

Both provisioning commands accept `SP_VAULT_PASSPHRASE_FILE` as well as the direct
environment value (the direct value takes precedence for these commands and the
runtime plugin). Vaults use scrypt N=65536, r=8, p=1 with a 128 MiB memory
ceiling and envelope version 2: the file names its cipher, KDF and parameters, and
that header is authenticated with the ciphertext. Weaker parameters and any other
envelope are refused. `init-vault --force` destroys existing contents.

To change the passphrase or pick up new parameters, stop SPS and run
`sps rekey-vault --config ... --backup PATH`. It writes a fresh salt, changes the
passphrase when `SP_VAULT_PASSPHRASE_NEW` (or `SP_VAULT_PASSPHRASE_NEW_FILE`) is
set, and proves the new envelope opens before replacing the old one.

A version 1 (Fernet) vault from Toolstack 0.1.0 is not readable. Convert it once,
with SPS stopped: `scripts/migrate_vault_v1_to_v2.py --config ... --backup PATH`.

## Providers and operations

Plugins: `localfile`, `infisical`, `hashicorp_vault`; select exactly one at startup.
Real providers are not contacted by release tests. Provider-specific correctness
and write semantics require their own tests, not assumptions from plugin presence.
Use HTTPS and verified CA configuration for remote providers.

SPS audit is local operational evidence, not tamper-proof and not a guarantee that
every malformed/rejected request is recorded. Keep audit values out of logs and
protect copies. Rejected credentials, unavailable backend, failed verification or
missing registration must be diagnosed without logging secret material.

Successful registrations record hashed field/item pairs, entry count and writable
count. Ping, malformed requests and failed authentication use constant-space,
rate-bounded counters rather than individual audit lines. Summaries flush at most
once per second (up to four counter categories); they are best effort. Audit
rotation retains five generations of up to 4 MiB each plus the current file.

TLS handshakes and request bodies have separate absolute five-second deadlines.
Writes above 65536 UTF-8 bytes return `Bad request` before reaching the provider;
set top-level `SP_MAX_VALUE_BYTES` to a positive TOML integer to change the limit.
The wire's 1 MiB request limit still applies. Non-loopback `SP_HOST` requires
explicit top-level `SP_ALLOW_NONLOOPBACK = "1"`; loopback remains the default.
SPS and its clients speak TLS 1.3 only. Self-signed loopback certificates are
ECDSA P-256 and last 365 days by default; top-level `SP_TLS_KEY_TYPE`
(`ecdsa-p256`, `ed25519`, `rsa-3072`, `mldsa65`) and `SP_TLS_DAYS` change that, and
startup warns when fewer than 30 days remain. Replace a certificate without
stopping tools:

```bash
sps tls-stage --config ...     # next cert; CA bundle now trusts old and new
sps tls-promote --config ...   # next cert becomes the served cert
systemctl restart toolstack-sps
sps tls-prune-ca --config ...  # CA bundle trusts only the served cert
```

Running clients reload the CA bundle when the file changes. `regen-tls` does all
three steps at once and breaks every client until it restarts.

To rotate `SP_SECRET`, put the old value in top-level `SP_SECRET_PREVIOUS`, set the
new `SP_SECRET`, restart SPS, restart its callers, then remove `SP_SECRET_PREVIOUS`.
[`crypto-policy.json`](crypto-policy.json) lists every approved algorithm, where
each secret lives and how it rotates.
The SDK's fake test path refuses to run whenever `TOOLSTACK_E_SECRET` is present.

On restart, check SPS readiness then runner recovery before invoking tools. A
`Unauthorized` covers both missing registration and a wrong E_SECRET. `Not found`
means an authenticated caller requested an undeclared name; it is not proof
the underlying provider value is absent. Provider failures return `Backend error`,
including failures during bulk reads. TLS errors mean check CA/SAN/readability,
not opt out of verification.

Broker schema3 receipts, manual seven-day terminal-payload pruning and private
NEW-destination SQLite backup/restore are integrated at855da6e (release059dd13).
See [exact operator commands](security-contracts.md#manual-retention-and-offline-recovery).
These affect broker state, **not** the SPS vault/provider/cache. Broker restore
revokes all tokens, clears all policies and rotates installation UUID; it does not
roll back workload/provider effects. Stop ALL broker/admin/CLI writers before
offline reconcile/restore and explicitly reconcile external history, including
effects after a stale snapshot. Never blindly replay old agent queues. Pruning
is not secure erasure from WAL/backups; backend backup remains separate.
