# Release notes

## Unreleased — approvals are checked, not believed (breaking)

- **An approval counts only if a device you trust signed it**, over the exact card Toolstack asked for.
  Before, whoever controlled the Nod server could approve anything.
- **After updating, trust each device once:** `python3 -m admin trust-device iphone`, then type the code
  it prints into the card on that device. Until then an operation under review answers `approval_unavailable`.
- **The admin page needs an unlock for changes.** Looking, starting, stopping and revoking stay free. For anything
  else, press **Unlock** and type the page's code into the Nod card; it stays open for 10 minutes. Before, the password
  or a stolen session was enough. It starts with your first trusted device and can't be switched off.
  Details: [the unlock](../admin/README.md#the-unlock).
- **The Mac app, the desktop window and the admin's JSON API (`/api/`) are gone.** Use the page, or `brokerctl` in scripts.
- **The Nod address, token and channel** then change only on the host: `python3 -m admin set-nod URL`.
- **Update Toolstack can start your own update routine** (`TOOLSTACK_UPDATE_REQUEST`, see
  [deploy](../deploy/README.md#your-own-update-routine)). Without one, the page shows the command to run on the
  host; it no longer changes its own code. `TOOLSTACK_PANEL_UPDATES` is gone: remove it.
- **A tool's own files can't run a program when you add or update it.** So a tool added from a folder no longer
  shows a commit; one added from a Git address still does.
- **Your note on a card reaches the agent as you wrote it.** Before, version numbers, addresses and long notes were cut.
- **`vault-set` refuses an empty value** or more than one line, and keeps the old secret.
- **Removing a tool clears every caller's permissions for it** and takes back its waiting cards; requests for other
  tools keep waiting. **A tool you add starts with no permissions,** even if an earlier one had the same id.
- **A write with a missing or misspelt variable is refused,** where it used to lose its filter.
- **Nod 2 is required.** Details: [trusted devices](approval-surface-adapter.md#trusted-devices).

## 1.0.0 — cryptographic hard cutover (breaking)

Nothing from 0.1.0 is read at runtime. Upgrade with services stopped:

| What | 0.1.0 | 1.0.0 | Upgrade step |
| :--- | :--- | :--- | :--- |
| localfile vault | envelope v1, Fernet (AES-128) | envelope v2, AES-256-GCM, scrypt N>=65536 | `scripts/migrate_vault_v1_to_v2.py --config ... --backup ...` |
| SPS TLS | TLS 1.2+, RSA-2048, ten years | TLS 1.3 only, ECDSA P-256, 365 days | `sps regen-tls --config ...` |
| admin sessions | unversioned token, raw `session.key` | `v2` token, JSON keyring | `python3 -m admin rotate-session-key --hard`; log in again |
| admin password | scrypt N=16384 | scrypt N=65536 | none: rehashed at the next login |

After this, rotations do not need a cutover: `sps rekey-vault`,
`sps tls-stage` / `tls-promote` / `tls-prune-ca`, and `rotate-session-key`
(12h grace). [`crypto-policy.json`](crypto-policy.json) is the
contract, pinned to the code by a release test; CI blocks on Semgrep rules for
the removed patterns. Nod and the broker database are unchanged.

A cryptographic agility review of this release (`main` at `f58527c`) is in
[`crypto-agility-report-v1.0.0.pdf`](crypto-agility-report-v1.0.0.pdf).

## 0.1.0 — bounded validation and open gates

The Linux installer and systemd deployment are untested.

An isolated installed-wheel check serves as this release's clean-install gate. That **one full-stack check PASSED** at helper source `7eac4f9`
with unchanged production `78ea904`: 42 harness checks, including lifecycle checks,
in 2.912s. A fresh Mac environment from the retained wheel exercised broker, verified
TLS SPS with encrypted localfile storage, admin, a ProcessRunnerSDK tool and fake
Nod approval. Admin restart recovered configuration, token and completed receipt;
denial persisted and retries produced one card/one effect without replay.
Installed origins and bytes matched the wheel; independent postchecks confirmed
owned children reaped/absent and listeners gone. The bounded clean-install check
passed.
Fake Nod is not real Nod integration, signature or human approval proof. No GUI
checks or optional SPS restart ran; this is not full-source or release acceptance.

This check does not run `deploy/install.sh`, systemd, account changes or installed
services. A real Linux installer test needs a disposable host.
Manual UI checks have not run. Final qualification, scans and release acceptance
remain open.

See the [runtime matrix](runtime-matrix.md) for the trusted-host boundary, accepted
Linux functional witness and cleanup limits, and the
[source-bound milestones](security-contracts.md#dependency-and-validation-evidence)
for product `78ea904`, helper baseline `8e4bb2e` and full-Python `791159c` evidence.
Same-account Mac use remains development-only, not secret isolation. No test count
waives the remaining gates or establishes Docker+SPS, privileged native or Seatbelt
support.
