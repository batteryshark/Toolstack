# Approval surface adapter

Current source: 855da6e (broker a9319b9 / release 059dd13). [Security contracts](security-contracts.md) define
disclosure, binding, transport and pending-release limits.

The shipped surface is Nod. Adapter operations are `open(card)`, `poll(ref)` and
best-effort `cancel(ref)`. No inbound callback/push authority exists. Broker owns
policy/deadline/claim. The Nod server is not trusted: see Trusted devices below.

`open` posts `/api/v1/requests`; `poll` reads
`/api/v1/requests/{request_id}/decision`. Dedupe uses persistent
`toolstack:{installation_uuid}:{request_id}`, not a database integer alone.

A card's title is the operation and its first few short values, such as
`github.merge: docket · 2 · Name the commands`. approval_fields decides which come first.
Below it: caller and risk, then a bounded summary with one field for every top-level argument,
the trusted destination, Full request SHA-256 and Operation generation. Omissions are visible.
Line breaks and invisible or direction-changing characters in a value are shown as escapes.
Reason stays private. approval_fields adds nested values. Shown arguments
are not universally secret-free input. Push redaction is
requested, not a content classifier. See security contracts for pointer authoring.
The shared validator rejects literal `*` anywhere, including literal-star keys;
`/` remains valid and empty root pointer invalid. Admin preserves absent versus [].

Only resolved decisions with issued ID/kind pairs `(approve, approve)` and
`(reject, reject)` normalize to approval/rejection. Returned request IDs
must match, including optional nested IDs. Prefix matches/unissued options cannot
authorize. Deferred claim rechecks local authority,
expiry, policy, generation and immutable full-action digest. Same/external-origin
redirects are refused. Nod reads default to 15 seconds and a 1 MiB body cap;
finite constructor timeout is at most 60 seconds. OS DNS is not hard-preemptible.

Card withdrawal is best effort: stale cards do not restore local authority.

## Trusted devices

Nod 2 or later is required. A device signs the exact card text it shows, together with the
answer, the note, the person and the device, with a P-256 and an ML-DSA-65 key. The broker
checks both itself (`broker/nod_signature.py`):

- **The card says what was asked.** `open` compares the card Nod stored with what it sent, and
  refuses one with anything changed or added. It keeps the digest of that text in its reference.
- **An approval counts only with a trusted device's signature** over that digest. Anything else
  is refused as `approval_unverified`, and the request does not run.
- **A rejection always refuses.** Its approver and note are kept only if a trusted device signed
  them, because anyone could have written an unsigned one.
- **With no trusted device, no card is sent:** `approval_unavailable`, detail `NoTrustedDevice`.

So whoever runs the Nod server can lose or delay an answer, but can't make one up.

The operator trusts each device once, on the broker's host, as the admin's service account:

```sh
python3 -m admin trust-device iphone    # type the code it prints into the card, on that device
python3 -m admin trusted-devices
python3 -m admin forget-device iphone
```

Do it again, under the same name, after pairing a device with Nod again: it has a new key. Forget
a lost device here as well as in Nod. The keys are in `nod-devices.json` beside the broker's
database, read at every use, so no restart is needed. The code is not on the card, so somebody else
who gets the card can't have their own device trusted by answering first. While a device is being
trusted, and only then, the Nod server's word is taken for which key is that device's.

The first trusted device also turns on the admin page's [unlock](../admin/README.md#the-unlock): changes there
then need a card approved on a trusted device.

Schema3 caller-scoped idempotency uses a separate private payload digest excluding
generation/approval nonce. Matching retries return the old receipt, never open/poll
Nod or execute a changed operation. Historical reads under a live current allow OR
review grant are receipt access, not a second approval/new effect. Deny/removal or
revoked exact presented token withholds output; already-returned bytes cannot be
retracted. The executing claim remains the cancellation commit point for both
immediate and deferred execution.

Offline restore cancels pending approvals/requests, makes in-flight phases unknown,
revokes ALL tokens, clears ALL policies and rotates installation UUID before
publishing to a NEW destination. No outward card withdrawal or workload replay is
performed. Stale cards cannot execute restored cancelled work. Snapshot history may
miss later effects/keys: reconcile external history before restoring authority,
never blindly replay old queues. See the exact offline procedure in security contracts.
