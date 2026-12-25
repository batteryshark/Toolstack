"""Operator mutations, shared by ``brokerctl`` (CLI) and the admin web app.

Each function takes a :class:`~broker.store.Store`, performs one mutation, and
records the matching ``admin.*`` audit event with the operator's identity. This
lives apart from ``brokerctl`` so the CLI and the web panel share exactly one
implementation of every mutation, and therefore one audit trail.

A missing caller raises :class:`LookupError` (not ``SystemExit``): the CLI
converts it to ``SystemExit`` for a clean exit, while the web app renders it as
an error banner. Token-returning calls hand back the raw token once; only its
SHA-256 hash is ever persisted (see :mod:`broker.identity`).
"""

from __future__ import annotations

import secrets
import time
import uuid

from .identity import hash_token
from .store import Store


def build_policy(allow, review, deny=None) -> dict:
    """Build a caller policy from ``allow`` / ``review`` / ``deny`` op specs, e.g.
    ``"echo.say"``.

    A later list wins for the same key, applied review -> allow -> deny. The shape matches what
    :meth:`broker.store.Store.set_policy` expects and the policy engine reads.
    """
    tools: dict[str, dict[str, str]] = {}
    for effect, specs in (("review", review), ("allow", allow), ("deny", deny)):
        for spec in specs or []:
            tool, _, op = spec.partition(".")
            tools.setdefault(tool, {})[op] = effect
    return {"tools": tools}


def enabled_tools(policy: dict) -> list[str]:
    """Managed settings have authoritative enablement, even when empty. Legacy
    policies also surface tools carrying rules (e.g. a CLI-authored policy).
    """
    if "disabled_functions" in policy and "enabled" in policy:
        return sorted(set(policy["enabled"]))
    granted = policy.get("tools", {})
    return sorted(set(policy.get("enabled", [])) | set(granted.keys()))


def set_enabled_tools(store: Store, name: str, enabled, operator: str) -> None:
    """Set which tools a caller may use. Disabling a tool drops its granted ops
    too (so disabling revokes access, not just hides it). The ``enabled`` key is
    only persisted when non-empty, keeping the stored shape unchanged for callers
    with no tools enabled."""
    caller = require_caller(store, name)
    enabled = list(dict.fromkeys(enabled))  # de-dupe, preserve order
    prior = store.policy_for(caller["id"]).get("tools", {})
    tools = {t: ops for t, ops in prior.items() if t in enabled}
    policy: dict = {"tools": tools}
    if enabled:
        policy["enabled"] = enabled
    if "disabled_functions" in store.policy_for(caller["id"]):
        policy["enabled"] = enabled
        policy["disabled_functions"] = store.policy_for(caller["id"])["disabled_functions"]
    store.set_policy(caller["id"], policy)
    record_admin_event(store, operator, "tools_changed", {"name": name, "enabled": enabled})


def record_admin_event(store: Store, operator: str, event_type: str, details: dict) -> None:
    """Append an ``admin.<event_type>`` audit event tagged with the operator."""
    store.append_audit(time.time(), "admin", event_type, "ok", uuid.uuid4().hex, None,
                       {"operator": operator, **details})


def record_admin_denied(store: Store, event_type: str, details: dict) -> None:
    """Append a *denied* ``admin.<event_type>`` audit event (e.g. a failed login). Unlike
    :func:`record_admin_event` there is no authenticated operator; the actor (IP, attempted
    username) rides in ``details``. Callers MUST NOT put the submitted password in ``details``."""
    store.append_audit(time.time(), "admin", event_type, "denied", uuid.uuid4().hex, None, details)


def require_caller(store: Store, name: str):
    """Return the caller row, or raise ``LookupError`` if there is no such caller."""
    caller = store.caller_by_name(name)
    if caller is None:
        raise LookupError(f"no such caller: {name}")
    return caller


def create_caller(store: Store, name: str, allow, review, operator: str, deny=None) -> str:
    """Create a caller with an initial token and policy; return the raw token once."""
    caller_id = store.add_caller(name)
    token = secrets.token_urlsafe(32)
    store.add_token(caller_id, hash_token(token))
    store.set_policy(caller_id, build_policy(allow, review, deny))
    record_admin_event(store, operator, "caller_created", {"name": name})
    return token


def _cancel_pending_approvals(store: Store, caller_id: int, surface, operator: str,
                              reason: str, tool: str | None = None) -> int:
    """Cancel a caller's pending approvals, or only those for ``tool``: mark each terminal in the store (so the
    parked request can never execute even if a human later taps approve) and
    best-effort withdraw it from the approval surface. Returns the count cancelled.

    ``surface`` may be None: ``brokerctl`` / the admin app revoke out of the broker
    process and may hold no live surface, so the store marking IS the security
    guarantee; the surface withdrawal is opportunistic card hygiene."""
    rows = store.pending_approvals_for_caller(caller_id)
    cancelled = 0
    for row in rows:
        if tool is not None and row["tool"] != tool:
            continue
        if not store.finish_pending(row["request_id"], "expired", "cancelled"):
            continue
        cancelled += 1
        if surface is not None:
            try:
                surface.cancel(row["surface_ref"])
            except Exception:
                pass  # best effort; the store marking already disarmed the request
        store.append_audit(time.time(), "approval", "cancelled", "cancelled",
                           row["correlation_id"], row["request_id"],
                           {"reason": reason, "operator": operator,
                            "tool": row["tool"], "op": row["op"]})
    return cancelled


def revoke_caller(store: Store, name: str, operator: str, surface=None) -> int:
    """Revoke a caller and cancel its pending approvals. Returns the count cancelled."""
    caller = require_caller(store, name)
    store.revoke_caller(name)
    cancelled = _cancel_pending_approvals(store, caller["id"], surface, operator, "caller_revoked")
    record_admin_event(store, operator, "caller_revoked",
                       {"name": name, "cancelled_approvals": cancelled})
    return cancelled


def set_policy(store: Store, name: str, allow, review, operator: str, deny=None) -> None:
    caller = require_caller(store, name)
    policy = build_policy(allow, review, deny)
    before = store.policy_for(caller["id"])
    enabled = before.get("enabled")  # preserve tool-enablement
    if "enabled" in before:
        policy["enabled"] = enabled
    if "disabled_functions" in before:
        policy["disabled_functions"] = before["disabled_functions"]
    store.set_policy(caller["id"], policy)
    def grants(value):
        return {f"{tool}.{op}": effect
                for tool, ops in value.get("tools", {}).items()
                for op, effect in ops.items()}
    old, new = grants(before), grants(policy)
    delta = [{"operation": key, "before": old.get(key), "after": new.get(key)}
             for key in sorted(old.keys() | new.keys()) if old.get(key) != new.get(key)]
    record_admin_event(store, operator, "policy_changed", {"name": name, "grant_delta": delta})


def issue_token(store: Store, name: str, operator: str) -> str:
    """Issue an additional token for an existing caller; return the raw token once."""
    caller = require_caller(store, name)
    token = secrets.token_urlsafe(32)
    store.add_token(caller["id"], hash_token(token))
    record_admin_event(store, operator, "token_issued", {"name": name})
    return token


def rotate_token(store: Store, name: str, operator: str) -> str:
    """Replace a caller's tokens with a single fresh one and return it once.

    Issues the new token first, then revokes every other active token for the caller:
    add-then-revoke so the caller is never momentarily tokenless (its in-flight
    approvals survive the rotation). This enforces one active token per caller; for a
    distinct identity, create a distinct caller."""
    caller = require_caller(store, name)
    token = secrets.token_urlsafe(32)
    new_hash = hash_token(token)
    store.add_token(caller["id"], new_hash)
    revoked = store.revoke_tokens_for_caller(caller["id"], except_hash=new_hash)
    record_admin_event(store, operator, "token_rotated", {"name": name, "revoked": revoked})
    return token


def revoke_token(store: Store, prefix: str, operator: str, surface=None) -> int:
    """Revoke tokens whose hash starts with ``prefix``; return how many were revoked.

    Cancels pending approvals only for callers the revocation leaves with no active
    token; i.e. it fully de-authenticates them. A caller with other live tokens can
    still act, so its in-flight approvals stand."""
    if not prefix.strip():
        return 0  # an empty prefix would LIKE-match every token; refuse to nuke all
    caller_ids = store.caller_ids_for_token_prefix(prefix)
    count = store.revoke_token_by_prefix(prefix)
    if count:
        cancelled = 0
        for caller_id in caller_ids:
            if store.active_token_count(caller_id) == 0:
                cancelled += _cancel_pending_approvals(store, caller_id, surface,
                                                       operator, "token_revoked")
        record_admin_event(store, operator, "token_revoked",
                           {"prefix": prefix, "count": count, "cancelled_approvals": cancelled})
    return count


def forget_tool(store: Store, tool: str, operator: str, surface=None) -> None:
    """Drop every caller's rules and waiting requests for ``tool``: it was removed, or a new one is taking its id."""
    for caller in store.list_callers():
        _cancel_pending_approvals(store, caller["id"], surface, operator, "tool_forgotten", tool)
        before = store.policy_for(caller["id"])
        after = dict(before)
        for key in ("tools", "disabled_functions"):
            if key in before:
                after[key] = {t: rules for t, rules in before[key].items() if t != tool}
        if "enabled" in before:
            after["enabled"] = [t for t in before["enabled"] if t != tool]
        if after != before and not store.compare_and_set_policy(caller["id"], before, after, operator, tool):
            raise ValueError(f"Policy for {caller['name']} changed meanwhile; try again")
