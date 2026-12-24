"""Approval contract types (the broker side of the approval-surface adapter).

`OperationCard` is the allowlisted prompt the broker hands a surface; it describes
the operation and includes visible omissions and a private-request binding digest.
Selected arbitrary text is NOT guaranteed secret-free. `SurfaceState` is the
normalized answer the broker reads back.
See docs/approval-surface-adapter.md.
"""

from __future__ import annotations

from dataclasses import dataclass

# Normalized surface outcomes.
PENDING = "pending"
APPROVED = "approved"
REJECTED = "rejected"
UNVERIFIED = "unverified"  # reported as approved, but not provably by a trusted device
EXPIRED = "expired"
CANCELLED = "cancelled"


@dataclass(frozen=True)
class OperationCard:
    request_id: int  # doubles as the surface idempotency key
    title: str
    caller: str
    tool: str
    op: str
    risk: str
    reason: str  # why policy routed this to review
    justification: str | None = None  # legacy field; Nod intentionally never displays this
    details: str | None = None  # structural allowlisted summary with explicit omissions
    endpoint: str | None = None  # rest tools: "VERB host /path/{template}", never hydrated values
    installation_id: str | None = None
    request_digest: str | None = None
    operation_generation: str | None = None
    link: tuple[str, str] | None = None  # (label, url): the manifest's approval_link, placeholders filled


@dataclass(frozen=True)
class SurfaceState:
    outcome: str  # one of the outcomes above
    approver: str | None = None
    note: str | None = None
    decided_at: str | None = None  # when the human answered, per the surface (ISO 8601)


def build_card(request_id: int, caller: str, tool: str, op: str, risk: str,
               reason: str, justification: str | None = None,
               details: str | None = None, endpoint: str | None = None,
               installation_id: str | None = None, request_digest: str | None = None,
               operation_generation: str | None = None,
               link: tuple[str, str] | None = None) -> OperationCard:
    label = f"{tool}.{op}"
    return OperationCard(
        request_id=request_id,
        title=f"Approve {label} for caller {caller}",
        caller=caller,
        tool=tool,
        op=op,
        risk=risk,
        reason=reason,
        justification=justification,
        details=details,
        endpoint=endpoint,
        installation_id=installation_id,
        request_digest=request_digest,
        operation_generation=operation_generation,
        link=link,
    )
