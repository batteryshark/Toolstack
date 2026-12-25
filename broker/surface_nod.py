"""NodSurface: the reference approval-surface adapter, talking to nod over HTTP.

    open   -> POST {base}/api/v1/requests              (issuer token, requests:write)
    poll   -> GET  {base}/api/v1/requests/{id}/decision (issuer token, requests:read)
    cancel -> POST {base}/api/v1/requests/{id}/cancel   (issuer token; best effort)

It maps an OperationCard to nod's CreateDecisionRequest (allowlisted structural
summary, not a secret-free guarantee) and nod's decision back to SurfaceState. The
broker owns approval truth: `poll` is authoritative; nod is the messenger, and it is
not trusted. The card it stores must say what we asked, and only an approval signed by
a device the operator trusts counts (nod_signature.py).

Contract pinned against nod 2.0 (github.com/batteryshark/nod), the first version whose
cards come as one signed text. Do not change a request field or response key below without
re-checking it against nod's `nod-proto` crate; the request body is strict.

  open  request body  -> nod CreateDecisionRequest (`#[serde(deny_unknown_fields)]`,
      so an unknown/typo'd field is rejected, not dropped). Fields used here:
      channel_id, title, summary, body_markdown?, fields[{label,value}],
      links[{label,url}]? (only for an operation whose manifest declares approval_link; the
      same link is also the first line of body_markdown, because nod's apps show `links`
      below the body and every field),
      options[{id,label,kind,destructive?}], dedupe_key, notification{redact}.
      `dedupe_key` makes open() retry-safe (same key -> same request). We do NOT
      send nod's `callback_url`: resolution is poll-only by design (`poll` is
      authoritative), and nod posts callbacks unauthenticated, so a broker receiver
      would let anyone forge an approval. See docs/approval-surface-adapter.md.
  open  response      -> {request_id: str, deduped: bool, request: {card: str, ...}}.
      We read request_id and `card`, the text devices show and sign. Its digest is kept
      in the reference we hand back, so a later answer is checked against that text;
      `deduped` is available if a caller wants to detect a dedupe hit. Unknown *response*
      fields are ignored, so it is forward-compatible.
  poll  response      -> RequestDecisionView:
      {request_id, status, decision|null, decisions[], decision_resolution,
       recipients[], pending_recipients[], request_digest, timed_out?}.
      status      ∈ {pending, resolved, expired, cancelled}  (snake_case).
      decision    -> {option_id, option_kind, option_label, text?, actor_user_id?,
                      actor_device_id?, signature?, resolved_at}.
      option_kind ∈ {approve, approve_with_text, reject, reject_with_text,
                       dismiss, open, custom} (snake_case). Only the exact issued
       pairs (approve, approve), (reject, reject), in resolved state,
       become APPROVED/REJECTED. Every returned request identifier must match.
       An approval without a trusted device's signature is UNVERIFIED, which refuses the
       request. An unsigned rejection still refuses, but its note is dropped: anyone could
       have written it.
  cancel              -> only the creating issuer token may cancel its request
      (else 403); best effort, since the broker has already recorded the outcome.

  Efficiency note: nod also serves GET .../{id}/wait?timeout_seconds=N (1..60),
  a long-poll that returns the same RequestDecisionView as soon as a decision
  lands. The broker currently uses the instant `/decision` read in its own poll
  loop; switching to `/wait` would cut request churn (left as a future change so
  this adapter stays a thin, stateless mapper).
"""

from __future__ import annotations

import json
import logging
import math
import os
import re
import time
import uuid
import urllib.error
import urllib.parse
import urllib.request

from . import approval, nod_signature
from .approval import OperationCard, SurfaceState
from .approval_summary import REASON_OMITTED
from .bounds import DeadlineHTTPHandler, DeadlineHTTPSHandler, operation_bounds, read_response
from .store import default_db_path

log = logging.getLogger(__name__)

_OPTIONS = [
    {"id": "approve", "label": "Approve", "kind": "approve"},
    {"id": "reject", "label": "Reject", "kind": "reject", "destructive": True},
]


class NoTrustedDevice(RuntimeError):
    """Nobody's approval would count, so no card is sent."""


class CardChanged(ValueError):
    """The card Nod stored doesn't say what we asked."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect,
                                     DeadlineHTTPHandler(), DeadlineHTTPSHandler())


def _reference(ref):
    if not isinstance(ref, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", ref):
        raise ValueError("invalid Nod request identifier")
    return ref


def _markdown_link(label, url):
    """`[label](url)` that reads as one link: the label's markdown marks escaped, and the four
    characters that would end or bracket the destination percent-encoded."""
    label = re.sub(r"([\\\[\]*_`<&])", r"\\\1", label)
    for mark, code in (("(", "%28"), (")", "%29"), ("<", "%3C"), (">", "%3E")):
        url = url.replace(mark, code)
    return f"[{label}]({url})"


def _plain(value):
    """An argument's value as one line of text. The caller wrote it, so anything invisible, a line break or
    a mark that reverses the text around it, is spelled out instead of obeyed."""
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in text)


def _headline(card, entries):
    """What is being asked, in one line: the operation, then its first few short values. Hashes and
    anything masked or left out say nothing at a glance, so they stay in the fields."""
    values = []
    for entry in entries:
        text = _plain(entry["value"]).strip()
        if isinstance(entry["value"], (dict, list)) or not text or text.startswith(("[MASKED", "[OMITTED")) \
                or re.fullmatch(r"(?:[A-Za-z0-9]+:)?[A-Za-z0-9+/=]{32,}", text):
            continue
        values.append(text if len(text) <= 100 else text[:99] + "…")
        if len(values) == 3:
            break
    if not values:
        return card.title
    line = f"{card.tool}.{card.op}: {' · '.join(values)}"
    return line if len(line) <= 200 else line[:199] + "…"   # Nod's limit


def _label(pointer):
    name = " / ".join(part.replace("~1", "/").replace("~0", "~") for part in pointer[1:].split("/"))
    name = _plain(name.replace("_", " "))
    return name[:1].upper() + name[1:] or "(unnamed)"


def _says(card, sent, own=frozenset()):
    """Whether Nod's card holds exactly what we sent. Whatever else is in it must be empty, or be a name in
    `own` (Nod's bookkeeping): an added picture or description would be on the approver's screen too."""
    if isinstance(sent, dict):
        return (isinstance(card, dict) and all(_says(card.get(name), value) for name, value in sent.items())
                and all(not value or name in sent or name in own or (name, value) == ("style", "default")
                        for name, value in card.items()))
    if isinstance(sent, list):
        return isinstance(card, list) and len(card) == len(sent) and all(map(_says, card, sent))
    return type(card) is type(sent) and card == sent


def _split(ref):
    """Our reference is Nod's request id and the digest of the card it answers for."""
    request_id, _, digest = _reference(ref).rpartition("_")
    return (request_id, digest) if request_id and re.fullmatch(r"[0-9a-f]{64}", digest) else (ref, None)


def _matching_ids(value, ref):
    if isinstance(value, dict):
        for key, child in value.items():
            if key == "request_id" and child != ref:
                return False
            if key == "request" and isinstance(child, dict) and "id" in child and child["id"] != ref:
                return False
            if not _matching_ids(child, ref):
                return False
    elif isinstance(value, list):
        return all(_matching_ids(child, ref) for child in value)
    return True


class NodSurface:
    def __init__(self, base_url, issuer_token, *, channel="default", timeout=15.0, devices=None):
        try:
            if not isinstance(base_url, str) or any(c.isspace() or ord(c) < 32 for c in base_url):
                raise ValueError
            url = urllib.parse.urlsplit(base_url)
            if (url.scheme not in {"http", "https"} or not url.hostname
                    or url.username is not None or url.password is not None
                    or "?" in base_url or "#" in base_url or "\\" in base_url):
                raise ValueError
            if url.port is not None and not 0 < url.port <= 65535:
                raise ValueError
        except (ValueError, TypeError):
            raise ValueError("invalid Nod base URL") from None
        if not math.isfinite(timeout) or not 0 < timeout <= 60:
            raise ValueError("Nod timeout must be finite and within (0,60] seconds")
        self._base = base_url.rstrip("/")
        self._token = issuer_token
        self._channel = channel
        self._timeout = timeout
        self._devices = devices  # the trusted devices' file; None when only cancelling

    @classmethod
    def from_env(cls) -> "NodSurface | None":
        """Build from TOOLSTACK_NOD_URL / _TOKEN / _CHANNEL, or None if URL+token
        aren't both set. Lets the broker, brokerctl, and the admin app construct the
        same surface client; the latter two revoke out of the broker process and
        build their own to withdraw cancelled approvals from nod."""
        url = os.environ.get("TOOLSTACK_NOD_URL")
        token = os.environ.get("TOOLSTACK_NOD_TOKEN")
        if not (url and token):
            return None
        return cls(url, token, channel=os.environ.get("TOOLSTACK_NOD_CHANNEL", "default"),
                   devices=nod_signature.devices_file(os.environ.get("TOOLSTACK_BROKER_DB") or default_db_path()))

    def _trusted(self) -> list[dict]:
        return nod_signature.load_devices(self._devices) if self._devices else []

    def _call(self, method: str, path: str, body: dict | None = None) -> dict:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            f"{self._base}{path}", data=data, method=method,
            headers={"Content-Type": "application/json",
                     "Authorization": f"Bearer {self._token}"},
        )
        with operation_bounds(self._timeout, 1024 * 1024):
            try:
                with _OPENER.open(req, timeout=self._timeout) as resp:
                    raw = read_response(resp)
            except urllib.error.HTTPError as exc:
                exc.close()
                raise
        result = json.loads(raw) if raw else {}
        if not isinstance(result, dict):
            raise ValueError("invalid Nod response")
        return result

    def open(self, card: OperationCard) -> str:
        if not self._trusted():
            raise NoTrustedDevice("run `python3 -m admin trust-device NAME` first")
        namespace = str(uuid.UUID(card.installation_id)) if card.installation_id else None
        if namespace is None:
            raise ValueError("persistent installation identity required")
        details = json.loads(card.details) if card.details else {"selected_fields": [], "omissions": []}
        payload = {
            "channel_id": self._channel,
            "title": _headline(card, details["selected_fields"]),
            "summary": f"Asked by {card.caller} · {card.risk} risk",
            # What the approver decides on first, then what ties the card to the exact request.
            "fields": [{"label": _label(entry["field"]), "value": _plain(entry["value"])}
                       for entry in details["selected_fields"]]
                      + ([{"label": "Endpoint", "value": card.endpoint}] if card.endpoint else []),
            "options": _OPTIONS,
            "dedupe_key": f"toolstack:{namespace}:{card.request_id}",
            "notification": {"redact": True},  # nothing sensitive on a lock screen
        }
        md = []
        if card.link:
            # First on the card, where the approver reads before deciding.
            md.append(_markdown_link(*card.link))
        if card.request_digest:
            payload["fields"].append({"label": "Full request SHA-256", "value": card.request_digest})
        if card.operation_generation:
            payload["fields"].append({"label": "Operation generation", "value": card.operation_generation})
        # The caller's free-text reason is never shown, on any card, so that one goes without saying.
        md += [note for note in details["omissions"] if note != REASON_OMITTED]
        if md:
            payload["body_markdown"] = "\n\n".join(md)
        if card.link:
            payload["links"] = [{"label": card.link[0], "url": card.link[1]}]
        return self._post(payload)

    def _post(self, payload):
        """Create the card and hand back our reference to it, once Nod has shown it stored what we sent."""
        result = self._call("POST", "/api/v1/requests", payload)
        ref = _reference(result.get("request_id"))
        if not _matching_ids(result, ref):
            raise ValueError("Nod returned mismatched request identifiers")
        text = (result.get("request") or {}).get("card")
        if not isinstance(text, str):
            raise CardChanged("Nod returned no card text; Toolstack needs Nod 2")
        written = {"id": ref, **payload}
        if not _says(json.loads(text), written, {"created_at", "expires_at", "recipients_commitment",
                                                 "decision_resolution"}):
            self.cancel(ref)
            raise CardChanged("Nod's card doesn't say what was asked")
        return _reference(f"{ref}_{nod_signature.card_digest(text)}")

    def _decision(self, ref):
        return self._call("GET", f"/api/v1/requests/{ref}/decision")

    def _ask_for_code(self, title, summary, shown_by, purpose, **more):
        """A card that only somebody who sees the code can approve. Everyone on the channel gets it, and the first
        answer closes it, so an approval alone wouldn't say who gave it."""
        return self._post({
            "channel_id": self._channel, "title": title, "summary": summary,
            "options": [{"id": "approve", "label": "Approve with the code", "kind": "approve_with_text",
                         "description": f"Type the code {shown_by} shows.", "requires_text": True,
                         "text_placeholder": f"Code from {shown_by}"}, _OPTIONS[1]],
            "dedupe_key": f"toolstack-{purpose}:{uuid.uuid4()}", "notification": {"redact": True}, **more})

    def _approval(self, ref):
        """The approval of such a card, unchecked; None while it's unanswered. Raises Unproven if it won't come."""
        data = self._decision(_split(ref)[0])
        decision = data.get("decision")
        if data.get("status") == "pending":
            return None
        if data.get("status") != "resolved" or not isinstance(decision, dict):
            raise nod_signature.Unproven("nobody approved the card")
        if (decision.get("option_id"), decision.get("option_kind")) != ("approve", "approve_with_text"):
            raise nod_signature.Unproven("the card was rejected")
        return decision

    def _check_code(self, decision, ref, code, devices) -> dict:
        device = nod_signature.check(decision, *_split(ref), devices)
        if decision.get("text") != code:   # signed with the rest of the answer
            raise nod_signature.Unproven("whoever answered didn't type the right code")
        return device

    def trust(self, name: str, code: str, wait: float = 600, every: float = 2) -> dict:
        """Ask for `code`, which only the terminal shows, and trust the device that signs it, in place of an
        earlier one of that name. This once, the Nod server's word is taken for which key is the device's."""
        ref = self._ask_for_code(
            f"Trust this device: {name}",
            "Its approvals will count from then on. Answer only if you just asked for this in a terminal.",
            "your terminal", "device")
        deadline = time.monotonic() + wait
        while (decision := self._approval(ref)) is None:
            if time.monotonic() > deadline:
                self.cancel(ref)
                raise nod_signature.Unproven("nobody approved the card")
            time.sleep(every)
        signature = decision.get("signature") or {}
        device = {"name": name, "user_id": decision.get("actor_user_id"), "device_id": decision.get("actor_device_id"),
                  "key_id": signature.get("key_id"), "public_key": signature.get("public_key")}
        self._check_code(decision, ref, code, [device])
        nod_signature.save_devices(self._devices, [d for d in self._trusted() if d["name"] != name] + [device])
        return device

    def ask_unlock(self, code: str, seconds: int, answer_within: int) -> str:
        """Ask to open the admin page for changes. `code` is on the page that asked and nowhere else."""
        if not self._trusted():
            raise NoTrustedDevice("run `python3 -m admin trust-device NAME` first")
        return self._ask_for_code(
            "Unlock the Toolstack admin page",
            f"For {seconds // 60} minutes, that page can change callers, permissions, tokens, settings and tools, and run "
            "code.",
            "the admin page", "unlock",
            body_markdown="**Did you just press Unlock?** Then type the code from that page.\n\n"
                          "**If not, reject this.** Somebody else is signed in to your admin page.",
            expires_at=time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(time.time() + answer_within)))

    def unlocked(self, ref: str, code: str) -> str | None:
        """The name of the trusted device that approved with `code`; None while unanswered, Unproven otherwise."""
        decision = self._approval(ref)
        return decision and self._check_code(decision, ref, code, self._trusted())["name"]

    def poll(self, ref: str) -> SurfaceState:
        ref, digest = _split(ref)
        try:
            data = self._decision(ref)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return SurfaceState(approval.EXPIRED)  # gone -> treat as expired
            raise RuntimeError(f"nod poll failed: HTTP {exc.code}")
        except urllib.error.URLError as exc:
            raise RuntimeError(f"nod unreachable: {exc.reason}")
        if not isinstance(data, dict) or data.get("request_id") != ref or not _matching_ids(data, ref):
            raise ValueError("Nod returned mismatched request identifiers")
        return self._to_state(data, ref, digest)

    def cancel(self, ref: str) -> None:
        try:
            ref, _ = _split(ref)
            self._call("POST", f"/api/v1/requests/{ref}/cancel")
        except Exception:
            pass  # best effort; the broker has already recorded the local outcome

    def _to_state(self, data: dict, ref: str, digest: str | None) -> SurfaceState:
        status = data.get("status", "pending")
        if status == "expired":
            return SurfaceState(approval.EXPIRED)
        if status == "cancelled":
            return SurfaceState(approval.CANCELLED)
        decision = data.get("decision")
        if status != "resolved" or not isinstance(decision, dict):
            return SurfaceState(approval.PENDING)
        outcome = {("approve", "approve"): approval.APPROVED, ("reject", "reject"): approval.REJECTED}.get(
            (decision.get("option_id"), decision.get("option_kind")))
        if outcome is None:
            return SurfaceState(approval.PENDING)  # dismiss / other -> not an approval
        decided_at = decision.get("resolved_at")  # nod's decision time (ISO 8601) -> decided_at
        try:
            nod_signature.check(decision, ref, digest, self._trusted())
        except nod_signature.Unproven as why:
            log.warning("nod reported %s for %s, but %s", outcome, ref, why)
            # Nobody can prove who said no, or wrote the note. Not running it is safe either way.
            return SurfaceState(approval.REJECTED if outcome == approval.REJECTED else approval.UNVERIFIED,
                                decided_at=decided_at)
        return SurfaceState(outcome, decision["actor_user_id"], decision.get("text"), decided_at)
