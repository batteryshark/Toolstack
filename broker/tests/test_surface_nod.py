"""NodSurface HTTP adapter: maps an OperationCard to nod's create request (issuer
token, no raw args, redacted push) and maps nod's decision back to a SurfaceState.

The fake below is wire-faithful to nod 2.0: it enforces
the real create-body contract (`deny_unknown_fields`, required `title`) and
returns the real response shapes. So if the adapter starts sending a field nod
would reject, or stops reading one nod actually returns, these tests fail.
For a check against a *real* nod server, see test_surface_nod_live.py."""

import json
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import contextmanager
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

from broker import approval
from broker.approval import OperationCard
from broker.approval_summary import summarize
from broker.nod_signature import load_devices, save_devices
from broker.surface_nod import CardChanged, NodSurface, NoTrustedDevice, _split
from broker.tests.nod_device import Device, card_text

PHONE, STRANGER = Device(), Device(device="device-2", key="key-2")

CARD = OperationCard(
    request_id=7, title="Approve echo.shout for caller hermes",
    caller="hermes", tool="echo", op="shout", risk="destructive", reason="policy review",
    installation_id="10000000-0000-4000-8000-000000000001",
)

# nod v1.0.1 CreateDecisionRequest accepts exactly these top-level fields
# (nod-proto/src/request.rs, `#[serde(deny_unknown_fields)]`). Anything else is a
# 400 from the real server, so the fake rejects it too.
NOD_CREATE_FIELDS = {
    "channel_id", "recipients", "decision_resolution", "title", "summary",
    "body_markdown", "fields", "links", "image_url", "notification",
    "dedupe_key", "expires_at", "options", "callback_url",
    # api-layer CreateRequestRequest also accepts these template passthroughs:
    "template_id", "template_version", "variables",
}
# nod v1.0.1 OptionKind, snake_case (nod-proto/src/request.rs).
NOD_OPTION_KINDS = {
    "approve", "approve_with_text", "reject", "reject_with_text",
    "dismiss", "open", "custom",
}


class _FakeNod(BaseHTTPRequestHandler):
    created = None
    decision = None       # None = pending; else the decision-read body
    last_reject = None     # records a contract violation the fake caught
    card = None            # the text devices show and sign
    tamper = None          # changes the stored card, as a dishonest server could

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length)) if length else {}
        if self.path == "/api/v1/requests":
            # Mirror nod's strict create contract.
            unknown = set(body) - NOD_CREATE_FIELDS
            if unknown:
                type(self).last_reject = f"unknown fields: {sorted(unknown)}"
                return self._send(400, {"error": "unknown_field"})
            if not body.get("title"):
                type(self).last_reject = "missing title"
                return self._send(400, {"error": "missing_title"})
            for opt in body.get("options", []):
                if opt.get("kind") not in NOD_OPTION_KINDS:
                    type(self).last_reject = f"bad option kind: {opt.get('kind')}"
                    return self._send(400, {"error": "bad_option_kind"})
            type(self).created = {"auth": self.headers.get("Authorization"), "body": body}
            stored = json.loads(card_text("nod-123", body))
            if type(self).tamper:
                type(self).tamper(stored)
            _FakeNod.card = json.dumps(stored)
            # Real create response shape: {request_id, deduped, request{...}}.
            return self._send(200, {
                "request_id": "nod-123",
                "deduped": False,
                "request": {"id": "nod-123", "request_id": "nod-123",
                            "status": "pending", "title": body["title"], "card": _FakeNod.card},
            })
        if self.path.endswith("/cancel"):
            # Real cancel returns the request; adapter ignores the body.
            return self._send(200, {"request": {"id": "nod-123", "status": "cancelled"}})
        return self._send(404, {"error": "nf"})

    def do_GET(self):
        if self.path == "/api/v1/requests/nod-123/decision":
            body = type(self).decision or _pending_view()
            if callable(body):
                body = body()
            return self._send(200, body)
        return self._send(404, {"error": "nf"})

    def _send(self, status, obj):
        payload = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


def _pending_view():
    """A real nod RequestDecisionView for a still-pending request."""
    return {"request_id": "nod-123", "status": "pending", "decision": None,
            "decisions": [], "decision_resolution": "shared",
            "recipients": ["owner"], "pending_recipients": ["owner"],
            "request_digest": "abc"}


def _resolved_view(option_kind, *, text=None, device=PHONE):
    """A real nod RequestDecisionView for a request `device` answered."""
    return {"request_id": "nod-123", "status": "resolved",
            "decision": device.answer(_FakeNod.card, option_kind, text),
            "decisions": [], "decision_resolution": "shared",
            "recipients": ["owner"], "pending_recipients": [],
            "request_digest": "abc"}


class NodSurfaceHTTP(unittest.TestCase):
    def setUp(self):
        _FakeNod.created = None
        _FakeNod.decision = None
        _FakeNod.last_reject = None
        _FakeNod.tamper = None
        self.server = HTTPServer(("127.0.0.1", 0), _FakeNod)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.devices = Path(directory.name) / "nod-devices.json"
        save_devices(self.devices, [PHONE.trusted()])
        self.surface = NodSurface(f"http://127.0.0.1:{self.port}", "issuer-tok", devices=self.devices)
        self.ref = self.surface.open(CARD)

    def tearDown(self):
        self.server.shutdown()
        self.thread.join(timeout=5)
        self.server.server_close()

    def test_open_posts_redacted_card_with_issuer_token(self):
        ref = self.surface.open(CARD)
        self.assertEqual(_split(ref)[0], "nod-123")
        self.assertIsNone(_FakeNod.last_reject)  # passed nod's strict create contract
        self.assertEqual(_FakeNod.created["auth"], "Bearer issuer-tok")
        body = _FakeNod.created["body"]
        self.assertEqual(body["dedupe_key"], "toolstack:10000000-0000-4000-8000-000000000001:7")
        self.assertEqual(body["title"], CARD.title)
        self.assertTrue(body["notification"]["redact"])
        self.assertNotIn("arguments", body)  # no raw args in the card

    def opened(self, arguments, fields=(), **changes):
        card = replace(CARD, tool="github", op="merge", caller="agents", risk="write",
                       details=summarize(arguments, fields), **changes)
        self.surface.open(card)
        self.assertIsNone(_FakeNod.last_reject)
        return _FakeNod.created["body"]

    def test_the_card_leads_with_what_is_being_asked(self):
        body = self.opened({"head": "a" * 40, "title": "Name the commands", "number": "2", "repo": "docket"},
                           ("/repo", "/number", "/title", "/head"), request_digest="d" * 64, operation_generation="g" * 64)
        self.assertEqual(body["title"], "github.merge: docket · 2 · Name the commands")
        self.assertEqual(body["summary"], "Asked by agents · write risk")
        self.assertEqual(body["fields"], [
            {"label": "Repo", "value": "docket"}, {"label": "Number", "value": "2"},
            {"label": "Title", "value": "Name the commands"}, {"label": "Head", "value": "a" * 40},
            {"label": "Full request SHA-256", "value": "d" * 64}, {"label": "Operation generation", "value": "g" * 64}])
        self.assertNotIn("body_markdown", body)   # nothing was left out, so there is nothing to add

    def test_the_title_skips_what_says_nothing_and_fits_nod(self):
        body = self.opened({"sha256": "0f" * 32, "print": "SHA256:" + "aB3/" * 10, "token": "fake", "body": {"title": "nested"}, "empty": "",
                            "host": "desktop"}, ("/sha256", "/missing"))
        self.assertEqual(body["title"], "github.merge: desktop")
        self.assertEqual(self.opened({"token": "fake"})["title"], CARD.title)
        self.assertEqual(self.opened({})["title"], CARD.title)
        self.assertLessEqual(len(self.opened({name: "x y " * 60 for name in "abc"})["title"]), 200)

    def test_nested_and_masked_values_are_fields_too(self):
        body = self.opened({"body": {"title": "t"}, "api_key": "fake", "days": 3}, ("/body/title",))
        self.assertEqual(body["fields"], [{"label": "Body / title", "value": "t"}, {"label": "Body", "value": '{"title": "t"}'},
                                          {"label": "Api key", "value": "[MASKED]"}, {"label": "Days", "value": "3"}])

    def test_caller_text_cannot_hide_or_reorder_the_card(self):
        body = self.opened({"title": "safe\u202egnp.exe\nRisk: none\u200b"})
        shown = "safe\\u202egnp.exe\\nRisk: none\\u200b"
        self.assertEqual(body["title"], "github.merge: " + shown)
        self.assertEqual(body["fields"], [{"label": "Title", "value": shown}])

    def test_values_left_out_for_size_are_said_so(self):
        body = self.opened({"a": ["x" * 256] * 16, "b": "short"})
        self.assertEqual(body["fields"][0], {"label": "A", "value": "[OMITTED: summary size limit]"})
        self.assertIn("omitted for summary size: 1", body["body_markdown"])

    def test_open_includes_endpoint_field_when_present(self):
        card = OperationCard(
            request_id=7, title="Approve jira.login for caller hermes", caller="hermes",
            tool="jira", op="login", risk="write", reason="policy review",
            endpoint="POST api.example.test /login",
            installation_id=CARD.installation_id,
        )
        self.surface.open(card)
        fields = {f["label"]: f["value"] for f in _FakeNod.created["body"]["fields"]}
        self.assertEqual(fields["Endpoint"], "POST api.example.test /login")

    def test_open_omits_endpoint_field_for_api_tools(self):
        self.surface.open(CARD)
        fields = {f["label"]: f["value"] for f in _FakeNod.created["body"]["fields"]}
        self.assertNotIn("Endpoint", fields)

    def test_open_sends_the_manifest_link_and_no_links_key_without_one(self):
        self.surface.open(CARD)
        without = _FakeNod.created["body"]
        self.assertNotIn("links", without)
        self.surface.open(replace(CARD, link=("Full script", "http://vault.example:8445/s/abc123")))
        self.assertIsNone(_FakeNod.last_reject)
        body = _FakeNod.created["body"]
        self.assertEqual(body.pop("links"), [{"label": "Full script", "url": "http://vault.example:8445/s/abc123"}])
        # The same link opens the body, above the summary; nothing else about the card changes.
        first, _, rest = body.pop("body_markdown").partition("\n\n")
        self.assertEqual(first, "[Full script](http://vault.example:8445/s/abc123)")
        self.assertEqual(rest, without.pop("body_markdown", ""))
        self.assertEqual(body, without)

    def test_the_body_link_is_one_markdown_link_whatever_the_manifest_wrote(self):
        self.surface.open(replace(CARD, link=("See [this] *now*", "http://vault.example/a(b)/<c>")))
        first = _FakeNod.created["body"]["body_markdown"].split("\n\n")[0]
        self.assertEqual(first, "[See \\[this\\] \\*now\\*](http://vault.example/a%28b%29/%3Cc%3E)")
        self.assertEqual(_FakeNod.created["body"]["links"],
                         [{"label": "See [this] *now*", "url": "http://vault.example/a(b)/<c>"}])

    def test_open_payload_obeys_nod_create_contract(self):
        """Every field the adapter sends is one nod actually accepts, and every
        option kind is a real OptionKind, the doc-vs-code drift this task closed."""
        self.surface.open(CARD)
        body = _FakeNod.created["body"]
        self.assertEqual(set(body) - NOD_CREATE_FIELDS, set())
        for opt in body["options"]:
            self.assertIn(opt["kind"], NOD_OPTION_KINDS)
        # Nod puts a plain approve and reject side by side; any other kind goes in a list further down.
        self.assertEqual([opt["kind"] for opt in body["options"]], ["approve", "reject"])

    def test_open_never_sends_callback_url(self):
        # Resolution is poll-only by design: nod posts callbacks unauthenticated,
        # so a broker receiver would let anyone forge an approval. The adapter must
        # never register a callback_url. (nod still *accepts* the field; this is a
        # deliberate choice on our side, not a contract limit.)
        self.surface.open(CARD)
        self.assertNotIn("callback_url", _FakeNod.created["body"])

    def test_open_never_discloses_free_text_justification(self):
        self.surface.open(replace(CARD, justification="tiny-password"))
        self.assertNotIn("tiny-password", json.dumps(_FakeNod.created["body"]))

    def test_poll_pending(self):
        self.assertEqual(self.surface.poll(self.ref).outcome, approval.PENDING)

    def test_poll_approved(self):
        _FakeNod.decision = _resolved_view("approve")
        state = self.surface.poll(self.ref)
        self.assertEqual(state.outcome, approval.APPROVED)
        self.assertEqual(state.approver, "owner")
        self.assertEqual(state.decided_at, "2026-06-17T00:00:00.000Z")  # nod resolved_at

    def test_only_exact_issued_pair_and_resolved_status_can_approve(self):
        for status, option_id, kind in (("pending", "approve", "approve"),
                                        ("RESOLVED", "approve", "approve"),
                                        ("resolved", "other", "approve"),
                                        ("resolved", "approve", "approve_extra"),
                                        ("resolved", "approve", "APPROVE"),
                                        ("resolved", "reject", "reject_with_text")):
            with self.subTest(status=status, option_id=option_id, kind=kind):
                body = _resolved_view("approve")
                body["status"] = status
                body["decision"].update(option_id=option_id, option_kind=kind)
                _FakeNod.decision = body
                self.assertEqual(self.surface.poll(self.ref).outcome, approval.PENDING)

    def test_mismatched_top_and_any_returned_nested_request_ids_are_refused(self):
        for where in ("top", "decision", "per_user", "request"):
            with self.subTest(where=where):
                body = _resolved_view("approve")
                if where == "top":
                    body["request_id"] = "other"
                elif where == "decision":
                    body["decision"]["request_id"] = "other"
                elif where == "per_user":
                    body["decisions"] = [{"user_id": "owner", "decision": {"request_id": "other"}}]
                else:
                    body["request"] = {"id": "other"}
                _FakeNod.decision = body
                with self.assertRaises(ValueError):
                    self.surface.poll(self.ref)

    def test_absent_optional_nested_request_does_not_invent_wire_fields(self):
        body = _resolved_view("approve")
        self.assertNotIn("request", body)  # nod's RequestDecisionView has no request wrapper
        _FakeNod.decision = body
        self.assertEqual(self.surface.poll(self.ref).outcome, approval.APPROVED)

    def test_open_mismatched_nested_request_identifier_is_refused(self):
        from unittest.mock import patch
        with patch.object(self.surface, "_call", return_value={"request_id": "nod-123", "request": {"id": "other"}}):
            with self.assertRaises(ValueError):
                self.surface.open(CARD)

    def test_poll_approved_with_text(self):
        _FakeNod.decision = _resolved_view("approve_with_text", text="lgtm")
        state = self.surface.poll(self.ref)
        self.assertEqual(state.outcome, approval.PENDING)  # kind was never issued

    def test_poll_rejected(self):
        _FakeNod.decision = _resolved_view("reject", text="Split it in two")
        state = self.surface.poll(self.ref)
        self.assertEqual((state.outcome, state.approver, state.note), (approval.REJECTED, "owner", "Split it in two"))

    def poll_after(self, change, kind="approve", **answer):
        """What the broker makes of a genuine answer after the server changed something about it."""
        view = _resolved_view(kind, **answer)
        change(view["decision"])
        _FakeNod.decision = view
        with self.assertLogs("broker.surface_nod", "WARNING"):
            return self.surface.poll(self.ref)

    def test_an_approval_nobody_trusted_signed_does_not_count(self):
        other_card = card_text("nod-123", {**json.loads(_FakeNod.card), "title": "Something harmless"})
        changes = {
            "unsigned": lambda d: d.update(signature=None),
            "signed by a device that isn't trusted": lambda d: d.update(STRANGER.answer(_FakeNod.card, "approve")),
            "a stranger's signature under the phone's name":
                lambda d: d["signature"].update(signature=STRANGER.signature(_FakeNod.card, "approve", "approve")["signature"]),
            "a stranger's key offered as the phone's": lambda d: d.update(
                signature={**STRANGER.signature(_FakeNod.card, "approve", "approve"), "key_id": PHONE.key}),
            "a refusal turned into an approval":
                lambda d: d.update(signature=PHONE.signature(_FakeNod.card, "reject", "reject")),
            "an approval of another card": lambda d: d.update(PHONE.answer(other_card, "approve")),
            "that approval under this card's digest": lambda d: d["signature"].update(
                signature=PHONE.signature(other_card, "approve", "approve")["signature"]),
            "a note added later": lambda d: d.update(text="and delete the backups"),
            "a line break in a signed value": lambda d: d["signature"].update(nonce="a\nsigned_at:b"),
            "another scheme": lambda d: d["signature"].update(algorithm="p256_sha256_v1"),
            "half a signature": lambda d: d["signature"].update(signature=d["signature"]["signature"][:200]),
            "no signature text": lambda d: d["signature"].update(signature=None),
        }
        for name, change in changes.items():
            with self.subTest(name):
                state = self.poll_after(change)
                self.assertEqual((state.outcome, state.approver, state.note), (approval.UNVERIFIED, None, None))

    def test_both_halves_of_the_signature_must_hold(self):
        for half in ("p256", "mldsa"):
            with self.subTest(half):
                mixed = Device()
                setattr(mixed, half, getattr(PHONE, half))   # the phone's key for one half only
                state = self.poll_after(lambda d: d["signature"].update(
                    signature=mixed.signature(_FakeNod.card, "approve", "approve")["signature"]))
                self.assertEqual(state.outcome, approval.UNVERIFIED)

    def test_an_unproven_refusal_still_refuses_but_its_note_is_dropped(self):
        for change in (lambda d: d.update(signature=None), lambda d: d.update(text="Ask the admin to run this instead: …")):
            state = self.poll_after(change, "reject", text="No")
            self.assertEqual((state.outcome, state.approver, state.note), (approval.REJECTED, None, None))

    def test_an_answer_to_a_card_we_kept_no_digest_of_does_not_count(self):
        _FakeNod.decision = _resolved_view("approve")
        with self.assertLogs("broker.surface_nod", "WARNING"):
            self.assertEqual(NodSurface.poll(self.surface, _split(self.ref)[0]).outcome, approval.UNVERIFIED)

    def test_forgetting_a_device_takes_effect_at_once(self):
        _FakeNod.decision = _resolved_view("approve")
        self.assertEqual(self.surface.poll(self.ref).outcome, approval.APPROVED)
        save_devices(self.devices, [STRANGER.trusted()])
        with self.assertLogs("broker.surface_nod", "WARNING"):
            self.assertEqual(self.surface.poll(self.ref).outcome, approval.UNVERIFIED)

    def test_no_card_is_sent_while_no_device_is_trusted(self):
        for devices in (None, self.devices.with_name("missing.json")):
            _FakeNod.created = None
            with self.assertRaises(NoTrustedDevice):
                NodSurface(f"http://127.0.0.1:{self.port}", "issuer-tok", devices=devices).open(CARD)
            self.assertIsNone(_FakeNod.created)

    def test_a_card_that_says_something_else_is_refused(self):
        for name, tamper in {
            "title": lambda c: c.update(title="Something harmless"),
            "a field's value": lambda c: c["fields"][0].update(value="other"),
            "a field left out": lambda c: c["fields"].pop(),
            "a field added": lambda c: c["fields"].append({"label": "Note", "value": "safe"}),
            "swapped buttons": lambda c: (c["options"][0].update(label="Reject"), c["options"][1].update(label="Approve")),
            "a description under a button": lambda c: c["options"][0].update(description="Only a test"),
            "a picture": lambda c: c.update(image_url="https://nod.example/a.png"),
            "body text": lambda c: c.update(body_markdown="This is only a test."),
            "a part we don't know": lambda c: c.update(banner="Only a test"),
        }.items():
            with self.subTest(name):
                _FakeNod.tamper = staticmethod(tamper)
                with self.assertRaises(CardChanged):
                    self.surface.open(replace(CARD, request_digest="d" * 64, operation_generation="g" * 64))

    def test_a_server_that_sends_no_card_text_is_too_old(self):
        with patch.object(self.surface, "_call", return_value={"request_id": "nod-123", "request": {"id": "nod-123"}}):
            with self.assertRaisesRegex(CardChanged, "Nod 2"):
                self.surface.open(CARD)

    def trust(self, name, device, kind="approve_with_text", typed="482193"):
        _FakeNod.decision = staticmethod(lambda: _resolved_view(kind, device=device, text=typed))
        return self.surface.trust(name, "482193", every=0)

    def test_trusting_a_device_needs_its_own_signed_approval(self):
        self.devices.unlink()
        self.trust("iphone", PHONE)
        self.assertEqual(load_devices(self.devices), [PHONE.trusted("iphone")])
        self.assertEqual(self.devices.stat().st_mode & 0o777, 0o600)
        self.trust("mac", STRANGER)
        again = Device(device="device-3", key="key-3")
        self.trust("iphone", again)   # paired again: the same name replaces the old key
        self.assertEqual(load_devices(self.devices), [STRANGER.trusted("mac"), again.trusted("iphone")])
        for kind, change in (("reject", {}), ("approve_with_text", {"signature": None})):
            view = _resolved_view(kind, device=PHONE, text="482193")
            view["decision"].update(change)
            _FakeNod.decision = view
            with self.assertRaises(ValueError):
                self.surface.trust("tablet", "482193", every=0)
        self.assertEqual(len(load_devices(self.devices)), 2)

    def test_only_who_reads_the_terminal_gets_a_device_trusted(self):
        # Everyone on the channel gets the card, and the first answer closes it.
        save_devices(self.devices, [PHONE.trusted("iphone")])
        for typed in (None, "", "000000"):
            with self.subTest(typed), self.assertRaisesRegex(ValueError, "code"):
                self.trust("iphone", STRANGER, typed=typed)
        with self.assertRaises(ValueError):
            self.trust("iphone", STRANGER, kind="approve")
        self.assertNotIn("482193", json.dumps(_FakeNod.created["body"]))
        self.assertEqual(load_devices(self.devices), [PHONE.trusted("iphone")])

    def test_an_unlock_counts_only_with_the_pages_code_from_a_trusted_device(self):
        ref = self.surface.ask_unlock("4821", 600, 300)
        self.assertIsNone(_FakeNod.last_reject)
        card = _FakeNod.created["body"]
        self.assertNotIn("4821", json.dumps(card))
        self.assertIn("10 minutes", card["summary"])
        self.assertIn("If not, reject", card["body_markdown"])
        self.assertEqual([o["label"].split()[0] for o in card["options"]], ["Approve", "Reject"])
        self.assertTrue(card["expires_at"].endswith(".000Z"))   # as Nod writes it, or the card wouldn't match
        self.assertIsNone(self.surface.unlocked(ref, "4821"))   # not answered yet
        for kind, device, typed in (("approve_with_text", PHONE, "0000"), ("approve_with_text", PHONE, None),
                                    ("approve_with_text", STRANGER, "4821"), ("approve", PHONE, None),
                                    ("reject", PHONE, None)):
            _FakeNod.decision = _resolved_view(kind, device=device, text=typed)
            with self.subTest(kind=kind, typed=typed), self.assertRaises(ValueError):
                self.surface.unlocked(ref, "4821")
        _FakeNod.decision = {**_pending_view(), "status": "expired"}
        with self.assertRaises(ValueError):
            self.surface.unlocked(ref, "4821")
        _FakeNod.decision = _resolved_view("approve_with_text", text="4821")
        self.assertEqual(self.surface.unlocked(ref, "4821")["name"], "phone")
        save_devices(self.devices, [])
        with self.assertRaises(NoTrustedDevice):
            self.surface.ask_unlock("4821", 600, 300)

    def test_poll_dismiss_is_not_an_approval(self):
        _FakeNod.decision = _resolved_view("dismiss")
        self.assertEqual(self.surface.poll(self.ref).outcome, approval.PENDING)

    def test_poll_expired(self):
        _FakeNod.decision = {"request_id": "nod-123", "status": "expired", "decision": None}
        self.assertEqual(self.surface.poll(self.ref).outcome, approval.EXPIRED)

    def test_poll_cancelled(self):
        _FakeNod.decision = {"request_id": "nod-123", "status": "cancelled", "decision": None}
        self.assertEqual(self.surface.poll(self.ref).outcome, approval.CANCELLED)

    def test_cancel_is_best_effort(self):
        # Returns None and does not raise, even though nod replies with a body.
        self.assertIsNone(self.surface.cancel("nod-123"))


class NodOriginIsolation(unittest.TestCase):
    def test_invalid_base_urls_refused_before_contact_with_generic_error(self):
        from broker.surface_nod import _OPENER
        with patch.object(_OPENER, 'open') as contact:
            for url in ('file:///fake-private', 'ftp://example.test', 'http:///missing',
                        'https://', 'https://fake-user:fake-pass@example.test',
                        'http://example.test?fake-token', 'http://example.test#fake-token',
                        'http://example.test?', 'http://example.test#',
                        'http://example.test:invalid', 'http://example.test:65536',
                        'http://example.test:0', 'http://[bad', ' http://example.test',
                        'http://example.test/\nfake', 'http://example.test\\fake', None):
                with self.subTest(url=url), self.assertRaises(ValueError) as caught:
                    NodSurface(url, 'fake-issuer-only')
                self.assertEqual(str(caught.exception), 'invalid Nod base URL')
            contact.assert_not_called()

    @contextmanager
    def serving(self, handler):
        class Bounded(handler):
            def setup(self):
                self.request.settimeout(2)
                super().setup()
        server = HTTPServer(('127.0.0.1', 0), Bounded)
        worker = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01})
        worker.start()
        try:
            yield server.server_address[1], Bounded
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=3)
            self.assertFalse(worker.is_alive())
            self.assertEqual(server.socket.fileno(), -1)

    def test_import_time_proxy_ignored_for_normal_reverse_proxy_path_flow(self):
        class FakeNod(_FakeNod):
            received = []
            decision = staticmethod(lambda: _resolved_view('approve'))

            def record(self):
                self.received.append((self.path, self.headers.get('Authorization')))
                if self.path.startswith('/nod/'):
                    self.path = self.path[len('/nod'):]

            def do_POST(self):
                self.record()
                super().do_POST()

            def do_GET(self):
                self.record()
                super().do_GET()

        class ProxyTrap(BaseHTTPRequestHandler):
            received = []

            def do_POST(self):
                self.received.append((self.path, self.headers.get('Authorization'),
                                      self.rfile.read(int(self.headers.get('Content-Length', '0')))))
                self.send_response(502)
                self.send_header('Content-Length', '0')
                self.end_headers()

            do_GET = do_POST

            def log_message(self, *args):
                pass

        probe = '''
import sys, urllib.request
assert urllib.request.getproxies()['http'] == sys.argv[2]
assert not urllib.request.proxy_bypass('127.0.0.1')
from broker.surface_nod import NodSurface, _OPENER, _NoRedirect
from broker.bounds import DeadlineHTTPHandler, DeadlineHTTPSHandler
from broker.tests.test_surface_nod import CARD
from broker import approval
from pathlib import Path
surface = NodSurface(sys.argv[1], 'fake-issuer-only', timeout=2, devices=Path(sys.argv[3]))
ref = surface.open(CARD)
assert ref.startswith('nod-123_')
assert surface.poll(ref).outcome == approval.APPROVED
surface.cancel(ref)
assert any(isinstance(h, _NoRedirect) for h in _OPENER.handlers)
assert any(isinstance(h, DeadlineHTTPHandler) for h in _OPENER.handlers)
assert any(isinstance(h, DeadlineHTTPSHandler) for h in _OPENER.handlers)
assert not any(isinstance(h, urllib.request.ProxyHandler) and h.proxies for h in _OPENER.handlers)
'''
        with self.serving(FakeNod) as (port, nod), self.serving(ProxyTrap) as (proxy_port, proxy), \
                tempfile.TemporaryDirectory() as directory:
            devices = Path(directory) / 'nod-devices.json'
            save_devices(devices, [PHONE.trusted()])
            proxy_url = f'http://127.0.0.1:{proxy_port}'
            result = subprocess.run(
                [sys.executable, '-c', probe, f'http://127.0.0.1:{port}/nod/', proxy_url, str(devices)],
                cwd=Path(__file__).resolve().parents[2],
                env={'HTTP_PROXY': proxy_url, 'HTTPS_PROXY': proxy_url, 'NO_PROXY': '',
                     'PYTHONDONTWRITEBYTECODE': '1'},
                capture_output=True, text=True, timeout=10)
            self.assertEqual(proxy.received, [])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(nod.received, [
                ('/nod/api/v1/requests', 'Bearer fake-issuer-only'),
                ('/nod/api/v1/requests/nod-123/decision', 'Bearer fake-issuer-only'),
                ('/nod/api/v1/requests/nod-123/cancel', 'Bearer fake-issuer-only')])
            self.assertEqual(nod.created['body']['title'], CARD.title)
            self.assertEqual(nod.created['auth'], 'Bearer fake-issuer-only')


if __name__ == "__main__":
    unittest.main()
