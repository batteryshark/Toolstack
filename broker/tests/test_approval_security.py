"""Security 10/14: synthetic credentials; no real Nod/SPS or external writes."""
import json
import hashlib
import os
import sqlite3
import tempfile
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

from broker import approval, request_lifecycle as lifecycle
from broker.approval_summary import fill_link, summarize, validate_fields, validate_link, bound_request
from broker.identity import authenticate
from broker.registry import Registry
from broker.store import Store, SCHEMA
from broker.surface_nod import NodSurface
from client import toolstack
from .support import BrokerTestCase, seed_caller
from .test_boundaries import serving


class Summary(BrokerTestCase):
    def test_oversized_first_field_does_not_hide_later_decisive_field(self):
        text = summarize({'a': ['x' * 256] * 16, 'b': 'decisive-fake'}, ('/a', '/b'))
        data = json.loads(text)
        self.assertEqual(data['selected_fields'], [
            {'field': '/a', 'value': '[OMITTED: summary size limit]'},
            {'field': '/b', 'value': 'decisive-fake'}])
        self.assertIn('values shown: 1', text)
        self.assertIn('omitted for summary size: 1', text)
        self.assertLessEqual(len(text), 4000)

    def test_all_oversized_values_are_explicit_even_when_labels_do_not_fit(self):
        for character in ('x', '\u2603'):
            fields = validate_fields(['/' + character * 253 + f'{i:02}' for i in range(32)])
            arguments = {p[1:]: ['x' * 256] * 16 for p in fields}
            text = summarize(arguments, fields)
            self.assertLessEqual(len(text), 4000)
            self.assertIn('ALL field values omitted', text)
            self.assertIn('Fields: 32; values shown: 0', text)
            self.assertIn('omitted for summary size: 32', text)
            self.assertNotIn('Additional configured', text)
            self.assertTrue(all(e['value'] == '[OMITTED: summary size limit]'
                                for e in json.loads(text)['selected_fields']))

    def test_total_budget_counts_fields_that_cannot_fit_and_keeps_masks(self):
        fields = [f'/field{i}' for i in range(30)] + ['/password', '/reason']
        args = {p[1:]: 'x' * 256 for p in fields}
        args.update(password='fake-private-password', reason='fake-private-justification')
        text = summarize(args, validate_fields(fields))
        self.assertLessEqual(len(text), 4000)
        self.assertIn('omitted for summary size:', text)
        self.assertNotIn('fake-private', text)
        masked = json.loads(summarize(args, ['/password', '/reason']))['selected_fields'][:2]
        self.assertEqual([e['value'] for e in masked], ['[MASKED]', '[MASKED]'])

    def test_every_top_level_argument_is_shown_after_configured_pointers(self):
        shown = json.loads(summarize({"a/b": 1, "body": {"title": "t"}, "token": "fake"}, ["/body/title"]))
        self.assertEqual(shown["selected_fields"], [
            {"field": "/body/title", "value": "t"}, {"field": "/a~1b", "value": 1},
            {"field": "/body", "value": {"title": "t"}}, {"field": "/token", "value": "[MASKED]"}])
        self.assertEqual(shown["omissions"], ["Agent justification is omitted."])

    def test_recursive_short_secret_masks_but_hostname_survives(self):
        text = summarize({"destination": "api.example.com", "body": {
            "password": "tiny", "reason": "tiny-why", "nested": [{"api_key": "abc", "label": "safe"}]}},
            ["/destination", "/body"])
        self.assertIn("api.example.com", text)
        self.assertIn("[MASKED]", text)
        for secret in ("tiny", "tiny-why", "abc"):
            self.assertNotIn(secret, text)
        self.assertIn("safe", text)

    def test_sensitive_ancestor_masks_explicit_child_pointer(self):
        self.assertNotIn("short", summarize({"credentials": {"label": "short"}}, ["/credentials/label"]))

    def test_omitted_decisive_input_and_justification_bound_not_disclosed(self):
        ctx = self.make_ctx(catalog={"fake": {"send": "write"}})
        token = seed_caller(ctx.store, review=["fake.send"])
        caller = authenticate(ctx.store, f"Bearer {token}")
        first = lifecycle.submit(ctx, caller, "fake", "send", {"danger": "x" * 10000 + "decisive"}, "a", reason="short-password")
        second = lifecycle.submit(ctx, caller, "fake", "send", {"danger": "x" * 10000 + "different"}, "b", reason="other")
        card = ctx.surface.opened[0]
        self.assertIn('"field":"/danger"', card.details)
        self.assertIn("TRUNCATED", card.details)   # the tail past 256 characters is cut, visibly
        self.assertNotIn("decisive", card.details)
        self.assertNotIn("short-password", repr(card))
        self.assertIsNone(card.justification)
        self.assertNotEqual(card.request_digest, ctx.surface.opened[1].request_digest)
        self.assertIn("short-password", ctx.store.request(first.request_id)["action_json"])
        stored = ctx.store.request(first.request_id)["action_json"]
        self.assertEqual(hashlib.sha256(stored.encode()).hexdigest(), card.request_digest)
        self.assertNotIn(json.loads(stored)["nonce"], repr(card))
        self.assertNotIn("short-password", json.dumps(ctx.store.audit_events()))
        ctx.surface.set(approval.APPROVED)
        ctx.registry._catalog["fake"]["port"] = 9999
        self.assertNotEqual(lifecycle.resolve_request(ctx, first.request_id).status, lifecycle.OK)
        self.assertEqual(ctx.runtime.calls, [])

    def test_stored_arguments_changed_after_card_cannot_execute(self):
        ctx = self.make_ctx(catalog={"fake": {"send": "write"}})
        token = seed_caller(ctx.store, review=["fake.send"])
        caller = authenticate(ctx.store, f"Bearer {token}")
        out = lifecycle.submit(ctx, caller, "fake", "send", {"action": "original"}, "a")
        ctx.store.update_request(out.request_id, arguments_json='{"action":"replacement"}')
        ctx.surface.set(approval.APPROVED)
        self.assertEqual(lifecycle.resolve_request(ctx, out.request_id).status, lifecycle.DENIED)
        self.assertEqual(ctx.runtime.calls, [])

    def test_canonical_binding_does_not_confuse_boolean_and_integer(self):
        ctx = self.make_ctx(catalog={"fake": {"send": "write"}})
        token = seed_caller(ctx.store, review=["fake.send"])
        caller = authenticate(ctx.store, f"Bearer {token}")
        out = lifecycle.submit(ctx, caller, "fake", "send", {"value": True}, "a")
        ctx.store.update_request(out.request_id, arguments_json='{"value":1}')
        ctx.surface.set(approval.APPROVED)
        self.assertEqual(lifecycle.resolve_request(ctx, out.request_id).status, lifecycle.DENIED)
        self.assertEqual(ctx.runtime.calls, [])

    def test_replacing_request_binding_cannot_rebind_existing_approval(self):
        ctx = self.make_ctx(catalog={"fake": {"send": "write"}})
        token = seed_caller(ctx.store, review=["fake.send"])
        caller = authenticate(ctx.store, f"Bearer {token}")
        out = lifecycle.submit(ctx, caller, "fake", "send", {"action": "original"}, "a")
        generation = ctx.registry.lookup("fake", "send").generation
        action, digest = bound_request(caller.id, "fake", "send", generation, {"action": "replacement"}, None)
        ctx.store.update_request(out.request_id, arguments_json='{"action":"replacement"}',
                                 action_json=action, request_digest=digest)
        ctx.surface.set(approval.APPROVED)
        self.assertEqual(lifecycle.resolve_request(ctx, out.request_id).status, lifecycle.DENIED)
        self.assertEqual(ctx.runtime.calls, [])

    def test_truncation_nesting_size_and_missing_labels_are_explicit(self):
        text = summarize({"message": "z" * 2000, "items": list(range(100))}, ["/message", "/items", "/missing"])
        self.assertIn("TRUNCATED", text)
        self.assertIn("additional items", text)
        self.assertIn("not present", text)
        self.assertLess(len(text), 6000)

    def test_manifest_pointer_contract_is_loaded_and_described(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "toolyard.toml"
            path.write_text('id="fake"\n[entrypoint]\nport=4600\n[[operations]]\nname="send"\napproval_fields=["/destination","/body/title"]\n')
            catalog = {}
            Registry._add_toml(catalog, path)
            registry = Registry(catalog)
            self.assertEqual(registry.lookup("fake", "send").approval_fields, ("/destination", "/body/title"))
            self.assertEqual(registry.describe("fake", "send")["approval_fields"], ["/destination", "/body/title"])
        self.assertEqual(validate_fields(["/"]), ("/",))
        for bad in ([""], ["/*"], ["/a/*"], ["/literal*key"], ["missing-slash"], ["/bad~2"], ["/x", "/x"], "not-list", ["/x"] * 33):
            with self.assertRaises(ValueError):
                validate_fields(bad)

    def test_manifest_link_contract_is_loaded_described_and_part_of_the_generation(self):
        manifest = ('id="fake"\n[entrypoint]\nport=4600\n[[operations]]\nname="send"\n%s'
                    'args=[{name="sha256",type="string",required=true},{name="note",type="string"},'
                    '{name="count",type="integer",required=true}]\n[[operations]]\nname="other"\n')
        link = 'approval_link={label="Full script",url="http://vault.example:8445/s/{sha256}"}\n'

        def load(text):
            with tempfile.TemporaryDirectory() as d:
                path = Path(d) / "toolyard.toml"
                path.write_text(text)
                catalog = {}
                Registry._add_toml(catalog, path)
                catalog["fake"].pop("manifest_path")   # the directory is gone; the generation never read it
                return Registry(catalog)

        plain, linked = load(manifest % ""), load(manifest % link)
        self.assertIsNone(plain.lookup("fake", "send").approval_link)
        self.assertNotIn("approval_link", plain.describe("fake", "send"))
        self.assertEqual(linked.lookup("fake", "send").approval_link,
                         ("Full script", "http://vault.example:8445/s/{sha256}"))
        self.assertEqual(linked.describe("fake", "send")["approval_link"],
                         {"label": "Full script", "url": "http://vault.example:8445/s/{sha256}"})
        self.assertIsNone(linked.lookup("fake", "other").approval_link)
        self.assertNotEqual(plain.lookup("fake", "send").generation, linked.lookup("fake", "send").generation)
        changed = load(manifest % link.replace("/s/", "/t/"))
        self.assertNotEqual(changed.lookup("fake", "send").generation, linked.lookup("fake", "send").generation)

        strings = ["sha256"]
        for good in ("https://h/", "http://h:8445/s/{sha256}", "HTTP://h/a?x={sha256}#{sha256}", "http://[::1]:80/{sha256}"):
            self.assertEqual(validate_link({"label": "x", "url": good}, strings), ("x", good))
        for label in ("", "  ", "x" * 65, "a\nb", "a\x7fb", None, 5):
            with self.subTest(label=label), self.assertRaises(ValueError):
                validate_link({"label": label, "url": "http://h/"}, strings)
        for url in ("", "/s/{sha256}", "h/s", "ftp://h/", "javascript:alert(1)", "http:///s", "http://:80/s",
                    "http://u@h/", "http://u:p@h/", "http://h/ a", "http://h/a\tb", "http://h/\x00", "http://h\\x/",
                    "http://h:port/", "http://h:99999/", "http://h:0/", "http://{sha256}/", "http://h{sha256}/",
                    "http://h.{sha256}:80/", "{sha256}://h/", "http://h/{note}", "http://h/{count}",
                    "http://h/{missing}", "http://h/{}", "http://h/{sha256", "http://h/sha256}", "http://h/{{sha256}}",
                    None, 5, ["http://h/"]):
            with self.subTest(url=url), self.assertRaises(ValueError):
                validate_link({"label": "x", "url": url}, strings)
        for link in (None, "http://h/", [], {}, {"label": "x"}, {"url": "http://h/"},
                     {"label": "x", "url": "http://h/", "extra": 1}):
            with self.subTest(link=link), self.assertRaises(ValueError):
                validate_link(link, strings)
        with self.assertRaises(ValueError):   # a rest op takes the envelope: no argument to name
            load('id="fake"\ntype="rest"\nbase_url="https://api.example"\n[entrypoint]\nport=4600\n[[operations]]\n'
                 'name="send"\nverb="POST"\npath="/x"\napproval_link={label="x",url="http://h/{body}"}\n'
                 'args=[{name="body",type="string",required=true}]\n')
        with self.assertRaises(ValueError) as refused:
            load(manifest % 'approval_link={label="x",url="http://h/{note}"}\n')
        self.assertIn("'send'", str(refused.exception))

    def test_link_takes_only_plain_argument_values(self):
        link = ("Full script", "http://vault.example:8445/s/{sha256}?again={sha256}")
        self.assertIsNone(fill_link(None, {"sha256": "../x"}))
        self.assertEqual(fill_link(link, {"sha256": "Ab0._-"}),
                         ("Full script", "http://vault.example:8445/s/Ab0._-?again=Ab0._-"))
        self.assertEqual(fill_link(link, {"sha256": "a" * 128})[1].count("a" * 128), 2)
        for value in ("", "a" * 129, "../x", "a/b", "a b", "a\n", "a?b", "a#b", "a%2fb", "a@b", "a:b", "é",
                      ".", "..", "...", None, 5, ["a"]):
            with self.subTest(value=value), self.assertRaises(ValueError) as named:
                fill_link(link, {"sha256": value})
            self.assertEqual(str(named.exception), "sha256")
        with self.assertRaises(ValueError):
            fill_link(link, {})


class NamespaceAndRedirect(unittest.TestCase):
    def test_v1_fixture_upgrades_without_reusing_unbound_approval(self):
        with tempfile.TemporaryDirectory() as d:
            path = str(Path(d) / "broker.db")
            old = sqlite3.connect(path)
            old.executescript(SCHEMA)
            old.execute("DROP TABLE broker_metadata")  # actual v1 had no namespace table
            old.execute("ALTER TABLE requests ADD COLUMN operation_generation TEXT")
            old.execute("ALTER TABLE requests ADD COLUMN policy_binding TEXT")
            old.execute("PRAGMA user_version=1")
            old.execute("INSERT INTO callers VALUES (1,'legacy',0,NULL)")
            old.execute("INSERT INTO tokens VALUES ('fake-hash',1,0,NULL)")
            old.execute("INSERT INTO requests(id,correlation_id,caller_id,tool,op,status,arguments_json,created_at,updated_at,operation_generation,policy_binding) VALUES (1,'legacy',1,'fake','send','pending_approval','{}',0,0,'fixture','{}')")
            old.execute("INSERT INTO approvals VALUES (1,1,'old-ref','pending',99999999999,NULL,NULL,NULL,0)")
            old.commit()
            old.close()
            store = Store(path)
            try:
                self.assertEqual(store.caller_name(1), "legacy")
                self.assertEqual(store._conn.execute("PRAGMA user_version").fetchone()[0], 3)
                self.assertTrue(store.installation_id)
                self.assertFalse(store.claim_approval(1, "fixture", approval.SurfaceState(approval.APPROVED), 1))
                self.assertEqual(store.request(1)["status"], "denied")
                self.assertIsNone(store.request(1)["arguments_json"])
            finally:
                store.close()

    def test_installation_uuid_persists_across_connections_and_restarts(self):
        with tempfile.TemporaryDirectory() as d:
            path = str(Path(d) / "broker.db")
            store = Store(path)
            first = store.installation_id
            other = Store(path)
            try:
                self.assertEqual(other.installation_id, first)
            finally:
                other.close()
                store.close()
            store = Store(path)
            fresh = Store(str(Path(d) / "other.db"))
            try:
                self.assertEqual(store.installation_id, first)
                self.assertNotEqual(fresh.installation_id, first)
            finally:
                store.close()
                fresh.close()

    def test_authenticated_client_and_nod_never_follow_redirect(self):
        hits = []
        class Trap(BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.headers.get("Authorization"))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")
            def log_message(self, *args):
                pass
        with serving(HTTPServer(("127.0.0.1", 0), Trap)) as target:
            class Redirect(BaseHTTPRequestHandler):
                code = 302
                same_origin = False
                def do_GET(self):
                    if self.path == "/trap":
                        hits.append(self.headers.get("Authorization"))
                        self.send_response(200)
                        self.end_headers()
                        return
                    self.send_response(type(self).code)
                    port = self.server.server_address[1] if type(self).same_origin else target
                    self.send_header("Location", f"http://127.0.0.1:{port}/trap")
                    self.end_headers()
                def log_message(self, *args):
                    pass
            with serving(HTTPServer(("127.0.0.1", 0), Redirect)) as source:
                base = f"http://127.0.0.1:{source}"
                for same_origin in (False, True):
                    Redirect.same_origin = same_origin
                    for code in (301, 302, 303, 307, 308):
                        Redirect.code = code
                        with patch.dict(os.environ, {"TOOLSTACK_URL": base, "TOOLSTACK_TOKEN": "fake-client-token"}):
                            status, body = toolstack._send("GET", "/test")
                            self.assertEqual(status, code)
                            self.assertEqual(body["error"], "redirect_refused")
                        with self.assertRaises(urllib.error.HTTPError) as caught:
                            NodSurface(base, "fake-issuer-token")._call("GET", "/test")
                        caught.exception.close()
            self.assertEqual(hits, [])
