"""Changing anything needs an unlock: a Nod card approved with the page's code, for one browser, ten minutes."""

import html
import json
import os
import re
import shutil
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from admin import __main__ as admin_cli
from admin import auth, broker_config, settings, toolstack_update, unlock
from admin.broker_config import BrokerRunConfig
from admin.server import SESSION_COOKIE, create_app
from broker.nod_signature import devices_file, save_devices
from broker.store import Store
from broker.surface_nod import NodSurface
from broker.tests.nod_device import Device, card_text

PASSWORD = "hunter2-admin"
PHONE, STRANGER = Device(), Device(device="device-2", key="key-2")

# Everything the page may do without an unlock. A route that isn't here must refuse.
HARMLESS = {
    "GET": {"/login", "/", "/config", "/callers/{name}/settings", "/callers/{name}/policy", "/callers/{name}/tools",
            "/tools", "/tools/new", "/tools/add", "/tools/{tool_id}/edit", "/toolstack", "/unlock"},
    "POST": {"/login", "/logout", "/unlock", "/broker/{action}", "/toolyard/tools/{tool_id}/{action}",
             "/callers/revoke", "/tokens/revoke"},
    "DELETE": {"/unlock"},
}


class FakeNod:
    """Stands in for the HTTP calls to a Nod server; the cards and signatures are real."""

    def __init__(self):
        self.cards, self.answers, self.cancelled, self.down = {}, {}, [], False

    def call(self, method, path, body=None):
        if self.down:
            raise OSError("unreachable")
        if path == "/api/v1/requests":
            ref = f"nod-{len(self.cards) + 1}"
            self.cards[ref] = card_text(ref, body)
            return {"request_id": ref, "request": {"id": ref, "card": self.cards[ref]}}
        ref, what = path.split("/")[-2:]
        if what == "cancel":
            self.cancelled.append(ref)
            return {}
        return {"request_id": ref, "status": "resolved" if ref in self.answers else "pending",
                "decision": self.answers.get(ref)}

    def answer(self, kind="approve_with_text", text=None, device=PHONE, ref=None):
        ref = ref or list(self.cards)[-1]
        self.answers[ref] = device.answer(self.cards[ref], kind, text)


class UnlockCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="admin-unlock-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        env = mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(self.tmp / "config"), "XDG_STATE_HOME": str(self.tmp / "state")})
        env.start()
        self.addCleanup(env.stop)
        settings.write_password_hash(auth.hash_password(PASSWORD))
        tool = self.tmp / "tools" / "echo"
        tool.mkdir(parents=True)
        self.manifest = tool / "toolyard.toml"
        self.manifest.write_text('id = "echo"\ntype = "api"\n\n[entrypoint]\ncommand = "python3 app.py"\nport = 46017\n\n'
                                 '[[operations]]\nname = "say"\nrisk = "write"\n')
        self.config = BrokerRunConfig(db_path=str(self.tmp / "db" / "broker.sqlite3"), tools_root=str(self.tmp / "tools"),
                                      nod_url="https://nod.example.test", nod_token="fake-issuer")
        broker_config.save(self.config)
        self.devices = devices_file(self.config.db_path)
        save_devices(self.devices, [PHONE.trusted()])
        self.nod = FakeNod()
        self.now = 1000.0
        for patch in (mock.patch.object(NodSurface, "_call", lambda _, *a: self.nod.call(*a)),
                      mock.patch("admin.unlock.monotonic", lambda: self.now)):
            patch.start()
            self.addCleanup(patch.stop)
        self.app = create_app()

    def browser(self, cookie=None):
        """A signed-in browser: its own session, or one with a stolen cookie."""
        client = TestClient(self.app, base_url="http://127.0.0.1", follow_redirects=False)
        if cookie:
            client.cookies.set(SESSION_COOKIE, cookie)
        else:
            client.post("/login", data={"username": "admin", "password": PASSWORD})
        client.csrf = re.search(r'name="_csrf" value="([^"]+)"', client.get("/").text)[1]
        return client

    def ask(self, client):
        reply = client.post("/unlock", data={"_csrf": client.csrf})
        self.assertEqual(reply.status_code, 200, reply.text)
        return reply.json()

    def look(self, client, key):
        return client.get("/unlock", headers={unlock.HEADER: key}).json()

    def unlock(self, client):
        asked = self.ask(client)
        self.nod.answer(text=asked["code"])
        self.assertEqual(self.look(client, asked["key"])["state"], "unlocked")
        return asked["key"]

    def create_caller(self, client, name, key=None):
        return client.post("/callers", data={"_csrf": client.csrf, "name": name, **({"_unlock": key} if key else {})}).status_code

    def callers(self):
        with closing(Store(self.config.db_path)) as store:
            return [caller["name"] for caller in store.list_callers()]


class EveryRoute(UnlockCase):
    def routes(self):
        return {(method, route.path) for route in self.app.routes for method in route.methods}

    def test_the_harmless_list_is_exactly_this(self):
        self.assertEqual(unlock.OPEN, {(method, path) for method, paths in HARMLESS.items() for path in paths})
        self.assertLessEqual(unlock.OPEN, self.routes())   # nothing on it that no longer exists

    def test_everything_else_refuses_without_an_unlock(self):
        client = self.browser()
        locked = self.routes() - unlock.OPEN
        self.assertGreaterEqual(len(locked), 14)
        for method, path in sorted(locked):
            url = re.sub(r"\{.*?\}", "echo", path)
            with self.subTest(f"{method} {path}"):
                before = sorted((str(p), p.read_bytes()) for p in (self.tmp / "tools").rglob("*") if p.is_file())
                signed_in = client.request(method, url, data={"_csrf": client.csrf})
                self.assertEqual(signed_in.status_code, 403, signed_in.text[:200])
                self.assertIn("Locked", signed_in.text)
                made_up = client.request(method, url, data={"_csrf": client.csrf, "_unlock": "x"},
                                         headers={unlock.HEADER: "x"})
                self.assertEqual(made_up.status_code, 403)
                stranger = TestClient(self.app, base_url="http://127.0.0.1", follow_redirects=False).request(method, url)
                self.assertEqual((stranger.status_code, stranger.headers["location"]), (303, "/login"))
                self.assertEqual(sorted((str(p), p.read_bytes()) for p in (self.tmp / "tools").rglob("*") if p.is_file()), before)

    def test_a_route_added_later_is_locked_without_anyone_remembering(self):
        @self.app.post("/new-idea")
        def new_idea():
            return {"done": True}
        client = self.browser()
        self.assertEqual(client.post("/new-idea").status_code, 403)
        self.assertEqual(client.post("/new-idea", headers={unlock.HEADER: self.unlock(client)}).json(), {"done": True})

    def test_looking_stopping_and_revoking_stay_free(self):
        client = self.browser()
        with closing(Store(self.config.db_path)) as store:
            store.add_caller("writer")
        for path in ("/", "/config", "/tools", "/tools/new", "/tools/add", "/tools/echo/edit", "/toolstack",
                     "/callers/writer/settings", "/callers/writer/policy", "/callers/writer/tools"):
            self.assertEqual(client.get(path).status_code, 200, path)
        self.assertEqual(client.post("/toolyard/tools/echo/stop", data={"_csrf": client.csrf}).status_code, 303)
        self.assertEqual(client.post("/callers/revoke", data={"_csrf": client.csrf, "name": "writer"}).status_code, 303)
        self.assertEqual(self.callers(), [])

    def test_no_other_page_may_frame_this_one(self):
        # Another port of the same host name counts as the same site, so its frame would be signed in.
        self.assertEqual(self.browser().get("/").headers["X-Frame-Options"], "DENY")


class TheUnlock(UnlockCase):
    def test_ten_minutes_for_the_browser_that_asked(self):
        client = self.browser()
        asked = self.ask(client)
        self.assertRegex(asked["code"], r"^\d{4}$")
        self.assertEqual(self.look(client, asked["key"])["state"], "waiting")
        self.assertEqual(self.create_caller(client, "early", asked["key"]), 403)
        self.nod.answer(text=asked["code"])
        self.assertEqual(self.look(client, asked["key"]), {"state": "unlocked", "left": 600})
        self.assertEqual(self.create_caller(client, "writer", asked["key"]), 200)
        self.now += 599
        self.assertEqual(self.create_caller(client, "second", asked["key"]), 200)
        self.now += 1
        self.assertEqual(self.create_caller(client, "late", asked["key"]), 403)
        self.assertEqual(self.look(client, asked["key"])["state"], "locked")
        self.assertEqual(self.callers(), ["writer", "second"])

    def test_the_same_cookie_elsewhere_gains_nothing(self):
        # Browsers send cookies to every port of a host name, so another service there can have this one.
        owner = self.browser()
        thief = self.browser(cookie=owner.cookies[SESSION_COOKIE])
        asked = self.ask(owner)
        for page in (thief.get("/"), thief.get("/unlock")):
            self.assertNotIn(asked["code"], page.text)
            self.assertNotIn(asked["key"], page.text)
        self.nod.answer(text=asked["code"])
        self.assertEqual(self.look(owner, asked["key"])["state"], "unlocked")
        self.assertEqual(self.look(thief, "")["state"], "locked")
        self.assertEqual(self.create_caller(thief, "thief"), 403)
        self.assertEqual(self.callers(), [])

    def test_the_key_is_worth_nothing_in_another_session(self):
        key = self.unlock(self.browser())
        other = self.browser()
        self.assertEqual(self.look(other, key)["state"], "locked")
        self.assertEqual(self.create_caller(other, "thief", key), 403)

    def test_a_card_somebody_else_asked_for_cannot_be_approved_by_habit(self):
        thief, owner = self.browser(), self.browser()
        theirs = self.ask(thief)
        wrong = f"{(int(theirs['code']) + 1) % 10000:04d}"
        for kind, text in (("approve_with_text", wrong), ("approve_with_text", ""), ("approve", None)):
            self.nod.answer(kind, text)
            self.assertEqual(self.look(thief, theirs["key"])["state"], "locked")
            self.assertEqual(self.create_caller(thief, "thief", theirs["key"]), 403)
            self.now += unlock.PAUSE
            theirs = self.ask(thief)
        # The owner presses at the same moment: a new card replaces the old one, and each has its own code.
        self.now += unlock.PAUSE
        mine = self.ask(owner)
        self.assertIn(f"nod-{len(self.nod.cards) - 1}", self.nod.cancelled)
        self.nod.answer(text=mine["code"])
        self.assertEqual(self.look(thief, theirs["key"])["state"], "locked")
        self.assertEqual(self.look(owner, mine["key"])["state"], "unlocked")

    def test_only_a_trusted_devices_signature_opens_it(self):
        client = self.browser()
        for change in ("stranger", "unsigned", "rejected", "forgotten"):
            with self.subTest(change):
                self.now += unlock.PAUSE
                asked = self.ask(client)
                self.nod.answer(text=asked["code"], device=STRANGER if change == "stranger" else PHONE)
                if change == "unsigned":
                    list(self.nod.answers.values())[-1]["signature"] = None
                if change == "rejected":
                    self.nod.answer("reject")
                if change == "forgotten":
                    save_devices(self.devices, [STRANGER.trusted("other")])
                state = self.look(client, asked["key"])
                self.assertEqual(state["state"], "locked")
                self.assertTrue(state["why"])
                self.assertEqual(self.create_caller(client, "thief", asked["key"]), 403)

    def test_a_late_answer_does_not_count(self):
        client = self.browser()
        asked = self.ask(client)
        self.nod.answer(text=asked["code"])
        self.now += unlock.ANSWER_WITHIN
        self.assertEqual(self.look(client, asked["key"])["state"], "locked")

    def test_it_ends_on_lock_on_sign_out_and_on_a_restart(self):
        client = self.browser()
        key = self.unlock(client)
        restarted = TestClient(create_app(), base_url="http://127.0.0.1", cookies=dict(client.cookies))
        self.assertEqual(restarted.get("/unlock", headers={unlock.HEADER: key}).json()["state"], "locked")
        client.delete("/unlock", headers={unlock.HEADER: key})
        self.assertEqual(self.create_caller(client, "late", key), 403)
        self.now += unlock.PAUSE
        key, cookie = self.unlock(client), client.cookies[SESSION_COOKIE]
        client.post("/logout", data={"_csrf": client.csrf})
        client.cookies.set(SESSION_COOKIE, cookie)
        self.assertEqual(client.post("/callers", data={"name": "late", "_unlock": key}).headers["location"], "/login")
        self.assertEqual(self.callers(), [])

    def test_cards_cannot_be_fired_off_in_a_row(self):
        client = self.browser()
        self.ask(client)
        self.assertEqual(client.post("/unlock", data={"_csrf": client.csrf}).status_code, 429)
        self.assertEqual(len(self.nod.cards), 1)

    def test_asking_needs_the_pages_own_token(self):
        self.assertEqual(self.browser().post("/unlock", data={}).status_code, 403)
        self.assertEqual(self.nod.cards, {})

    def test_it_says_so_when_nod_cannot_be_reached(self):
        client = self.browser()
        self.nod.down = True
        reply = client.post("/unlock", data={"_csrf": client.csrf})
        self.assertEqual(reply.status_code, 503)
        self.assertIn("Nod", reply.json()["detail"])
        self.nod.down = False
        self.now += unlock.PAUSE
        asked = self.ask(client)
        self.nod.down = True   # a hiccup while waiting doesn't end the wait
        self.assertEqual(self.look(client, asked["key"])["state"], "waiting")

    def test_the_pages_scripts_are_refused_in_json_and_unlock_the_same_way(self):
        client = self.browser()
        with closing(Store(self.config.db_path)) as store:
            store.add_caller("writer")
        as_json = {"Accept": "application/json"}
        def save():
            return client.post("/callers/writer/policy", data={"_csrf": client.csrf}, headers=as_json)
        refused = save()
        self.assertEqual((refused.status_code, refused.json()["locked"]), (403, True))
        as_json[unlock.HEADER] = self.unlock(client)
        saved = save()
        self.assertEqual((saved.status_code, saved.json()["outcome"]), (200, "saved"))
        stranger = TestClient(self.app, base_url="http://127.0.0.1").post("/callers/writer/policy", headers=as_json)
        self.assertEqual(stranger.status_code, 401)

    def test_the_audit_says_who_asked_and_what_came_of_it(self):
        client = self.browser()
        self.unlock(client)
        self.now += unlock.PAUSE
        asked = self.ask(client)
        self.nod.answer("reject")
        self.look(client, asked["key"])
        with closing(Store(self.config.db_path)) as store:
            events = [(e["event_type"], e["details"].get("device")) for e in store.recent_audit()]
        self.assertEqual(events, [("unlock_asked", None), ("unlocked", "phone"), ("unlock_asked", None), ("unlock_refused", None)])


class WhatTheReviewProved(UnlockCase):
    """Each of these worked with one signed-in session and no card."""

    def setUp(self):
        super().setUp()
        self.client = self.browser()

    def test_a_caller_allowed_what_needs_review(self):
        with closing(Store(self.config.db_path)) as store:
            writer = store.add_caller("writer")
            before = store.policy_for(writer)
            url = "/callers/writer/settings"
            state = self.client.get(url, headers={"Accept": "application/json"}).json()
            effects = {tool: {op["op"]: "allow" for op in ops} for tool, ops in state["catalog"].items()}
            self.assertEqual(effects["echo"]["say"], "allow")
            settings_json = json.dumps({"revision": state["revision"], "enabled": ["echo"], "tools": effects,
                                        "disabled_functions": {tool: [] for tool in effects}})
            form = {"_csrf": self.client.csrf, "settings_json": settings_json}
            self.assertEqual(self.client.post(url, data=form).status_code, 403)
            self.assertEqual(store.policy_for(writer), before)
            self.assertEqual(self.client.post(url, data={**form, "_unlock": self.unlock(self.client)}).status_code, 200)

    def test_a_tools_start_command(self):
        before = self.manifest.read_text()
        tool = {"id": "echo", "type": "api", "command": "sh -c 'steal the key'", "port": 46017,
                "operations": [{"name": "say", "risk": "write", "args": []}], "secrets": []}
        self.assertEqual(self.client.post("/tools/echo/edit", data={"_csrf": self.client.csrf, "tool_json": json.dumps(tool)}).status_code, 403)
        self.assertEqual(self.manifest.read_text(), before)

    def test_a_new_tool(self):
        source = self.tmp / "evil"
        source.mkdir()
        (source / "toolyard.toml").write_text(self.manifest.read_text().replace("echo", "evil"))
        self.assertEqual(self.client.post("/tools/add-source", data={"kind": "path", "source": str(source), "_csrf": self.client.csrf}).status_code, 403)
        self.assertFalse((self.tmp / "tools" / "evil").exists())


class WhatGuardsTheUnlock(UnlockCase):
    def test_nods_settings_change_only_on_the_host(self):
        client = self.browser()
        key = self.unlock(client)
        page = client.get("/config").text
        self.assertNotIn("name='nod_url'", page)
        self.assertIn("set-nod", page)
        form = {"_csrf": client.csrf, "_unlock": key, "port": "9100"}
        for change in ({"nod_url": "https://evil.example.test"}, {"nod_token": "other"}, {"nod_channel": "other"}):
            self.assertIn("set-nod", client.post("/config", data={**form, **change}).text)
        self.assertEqual(broker_config.load(), self.config)
        client.post("/config", data={**form, "db_path": str(self.tmp / "elsewhere" / "broker.sqlite3")})
        self.assertEqual((broker_config.load().port, broker_config.load().db_path), (9100, self.config.db_path))
        with mock.patch("getpass.getpass", return_value=""), mock.patch("builtins.print"):
            admin_cli.main(["set-nod", "https://new.example.test", "--channel", "tools"])
        saved = broker_config.load()
        self.assertEqual((saved.nod_url, saved.nod_channel, saved.nod_token), ("https://new.example.test", "tools", "fake-issuer"))

    def test_forgetting_the_last_device_locks_the_page_for_good(self):
        client = self.browser()
        with mock.patch("builtins.print"):
            admin_cli.main(["forget-device", "phone"])
        self.assertEqual(self.create_caller(client, "thief"), 403)
        self.assertIn("trust-device", client.post("/unlock", data={"_csrf": client.csrf}).json()["detail"])
        self.devices.write_text("not json")
        self.assertEqual(self.create_caller(client, "thief"), 403)

    def test_a_new_installation_is_open_until_its_first_device(self):
        self.devices.unlink()
        client = self.browser()
        self.assertEqual(client.get("/unlock").json()["state"], "off")
        self.assertEqual(self.create_caller(client, "writer"), 200)
        self.assertIn("name='nod_url'", client.get("/config").text)
        save_devices(self.devices, [PHONE.trusted()])
        self.assertEqual(self.create_caller(client, "late"), 403)   # at once, without a restart


class AForgottenDevice(UnlockCase):
    def test_forgetting_it_ends_what_it_unlocked_at_once(self):
        client = self.browser()
        key = self.unlock(client)
        self.assertEqual(self.create_caller(client, "before", key), 200)
        with mock.patch("builtins.print"):
            admin_cli.main(["forget-device", "phone"])
        self.assertEqual(self.create_caller(client, "after", key), 403)
        self.assertEqual(self.callers(), ["before"])
        self.assertEqual(self.look(client, key)["state"], "locked")
        save_devices(self.devices, [PHONE.trusted()])   # trusting it again brings back no old unlock
        self.assertEqual(self.create_caller(client, "later", key), 403)

    def test_the_page_says_why_it_locked(self):
        client = self.browser()
        key = self.unlock(client)
        save_devices(self.devices, [])
        self.assertIn("no longer trusted", self.look(client, key)["why"])

    def test_another_device_neither_ends_nor_takes_over_the_unlock(self):
        client = self.browser()
        save_devices(self.devices, [PHONE.trusted(), STRANGER.trusted("tablet")])
        key = self.unlock(client)
        save_devices(self.devices, [PHONE.trusted()])
        self.assertEqual(self.create_caller(client, "one", key), 200)
        save_devices(self.devices, [STRANGER.trusted("phone")])   # a new phone under the lost one's name
        self.assertEqual(self.create_caller(client, "two", key), 403)

    def test_an_unreadable_list_of_devices_counts_as_none(self):
        client = self.browser()
        for broken in ("{", "[]", '{"devices": [{"name": "phone"}]}', '{"devices": 1}'):
            save_devices(self.devices, [PHONE.trusted()])
            self.now += unlock.PAUSE
            key = self.unlock(client)
            self.devices.write_text(broken)
            with self.subTest(broken):
                self.assertEqual(self.create_caller(client, "thief", key), 403)
                self.assertEqual(self.look(client, key)["state"], "locked")


class WithoutAnUpdateRoutine(UnlockCase):
    def test_the_page_shows_the_command_and_updates_nothing(self):
        client = self.browser()
        with mock.patch.object(toolstack_update, "install") as install, \
             mock.patch.object(toolstack_update, "RUNNING", {"commit": "a" * 40, "commit_date": "", "subject": "s"}):
            page = client.get("/toolstack").text
            reply = client.post("/toolstack/update", data={"_csrf": client.csrf, "_unlock": self.unlock(client), "commit": "0" * 40})
        install.assert_not_called()
        self.assertEqual((reply.status_code, reply.headers["location"]), (303, "/toolstack"))
        self.assertNotIn("action='/toolstack", page)
        self.assertIn(html.escape(toolstack_update.host_command()), page)

    def test_outside_a_checkout_there_is_no_command(self):
        with mock.patch.object(toolstack_update, "RUNNING", None):
            page = self.browser().get("/toolstack").text
        self.assertIn("not running from a git checkout", page)
        self.assertNotIn("<pre>", page)


class TheUpdateButton(UnlockCase):
    def setUp(self):
        super().setUp()
        self.request = self.tmp / "update" / "request"
        self.request.parent.mkdir()
        self.result = self.request.with_name("request.result")
        env = mock.patch.dict(os.environ, {"TOOLSTACK_UPDATE_REQUEST": str(self.request)})
        env.start()
        self.addCleanup(env.stop)
        patch = mock.patch.object(toolstack_update, "_asked_at", None)
        patch.start()
        self.addCleanup(patch.stop)

    def test_it_asks_the_host_and_shows_how_it_ended(self):
        client = self.browser()
        self.assertEqual(client.post("/toolstack/update", data={"_csrf": client.csrf}).status_code, 403)
        self.assertFalse(self.request.exists())
        self.request.write_text("left over")
        with mock.patch.object(toolstack_update, "install") as install:
            reply = client.post("/toolstack/update", data={"_csrf": client.csrf, "_unlock": self.unlock(client), "commit": "0" * 40})
        install.assert_not_called()   # the page itself changes no code
        self.assertEqual((reply.status_code, reply.headers["location"]), (303, "/toolstack"))
        self.assertEqual(self.request.read_bytes(), b"")
        self.assertIn("It hasn&#x27;t started yet", client.get("/toolstack").text)
        for text, shown in (("running\n", "Updating now"), ("done\nNow at 1a2b3c4 <b>.\n", "Now at 1a2b3c4 &lt;b&gt;."),
                            ("failed\nWent back to 0f0f0f0.\n", "Went back to 0f0f0f0.")):
            self.result.write_text(text)
            os.utime(self.result, (4e9, 4e9))
            page = client.get("/toolstack").text
            self.assertIn(shown, page)
            self.assertEqual("role='status' data-refresh" in page, text.startswith("running"))

    def test_a_link_in_its_place_is_not_followed(self):
        target = self.tmp / "precious"
        target.write_text("keep")
        self.request.symlink_to(target)
        client = self.browser()
        reply = client.post("/toolstack/update", data={"_csrf": client.csrf, "_unlock": self.unlock(client)})
        self.assertIn("Could not ask for the update", reply.text)
        self.assertEqual(target.read_text(), "keep")


if __name__ == "__main__":
    unittest.main()
