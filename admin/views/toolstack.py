"""Update Toolstack: the commit the panel runs, origin/main's head, and the update to exactly that."""

from __future__ import annotations

import time

from ..tool_sources import commit_label
from ..toolstack_update import RESTART
from .components import _alerts
from .layout import _csrf_field, esc, page


def _commit(c: dict) -> str:
    return f"<code>{esc(commit_label(c))}</code> {esc(c['subject'])}"


def host_update_view(*, user, csrf, running, update, error=None) -> str:
    """The page where the host has its own update routine: ``update`` is ``toolstack_update.last_update()``."""
    last = ""
    if update:
        words = {"asked": "Asked for. It hasn't started yet.", "running": "Updating now. This page may be gone for a moment.",
                 "done": "The last update worked.", "failed": "The last update failed."}
        at = time.strftime("%Y-%m-%d %H:%M", time.localtime(update["at"]))
        kind = {"done": "banner", "failed": "error"}.get(update["state"], "banner waiting")
        busy = " data-refresh" if update["state"] in ("asked", "running") else ""
        last = (f"<div class='{kind}' role='status'{busy}><strong>{esc(words.get(update['state'], update['state']))}</strong> "
                f"<span class='muted'>{at}</span>" + (f"<pre>{esc(update['text'])}</pre>" if update["text"] else "") + "</div>")
    body = (_alerts(None, error) + "<section><h2>Update Toolstack</h2>"
            + (f"<p>Running: {_commit(running)}</p>" if running else "") + last
            + f"<form method='post' action='/toolstack/update' class='inline-form'>{_csrf_field(csrf)}"
            "<button type='submit' class='primary'>Update</button></form>"
            "<p class='muted'>Update installs what is merged on main and restarts everything. If something doesn't come "
            "back up, it returns to the version before.</p></section>")
    return page("Update Toolstack", body, user=user, csrf=csrf, nav="toolstack")


def toolstack_view(*, user, csrf, running, checkout, main=None, result=None, error=None) -> str:
    """``running`` is the commit this process loaded, ``checkout`` where the checkout is now;
    ``main`` is a fresh ``toolstack_update.check()`` and ``result`` a finished ``install()``."""
    if not checkout:
        body = (_alerts(None, error) + "<section><h2>Update Toolstack</h2>"
                "<p>This panel is not running from a git checkout, so there is no commit to show "
                "and nothing to update from here.</p></section>")
        return page("Update Toolstack", body, user=user, csrf=csrf, nav="toolstack")

    state = f"<p>Running: {_commit(running or checkout)}</p>"
    if running and running["commit"] != checkout["commit"]:
        state += (f"<div class='error'>The checkout is at {_commit(checkout)}, but the panel, the broker and "
                  f"SPS are still running the commit above. Restart them: <code>{esc(RESTART)}</code></div>")

    done = ""
    if result:
        moved = result["was"]["commit"] != result["now"]["commit"]
        done = ("<section><h2>Update result</h2><p>Checkout: "
                + (f"was <code>{esc(commit_label(result['was']))}</code>, now {_commit(result['now'])}"
                   if moved else f"already at {_commit(result['now'])}")
                + f". Virtualenv: {esc(result['venv'])}.</p>"
                + ("<p>What you have to run now, in this order:</p><ol>" + "".join(
                    f"<li>{esc(why)}<pre>{esc(command)}</pre></li>" for why, command in result["steps"]) + "</ol>"
                   if result["steps"] else "<p>Nothing to restart.</p>")
                + "</section>")

    found = ""
    if main:
        found = f"<p>origin/main: {_commit(main)}"
        if main["commit"] == checkout["commit"]:
            found += " · the checkout is up to date.</p>"
        else:
            found += (f" · {main['ahead']} commit{'' if main['ahead'] == 1 else 's'} ahead of the checkout"
                      + (f"; the checkout has {main['local']} that main does not" if main["local"] else "")
                      + ".</p>"
                      "<form method='post' action='/toolstack/update' class='inline-form' "
                      f"onsubmit=\"return confirm('Check out {esc(main['commit'][:7])} here and refresh the "
                      "virtualenv if needed? Nothing is restarted.')\">"
                      f"{_csrf_field(csrf)}<input type='hidden' name='commit' value='{esc(main['commit'])}'>"
                      f"<button type='submit' class='primary'>Update to {esc(main['commit'][:7])}</button></form>")

    body = (
        _alerts(None, error) + done
        + "<section><h2>Update Toolstack</h2>" + state + found
        + "<form method='post' action='/toolstack/check' class='inline-form'>"
        f"{_csrf_field(csrf)}<button type='submit'>Check origin/main</button></form>"
        "<p class='muted'>Update checks out exactly the commit shown here, and only if origin/main still "
        "points at it and the checkout has no local changes. It restarts nothing: the panel cannot "
        "restart the services, so it tells you the command.</p></section>"
    )
    return page("Update Toolstack", body, user=user, csrf=csrf, nav="toolstack")
