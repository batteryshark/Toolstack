"""Update Toolstack: the commit the panel runs, and the host's update routine or the command to run there."""

from __future__ import annotations

import time

from ..tool_sources import commit_label
from .components import _alerts
from .layout import _csrf_field, esc, page


def _last_update(update: dict | None) -> str:
    if not update:
        return ""
    words = {"asked": "Asked for. It hasn't started yet.", "running": "Updating now. This page may be gone for a moment.",
             "done": "The last update worked.", "failed": "The last update failed."}
    at = time.strftime("%Y-%m-%d %H:%M", time.localtime(update["at"]))
    kind = {"done": "banner", "failed": "error"}.get(update["state"], "banner waiting")
    busy = " data-refresh" if update["state"] in ("asked", "running") else ""
    return (f"<div class='{kind}' role='status'{busy}><strong>{esc(words.get(update['state'], update['state']))}</strong> "
            f"<span class='muted'>{at}</span>" + (f"<pre>{esc(update['text'])}</pre>" if update["text"] else "") + "</div>")


def toolstack_view(*, user, csrf, running, by_host, update=None, command=None, error=None) -> str:
    """``by_host``: the host has an update routine, and ``update`` is its ``last_update()``. Otherwise ``command``
    is what to run there."""
    if by_host:
        how = (_last_update(update)
               + f"<form method='post' action='/toolstack/update' class='inline-form'>{_csrf_field(csrf)}"
               "<button type='submit' class='primary'>Update</button></form>"
               "<p class='muted'>Update starts this host's own update routine. How it ended shows here.</p>")
    elif running:
        how = (f"<p>To update, run this on the host:</p><pre>{esc(command)}</pre>"
               "<p class='muted'>It installs the current main and restarts Toolstack. If a file in "
               "<code>deploy/*.service</code> changed, run <code>sudo deploy/install.sh</code> before the restart.</p>")
    else:
        how = "<p>This panel is not running from a git checkout. Update it the way it was installed.</p>"
    commit = f"<p>Running: <code>{esc(commit_label(running))}</code> {esc(running['subject'])}</p>" if running else ""
    body = _alerts(None, error) + f"<section><h2>Update Toolstack</h2>{commit}{how}</section>"
    return page("Update Toolstack", body, user=user, csrf=csrf, nav="toolstack")
