"""Page shell and the escaping/CSRF primitives every view builds on."""

from __future__ import annotations

import html
from typing import Any

from .assets import _CSS, _JS
from .settings_assets import CSS as SETTINGS_CSS, JS as SETTINGS_JS
from .unlock import BAR, CSS as UNLOCK_CSS, JS as UNLOCK_JS


def esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _csrf_field(csrf: str) -> str:
    return f'<input type="hidden" name="_csrf" value="{esc(csrf)}">'


_NAV_LINKS = (("/", "Dashboard", "dashboard"),
              ("/tools", "Tools", "tools"),
              ("/config", "Config", "config"),
              ("/toolstack", "Update Toolstack", "toolstack"))


def page(title: str, body: str, *, user: str | None, csrf: str = "", nav: str = "") -> str:
    if user:
        nav_links = []
        for href, label, key in _NAV_LINKS:
            active = ' class="active"' if nav == key else ""
            nav_links.append(f"<a href='{href}'{active}>{esc(label)}</a>")
        links = "".join(nav_links)
        header = (
            f"<div class='brand'><h1>Toolstack Admin</h1><nav class='appnav'>{links}</nav></div>"
            f"<form method='post' action='/logout'>{_csrf_field(csrf)}"
            f"<span class='muted'>{esc(user)}</span> <button>Sign out</button></form>"
        )
    else:
        header = "<h1>Toolstack Admin</h1>"
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        f"<title>{esc(title)} · Toolstack Admin</title>"
        f"<style>{_CSS}{SETTINGS_CSS}{UNLOCK_CSS}</style><script>{UNLOCK_JS}\n{_JS}\n{SETTINGS_JS}</script></head>"
        f"<body><header>{header}</header>{BAR if user else ''}"
        f"<main>{body}</main></body></html>"
    )
