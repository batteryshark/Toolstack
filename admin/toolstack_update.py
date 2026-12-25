"""Update Toolstack itself from the panel: move the checkout the panel runs from to one exact
commit of ``origin/main``.

The trust model is the tools' own: only the owner merges ``main``, and the panel installs exactly
the commit it showed. The panel changes only what its unprivileged service user owns (the checkout
and its virtualenv). It cannot restart the systemd services or reinstall their unit files, and is
not given that power: ``install()`` returns the commands the operator has to run instead.

A deployment with an update routine of its own can put it behind the button instead. With
``TOOLSTACK_UPDATE_REQUEST=/path/to/file`` the panel only empties that file. A root-owned systemd path unit
notices and runs the routine, which reads nothing from the file, so it can only mean "install what the owner
merged". The routine writes how it went to ``/path/to/file.result``: ``running``, ``done`` or ``failed`` on the
first line, then text for the owner.
"""

from __future__ import annotations

import os
import pwd
import re
import subprocess
import sys
import time
import tomllib
from pathlib import Path

from . import tool_sources

REPO = Path(__file__).resolve().parents[1]

# deploy/install.sh's pip line, minus the paths. It installs the dependencies AND a copy of the
# Toolstack packages into the virtualenv. A tool started from its own folder (`python3 -m
# toolstack_forwarder`, `from sps.tool_sdk import ...`) and the venv's `brokerctl` import that
# copy, not the checkout, so it goes stale when the code changes, not only when the pins do.
_PIP_INSTALL = ["install", "--no-cache-dir", "--quiet", ".[admin,vault]",
                "-r", "admin/requirements.txt", "-c", "admin/requirements-lock.txt"]
_DEPENDENCY_FILES = {"pyproject.toml", "admin/requirements.txt", "admin/requirements-lock.txt"}

RESTART = "sudo systemctl restart toolstack-sps toolstack-admin"


_asked_at = None   # when this process last asked the host; the routine's own first restart ends it


def by_host() -> Path | None:
    path = os.environ.get("TOOLSTACK_UPDATE_REQUEST")
    return Path(path) if path else None


def ask_host() -> None:
    global _asked_at
    os.close(os.open(by_host(), os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW))
    _asked_at = time.time()


def last_update() -> dict | None:
    """``{state, text, at}`` of the host's routine: asked, running, done or failed. None before the first one."""
    try:
        with open(f"{by_host()}.result", encoding="utf-8", errors="replace") as stream:
            state, _, text = stream.read(20_000).partition("\n")
            at = os.fstat(stream.fileno()).st_mtime
    except OSError:
        state, text, at = None, "", 0
    if _asked_at and at < _asked_at:
        return {"state": "asked", "text": "", "at": _asked_at}
    return state and {"state": state.strip(), "text": text.strip(), "at": at}


def _git(*args: str) -> str:
    try:
        return subprocess.run(["git", "-C", str(REPO), *args], capture_output=True, text=True,
                              timeout=120, check=True, env=tool_sources.git_env()).stdout.strip()
    except OSError:
        raise ValueError("git is not installed on the admin's machine")
    except subprocess.TimeoutExpired:
        raise ValueError(f"git {args[0]} timed out")
    except subprocess.CalledProcessError as exc:
        raise ValueError(f"git {args[0]} failed: {tool_sources._clone_error(exc)}")


def describe(rev: str) -> dict:
    """``{commit, commit_date, subject}`` of a revision in the checkout."""
    commit, date, subject = _git("log", "-1", "--format=%H%x00%cI%x00%s", rev).split("\x00")
    return {"commit": commit, "commit_date": date, "subject": subject}


def head() -> dict | None:
    """The checkout's current commit, or None when the panel isn't running from a git checkout
    (a wheel or container install), where there is nothing here to update."""
    try:
        return describe("HEAD")
    except ValueError:
        return None


# The commit this process loaded its code from. The checkout can move under a running panel
# (install() below, or an operator's git checkout); only a restart moves this.
RUNNING = head()


def check() -> dict:
    """Fetch ``origin``'s ``main``. Returns its head plus ``ahead`` (commits the checkout lacks)
    and ``local`` (commits the checkout has that main doesn't)."""
    _git("fetch", "--quiet", "origin", "+refs/heads/main:refs/remotes/origin/main")
    local, ahead = _git("rev-list", "--left-right", "--count", "HEAD...origin/main").split()
    return {**describe("origin/main"), "ahead": int(ahead), "local": int(local)}


def install(commit: str) -> dict:
    """Check out exactly ``commit`` (detached) and refresh the virtualenv if what pip installs
    changed. This is the whole install and takes only the hash, so an approval can gate this call.

    Raises ``ValueError``, having changed nothing, if ``commit`` is not what ``origin/main`` points
    at right now or the checkout has local changes. Returns ``{was, now, venv, units, steps}``:
    ``venv`` is "refreshed" / "unchanged" / "failed: why"; ``steps`` is ``[(why, command)]`` for
    the operator, in order."""
    if not re.fullmatch(r"[0-9a-f]{40}", commit or ""):
        raise ValueError("update needs the full commit hash that the check showed")
    was = describe("HEAD")
    main = check()
    if main["commit"] != commit:
        raise ValueError(f"origin/main moved since the check: it is now {tool_sources.commit_label(main)}, "
                         f"not {commit[:7]}. Nothing was changed; check again.")
    dirty = _git("status", "--porcelain", "--untracked-files=no").splitlines()
    if dirty:
        raise ValueError("the checkout has local changes, so nothing was changed: "
                         + ", ".join(line.split(maxsplit=1)[-1] for line in dirty[:5])
                         + (" ..." if len(dirty) > 5 else ""))
    _git("-c", "advice.detachedHead=false", "checkout", "--quiet", "--detach", commit)
    now = describe("HEAD")
    if now["commit"] != commit:
        raise RuntimeError(f"checkout landed on {now['commit']}, not {commit}")

    changed = _git("diff", "--name-only", was["commit"], commit).splitlines()
    units = [f for f in changed if f.startswith("deploy/") and f.endswith(".service")]
    try:
        packages = {p.split(".")[0] for p in
                    tomllib.loads((REPO / "pyproject.toml").read_text())["tool"]["setuptools"]["packages"]}
    except (OSError, KeyError, ValueError):
        packages = None   # can't tell what pip installs from this commit: refresh
    user = pwd.getpwuid(os.getuid()).pw_name
    steps = []
    venv = "unchanged"
    if changed and (packages is None
                    or any(f in _DEPENDENCY_FILES or f.split("/")[0] in packages for f in changed)):
        venv = _refresh_venv()
        if venv != "refreshed":
            steps.append(("The virtualenv refresh failed, so the new code's dependencies and the venv's "
                          "copy of Toolstack are not installed. Run it by hand first:",
                          f"sudo -u {user} sh -c \"cd {REPO} && PIP_NO_CACHE_DIR=1 {sys.executable} -m pip "
                          + " ".join(_PIP_INSTALL).replace(".[admin,vault]", "'.[admin,vault]'") + '"'))
    if units:
        # redeploy-toolstack never touches /etc/systemd/system; only install.sh renders the units.
        steps.append((f"The systemd unit templates changed ({', '.join(units)}). The installed units are "
                      "copies that deploy/install.sh renders, so run it again as root. It keeps the admin "
                      "password and any drop-ins, and overwrites hand edits to the two installed units:",
                      "sudo " + ("" if user == "toolstack" else f"TOOLSTACK_USER={user} ")
                      + f"{REPO}/deploy/install.sh"))
    if RUNNING is None or now["commit"] != RUNNING["commit"]:
        steps.append(("The panel, the broker and SPS are still running the old code. Restart them. "
                      "Running tools stop with the panel and it starts them again when it is back:",
                      RESTART))
    return {"was": was, "now": now, "venv": venv, "units": units, "steps": steps}


def _refresh_venv() -> str:
    try:
        subprocess.run([sys.executable, "-m", "pip", *_PIP_INSTALL], cwd=REPO, capture_output=True,
                       text=True, timeout=900, check=True, env={**os.environ, "PIP_NO_CACHE_DIR": "1"})
    except subprocess.TimeoutExpired:
        return "failed: pip timed out"
    except (OSError, subprocess.CalledProcessError) as exc:
        lines = [ln for ln in (getattr(exc, "stderr", "") or str(exc)).splitlines() if ln.strip()]
        return "failed: " + (lines[-1].strip()[:300] if lines else "pip exited non-zero")
    return "refreshed"
