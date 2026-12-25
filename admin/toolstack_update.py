"""Which commit the panel runs, and how it gets updated: by a routine of the host's own, or by hand.

The page never changes code itself. With ``TOOLSTACK_UPDATE_REQUEST=/path/to/file`` its Update button only empties
that file. A root-owned systemd path unit notices and runs the routine, which reads nothing from the file, so it can
only mean "install what the owner merged". The routine writes how it went to ``/path/to/file.result``: ``running``,
``done`` or ``failed`` on the first line, then text for the owner. Without that setting the page shows the command to
run on the host.

``install()`` is for such a routine: it moves the checkout to one exact commit of ``origin/main``.
"""

from __future__ import annotations

import os
import pwd
import re
import shlex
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


# The commit this process loaded its code from. The checkout can move under a running panel; only a restart moves this.
RUNNING = head()


def host_command() -> str:
    """What to run on the host to update by hand: main's code, its dependencies, then a restart."""
    steps = [f"cd {shlex.quote(str(REPO))}", "git fetch origin main", "git checkout --detach FETCH_HEAD",
             "PIP_NO_CACHE_DIR=1 " + shlex.join([sys.executable, "-m", "pip", *_PIP_INSTALL])]
    user = pwd.getpwuid(os.getuid()).pw_name
    return (f"sudo -u {user} sh -c \"" + " &&\n  ".join(steps)
            + "\" &&\nsudo systemctl restart toolstack-sps toolstack-admin")


def install(commit: str) -> dict:
    """Check out exactly ``commit`` (detached) and refresh the virtualenv if what pip installs changed.

    Raises ``ValueError``, having changed nothing, if ``commit`` is not what ``origin/main`` points
    at right now or the checkout has local changes. Returns ``{venv}``: "refreshed", "unchanged" or
    "failed: why". Unit files and restarts are the caller's."""
    if not re.fullmatch(r"[0-9a-f]{40}", commit or ""):
        raise ValueError("update needs the full commit hash")
    was = describe("HEAD")
    _git("fetch", "--quiet", "origin", "+refs/heads/main:refs/remotes/origin/main")
    main = describe("origin/main")
    if main["commit"] != commit:
        raise ValueError(f"origin/main moved: it is now {tool_sources.commit_label(main)}, "
                         f"not {commit[:7]}. Nothing was changed.")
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
    try:
        packages = {p.split(".")[0] for p in
                    tomllib.loads((REPO / "pyproject.toml").read_text())["tool"]["setuptools"]["packages"]}
    except (OSError, KeyError, ValueError):
        packages = None   # can't tell what pip installs from this commit: refresh
    stale = packages is None or any(f in _DEPENDENCY_FILES or f.split("/")[0] in packages for f in changed)
    return {"venv": _refresh_venv() if changed and stale else "unchanged"}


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
