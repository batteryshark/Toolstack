"""Tool registry (the Registry-read seam).

Builds the tool catalog from ``toolyard.toml`` files under a tools root. It reads
ONLY the non-secret fields (id, type, operations + their descriptions/args/risk,
entrypoint port) and never looks at a file's ``[[secrets]]`` block, so the broker
stays physically secret-unaware.

`lookup` resolves an op for execution; `describe` / `list_ops` feed agent-facing
tool discovery.
"""

from __future__ import annotations

import re
import hashlib
import json
import tomllib
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit
from .approval_summary import validate_fields, validate_link

# Tool transports the broker knows how to route. "api" -> POST /v1/actions/<op>; "mcp" ->
# streamable-HTTP MCP client; "rest" -> generic REST forwarder. An unknown type is rejected
# at load. Mirrors toolyard/config.py and admin/tool_authoring.py (independent packages).
TOOL_TYPES = ("api", "mcp", "rest")
REST_ENVELOPE = ("variables", "headers", "body")

# A tool id is the routing key and a directory name; it must match this charset, and crucially
# must NOT contain a dot. A policy spec is split on the FIRST dot into (tool, op) (see
# broker/operations.build_policy), so a dotted id like "my.tool" mis-parses and silently
# misroutes its policy. Mirrors admin/tool_authoring._ID_RE (independent packages, duplicated).
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")   # no dots (tool.op routing) or slashes


@dataclass(frozen=True)
class ToolOp:
    tool: str
    op: str
    risk: str
    port: int
    type: str
    verb: str | None = None
    path_template: str | None = None
    base_url_host: str | None = None
    body_kind: str | None = None
    generation: str = ""
    approval_fields: tuple[str, ...] = ()
    arguments: tuple[str, ...] = ()   # the only top-level argument names a caller may send
    declared: tuple[tuple[str, str | None, bool], ...] = ()   # (name, type, required) per manifest arg
    approval_link: tuple[str, str] | None = None   # (label, url with {argument} placeholders) for the card


class Registry:
    def __init__(self, catalog: dict | None = None) -> None:
        # catalog: {tool: {"port": int, "type": str,
        #                  "ops": {op: {"risk", "description", "args"}}}}
        self._catalog = catalog or {}

    @staticmethod
    def _add_toml(catalog: dict, toml_path: Path) -> None:
        raw = toml_path.read_bytes()
        data = tomllib.loads(raw.decode("utf-8"))
        tool_id = data.get("id")
        # Fail closed at load (naming the file + id) on a missing/invalid id, like the port
        # check below. The admin panel enforces this charset; a hand-written toolyard.toml is
        # the unchecked path, where a dotted id would become a catalog key and break tool.op
        # policy routing only later.
        if not (isinstance(tool_id, str) and _ID_RE.fullmatch(tool_id)):
            raise ValueError(
                f"{toml_path}: invalid tool id {tool_id!r} (letters, digits, _ or - only; "
                f"no dots: a dot breaks tool.op policy routing)"
            )
        entry = data.get("entrypoint", {})
        tool_type = data.get("type", "api")
        # Reject an unknown/typo'd type at load; never register it silently (it would
        # otherwise resolve to a ToolOp and only mis-dispatch at call time).
        if tool_type not in TOOL_TYPES:
            raise ValueError(
                f"{toml_path}: tool {data.get('id')!r} has unknown type {tool_type!r} "
                f"(known: {', '.join(TOOL_TYPES)})"
            )
        port = entry.get("port")
        # Every tool type is invoked at 127.0.0.1:<port> (an api tool at /v1/actions/<op>, an
        # mcp tool over streamable-HTTP MCP at /mcp). A missing/invalid port used to register
        # silently as None and only surface as a 502 at call time; fail closed at load
        # instead, naming the offending file and tool. (bool is an int subclass in Python, so
        # exclude it: `port = true` is not a port.)
        if not (isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535):
            raise ValueError(
                f"{toml_path}: tool {data.get('id')!r} needs an [entrypoint] port "
                f"(integer 1-65535) for a {tool_type!r} tool; got {port!r}"
            )
        rest_host = _rest_base_url_host(toml_path, data) if tool_type == "rest" else None
        ops = {}
        for o in data.get("operations", []):
            name = o.get("name")
            if not isinstance(name, str) or not _ID_RE.fullmatch(name):
                raise ValueError(f"{toml_path}: invalid operation name")
            if name in ops:
                raise ValueError(f"{toml_path}: duplicate operation {name!r}")
            args = o.get("args", [])
            if not isinstance(args, list) or not all(isinstance(a, dict) and isinstance(a.get("name"), str) for a in args):
                raise ValueError(f"{toml_path}: operation {name!r} args must be tables with a name")
            rest_fields = {}
            if tool_type == "rest":
                verb = o.get("verb")
                path_template = o.get("path")
                if not isinstance(verb, str) or verb.upper() not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
                    raise ValueError(f"{toml_path}: rest operation {o.get('name')!r} needs a valid verb")
                if not isinstance(path_template, str) or not path_template.startswith("/") or path_template.startswith("//"):
                    raise ValueError(f"{toml_path}: rest operation {o.get('name')!r} needs an absolute path template")
                body_kind = o.get("body_kind")
                if body_kind is None:
                    body_kind = "none" if verb.upper() in {"GET", "DELETE"} else "text"
                if body_kind not in {"none", "text", "binary"}:
                    raise ValueError(f"{toml_path}: rest operation {o.get('name')!r} has invalid body_kind")
                rest_fields = {
                    "verb": verb.upper(),
                    "path_template": path_template,
                    "base_url_host": rest_host,
                    "body_kind": body_kind,
                }
            ops[o["name"]] = {
                "risk": o.get("risk", "unknown"),
                "description": o.get("description", ""),
                "args": args,
                "approval_fields": list(validate_fields(o.get("approval_fields", []))),
                **rest_fields,
            }
            # Present only when declared, so an operation without a link keeps its generation.
            if "approval_link" in o:
                # A forwarded rest op takes the envelope, not its descriptive args: no placeholders there.
                strings = () if tool_type == "rest" else [
                    a["name"] for a in args if a.get("type") == "string" and a.get("required") is True]
                try:
                    label, url = validate_link(o["approval_link"], strings)
                except ValueError as error:
                    raise ValueError(f"{toml_path}: operation {name!r}: {error}") from None
                ops[name]["approval_link"] = {"label": label, "url": url}
        # Auto-inject refresh + refresh_one for tools that have [[secrets]] declared.
        # The broker dispatches these to the tool (api/mcp) or forwarder (rest) which calls
        # its own SPS-backed SecretClient to re-pull from the backend. Tool-side handlers
        # (in echo_api/echo_mcp/app.py and toolstack_forwarder/server.py) are required for
        # dispatch; without them the broker will surface the tool's 404. A secret refresh is
        # read-only for security purposes (risk="read"): the tool never returns the value over
        # the wire, just the refreshed name list / length.
        if isinstance(data.get("secrets"), list) and any(
            isinstance(s, dict) and s.get("name") for s in data["secrets"]
        ):
            if {"refresh", "refresh_one"} & ops.keys():
                raise ValueError(f"{toml_path}: reserved refresh operation collision")
            ops["refresh"] = {
                "risk": "read",
                "description": "Re-pull every declared secret from the backend into the tool's in-memory cache.",
                "args": [],
            }
            ops["refresh_one"] = {
                "risk": "read",
                "description": "Re-pull a single secret by name (arg: name).",
                "args": [{"name": "name", "type": "string", "required": True,
                          "description": "Secret name to refresh."}],
            }
        # NOTE: data["secrets"] is still not read directly beyond the auto-injection above;
        # the runner reads it for SPS registration and the tool reads it for handler wiring.
        catalog[tool_id] = {"port": port, "type": tool_type, "ops": ops,
                            "manifest_path": str(toml_path.resolve()),
                            "manifest_digest": hashlib.sha256(raw).hexdigest()}

    @classmethod
    def from_tools_root(cls, root: str | Path) -> "Registry":
        catalog: dict[str, dict] = {}
        for toml_path in sorted(Path(root).glob("*/toolyard.toml")):
            cls._add_toml(catalog, toml_path)
        return cls(catalog)

    @classmethod
    def from_sources(cls, root: str | Path | None = None, tool_dirs=()) -> "Registry":
        """Build the catalog from a tools root (globs ``<root>/*/toolyard.toml``)
        and/or an explicit list of tool directories (each holding a
        ``toolyard.toml``). A tool directory wins over a root tool of the same id.
        Either source may be empty."""
        catalog: dict[str, dict] = {}
        if root:
            for toml_path in sorted(Path(root).glob("*/toolyard.toml")):
                cls._add_toml(catalog, toml_path)
        for d in tool_dirs:
            toml_path = Path(d) / "toolyard.toml"
            if toml_path.exists():
                cls._add_toml(catalog, toml_path)
        return cls(catalog)

    def lookup(self, tool: str, op: str) -> ToolOp | None:
        entry = self._catalog.get(tool)
        if entry is None or op not in entry["ops"]:
            return None
        # An edited/deleted manifest invalidates the loaded immutable catalog.
        # Reload is explicit; do not execute the old definition against new config.
        if "manifest_path" in entry:
            try:
                current = hashlib.sha256(Path(entry["manifest_path"]).read_bytes()).hexdigest()
            except OSError:
                return None
            if current != entry["manifest_digest"]:
                return None
        meta = entry["ops"][op]
        return ToolOp(
            tool, op, meta["risk"], entry["port"], entry["type"],
            meta.get("verb"), meta.get("path_template"), meta.get("base_url_host"), meta.get("body_kind"),
            hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest(),
            tuple(meta.get("approval_fields", ())),
            # A forwarded rest op takes the forwarder envelope whatever its descriptive args say.
            REST_ENVELOPE if meta.get("verb") else tuple(a["name"] for a in meta["args"]),
            () if meta.get("verb") else tuple((a["name"], a.get("type"), a.get("required") is True)
                                              for a in meta["args"]),
            (meta["approval_link"]["label"], meta["approval_link"]["url"]) if "approval_link" in meta else None,
        )

    def observation_fingerprint(self, root=None, tool_dirs=()) -> str:
        """Private loaded-catalog identity; never hash secret blocks or expose on health."""
        payload = {
            "root": str(Path(root).resolve()) if root else None,
            "tool_dirs": [str(Path(p).resolve()) for p in tool_dirs],
            "catalog": {name: {k: value for k, value in entry.items()
                                if k != "manifest_digest"}
                        for name, entry in self._catalog.items()},
        }
        return hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode()).hexdigest()

    def tool_ids(self) -> list[str]:
        """Membership of this loaded projection, including tools with no operations."""
        return sorted(self._catalog)

    def describe(self, tool: str, op: str) -> dict | None:
        entry = self._catalog.get(tool)
        if entry is None or op not in entry["ops"]:
            return None
        meta = entry["ops"][op]
        return {"tool": tool, "op": op, "risk": meta["risk"],
                "description": meta["description"], "args": meta["args"],
                "approval_fields": list(meta.get("approval_fields", ())),
                **({"approval_link": dict(meta["approval_link"])} if "approval_link" in meta else {})}

    def list_ops(self) -> list[dict]:
        ops = []
        for tool, entry in self._catalog.items():
            for op, meta in entry["ops"].items():
                ops.append({"tool": tool, "op": op, "type": entry["type"], "risk": meta["risk"],
                            "description": meta["description"]})
        return ops


def _rest_base_url_host(toml_path: Path, data: dict) -> str:
    base_url = data.get("base_url")
    if not isinstance(base_url, str) or not base_url:
        raise ValueError(f"{toml_path}: rest tool needs top-level base_url")
    split = urlsplit(base_url)
    if split.scheme not in {"http", "https"} or not split.hostname:
        raise ValueError(f"{toml_path}: rest base_url must be an absolute http(s) URL with a host")
    if split.username is not None or split.password is not None:
        raise ValueError(f"{toml_path}: rest base_url must not embed credentials")
    host = split.hostname
    if not re.match(r"^[A-Za-z0-9.-]+\Z", host):
        raise ValueError(f"{toml_path}: rest base_url host has invalid characters")
    if split.port is not None:
        return f"{host}:{split.port}"
    return host
