"""JSON operator API (under ``/api``) for native / automation clients.

The HTML panel and this API share the SAME operations (``broker.operations`` / ``supervisor`` /
``broker_config`` / the store): this is just a JSON face with **bearer-token** auth instead of a
session cookie + CSRF. ``POST /api/login {password}`` returns the same signed-session value the
cookie uses; clients send it back as ``Authorization: Bearer <token>`` and a dependency runs
``auth.verify_session``. No CSRF is needed (a header token is not auto-sent cross-site). Changes need
an unlock here too: ``POST /api/unlock`` (see unlock.py). Loopback only, like the rest of the admin.

Split out of ``server.create_app`` so the JSON surface stays separate from the HTML server.
Covers the full operator surface: auth, broker status/control, callers/policies/tokens, tools
(add/author/update + secret declarations), unknown-safe secret status, and the request + audit log.
"""

from __future__ import annotations

import json
import logging

from fastapi import Depends, FastAPI, HTTPException, Request

from broker import operations
from broker.registry import Registry
from toolyard import openapi_import

from . import (auth, broker_config, secret_values, settings, supervisor,
               tool_authoring, tool_sources, toolyard_ops)
from .store_access import open_store
from . import operator_audit
from .blocking import work

# broker lifecycle action -> the admin.* audit event it records (shared with the HTML handler)
_BROKER_EVENTS = {"start": "broker_started", "stop": "broker_stopped", "restart": "broker_restarted"}


log = logging.getLogger(__name__)


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "?"


def audit_login_failure(ip: str, username: str) -> None:
    """Record a denied ``admin.login_failed`` audit event: IP + attempted username, NEVER the
    submitted password. Best-effort (auditing must not change the login response); the login
    throttle bounds how many of these an attacker can drive. Shared by /login and /api/login."""
    try:
        with open_store(broker_config.load()) as store:
            # Cap the attacker-controlled username: the login surface is unauthenticated and the
            # request body is uncapped, so an unbounded username would be a disk-write amplifier.
            operations.record_admin_denied(store, "login_failed",
                                           {"ip": ip, "username": username[:256]})
    except Exception as exc:
        log.warning("could not audit login failure from %s: %s", ip, exc)


def _rows(rows) -> list[dict]:
    """sqlite3.Row list -> JSON-serializable dicts."""
    return [dict(r) for r in rows]


def _str_list(value, field: str) -> list[str]:
    """Coerce a JSON field to a list[str], or 400. None -> []."""
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise HTTPException(status_code=400, detail=f"{field} must be a list of strings")
    return value


def bearer(request: Request) -> str:
    authz = request.headers.get("authorization", "")
    return authz[7:].strip() if authz[:7].lower() == "bearer " else ""


async def _json_object(request: Request) -> dict:
    try:
        body = await request.json()
    except Exception:
        body = None
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="expected a JSON object body")
    return body


def add_api_routes(app: FastAPI, guard, unlocks) -> None:
    """Register JSON routes. Requests authenticate against the keyring snapshot
    set by the shared middleware.
    ``guard`` is the shared :class:`loginguard.LoginGuard` so /api/login and /login throttle as one.
    ``unlocks`` is the shared :class:`unlock.Unlocks`; the check itself is server.py's, in front of every route."""

    def require_user(request: Request) -> str:
        user = auth.verify_session(bearer(request), request.state.session_keys)
        if not user:
            raise HTTPException(status_code=401, detail="unauthorized")
        return user

    @app.post("/api/login")
    async def api_login(request: Request):
        ip = client_ip(request)
        wait = guard.retry_after(ip)
        if wait > 0:  # locked out: reject before checking the password
            raise HTTPException(status_code=429, detail="too many failed attempts",
                                headers={"Retry-After": str(int(wait) + 1)})
        data = await _json_object(request)
        username = data.get("username") or settings.admin_username()
        password = data.get("password", "")
        stored = settings.read_password_hash()
        if username != settings.admin_username() or not stored or not auth.verify_password(password, stored):
            guard.record_failure(ip)
            audit_login_failure(ip, username)
            # same fail-closed message for bad user OR bad password; don't reveal which
            raise HTTPException(status_code=401, detail="invalid credentials")
        guard.record_success(ip)
        if auth.needs_rehash(stored):
            settings.write_password_hash(auth.hash_password(password))
        token = auth.sign_session(username, request.state.session_keys, settings.session_ttl_seconds())
        return {"token": token, "username": username}

    @app.post("/api/logout")
    async def api_logout(request: Request, user: str = Depends(require_user)):
        unlocks.end_session(bearer(request))
        auth.revoke_session(bearer(request), request.state.session_keys)
        return {"ok": True}

    @app.get("/api/broker")
    async def api_broker_status(user: str = Depends(require_user)):
        return supervisor.status()

    @app.post("/api/broker/{action}")
    async def api_broker_action(action: str, user: str = Depends(require_user)):
        if action not in _BROKER_EVENTS:
            raise HTTPException(status_code=400, detail=f"unknown broker action: {action}")
        config = broker_config.load()
        try:
            result = await work.run(supervisor.stop) if action == "stop" else await work.run(getattr(supervisor, action), config)
        except HTTPException:
            raise
        except Exception as exc:  # a failed spawn is a 502, not a 500
            raise HTTPException(status_code=502, detail=f"broker {action} failed: {exc}")
        with open_store(config) as store:
            operations.record_admin_event(store, user, _BROKER_EVENTS[action], {})
        if isinstance(result, dict) and result.get("error"):  # started but never went healthy
            raise HTTPException(status_code=502, detail=f"broker {action}: {result['error']}")
        return supervisor.status()

    # --- callers / policy / tokens -------------------------------------------
    @app.get("/api/callers/{name}/settings")
    async def api_get_settings(name: str, user: str = Depends(require_user)):
        from .caller_settings import snapshot
        from fastapi.responses import JSONResponse
        config = broker_config.load()
        try:
            with open_store(config) as store:
                result = snapshot(store, config, name)
                result["operator"] = user
                return JSONResponse(result, headers={"Cache-Control": "no-store"})
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @app.put("/api/callers/{name}/settings")
    async def api_set_settings(name: str, request: Request, user: str = Depends(require_user)):
        from .caller_settings import apply, ChangedElsewhere
        data = await _json_object(request)
        config = broker_config.load()
        try:
            with open_store(config) as store:
                return apply(store, config, name, data, user)
        except ChangedElsewhere as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.get("/api/callers")
    async def api_callers(user: str = Depends(require_user)):
        with open_store(broker_config.load()) as store:
            return {"callers": _rows(store.list_callers(include_revoked=True)),
                    "tokens": _rows(store.list_tokens(include_revoked=False))}

    @app.post("/api/callers")
    async def api_create_caller(request: Request, user: str = Depends(require_user)):
        data = await _json_object(request)
        name = (data.get("name") or "").strip()
        if not name:
            raise HTTPException(status_code=400, detail="name is required")
        allow, review = _str_list(data.get("allow"), "allow"), _str_list(data.get("review"), "review")
        with open_store(broker_config.load()) as store:
            if store.caller_by_name(name) is not None:
                raise HTTPException(status_code=409, detail=f"caller already exists: {name}")
            token = operations.create_caller(store, name, allow, review, user)
        return {"name": name, "token": token}  # token shown once

    @app.post("/api/callers/{name}/revoke")
    async def api_revoke_caller(name: str, user: str = Depends(require_user)):
        config = broker_config.load()
        with open_store(config) as store:
            try:
                # surface=build_surface() so cancelled approval cards are also withdrawn from
                # nod, matching the HTML panel (store-marking is the disarm guarantee regardless).
                cancelled = operations.revoke_caller(store, name, user, surface=config.build_surface())
            except LookupError as exc:
                raise HTTPException(status_code=404, detail=str(exc))
        return {"name": name, "cancelled_approvals": cancelled}

    @app.post("/api/callers/{name}/rotate-token")
    async def api_rotate_token(name: str, user: str = Depends(require_user)):
        with open_store(broker_config.load()) as store:
            try:
                token = operations.rotate_token(store, name, user)
            except LookupError as exc:
                raise HTTPException(status_code=404, detail=str(exc))
        return {"name": name, "token": token}  # the caller's single active token, shown once

    @app.post("/api/tokens/revoke")
    async def api_revoke_token(request: Request, user: str = Depends(require_user)):
        data = await _json_object(request)
        prefix = (data.get("prefix") or "").strip()
        if not prefix:
            raise HTTPException(status_code=400, detail="prefix is required (an empty prefix is refused)")
        config = broker_config.load()
        with open_store(config) as store:
            revoked = operations.revoke_token(store, prefix, user, surface=config.build_surface())
        return {"prefix": prefix, "revoked": revoked}

    @app.get("/api/callers/{name}/policy")
    async def api_get_policy(name: str, user: str = Depends(require_user)):
        with open_store(broker_config.load()) as store:
            try:
                caller = operations.require_caller(store, name)
            except LookupError as exc:
                raise HTTPException(status_code=404, detail=str(exc))
            policy = store.policy_for(caller["id"])
        return {"name": name, "policy": policy, "enabled": operations.enabled_tools(policy)}

    @app.put("/api/callers/{name}/policy")
    async def api_set_policy(name: str, request: Request, user: str = Depends(require_user)):
        data = await _json_object(request)
        allow, review = _str_list(data.get("allow"), "allow"), _str_list(data.get("review"), "review")
        deny = _str_list(data.get("deny"), "deny")
        with open_store(broker_config.load()) as store:
            try:
                operations.set_policy(store, name, allow, review, user, deny=deny)
                policy = store.policy_for(operations.require_caller(store, name)["id"])
            except LookupError as exc:
                raise HTTPException(status_code=404, detail=str(exc))
        return {"name": name, "policy": policy, "enabled": operations.enabled_tools(policy)}

    @app.put("/api/callers/{name}/tools")
    async def api_set_enabled_tools(name: str, request: Request, user: str = Depends(require_user)):
        data = await _json_object(request)
        enabled = _str_list(data.get("enabled"), "enabled")
        with open_store(broker_config.load()) as store:
            try:
                operations.set_enabled_tools(store, name, enabled, user)
            except LookupError as exc:
                raise HTTPException(status_code=404, detail=str(exc))
        return {"name": name, "enabled": enabled}

    # --- observe / discover ---------------------------------------------------
    @app.get("/api/audit")
    async def api_audit(user: str = Depends(require_user), limit: int = 50):
        limit = max(1, min(limit, 500))
        with open_store(broker_config.load()) as store:
            return {"audit": store.recent_audit(limit=limit),
                    "requests": [{key: row[key] for key in (
                        "id", "correlation_id", "caller_id", "tool", "op", "status", "error",
                        "created_at", "updated_at", "idempotency_key", "pruned_at")}
                        for row in store.list_requests(limit=limit)]}

    @app.delete("/api/audit")
    async def api_clear_audit(user: str = Depends(require_user)):
        operator_audit.clear_audit(broker_config.load(), user)
        return {"ok": True}

    @app.get("/api/tools")
    async def api_tools(user: str = Depends(require_user)):
        config = broker_config.load()
        try:
            tools = toolyard_ops.list_tools(config.tools_root, config.tool_dirs)
        except Exception as exc:  # a single bad toolyard.toml -> an error field, not a 500
            return {"tools": [], "error": f"could not read tools: {exc}"}
        # attach each tool's ops (op/risk/description) so a client can build a policy editor
        ops_by_tool: dict[str, list] = {}
        try:
            for op in Registry.from_sources(config.tools_root, config.tool_dirs).list_ops():
                ops_by_tool.setdefault(op["tool"], []).append(
                    {"op": op["op"], "risk": op["risk"], "description": op["description"]})
        except Exception as exc:
            log.warning("could not read tool ops for the policy editor: %s", exc)
            # tools still listed (without ops) if the registry can't be read
        # attach each tool's secret DECLARATIONS (name/field/writable/item) for display.
        # The broker registry ignores [[secrets]], but the admin (control plane) may show them;
        # these are declarations, never values.
        try:
            defs = toolyard_ops._all_defs(config.tools_root, config.tool_dirs)
        except Exception as exc:
            log.warning("could not read tool secret declarations: %s", exc)
            defs = {}
        for tool in tools:
            tool["ops"] = ops_by_tool.get(tool["id"], [])
            td = defs.get(tool["id"])
            tool["description"] = td.description if td else ""
            tool["secrets"] = [
                {"name": s.name, "field": s.field, "writable": s.writable, "item": s.item}
                for s in (td.secrets if td else ())
            ]
            tool["source"] = tool_sources.read_source(tool["path"])  # sidecar (path/github) or null
        return {"tools": tools}

    @app.get("/api/catalog")
    async def api_catalog(user: str = Depends(require_user)):
        from .catalog_observation import observe_catalog
        return await work.run(observe_catalog, broker_config.load())

    @app.post("/api/tools")
    async def api_add_tool(request: Request, user: str = Depends(require_user)):
        """Add a tool by COPYING it into the broker's tools dir (where it's auto-discovered). The
        source is either a local folder (``source``) or a git repo (``repo`` + optional ``subdir`` /
        ``ref``). It must contain a toolyard.toml; otherwise 422 so the client can offer to author a
        manifest (a separate flow). A cloned repo is third-party code: copied in, never started here.
        Restart the broker to register the new tool."""
        data = await _json_object(request)
        repo = (data.get("repo") or "").strip()
        source = (data.get("source") or "").strip()
        manifest = data.get("manifest")
        if not repo and not source:
            raise HTTPException(status_code=400, detail="provide a source (folder path) or repo (git URL)")
        if manifest is not None and not isinstance(manifest, dict):
            raise HTTPException(status_code=400, detail="manifest must be an object")
        config = broker_config.load()
        try:
            existing = [t["id"] for t in toolyard_ops.list_tools(config.tools_root, config.tool_dirs)]
        except Exception:
            existing = []  # can't confirm uniqueness while some tool fails to load; _ingest still guards the dir
        try:
            if repo:
                tool = await work.run(tool_sources.add_from_github,
                    repo, config.tools_root, existing,
                    subdir=data.get("subdir", ""), ref=data.get("ref", ""),
                    confirm_secret_items=data.get("confirm_secret_items") is True)
            elif manifest is not None:
                # author-from-code-only: copy the folder + write the supplied manifest (no toolyard.toml needed)
                tool = await work.run(tool_sources.add_with_manifest, source, config.tools_root, existing, manifest,
                                      confirm_secret_items=data.get("confirm_secret_items") is True)
            else:
                tool = await work.run(tool_sources.add_from_path, source, config.tools_root, existing,
                                      confirm_secret_items=data.get("confirm_secret_items") is True)
            operator_audit.tool_added(config, tool, user)
        except tool_sources.NoManifest:
            raise HTTPException(status_code=422, detail="no toolyard.toml at that location; author one to add it")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return tool

    @app.post("/api/tools/parse-openapi")
    async def api_parse_openapi(request: Request, user: str = Depends(require_user)):
        data = await _json_object(request)
        if "spec" not in data:
            raise HTTPException(status_code=400, detail="spec is required")
        try:
            return openapi_import.parse_spec(_parse_openapi_value(data["spec"]))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception as exc:
            log.warning("could not parse OpenAPI spec: %s", exc)
            raise HTTPException(status_code=400, detail=f"could not parse spec: {type(exc).__name__}")

    @app.post("/api/tools/{tool_id}")
    async def api_edit_tool(tool_id: str, request: Request, user: str = Depends(require_user)):
        """Edit a tool's description and/or secret DECLARATIONS, preserving its operations and
        entrypoint. Mirrors the HTML panel's tool editor (admin.tool_authoring), but scoped to the
        two fields the native app edits. Secret *values* are never touched (they stay in the backend).
        """
        data = await _json_object(request)
        config = broker_config.load()
        try:
            tools = toolyard_ops.list_tools(config.tools_root, config.tool_dirs)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"could not read tools: {exc}")
        by_id = {t["id"]: t for t in tools}
        if tool_id not in by_id:
            raise HTTPException(status_code=404, detail=f"no such tool: {tool_id}")
        dir_path = by_id[tool_id]["path"]
        try:
            tool = tool_authoring.read(dir_path)  # full current def (ops/entrypoint/secrets/description)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"could not read tool: {exc}")
        # Only these two fields are editable here; id/command/image/port/operations come from
        # `read()` (disk) and are intentionally NOT overridable from the body: a tool can't be
        # repointed at other code via this endpoint.
        if "description" in data:
            if not isinstance(data["description"], str):
                raise HTTPException(status_code=400, detail="description must be a string")
            tool["description"] = data["description"]
        if "secrets" in data:
            if not isinstance(data["secrets"], list):
                raise HTTPException(status_code=400, detail="secrets must be a list")
            tool["secrets"] = data["secrets"]  # replace: sending `secrets` overwrites all declarations; omit to keep
        tool = tool_authoring.normalize(tool)
        errors = tool_authoring.validate(tool, confirm_secret_items=data.get("confirm_secret_items") is True)
        if errors:
            raise HTTPException(status_code=400, detail="; ".join(errors))
        try:
            tool_authoring.write(dir_path, tool, confirm_secret_items=data.get("confirm_secret_items") is True)
            toolyard_ops.record_edited_declarations(tool)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        with open_store(config) as store:
            operations.record_admin_event(store, user, "tool_edited", {"tool": tool_id, "dir": dir_path})
        return {"id": tool["id"], "description": tool["description"], "secrets": tool["secrets"]}

    @app.post("/api/tools/{tool_id}/update")
    async def api_update_tool_source(tool_id: str, user: str = Depends(require_user)):
        """Re-pull a tool from its recorded source (the local folder or git repo it was added from),
        keeping the operator's description + secret declarations. Only works for tools added through
        TSR (those with a ``.tsr-source.json``). The answer carries the installed ``commit`` and
        ``commit_change`` ("was X, now Y" / "already at Y"). Restart the broker if the entrypoint/ops changed."""
        config = broker_config.load()
        try:
            tools = toolyard_ops.list_tools(config.tools_root, config.tool_dirs)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"could not read tools: {exc}")
        by_id = {t["id"]: t for t in tools}
        if tool_id not in by_id:
            raise HTTPException(status_code=404, detail=f"no such tool: {tool_id}")
        try:
            tool = await work.run(tool_sources.update, by_id[tool_id]["path"])
        except tool_sources.NoManifest:
            raise HTTPException(status_code=422, detail="the tool's source no longer has a toolyard.toml")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        with open_store(config) as store:
            operations.record_admin_event(store, user, "tool_updated", {
                "tool": tool_id, "dir": tool["path"], "commit": tool["commit"]})
        return tool

    @app.delete("/api/tools/{tool_id}")
    async def api_remove_tool(tool_id: str, user: str = Depends(require_user)):
        """Delete a managed folder, or unregister an external source while retaining files."""
        config = broker_config.load()
        from .tool_removal import remove_tool
        try:
            result = await work.run(remove_tool, config, tool_id, user)
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return result

    def _declared_fields(config, tool_id: str) -> list[str]:
        """The secret FIELDS a tool declares (or None if there's no such tool)."""
        try:
            defs = toolyard_ops._all_defs(config.tools_root, config.tool_dirs)
        except Exception as exc:
            log.warning("could not read tool secret declarations: %s", exc)
            defs = {}
        td = defs.get(tool_id)
        return None if td is None else [s.field for s in td.secrets]

    @app.get("/api/tools/{tool_id}/secrets")
    async def api_tool_secret_status(tool_id: str, user: str = Depends(require_user)):
        """Declared fields and inspection status; values are never fetched.
        Unknown inspection is null, not evidence that fields are absent.
        Provisioning remains host-side only.
        """
        config = broker_config.load()
        declared = _declared_fields(config, tool_id)
        if declared is None:
            raise HTTPException(status_code=404, detail=f"no such tool: {tool_id}")
        try:
            provisioned = secret_values.provisioned_fields(tool_id, declared)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"could not read from SPS: {exc}")
        return {"backend": settings.sps_info()["plugin"],
                "settable": secret_values.is_settable(),
                "fields": declared,
                "provisioned": provisioned,
                "status": "UNKNOWN" if provisioned is None else "KNOWN"}

    @app.post("/api/tools/{tool_id}/secrets")
    async def api_obsolete_provisioning(tool_id: str, user: str = Depends(require_user)):
        # Explicit tombstone for old native clients. Do not parse or persist
        # their value body, and never manufacture a successful provisioning.
        raise HTTPException(status_code=410, detail="Secret provisioning is host-side only; this API has been removed")

    # Per-tool lifecycle. Declared AFTER the literal /update route so that matches
    # first; this catches start | stop | restart. Mirrors the HTML panel's /toolyard/tools/{id}/{action}.
    _TOOL_EVENTS = {"start": "tool_started", "stop": "tool_stopped", "restart": "tool_restarted"}

    @app.post("/api/tools/{tool_id}/{action}")
    async def api_tool_action(tool_id: str, action: str, user: str = Depends(require_user)):
        """Start / stop / restart a tool via the toolyard. Returns the tool's refreshed run state."""
        if action not in _TOOL_EVENTS:
            raise HTTPException(status_code=400, detail=f"unknown tool action: {action}")
        config = broker_config.load()
        try:
            tools = toolyard_ops.list_tools(config.tools_root, config.tool_dirs)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"could not read tools: {exc}")
        if tool_id not in {t["id"] for t in tools}:
            raise HTTPException(status_code=404, detail=f"no such tool: {tool_id}")
        try:
            if action == "stop":
                await work.run(toolyard_ops.stop, tool_id)
            else:
                await work.run(getattr(toolyard_ops, action),
                    tool_id, config.tools_root, config.tool_dirs,
                    settings.tool_runner_backend())
        except HTTPException:
            raise
        except Exception as exc:  # a failed spawn/build is a 502, not a 500
            raise HTTPException(status_code=502, detail=f"tool {action} failed: {exc}")
        with open_store(config) as store:
            operations.record_admin_event(store, user, _TOOL_EVENTS[action], {"tool": tool_id})
        updated = next((t for t in toolyard_ops.list_tools(config.tools_root, config.tool_dirs)
                        if t["id"] == tool_id), {"id": tool_id})
        return updated

    @app.get("/api/config")
    async def api_config(user: str = Depends(require_user)):
        return broker_config.load().masked()  # masked: never returns the nod token

    @app.post("/api/config")
    async def api_set_config(request: Request, user: str = Depends(require_user)):
        data = await _json_object(request)
        current = broker_config.load()

        try:
            updated = broker_config.merge_update(current, data)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        operator_audit.save_config(current, updated, user)
        return updated.masked()

    @app.get("/api/secret-backend")
    async def api_secret_backend(user: str = Depends(require_user)):
        return settings.sps_info()


def _parse_openapi_value(value) -> dict:
    if isinstance(value, dict):
        return value
    if not isinstance(value, str) or not value.strip():
        raise ValueError("spec must be an object or a non-empty string")
    text = value.strip()
    try:
        spec = json.loads(text)
    except json.JSONDecodeError:
        try:
            import yaml
        except ImportError:
            raise ValueError("the spec is not valid JSON; install PyYAML for YAML")
        try:
            spec = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise ValueError(f"the spec is not valid JSON or YAML: {exc}")
    if not isinstance(spec, dict):
        raise ValueError("the spec must be a JSON or YAML object")
    return spec
