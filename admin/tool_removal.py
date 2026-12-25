"""Remove a tool: delete a managed folder, or only unregister an external one."""
from dataclasses import replace
from pathlib import Path

from broker import operations
from . import toolyard_ops, operator_audit
from .store_access import open_store


def remove_tool(config, tool_id, user):
    try:
        tools = {t['id']: t for t in toolyard_ops.list_tools(config.tools_root, config.tool_dirs)}
    except (OSError, ValueError):
        raise ValueError(f'Could not read tools. Check tool manifests before removing {tool_id}.') from None
    if tool_id not in tools:
        raise LookupError(f'no such tool: {tool_id}')
    path = Path(tools[tool_id]['path']).resolve()
    matches = [p for p in config.tool_dirs if Path(p).resolve() == path]
    if not matches and (not config.tools_root or path.parent != Path(config.tools_root).resolve()):
        raise ValueError(f'Ownership unknown for {tool_id}; folder was not removed')
    with open_store(config) as store:  # First: if a later step fails, the tool is still there but denied.
        operations.forget_tool(store, tool_id, user, surface=config.build_surface())
    if matches:
        toolyard_ops.stop(tool_id)
        updated = replace(config, tool_dirs=[p for p in config.tool_dirs if Path(p).resolve() != path])
        operator_audit.save_config(config, updated, user)
        deleted = False
    else:
        toolyard_ops.remove(tool_id, config.tools_root, config.tool_dirs)
        deleted = True
    with open_store(config) as store:
        operations.record_admin_event(store, user, 'tool_removed', {'tool': tool_id, 'deleted': deleted})
    return {'removed': tool_id, 'deleted': deleted}
