"""Bounded metadata only. The host operator can delete this local audit."""
import shutil
from dataclasses import asdict

from broker import operations
from . import broker_config
from .store_access import open_store


class AppliedAuditError(RuntimeError):
    """The requested change happened but its completion audit did not."""


def save_config(current, updated, user):
    # Field names are a fixed schema: never record tokens, paths or URL values.
    before, after = asdict(current), asdict(updated)
    fields = [key for key in before if before[key] != after[key]]
    with open_store(current) as store:
        operations.record_admin_event(store, user, "config_change_requested", {"fields": fields})
        broker_config.save(updated)
        try:
            operations.record_admin_event(store, user, "config_changed", {"fields": fields})
        except Exception:
            raise AppliedAuditError("Configuration saved but completion audit failed; verify before retrying") from None


def tool_added(config, tool, user):
    """A tool just copied in starts with no permissions, even if an earlier one with its id left some behind."""
    try:
        with open_store(config) as store:
            operations.forget_tool(store, tool["id"], user, surface=config.build_surface())
            operations.record_admin_event(store, user, "tool_created", {"tool": tool["id"], "dir": tool["path"]})
    except BaseException:
        shutil.rmtree(tool["path"], ignore_errors=True)
        raise


def clear_audit(config, user):
    # Both authenticated adapters require administrator authority. Deletion is
    # intentional, not a security erasure or independent evidence guarantee.
    with open_store(config) as store:
        store.clear_audit()
        try:
            operations.record_admin_event(store, user, "audit_cleared", {"authority": "host_admin"})
        except Exception:
            raise AppliedAuditError("Audit cleared but deletion marker failed; verify before retrying") from None
