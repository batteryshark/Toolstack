"""Bounded approval presentation, not a claim that arbitrary text is secret-free.

Every top-level argument is shown. Pointers are RFC6901 paths relative to arguments
and add nested values. Justification is NEVER shown.
The complete canonical action is private state; only its digest reaches Nod.
"""
import hashlib
import json
import re
import secrets
from itertools import islice
from urllib.parse import urlsplit


REASON_OMITTED = "Agent justification is omitted."


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def bound_request(caller_id, tool, op, generation, arguments, reason, nonce=None):
    action = canonical({"caller_id": caller_id, "tool": tool, "op": op,
                        "operation_generation": generation, "arguments": arguments, "reason": reason,
                        # Private random binding context prevents the public digest
                        # becoming an offline guessing oracle for a short password.
                        "nonce": nonce if nonce is not None else secrets.token_hex(32)})
    return action, hashlib.sha256(action.encode()).hexdigest()


def validate_fields(fields):
    if (not isinstance(fields, list) or len(fields) > 32
            or any(not isinstance(p, str) or not p.startswith("/") or "*" in p or len(p) > 256
                   or re.search(r"~(?![01])", p) for p in fields)
            or len(set(fields)) != len(fields)):
        raise ValueError("approval_fields must be <=32 unique non-root RFC6901 pointers (<=256 characters); '*' is forbidden")
    return tuple(fields)


LINK_ERROR = ("approval_link must be { label, url }: a label of 1-64 characters, an absolute http(s) url "
              "with a host and no credentials, and {name} placeholders only after the host, each a required "
              "string argument")
_PLACEHOLDER = re.compile(r"\{([^{}]*)\}")
_LINK_VALUE = re.compile(r"[A-Za-z0-9._-]{1,128}")


def validate_link(link, strings):
    """One link on the card, from the manifest and never from the caller. `strings` are the operation's
    required string arguments: the only names a {placeholder} in the url may take."""
    try:
        label, url = link["label"], link["url"]
        if set(link) != {"label", "url"} or not isinstance(label, str) or not isinstance(url, str):
            raise ValueError
        split = urlsplit(url)
        if (not label.strip() or len(label) > 64 or not label.isprintable()
                or any(c.isspace() or not c.isprintable() for c in url) or "\\" in url
                or split.scheme not in ("http", "https") or not split.hostname or "@" in split.netloc
                or split.port == 0   # reading it also refuses a port that is not a number
                # Braces only as whole {name}s, none of them in the host.
                or re.search(r"[{}]", split.netloc + _PLACEHOLDER.sub("", url))
                or any(name not in strings for name in _PLACEHOLDER.findall(url))):
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise ValueError(LINK_ERROR) from None
    return label, url


def fill_link(link, arguments):
    """The card's (label, url): each {name} replaced by that argument's value, which must be too plain to
    change anything else in the url. Raises ValueError naming the argument otherwise."""
    if link is None:
        return None

    def value(placeholder):
        text = arguments.get(placeholder.group(1))
        # '.' and '..' are plain characters but a path of their own.
        if not isinstance(text, str) or not _LINK_VALUE.fullmatch(text) or not text.strip("."):
            raise ValueError(placeholder.group(1))
        return text
    return link[0], _PLACEHOLDER.sub(value, link[1])


def sensitive(name):
    name = re.sub(r"[^a-z0-9]", "", name.lower())
    return any(part in name for part in ("password", "passwd", "passphrase", "secret", "token", "credential",
                                         "apikey", "authorization", "cookie", "privatekey", "session", "bearer")) or name in {"pwd", "auth", "accesskey", "key", "pin", "otp", "ssn", "reason", "justification"}


def _mask(value, depth=0):
    if depth >= 4 and isinstance(value, (dict, list)):
        return "[OMITTED: nesting limit]"
    if isinstance(value, dict):
        result = {}
        for key, child in islice(value.items(), 16):
            if len(key) > 64:
                result["[OMITTED: long field name]"] = "[MASKED]"
            else:
                result[key] = "[MASKED]" if sensitive(key) else _mask(child, depth + 1)
        if len(value) > 16:
            result["[OMITTED]"] = f"{len(value)-16} additional fields"
        return result
    if isinstance(value, list):
        result = [_mask(child, depth + 1) for child in value[:16]]
        if len(value) > 16:
            result.append(f"[OMITTED: {len(value)-16} additional items]")
        return result
    if isinstance(value, str) and len(value) > 256:
        return value[:256] + "[TRUNCATED: remaining text omitted]"
    return value


def summarize(arguments, fields):
    entries = []
    size_omitted = 0
    omissions = [REASON_OMITTED]
    # Configured pointers first (they may pick out nested values), then every other
    # top-level argument: nothing that will be forwarded is left off the card.
    top = ["/" + name.replace("~", "~0").replace("/", "~1") for name in arguments]
    fields = list(fields) + [p for p in top if p not in fields]
    for pointer in fields:
        parts = [p.replace("~1", "/").replace("~0", "~") for p in pointer[1:].split("/")]
        value = arguments
        try:
            for part in parts:
                if isinstance(value, list):
                    if not re.fullmatch(r"0|[1-9][0-9]*", part):
                        raise KeyError(part)
                    value = value[int(part)]
                else:
                    value = value[part]
            safe = "[MASKED]" if any(sensitive(part) for part in parts) else _mask(value)
        except (KeyError, IndexError, TypeError, ValueError):
            safe = "[OMITTED: configured field not present]"
        entry = {"field": pointer, "value": safe}
        # Bound each field independently so an inflated early value cannot hide
        # later, small fields. Reserve space for the envelope and omission counts.
        if len(canonical(entry)) > 1000 or len(canonical(entries + [entry])) > 3600:
            size_omitted += 1
            entry = {"field": pointer, "value": "[OMITTED: summary size limit]"}
        if len(canonical(entries + [entry])) <= 3600:
            entries.append(entry)
    if size_omitted:
        omissions.append(f"Fields: {len(fields)}; values shown: {len(fields)-size_omitted}; "
                         f"omitted for summary size: {size_omitted} (labels included where space permits).")
        if size_omitted == len(fields):
            omissions.append("ALL field values omitted: summary size limit; 0 shown.")
    return canonical({"selected_fields": entries, "omissions": omissions})
