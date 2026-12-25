# REST Forwarder

`type = "rest"` tools are named HTTP operations backed by the generic
`toolstack_forwarder` process. Each REST tool is still one toolyard-managed
process with one SPS capability and one loopback port. See
[security contracts](security-contracts.md) for the supported trusted-host boundary.

## Manifest Shape

```toml
id = "jira"
type = "rest"
base_url = "https://api.example.test"

[entrypoint]
command = "python3 -m toolstack_forwarder"
port = 4621

[[operations]]
name = "get_user"
risk = "read"
verb = "GET"
path = "/users/{user_id}"
allowed_headers = ["X-Trace"]
body_kind = "none"

args = [
  { name = "variables", type = "object", required = true, description = "Path variables: user_id" },
  { name = "headers", type = "object", required = false, description = "Allowed headers: X-Trace" },
]
```

`path` supports single-segment `{name}` variables in the path and query text, for
example `/users?email={email}`. The path portion (before `?`) is restricted to
printable ASCII without spaces; the query portion (after `?`) additionally
allows spaces and single quotes as literal characters. Path variable values are
stripped, bounded, validated against the printable-ASCII set without spaces,
rejected for `/`, `\`, `..`, and encoded forbidden forms, then percent-encoded
before insertion. Query variable values are stripped, bounded, validated against
the same printable-ASCII set plus space and single quote, and percent-encoded
before insertion.

The broker refuses a variable name the template doesn't have, and, for anything but `GET`, a call that leaves one
out: without its filter, a write would reach further than asked.

When a `GET` leaves out a query variable, the entire `name=value` pair is dropped from the query string; if no
pairs remain, the leading `?` is removed from the URL entirely before the
outbound call. Static query text (pairs without a `{name}` placeholder) is
always preserved. Path placeholders still raise `missing_variable` when absent.

`body_kind` is `none`, `text`, or `binary`. Caller text bodies are UTF-8 strings;
binary bodies are base64. Caller header values and bodies (including decoded
binary bodies) containing `{{secret:` are rejected with HTTP 400 before sending.
`TOOLSTACK_REST_BODY_MAX` caps outbound body bytes and upstream response bytes.

### Operator-owned secret placement

Only per-operation templates in the manifest can insert secrets:

```toml
# Inside [[operations]]:
headers = { Authorization = "Bearer {{secret:api_token}}" }
allowed_secrets = ["api_token"]
# Optional, for a fully operator-owned text body:
# body_kind = "text"
# body_template = '{"token":"{{secret:api_token}}"}'

[[secrets]]
name = "api_token"
field = "API_TOKEN"
```

Every reference must name a tool secret listed in that operation's
`allowed_secrets` (default empty). Substitution is single-pass and does not
interpolate caller data into templates. Operators must choose an appropriate
encoding for the upstream body format. Static header names cannot also appear
in `allowed_headers`; callers cannot override them, including with different
casing. A `body_template` accepts no caller body. Keep secret-bearing responses
redacted where the upstream may reflect credentials.

`body_substitution` now defaults to `false`; explicit `true` fails configuration
loading with migration instructions. For older manifests, move caller secret
references into `headers` or `body_template`, declare `allowed_secrets`, remove
static header names from `allowed_headers`, and remove `body_substitution = true`.
Remove those headers/body from caller envelopes and discovery arguments. Old
caller placeholders fail with a migration error, rather than being sent literally.

Discovery should describe the broker envelope: `variables` for path template
values, `headers` for the allowlisted outbound headers, and `body` when
`body_kind` is not `none` and there is no `body_template`.

## OpenAPI Import

Toolyard can scaffold the manifest from an OpenAPI/Swagger JSON file:

```bash
python3 -m toolyard.openapi_import openapi.json --id jira --port 4621 > tools/jira/toolyard.toml
```

The importer generates named operations with operator-owned auth `headers` and
`allowed_secrets`. Review the generated authentication bindings for each operation.
The admin panel exposes the same parser and accepts YAML when its
optional PyYAML dependency is installed.

## Broker Wire

The broker calls the forwarder:

```json
{
  "op": "get_user",
  "arguments": {"variables": {"user_id": "u42"}, "headers": {}},
  "broker_request_id": 123,
  "caller": {"name": "hermes"}
}
```

`X-Toolstack-Secret` is required by the forwarder and compared to the independently
random `TOOLSTACK_CHANNEL_SECRET`, not E_SECRET. Broker reads dedicated channels.json,
never private runner state. Same-account host access remains trusted.

Success:

```json
{"status": 200, "headers": {"content-type": "application/json"}, "body": "{\"ok\":true}"}
```

Failure:

```json
{"error": "missing_variable", "name": "user_id"}
```

The forwarder never follows redirects, strips `Set-Cookie` and hop-by-hop
headers from result envelopes, and returns upstream 3xx/4xx/5xx as data.
Local `refresh` and `refresh_one` return only `{"status":"ok"}` on success.
Refresh and missing-secret errors do not return secret names or value lengths.

## Secret Update Rules

Operations can extract values from successful responses and write writable
secrets through the existing toolyard write-proxy:

```toml
secret_update_rules = [
  { secret_name = "auth_token", response_type = "json", extract_path = "session.token", match_status = "200|201" },
]
```

Supported `response_type`: `json`, `xml`, `form`, `plaintext`.
Extraction is all-or-nothing before writes begin. A write failure after a prior
write is logged with SHA-256 fingerprints only, never secret values.

## Response Redaction

An operation can withhold the upstream response from the caller when it carries
data the caller should not see:

```toml
redact_response_body = true
redact_response_headers = true
```

Both default to `false`. Redaction runs *after* secret update rules, so
writebacks still extract from the real body and headers; only the caller-facing
envelope is replaced. `redact_response_body` swaps the body for a placeholder
matching the upstream content type: `{"message": "response redacted for this
operation due to config in toolserver"}` for JSON, the same sentence as a plain
string otherwise. `redact_response_headers` replaces the header map with a single
`X-ToolStack-Security` header carrying `headers redacted for this operation due
to config in toolserver`. The admin tool editor exposes both as checkboxes on the
operation card.

## Broker Visibility

The broker registry stores only REST metadata needed for routing, audit, and
approval cards: op name, risk, port, verb, host, path template, body kind and
approval_fields. REST body remains an opaque string, not JSON-decoded for pointers.
It never reads `[[secrets]]` and never stores `base_url` path/query text.

REST ops are not exposed through broker-native `/mcp`.
