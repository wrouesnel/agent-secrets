# agent-secrets: design

Status: agreed; a prototype is built (see "Prototype status" at the end).

## Purpose

Coding-agent sessions keep asking the human for credentials that are already
stored, because each session has to be told where secrets live: which keyring
entry, which wrapper script, which credential helper. `agent-secrets` is an MCP
server (plus a small CLI) that gives every session the same way to:

1. **discover** what secrets exist (metadata only),
2. **use** one through a per-type recipe,
3. **request** a missing one from a human, and
4. **propose storing** a new one, which is triaged rather than written directly.

The same interface works on any machine. What differs between environments is
configuration and backends.

### Non-goals: this is an interface, not an isolation boundary

`agent-secrets` runs as the same user as the agent and reads the same stores
the agent could read itself. It doesn't try to stop a determined or
prompt-injected agent from getting a value. Anything stronger belongs to the
backend: placeholder tokens, masked values, credential-injecting proxies,
hardware confirmation, a broker running under another UID. The server's job is
to give those mechanisms a common shape (see "backend-provided modes" below),
not to implement them.

Two cheap hygiene measures are kept anyway, because they prevent accidents
rather than attacks:

- Values never go on a command line, and the default recipes don't print them.
- Configuration is read only from user and system locations, never from the
  repository the agent is working in, so a checked-out repo can't redirect
  recipes or approvals.

## Concepts

- **Type**: what kind of credential this is (`github-pat`, `git-host-credential`,
  `s3-credentials`, ...). A type defines its fields, its default recipes, and
  an ordered list of more generic types it can stand in for.
- **Entry**: one secret in the catalog. It has an id, a type, a service or
  host it's for, a description, the backend that holds it, and a mapping from
  the type's fields to backend references.
- **Backend**: where values live (libsecret keyring, `pass`, 1Password,
  Vault, ...). It reads, optionally enumerates, and optionally stores.
- **Recipe**: a way to put a secret to use: env vars for one command, a git
  credential helper, a temp file, stdin, or the raw value.
- **Channel**: a way to reach a human or a delegate to supply a missing secret
  or review a store request.
- **Environment**: one configuration: which types it supports, which backends
  and channels it has, its catalog rules, and its store policy.

## Tool interface (MCP)

The server's MCP `instructions` say, in effect: *never ask the user for a
credential before trying it; with a shell, just run
`agent-secrets exec TYPE@SERVICE -- <command>`, and if that fails, the error
says the next step; if it's missing, call `request_secret` instead of asking
the user in chat.* That instruction is the main behavioural change the
project exists for. It leads with `exec` because, in clients that defer MCP
tools, a lookup first costs two calls and a few hundred tokens before any
use, and `exec` resolves by itself.

Outputs are compact by default, since every byte lands in an agent's
context: listing gives `id`, `type`, `service` and `description` per entry,
with ask-only entries grouped by their note, and finding gives the entry,
the issued type, the `exec` command and the variables it sets. `verbose`
gives the full forms below.

| Tool | Input | Returns |
|---|---|---|
| `find_secret` | any of `type`, `service` (host or service name), `id`, `account`; `list` with optional `query` (words that must all match), `backend`, `limit` (default 40), `offset`; `verbose` | With a type, service or id: the resolution (below). Compact: `id`, issued `type`, `service`, `description`, the `exec` command, its `vars`, a `note` when it fell back, a `warning` for a broken entry, a `git` helper line when git credentials were asked for, and a `get` line where values may be returned. Verbose: the entry with field sources, `requested_type`, `issued_type`, `fallback_path`, `backend`, the issued fields and usage for each recipe. With none of them, or `list`: the catalog. Compact: `id`, `type`, `service`, `description` (or label), `broken` and `note`, with ask-only entries grouped as `ids` (a pattern such as `android-keystore/*`), `count` and `note`, plus `total` and any `problems` (at most 10). When the list is cut short, `more` says how to see the rest and `summary` counts every match by backend and type, so the response stays bounded however large the store is. Verbose: every entry with its field sources, origin and recipes. Never values; hidden entries are omitted. |
| `run_with_secret` | the same query as `find_secret`, plus `argv` (array), optional `recipe` (`env`, `file` or `stdin`), `env`, `stdin_field`, `cwd`, `timeout_seconds` (default 300) | Runs one command with the secret delivered by the recipe and returns `exit_code`, `stdout` and `stderr` (the last 64 KiB of each), the entry, the issued type and the variables set, and a `warning` for a broken entry. Values of 4 bytes or more, and their encoded forms, are replaced by `[secret]` in the output. A run stopped by the timeout reports `timed_out`. No shell. |
| `get_secret_value` | the same query as `find_secret`, plus optional `field` | The raw value, **only** if the entry or backend allows `value` delivery. Otherwise an error naming the recipes that are allowed. `field` is needed when the type has more than one secret field. |
| `request_secret` | `type`, `service`, `reason`, optional `use`, `account`, `scopes`, `proposed_id`; or only `id` (`r-...`, `p-...` or `t-...`) | A request record: an `r-...` id, its status and each channel's result, including what to tell the user or the message to pass on. It refuses if a secret of that type for that service exists already. With an `id`: the status of that request, store or type; a request shows `fulfilled`, with how to use the secret, once a matching secret exists. |
| `store_secret` | `type`, `service`, `reason`, `fields` (values), optional `use`, `proposed_id`, `description`, `attributes`, `type_definition` | A pending `p-...` record and the reviewer channel's result. The value is quarantined, not catalogued, until triage approves it (see "Store triage"). If `type` doesn't exist yet, `type_definition` is required and is reviewed with the value. |
| `secret_types` | optional `query`, `verbose`; or `define` (`name`, `description`, `fields`, `fallbacks` with projections, optional `recipes`) with `reason` | Types known here. Compact: `name`, `description`, `fields` (secret ones marked `*`) and `falls_back_to`. Verbose: full definitions, plus the environment: its supported types and chains, backends and their capabilities, recipes, channels and store and type policies. With `define`: a `t-...` record, the type created or pending according to the type policy (see "Defining new types"). |

A request's status is `pending`, `delegated`, `notified`, `stored`,
`declined`, `expired` or, once the secret is there, `fulfilled`. Channels are
tried in order; one whose result is `failed` passes the request to the next.
If every channel fails, the request stays `pending` with each `failed` result
recorded.

Triage tools are registered only when the server is started with
`mcp --role triage` (for the designated reviewer): `triage_list(status)`,
`triage_approve(id, [final_id, attributes, overwrite])`,
`triage_verify(id, env, argv, [timeout_seconds])` and
`triage_reject(id, reason)` and `triage_mark(id, [broken, note, ask_only, clear])`.
Marks are kept in the state directory's `marks.json` and override the
configuration's `status` rules for their entry; a mark whose entry is gone
is reported as a catalog problem.

### The CLI

The agent usually wants the secret inside its *own* shell command (right
working directory, streaming output, long runs), not as a tool call. So
`find_secret` returns usage as `agent-secrets` CLI invocations that do the
lookup themselves:

```
agent-secrets exec github-pat@github.com -- gh pr list
agent-secrets exec tls-client-cert@api.example.com -- sh -c 'curl --cert "$TLS_CERT_FILE" --key "$TLS_KEY_FILE" ...'
git -c credential.helper= -c credential.helper='!agent-secrets git-credential' push
agent-secrets store --type api-token --service api.example.com --reason "..." < token.txt
```

A secret reference is `TYPE@SERVICE`, `TYPE#ID`, `#ID`, `TYPE` or `@SERVICE`.
`exec` runs its command without a shell, so a variable the recipe sets is only
expanded by a shell the command starts itself. Its output is scrubbed of the
secret's values as it streams, unless it is going to a terminal: a person
there may need the command's prompts, colour or pager, while an agent's shell
captures output through a pipe. A held-back tail only waits while it could
still be the start of a value. Besides each value and its encodings:
- any run of 12 or more bytes, without whitespace, of a value at least 16
  long is replaced, so truncated tokens are caught. No test of how random a
  run looks is applied: random tokens are often lower case or hex only, and
  at this length look no different from words. Runs are matched by hash, so
  no further copies of the value are kept;
- in a multi-line value, the value part of each `key = value` or
  `key: value` line, of 8 or more bytes, is scrubbed as a value of its own.

So text that a multi-line secret shares with ordinary output, such as a URL
in a config file, is blanked too when a command prints it. Over-scrubbing is
the safer failure. Types that declare which settings of a config value are
secret would narrow this; they aren't built. The CLI and MCP server share
one resolver and one config, so the answer is the same either way. The CLI is
also how the human or the triage agent administers the server (`list`,
`check-config`, `types`, `triage ...`).

## Type taxonomy and fallback

### Built-in types

| Type | Fields (`*` = secret) | Default recipes | Falls back to (ordered) |
|---|---|---|---|
| `github-pat` | `token*`, `username` (default `x-access-token`) | env `GH_TOKEN`, `GITHUB_TOKEN` | `git-host-credential`, `api-token` |
| `gitlab-pat` | `token*`, `username` (default `oauth2`) | env `GITLAB_TOKEN` | `git-host-credential`, `api-token` |
| `forgejo-token` | `token*`, `username` | env `FORGEJO_TOKEN`, `GITEA_TOKEN` | `git-host-credential`, `api-token` |
| `git-host-credential` | `username`, `password*` | env `GIT_USERNAME`, `GIT_PASSWORD` | `username-password` |
| `s3-credentials` | `access-key-id*`, `secret-access-key*`, `endpoint`, `region`, `bucket` | env `AWS_*` (including `AWS_ENDPOINT_URL`), `S3_BUCKET`, `RCLONE_S3_*` | `aws-access-key` |
| `aws-access-key` | `access-key-id*`, `secret-access-key*`, `session-token*`, `region` | env `AWS_*` | none |
| `oauth-token` | `access-token*`, `refresh-token*`, `expiry` | env `OAUTH_ACCESS_TOKEN` | `api-token` |
| `oauth-client` | `client-id`, `client-secret*`, `token-url`, `scopes` | env `OAUTH_CLIENT_ID`, `OAUTH_CLIENT_SECRET` | none |
| `api-token` | `token*`, `header`, `scheme` | env `API_TOKEN` | none (generic root) |
| `username-password` | `username`, `password*` | env `USERNAME`, `PASSWORD` | none (generic root) |
| `passphrase` | `secret*` | env `PASSPHRASE`; stdin | none |
| `ssh-key` | `private-key*`, `passphrase*`, `user` | file `SSH_KEY_FILE`; env `SSH_KEY_PASSPHRASE` | none |
| `tls-client-cert` | `cert`, `key*`, `ca` | files `TLS_CERT_FILE`, `TLS_KEY_FILE`, `TLS_CA_FILE` | none |
| `opaque` | any | env `SECRET_<FIELD>` per field; file `SECRET_<FIELD>_FILE` | none (the universal last resort) |

Every type also gets the `file` and `stdin` recipes, and `value` where it's
allowed. Any type that projects to `git-host-credential` (the git hosts'
tokens and `git-host-credential` itself) also gets the `git-credential`
recipe. The caller can rename or add variables with `--env VAR=field`.

Every chain implicitly ends at `opaque`, after the listed fallbacks, so the
fallback column above shows only the typed steps. People store things however
they store them: TLS certificates as base64 blobs, an SSH key as a single
"password" field, a token in a note. Keyring items that no discovery rule
matches are listed as `opaque` entries (unless `catalog.unmatched` is
`ignore`). If a request for `tls-client-cert` for a host finds no typed entry,
but there is an untyped entry for that host, it's returned with
`issued_type: opaque`, its stored field names, and a note that the agent has
to work out the shape itself. Having the value in an unexpected shape beats
asking the human for something that's already stored. An environment that
doesn't want this pins the type.

Field names follow git's credential protocol, Kubernetes Secret types and the
cloud SDKs, as the prior-art survey recommends. Environments can define more
types in config. Configured and created types must use a domain-style prefix
(`example.com/deploy-key`), as Kubernetes does, so they can't clash with
future built-ins.

Each fallback edge carries a **projection**: how the specific type's fields
map onto the generic type's fields, or a `=literal` for a constant. For
example, `github-pat` → `git-host-credential` maps `token` → `password` and
`username` → `username` (defaulting to `x-access-token`), and `github-pat` →
`api-token` sets `header` to `=Authorization` and `scheme` to `=Bearer`.
Projections only go from specific to generic, and a secret field can't be
filled from a literal or a non-secret field, so they never have to invent a
secret.

### Resolution

A request is `(T, S)`: type `T` for service or host `S`, optionally with an
entry `id`, and optionally narrowed to an `account` (the entry's `username`
or `user`).

1. If `id` is given, that entry must exist, match `S` if one is given, and be
   of type `T` or of a more specific type that projects to `T`. Otherwise
   it's an error.
2. If no type is given, exactly one entry of any type must match `S`.
3. Otherwise, for each type `U` in `[T] + fallbacks(T)`, in order:
   a. collect entries of exactly type `U` that match `S`;
   b. if there are none, collect entries of a more specific type that projects
      down to `U` and match `S` (a stored `github-pat` answers a request for
      `git-host-credential` for github.com);
   c. exactly one candidate: answer with it; more than one: return an
      **ambiguity error** listing the candidates' ids; none: try the next `U`.
   d. after the listed fallbacks, try `opaque` entries that match `S`, under
      the same exactly-one rule.
4. Nothing matched: return `not_found`, with the `request_secret` call that
   would fill the gap. If the only match is ask-only, the error carries its
   note instead. The server never prompts implicitly.

Rules:

- Fallback only goes from specific to generic, along the requested type's own
  declared list. Asking for `github-pat` may end up with a generic
  `api-token` for github.com, because `github-pat` lists it as a fallback and
  the answer says so. Asking for `api-token` may be answered by a stored
  `github-pat`, projected down. Nothing generic is ever presented *as* a more
  specific type.
- Types the environment doesn't list as supported are skipped as fallback
  steps. Created types and `opaque` are always supported. An environment can
  **pin** a type (`types.pin`) so requests for it never fall back.
- Every answer includes `requested_type`, `issued_type`, `entry`, `backend`
  and `fallback_path` (the list of types tried), so the agent knows exactly
  what it got. Azure's credential chains show what happens when it doesn't.
- Service matching is exact (ignoring case) on host or service name, with an
  optional per-entry `aliases` list. There is no wildcard or suffix matching
  in v1.

### Defining new types

The built-in list will never cover everything people store, and most backends
can hold arbitrary structure (keyring attributes, 1Password item templates,
Vault KV paths). So types can be created at runtime, not only in config.

A type definition has the same shape whether it's built in, configured or
created:

```yaml
name: example.com/bmc-login        # custom types need a domain-style prefix
description: Baseboard management controller login, per host
fields:
  username: {}
  password: {secret: true}
  ipmi-kg:  {secret: true, optional: true}
fallbacks:                          # existing, more generic types only
  - type: username-password
    project: {username: username, password: password}
recipes:
  env: {BMC_USER: "{username}", BMC_PASSWORD: "{password}", BMC_KG: "{ipmi-kg}"}
```

A field can be `secret`, `optional`, have a `default` (non-secret fields
only), and declare an `encoding` of `raw` or `base64`; the `file` recipe
decodes `base64`. Recipes are `env` (variable → template over the fields; a
variable whose template names a missing field is left out), `files`
(variable → field, written to a temp file whose path the variable holds) and
`stdin` (a field to pipe).

Validation is the same in every case:

- A definition can't replace a built-in type or one from config.
- Names other than built-ins need a domain-style prefix.
- Fallbacks may name only types that already exist.
- Every projection must fill all the target type's required fields from the
  new type's fields, and must map secret fields to secret fields.
- Recipes may name only the type's own fields.
- Env var names in recipes must be valid names (`^[A-Za-z_][A-Za-z0-9_]*$`), and names that
  change how programs run (`PATH`, `LD_*`, `BASH_ENV`, `GIT_SSH_COMMAND` and
  the like) are refused.
- Fallback chains can't loop.
- `opaque` stays the implicit last step.

**Where created types live.** A backend that can hold metadata stores
definitions itself, so the type travels with the secrets that use it. Created
types are written to `types.backend`, which defaults to the store backend,
and read from every backend that can hold them. The libsecret backend stores
each definition as an item with attributes `agent-secrets-kind type`,
`agent-secrets-type <name>`, whose payload is the definition as JSON. That's
not secret, but it's where the keyring keeps data, and it means a second
machine with the same keyring gets the type too. A backend without that
capability would fall back to a `types.d/` directory under the server's state
directory; that isn't built yet. On load, the types are layered: built-in,
then config, then backend-defined. A configured type that fails validation is
a configuration error. A created type that fails, or is defined twice, is
skipped and reported as a problem, so one bad definition can't break every
session.

**Self-describing items.** Anything stored through agent-secrets also carries
`agent-secrets-type`, `agent-secrets-service` and `agent-secrets-id`
attributes, plus `agent-secrets-field <field>` on each secret field's item and
`agent-secrets-f-<field>` attributes for non-secret field values. Discovery
recognises those without any config rule, so a type created on one session is
usable from every other session straight away. Attributes an agent supplies
with `store_secret` or `--attr` can't start with `agent-secrets-` or `xdg:`.

**Policy.** Defining a type adds metadata and stores no secret, but it does
change resolution: an entry of a new type that falls back to `api-token` can
now answer, or make ambiguous, generic `api-token` requests for its service.
So `types.create` in config is one of:

- `allow` (default): created at once and audited;
- `triage`: queued like a store and approved by the same reviewer;
- `deny`.

A `store_secret` for a type that doesn't exist yet must include the
definition. The two are reviewed and approved together, under the store
policy, unless `types.create` is `deny`, which refuses it.

## Recipes

| Recipe | What happens | Where |
|---|---|---|
| `env` | Field values go into env vars of one child process: the type's `env` templates, plus its `files` variables (written as for `file`). A type with neither gets `SECRET_<FIELD>` per field. The caller adds or renames with `--env VAR=field` or `--env VAR={template}`. | CLI `exec`, `run_with_secret` |
| `git-credential` | `agent-secrets git-credential get` answers git's credential protocol for the requested host, as `git-host-credential` (or anything projecting to it), narrowed by the username git sends. It answers only for `protocol=https`. On no match it answers nothing, so git tries its next helper. `store` and `erase` are ignored. | git `credential.helper` |
| `file` | Each field is written to a 0600 file in a private temp dir, under `$XDG_RUNTIME_DIR` when it's set; the type's `files` variables, or `SECRET_<FIELD>_FILE`, hold the paths; the dir is removed when the child exits. | CLI `exec`, `run_with_secret` |
| `stdin` | One field is piped to the child's stdin: `--stdin-field`, else the type's `stdin` field, else its only secret field. | CLI `exec`, `run_with_secret` |
| `value` | The raw value is returned. Off unless the entry or backend allows it. | `get_secret_value`, CLI `get` |

**Backend-provided modes.** A backend could advertise extra recipes for some
or all of its entries, for example `proxy` (the backend returns a placeholder
plus `HTTPS_PROXY` settings and injects the real value in transit), or
`wrapper` (run the command through an existing tool such as `op run` or a
site script). These would appear in `find_secret` like any
other recipe, and the server would pass them through without knowing how they
work. None is built yet.

## Backend interface

Go interface:

```go
type Backend interface {
    Name() string
    Kind() string
    Caps() Caps // Enumerate, Store, Delete, Types

    // Get reads the value of the one item matching ref. ref is the
    // backend-specific locator from the catalog entry (keyring attributes,
    // a pass path, an op:// URI, ...).
    Get(ctx context.Context, ref Ref) (secret.Value, error)
    // Enumerate lists item metadata. It must never read values.
    Enumerate(ctx context.Context) ([]Item, error)
    // Store writes a value; without replace it fails if the item exists.
    Store(ctx context.Context, ref Ref, label string, v secret.Value, replace bool) error
    Delete(ctx context.Context, ref Ref) error
}

// Optional: a backend with its own way to hold type definitions. Backends
// that can enumerate and store hold them as items instead.
type TypeStore interface {
    Types(ctx context.Context) ([]types.Def, error)
    DefineType(ctx context.Context, d types.Def) error
}
```

`secret.Value` is a byte slice wrapper that is wiped after use. It prints,
formats and marshals as `[secret]`, so it can't end up in a log by accident.

Backends:

- **`libsecret`** (built): the freedesktop Secret Service over D-Bus, for one
  collection (an alias such as `default` or `login`, or a label).
  Enumeration reads only item labels and attributes, never secrets (and the
  implementation must never shell out to `secret-tool search`, which prints
  values). Items that differ only in a `field` attribute are grouped into
  one multi-field entry.
- **`memory`** (built): an in-process store, for tests and for trying out a
  configuration.
- **`exec`** (built): a generic adapter that runs configured commands for
  get, list, store and delete, so `pass`, `gopass`, `op read`, `bw get`,
  `vault kv get`, `aws secretsmanager get-secret-value` and similar can be
  added in config without new code. Native backends can follow where it's
  worth it.
  - `get` is required, except for a backend that only lists, for
    credentials something else applies (such as a proxy that adds them to
    requests); a discovery rule's `ask_only` note then says how to use
    them. `list`, `store` and `delete` turn on the matching capabilities. Types can be held when it can list and store.
  - Commands run without a shell, in their own process group, with a
    timeout (30s by default). Arguments are templates: `{key}` is the item's
    key, `{name}` an attribute. An unknown placeholder is an error; shell
    `${...}` is left alone. As with the exec channel, an argument that an
    attribute value turns into an option is refused, and keys with `..`
    segments or control characters are refused.
  - Every command also gets `AGENT_SECRETS_OP`, `AGENT_SECRETS_KEY` and
    `AGENT_SECRETS_REF` (the attributes as JSON); `store` gets
    `AGENT_SECRETS_LABEL`. Inside `sh -c` scripts, use these rather than
    placeholders, which would be pasted into the script.
  - Values travel only on `store`'s stdin and `get`'s stdout (capped at
    1 MiB, one trailing newline removed unless `keep_newline`). Errors carry
    the end of stderr, never stdout.
  - `list` prints metadata only. With `list_format: keys` (the default)
    each line is a key, and `key_pattern`'s named groups become its
    attributes, so discovery rules work as for the keyring. With
    `list_format: json` each line is `{"label": ..., "attributes": {...}}`,
    for wrapper scripts over stores with their own metadata.
  - `key` builds a key from attributes when storing. With `keys` listing,
    a store whose attributes the key wouldn't give back is refused, since
    the item couldn't be found again; config validation requires `key` and
    `key_pattern` for a storing `keys` backend. Since triage stores items
    with many attributes, a store backend in practice uses `json` listing:
    without a `key` template, such a backend gets keys made from the
    attributes as the files backend does, and its wrapper records
    `AGENT_SECRETS_REF` with the key and prints it back when listing
    (`docs/examples/pass-backend.sh`).
  - `not_found_exit` and `exists_exit` map exit codes to "no such item" and
    "already exists". Without `exists_exit`, a store that mustn't replace
    checks for the item first.
- **`files`** (built): one value per file under a directory (`~/.secrets`,
  `/run/secrets`, systemd credentials). The key is the path relative to the
  directory; `key_pattern`'s named groups add attributes. Dot-files and
  dot-directories are skipped, except items in the index. Store writes
  atomically with mode 0600, names files by the `key` template or else by
  `<id or service>[/<field>]` (with `.agent-secrets/types/` and
  `.agent-secrets/pending/` for agent-secrets' own items), never overwrites a
  different item's file, and records attributes the name doesn't hold in
  `.agent-secrets-index.json`, under a lock file.
- **`env`** (planned): values already in the server's environment (CI
  runners).

### Channels (for `request_secret` and triage notifications)

```go
type Channel interface {
    Name() string
    // Send passes on a request: a missing secret, a store to review or a
    // type to review. It never carries a value. The result's status is
    // delegated (with To, How and Message for the calling agent), stored,
    // notified, declined, expired or failed.
    Send(ctx context.Context, r Request) (Result, error)
}
```

- **`exec`**: runs a configured command. Its arguments are templates over
  the request: `{id}`, `{kind}`, `{type}`, `{service}`, `{reason}`,
  `{account}`, `{scopes}`, `{requester}`, `{label}`, `{title}`, `{body}`,
  and `{attrs...}` as a whole argument for the target attributes as separate
  name and value arguments. The whole request is also in
  `$AGENT_SECRETS_REQUEST` as JSON. The outcome comes from the exit code:
  0 done (`stored` for a secret request when the channel has `stores: true`,
  otherwise `notified`), 3 declined, 4 expired or cancelled, anything else
  failed. It's given 30 minutes. A typical command is a phone-prompt or
  tmux-prompt script that stores the answer itself.
  - With `returns`, the command prints the answer instead, and agent-secrets
    stores it in `store.backend`: `value` takes the whole output (less one
    trailing newline) as the type's one secret field, and `json` an object
    of field names to strings, empty ones left out. stdout goes only to a
    1 MiB buffer that is wiped afterwards; errors carry stderr. The answer
    goes through triage's submit and approve, with the channel as reviewer
    (`policy:channel:NAME`), so field checks and no-overwrite apply. A bad
    or empty answer fails that channel, and the next is tried.
  - `{fields...}`, as a whole argument, expands to the fields to ask for:
    every secret field and every required one, each as `NAME`, then `?` if
    optional, then `:secret` if secret (voodoo's form field syntax).
- **`delegate`**: returns a ready-made handoff message, a recipient (`to`: a
  named agent, such as a secret-manager session, or "the user") and how to
  reach it (`how`) for the *calling agent* to send. This keeps the server
  free of any specific messaging system, and suits environments where a
  person or agent validates each credential before storing it.
- **`elicitation`**: MCP URL-mode elicitation, where the client supports it.
  The server would serve a one-time local page and store what's submitted
  there. This comes later; the client capability check would happen at
  request time, and the next configured channel would be used when the client
  lacks it.

The environment lists channels in order of preference, and can choose
differently by type (for example, delegate everything except plain API
tokens).

## Configuration

YAML. The first file that exists of `$AGENT_SECRETS_CONFIG` (or
`--config-file`), `$XDG_CONFIG_HOME/agent-secrets/config.yaml` (default
`~/.config`) and `/etc/agent-secrets/config.yaml` is read, plus `*.yaml`
drop-ins in a sibling `config.d/`, merged in lexical order: lists are
appended, maps merged and scalars replaced. Never from the working directory.
The only environment variables the CLI reads for itself are
`AGENT_SECRETS_CONFIG` and `AGENT_SECRETS_SESSION`.

```yaml
version: 1
environment: example-workstation

types:
  supported: [github-pat, gitlab-pat, forgejo-token, git-host-credential,
              s3-credentials, aws-access-key, api-token, username-password, opaque]
  pin: []                          # types that must not fall back
  create: allow                    # allow | triage | deny, for runtime-created types
  define:                          # environment-specific types
    - name: example.com/bmc-login
      description: Baseboard management controller login, per host.
      fields:
        username: {}
        password: {secret: true}
        ipmi-kg: {secret: true, optional: true}
      fallbacks:
        - type: username-password
          project: {username: username, password: password}
      recipes:
        env: {BMC_USER: "{username}", BMC_PASSWORD: "{password}", BMC_KG: "{ipmi-kg}"}

backends:
  keyring:
    kind: libsecret
    collection: login
    value_allowed: false

catalog:
  # Discovery: enumerate backends and turn matching items into entries.
  # Templates like {server} are replaced by the item's attributes. Field
  # sources are secret (the item's value), secret:<name> (the value of the
  # grouped item whose field attribute is name), attr:<name> or =literal.
  discover:
    - backend: keyring
      match: {service: github-pat}
      type: github-pat
      service: github.com
      id: "github/{user}"
      description: "GitHub PAT for {user}; scopes repo, workflow, packages"
      fields: {token: secret, username: "attr:user"}
    - backend: keyring
      match: {protocol: https, server: "*"}  # entries written by git's libsecret helper
      type: git-host-credential
      service: "{server}"
      id: "git/{server}/{user}"
      fields: {password: secret, username: "attr:user"}
    - backend: keyring
      match: {service: s3}
      group_by: [service, host, bucket]   # one entry per bucket; `field` picks the part
      type: s3-credentials
      service: "{host}"
      id: "s3/{bucket}"
  # Entries that discovery can't infer, declared by hand.
  entries:
    - id: deploy/api.example.com
      type: api-token
      service: api.example.com
      backend: keyring
      fields:
        token: {attributes: {service: deploy-token, host: api.example.com}}
        header: {value: X-API-Key}
  # Never listed or used.
  hide:
    - {backend: keyring, match: {application: "*"}}
  # Listed, but not usable through recipes; the note tells the agent whom to ask.
  ask_only:
    - match: {service: gpg-passphrase}
      note: "Used only by the signing helper. Ask the secret manager."
  # Marks entries, by id pattern or attributes, as broken or adds a note.
  # They stay usable; the note shows in list and find and as a warning on
  # exec, and a broken entry loses to a working one when both match.
  status:
    - id: "home-assistant/*"
      broken: true
      note: "Token revoked; not replaced."
  # Items no rule matches: opaque (default) or ignore.
  unmatched: opaque

channels:
  secret-manager:
    kind: delegate
    to: secret-manager                 # agent name the calling agent should message
    how: Send it to that agent with your messaging tool, then tell the user it has been requested.
  terminal-prompt:
    kind: exec
    stores: true                       # the command stores the answer itself
    command: [/usr/local/bin/prompt-secret, -b, "{body}", "{label}", "{title}", "{attrs...}"]

request:
  channels: [secret-manager]           # in order; the first that doesn't fail wins
  by_type:
    api-token: [terminal-prompt, secret-manager]

store:
  policy: triage                       # triage | deny | direct
  backend: keyring                     # where approved items go
  quarantine_ttl: 7d
  reviewer:
    channel: secret-manager            # who reviews; delegate or exec
```

Other top-level keys are `state_dir` (default `$XDG_STATE_HOME/agent-secrets`)
and `identity_env` (see "Session identity"). `types.backend` names where
created types go.

`agent-secrets check-config` validates the file, prints the environment,
policies and a count of catalog entries by origin, lists any problems (such
as unreadable type definitions or duplicate ids) and lists items that matched
no rule, so gaps in the rules show up. `agent-secrets list` shows the catalog
itself (metadata only).

## Store triage flow

Storing is rare and high-impact, so `store_secret` (or `agent-secrets store`,
which reads the value from stdin so it needn't pass through the model) never
writes a catalogued entry directly when the policy is `triage`:

1. **Quarantine.** Each secret field goes into the store backend under
   quarantine attributes (`agent-secrets-kind pending`,
   `agent-secrets-pending <pending-id>`, `agent-secrets-field <field>`), not
   its final ones. Metadata (requester, reason, intended use, type, service,
   proposed id and attributes, non-secret field values, value shapes, time)
   goes into `<state_dir>/pending/<id>.json`, mode 0600, with no secret
   values in it.
2. **Notify.** The reviewer channel is invoked. With `delegate`, the tool
   result tells the requesting agent to send the reviewer a prepared
   message. With `exec`, a configured command is run (for example a phone
   notification with approve and reject choices for a human reviewer). With
   no reviewer channel, the result says a reviewer has to run
   `agent-secrets triage list`.
3. **Review.** The reviewer runs
   `agent-secrets triage list|show|verify|approve|reject` (or the triage MCP
   tools). Approving:
   - refuses if the reviewer is the requester (by session identity, see
     below);
   - refuses to overwrite an existing entry with the final id, or an existing
     item at the final attributes, unless `--overwrite` is given;
   - stores each secret field at its final attributes (the requester's
     attributes, amended by the reviewer with `--id` and `--attr`, plus the
     self-describing ones), reads it back to check, and deletes the
     quarantined copy. The item describes itself, so discovery picks it up
     without a config entry;
   - prints the entry id and how to use it, never the value.
   Rejecting deletes the quarantined value and records the reason.
4. **Expiry.** Pending items older than `quarantine_ttl` are expired and
   their values deleted whenever the server or CLI opens the catalog (and by
   `agent-secrets triage gc`). Quarantined values with no pending record are
   deleted too. Decided records are removed once they're older than
   `quarantine_ttl`; the audit log keeps the history.
5. **Status.** The requester polls `request_secret(id)`, or is told by the
   reviewer.

Policy `deny` refuses all stores; `direct` approves at once and writes
straight to the final location (for single-user throwaway environments).

**Review material.** A pending record gives the reviewer what they need
without the value:
- the reason, and the intended use (which commands, APIs or hosts);
- the attributes approval would store it under, and how it would be looked
  up;
- a shape for each secret field: its length, its line count, the classes of
  character in it, and a match against well-known token prefixes (`ghp_`,
  `glpat-`, `sk-or-`, PEM headers and so on), so a wrong paste shows up.

The same details are in the reviewer's notification.

**Verify.** `agent-secrets triage verify <id> --env VAR[=field] -- <check>`
runs a check command, for example a call to the service's API, with the
pending value in an environment variable. It reports only the exit code and
throws the command's output away, so the reviewer can test a credential
against its service without copying it out of quarantine. It gives up after
`--timeout` (default 2m). Each check is recorded in the record: who ran it,
when, the program name, the variables set and the exit code.

**Session identity.** The server records who asked: the MCP client's name,
plus `$AGENT_SECRETS_SESSION`, or else the first set variable from
`identity_env` and `CLAUDE_CODE_SESSION_ID`, or else the user and parent
process id. Approvals and rejections record the reviewer and the time. The
self-approval check compares these identities, ignoring the client name. It
is **advisory only**: a session can set `AGENT_SECRETS_SESSION` to anything
and so approve its own request. That is in keeping with the non-goals above.
The check stops accidents, and the record and the audit log show who did
what. It is not a control.

## Audit

Every resolution, use, request, store and triage action is appended to
`<state_dir>/audit.jsonl`: time, session, action, query, entry id, types,
backend, recipe, the program run, outcome. Never values or command output.

## Implementation

- Go, one static binary (`agent-secrets`, built without CGO) with
  subcommands: `mcp` (stdio server, `--role agent|triage`), `list`, `find`,
  `exec`, `get`, `git-credential`, `request`, `status`, `store`,
  `types list|define`, `triage list|show|approve|verify|reject|gc` and
  `check-config`.
- Structure follows golang-template:
  - `cmd/agent-secrets/main.go` is a stub that calls
    `pkg/entrypoints/agent_secrets.Entrypoint(ctx, args)`.
  - The CLI is built with kong (via kongutil), logging with zap and logutil,
    file access with afero and pathlib, and YAML with `go.yaml.in/yaml/v4`.
  - The build imports `magebuild` (`go run mage.go binary|test|lint|style`).
  - One deviation from the template: it loads its config from the working
    directory by default, but this server must not, so the default comes
    from the XDG and `/etc` search path above. Kong's automatic environment
    variables for flags are turned off for the same reason.
  - Logs always go to stderr, because stdout carries the MCP stdio protocol.
- Libraries: the official MCP Go SDK (`github.com/modelcontextprotocol/go-sdk`)
  and `github.com/godbus/dbus/v5` (pure Go) for the Secret Service.
- Packages: `pkg/types` (taxonomy, projections), `pkg/catalog` (discovery
  rules, resolution), `pkg/backend` (interface, `libsecret`, `memory`),
  `pkg/recipe`, `pkg/channel`, `pkg/triage`, `pkg/broker` (the shared logic
  behind the CLI and the MCP server), `pkg/identity`, `pkg/audit`,
  `pkg/mcpserver`.
- Licence: Apache-2.0.
- Prototype scope: config loading, built-in types and resolution, the
  libsecret backend (enumerate + get + store), the `env`/`file`/`stdin`/
  `git-credential`/`value` recipes, the `exec` and `delegate` channels,
  triage, and the MCP tools above. `elicitation` and further backends
  follow.

## Decisions

1. **Fallback trigger:** fall back whenever no entry of the more specific type
   matches the service, all the way to `opaque`. Pinning a type turns this off
   for that type.
2. **`run_with_secret` and the CLI:** both are kept. The CLI covers almost
   everything; the tool is for clients without a shell.
3. **`get_secret_value`:** kept, but off unless the entry or backend sets
   `value_allowed`. A refusal names the recipes that are allowed.
4. **Language and layout:** Go, following golang-template.

## Prototype status

Built and tested:
- the catalog, with discovery rules, hand-declared entries, self-describing
  items, ask-only and hidden items, and unmatched items as `opaque`;
- types, with fallback and projection, configured types, and types created
  at runtime and stored in the backend;
- the libsecret, memory and generic exec backends;
- the env, file, stdin, git-credential and value recipes;
- the delegate and exec channels, including exec channels that return the
  answer for the server to store;
- store triage, with quarantine, review material, verify, no self-approval,
  no overwrite without `--overwrite`, and expiry;
- the audit log, every MCP tool, and the CLI.

Not built yet:
- URL-mode elicitation;
- input validation in channels, such as a regex the supplied value must
  match;
- the `env`/`file` backends and native backends beyond libsecret;
- a `types.d/` home for created types when no backend can hold them;
- backend-provided recipe modes;
- recipes beyond the built-in types' env, file and stdin defaults, such as an
  `MC_HOST_<alias>` variable for `s3-credentials` or an HTTP header recipe
  for `oauth-token` and `api-token`.
