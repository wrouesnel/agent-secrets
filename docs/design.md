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
  credential helper, a temp file, or the raw value.
- **Channel**: a way to reach a human or a delegate to supply a missing secret
  or review a store request.
- **Environment**: one configuration: which types it supports, which backends
  and channels it has, its catalog rules, and its store policy.

## Tool interface (MCP)

The server's MCP `instructions` say, in effect: *before asking the user for any
credential, token, password or key, call `find_secret` or `list_secrets`; if
it's missing, call `request_secret` instead of asking the user in chat.* That
instruction is the main behavioural change the project exists for.

| Tool | Input | Returns |
|---|---|---|
| `list_secrets` | optional `type`, `service`, `query` | Catalog entries: `id`, `type`, `service`, `description`, `backend`, available `recipes`, `notes`. Never values. Hidden entries are omitted; "ask-only" entries are listed with a note saying whom to ask. |
| `capabilities` | none | `version: 1`, the environment's supported types with their fallback chains, backends, recipes, request channels and the store policy. |
| `find_secret` | `type`, `service` (host or service name), optional `id` | The resolution result (below): the entry chosen, `requested_type`, `issued_type`, `fallback_path`, `backend`, and ready-to-run usage for each recipe. No value. |
| `run_with_secret` | `type`, `service`, optional `id`, `recipe`, `argv` (array), optional `cwd`, `timeout` | Runs one command with the secret delivered by the recipe and returns exit code, stdout and stderr, with exact occurrences of the value replaced by `[secret]`. No shell. |
| `get_secret_value` | `type`, `service`, optional `id`, `field` | The raw value, **only** if the entry or backend allows `value` delivery. Otherwise an error naming the recipes that are allowed. |
| `request_secret` | `type`, `service`, `reason`, optional `account`, `scopes`, `proposed_id` | A request id and status (`pending`, `delegated`, `stored`, `declined`, `expired`), plus what to tell the user or which agent was asked. |
| `store_secret` | `type`, `service`, `reason`, `fields` (values), optional `proposed_id`, `description`, `type_definition` | A pending id. The value is quarantined, not catalogued, until triage approves it (see "Store triage"). If `type` doesn't exist yet, `type_definition` is required and is reviewed with the value. |
| `list_types` | optional `query` | All types known here: built-in, configured and created, with fields, fallbacks, projections and recipes. |
| `define_type` | `name`, `description`, `fields`, `fallbacks` with projections, optional `recipes`, `reason` | The type, created or pending according to the type policy (see "Defining new types"). |
| `request_status` | `id` | Status of a request or store, and on completion the entry id and how to use it. |

Triage tools are registered only when the server is started with
`--role triage` (for the designated reviewer): `triage_list`,
`triage_approve(id, [final_id, attributes, overwrite])` and
`triage_reject(id, reason)`.

### The CLI

The agent usually wants the secret inside its *own* shell command (right
working directory, streaming output, long runs), not as a tool call. So
`find_secret` returns usage as `agent-secrets` CLI invocations that do the
lookup themselves:

```
agent-secrets exec github-pat@github.com -- gh pr list
agent-secrets exec --recipe file tls-client-cert@api.example.com -- curl --cert "$TLS_CERT_FILE" ...
git -c credential.helper='!agent-secrets git-credential' push
agent-secrets store --type api-token --service api.example.com --reason "..." < token.txt
```

A secret reference is `TYPE@SERVICE` or `#ID`. The CLI and MCP server share
one resolver and one config, so the answer is the same either way. The CLI is
also how the human or the triage agent administers the server (`list`,
`check-config`, `triage ...`).

## Type taxonomy and fallback

### Built-in types

| Type | Fields (`*` = secret) | Default recipes | Falls back to (ordered) |
|---|---|---|---|
| `github-pat` | `token*`, `username` | env `GH_TOKEN`, `GITHUB_TOKEN`; git-credential for github.com | `git-host-credential`, `api-token` |
| `gitlab-pat` | `token*`, `username` | env `GITLAB_TOKEN`; git-credential | `git-host-credential`, `api-token` |
| `forgejo-token` | `token*`, `username` | env `FORGEJO_TOKEN`, `GITEA_TOKEN`; git-credential | `git-host-credential`, `api-token` |
| `git-host-credential` | `username`, `password*` | git-credential | `username-password` |
| `s3-credentials` | `access-key-id*`, `secret-access-key*`, `endpoint`, `region`, `bucket` | env `AWS_*`, `AWS_ENDPOINT_URL`, `RCLONE_S3_*`, `MC_HOST_<alias>` | `aws-access-key` |
| `aws-access-key` | `access-key-id*`, `secret-access-key*`, `session-token*`, `region` | env `AWS_*` | none |
| `oauth-token` | `access-token*`, `refresh-token*`, `expiry` | env, header | `api-token` |
| `oauth-client` | `client-id`, `client-secret*`, `token-url`, `scopes` | env | none |
| `api-token` | `token*`, `header`, `scheme` | env `API_TOKEN` (renamable); `value` if allowed | none (generic root) |
| `username-password` | `username`, `password*` | env `USERNAME`/`PASSWORD` (renamable) | none (generic root) |
| `ssh-key` | `private-key*`, `passphrase*` | file (0600) + `SSH_KEY_FILE` | none |
| `tls-client-cert` | `cert`, `key*`, `ca` | files + `TLS_CERT_FILE`, `TLS_KEY_FILE` | none |
| `passphrase` | `secret*` | stdin or env | none |
| `opaque` | any | env per field (`<ID>_<FIELD>`), file | none (the universal last resort) |

Every chain implicitly ends at `opaque`, after the listed fallbacks, so the
fallback column above shows only the typed steps. People store things however
they store them: TLS certificates as base64 blobs, an SSH key as a single
"password" field, a token in a note. If a request for `tls-client-cert` for a
host finds no typed entry, but there is an untyped entry for that host, it's
returned with `issued_type: opaque`, its stored field names, any declared
`encoding` (`raw` or `base64`, which the `file` recipe decodes), and a note
that the agent has to work out the shape itself. Having the value in an
unexpected shape beats asking the human for something that's already stored.
An environment that doesn't want this pins the type.

Field names follow git's credential protocol, Kubernetes Secret types and the
cloud SDKs, as the prior-art survey recommends. Environments can define more
types in config. Custom types should use a domain-style prefix
(`example.com/deploy-key`), as Kubernetes does, to avoid clashing with future
built-ins.

Each fallback edge carries a **projection**: how the specific type's fields
map onto the generic type's fields. For example, `github-pat` →
`git-host-credential` maps `token` → `password` and `username` → `username`
(defaulting to `x-access-token`). Projections only go from specific to
generic, so they never have to invent a secret.

### Resolution

A request is `(T, S)`: type `T` for service or host `S`, optionally with an
entry `id`.

1. If `id` is given, that entry must exist, match `S`, and be of type `T` or
   of a more specific type that projects to `T`. Otherwise it's an error.
2. Otherwise, for each type `U` in `[T] + fallbacks(T)`, in order:
   a. collect entries of exactly type `U` that match `S`;
   b. if there are none, collect entries of a more specific type that projects
      down to `U` and match `S` (a stored `github-pat` answers a request for
      `git-host-credential` for github.com);
   c. exactly one candidate: answer with it; more than one: return an
      **ambiguity error** listing the candidates' ids; none: try the next `U`.
   d. after the listed fallbacks, try `opaque` entries that match `S`, under
      the same exactly-one rule.
3. Nothing matched: return `not_found`, with the `request_secret` call that
   would fill the gap. The server never prompts implicitly.

Rules:

- Fallback only goes from specific to generic, along the requested type's own
  declared list. Asking for `github-pat` may end up with a generic
  `api-token` for github.com, because `github-pat` lists it as a fallback and
  the answer says so. Asking for `api-token` may be answered by a stored
  `github-pat`, projected down. Nothing generic is ever presented *as* a more
  specific type.
- Types the environment doesn't list as supported are skipped. An environment
  can **pin** a type (`fallback: false`) so requests for it never fall back.
- Every answer includes `requested_type`, `issued_type`, `entry`, `backend`
  and `fallback_path` (the list of types tried), so the agent knows exactly
  what it got. Azure's credential chains show what happens when it doesn't.
- Service matching is exact on host or service name, with an optional
  per-entry `aliases` list. There is no wildcard or suffix matching in v1.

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
  ipmi-kg:  {secret: true, encoding: raw}
fallbacks:                          # existing, more generic types only
  - type: username-password
    project: {username: username, password: password}
recipes:
  env: {username: BMC_USER, password: BMC_PASSWORD, ipmi-kg: BMC_KG}
```

Validation is the same in every case:

- A definition can't replace a built-in type or one from config.
- Fallbacks may name only types that already exist.
- Every projection must fill all the target type's required fields from the
  new type's fields, and must map secret fields to secret fields.
- Fallback chains can't loop.
- `opaque` stays the implicit last step.

**Where created types live.** A backend that can hold metadata advertises
the `types` capability and stores definitions itself, so the type travels with
the secrets that use it. The libsecret backend stores each definition as an
item with attributes `agent-secrets-kind type`, `agent-secrets-type <name>`,
whose payload is the definition as JSON. That's not secret, but it's where
the keyring keeps data, and it means a second machine with the same keyring
gets the type too. A backend without that capability falls back to a
`types.d/` directory under the server's state directory. On load, the types
are layered: built-in, then config, then backend-defined. A name defined twice
at the same layer is an error, the same as an ambiguous secret.

**Self-describing items.** Anything stored through agent-secrets also carries
`agent-secrets-type`, `agent-secrets-service` and, for multi-field types,
`agent-secrets-field` attributes. Discovery recognises those without any
config rule, so a type created on one session is usable from every other
session straight away.

**Policy.** Defining a type adds metadata and stores no secret, but it does
change resolution: an entry of a new type that falls back to `api-token` can
now answer, or make ambiguous, generic `api-token` requests for its service.
So `types.create` in config is one of:

- `allow` (default): created at once and audited;
- `triage`: queued like a store and approved by the same reviewer;
- `deny`.

A `store_secret` for a type that doesn't exist yet must include the
definition. The two are reviewed and approved together, whatever
`types.create` says.

## Recipes

| Recipe | What happens | Where |
|---|---|---|
| `env` | Field values go into named env vars of one child process; names come from the type's defaults or the caller's `--env FIELD=VAR`. | CLI `exec`, `run_with_secret` |
| `git-credential` | `agent-secrets git-credential get` answers git's credential protocol for the matched host (git-host-credential or anything projecting to it). | git `credential.helper` |
| `file` | Each field is written to a 0600 file in a private temp dir; env vars hold the paths; the dir is removed when the child exits. | CLI `exec`, `run_with_secret` |
| `stdin` | The value is piped to the child's stdin. | CLI `exec`, `run_with_secret` |
| `value` | The raw value is returned. Off unless the entry or backend allows it. | `get_secret_value`, CLI `get` |

**Backend-provided modes.** A backend can advertise extra recipes for some or
all of its entries, for example `proxy` (the backend returns a placeholder
plus `HTTPS_PROXY` settings and injects the real value in transit), or
`wrapper` (run the command through an existing tool such as `op run` or a
site script). These appear in `list_secrets` and `find_secret` like any other
recipe, and the server passes them through without knowing how they work.

## Backend interface

Go interface (simplified):

```go
type Backend interface {
    Name() string
    Caps() Caps // Enumerate, Store, Delete, ValueAllowed, Types, ExtraRecipes

    // Get reads one field. ref is the backend-specific locator from the
    // catalog entry (keyring attributes, a pass path, an op:// URI, ...).
    Get(ctx context.Context, ref Ref) (Secret, error)

    // Optional, by Caps:
    Enumerate(ctx context.Context) ([]Item, error) // metadata only, never values
    Types(ctx context.Context) ([]TypeDef, error)  // created types it holds (Caps.Types)
    DefineType(ctx context.Context, t TypeDef) error
    Store(ctx context.Context, ref Ref, label string, value Secret) error
    Delete(ctx context.Context, ref Ref) error
    Recipe(ctx context.Context, name string, e *Entry, cmd *Command) error // extra modes
}
```

`Secret` is a byte slice wrapper that is zeroed after use and has no
`String()` method, so it can't end up in a log by accident.

Planned backends:

- **`libsecret`** (first): the freedesktop Secret Service over D-Bus.
  Enumeration reads only item labels and attributes, never secrets (and the
  implementation must never shell out to `secret-tool search`, which prints
  values). Items that differ only in a `field` attribute are grouped into
  one multi-field entry.
- **`exec`**: a generic adapter that runs configured commands for get, store
  and list, so `pass`, `gopass`, `op read`, `bw get`, `vault kv get`,
  `aws secretsmanager get-secret-value` and similar can be added in config
  without new code. Native backends can follow where it's worth it.
- **`env`/`file`**: values already in the server's environment or in files
  (CI runners, systemd credentials).

### Channels (for `request_secret` and triage notifications)

```go
type Channel interface {
    Name() string
    // Request asks for a secret. The channel either stores it itself
    // (Result.Stored with the backend ref), hands it back for the server to
    // store, or delegates (Result.Delegated with a message for the agent).
    Request(ctx context.Context, r Request) (Result, error)
}
```

- **`exec`**: runs a configured command with the request's label, title,
  body, validation regex and target attributes as arguments, and reads the
  outcome from its exit code (for example a phone-prompt or tmux-prompt
  script that stores the answer itself).
- **`delegate`**: returns a ready-made handoff message and a recipient (a
  named agent, such as a secret-manager session, or "the user") for the
  *calling agent* to send. This keeps the server free of any specific
  messaging system, and suits environments where a person or agent validates
  each credential before storing it.
- **`elicitation`**: MCP URL-mode elicitation, where the client supports it.
  The server serves a one-time local page and stores what's submitted there.
  This comes later; the client capability check happens at request time, and
  the next configured channel is used when the client lacks it.

The environment lists channels in order of preference, and can choose
differently by type (for example, delegate everything except plain API
tokens).

## Configuration

YAML, read from `$AGENT_SECRETS_CONFIG`, then
`$XDG_CONFIG_HOME/agent-secrets/config.yaml`, then
`/etc/agent-secrets/config.yaml`, plus `*.yaml` drop-ins in a sibling
`config.d/`, merged in lexical order. Never from the working directory.

```yaml
version: 1
environment: example-host

types:
  supported: [github-pat, gitlab-pat, forgejo-token, git-host-credential,
              s3-credentials, aws-access-key, api-token, username-password, opaque]
  pin: []                          # types that must not fall back
  create: allow                    # allow | triage | deny, for runtime-created types
  define:                          # environment-specific types
    example.com/bmc-login:
      fields: {username: {}, password: {secret: true}, ipmi-kg: {secret: true}}
      fallbacks: [username-password]

backends:
  keyring:
    kind: libsecret
    collection: login
    value_allowed: false

catalog:
  # Discovery: enumerate backends and turn matching items into entries.
  discover:
    - backend: keyring
      match: {service: github-pat}
      type: github-pat
      service: github.com
      id: github
      description: "GitHub PAT for the account in `user`; scopes repo, workflow, packages"
      fields: {token: "@secret", username: "@attr:user"}
    - backend: keyring
      match: {protocol: https, server: "*"}  # entries written by git's libsecret helper
      type: git-host-credential
      service: "@attr:server"
      id: "git-@attr:server-@attr:user"
      fields: {password: "@secret", username: "@attr:user"}
    - backend: keyring
      match: {service: s3}
      group_by: [service, host, bucket]   # one entry per bucket; `field` picks the part
      type: s3-credentials
      service: "@attr:host"
  # Entries that discovery can't infer, declared by hand.
  entries: []
  # Never listed or used.
  hide:
    - {backend: keyring, match: {application: "*"}}
  # Listed, but not usable through recipes; the note tells the agent whom to ask.
  ask_only:
    - match: {service: gpg-passphrase}
      note: "Used only by the signing helper. Ask the secret manager."

channels:
  secret-manager:
    kind: delegate
    to: secret-manager                 # agent name the calling agent should message
  phone:
    kind: exec
    command: [ask-secret, -b, "{body}", "{label}", "{title}", "{attrs...}"]

request:
  channels: [secret-manager]           # in order; first that accepts wins
  # by_type: {api-token: [phone, secret-manager]}

store:
  policy: triage                       # triage | deny | direct
  backend: keyring                     # where approved items go
  quarantine_ttl: 7d
  reviewer:
    channel: secret-manager            # who reviews; delegate or exec
```

`agent-secrets check-config` validates the file, prints the resolved catalog
(metadata only) and lists items that matched no rule, so gaps in the rules
show up.

## Store triage flow

Storing is rare and high-impact, so `store_secret` (or `agent-secrets store`,
which reads the value from stdin so it needn't pass through the model) never
writes a catalogued entry directly when the policy is `triage`:

1. **Quarantine.** The value goes into the store backend under quarantine
   attributes (`agent-secrets pending`, `id <pending-id>`), not its final
   ones. Metadata (requester, reason, type, service, proposed id and
   attributes, time) goes into
   `$XDG_STATE_HOME/agent-secrets/pending/<id>.json`, mode 0600, with no
   values in it.
2. **Notify.** The reviewer channel is invoked. With `delegate`, the tool
   result tells the requesting agent to send the reviewer a prepared
   message. With `exec`, a configured command is run (for example a phone
   notification with approve and reject choices for a human reviewer).
3. **Review.** The reviewer runs `agent-secrets triage list|show|approve|reject`
   (or the triage MCP tools). Approving:
   - refuses if the reviewer is the requester (by session identity, see
     below);
   - refuses to overwrite an existing item at the final attributes unless
     `--overwrite` is given;
   - moves the value to its final attributes (as proposed, or amended by the
     reviewer), deletes the quarantined copy, and adds a catalog entry if no
     discovery rule already covers it;
   - prints the entry id and how to use it, never the value.
   Rejecting deletes the quarantined value and records the reason.
4. **Expiry.** Pending items older than `quarantine_ttl` are deleted on the
   next server or CLI start (and by `agent-secrets triage gc`). Rejected and
   expired records keep their metadata for the audit log only.
5. **Status.** The requester polls `request_status(id)`, or is told by the
   reviewer.

Policy `deny` refuses all stores; `direct` writes straight to the final
location (for single-user throwaway environments).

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
against its service without copying it out of quarantine. Each check is
recorded in the record: who ran it, when, the command and the exit code.

**Session identity.** The server records who asked: the MCP client's name,
plus `$AGENT_SECRETS_SESSION`, or else a configurable list of variables that
identify sessions, with `CLAUDE_CODE_SESSION_ID` by default. Approvals and
rejections record the reviewer and the time. The self-approval check compares
these identities. It is **advisory only**: a session can set
`AGENT_SECRETS_SESSION` to anything and so approve its own request. That is
in keeping with the non-goals above. The check stops accidents, and the
record and the audit log show who did what. It is not a control.

## Audit

Every resolution, use, request, store and triage action is appended to
`$XDG_STATE_HOME/agent-secrets/audit.jsonl`: time, session, tool, entry id,
types, backend, recipe, outcome. Never values or command output.

## Implementation

- Go, one static binary (`agent-secrets`, built without CGO) with
  subcommands: `mcp` (stdio server), `exec`, `git-credential`, `get`, `store`,
  `list`, `find`, `check-config`, `triage`.
- Structure follows `github.com/wrouesnel/golang-template`:
  - `cmd/agent-secrets/main.go` is a stub that calls
    `pkg/entrypoints/agent_secrets.Entrypoint(ctx, args)`.
  - The CLI is built with kong (via kongutil), logging with zap and logutil,
    file access with afero and pathlib, and YAML with `go.yaml.in/yaml/v4`.
  - The build imports `magebuild` (`go run mage.go binary|test|lint|style`).
  - One deviation from the template: it loads its config from the working
    directory by default, but this server must not, so the default comes
    from the XDG and `/etc` search path above.
  - Logs always go to stderr, because stdout carries the MCP stdio protocol.
- Libraries: the official MCP Go SDK (`github.com/modelcontextprotocol/go-sdk`)
  and `github.com/godbus/dbus/v5` (pure Go) for the Secret Service.
- Packages: `pkg/types` (taxonomy, projections), `pkg/catalog` (discovery
  rules, resolution), `pkg/backend` (interface + `libsecret`, `exec`),
  `pkg/recipe`, `pkg/channel`, `pkg/triage`, `pkg/audit`, `pkg/mcpserver`.
- Licence: Apache-2.0.
- Prototype scope: config loading, built-in types and resolution, the
  libsecret backend (enumerate + get + store), `env`/`file`/`git-credential`/
  `value` recipes, the `exec` and `delegate` channels, triage, and the MCP
  tools above. `elicitation`, the generic `exec` backend and other backends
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
- the catalog, with discovery rules, self-describing items, ask-only and
  hidden items;
- types, with fallback and projection, configured types, and types created
  at runtime and stored in the backend;
- the libsecret backend;
- the env, file, stdin, git-credential and value recipes;
- the delegate and exec channels;
- store triage, with quarantine, no self-approval, no overwrite without
  `--overwrite`, and expiry;
- the audit log, every MCP tool, and the CLI.

Not built yet:
- URL-mode elicitation;
- the generic `exec` backend and other backends;
- a `types.d/` home for created types when no backend can hold them;
- backend-provided recipe modes.

