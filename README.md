# agent-secrets

An MCP server and CLI that gives coding agents one consistent way to find,
use, request and store secrets, whatever machine they run on.

Agent sessions keep asking people for credentials that are already stored,
because nothing tells them where secrets live or how to use them. With
agent-secrets, a session can instead:

- **discover** what's stored: a catalog of typed secrets, listing metadata
  and never values;
- **use** a secret through a recipe for its type: environment variables or
  private temporary files for a single command, a git credential helper,
  stdin, or the raw value where the environment allows it;
- **request** a missing secret from a person or a delegate agent, instead of
  asking in chat;
- **propose storing** a new secret, such as a freshly generated token. It is
  quarantined and reviewed before anything can use it;
- **define new types** when none of the built-in ones fits.

## Design intent: an interface, not a security boundary

agent-secrets changes how agents behave. It does not isolate secrets from
them.

- **It runs as the agent's own user.** It reads the same stores the agent
  could read directly, and doesn't try to stop a determined or
  prompt-injected agent from reaching a value.
- **Stronger protection belongs to the backends behind it.** Placeholder
  tokens, credential-injecting proxies, hardware confirmation and brokers
  under another UID are all candidates. The interface gives them a common
  shape; it doesn't replace them.
- **Some cheap measures are included anyway, to prevent accidents:**
  - values never go on command lines;
  - command output is scrubbed: over MCP always, and from
    `agent-secrets exec` whenever it isn't going to a terminal (so an agent's
    shell gets it scrubbed, and a person at a terminal gets the command's own
    output, prompts and colour). Scrubbing replaces secret values, common
    encodings of them, any run of 12 or more characters of a long value
    (truncated tokens), and each setting of a multi-line value such as a
    config file. Text that a multi-line secret shares with ordinary output,
    such as a URL, can be blanked too; that is the safer way to fail;
  - the git credential helper answers only for HTTPS remotes;
  - types created at runtime can't set variables that change how programs
    run, such as `PATH` or `LD_PRELOAD`;
  - configuration is never read from the working directory, so a checked-out
    repository can't redirect recipes or approvals;
  - store requests are reviewed before they're stored.
- **The checks between sessions are advisory.** A session cannot approve its
  own store request, but session identity can be set from the environment.
  The check catches mistakes and leaves an audit trail; it isn't access
  control.

Treat it like a well-labelled key cabinet, not a safe. If you need a boundary
between an agent and a credential, put it in the backend.

## Architecture

```mermaid
flowchart LR
    agent["Coding agent"]
    reviewer["Reviewer<br/>(person or triage agent)"]
    human["Person or delegate agent<br/>who can supply secrets"]

    subgraph as["agent-secrets"]
        direction TB
        front["MCP server / CLI"]
        broker["Broker"]
        catalog["Catalog<br/>types, fallback, discovery rules"]
        recipes["Recipes<br/>env, file, stdin, git-credential"]
        channels["Channels<br/>delegate, exec"]
        triage["Triage<br/>quarantine, verify, approve"]
        audit[("Audit log<br/>no values")]
    end

    subgraph be["Backends"]
        libsecret[("Secret Service<br/>GNOME Keyring, KeePassXC")]
        execbe[("Exec adapter<br/>pass, Vault, 1Password, any CLI")]
    end

    agent -- "find, run, request, store" --> front
    reviewer -- "triage tools" --> front
    front --> broker
    broker --> catalog
    broker --> recipes
    broker --> channels
    broker --> triage
    broker --> audit
    catalog -- "labels and attributes only" --> be
    recipes -- "value for one command" --> be
    triage -- "quarantined value" --> be
    channels -- "ask" --> human
```

- **Catalog.** Built from backend metadata (labels and attributes, never
  values) and the configuration's discovery rules. It gives every secret a
  type, a service and an id.
- **Broker.** Resolves a reference to one entry, following type fallbacks,
  and either runs a recipe or explains how to use the entry.
- **Recipes.** Deliver a value to a single command and clean up afterwards.
- **Channels.** Carry requests for missing secrets, and notices of pending
  reviews, to whoever can act on them.
- **Triage.** Holds proposed secrets in quarantine until a reviewer approves
  or rejects them.

[docs/design.md](docs/design.md) has the full design.

## Quick start

1. **Build it.** This needs Go; the toolchain version it asks for is
   downloaded automatically.

   ```sh
   go run mage.go binary      # builds into bin/ and links ./agent-secrets
   ```

2. **Put `agent-secrets` on your `PATH`.**
3. **Write a configuration file.** Put it at
   `~/.config/agent-secrets/config.yaml` or `/etc/agent-secrets/config.yaml`,
   starting from [examples/config.yaml](examples/config.yaml).
   - `$AGENT_SECRETS_CONFIG` overrides the location.
   - Drop-in files in a `config.d/` directory next to the main file are
     merged in.
4. **Check what it finds.**

   ```sh
   agent-secrets check-config
   agent-secrets list
   ```

5. **Register the MCP server with your agent.** For example, for Claude Code:

   ```sh
   claude mcp add --scope user agent-secrets -- agent-secrets mcp
   ```

   - The server's instructions tell the agent to look here before asking for
     a credential.
   - Only a session that reviews store requests should run
     `agent-secrets mcp --role triage`, which adds the triage tools.

## Using it

### References

A secret is named by a reference:

| Form | Meaning |
|---|---|
| `TYPE@SERVICE` | The best match of that type for a service, e.g. `github-pat@github.com` |
| `TYPE#ID` | A specific entry, used as that type |
| `#ID` | A specific entry, as its own type |
| `@SERVICE` | Whatever is stored for a service, of any type |
| `TYPE` | The only entry of that type |

### CLI

```sh
# Use, for one command, without printing the value. No lookup is needed
# first: a miss, an ambiguity or an ask-only secret fails with the next step.
agent-secrets exec github-pat@github.com -- gh pr list
agent-secrets exec @github.com -- gh pr list   # whatever is stored for github.com
agent-secrets exec '#s3/backups' -- rclone ls :s3:backups/
agent-secrets exec --recipe file tls-client-cert@api.example.com -- \
    sh -c 'curl --cert "$TLS_CERT_FILE" --key "$TLS_KEY_FILE" https://api.example.com/'
git -c credential.helper= -c credential.helper='!agent-secrets git-credential' push

# Discover
agent-secrets list                              # id, type, service, description
agent-secrets list --backend pass vpn office    # filters: every word must match
agent-secrets find github-pat@github.com        # which entry, and the variables it sets
agent-secrets find -v github-pat@github.com     # in full, with backend attributes

# Request a missing secret, or propose storing a new one
agent-secrets request --type api-token --service api.example.com --reason "deploy hook"
agent-secrets store --type api-token --service api.example.com --reason "generated by setup" < token.txt

# Review (for whoever reviews store requests)
agent-secrets triage list
agent-secrets triage show ID
agent-secrets triage verify ID --env API_TOKEN -- ./check-token.sh
agent-secrets triage approve ID
agent-secrets triage reject ID --reason "wrong account"
agent-secrets mark ID --broken --note "revoked"   # or --clear
agent-secrets mark ID --ask-only "use it through the proxy"

# Types
agent-secrets types list
agent-secrets types define my-type.yaml --reason "..."
```

### MCP tools

Agents with a shell rarely need a tool: the server's instructions tell them
to run `agent-secrets exec TYPE@SERVICE -- <command>` directly. The tools
cover clients without a shell, and the cases where something is missing.

| Tool | Purpose |
|---|---|
| `find_secret` | Resolve a type and service, or an id, to an entry and the variables it sets; with no arguments, list what is stored, filtered by `query` (words), `type`, `service` or `backend`. Lists are paged (40 entries by default, `limit` and `offset`), with a `total` and counts by backend and type, so their size doesn't grow with the store. Compact by default, `verbose` for everything. Never returns values. |
| `run_with_secret` | Run one command (an argv list, no shell) with a secret. Output is scrubbed. |
| `get_secret_value` | Return the raw value, only for backends or entries with `value_allowed: true`. |
| `request_secret` | Ask for a missing secret; with an `id`, check whether it has arrived. |
| `store_secret` | Propose storing a new secret, for review. |
| `secret_types` | List types; with `define`, propose a new one. `verbose` adds the environment's backends, channels and store policy. |
| `triage_list`, `triage_verify`, `triage_approve`, `triage_reject`, `triage_mark` | Review proposals, and mark entries broken (with `--role triage` only). `triage_verify` runs a check command with the pending value and returns only its exit code. |

## Types and fallback

Every secret has a type, such as `github-pat`, `s3-credentials` or
`tls-client-cert`. A type defines the secret's fields, its default recipes,
and the more generic types it can stand in for.

- **Ask for the most specific type that fits.** If nothing of that type is
  stored for the service, resolution walks the type's fallbacks towards more
  generic types, ending at `opaque`. For example, `github-pat` falls back to
  `git-host-credential`, then `api-token`, then `username-password`, then any
  untyped item stored for that host.
- **A specific secret also answers generic requests.** It is projected onto
  the generic type's fields: a stored `github-pat` serves
  `api-token@github.com`.
- **Every answer says how it was found:** the type it was issued as, the
  entry, and the fallback path taken.
- **Ambiguity is an error, never a guess.** Two equally good matches give an
  error that lists both. Two exceptions, both about entries that aren't
  equally good:
  - for a service alone (`@github.com`), an entry of a more specific type
    wins over one for the same account that it can stand in for, such as a
    GitHub PAT over the git credential for github.com;
  - an entry marked broken loses to a working one.
- **Types come from three places:**
  - the built-in set (`agent-secrets types list`);
  - the environment's configuration;
  - agents at runtime (`secret_types` with `define`). These are reviewed like store requests
    and kept in the backend alongside the secrets.

  Custom type names need a domain-style prefix, such as
  `example.com/bmc-login`.

## Requesting and storing

- **Requests** go out through the channels configured for them, tried in
  order:
  - `delegate` gives the calling agent a prepared message to pass on, for
    example to an agent that manages secrets;
  - `exec` runs a configured command, for example one that prompts a person
    on their phone or in a terminal, and reads the outcome from its exit
    code (0 done, 3 declined, 4 expired). The command either stores the
    answer itself (`stores: true`) or prints it for agent-secrets to store
    in `store.backend` (`returns: value` for the type's one secret field,
    `returns: json` for an object of fields). The person who answered is
    its reviewer, so a returned answer is stored at once, at the request's
    attributes, and never reaches the agent. `{fields...}` expands to the
    fields to ask for, as `NAME[?][:secret]`:

    ```yaml
    channels:
      phone:
        kind: exec
        returns: json
        command: [sh, -c, 't=$1; shift; for f; do set -- "$@" -f "$f"; shift; done; exec voodoo ask -k form -t 25m "$t" "$@"', sh, "{title}", "{fields...}"]
    ```
- **Store requests** are never written directly:
  1. The value is quarantined in the backend under separate attributes.
  2. A record of the request, without the value, waits for review. It shows
     the value's shape (length, character classes, known token prefixes), the
     intended use, and the attributes it would be stored under.
  3. The reviewer can run a check command against the pending value
     (`triage verify`), then approves or rejects it.
  4. Approval refuses to overwrite an existing secret unless told to, and
     reads the value back before it removes the quarantined copy.
  5. Unreviewed requests expire after a configurable TTL (7 days by default).

### Marking secrets broken or ask-only

A `status` rule marks entries, chosen by id pattern or by their items'
attributes, as broken or adds a note. They are still listed and usable, with
the note shown in `list` and `find` and printed as a warning on `exec`, so an
agent doesn't spend a debugging cycle on a token known to be revoked.

```yaml
catalog:
  status:
    - id: "home-assistant/*"
      broken: true
      note: "Token revoked; not replaced."
```

A reviewer who finds a dead secret can mark it without editing the
configuration, with `agent-secrets mark ID --broken --note "..."` (or the
`triage_mark` tool), and remove the mark with `--clear`. `ID` is the
catalog id, with or without a leading `#`. Unlike a broken mark,
`--ask-only "..."` makes the entry listed but not usable, with that note on
what to do instead.
Marks are kept in the state directory and override status rules for their
entry.

### Credentials that something else adds

Some credentials are never handed to programs: an HTTPS proxy adds them to
requests itself. A discovery rule with an `ask_only` note lists them, with a
type and service, so an agent that asks for one is told how to use it
instead of requesting a secret that already exists. The exec backend can
list them without a `get` command:

```yaml
backends:
  proxy:
    kind: exec
    commands:
      # Tab-separated name and host, joined as name@host.
      list: [sh, -c, "my-proxy credentials | cut -f1,2 --output-delimiter=@"]
    key_pattern: '^(?P<name>[^@]+)@(?P<host>.+)$'
catalog:
  discover:
    - backend: proxy
      match: {name: "*"}
      type: api-token
      service: "{host}"
      id: "proxy/{name}"
      ask_only: "The proxy adds this credential to HTTPS requests to {host}: call it without one."
```

For a single entry, `ask_only` also works as a mark
(`agent-secrets mark ID --ask-only "..."`) or on an entry declared in
`catalog.entries`, with no rule needed:

```yaml
catalog:
  entries:
    - id: legacy/db
      type: username-password
      service: db.example.com
      backend: keyring
      fields:
        password: {attributes: {service: legacy-db}}
        username: {value: app}
      ask_only: "Ask the DBA for access."
```

## Backends

| Backend | Status | Notes |
|---|---|---|
| `libsecret` | Working | The freedesktop Secret Service over D-Bus: GNOME Keyring, KeePassXC and others. Enumerates labels and attributes only. Stores runtime type definitions as items. |
| `files` | Working | One secret per file under a directory, such as `~/.secrets` or a mounted `/run/secrets`. Reads, lists, stores and deletes. |
| `memory` | Working | In-process, for tests. |
| `exec` | Working | Runs configured commands to get, list, **store** and delete, so any password manager or secrets CLI (`pass`, `gopass`, `op`, `bw`, `vault`, cloud secret managers) can be read from and stored to without new code. |
| Native Vault, 1Password, Bitwarden, cloud secret managers | Planned | |

The backend interface is in [pkg/backend/backend.go](pkg/backend/backend.go).

Any backend that can store can be `store.backend`, the one approved store
requests go to: `libsecret`, `files`, or an `exec` backend with a `store`
command.

### The files backend

```yaml
backends:
  files:
    kind: files
    path: ~/.secrets
    # Optional: named groups become attributes of each file's path.
    key_pattern: '^(?P<service>[^/]+)/(?P<user>[^/]+)$'
catalog:
  discover:
    - backend: files
      match: {service: "*", user: "*"}
      type: username-password
      service: "{service}"
      fields: {password: secret, username: "attr:user"}
```

- **Reading.** Each regular file is an item; its `key` attribute is its path
  under the directory. Files and directories whose names start with `.` are
  skipped. One trailing newline is not part of the value. Files over 1 MiB
  are refused.
- **Storing.** A stored value is written atomically, mode 0600, in a file
  named by `key` (a template like the exec backend's) or, without one,
  `<id or service>[/<field>]`. Type definitions and quarantined values go
  under `.agent-secrets/`. An existing file is never overwritten by a
  different item. Attributes that a file's name doesn't hold are recorded in
  `.agent-secrets-index.json` in the directory, which never holds values.

### The exec backend

For example, to use entries under `web/` in a `pass` store as logins:

```yaml
backends:
  pass:
    kind: exec
    commands:
      # Prints the value. Inside sh -c, use the environment, not placeholders.
      get: [sh, -c, 'pass show "$AGENT_SECRETS_KEY" | head -n 1']
      # Prints keys only, never values.
      list: [sh, -c, 'cd "${PASSWORD_STORE_DIR:-$HOME/.password-store}" && find web -name "*.gpg" | sed "s/\.gpg$//"']
    # Named groups become attributes of each listed key.
    key_pattern: '^web/(?P<service>[^/]+)/(?P<user>[^/]+)$'
catalog:
  discover:
    - backend: pass
      match: {service: "*", user: "*"}
      type: username-password
      service: "{service}"
      fields: {password: secret, username: "attr:user"}
```

- **Commands.** `get` is required, unless the backend only lists (see
  above). `list`, `store` (value on stdin) and `delete` add the matching
  capabilities.
- **No shell, no values in arguments.** Commands run directly, with a
  timeout (30s by default). Arguments are templates: `{key}` is the item's
  key and `{name}` an attribute. Values only pass on stdin and stdout.
- **Environment.** Each command also gets `AGENT_SECRETS_OP`,
  `AGENT_SECRETS_KEY`, `AGENT_SECRETS_REF` (attributes as JSON) and, for
  `store`, `AGENT_SECRETS_LABEL`, so one wrapper script can serve every
  operation.
- **Listing.** `list_format: keys` (the default) reads one key per line
  and applies `key_pattern`. `list_format: json` reads one
  `{"label": ..., "attributes": {...}}` object per line, for stores that
  keep their own metadata.
- **Storing.** See below.
- **Exit codes.** `not_found_exit` and `exists_exit` map a command's exit
  codes to "no such item" and "already exists".

#### Storing through exec

An exec backend with a `store` command stores secrets: approved store
requests, and type definitions, can go to any password manager. The value
arrives on the command's stdin, never in its arguments. The store has to
give back, when listing, the attributes an item was stored with, or
agent-secrets couldn't find it again. There are two ways:

- **`list_format: json`**, with a wrapper script that keeps each item's
  attributes (`AGENT_SECRETS_REF`) and prints them back when listing. Without
  a `key` template, keys are made from the attributes, as for the files
  backend. [docs/examples/pass-backend.sh](docs/examples/pass-backend.sh) is
  a complete one for `pass`, tested in the repository:

  ```yaml
  backends:
    pass:
      kind: exec
      commands:
        get: [/path/to/pass-backend.sh]
        list: [/path/to/pass-backend.sh]
        store: [/path/to/pass-backend.sh]
        delete: [/path/to/pass-backend.sh]
      list_format: json
  store:
    backend: pass
  ```

- **`key` and `key_pattern`**, when every attribute fits in the key, such as
  `key: "agent-secrets/{agent-secrets-service}/{agent-secrets-type}"`. A
  store whose attributes the key wouldn't give back is refused.

See [docs/design.md](docs/design.md) for the details.

## State and audit

`$XDG_STATE_HOME/agent-secrets/` (by default `~/.local/state/agent-secrets/`)
holds the following. Files are mode 0600, and none of them contain secret
values.

- `pending/`: store and type requests awaiting review. Their values wait in
  the backend, under quarantine attributes.
- `requests/`: requests for missing secrets.
- `audit.jsonl`: one line per action, without values or command output.

## Status

This is an early prototype. It works end to end with the Secret Service
backend on Linux, and with any store reachable through the exec backend. The pieces not built yet are listed under "Prototype status"
in [docs/design.md](docs/design.md).

## Development

```sh
go run mage.go test
go run mage.go lint
go run mage.go style       # `go run mage.go fmt` fixes formatting
```

- The tests don't touch your keyring.
- `AGENT_SECRETS_LIVE_KEYRING=1` also runs a test against the real Secret
  Service, using a throwaway item.

## Licence

Apache-2.0. See [LICENSE](LICENSE).
