// Package mcpserver exposes the broker as MCP tools over stdio.
package mcpserver

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/wrouesnel/agent-secrets/pkg/broker"
	"github.com/wrouesnel/agent-secrets/pkg/catalog"
	"github.com/wrouesnel/agent-secrets/pkg/identity"
	"github.com/wrouesnel/agent-secrets/pkg/recipe"
	"github.com/wrouesnel/agent-secrets/pkg/secret"
	"github.com/wrouesnel/agent-secrets/pkg/triage"
	"github.com/wrouesnel/agent-secrets/pkg/types"

	logutil "github.com/wrouesnel/go.logutil"
	"github.com/yuseferi/zax/v2"
	"go.uber.org/zap"
)

// Instructions tell agents how to use secrets in as few steps as
// possible: with a shell, the common case is a single exec.
const Instructions = `agent-secrets is this environment's interface to secrets: tokens, passwords, API keys, cloud credentials, certificates. Never ask the user for a credential before trying it: it is probably stored here.

With a shell, just run your command through it; no lookup first:
  agent-secrets exec TYPE@SERVICE -- <command> [args...]   e.g. agent-secrets exec github-pat@github.com -- gh pr list
  agent-secrets exec '#ID' -- <command>                    a specific entry
  agent-secrets exec @SERVICE -- <command>                 whatever is stored for that service
The secret arrives in the type's usual variables (GH_TOKEN, AWS_ACCESS_KEY_ID, ...). Ask for the most specific type that fits; it falls back to more generic types by itself. If it fails, the error says the next step (pick an id, ask whom, or request it). An entry can be ask-only: it exists but can't be used here, and its note says what to do instead (such as calling the API through a proxy that adds the credential); follow the note, don't request it. An entry marked broken still runs, with a warning; prefer what its note names (an entry id is used as '#ID').

Without a shell, use run_with_secret. find_secret shows the variables a secret sets; with no type, service or id it lists what is stored, a page at a time: narrow it with query (words), type, service or backend rather than paging through everything. Don't print values, and don't put them on command lines or in files you keep.

If nothing is stored, call request_secret instead of asking the user in chat, and follow what it returns. To keep a secret you created (such as a newly generated token), store it for review: with a shell, agent-secrets store --type TYPE --service SERVICE --reason "..." < file keeps the value out of your context; otherwise call store_secret. secret_types lists and defines types.`

// Server wraps a broker.
type Server struct {
	mu     sync.Mutex
	b      *broker.Broker
	triage bool
}

// New returns a server; with triageRole the review tools are registered too.
func New(b *broker.Broker, triageRole bool) *Server {
	return &Server{b: b, triage: triageRole}
}

// with runs fn with a fresh catalog and the caller's identity. Each call
// gets its own copy of the broker, and the lock covers only the refresh, so
// a long-running command or request doesn't hold up other calls.
func (s *Server) with(ctx context.Context, req *mcp.CallToolRequest, fn func(ctx context.Context, b *broker.Broker) (any, error)) (*mcp.CallToolResult, any, error) {
	client := ""
	if req != nil && req.Session != nil {
		if p := req.Session.InitializeParams(); p != nil && p.ClientInfo != nil {
			client = p.ClientInfo.Name
		}
	}
	s.mu.Lock()
	b := *s.b
	b.Session = identity.Who(b.Cfg.IdentityEnv, client)
	fields := []zap.Field{zap.String("session", b.Session)}
	if req != nil && req.Params != nil {
		fields = append(fields, zap.String("tool", req.Params.Name))
	}
	ctx = zax.Set(ctx, fields)
	err := b.Refresh(ctx)
	s.mu.Unlock()
	if err != nil {
		return nil, nil, err
	}
	out, err := fn(ctx, &b)
	if err != nil {
		logutil.FromCtx(ctx).Debug("Tool call failed", zap.Error(err))
		return nil, nil, err
	}
	return nil, out, nil
}

// Tool inputs. Fields marked omitempty are optional.
type findIn struct {
	queryIn
	Query   string `json:"query,omitempty"   jsonschema:"when listing, words that must all appear (case-insensitive substrings) in an entry's id, type, service, description or backend"`
	Backend string `json:"backend,omitempty" jsonschema:"when listing, only entries from this backend"`
	Limit   int    `json:"limit,omitempty"   jsonschema:"when listing, the most entries to return (default 40, at most 200); the result's total and summary say what else matched"`
	Offset  int    `json:"offset,omitempty"  jsonschema:"when listing, skip this many entries, for the next page"`
	List    bool   `json:"list,omitempty"    jsonschema:"list matching entries instead of resolving one; the default when no type, service or id is given"`
	Verbose bool   `json:"verbose,omitempty" jsonschema:"include backend attributes, labels and every way to use the secret"`
}

// defaultListLimit keeps a listing's size bounded however many secrets
// there are; the result says how to see more.
const (
	defaultListLimit = 40
	maxListLimit     = 200
)

func (in findIn) filter() broker.Filter {
	return broker.Filter{Type: in.Type, Service: in.Service, Backend: in.Backend, Query: in.Query}
}

type queryIn struct {
	Type    string `json:"type,omitempty"    jsonschema:"the most specific secret type that fits, such as github-pat, s3-credentials, api-token (see secret_types)"`
	Service string `json:"service,omitempty" jsonschema:"host or service name, such as github.com"`
	ID      string `json:"id,omitempty"      jsonschema:"a specific catalog entry id, to choose between ambiguous matches"`
	Account string `json:"account,omitempty" jsonschema:"only entries for this username or account"`
}

func (q queryIn) query() catalog.Query {
	return catalog.Query{Type: q.Type, Service: q.Service, ID: q.ID, Account: q.Account}
}

type runIn struct {
	queryIn
	Argv           []string          `json:"argv"                      jsonschema:"the command and its arguments; no shell is used"`
	Recipe         string            `json:"recipe,omitempty"          jsonschema:"env (default), file or stdin"`
	Env            map[string]string `json:"env,omitempty"             jsonschema:"extra variables: VAR -> field name or {field} template"`
	StdinField     string            `json:"stdin_field,omitempty"     jsonschema:"for the stdin recipe, which field to pipe"`
	Cwd            string            `json:"cwd,omitempty"             jsonschema:"working directory"`
	TimeoutSeconds int               `json:"timeout_seconds,omitempty" jsonschema:"default 300"`
}

type valueIn struct {
	queryIn
	Field string `json:"field,omitempty" jsonschema:"which field; needed when the type has more than one secret field"`
}

type requestIn struct {
	ID         string   `json:"id,omitempty"          jsonschema:"check an earlier request (r-...) or a pending store or type (p-..., t-...) instead of making one"`
	Type       string   `json:"type,omitempty"        jsonschema:"the secret type needed"`
	Service    string   `json:"service,omitempty"     jsonschema:"host or service it is for"`
	Reason     string   `json:"reason,omitempty"      jsonschema:"why it is needed, shown to whoever provides it"`
	Use        string   `json:"use,omitempty"         jsonschema:"what you will do with it: which commands, APIs or hosts"`
	Account    string   `json:"account,omitempty"     jsonschema:"account or username it should belong to"`
	Scopes     []string `json:"scopes,omitempty"      jsonschema:"permissions or scopes it needs"`
	ProposedID string   `json:"proposed_id,omitempty" jsonschema:"catalog id to give it"`
}

type storeIn struct {
	Type           string            `json:"type"                      jsonschema:"secret type; if it doesn't exist yet, also send type_definition"`
	Service        string            `json:"service"                   jsonschema:"host or service it is for"`
	Reason         string            `json:"reason"                    jsonschema:"why it should be kept; the reviewer reads this"`
	Use            string            `json:"use,omitempty"             jsonschema:"what it will be used for: which commands, APIs or hosts; helps the reviewer"`
	Fields         map[string]string `json:"fields"                    jsonschema:"field values, such as {\"token\": \"...\"}"`
	ProposedID     string            `json:"proposed_id,omitempty"     jsonschema:"catalog id to give it"`
	Description    string            `json:"description,omitempty"     jsonschema:"what it is, for the catalog"`
	Attributes     map[string]string `json:"attributes,omitempty"      jsonschema:"extra backend attributes to store it under"`
	TypeDefinition *types.Def        `json:"type_definition,omitempty" jsonschema:"definition of a new type, reviewed together with the value"`
}

type typesIn struct {
	Query   string     `json:"query,omitempty"   jsonschema:"filter types by name or description"`
	Verbose bool       `json:"verbose,omitempty" jsonschema:"full definitions, plus this environment's backends, channels and store policy"`
	Define  *types.Def `json:"define,omitempty"  jsonschema:"create this type instead of listing: name (domain-style, such as example.com/thing), description, fields, fallbacks with projections, recipes"`
	Reason  string     `json:"reason,omitempty"  jsonschema:"with define, why the type is needed"`
}

type triageListIn struct {
	Status string `json:"status,omitempty" jsonschema:"pending (default), approved, rejected, expired or all"`
}

type approveIn struct {
	ID         string            `json:"id"`
	FinalID    string            `json:"final_id,omitempty"   jsonschema:"catalog id to store it as, instead of the proposed one"`
	Attributes map[string]string `json:"attributes,omitempty" jsonschema:"extra or replacement attributes"`
	Overwrite  bool              `json:"overwrite,omitempty"  jsonschema:"replace an existing entry with the same id or attributes"`
}

type verifyIn struct {
	ID             string            `json:"id"`
	Env            map[string]string `json:"env"                       jsonschema:"VAR -> field (empty for the only secret field)"`
	Argv           []string          `json:"argv"                      jsonschema:"check command; its output is discarded"`
	TimeoutSeconds int               `json:"timeout_seconds,omitempty"`
}

type markIn struct {
	ID      string `json:"id"                 jsonschema:"the entry's id"`
	Broken  bool   `json:"broken,omitempty"   jsonschema:"the secret is known not to work, such as a revoked token"`
	Note    string `json:"note,omitempty"     jsonschema:"shown with the entry in list and find, and on exec"`
	AskOnly string `json:"ask_only,omitempty" jsonschema:"make the entry listed but not usable here, with this note on what to do instead (such as: use the proxy that adds it)"`
	Clear   bool   `json:"clear,omitempty"    jsonschema:"remove the entry's mark"`
}

type rejectIn struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

func tool(name, desc string) *mcp.Tool { return &mcp.Tool{Name: name, Description: desc} }

// MCP builds the MCP server.
func (s *Server) MCP(version string) *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{Name: "agent-secrets", Version: version}, &mcp.ServerOptions{Instructions: Instructions})

	mcp.AddTool(srv, tool("find_secret", "Find the secret for a type and service (falling back to more generic types), or an entry by id, and show how to run a command with it. With no type, service or id, list what is stored: filter with query, type, service or backend; a long list comes a page at a time, with a total and counts by backend and type. Never returns values. With a shell you don't need this: agent-secrets exec TYPE@SERVICE -- <command> resolves by itself."),
		func(ctx context.Context, req *mcp.CallToolRequest, in findIn) (*mcp.CallToolResult, any, error) {
			return s.with(ctx, req, func(ctx context.Context, b *broker.Broker) (any, error) {
				if in.List || (in.Type == "" && in.Service == "" && in.ID == "") {
					if in.Verbose {
						return map[string]any{"entries": b.List(in.filter()), "problems": b.Catalog.Problems}, nil
					}
					limit := in.Limit
					if limit <= 0 {
						limit = defaultListLimit
					}
					limit = min(limit, maxListLimit)
					return b.ListCompact(in.filter(), limit, in.Offset), nil
				}
				if in.Verbose {
					return b.Find(in.query())
				}
				return b.FindCompact(in.query())
			})
		})

	mcp.AddTool(srv, tool("run_with_secret", "Run one command (argv, no shell) with a secret delivered by a recipe, and return its exit code and output, with the secret's value scrubbed from the output. With a shell, agent-secrets exec does the same in one step."),
		func(ctx context.Context, req *mcp.CallToolRequest, in runIn) (*mcp.CallToolResult, any, error) {
			return s.with(ctx, req, func(ctx context.Context, b *broker.Broker) (any, error) {
				return b.ExecCapture(ctx, in.query(), in.Argv,
					recipe.Options{Recipe: in.Recipe, Env: in.Env, StdinField: in.StdinField}, in.Cwd, time.Duration(in.TimeoutSeconds)*time.Second)
			})
		})

	mcp.AddTool(srv, tool("get_secret_value", "Return a secret's raw value. Only works where this environment allows it for that secret; otherwise the error names the recipes to use instead. The value ends up in your context and transcript, so prefer recipes."),
		func(ctx context.Context, req *mcp.CallToolRequest, in valueIn) (*mcp.CallToolResult, any, error) {
			return s.with(ctx, req, func(ctx context.Context, b *broker.Broker) (any, error) {
				v, r, err := b.Value(ctx, in.query(), in.Field)
				if err != nil {
					return nil, err
				}
				defer v.Wipe()
				return map[string]any{"entry": r.Entry.ID, "issued_type": r.Issued, "value": v.Reveal()}, nil
			})
		})

	mcp.AddTool(srv, tool("request_secret", "Ask for a secret that isn't stored here, through this environment's channels (a person, or an agent that manages secrets). Use this instead of asking the user in chat, and follow the result: a 'delegated' result gives you a message to send and whom to send it to. With only an id, report on an earlier request (shown 'fulfilled' once the secret exists) or a pending store or type."),
		func(ctx context.Context, req *mcp.CallToolRequest, in requestIn) (*mcp.CallToolResult, any, error) {
			return s.with(ctx, req, func(ctx context.Context, b *broker.Broker) (any, error) {
				if in.ID != "" {
					return b.Status(ctx, in.ID)
				}
				if in.Type == "" || in.Service == "" || in.Reason == "" {
					return nil, fmt.Errorf("give type, service and reason (or an id to check an earlier request)")
				}
				return b.RequestSecret(ctx, broker.SecretRequest{Type: in.Type, Service: in.Service, Reason: in.Reason,
					Use: in.Use, Account: in.Account, Scopes: in.Scopes, ProposedID: in.ProposedID})
			})
		})

	mcp.AddTool(srv, tool("store_secret", "Propose storing a secret, such as a token you generated. It is quarantined and reviewed before it becomes available; the result says who reviews it and may give you a message to send them. The CLI (agent-secrets store, reading the value from stdin) keeps the value out of your context."),
		func(ctx context.Context, req *mcp.CallToolRequest, in storeIn) (*mcp.CallToolResult, any, error) {
			return s.with(ctx, req, func(ctx context.Context, b *broker.Broker) (any, error) {
				vals := secret.Fields{}
				for k, v := range in.Fields {
					vals[k] = secret.FromString(v)
				}
				defer vals.Wipe()
				return b.Store(ctx, triage.StoreRequest{Type: in.Type, Service: in.Service, Reason: in.Reason, Use: in.Use, ProposedID: in.ProposedID,
					Description: in.Description, Attributes: in.Attributes, Values: vals, TypeDef: in.TypeDefinition})
			})
		})

	mcp.AddTool(srv, tool("secret_types", "List secret types (name, description, fields with * for secret ones, and what each falls back to), or with define, create a new one when none fits. New names need a domain-style prefix (example.com/thing); fallbacks may only name existing, more generic types, with a projection of their fields. Depending on policy a new type is created at once or reviewed first."),
		func(ctx context.Context, req *mcp.CallToolRequest, in typesIn) (*mcp.CallToolResult, any, error) {
			return s.with(ctx, req, func(ctx context.Context, b *broker.Broker) (any, error) {
				if in.Define != nil {
					if in.Reason == "" {
						return nil, fmt.Errorf("give a reason for the new type")
					}
					return b.DefineType(ctx, *in.Define, in.Reason)
				}
				var defs []*types.Def
				for _, d := range b.Catalog.Types.All() {
					if in.Query == "" || containsFold(d.Name+" "+d.Description, in.Query) {
						defs = append(defs, d)
					}
				}
				if in.Verbose {
					return map[string]any{"types": defs, "environment": b.Capabilities()}, nil
				}
				return map[string]any{"types": compactTypes(b, defs)}, nil
			})
		})

	if s.triage {
		mcp.AddTool(srv, tool("triage_list", "List store and type requests waiting for review."),
			func(ctx context.Context, req *mcp.CallToolRequest, in triageListIn) (*mcp.CallToolResult, any, error) {
				return s.with(ctx, req, func(ctx context.Context, b *broker.Broker) (any, error) {
					status := in.Status
					switch status {
					case "":
						status = triage.StatusPending
					case "all":
						status = ""
					}
					recs, err := b.Triage.List(status)
					return map[string]any{"records": recs}, err
				})
			})
		mcp.AddTool(srv, tool("triage_approve", "Approve a pending store or type. Refuses the requester's own requests, and existing entries unless overwrite is set. Returns how to use it, never the value."),
			func(ctx context.Context, req *mcp.CallToolRequest, in approveIn) (*mcp.CallToolResult, any, error) {
				return s.with(ctx, req, func(ctx context.Context, b *broker.Broker) (any, error) {
					return b.Triage.Approve(ctx, in.ID, b.Session, triage.ApproveOptions{FinalID: in.FinalID, Attributes: in.Attributes, Overwrite: in.Overwrite})
				})
			})
		mcp.AddTool(srv, tool("triage_verify", "Check a pending value against its service without seeing it: run a command with the value in an env var and get only the exit code."),
			func(ctx context.Context, req *mcp.CallToolRequest, in verifyIn) (*mcp.CallToolResult, any, error) {
				return s.with(ctx, req, func(ctx context.Context, b *broker.Broker) (any, error) {
					code, err := b.Triage.Verify(ctx, in.ID, b.Session, in.Env, in.Argv, time.Duration(in.TimeoutSeconds)*time.Second)
					return map[string]any{"id": in.ID, "exit_code": code}, err
				})
			})
		mcp.AddTool(srv, tool("triage_mark", "Mark a catalog entry broken or add a note to it, such as for a revoked token (it stays usable, with a working entry preferred over it); or with ask_only make it listed but not usable, saying what to do instead. clear removes the mark."),
			func(ctx context.Context, req *mcp.CallToolRequest, in markIn) (*mcp.CallToolResult, any, error) {
				return s.with(ctx, req, func(ctx context.Context, b *broker.Broker) (any, error) {
					return b.Mark(ctx, in.ID, triage.Mark{Broken: in.Broken, Note: in.Note, AskOnly: in.AskOnly}, in.Clear)
				})
			})
		mcp.AddTool(srv, tool("triage_reject", "Reject a pending store or type; its quarantined value is deleted."),
			func(ctx context.Context, req *mcp.CallToolRequest, in rejectIn) (*mcp.CallToolResult, any, error) {
				return s.with(ctx, req, func(ctx context.Context, b *broker.Broker) (any, error) {
					if in.Reason == "" {
						return nil, fmt.Errorf("give a reason")
					}
					return b.Triage.Reject(ctx, in.ID, b.Session, in.Reason)
				})
			})
	}
	return srv
}

// typeSummary is a type in brief.
type typeSummary struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Fields      []string `json:"fields,omitempty"`
	FallsBackTo []string `json:"falls_back_to,omitempty"`
}

func compactTypes(b *broker.Broker, defs []*types.Def) []typeSummary {
	out := make([]typeSummary, 0, len(defs))
	for _, d := range defs {
		t := typeSummary{Name: d.Name, Description: d.Description}
		for _, name := range d.FieldNames() {
			if d.Fields[name].Secret {
				name += "*"
			}
			t.Fields = append(t.Fields, name)
		}
		if chain := b.Catalog.Types.Chain(d.Name); len(chain) > 1 {
			t.FallsBackTo = chain[1:]
		}
		out = append(out, t)
	}
	return out
}

func containsFold(s, sub string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(sub))
}

// Run serves over stdio until the client disconnects.
func (s *Server) Run(ctx context.Context, version string) error {
	return s.MCP(version).Run(ctx, &mcp.StdioTransport{})
}
