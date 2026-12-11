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

// Instructions tell agents to look here before asking anyone for a secret.
const Instructions = `agent-secrets is this environment's interface to secrets: tokens, passwords, API keys, cloud credentials, certificates.

Before asking the user for any credential, call find_secret (or list_secrets) first: it is probably already stored. Ask for the most specific type that fits (github-pat for github.com, not api-token); the answer falls back to more generic types by itself and says which type and entry it gave you. An "opaque" answer is untyped: work out its shape from its field names and description.

Use a secret by running your command through the CLI that find_secret shows (agent-secrets exec ... -- <command>), with the git credential helper it shows, or with run_with_secret. Don't print values, and don't put them on command lines or in files you keep.

If nothing is found, call request_secret instead of asking the user in chat, and follow what it returns (it may give you a message to pass to someone). To keep a secret you created (such as a newly generated token), call store_secret: it is reviewed before it is stored. If no type fits, list_types shows them all and define_type adds one.`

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
type listIn struct {
	Type    string `json:"type,omitempty"    jsonschema:"only entries of this type, or of a more specific type that can stand in for it"`
	Service string `json:"service,omitempty" jsonschema:"only entries for this host or service name"`
	Query   string `json:"query,omitempty"   jsonschema:"free-text filter over id, type, service and description"`
}

type queryIn struct {
	Type    string `json:"type,omitempty"    jsonschema:"the most specific secret type that fits, such as github-pat, s3-credentials, api-token (see list_types)"`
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
	Type       string   `json:"type"                  jsonschema:"the secret type needed"`
	Service    string   `json:"service"               jsonschema:"host or service it is for"`
	Reason     string   `json:"reason"                jsonschema:"why it is needed, shown to whoever provides it"`
	Use        string   `json:"use,omitempty"         jsonschema:"what you will do with it: which commands, APIs or hosts"`
	Account    string   `json:"account,omitempty"     jsonschema:"account or username it should belong to"`
	Scopes     []string `json:"scopes,omitempty"      jsonschema:"permissions or scopes it needs"`
	ProposedID string   `json:"proposed_id,omitempty" jsonschema:"catalog id to give it"`
}

type idIn struct {
	ID string `json:"id" jsonschema:"a request id (r-...) or a pending store or type id (p-..., t-...)"`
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

type defineIn struct {
	Definition types.Def `json:"definition" jsonschema:"the type: name (domain-style, such as example.com/thing), description, fields, fallbacks with projections, recipes"`
	Reason     string    `json:"reason"     jsonschema:"why the type is needed"`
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

type rejectIn struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

func tool(name, desc string) *mcp.Tool { return &mcp.Tool{Name: name, Description: desc} }

// MCP builds the MCP server.
func (s *Server) MCP(version string) *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{Name: "agent-secrets", Version: version}, &mcp.ServerOptions{Instructions: Instructions})

	mcp.AddTool(srv, tool("list_secrets", "List the secrets available here: id, type, service, description and how they can be used. Never returns values."),
		func(ctx context.Context, req *mcp.CallToolRequest, in listIn) (*mcp.CallToolResult, any, error) {
			return s.with(ctx, req, func(ctx context.Context, b *broker.Broker) (any, error) {
				return map[string]any{"entries": b.List(in.Type, in.Service, in.Query), "problems": b.Catalog.Problems}, nil
			})
		})

	mcp.AddTool(srv, tool("capabilities", "Describe this environment: supported types and their fallback chains, backends, recipes, request channels and the store policy."),
		func(ctx context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
			return s.with(ctx, req, func(ctx context.Context, b *broker.Broker) (any, error) { return b.Capabilities(), nil })
		})

	mcp.AddTool(srv, tool("list_types", "List all secret types: built-in, configured and created ones, with fields, fallbacks and recipes."),
		func(ctx context.Context, req *mcp.CallToolRequest, in struct {
			Query string `json:"query,omitempty"`
		}) (*mcp.CallToolResult, any, error) {
			return s.with(ctx, req, func(ctx context.Context, b *broker.Broker) (any, error) {
				var out []*types.Def
				for _, d := range b.Catalog.Types.All() {
					if in.Query == "" || containsFold(d.Name+" "+d.Description, in.Query) {
						out = append(out, d)
					}
				}
				return map[string]any{"types": out}, nil
			})
		})

	mcp.AddTool(srv, tool("find_secret", "Find the secret for a type and service, falling back to more generic types if needed. Returns the entry, the type actually issued, and ready-to-run ways to use it. Never returns values. Call this before asking anyone for a credential."),
		func(ctx context.Context, req *mcp.CallToolRequest, in queryIn) (*mcp.CallToolResult, any, error) {
			return s.with(ctx, req, func(ctx context.Context, b *broker.Broker) (any, error) { return b.Find(in.query()) })
		})

	mcp.AddTool(srv, tool("run_with_secret", "Run one command (argv, no shell) with a secret delivered by a recipe, and return its exit code and output, with the secret's value scrubbed from the output. Prefer the agent-secrets exec command from find_secret when you have a shell."),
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

	mcp.AddTool(srv, tool("request_secret", "Ask for a secret that isn't stored here, through this environment's channels (a person, or an agent that manages secrets). Use this instead of asking the user in chat. Follow the result: a 'delegated' result gives you a message to send and whom to send it to."),
		func(ctx context.Context, req *mcp.CallToolRequest, in requestIn) (*mcp.CallToolResult, any, error) {
			return s.with(ctx, req, func(ctx context.Context, b *broker.Broker) (any, error) {
				return b.RequestSecret(ctx, broker.SecretRequest{Type: in.Type, Service: in.Service, Reason: in.Reason,
					Use: in.Use, Account: in.Account, Scopes: in.Scopes, ProposedID: in.ProposedID})
			})
		})

	mcp.AddTool(srv, tool("request_status", "Check a secret request (r-...), or a pending store or type definition (p-..., t-...). A request shows 'fulfilled', with how to use the secret, once it exists."),
		func(ctx context.Context, req *mcp.CallToolRequest, in idIn) (*mcp.CallToolResult, any, error) {
			return s.with(ctx, req, func(ctx context.Context, b *broker.Broker) (any, error) { return b.Status(ctx, in.ID) })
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

	mcp.AddTool(srv, tool("define_type", "Create a new secret type when none fits. Names need a domain-style prefix (example.com/thing). Fallbacks may only name existing, more generic types, with a projection of their fields. Depending on policy it is created at once or reviewed first."),
		func(ctx context.Context, req *mcp.CallToolRequest, in defineIn) (*mcp.CallToolResult, any, error) {
			return s.with(ctx, req, func(ctx context.Context, b *broker.Broker) (any, error) {
				return b.DefineType(ctx, in.Definition, in.Reason)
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

func containsFold(s, sub string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(sub))
}

// Run serves over stdio until the client disconnects.
func (s *Server) Run(ctx context.Context, version string) error {
	return s.MCP(version).Run(ctx, &mcp.StdioTransport{})
}
