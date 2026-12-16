package agent_secrets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"go.yaml.in/yaml/v4"

	"github.com/wrouesnel/agent-secrets/pkg/backend"
	"github.com/wrouesnel/agent-secrets/pkg/broker"
	"github.com/wrouesnel/agent-secrets/pkg/catalog"
	"github.com/wrouesnel/agent-secrets/pkg/channel"
	"github.com/wrouesnel/agent-secrets/pkg/config"
	"github.com/wrouesnel/agent-secrets/pkg/identity"
	"github.com/wrouesnel/agent-secrets/pkg/mcpserver"
	"github.com/wrouesnel/agent-secrets/pkg/recipe"
	"github.com/wrouesnel/agent-secrets/pkg/secret"
	"github.com/wrouesnel/agent-secrets/pkg/triage"
	"github.com/wrouesnel/agent-secrets/pkg/types"
	"github.com/wrouesnel/agent-secrets/version"

	"github.com/chigopher/pathlib"
	"github.com/spf13/afero"
)

// ExitCode is returned by a command to exit with that code and no message.
type ExitCode int

func (e ExitCode) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

// App is bound into every command: the configuration and a broker opened on
// first use.
type App struct {
	Cfg         *config.Config
	ConfigFiles []string
	StdOut      io.Writer
	StdErr      io.Writer
	StdIn       io.Reader
	// Backends overrides the configured backends (tests).
	Backends map[string]backend.Backend
	// Fs is where files named on the command line are read from; nil means
	// the OS filesystem.
	Fs afero.Fs

	b *broker.Broker
}

// Broker opens the broker.
func (a *App) Broker(ctx context.Context, client string) (*broker.Broker, error) {
	if a.b == nil {
		b, err := broker.Open(ctx, a.Cfg, a.Backends, identity.Who(a.Cfg.IdentityEnv, client))
		if err != nil {
			return nil, err
		}
		a.b = b
	}
	return a.b, nil
}

// Close releases the broker.
func (a *App) Close() {
	if a.b != nil {
		a.b.Close()
	}
}

func (a *App) json(v any) error {
	enc := json.NewEncoder(a.StdOut)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// Commands are the subcommands.
type Commands struct {
	Mcp           McpCmd           `cmd:"" help:"Serve the MCP tools over stdio."`
	List          ListCmd          `cmd:"" help:"List available secrets (no values)."`
	Find          FindCmd          `cmd:"" help:"Find the secret for TYPE@SERVICE, TYPE#ID or #ID and show how to use it."`
	Exec          ExecCmd          `cmd:"" help:"Run a command with a secret: agent-secrets exec REF -- command args..."`
	Get           GetCmd           `cmd:"" help:"Print a secret's value, where the environment allows it."`
	GitCredential GitCredentialCmd `cmd:"" help:"git credential helper: git -c credential.helper='!agent-secrets git-credential' ..."                   name:"git-credential"`
	Request       RequestCmd       `cmd:"" help:"Ask for a missing secret through the configured channels."`
	Status        StatusCmd        `cmd:"" help:"Show the status of a request (r-...) or pending store or type (p-..., t-...)."`
	Store         StoreCmd         `cmd:"" help:"Propose storing a secret read from stdin; it is reviewed first."`
	Mark          MarkCmd          `cmd:"" help:"Mark a secret broken, add a note, or make it ask-only (listed, not usable); --clear removes the mark."`
	Types         TypesCmd         `cmd:"" help:"List or define secret types."`
	Triage        TriageCmd        `cmd:"" help:"Review pending stores and types."`
	CheckConfig   CheckConfigCmd   `cmd:"" help:"Validate the configuration and show the catalog it produces."                                          name:"check-config"`
}

// McpCmd serves MCP.
type McpCmd struct {
	Role string `default:"agent" enum:"agent,triage" help:"triage adds the review tools (${enum})"`
}

func (c *McpCmd) Run(ctx context.Context, a *App) error {
	b, err := a.Broker(ctx, "")
	if err != nil {
		return err
	}
	return mcpserver.New(b, c.Role == "triage").Run(ctx, version.Version)
}

// ListCmd lists the catalog.
type ListCmd struct {
	Type    string   `help:"Only this type, or types that can stand in for it."`
	Service string   `help:"Only this service or host."`
	Backend string   `help:"Only entries from this backend."`
	Limit   int      `help:"Show at most this many entries (default all)."`
	Offset  int      `help:"Skip this many entries."`
	Query   []string `arg:""                                                              help:"Words that must all appear in an entry's id, type, service, description or backend." optional:""`
	JSON    bool     `help:"Print JSON."                                                  name:"json"`
	Verbose bool     `help:"Print every entry in full, with backend attributes, as JSON." short:"v"`
}

func (c *ListCmd) Run(ctx context.Context, a *App) error {
	b, err := a.Broker(ctx, "cli")
	if err != nil {
		return err
	}
	if c.Verbose {
		return a.json(map[string]any{"entries": b.List(c.filter()), "problems": b.Catalog.Problems})
	}
	res := b.ListCompact(c.filter(), c.Limit, c.Offset)
	if c.JSON {
		return a.json(res)
	}
	// One tab-separated line per entry: no padding, which for long ids
	// would cost more than the content.
	for _, e := range res.Entries {
		desc := e.Description
		switch {
		case e.Broken && e.Note != "":
			desc = "(broken: " + e.Note + ") " + desc
		case e.Broken:
			desc = "(broken) " + desc
		case e.Note != "":
			desc = "(" + e.Note + ") " + desc
		}
		fmt.Fprintf(a.StdOut, "%s\t%s\t%s\t%s\n", e.ID, e.Type, e.Service, desc)
	}
	for _, g := range res.AskOnly {
		fmt.Fprintf(a.StdOut, "# ask only: %s (%d): %s\n", g.IDs, g.Count, g.Note)
	}
	if res.More != "" {
		fmt.Fprintf(a.StdOut, "# %s\n", res.More)
	}
	for _, p := range res.Problems {
		fmt.Fprintf(a.StdErr, "problem: %s\n", p)
	}
	return nil
}

func (c *ListCmd) filter() broker.Filter {
	return broker.Filter{Type: c.Type, Service: c.Service, Backend: c.Backend, Query: strings.Join(c.Query, " ")}
}

// MarkCmd marks an entry.
type MarkCmd struct {
	ID      string `arg:""                                                                                  help:"The entry's id."`
	Broken  bool   `help:"The secret is known not to work."`
	Note    string `help:"Shown with the entry in list and find, and on exec."`
	AskOnly string `help:"Make the entry listed but not usable here, with this note on what to do instead." name:"ask-only"`
	Clear   bool   `help:"Remove the mark."`
}

func (c *MarkCmd) Run(ctx context.Context, a *App) error {
	b, err := a.Broker(ctx, "cli")
	if err != nil {
		return err
	}
	e, err := b.Mark(ctx, strings.TrimPrefix(c.ID, "#"), triage.Mark{Broken: c.Broken, Note: c.Note, AskOnly: c.AskOnly}, c.Clear)
	if err != nil {
		return err
	}
	return a.json(e)
}

// FindCmd resolves a reference.
type FindCmd struct {
	Ref     string `arg:""                                                   help:"TYPE@SERVICE, TYPE#ID, #ID or TYPE"`
	Account string `help:"Only entries for this account or username."`
	Verbose bool   `help:"Show the entry in full, with every way to use it." short:"v"`
}

func (c *FindCmd) Run(ctx context.Context, a *App) error {
	b, err := a.Broker(ctx, "cli")
	if err != nil {
		return err
	}
	q, err := catalog.ParseRef(c.Ref)
	if err != nil {
		return err
	}
	q.Account = c.Account
	if c.Verbose {
		res, err := b.Find(q)
		if err != nil {
			return err
		}
		return a.json(res)
	}
	res, err := b.FindCompact(q)
	if err != nil {
		return err
	}
	return a.json(res)
}

// ExecCmd runs a command with a secret.
type ExecCmd struct {
	Recipe     string            `default:"env"                                        enum:"env,file,stdin"                     help:"How to deliver the secret (${enum})."`
	Env        map[string]string `help:"Extra variables: VAR=field or VAR={template}."`
	StdinField string            `help:"For --recipe stdin, which field to pipe."`
	Account    string            `help:"Only entries for this account or username."`
	Ref        string            `arg:""                                               help:"TYPE@SERVICE, TYPE#ID, #ID or TYPE"`
	Command    []string          `arg:""                                               help:"The command, after --."             passthrough:""`
}

func (c *ExecCmd) Run(ctx context.Context, a *App) error {
	b, err := a.Broker(ctx, "cli")
	if err != nil {
		return err
	}
	q, err := catalog.ParseRef(c.Ref)
	if err != nil {
		return err
	}
	q.Account = c.Account
	argv := c.Command
	if len(argv) > 0 && argv[0] == "--" {
		argv = argv[1:]
	}
	code, err := b.Exec(ctx, q, argv, recipe.Options{Recipe: c.Recipe, Env: c.Env, StdinField: c.StdinField}, "",
		recipe.Stdio{In: a.StdIn, Out: a.StdOut, Err: a.StdErr})
	if err != nil {
		return err
	}
	if code != 0 {
		return ExitCode(code)
	}
	return nil
}

// GetCmd prints a value.
type GetCmd struct {
	Ref   string `arg:""              help:"TYPE@SERVICE, TYPE#ID, #ID or TYPE"`
	Field string `help:"Which field."`
}

func (c *GetCmd) Run(ctx context.Context, a *App) error {
	b, err := a.Broker(ctx, "cli")
	if err != nil {
		return err
	}
	q, err := catalog.ParseRef(c.Ref)
	if err != nil {
		return err
	}
	v, _, err := b.Value(ctx, q, c.Field)
	if err != nil {
		return err
	}
	defer v.Wipe()
	_, err = a.StdOut.Write(append(v.Bytes(), '\n'))
	return err
}

// GitCredentialCmd is a git credential helper.
type GitCredentialCmd struct {
	Operation string `arg:"" enum:"get,store,erase" help:"Operation from git (${enum})."`
}

func (c *GitCredentialCmd) Run(ctx context.Context, a *App) error {
	req, err := recipe.ReadCredentialRequest(a.StdIn)
	if err != nil || c.Operation != "get" {
		return nil // store and erase are left to the backend's own tools
	}
	b, err := a.Broker(ctx, "git")
	if err != nil {
		return nil
	}
	return b.GitCredential(ctx, req, a.StdOut)
}

// RequestCmd asks for a missing secret.
type RequestCmd struct {
	Type       string   `help:"Secret type."                                     required:""`
	Service    string   `help:"Host or service."                                 required:""`
	Reason     string   `help:"Why it's needed."                                 required:""`
	Use        string   `help:"What it will be used for: commands, APIs, hosts."`
	Account    string   `help:"Account or username it should belong to."`
	Scope      []string `help:"Permissions it needs (repeatable)."`
	ProposedID string   `help:"Catalog id to give it."                           name:"id"`
}

func (c *RequestCmd) Run(ctx context.Context, a *App) error {
	b, err := a.Broker(ctx, "cli")
	if err != nil {
		return err
	}
	rec, err := b.RequestSecret(ctx, broker.SecretRequest{Type: c.Type, Service: c.Service, Reason: c.Reason, Use: c.Use,
		Account: c.Account, Scopes: c.Scope, ProposedID: c.ProposedID})
	if err != nil {
		return err
	}
	if n := len(rec.Results); n > 0 && rec.Results[n-1].Status == channel.StatusDelegated {
		r := rec.Results[n-1]
		fmt.Fprintf(a.StdErr, "Send this to %s (%s):\n\n%s\n\n", r.To, r.How, r.Message)
	}
	return a.json(rec)
}

// StatusCmd shows a request.
type StatusCmd struct {
	ID string `arg:"" help:"r-..., p-... or t-..."`
}

func (c *StatusCmd) Run(ctx context.Context, a *App) error {
	b, err := a.Broker(ctx, "cli")
	if err != nil {
		return err
	}
	st, err := b.Status(ctx, c.ID)
	if err != nil {
		return err
	}
	return a.json(st)
}

// StoreCmd proposes storing a secret read from stdin.
type StoreCmd struct {
	Type        string            `help:"Secret type."                                                          required:""`
	Service     string            `help:"Host or service."                                                      required:""`
	Reason      string            `help:"Why it should be kept; the reviewer reads this."                       required:""`
	Use         string            `help:"What it will be used for: commands, APIs, hosts. Helps the reviewer."`
	StdinField  string            `help:"Field the stdin value is for (default: the type's only secret field)."`
	Field       map[string]string `help:"Other (non-secret) field values: name=value."`
	ProposedID  string            `help:"Catalog id to give it."                                                name:"id"`
	Description string            `help:"What it is."`
	Attr        map[string]string `help:"Extra backend attributes: name=value."`
	TypeDef     string            `help:"YAML file defining the type, if it doesn't exist yet."`
}

func (c *StoreCmd) Run(ctx context.Context, a *App) error {
	b, err := a.Broker(ctx, "cli")
	if err != nil {
		return err
	}
	var def *types.Def
	if c.TypeDef != "" {
		def = &types.Def{}
		if err := a.readYAML(c.TypeDef, def); err != nil {
			return err
		}
	}
	field := c.StdinField
	if field == "" {
		td := def
		if td == nil {
			if d, ok := b.Catalog.Types.Get(c.Type); ok {
				td = d
			}
		}
		if td != nil {
			if sf := td.SecretFields(); len(sf) == 1 {
				field = sf[0]
			}
		}
		if field == "" {
			return errors.New("say which field the stdin value is for (--stdin-field)")
		}
	}
	data, err := io.ReadAll(io.LimitReader(a.StdIn, 1<<20))
	if err != nil {
		return err
	}
	data = []byte(strings.TrimRight(string(data), "\r\n"))
	if len(data) == 0 {
		return errors.New("nothing on stdin")
	}
	vals := secret.Fields{field: secret.New(data)}
	for k, v := range c.Field {
		vals[k] = secret.FromString(v)
	}
	defer vals.Wipe()
	res, err := b.Store(ctx, triage.StoreRequest{Type: c.Type, Service: c.Service, Reason: c.Reason, Use: c.Use, ProposedID: c.ProposedID,
		Description: c.Description, Attributes: c.Attr, Values: vals, TypeDef: def})
	if err != nil {
		return err
	}
	if res.Reviewer != nil && res.Reviewer.Status == channel.StatusDelegated {
		fmt.Fprintf(a.StdErr, "Send this to %s (%s):\n\n%s\n\n", res.Reviewer.To, res.Reviewer.How, res.Reviewer.Message)
	}
	return a.json(res)
}

func (a *App) readYAML(path string, v any) error {
	fs := a.Fs
	if fs == nil {
		fs = afero.NewOsFs()
	}
	data, err := pathlib.NewPath(path, pathlib.PathWithAfero(fs)).ReadFile()
	if err != nil {
		return err
	}
	return yaml.Unmarshal(data, v)
}

// TypesCmd lists and defines types.
type TypesCmd struct {
	List   TypesListCmd   `cmd:"" default:"1"                            help:"List types."`
	Define TypesDefineCmd `cmd:"" help:"Define a type from a YAML file."`
}

type TypesListCmd struct {
	JSON bool `help:"Print full definitions as JSON." name:"json"`
}

func (c *TypesListCmd) Run(ctx context.Context, a *App) error {
	b, err := a.Broker(ctx, "cli")
	if err != nil {
		return err
	}
	all := b.Catalog.Types.All()
	if c.JSON {
		return a.json(all)
	}
	w := tabwriter.NewWriter(a.StdOut, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "TYPE\tORIGIN\tFALLS BACK TO\tFIELDS (* secret)")
	for _, d := range all {
		chain := b.Catalog.Types.Chain(d.Name)[1:]
		var fields []string
		for _, n := range d.FieldNames() {
			if d.Fields[n].Secret {
				n += "*"
			}
			fields = append(fields, n)
		}
		if d.Open {
			fields = append(fields, "(any)")
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", d.Name, d.Origin, strings.Join(chain, " → "), strings.Join(fields, ","))
	}
	return w.Flush()
}

type TypesDefineCmd struct {
	File   string `arg:""                  help:"YAML type definition."`
	Reason string `help:"Why it's needed." required:""`
}

func (c *TypesDefineCmd) Run(ctx context.Context, a *App) error {
	b, err := a.Broker(ctx, "cli")
	if err != nil {
		return err
	}
	var def types.Def
	if err := a.readYAML(c.File, &def); err != nil {
		return err
	}
	res, err := b.DefineType(ctx, def, c.Reason)
	if err != nil {
		return err
	}
	return a.json(res)
}

// TriageCmd reviews requests.
type TriageCmd struct {
	List    TriageListCmd    `cmd:"" default:"1"                                                                               help:"List requests (pending by default)."`
	Show    TriageShowCmd    `cmd:"" help:"Show one request."`
	Approve TriageApproveCmd `cmd:"" help:"Approve a request: store the value at its final attributes, or define the type."`
	Verify  TriageVerifyCmd  `cmd:"" help:"Run a check command with the pending value in env vars; prints only the exit code."`
	Reject  TriageRejectCmd  `cmd:"" help:"Reject a request and delete its quarantined value."`
	Gc      TriageGcCmd      `cmd:"" help:"Expire old requests and remove leftovers."`
}

type TriageListCmd struct {
	Status string `default:"pending" enum:"pending,approved,rejected,expired,all" help:"Which requests (${enum})."`
}

func (c *TriageListCmd) Run(ctx context.Context, a *App) error {
	b, err := a.Broker(ctx, "cli")
	if err != nil {
		return err
	}
	status := c.Status
	if status == "all" {
		status = ""
	}
	recs, err := b.Triage.List(status)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(a.StdOut, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tKIND\tSTATUS\tTYPE\tSERVICE\tREQUESTER\tCREATED\tREASON")
	for _, r := range recs {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.ID, r.Kind, r.Status, r.Type, r.Service, r.Requester,
			r.Created.Format("2006-01-02 15:04"), r.Reason)
	}
	return w.Flush()
}

type TriageShowCmd struct {
	ID string `arg:""`
}

func (c *TriageShowCmd) Run(ctx context.Context, a *App) error {
	b, err := a.Broker(ctx, "cli")
	if err != nil {
		return err
	}
	r, err := b.Triage.Get(c.ID)
	if err != nil {
		return err
	}
	return a.json(r)
}

type TriageApproveCmd struct {
	ID        string            `arg:""`
	FinalID   string            `help:"Catalog id to store it as."                   name:"id"`
	Attr      map[string]string `help:"Extra or replacement attributes: name=value."`
	Overwrite bool              `help:"Replace an existing entry or item."`
}

func (c *TriageApproveCmd) Run(ctx context.Context, a *App) error {
	b, err := a.Broker(ctx, "cli")
	if err != nil {
		return err
	}
	r, err := b.Triage.Approve(ctx, c.ID, b.Session, triage.ApproveOptions{FinalID: c.FinalID, Attributes: c.Attr, Overwrite: c.Overwrite})
	if err != nil {
		return err
	}
	fmt.Fprintf(a.StdOut, "Approved %s.\n", r.ID)
	if r.Kind == triage.KindStore {
		fmt.Fprintf(a.StdOut, "Entry: %s (%s for %s)\nUse: %s\n", r.FinalID, r.Type, r.Service, r.Usage)
		if be, ok := b.Backends[r.Backend]; ok && be.Kind() == "libsecret" {
			for _, f := range r.SecretKeys {
				fmt.Fprintf(a.StdOut, "Lookup (%s): secret-tool lookup %s\n", f, lookupArgs(r.FinalAttrs, f))
			}
		}
	} else {
		fmt.Fprintln(a.StdOut, r.Usage)
	}
	return nil
}

func lookupArgs(attrs map[string]string, field string) string {
	all := map[string]string{backend.AttrField: field}
	for k, v := range attrs {
		all[k] = v
	}
	keys := make([]string, 0, len(all))
	for k := range all {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, shq(k), shq(all[k]))
	}
	return strings.Join(parts, " ")
}

func shq(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./@:") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

type TriageVerifyCmd struct {
	ID      string        `arg:""`
	Env     []string      `help:"VAR (the only secret field) or VAR=field; repeatable." required:""`
	Timeout time.Duration `default:"2m"                                                 help:"Give up after this long."`
	Command []string      `arg:""                                                       help:"The check command, after --. Its output is discarded." passthrough:""`
}

func (c *TriageVerifyCmd) Run(ctx context.Context, a *App) error {
	b, err := a.Broker(ctx, "cli")
	if err != nil {
		return err
	}
	env := map[string]string{}
	for _, e := range c.Env {
		name, field, _ := strings.Cut(e, "=")
		env[name] = field
	}
	argv := c.Command
	if len(argv) > 0 && argv[0] == "--" {
		argv = argv[1:]
	}
	code, err := b.Triage.Verify(ctx, c.ID, b.Session, env, argv, c.Timeout)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.StdOut, "Check exited %d.\n", code)
	if code != 0 {
		return ExitCode(code)
	}
	return nil
}

type TriageRejectCmd struct {
	ID     string `arg:""`
	Reason string `help:"Why." required:""`
}

func (c *TriageRejectCmd) Run(ctx context.Context, a *App) error {
	b, err := a.Broker(ctx, "cli")
	if err != nil {
		return err
	}
	r, err := b.Triage.Reject(ctx, c.ID, b.Session, c.Reason)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.StdOut, "Rejected %s; its quarantined value is deleted.\n", r.ID)
	return nil
}

type TriageGcCmd struct{}

func (c *TriageGcCmd) Run(ctx context.Context, a *App) error {
	b, err := a.Broker(ctx, "cli")
	if err != nil {
		return err
	}
	expired, removed, err := b.Triage.GC(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.StdOut, "Expired %d pending requests; removed %d old records.\n", expired, removed)
	return nil
}

// CheckConfigCmd validates and shows the catalog.
type CheckConfigCmd struct{}

func (c *CheckConfigCmd) Run(ctx context.Context, a *App) error {
	if len(a.ConfigFiles) == 0 {
		fmt.Fprintf(a.StdOut, "No configuration file found; tried: %s\n", strings.Join(config.SearchPaths(), ", "))
	} else {
		fmt.Fprintf(a.StdOut, "Configuration: %s\n", strings.Join(a.ConfigFiles, ", "))
	}
	b, err := a.Broker(ctx, "cli")
	if err != nil {
		return err
	}
	fmt.Fprintf(a.StdOut, "Environment: %s\nState: %s\nStore policy: %s (backend %s); type policy: %s\n",
		a.Cfg.Environment, a.Cfg.StateDir, a.Cfg.Store.Policy, a.Cfg.Store.Backend, a.Cfg.Types.Create)
	counts := map[string]int{}
	for _, e := range b.Catalog.Entries {
		counts[e.Origin]++
	}
	fmt.Fprintf(a.StdOut, "Entries: %d (", len(b.Catalog.Entries))
	var parts []string
	for _, k := range []string{"rule", "self-described", "config", "ask-only", "unmatched"} {
		if counts[k] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[k], k))
		}
	}
	fmt.Fprintf(a.StdOut, "%s)\n", strings.Join(parts, ", "))
	if len(b.Catalog.Problems) > 0 {
		fmt.Fprintln(a.StdOut, "Problems:")
		for _, p := range b.Catalog.Problems {
			fmt.Fprintf(a.StdOut, "  - %s\n", p)
		}
	}
	var unmatched []string
	for _, e := range b.Catalog.Entries {
		if e.Origin == "unmatched" {
			unmatched = append(unmatched, fmt.Sprintf("%s (%s)", e.ID, backend.Ref(firstRef(e)).String()))
		}
	}
	if len(unmatched) > 0 {
		fmt.Fprintln(a.StdOut, "Matched no rule (listed as opaque; add a discover, hide or ask_only rule):")
		for _, u := range unmatched {
			fmt.Fprintf(a.StdOut, "  - %s\n", u)
		}
	}
	return nil
}

func firstRef(e *catalog.Entry) map[string]string {
	for _, name := range e.FieldNames() {
		if src := e.Fields[name]; !src.IsLiteral {
			return src.Ref
		}
	}
	return nil
}
