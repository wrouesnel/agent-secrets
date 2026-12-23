// Package broker is the one implementation behind both the CLI and the MCP
// server: it opens the backends, builds the catalog, and answers find, use,
// request, store and type requests the same way for both.
package broker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/afero"
	logutil "github.com/wrouesnel/go.logutil"
	"go.uber.org/zap"

	"github.com/wrouesnel/agent-secrets/pkg/audit"
	"github.com/wrouesnel/agent-secrets/pkg/backend"
	"github.com/wrouesnel/agent-secrets/pkg/catalog"
	"github.com/wrouesnel/agent-secrets/pkg/channel"
	"github.com/wrouesnel/agent-secrets/pkg/config"
	"github.com/wrouesnel/agent-secrets/pkg/proc"
	"github.com/wrouesnel/agent-secrets/pkg/recipe"
	"github.com/wrouesnel/agent-secrets/pkg/secret"
	"github.com/wrouesnel/agent-secrets/pkg/triage"
	"github.com/wrouesnel/agent-secrets/pkg/types"
)

// Broker serves one environment.
type Broker struct {
	Cfg      *config.Config
	Backends map[string]backend.Backend
	Catalog  *catalog.Catalog
	Triage   *triage.Manager
	Audit    *audit.Log
	Channels map[string]channel.Channel
	// Fs holds the state directory and the file recipe's temporary files.
	// The files are read by child processes, so it must be backed by the OS.
	Fs afero.Fs
	// Session identifies the caller (see package identity).
	Session string
	// Self is how to invoke this program in usage examples.
	Self string
}

// OpenBackends builds the configured backends.
func OpenBackends(cfg *config.Config) (map[string]backend.Backend, error) {
	out := map[string]backend.Backend{}
	for name, bc := range cfg.Backends {
		switch bc.Kind {
		case "libsecret":
			out[name] = backend.NewLibsecret(name, bc.Collection)
		case "memory":
			out[name] = backend.NewMemory(name)
		case "files":
			dir := bc.Path
			if rest, ok := strings.CutPrefix(dir, "~/"); ok {
				home, err := os.UserHomeDir()
				if err != nil {
					return nil, fmt.Errorf("backend %s: %w", name, err)
				}
				dir = filepath.Join(home, rest)
			}
			f, err := backend.NewFiles(name, afero.NewOsFs(), dir, bc.Exec.Key, bc.Exec.KeyPattern)
			if err != nil {
				return nil, err
			}
			out[name] = f
		case "exec":
			e, err := backend.NewExec(name, bc.Exec)
			if err != nil {
				return nil, err
			}
			out[name] = e
		default:
			return nil, fmt.Errorf("backend %s: unknown kind %q", name, bc.Kind)
		}
	}
	return out, nil
}

// Open builds a broker. backends may be nil to open the configured ones.
func Open(ctx context.Context, cfg *config.Config, backends map[string]backend.Backend, session string) (*Broker, error) {
	var err error
	if backends == nil {
		if backends, err = OpenBackends(cfg); err != nil {
			return nil, err
		}
	}
	fs := afero.NewOsFs()
	b := &Broker{Cfg: cfg, Backends: backends, Fs: fs, Audit: audit.New(fs, cfg.StateDir), Channels: map[string]channel.Channel{},
		Session: session, Self: "agent-secrets"}
	for name, cc := range cfg.Channels {
		ch, err := channel.New(name, cc)
		if err != nil {
			return nil, err
		}
		b.Channels[name] = ch
	}
	if err := b.Refresh(ctx); err != nil {
		return nil, err
	}
	return b, nil
}

// Refresh rebuilds the catalog from the backends, so that secrets stored by
// other sessions show up, and expires stale triage requests.
func (b *Broker) Refresh(ctx context.Context) error {
	cat, err := catalog.Build(ctx, b.Cfg, b.Backends)
	if err != nil {
		return err
	}
	b.Catalog = cat
	b.Triage = &triage.Manager{
		Fs: b.Fs, Dir: b.Cfg.StateDir, Policy: b.Cfg.Store.Policy, TypePolicy: b.Cfg.Types.Create,
		StoreBackend: b.Cfg.Store.Backend, TypeBackend: b.Cfg.Types.Backend,
		TTL: time.Duration(b.Cfg.Store.QuarantineTTL), Catalog: cat, Audit: b.Audit,
	}
	if marks, err := b.Triage.Marks(); err != nil {
		cat.Problems = append(cat.Problems, fmt.Sprintf("reading marks: %v", err))
	} else {
		for _, id := range triage.ApplyMarks(cat, marks) {
			cat.Problems = append(cat.Problems, fmt.Sprintf("mark for %s: no such entry any more", id))
		}
	}
	if expired, removed, err := b.Triage.GC(ctx); err != nil {
		logutil.FromCtx(ctx).Warn("Triage clean-up failed", zap.Error(err))
	} else if expired+removed > 0 {
		logutil.FromCtx(ctx).Debug("Triage clean-up", zap.Int("expired", expired), zap.Int("removed", removed))
	}
	return nil
}

// Mark marks an entry broken, adds a note or makes it ask-only (see
// triage.Mark), or with clear removes its mark.
func (b *Broker) Mark(ctx context.Context, id string, mk triage.Mark, clear bool) (*CompactEntry, error) {
	e := b.Catalog.Find(id)
	if e == nil {
		return nil, fmt.Errorf("%w: no entry %q", catalog.ErrNotFound, id)
	}
	if !clear && !mk.Broken && mk.Note == "" && mk.AskOnly == "" {
		return nil, fmt.Errorf("mark it broken, give a note or an ask-only note, or clear its mark")
	}
	mk.By = b.Session
	note := strings.TrimSpace(mk.Note + " " + mk.AskOnly)
	err := b.Triage.SetMark(id, mk, clear)
	action := "mark"
	if clear {
		action = "mark.clear"
	}
	b.Audit.Record(audit.Event{Session: b.Session, Action: action, Entry: id, Outcome: outcome(err), Detail: note})
	if err != nil {
		return nil, err
	}
	b.refreshAfterChange(ctx)
	if e = b.Catalog.Find(id); e == nil {
		return nil, fmt.Errorf("%w: no entry %q", catalog.ErrNotFound, id)
	}
	ce := compact(e)
	return &ce, nil
}

// refreshAfterChange reloads the catalog after a store or new type. The
// change itself has already succeeded, so a failure here is only logged:
// the next call refreshes again.
func (b *Broker) refreshAfterChange(ctx context.Context) {
	if err := b.Refresh(ctx); err != nil {
		logutil.FromCtx(ctx).Warn("Could not reload the catalog after a change", zap.Error(err))
	}
}

// Close releases backend connections.
func (b *Broker) Close() {
	for _, be := range b.Backends {
		if c, ok := be.(io.Closer); ok {
			if err := c.Close(); err != nil {
				zap.L().Debug("Closing backend", zap.Error(err))
			}
		}
	}
}

// EntryView is an entry as shown to agents.
type EntryView struct {
	*catalog.Entry
	Recipes []string `json:"recipes,omitempty"`
}

// List returns catalog entries, filtered.
func (b *Broker) List(f Filter) []EntryView {
	var out []EntryView
	terms := strings.Fields(strings.ToLower(f.Query))
	for _, e := range b.Catalog.Entries {
		if f.Type != "" && e.Type != f.Type && !b.Catalog.Types.Generalizes(e.Type, f.Type) {
			continue
		}
		if f.Service != "" && !strings.EqualFold(e.Service, f.Service) && !contains(e.Aliases, f.Service) {
			continue
		}
		if f.Backend != "" && e.Backend != f.Backend {
			continue
		}
		text := strings.ToLower(e.ID + " " + e.Type + " " + e.Service + " " + strings.Join(e.Aliases, " ") + " " + e.Description + " " + e.Label + " " + e.Backend)
		matched := true
		for _, t := range terms {
			if !strings.Contains(text, t) {
				matched = false
				break
			}
		}
		if !matched {
			continue
		}
		out = append(out, EntryView{Entry: e, Recipes: b.recipesFor(e, e.Type)})
	}
	return out
}

// Filter selects catalog entries. Query is words that must all appear in
// an entry's id, type, service, aliases, description, label or backend.
type Filter struct {
	Type, Service, Backend, Query string
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

func (b *Broker) recipesFor(e *catalog.Entry, issued string) []string {
	if e.AskOnly != "" {
		return nil
	}
	out := []string{recipe.Env, recipe.File, recipe.Stdin}
	if b.Catalog.Types.Generalizes(issued, "git-host-credential") {
		out = append(out, recipe.GitCredential)
	}
	if e.ValueAllowed {
		out = append(out, recipe.Value)
	}
	return out
}

// Usage is one ready-to-run way to use a resolved secret.
type Usage struct {
	Recipe  string   `json:"recipe"`
	Command string   `json:"command"`
	Vars    []string `json:"vars,omitempty"`
	Note    string   `json:"note,omitempty"`
}

// FindResult is a resolution plus how to use it. It holds no values.
type FindResult struct {
	*catalog.Resolution
	Fields []string `json:"fields"`
	Usage  []Usage  `json:"usage"`
}

func shellQuote(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		safe := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_./@=:", r)
		return !safe
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// varNames predicts the variables the env recipe sets, without values.
func varNames(def *types.Def, fields []string) []string {
	have := map[string]bool{}
	for _, f := range fields {
		have[f] = true
	}
	var out []string
	for name, tmpl := range def.Recipes.Env {
		ok := true
		for _, f := range types.TemplateFields(tmpl) {
			if !have[f] {
				ok = false
			}
		}
		if ok {
			out = append(out, name)
		}
	}
	for name, f := range def.Recipes.Files {
		if have[f] {
			out = append(out, name+" (path to a file)")
		}
	}
	if len(def.Recipes.Env) == 0 && len(def.Recipes.Files) == 0 {
		for _, f := range fields {
			out = append(out, recipe.FieldVar(f))
		}
	}
	sort.Strings(out)
	return out
}

func (b *Broker) issuedFields(r *catalog.Resolution) []string {
	if r.Issued == r.Entry.Type || r.Issued == types.Opaque {
		names := r.Entry.FieldNames()
		if def, ok := b.Catalog.Types.Get(r.Entry.Type); ok {
			for name, f := range def.Fields {
				if _, have := r.Entry.Fields[name]; !have && f.Default != "" {
					names = append(names, name)
				}
			}
		}
		sort.Strings(names)
		return names
	}
	proj, _ := b.Catalog.Types.Projection(r.Entry.Type, r.Issued)
	var out []string
	for target := range proj {
		out = append(out, target)
	}
	sort.Strings(out)
	return out
}

// Find resolves a query and says how to use the answer.
func (b *Broker) Find(q catalog.Query) (*FindResult, error) {
	r, err := b.Catalog.Resolve(q)
	b.Audit.Record(audit.Event{Session: b.Session, Action: "find", Query: q.String(), Outcome: outcome(err), Detail: errDetail(err),
		Entry: entryID(r), Issued: issued(r)})
	if err != nil {
		return nil, b.explain(q, err)
	}
	fields := b.issuedFields(r)
	def, _ := b.Catalog.Types.Get(r.Issued)
	ref := "#" + r.Entry.ID
	if r.Issued != r.Entry.Type {
		ref = r.Issued + "#" + r.Entry.ID
	}
	res := &FindResult{Resolution: r, Fields: fields}
	res.Usage = append(res.Usage, Usage{
		Recipe: recipe.Env, Command: fmt.Sprintf("%s exec %s -- <command> [args...]", b.Self, shellQuote(ref)),
		Vars: varNames(def, fields), Note: "Runs one command with the secret in these variables. Rename with --env VAR=field.",
	})
	res.Usage = append(res.Usage, Usage{
		Recipe: recipe.File, Command: fmt.Sprintf("%s exec --recipe file %s -- <command> [args...]", b.Self, shellQuote(ref)),
		Note: "Writes each field to a private temporary file, removed afterwards; the variables hold the paths.",
	})
	if b.Catalog.Types.Generalizes(r.Issued, "git-host-credential") {
		res.Usage = append(res.Usage, Usage{
			Recipe:  recipe.GitCredential,
			Command: fmt.Sprintf("git -c credential.helper= -c credential.helper=%s <git command>", shellQuote("!"+b.Self+" git-credential")),
			Note:    "git asks agent-secrets for the credential of the host it connects to.",
		})
	}
	if r.Entry.ValueAllowed {
		res.Usage = append(res.Usage, Usage{Recipe: recipe.Value, Command: fmt.Sprintf("%s get %s --field <field>", b.Self, shellQuote(ref)),
			Note: "Prints the raw value. Prefer the recipes above; this puts the value in your transcript."})
	}
	return res, nil
}

func entryID(r *catalog.Resolution) string {
	if r == nil || r.Entry == nil {
		return ""
	}
	return r.Entry.ID
}

func issued(r *catalog.Resolution) string {
	if r == nil {
		return ""
	}
	return r.Issued
}

func outcome(err error) string {
	if err != nil {
		return "error"
	}
	return "ok"
}

func errDetail(err error) string {
	if err != nil {
		return err.Error()
	}
	return ""
}

// explain adds the next step to a not-found error.
func (b *Broker) explain(q catalog.Query, err error) error {
	if errors.Is(err, catalog.ErrNotFound) && q.Type != "" {
		return fmt.Errorf("%w. Don't ask the user in chat: call request_secret (or run `%s request --type %s --service %s --reason ...`)",
			err, b.Self, q.Type, shellQuote(q.Service))
	}
	return err
}

// Prepare resolves q, reads the values and builds the recipe. The caller
// must Cleanup the result.
func (b *Broker) Prepare(ctx context.Context, q catalog.Query, opts recipe.Options) (*catalog.Resolution, *recipe.Prepared, error) {
	r, err := b.Catalog.Resolve(q)
	if err != nil {
		return nil, nil, b.explain(q, err)
	}
	vals, err := b.Catalog.Fetch(ctx, r)
	if err != nil {
		return nil, nil, err
	}
	defer vals.Wipe()
	def, _ := b.Catalog.Types.Get(r.Issued)
	p, err := recipe.Prepare(b.Fs, def, vals, opts)
	if err != nil {
		return nil, nil, err
	}
	return r, p, nil
}

// Exec runs one command with a secret. With capture, output is collected,
// scrubbed and returned; otherwise it goes to stdio.
func (b *Broker) Exec(ctx context.Context, q catalog.Query, argv []string, opts recipe.Options, cwd string, stdio recipe.Stdio) (int, error) {
	r, p, err := b.Prepare(ctx, q, opts)
	b.Audit.Record(audit.Event{Session: b.Session, Action: "exec", Query: q.String(), Entry: entryID(r), Issued: issued(r),
		Recipe: opts.Recipe, Command: firstArg(argv), Outcome: outcome(err), Detail: errDetail(err)})
	if err != nil {
		return 0, err
	}
	defer p.Cleanup()
	if w := warning(r); w != "" && stdio.Err != nil {
		fmt.Fprintf(stdio.Err, "agent-secrets: %s\n", w)
	}
	// Output going to a terminal is a person watching, and the command may
	// need the terminal itself (prompts, colour, pagers), so it passes
	// through. Anything else, such as an agent's shell capturing it, is
	// scrubbed as it streams.
	var scrubbers []*recipe.ScrubWriter
	wrap := func(w io.Writer) io.Writer {
		if w == nil || isTerminal(w) {
			return w
		}
		sw := p.ScrubWriter(w)
		scrubbers = append(scrubbers, sw)
		return sw
	}
	stdio.Out, stdio.Err = wrap(stdio.Out), wrap(stdio.Err)
	code, err := recipe.Run(ctx, argv, p, cwd, stdio, false)
	for _, sw := range scrubbers {
		if cerr := sw.Close(); err == nil && cerr != nil {
			err = cerr
		}
	}
	return code, err
}

// isTerminal reports whether w is a terminal (a character device other
// than the null device).
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	return f.Name() != os.DevNull
}

// CaptureResult is a scrubbed command result.
type CaptureResult struct {
	ExitCode  int      `json:"exit_code"`
	TimedOut  bool     `json:"timed_out,omitempty"`
	Warning   string   `json:"warning,omitempty"`
	Stdout    string   `json:"stdout"`
	Stderr    string   `json:"stderr"`
	Truncated bool     `json:"truncated,omitempty"`
	Entry     string   `json:"entry"`
	Issued    string   `json:"issued_type"`
	Vars      []string `json:"vars,omitempty"`
}

// captureLimit is how much of each output stream is returned: the end of
// it. Twice as much is kept while the command runs, so that a value cut in
// half where the kept output starts is still dropped after scrubbing.
const captureLimit = 64 * 1024

// ExecCapture runs a command and returns its scrubbed output. The command
// runs in its own process group, which is stopped at the timeout.
func (b *Broker) ExecCapture(ctx context.Context, q catalog.Query, argv []string, opts recipe.Options, cwd string, timeout time.Duration) (*CaptureResult, error) {
	r, p, err := b.Prepare(ctx, q, opts)
	b.Audit.Record(audit.Event{Session: b.Session, Action: "run_with_secret", Query: q.String(), Entry: entryID(r), Issued: issued(r),
		Recipe: opts.Recipe, Command: firstArg(argv), Outcome: outcome(err), Detail: errDetail(err)})
	if err != nil {
		return nil, err
	}
	defer p.Cleanup()
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, errb := &proc.TailBuffer{Limit: 2 * captureLimit}, &proc.TailBuffer{Limit: 2 * captureLimit}
	code, err := recipe.Run(runCtx, argv, p, cwd, recipe.Stdio{In: strings.NewReader(""), Out: out, Err: errb}, true)
	if err != nil {
		return nil, err
	}
	res := &CaptureResult{ExitCode: code, Entry: r.Entry.ID, Issued: r.Issued, Vars: p.Vars,
		TimedOut: errors.Is(runCtx.Err(), context.DeadlineExceeded), Warning: warning(r)}
	so, tso := out.Bytes()
	se, tse := errb.Bytes()
	so, se = p.Scrub(so), p.Scrub(se)
	if tso || len(so) > captureLimit {
		so, res.Truncated = so[max(0, len(so)-captureLimit):], true
	}
	if tse || len(se) > captureLimit {
		se, res.Truncated = se[max(0, len(se)-captureLimit):], true
	}
	res.Stdout, res.Stderr = string(so), string(se)
	return res, nil
}

// warning says whether a resolved secret is marked broken or has a note.
func warning(r *catalog.Resolution) string {
	switch {
	case r == nil || r.Entry == nil:
		return ""
	case r.Entry.Broken && r.Entry.Note != "":
		return fmt.Sprintf("%s is marked broken: %s", r.Entry.ID, r.Entry.Note)
	case r.Entry.Broken:
		return fmt.Sprintf("%s is marked broken; expect it to fail", r.Entry.ID)
	case r.Entry.Note != "":
		return fmt.Sprintf("note on %s: %s", r.Entry.ID, r.Entry.Note)
	}
	return ""
}

func firstArg(argv []string) string {
	if len(argv) == 0 {
		return ""
	}
	return argv[0]
}

// ErrValueNotAllowed means the entry doesn't allow returning its value.
var ErrValueNotAllowed = errors.New("this secret's backend doesn't allow returning the value")

// Value returns one field's raw value, if the entry allows it.
func (b *Broker) Value(ctx context.Context, q catalog.Query, field string) (secret.Value, *catalog.Resolution, error) {
	r, err := b.Catalog.Resolve(q)
	if err != nil {
		return secret.Value{}, nil, b.explain(q, err)
	}
	if !r.Entry.ValueAllowed {
		b.Audit.Record(audit.Event{Session: b.Session, Action: "value", Query: q.String(), Entry: r.Entry.ID, Outcome: "refused"})
		return secret.Value{}, r, fmt.Errorf("%w; use it through a recipe instead: %s", ErrValueNotAllowed, strings.Join(b.recipesFor(r.Entry, r.Issued), ", "))
	}
	vals, err := b.Catalog.Fetch(ctx, r)
	if err != nil {
		return secret.Value{}, r, err
	}
	defer vals.Wipe()
	if field == "" {
		def, _ := b.Catalog.Types.Get(r.Issued)
		if sf := def.SecretFields(); len(sf) == 1 {
			field = sf[0]
		} else if len(vals) == 1 {
			for k := range vals {
				field = k
			}
		}
	}
	v, ok := vals[field]
	if !ok {
		names := make([]string, 0, len(vals))
		for k := range vals {
			names = append(names, k)
		}
		sort.Strings(names)
		return secret.Value{}, r, fmt.Errorf("say which field (fields: %s)", strings.Join(names, ", "))
	}
	b.Audit.Record(audit.Event{Session: b.Session, Action: "value", Query: q.String(), Entry: r.Entry.ID, Outcome: "ok", Detail: field})
	return secret.New(append([]byte(nil), v.Bytes()...)), r, nil
}

// GitCredential answers git's credential protocol "get" for a host.
func (b *Broker) GitCredential(ctx context.Context, req map[string]string, w io.Writer) error {
	host := req["host"]
	// Only answer for HTTPS, so a token is never sent over plain HTTP.
	if host == "" || req["protocol"] != "https" {
		return nil
	}
	q := catalog.Query{Type: "git-host-credential", Service: host, Account: req["username"]}
	_, p, err := b.Prepare(ctx, q, recipe.Options{Env: map[string]string{"U": "username", "P": "password"}})
	b.Audit.Record(audit.Event{Session: b.Session, Action: "git-credential", Query: q.String(), Outcome: outcome(err), Detail: errDetail(err)})
	if err != nil {
		return nil // let git try its next helper
	}
	defer p.Cleanup()
	var user, pass string
	for _, kv := range p.Env {
		if v, ok := strings.CutPrefix(kv, "U="); ok {
			user = v
		}
		if v, ok := strings.CutPrefix(kv, "P="); ok {
			pass = v
		}
	}
	return recipe.WriteCredential(w, user, pass)
}

// SecretRequest asks for a missing secret.
type SecretRequest struct {
	Type       string   `json:"type"`
	Service    string   `json:"service"`
	Reason     string   `json:"reason"`
	Use        string   `json:"intended_use,omitempty"`
	Account    string   `json:"account,omitempty"`
	Scopes     []string `json:"scopes,omitempty"`
	ProposedID string   `json:"proposed_id,omitempty"`
}

// RequestSecret sends a request through the configured channels, in order,
// until one accepts it.
func (b *Broker) RequestSecret(ctx context.Context, req SecretRequest) (*triage.RequestRecord, error) {
	if req.Type == "" || req.Reason == "" {
		return nil, errors.New("type and reason are required")
	}
	def, ok := b.Catalog.Types.Get(req.Type)
	if !ok {
		return nil, fmt.Errorf("unknown type %q; define it first (secret_types with define) or use opaque", req.Type)
	}
	if r, err := b.Catalog.Resolve(catalog.Query{Type: req.Type, Service: req.Service, Account: req.Account}); err == nil && r.Issued == req.Type {
		return nil, fmt.Errorf("a %s for %q exists already (%s); use find_secret", req.Type, req.Service, r.Entry.ID)
	}
	names := b.Cfg.Request.ByType[req.Type]
	if len(names) == 0 {
		names = b.Cfg.Request.Channels
	}
	if len(names) == 0 {
		return nil, errors.New("no request channels are configured here; ask the user how this secret should be provided")
	}
	id := triage.NewRequestID()
	proposed := req.ProposedID
	if proposed == "" {
		proposed = strings.Trim(strings.NewReplacer(" ", "-", ":", "-").Replace(req.Type+"/"+req.Service), "/")
	}
	cr := channel.Request{
		ID: id, Kind: channel.KindSecret, Type: req.Type, Service: req.Service, Reason: req.Reason, Use: req.Use,
		Account: req.Account, Scopes: req.Scopes, ProposedID: proposed, Requester: b.Session,
		Attributes: map[string]string{backend.AttrType: req.Type, backend.AttrService: req.Service, backend.AttrID: proposed},
	}
	for _, name := range def.FieldNames() {
		f := def.Fields[name]
		if f.Secret {
			cr.Fields = append(cr.Fields, name+"*")
		} else {
			cr.Fields = append(cr.Fields, name)
		}
		required := !f.Optional && f.Default == ""
		if !f.Secret && !required {
			continue
		}
		spec := name
		if !required {
			spec += "?"
		}
		if f.Secret {
			spec += ":secret"
		}
		cr.FormFields = append(cr.FormFields, spec)
	}
	rec := &triage.RequestRecord{Request: cr, Status: "pending", Created: time.Now().UTC()}
	for _, name := range names {
		ch := b.Channels[name]
		res, err := ch.Send(ctx, cr)
		if err != nil {
			res = channel.Result{Status: channel.StatusFailed, Channel: name, Detail: err.Error()}
		}
		if res.Values != nil {
			res = b.storeReturned(ctx, req, proposed, res)
		}
		rec.Results = append(rec.Results, res)
		if res.Status != channel.StatusFailed {
			rec.Status = res.Status
			break
		}
	}
	b.Audit.Record(audit.Event{Session: b.Session, Action: "request", ID: id, Type: req.Type, Outcome: rec.Status, Detail: req.Service})
	if err := b.Triage.SaveRequest(rec); err != nil {
		return rec, err
	}
	if rec.Status == channel.StatusStored {
		b.refreshAfterChange(ctx)
	}
	return rec, nil
}

// storeReturned stores what a returning channel supplied, in store.backend at
// the request's attributes. The person who answered is its reviewer, so it is
// approved at once, by the channel; the usual checks (fields, no overwrite)
// still apply.
func (b *Broker) storeReturned(ctx context.Context, req SecretRequest, proposed string, res channel.Result) channel.Result {
	defer res.Values.Wipe()
	fail := func(err error) channel.Result {
		return channel.Result{Status: channel.StatusFailed, Channel: res.Channel, Detail: "storing the answer: " + err.Error()}
	}
	rec, err := b.Triage.Submit(ctx, triage.StoreRequest{
		Type: req.Type, Service: req.Service, Reason: req.Reason, Use: req.Use, ProposedID: proposed,
		Values: res.Values, Requester: b.Session,
	})
	if err != nil {
		return fail(err)
	}
	if rec.Status == triage.StatusPending {
		if _, err := b.Triage.Approve(ctx, rec.ID, "policy:channel:"+res.Channel, triage.ApproveOptions{}); err != nil {
			if _, rerr := b.Triage.Reject(ctx, rec.ID, "policy:channel:"+res.Channel, "storing failed: "+err.Error()); rerr != nil {
				logutil.FromCtx(ctx).Warn("Could not drop the quarantined answer", zap.String("id", rec.ID), zap.Error(rerr))
			}
			return fail(err)
		}
	}
	return channel.Result{Status: channel.StatusStored, Channel: res.Channel, Detail: "stored as " + proposed}
}

// Status reports on a request (r-...) or a triage record (p-..., t-...).
// Requests are re-resolved so they show fulfilled as soon as the secret is
// there.
func (b *Broker) Status(ctx context.Context, id string) (any, error) {
	if strings.HasPrefix(id, "r-") {
		rec, err := b.Triage.GetRequest(id)
		if err != nil {
			return nil, err
		}
		if r, err := b.Catalog.Resolve(catalog.Query{Type: rec.Type, Service: rec.Service, Account: rec.Account}); err == nil && r.Issued == rec.Type {
			rec.Status = "fulfilled"
			if err := b.Triage.SaveRequest(rec); err != nil {
				logutil.FromCtx(ctx).Warn("Could not update the request record", zap.String("id", id), zap.Error(err))
			}
			find, _ := b.Find(catalog.Query{Type: rec.Type, ID: r.Entry.ID})
			return map[string]any{"request": rec, "found": find}, nil
		}
		return map[string]any{"request": rec}, nil
	}
	return b.Triage.Get(id)
}

// StoreResult is a store request's outcome.
type StoreResult struct {
	Record   *triage.Record  `json:"record"`
	Reviewer *channel.Result `json:"reviewer,omitempty"`
}

// Store submits a store request and notifies the reviewer.
func (b *Broker) Store(ctx context.Context, req triage.StoreRequest) (*StoreResult, error) {
	req.Requester = b.Session
	rec, err := b.Triage.Submit(ctx, req)
	if err != nil {
		return nil, err
	}
	res := &StoreResult{Record: rec}
	if rec.Status == triage.StatusPending {
		res.Reviewer = b.notifyReviewer(ctx, rec)
	} else {
		b.refreshAfterChange(ctx)
	}
	return res, nil
}

// DefineType proposes or creates a type.
func (b *Broker) DefineType(ctx context.Context, def types.Def, reason string) (*StoreResult, error) {
	rec, err := b.Triage.SubmitType(ctx, def, reason, b.Session)
	if err != nil {
		return nil, err
	}
	res := &StoreResult{Record: rec}
	if rec.Status == triage.StatusPending {
		res.Reviewer = b.notifyReviewer(ctx, rec)
	} else {
		b.refreshAfterChange(ctx)
	}
	return res, nil
}

func (b *Broker) notifyReviewer(ctx context.Context, rec *triage.Record) *channel.Result {
	name := b.Cfg.Store.Reviewer.Channel
	ch, ok := b.Channels[name]
	if !ok {
		return &channel.Result{Status: channel.StatusFailed, Detail: "no reviewer channel is configured; a reviewer must run `agent-secrets triage list`"}
	}
	kind := channel.KindStoreReview
	if rec.Kind == triage.KindType {
		kind = channel.KindTypeReview
	}
	shapes := map[string]string{}
	for f, sh := range rec.Shapes {
		shapes[f] = sh.Summary()
	}
	res, err := ch.Send(ctx, channel.Request{ID: rec.ID, Kind: kind, Type: rec.Type, Service: rec.Service, Reason: rec.Reason,
		Use: rec.Use, Requester: rec.Requester, Attributes: rec.ProposedAttrs, Shapes: shapes})
	if err != nil {
		res = channel.Result{Status: channel.StatusFailed, Channel: name, Detail: err.Error()}
	}
	return &res
}

// Capabilities describes the environment.
func (b *Broker) Capabilities() map[string]any {
	var typeList []map[string]any
	for _, d := range b.Catalog.Types.All() {
		if !b.supported(d.Name) {
			continue
		}
		typeList = append(typeList, map[string]any{"name": d.Name, "origin": d.Origin, "chain": b.Catalog.Types.Chain(d.Name)})
	}
	backends := map[string]any{}
	for name, be := range b.Backends {
		backends[name] = map[string]any{"kind": be.Kind(), "caps": be.Caps(), "value_allowed": b.Cfg.Backends[name].ValueAllowed}
	}
	chans := map[string]string{}
	for name, c := range b.Cfg.Channels {
		chans[name] = c.Kind
	}
	return map[string]any{
		"version":     1,
		"environment": b.Cfg.Environment,
		"types":       typeList,
		"pinned":      b.Cfg.Types.Pin,
		"backends":    backends,
		"recipes":     []string{recipe.Env, recipe.File, recipe.Stdin, recipe.GitCredential, recipe.Value},
		"channels":    chans,
		"request":     b.Cfg.Request,
		"store":       map[string]any{"policy": b.Cfg.Store.Policy, "backend": b.Cfg.Store.Backend, "type_policy": b.Cfg.Types.Create},
	}
}

func (b *Broker) supported(name string) bool {
	if len(b.Cfg.Types.Supported) == 0 {
		return true
	}
	if d, ok := b.Catalog.Types.Get(name); ok && (d.Origin == types.OriginCreated || name == types.Opaque) {
		return true
	}
	return contains(b.Cfg.Types.Supported, name)
}
