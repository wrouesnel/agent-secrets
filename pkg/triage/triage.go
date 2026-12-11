// Package triage holds proposed stores and type definitions until a reviewer
// approves or rejects them. Values wait in the store backend under quarantine
// attributes; the metadata waits in a 0600 file with no values in it.
package triage

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/chigopher/pathlib"
	"github.com/spf13/afero"
	logutil "github.com/wrouesnel/go.logutil"
	"go.uber.org/zap"

	"github.com/wrouesnel/agent-secrets/pkg/audit"
	"github.com/wrouesnel/agent-secrets/pkg/backend"
	"github.com/wrouesnel/agent-secrets/pkg/catalog"
	"github.com/wrouesnel/agent-secrets/pkg/identity"
	"github.com/wrouesnel/agent-secrets/pkg/secret"
	"github.com/wrouesnel/agent-secrets/pkg/types"
)

// Record kinds and statuses.
const (
	KindStore = "store"
	KindType  = "type"

	StatusPending  = "pending"
	StatusApproved = "approved"
	StatusRejected = "rejected"
	StatusExpired  = "expired"
)

// Record is one pending or decided request. It never holds a secret value.
type Record struct {
	ID          string            `json:"id"`
	Kind        string            `json:"kind"`
	Status      string            `json:"status"`
	Created     time.Time         `json:"created"`
	Updated     time.Time         `json:"updated"`
	Requester   string            `json:"requester"`
	Reason      string            `json:"reason,omitempty"`
	Use         string            `json:"intended_use,omitempty"`
	Type        string            `json:"type,omitempty"`
	Service     string            `json:"service,omitempty"`
	ProposedID  string            `json:"proposed_id,omitempty"`
	Description string            `json:"description,omitempty"`
	Backend     string            `json:"backend,omitempty"`
	SecretKeys  []string          `json:"secret_fields,omitempty"`
	Plain       map[string]string `json:"plain_fields,omitempty"`
	Attributes  map[string]string `json:"attributes,omitempty"`
	TypeDef     *types.Def        `json:"type_definition,omitempty"`
	// Shapes describe each secret field's value without revealing it.
	Shapes map[string]Shape `json:"value_shapes,omitempty"`
	// ProposedAttrs are the attributes approval would store it under, before
	// the per-field attribute agent-secrets-field is added.
	ProposedAttrs  map[string]string `json:"proposed_attributes,omitempty"`
	ProposedLookup string            `json:"proposed_lookup,omitempty"`
	Verifications  []Verification    `json:"verifications,omitempty"`
	Reviewer       string            `json:"reviewer,omitempty"`
	ReviewedAt     *time.Time        `json:"reviewed_at,omitempty"`
	Decision       string            `json:"decision,omitempty"`
	FinalID        string            `json:"final_id,omitempty"`
	FinalAttrs     map[string]string `json:"final_attributes,omitempty"`
	Usage          string            `json:"usage,omitempty"`
}

// Manager runs triage for one environment.
type Manager struct {
	// Fs holds the state directory; nil means the OS filesystem.
	Fs           afero.Fs
	Dir          string
	Policy       string // triage, deny or direct
	TypePolicy   string // allow, triage or deny
	StoreBackend string
	TypeBackend  string
	TTL          time.Duration
	Catalog      *catalog.Catalog
	Audit        *audit.Log
	Now          func() time.Time
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now().UTC()
	}
	return time.Now().UTC()
}

// dir returns a path under the state directory.
func (m *Manager) dir(elems ...string) *pathlib.Path {
	fs := m.Fs
	if fs == nil {
		fs = afero.NewOsFs()
	}
	return pathlib.NewPath(m.Dir, pathlib.PathWithAfero(fs)).Join(elems...)
}

func (m *Manager) pendingDir() *pathlib.Path { return m.dir("pending") }

// writeAtomic writes data (0600) through a temporary file and a rename, so a
// reader never sees half a record.
func writeAtomic(p *pathlib.Path, data []byte) error {
	if err := p.Parent().MkdirAllMode(0o700); err != nil {
		return err
	}
	tmp := pathlib.NewPath(p.String()+".tmp", pathlib.PathWithAfero(p.Fs()))
	if err := tmp.WriteFileMode(data, 0o600); err != nil {
		return err
	}
	return tmp.Rename(p)
}

func newID(prefix string) string {
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

var idRe = regexp.MustCompile(`^[a-z]-[0-9a-f]{10}$`)

func (m *Manager) path(id string) (*pathlib.Path, error) {
	if !idRe.MatchString(id) {
		return nil, fmt.Errorf("invalid id %q", id)
	}
	return m.pendingDir().Join(id + ".json"), nil
}

// remove deletes a record.
func (m *Manager) remove(ctx context.Context, id string) error {
	p, err := m.path(id)
	if err != nil {
		return err
	}
	if err := p.Remove(); err != nil && !errors.Is(err, os.ErrNotExist) {
		logutil.FromCtx(ctx).Warn("Could not remove a triage record", zap.String("id", id), zap.Error(err))
		return err
	}
	return nil
}

func (m *Manager) save(r *Record) error {
	p, err := m.path(r.ID)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(p, data)
}

// Get loads a record.
func (m *Manager) Get(id string) (*Record, error) {
	p, err := m.path(id)
	if err != nil {
		return nil, err
	}
	data, err := p.ReadFile()
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("no triage record %s", id)
	}
	if err != nil {
		return nil, err
	}
	var r Record
	return &r, json.Unmarshal(data, &r)
}

// List returns records, newest first; status "" means all.
func (m *Manager) List(status string) ([]*Record, error) {
	entries, err := m.pendingDir().ReadDir()
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []*Record
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok {
			continue
		}
		r, err := m.Get(id)
		if err != nil {
			continue
		}
		if status == "" || r.Status == status {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out, nil
}

// StoreRequest proposes storing a secret.
type StoreRequest struct {
	Type        string
	Service     string
	Reason      string
	Use         string
	ProposedID  string
	Description string
	Attributes  map[string]string
	Values      secret.Fields
	TypeDef     *types.Def
	Requester   string
}

func (m *Manager) backend(name string) (backend.Backend, error) {
	b, ok := m.Catalog.Backends[name]
	if !ok {
		return nil, fmt.Errorf("no backend %q to store in; set store.backend", name)
	}
	if !b.Caps().Store {
		return nil, fmt.Errorf("backend %s can't store", name)
	}
	return b, nil
}

// typeFor returns the definition for a request, validating a new one.
func (m *Manager) typeFor(name string, def *types.Def) (*types.Def, error) {
	if d, ok := m.Catalog.Types.Get(name); ok {
		if def != nil {
			return nil, fmt.Errorf("type %s already exists; don't send a definition", name)
		}
		return d, nil
	}
	if def == nil {
		return nil, fmt.Errorf("type %s doesn't exist; send its definition with the store request, or define it first", name)
	}
	if def.Name != name {
		return nil, fmt.Errorf("the definition is for %s, not %s", def.Name, name)
	}
	if m.TypePolicy == "deny" {
		return nil, errors.New("creating types is turned off in this environment")
	}
	d := *def
	d.Origin = types.OriginCreated
	if err := m.Catalog.Types.Validate(&d); err != nil {
		return nil, err
	}
	return &d, nil
}

// splitFields separates secret and non-secret values, checking required
// fields. For open types every field is secret.
func splitFields(def *types.Def, vals secret.Fields) (secretKeys []string, plain map[string]string, err error) {
	plain = map[string]string{}
	for name, v := range vals {
		f, known := def.Fields[name]
		if !known && !def.Open {
			return nil, nil, fmt.Errorf("type %s has no field %q (fields: %s)", def.Name, name, strings.Join(def.FieldNames(), ", "))
		}
		if known && !f.Secret {
			plain[name] = v.Reveal()
			continue
		}
		secretKeys = append(secretKeys, name)
	}
	for name, f := range def.Fields {
		if _, ok := vals[name]; !ok && !f.Optional && f.Default == "" {
			return nil, nil, fmt.Errorf("field %q is required for type %s", name, def.Name)
		}
	}
	if len(secretKeys) == 0 {
		return nil, nil, errors.New("nothing secret to store")
	}
	sort.Strings(secretKeys)
	return secretKeys, plain, nil
}

func (m *Manager) quarantineRef(id, field string) backend.Ref {
	return backend.Ref{backend.AttrKind: backend.KindPending, backend.AttrPending: id, backend.AttrField: field,
		backend.AttrOwner: m.owner()}
}

// owner identifies this state directory on this host, so that GC run from
// another machine or state directory sharing the backend leaves this one's
// quarantined values alone. It is a hash, so it names neither.
func (m *Manager) owner() string {
	host, _ := os.Hostname()
	dir, err := filepath.Abs(m.Dir)
	if err != nil {
		dir = m.Dir
	}
	sum := sha256.Sum256([]byte(host + "\x00" + dir))
	return hex.EncodeToString(sum[:8])
}

// checkAttributes refuses attributes agent-secrets or the Secret Service
// manage themselves.
func checkAttributes(attrs map[string]string) error {
	for k := range attrs {
		if strings.HasPrefix(k, backend.ReservedPrefix) || strings.HasPrefix(k, "xdg:") {
			return fmt.Errorf("attribute %q is reserved", k)
		}
	}
	return nil
}

// Submit quarantines a store request, or with policy direct stores it at
// once. The caller should then notify the reviewer.
func (m *Manager) Submit(ctx context.Context, req StoreRequest) (*Record, error) {
	if m.Policy == "deny" {
		return nil, errors.New("storing secrets through agent-secrets is turned off in this environment")
	}
	if req.Reason == "" {
		return nil, errors.New("give a reason: the reviewer needs to know what this is for")
	}
	if err := checkAttributes(req.Attributes); err != nil {
		return nil, err
	}
	def, err := m.typeFor(req.Type, req.TypeDef)
	if err != nil {
		return nil, err
	}
	secretKeys, plain, err := splitFields(def, req.Values)
	if err != nil {
		return nil, err
	}
	b, err := m.backend(m.StoreBackend)
	if err != nil {
		return nil, err
	}
	now := m.now()
	r := &Record{
		ID: newID("p-"), Kind: KindStore, Status: StatusPending, Created: now, Updated: now,
		Requester: req.Requester, Reason: req.Reason, Use: req.Use, Type: req.Type, Service: req.Service,
		ProposedID: req.ProposedID, Description: req.Description, Backend: b.Name(),
		SecretKeys: secretKeys, Plain: plain, Attributes: req.Attributes,
	}
	if req.TypeDef != nil {
		r.TypeDef = def
	}
	r.Shapes = map[string]Shape{}
	for _, k := range secretKeys {
		r.Shapes[k] = ShapeOf(req.Values[k])
	}
	r.ProposedAttrs = r.finalAttrs(r.defaultFinalID(), nil)
	r.ProposedLookup = fmt.Sprintf("agent-secrets find '#%s'", r.defaultFinalID())
	// Save the record before quarantining, so that GC in another session
	// never sees the values without a record and deletes them as orphans.
	if err := m.save(r); err != nil {
		return nil, err
	}
	for _, k := range secretKeys {
		label := fmt.Sprintf("agent-secrets pending %s %s", r.ID, k)
		if err := b.Store(ctx, m.quarantineRef(r.ID, k), label, req.Values[k], false); err != nil {
			m.dropQuarantine(ctx, r)
			_ = m.remove(ctx, r.ID)
			return nil, fmt.Errorf("quarantining %s: %w", k, err)
		}
	}
	m.Audit.Record(audit.Event{Session: req.Requester, Action: "store.submit", ID: r.ID, Type: r.Type, Backend: r.Backend, Outcome: "pending", Detail: req.Service})
	if m.Policy == "direct" {
		return m.Approve(ctx, r.ID, "policy:direct", ApproveOptions{})
	}
	return r, nil
}

// SubmitType proposes a new type. With type policy allow it is defined at
// once.
func (m *Manager) SubmitType(ctx context.Context, def types.Def, reason, requester string) (*Record, error) {
	d, err := m.typeFor(def.Name, &def)
	if err != nil {
		return nil, err
	}
	now := m.now()
	r := &Record{ID: newID("t-"), Kind: KindType, Status: StatusPending, Created: now, Updated: now,
		Requester: requester, Reason: reason, Type: def.Name, TypeDef: d, Backend: m.TypeBackend}
	if m.TypePolicy == "allow" {
		if err := m.defineType(ctx, d); err != nil {
			return nil, err
		}
		r.Status, r.Reviewer, r.Decision = StatusApproved, "policy:allow", "created at once by policy"
		r.Usage = fmt.Sprintf("Store secrets of this type with: agent-secrets store --type %s ...", d.Name)
		m.Audit.Record(audit.Event{Session: requester, Action: "type.define", Type: d.Name, Backend: m.TypeBackend, Outcome: "created"})
		return r, nil
	}
	if err := m.save(r); err != nil {
		return nil, err
	}
	m.Audit.Record(audit.Event{Session: requester, Action: "type.submit", ID: r.ID, Type: d.Name, Outcome: "pending"})
	return r, nil
}

func (m *Manager) defineType(ctx context.Context, d *types.Def) error {
	b, ok := m.Catalog.Backends[m.TypeBackend]
	if !ok || !backend.CanHoldTypes(b) {
		return fmt.Errorf("no backend that can hold type definitions (types.backend is %q)", m.TypeBackend)
	}
	def := *d
	if err := backend.DefineType(ctx, b, def); err != nil {
		return err
	}
	// Make it usable in this process too.
	var configured, created []types.Def
	for _, t := range m.Catalog.Types.All() {
		switch t.Origin {
		case types.OriginConfig:
			configured = append(configured, *t)
		case types.OriginCreated:
			created = append(created, *t)
		}
	}
	reg, problems, err := types.NewRegistry(configured, append(created, def))
	if err == nil && len(problems) == 0 {
		m.Catalog.SetTypes(reg)
	}
	return nil
}

// ApproveOptions let the reviewer amend a request.
type ApproveOptions struct {
	FinalID    string
	Attributes map[string]string
	Overwrite  bool
}

var slugRe = regexp.MustCompile(`[^a-zA-Z0-9._@/-]+`)

func (m *Manager) dropQuarantine(ctx context.Context, r *Record) {
	b, ok := m.Catalog.Backends[r.Backend]
	if !ok {
		return
	}
	for _, k := range r.SecretKeys {
		if err := b.Delete(ctx, m.quarantineRef(r.ID, k)); err != nil && !errors.Is(err, backend.ErrNotFound) {
			logutil.FromCtx(ctx).Warn("Could not delete a quarantined value", zap.String("id", r.ID), zap.String("field", k), zap.Error(err))
		}
	}
}

func exists(ctx context.Context, b backend.Backend, ref backend.Ref) (bool, error) {
	items, err := b.Enumerate(ctx)
	if err != nil {
		return false, err
	}
	for _, it := range items {
		if len(it.Attrs) == len(ref) && backend.Matches(it.Attrs, ref) {
			return true, nil
		}
	}
	return false, nil
}

// Approve stores a pending request at its final attributes, or defines a
// pending type. It refuses self-approval and, without Overwrite, refuses to
// replace an existing entry or item.
func (m *Manager) Approve(ctx context.Context, id, reviewer string, opts ApproveOptions) (*Record, error) {
	r, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if r.Status != StatusPending {
		return nil, fmt.Errorf("%s is %s, not pending", id, r.Status)
	}
	if !strings.HasPrefix(reviewer, "policy:") && identity.Same(reviewer, r.Requester) {
		return nil, errors.New("the requester can't approve its own request")
	}
	if r.Kind == KindType {
		if _, exists := m.Catalog.Types.Get(r.TypeDef.Name); exists {
			return nil, fmt.Errorf("type %s exists already", r.TypeDef.Name)
		}
		if err := m.defineType(ctx, r.TypeDef); err != nil {
			return nil, err
		}
		r.Status, r.Reviewer, r.Updated = StatusApproved, reviewer, m.now()
		r.ReviewedAt = &r.Updated
		r.Usage = fmt.Sprintf("Type %s is defined.", r.TypeDef.Name)
		m.Audit.Record(audit.Event{Session: reviewer, Action: "type.approve", ID: r.ID, Type: r.Type, Outcome: "approved"})
		return r, m.save(r)
	}

	if err := checkAttributes(opts.Attributes); err != nil {
		return nil, err
	}
	b, err := m.backend(r.Backend)
	if err != nil {
		return nil, err
	}
	finalID := opts.FinalID
	if finalID == "" {
		finalID = r.defaultFinalID()
	}
	old := m.Catalog.Find(finalID)
	if old != nil && !opts.Overwrite {
		return nil, fmt.Errorf("entry %s exists already; pass --overwrite to replace it, or choose another id", finalID)
	}
	if old != nil && old.Backend != r.Backend {
		return nil, fmt.Errorf("entry %s is in backend %s, not %s; choose another id", finalID, old.Backend, r.Backend)
	}
	base := r.finalAttrs(finalID, opts.Attributes)
	refs := map[string]backend.Ref{}
	for _, k := range r.SecretKeys {
		ref := backend.Ref(base).Clone()
		ref[backend.AttrField] = k
		refs[k] = ref
		if !opts.Overwrite {
			found, err := exists(ctx, b, ref)
			if err != nil {
				return nil, err
			}
			if found {
				return nil, fmt.Errorf("an item with the final attributes for %s exists already; pass --overwrite to replace it", k)
			}
		}
	}
	if r.TypeDef != nil {
		if _, ok := m.Catalog.Types.Get(r.TypeDef.Name); !ok {
			if err := m.defineType(ctx, r.TypeDef); err != nil {
				return nil, fmt.Errorf("defining type %s: %w", r.TypeDef.Name, err)
			}
		}
	}
	// Without overwrite, a failure part way removes the fields already
	// stored, so the request can simply be approved again. Replaced items
	// can't be restored, so with overwrite the error says what happened.
	var stored []string
	fail := func(k string, err error) (*Record, error) {
		if opts.Overwrite {
			return nil, fmt.Errorf("storing %s: %w (fields already replaced: %s)", k, err, strings.Join(stored, ", "))
		}
		for _, done := range stored {
			if derr := b.Delete(ctx, refs[done]); derr != nil {
				logutil.FromCtx(ctx).Warn("Could not roll back a stored field", zap.String("id", r.ID), zap.String("field", done), zap.Error(derr))
				return nil, fmt.Errorf("storing %s: %w (and could not remove field %s already stored: %v)", k, err, done, derr)
			}
		}
		return nil, fmt.Errorf("storing %s: %w (nothing was stored)", k, err)
	}
	for _, k := range r.SecretKeys {
		v, err := b.Get(ctx, m.quarantineRef(r.ID, k))
		if err != nil {
			return fail(k, fmt.Errorf("reading the quarantined value: %w", err))
		}
		label := fmt.Sprintf("%s (%s)", finalID, k)
		if r.Description != "" {
			label = fmt.Sprintf("%s: %s (%s)", finalID, r.Description, k)
		}
		err = b.Store(ctx, refs[k], label, v, opts.Overwrite)
		if err == nil {
			var back secret.Value
			back, err = b.Get(ctx, refs[k])
			if err == nil && !bytes.Equal(back.Bytes(), v.Bytes()) {
				err = errors.New("the stored copy doesn't match")
			}
			back.Wipe()
		}
		v.Wipe()
		if err != nil {
			return fail(k, err)
		}
		stored = append(stored, k)
	}
	// Overwriting an entry made of other items (a rule-discovered one, say)
	// replaces it: remove its items that weren't just overwritten, so the id
	// doesn't end up on two secrets.
	if old != nil && opts.Overwrite {
		for _, fs := range old.Fields {
			if len(fs.Ref) == 0 || isOneOf(fs.Ref, refs) {
				continue
			}
			if err := b.Delete(ctx, fs.Ref); err != nil && !errors.Is(err, backend.ErrNotFound) {
				return nil, fmt.Errorf("stored, but removing the replaced entry's item failed: %w", err)
			}
		}
	}
	m.dropQuarantine(ctx, r)
	r.Status, r.Reviewer, r.Updated, r.FinalID = StatusApproved, reviewer, m.now(), finalID
	r.ReviewedAt = &r.Updated
	r.FinalAttrs = base
	r.Usage = fmt.Sprintf("agent-secrets exec '#%s' -- <command>   (or find_secret with id %s)", finalID, finalID)
	m.Audit.Record(audit.Event{Session: reviewer, Action: "store.approve", ID: r.ID, Entry: finalID, Type: r.Type, Backend: r.Backend, Outcome: "approved"})
	return r, m.save(r)
}

func isOneOf(ref backend.Ref, refs map[string]backend.Ref) bool {
	for _, r := range refs {
		if len(r) == len(ref) && backend.Matches(ref, r) {
			return true
		}
	}
	return false
}

func (r *Record) defaultFinalID() string {
	if r.ProposedID != "" {
		return r.ProposedID
	}
	return slugRe.ReplaceAllString(r.Type+"/"+r.Service, "-")
}

// finalAttrs are the attributes an approved value is stored under (each
// secret field also gets agent-secrets-field): the requester's proposed
// attributes, the reviewer's amendments, and the self-describing ones.
func (r *Record) finalAttrs(finalID string, amend map[string]string) map[string]string {
	base := map[string]string{}
	for k, v := range r.Attributes {
		base[k] = v
	}
	for k, v := range amend {
		base[k] = v
	}
	base[backend.AttrType] = r.Type
	base[backend.AttrService] = r.Service
	base[backend.AttrID] = finalID
	for k, v := range r.Plain {
		base["agent-secrets-f-"+k] = v
	}
	return base
}

// Reject deletes the quarantined values and records the reason.
func (m *Manager) Reject(ctx context.Context, id, reviewer, reason string) (*Record, error) {
	r, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if r.Status != StatusPending {
		return nil, fmt.Errorf("%s is %s, not pending", id, r.Status)
	}
	m.dropQuarantine(ctx, r)
	r.Status, r.Reviewer, r.Decision, r.Updated = StatusRejected, reviewer, reason, m.now()
	r.ReviewedAt = &r.Updated
	m.Audit.Record(audit.Event{Session: reviewer, Action: r.Kind + ".reject", ID: r.ID, Type: r.Type, Outcome: "rejected", Detail: reason})
	return r, m.save(r)
}

// GC expires pending requests older than the TTL (deleting their values),
// and removes decided records older than the TTL. Quarantined values with no
// record are deleted too.
func (m *Manager) GC(ctx context.Context) (expired, removed int, err error) {
	recs, err := m.List("")
	if err != nil {
		return 0, 0, err
	}
	now := m.now()
	known := map[string]bool{}
	for _, r := range recs {
		known[r.ID] = true
		age := now.Sub(r.Updated)
		switch {
		case r.Status == StatusPending && age > m.TTL:
			m.dropQuarantine(ctx, r)
			r.Status, r.Decision, r.Updated = StatusExpired, "not reviewed in time", now
			if err := m.save(r); err != nil {
				return expired, removed, err
			}
			m.Audit.Record(audit.Event{Action: r.Kind + ".expire", ID: r.ID, Type: r.Type, Outcome: "expired"})
			expired++
		case r.Status != StatusPending && age > m.TTL:
			if m.remove(ctx, r.ID) == nil {
				removed++
			}
		}
	}
	for name, b := range m.Catalog.Backends {
		if !b.Caps().Enumerate || !b.Caps().Delete {
			continue
		}
		items, err := b.Enumerate(ctx)
		if err != nil {
			logutil.FromCtx(ctx).Debug("Could not list a backend for quarantine clean-up", zap.String("backend", name), zap.Error(err))
			continue
		}
		for _, it := range items {
			id := it.Attrs[backend.AttrPending]
			if it.Attrs[backend.AttrKind] == backend.KindPending && id != "" && it.Attrs[backend.AttrOwner] == m.owner() {
				if r, ok := findRec(recs, id); !ok || r.Status != StatusPending {
					if err := b.Delete(ctx, it.Attrs); err != nil {
						logutil.FromCtx(ctx).Warn("Could not delete an orphaned quarantined value", zap.String("id", id), zap.Error(err))
						continue
					}
					m.Audit.Record(audit.Event{Action: "quarantine.cleanup", ID: id, Backend: name, Outcome: "deleted"})
				}
			}
		}
	}
	return expired, removed, nil
}

func findRec(recs []*Record, id string) (*Record, bool) {
	for _, r := range recs {
		if r.ID == id {
			return r, true
		}
	}
	return nil, false
}
