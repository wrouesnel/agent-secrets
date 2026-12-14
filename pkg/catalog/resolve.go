package catalog

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/wrouesnel/agent-secrets/pkg/secret"
	"github.com/wrouesnel/agent-secrets/pkg/types"
)

// Query asks for a secret of a type for a service, or a specific entry.
type Query struct {
	Type    string `json:"type,omitempty"`
	Service string `json:"service,omitempty"`
	ID      string `json:"id,omitempty"`
	// Account narrows the match to entries whose username or user is this.
	Account string `json:"account,omitempty"`
}

// ParseRef parses the CLI's secret reference: "#id", "type#id",
// "type@service", "type" or "@service".
func ParseRef(s string) (Query, error) {
	if typ, id, ok := strings.Cut(s, "#"); ok {
		if id == "" {
			return Query{}, fmt.Errorf("empty id in %q", s)
		}
		return Query{Type: typ, ID: id}, nil
	}
	typ, service, _ := strings.Cut(s, "@")
	if typ == "" && service == "" {
		return Query{}, fmt.Errorf("empty secret reference")
	}
	return Query{Type: typ, Service: service}, nil
}

func (q Query) String() string {
	switch {
	case q.ID != "":
		return q.Type + "#" + q.ID
	case q.Service == "":
		return q.Type
	default:
		return q.Type + "@" + q.Service
	}
}

// Resolution is the answer to a query. It never holds values.
type Resolution struct {
	Requested string `json:"requested_type,omitempty"`
	// Issued is the type the answer is presented as: the requested type, or
	// a more generic one from its fallback chain.
	Issued string `json:"issued_type"`
	Entry  *Entry `json:"entry"`
	// FallbackPath lists the types tried, ending with Issued.
	FallbackPath []string `json:"fallback_path,omitempty"`
	Backend      string   `json:"backend"`
	Note         string   `json:"note,omitempty"`
}

// ErrNotFound means nothing matched.
var ErrNotFound = errors.New("no matching secret")

// AmbiguousError lists the candidates when more than one entry matched.
type AmbiguousError struct {
	Type       string
	Candidates []string
}

func (e *AmbiguousError) Error() string {
	if strings.HasPrefix(e.Type, "#") {
		return fmt.Sprintf("more than one secret has id %s: %s; give each a distinct id", e.Type[1:], strings.Join(e.Candidates, ", "))
	}
	return fmt.Sprintf("more than one %s secret matches: %s; pass an id (#id) to choose", e.Type, strings.Join(e.Candidates, ", "))
}

// AskOnlyError means the only match can't be used here.
type AskOnlyError struct {
	Entry *Entry
}

func (e *AskOnlyError) Error() string {
	return fmt.Sprintf("secret %s exists but can't be used through agent-secrets: %s", e.Entry.ID, e.Entry.AskOnly)
}

func (c *Catalog) servesQuery(e *Entry, q Query) bool {
	if q.Account != "" {
		for _, f := range []string{"username", "user"} {
			if src, ok := e.Fields[f]; ok && src.IsLiteral && src.Literal != q.Account {
				return false
			}
		}
	}
	return c.serves(e, q.Service)
}

func (c *Catalog) serves(e *Entry, service string) bool {
	if service == "" {
		return true
	}
	if strings.EqualFold(e.Service, service) {
		return true
	}
	for _, a := range e.Aliases {
		if strings.EqualFold(a, service) {
			return true
		}
	}
	return false
}

func (c *Catalog) isSupported(t string) bool {
	return c.supported == nil || c.supported[t]
}

// SetTypes replaces the type registry, for a type defined after the catalog
// was built. Types created at runtime are always supported.
func (c *Catalog) SetTypes(reg *types.Registry) {
	c.Types = reg
	if c.supported == nil {
		return
	}
	for _, d := range reg.All() {
		if d.Origin == types.OriginCreated {
			c.supported[d.Name] = true
		}
	}
}

// Resolve finds the one entry that answers q.
//
// With an id, that entry must exist and be of the requested type or one that
// projects down to it. Otherwise each type in the requested type's chain is
// tried in order (the type, its fallbacks, then opaque); at each step an
// entry of exactly that type wins over one of a more specific type that
// projects down to it. Two candidates at the same step is an error.
func (c *Catalog) Resolve(q Query) (*Resolution, error) {
	if q.ID != "" {
		e := c.Find(q.ID)
		if e == nil {
			return nil, fmt.Errorf("%w: no entry %q", ErrNotFound, q.ID)
		}
		if base, dup := c.DuplicateOf(q.ID); dup {
			var ids []string
			for _, other := range c.Entries {
				if b, ok := c.duplicate[other.ID]; ok && b == base {
					ids = append(ids, other.ID)
				}
			}
			return nil, &AmbiguousError{Type: "#" + base, Candidates: ids}
		}
		if !c.servesQuery(e, q) {
			return nil, fmt.Errorf("entry %s is for %q, not %q", e.ID, e.Service, q.Service)
		}
		if e.AskOnly != "" {
			return nil, &AskOnlyError{Entry: e}
		}
		issued := e.Type
		if q.Type != "" {
			if !c.Types.Generalizes(e.Type, q.Type) {
				return nil, fmt.Errorf("entry %s is a %s, which can't be used as a %s", e.ID, e.Type, q.Type)
			}
			issued = q.Type
		}
		return &Resolution{Requested: q.Type, Issued: issued, Entry: e, Backend: e.Backend, FallbackPath: []string{issued}}, nil
	}
	if q.Type == "" {
		// Any type for this service. Where two entries are the same account
		// as different types, such as a GitHub PAT and the git credential
		// for github.com, the more specific type answers.
		return c.pick(q, "", c.mostSpecific(c.matching(func(e *Entry) bool { return c.servesQuery(e, q) })))
	}
	if _, ok := c.Types.Get(q.Type); !ok {
		return nil, fmt.Errorf("unknown type %q; secret_types shows the known ones", q.Type)
	}
	chain := c.Types.Chain(q.Type)
	if c.pinned[q.Type] {
		chain = chain[:1]
	}
	var tried []string
	var askOnly *Entry
	for _, u := range chain {
		if u != q.Type && !c.isSupported(u) {
			continue
		}
		tried = append(tried, u)
		exact := c.matching(func(e *Entry) bool { return e.Type == u && c.servesQuery(e, q) })
		cands := exact
		if len(usable(cands)) == 0 && u != types.Opaque {
			cands = append(cands, c.matching(func(e *Entry) bool {
				return e.Type != u && c.servesQuery(e, q) && c.Types.Generalizes(e.Type, u)
			})...)
		}
		use := usable(cands)
		if len(use) == 0 {
			if len(cands) > 0 && askOnly == nil {
				askOnly = cands[0]
			}
			continue
		}
		res, err := c.pick(q, u, use)
		if err != nil {
			return nil, err
		}
		res.FallbackPath = tried
		if u != q.Type {
			res.Note = fmt.Sprintf("No %s for %q here; this is the more generic %s.", q.Type, q.Service, u)
			if u == types.Opaque {
				res.Note += " It's untyped: work out its shape from its fields and description."
			}
		}
		return res, nil
	}
	if askOnly != nil {
		return nil, &AskOnlyError{Entry: askOnly}
	}
	return nil, fmt.Errorf("%w: no %s for %q (tried %s)", ErrNotFound, q.Type, q.Service, strings.Join(tried, ", "))
}

func usable(es []*Entry) []*Entry {
	var out []*Entry
	for _, e := range es {
		if e.AskOnly == "" {
			out = append(out, e)
		}
	}
	return out
}

// mostSpecific drops each entry that another entry for the same account
// can stand in for, being of a more specific type.
func (c *Catalog) mostSpecific(es []*Entry) []*Entry {
	var out []*Entry
	for _, a := range es {
		covered := false
		for _, b := range es {
			if b != a && b.AskOnly == "" && b.Type != a.Type && c.Types.Generalizes(b.Type, a.Type) &&
				account(a) != "" && account(a) == account(b) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, a)
		}
	}
	return out
}

// account is the entry's literal username, if it has one.
func account(e *Entry) string {
	for _, f := range []string{"username", "user"} {
		if src, ok := e.Fields[f]; ok && src.IsLiteral {
			return src.Literal
		}
	}
	return ""
}

// working drops broken entries when a working one is among them.
func working(es []*Entry) []*Entry {
	var out []*Entry
	for _, e := range es {
		if !e.Broken {
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		return es
	}
	return out
}

func (c *Catalog) matching(pred func(*Entry) bool) []*Entry {
	var out []*Entry
	for _, e := range c.Entries {
		if pred(e) {
			out = append(out, e)
		}
	}
	return out
}

func (c *Catalog) pick(q Query, issued string, cands []*Entry) (*Resolution, error) {
	use := working(usable(cands))
	switch len(use) {
	case 0:
		if len(cands) > 0 {
			return nil, &AskOnlyError{Entry: cands[0]}
		}
		return nil, fmt.Errorf("%w for %s", ErrNotFound, q)
	case 1:
		e := use[0]
		if issued == "" {
			issued = e.Type
		}
		return &Resolution{Requested: q.Type, Issued: issued, Entry: e, Backend: e.Backend}, nil
	default:
		ids := make([]string, 0, len(use))
		for _, e := range use {
			ids = append(ids, e.ID)
		}
		sort.Strings(ids)
		t := issued
		if t == "" {
			t = "matching"
		}
		return nil, &AmbiguousError{Type: t, Candidates: ids}
	}
}

// Fetch reads the resolved entry's values and projects them onto the issued
// type. The caller must Wipe the result.
func (c *Catalog) Fetch(ctx context.Context, r *Resolution) (secret.Fields, error) {
	raw, err := c.Values(ctx, r.Entry)
	if err != nil {
		return nil, err
	}
	if r.Issued == r.Entry.Type || r.Issued == types.Opaque {
		return raw, nil
	}
	proj, ok := c.Types.Projection(r.Entry.Type, r.Issued)
	if !ok {
		raw.Wipe()
		return nil, fmt.Errorf("no projection from %s to %s", r.Entry.Type, r.Issued)
	}
	out := secret.Fields{}
	for target, src := range proj {
		if strings.HasPrefix(src, "=") {
			out[target] = secret.FromString(src[1:])
			continue
		}
		if v, ok := raw[src]; ok {
			out[target] = secret.New(append([]byte(nil), v.Bytes()...))
		}
	}
	raw.Wipe()
	if def, ok := c.Types.Get(r.Issued); ok {
		for name, f := range def.Fields {
			if _, have := out[name]; !have {
				if f.Default != "" {
					out[name] = secret.FromString(f.Default)
				} else if !f.Optional {
					out.Wipe()
					return nil, fmt.Errorf("entry %s has no %s field to give as a %s", r.Entry.ID, name, r.Issued)
				}
			}
		}
	}
	return out, nil
}
