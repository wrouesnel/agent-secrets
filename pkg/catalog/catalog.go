// Package catalog builds the list of available secrets from backends and
// configuration, and resolves requests for a type and service to one entry.
package catalog

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/wrouesnel/agent-secrets/pkg/backend"
	"github.com/wrouesnel/agent-secrets/pkg/config"
	"github.com/wrouesnel/agent-secrets/pkg/secret"
	"github.com/wrouesnel/agent-secrets/pkg/types"
)

// FieldSource says where one field's value comes from.
type FieldSource struct {
	// Ref locates a value in the entry's backend; empty for literals.
	Ref backend.Ref `json:"attributes,omitempty"`
	// Literal is a non-secret value (from an attribute, a default or config).
	Literal string `json:"value,omitempty"`
	// IsLiteral distinguishes an empty literal from a backend value.
	IsLiteral bool `json:"-"`
}

// Entry is one secret in the catalog. It never holds a value.
type Entry struct {
	ID          string                 `json:"id"`
	Type        string                 `json:"type"`
	Service     string                 `json:"service,omitempty"`
	Aliases     []string               `json:"aliases,omitempty"`
	Description string                 `json:"description,omitempty"`
	Label       string                 `json:"label,omitempty"`
	Backend     string                 `json:"backend"`
	Fields      map[string]FieldSource `json:"fields"`
	// AskOnly, when set, means the entry is listed but can't be used here;
	// the note says whom to ask.
	AskOnly string `json:"ask_only,omitempty"`
	// Broken marks a secret known not to work; Note says more. Both come
	// from status rules.
	Broken       bool   `json:"broken,omitempty"`
	Note         string `json:"note,omitempty"`
	ValueAllowed bool   `json:"value_allowed,omitempty"`
	// Origin says how the entry was found: a rule, self-described, config
	// or unmatched.
	Origin string `json:"origin"`
}

// FieldNames returns the entry's field names, sorted.
func (e *Entry) FieldNames() []string {
	out := make([]string, 0, len(e.Fields))
	for k := range e.Fields {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Catalog is the set of entries plus the types and backends behind them.
type Catalog struct {
	Types    *types.Registry
	Backends map[string]backend.Backend
	Entries  []*Entry
	// Problems are non-fatal issues found while building: unreadable type
	// definitions, duplicate ids and the like.
	Problems []string

	supported map[string]bool
	pinned    map[string]bool
	duplicate map[string]string
}

// Build enumerates the backends and applies the configuration.
func Build(ctx context.Context, cfg *config.Config, backends map[string]backend.Backend) (*Catalog, error) {
	c := &Catalog{Backends: backends, supported: map[string]bool{}, pinned: map[string]bool{}}

	// Types: built-in, configured, then created ones held by backends.
	var created []types.Def
	names := sortedKeys(backends)
	for _, name := range names {
		b := backends[name]
		if !backend.CanHoldTypes(b) {
			continue
		}
		defs, problems, err := backend.StoredTypes(ctx, b)
		if err != nil {
			c.Problems = append(c.Problems, fmt.Sprintf("reading types from %s: %v", name, err))
			continue
		}
		for _, p := range problems {
			c.Problems = append(c.Problems, p.Error())
		}
		created = append(created, defs...)
	}
	reg, problems, err := types.NewRegistry(cfg.Types.Define, created)
	if err != nil {
		return nil, err
	}
	for _, p := range problems {
		c.Problems = append(c.Problems, p.Error())
	}
	c.Types = reg
	for _, t := range cfg.Types.Supported {
		c.supported[t] = true
	}
	for _, d := range reg.All() {
		if d.Origin == types.OriginCreated || d.Name == types.Opaque {
			c.supported[d.Name] = true
		}
	}
	if len(cfg.Types.Supported) == 0 {
		c.supported = nil // everything
	}
	for _, t := range cfg.Types.Pin {
		c.pinned[t] = true
	}

	// Entries discovered from backends.
	for _, name := range names {
		b := backends[name]
		if !b.Caps().Enumerate {
			continue
		}
		items, err := b.Enumerate(ctx)
		if err != nil {
			c.Problems = append(c.Problems, fmt.Sprintf("enumerating %s: %v", name, err))
			continue
		}
		c.discover(cfg, name, items)
	}

	// Entries declared by hand.
	for _, ec := range cfg.Catalog.Entries {
		e := &Entry{
			ID: ec.ID, Type: ec.Type, Service: ec.Service, Aliases: ec.Aliases,
			Description: ec.Description, Backend: ec.Backend, Fields: map[string]FieldSource{}, Origin: "config", AskOnly: ec.AskOnly,
		}
		if e.Backend == "" {
			e.Backend = cfg.Store.Backend
		}
		for f, ref := range ec.Fields {
			if ref.Attributes != nil {
				e.Fields[f] = FieldSource{Ref: backend.Ref(ref.Attributes)}
			} else {
				e.Fields[f] = FieldSource{Literal: ref.Value, IsLiteral: true}
			}
		}
		e.ValueAllowed = valueAllowed(cfg, e.Backend, ec.ValueAllowed)
		c.add(e)
	}

	sort.Slice(c.Entries, func(i, j int) bool { return c.Entries[i].ID < c.Entries[j].ID })
	for _, e := range c.Entries {
		for _, r := range cfg.Catalog.Status {
			if statusMatches(r, e) {
				e.Broken = e.Broken || r.Broken
				if r.Note != "" {
					e.Note = r.Note
				}
			}
		}
	}
	return c, nil
}

// statusMatches reports whether a status rule selects e: by id pattern,
// and by the attributes of any of its backend items.
func statusMatches(r config.StatusRule, e *Entry) bool {
	if r.ID != "" {
		if ok, _ := path.Match(r.ID, e.ID); !ok {
			return false
		}
	}
	if len(r.Match) == 0 {
		return r.Backend == "" || r.Backend == e.Backend
	}
	for _, f := range e.Fields {
		if f.Ref != nil && ruleMatches(r.MatchRule, e.Backend, f.Ref) {
			return true
		}
	}
	return false
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func valueAllowed(cfg *config.Config, backendName string, override *bool) bool {
	if override != nil {
		return *override
	}
	return cfg.Backends[backendName].ValueAllowed
}

func (c *Catalog) add(e *Entry) {
	if _, ok := c.Types.Get(e.Type); !ok {
		c.Problems = append(c.Problems, fmt.Sprintf("entry %s has unknown type %q; listing it as opaque", e.ID, e.Type))
		e.Type = types.Opaque
	}
	// Two secrets claiming one id are both listed, under numbered ids, but
	// neither can be used by id: which one got the bare id would depend on
	// enumeration order, so an id could silently switch secrets.
	base := e.ID
	if first := c.Find(base); first != nil {
		if c.duplicate == nil {
			c.duplicate = map[string]string{}
		}
		for n := 2; c.Find(e.ID) != nil; n++ {
			e.ID = fmt.Sprintf("%s-%d", base, n)
		}
		c.duplicate[base] = base
		c.duplicate[e.ID] = base
		c.Problems = append(c.Problems, fmt.Sprintf("duplicate entry id %s: listed again as %s; give each a distinct id", base, e.ID))
	}
	c.Entries = append(c.Entries, e)
}

// DuplicateOf returns the id that more than one entry claims, if id is
// one of them.
func (c *Catalog) DuplicateOf(id string) (string, bool) {
	base, ok := c.duplicate[id]
	return base, ok
}

// Find returns the entry with this id.
func (c *Catalog) Find(id string) *Entry {
	for _, e := range c.Entries {
		if e.ID == id {
			return e
		}
	}
	return nil
}

func ruleMatches(r config.MatchRule, backendName string, attrs backend.Ref) bool {
	if r.Backend != "" && r.Backend != backendName {
		return false
	}
	return backend.Matches(attrs, backend.Ref(r.Match))
}

type group struct {
	key   string
	items []backend.Item
	rule  *config.Rule
	self  bool
}

func (c *Catalog) discover(cfg *config.Config, backendName string, items []backend.Item) {
	groups := map[string]*group{}
	var order []string
	addTo := func(key string, it backend.Item, rule *config.Rule, self bool) {
		g, ok := groups[key]
		if !ok {
			g = &group{key: key, rule: rule, self: self}
			groups[key] = g
			order = append(order, key)
		}
		g.items = append(g.items, it)
	}

item:
	for _, it := range items {
		if it.Attrs[backend.AttrKind] != "" {
			continue // type definitions and quarantined values
		}
		for _, h := range cfg.Catalog.Hide {
			if ruleMatches(h, backendName, it.Attrs) {
				continue item
			}
		}
		for _, a := range cfg.Catalog.AskOnly {
			if ruleMatches(a.MatchRule, backendName, it.Attrs) {
				key := "ask\x00" + groupKey(it.Attrs, nil, "field")
				addTo(key, it, &config.Rule{Description: a.Note}, false)
				continue item
			}
		}
		if it.Attrs[backend.AttrType] != "" {
			key := "self\x00" + groupKey(it.Attrs, nil, backend.AttrField)
			addTo(key, it, nil, true)
			continue
		}
		for i := range cfg.Catalog.Discover {
			r := &cfg.Catalog.Discover[i]
			if ruleMatches(r.MatchRule, backendName, it.Attrs) {
				key := fmt.Sprintf("rule%d\x00%s", i, groupKey(it.Attrs, r.GroupBy, fieldAttr(r)))
				addTo(key, it, r, false)
				continue item
			}
		}
		if cfg.Catalog.Unmatched == "opaque" {
			addTo("unmatched\x00"+groupKey(it.Attrs, nil, "field"), it, nil, false)
		}
	}

	for _, key := range order {
		g := groups[key]
		var e *Entry
		switch {
		case strings.HasPrefix(key, "ask\x00"):
			e = c.unmatchedEntry(g, "field")
			e.AskOnly = g.rule.Description
			if e.AskOnly == "" {
				e.AskOnly = "This secret can't be used through agent-secrets here; ask whoever manages secrets."
			}
			e.Origin = "ask-only"
		case g.self:
			e = c.selfEntry(g)
		case g.rule != nil:
			e = c.ruleEntry(g)
			e.ValueAllowed = valueAllowed(cfg, backendName, g.rule.ValueAllowed)
		default:
			e = c.unmatchedEntry(g, "field")
		}
		e.Backend = backendName
		if g.rule == nil || strings.HasPrefix(key, "ask\x00") {
			e.ValueAllowed = valueAllowed(cfg, backendName, nil)
		}
		if e.AskOnly != "" {
			e.ValueAllowed = false
		}
		c.add(e)
	}
}

func fieldAttr(r *config.Rule) string {
	if r.FieldAttr != "" {
		return r.FieldAttr
	}
	return "field"
}

// groupKey identifies an entry: the groupBy attributes, or all attributes
// except the field attribute.
func groupKey(attrs backend.Ref, groupBy []string, fieldAttr string) string {
	var keys []string
	if len(groupBy) > 0 {
		keys = groupBy
	} else {
		for k := range attrs {
			if k != fieldAttr {
				keys = append(keys, k)
			}
		}
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+attrs[k])
	}
	return strings.Join(parts, "\x00")
}

// common returns the attributes every item in the group shares.
func common(items []backend.Item) backend.Ref {
	out := items[0].Attrs.Clone()
	for _, it := range items[1:] {
		for k, v := range out {
			if it.Attrs[k] != v {
				delete(out, k)
			}
		}
	}
	return out
}

var tmplRe = regexp.MustCompile(`\{([^{}]+)\}`)

func expand(tmpl string, attrs backend.Ref) string {
	return tmplRe.ReplaceAllStringFunc(tmpl, func(m string) string {
		return attrs[m[1:len(m)-1]]
	})
}

var slugRe = regexp.MustCompile(`[^a-zA-Z0-9._@/-]+`)

// defaultID builds a readable id from the identifying attributes: service,
// host or server and user first, then the rest in name order.
func defaultID(attrs backend.Ref, skip ...string) string {
	skipSet := map[string]bool{}
	for _, s := range skip {
		skipSet[s] = true
	}
	// An exec backend's key is redundant next to the attributes parsed
	// from it; on its own, it is the id.
	if _, ok := attrs[backend.AttrKey]; ok {
		for k := range attrs {
			if k != backend.AttrKey && !skipSet[k] {
				skipSet[backend.AttrKey] = true
				break
			}
		}
	}
	var parts []string
	used := map[string]bool{}
	for _, k := range []string{"service", "host", "server", "user", "purpose"} {
		if v, ok := attrs[k]; ok && !skipSet[k] {
			parts = append(parts, v)
			used[k] = true
		}
	}
	var rest []string
	for k := range attrs {
		if !used[k] && !skipSet[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	for _, k := range rest {
		parts = append(parts, attrs[k])
	}
	id := slugRe.ReplaceAllString(strings.Join(parts, "/"), "-")
	if id == "" {
		id = "item"
	}
	return id
}

// defaultService guesses the service from the usual attributes.
func defaultService(attrs backend.Ref) string {
	for _, k := range []string{"host", "server", "service", "application"} {
		if v := attrs[k]; v != "" {
			return v
		}
	}
	return ""
}

func (c *Catalog) unmatchedEntry(g *group, fieldAttr string) *Entry {
	attrs := common(g.items)
	e := &Entry{
		ID:      defaultID(attrs, fieldAttr),
		Type:    types.Opaque,
		Service: defaultService(attrs),
		Label:   g.items[0].Label,
		Fields:  map[string]FieldSource{},
		Origin:  "unmatched",
	}
	for _, it := range g.items {
		name := it.Attrs[fieldAttr]
		if name == "" {
			name = "value"
		}
		e.Fields[name] = FieldSource{Ref: it.Attrs}
	}
	return e
}

func (c *Catalog) selfEntry(g *group) *Entry {
	attrs := common(g.items)
	e := &Entry{
		ID:      attrs[backend.AttrID],
		Type:    attrs[backend.AttrType],
		Service: attrs[backend.AttrService],
		Label:   g.items[0].Label,
		Fields:  map[string]FieldSource{},
		Origin:  "self-described",
	}
	if e.ID == "" {
		e.ID = defaultID(attrs, backend.AttrField)
	}
	def, _ := c.Types.Get(e.Type)
	for _, it := range g.items {
		name := it.Attrs[backend.AttrField]
		if name == "" && def != nil {
			if sf := def.SecretFields(); len(sf) > 0 {
				name = sf[0]
			}
		}
		if name == "" {
			name = "value"
		}
		e.Fields[name] = FieldSource{Ref: it.Attrs}
	}
	// Non-secret fields are stored as attributes "agent-secrets-f-<name>".
	for k, v := range attrs {
		if strings.HasPrefix(k, "agent-secrets-f-") {
			e.Fields[strings.TrimPrefix(k, "agent-secrets-f-")] = FieldSource{Literal: v, IsLiteral: true}
		}
	}
	return e
}

func (c *Catalog) ruleEntry(g *group) *Entry {
	r := g.rule
	fa := fieldAttr(r)
	attrs := common(g.items)
	e := &Entry{
		Type:        r.Type,
		Service:     expand(r.Service, attrs),
		Description: expand(r.Description, attrs),
		AskOnly:     expand(r.AskOnly, attrs),
		Label:       g.items[0].Label,
		Fields:      map[string]FieldSource{},
		Origin:      "rule",
	}
	for _, a := range r.Aliases {
		e.Aliases = append(e.Aliases, expand(a, attrs))
	}
	if r.ID != "" {
		e.ID = expand(r.ID, attrs)
	} else {
		e.ID = defaultID(attrs, fa)
	}
	if e.Service == "" {
		e.Service = defaultService(attrs)
	}
	byField := map[string]backend.Item{}
	for _, it := range g.items {
		byField[it.Attrs[fa]] = it
	}
	if len(r.Fields) > 0 {
		for f, src := range r.Fields {
			switch {
			case src == "secret":
				e.Fields[f] = FieldSource{Ref: g.items[0].Attrs}
			case strings.HasPrefix(src, "secret:"):
				if it, ok := byField[strings.TrimPrefix(src, "secret:")]; ok {
					e.Fields[f] = FieldSource{Ref: it.Attrs}
				}
			case strings.HasPrefix(src, "attr:"):
				if v, ok := attrs[strings.TrimPrefix(src, "attr:")]; ok {
					e.Fields[f] = FieldSource{Literal: v, IsLiteral: true}
				}
			case strings.HasPrefix(src, "="):
				e.Fields[f] = FieldSource{Literal: src[1:], IsLiteral: true}
			}
		}
		return e
	}
	def, _ := c.Types.Get(r.Type)
	if len(g.items) == 1 && g.items[0].Attrs[fa] == "" {
		name := "value"
		if def != nil {
			if sf := def.SecretFields(); len(sf) > 0 {
				name = sf[0]
			}
		}
		e.Fields[name] = FieldSource{Ref: g.items[0].Attrs}
		return e
	}
	for name, it := range byField {
		if name == "" {
			name = "value"
		}
		e.Fields[name] = FieldSource{Ref: it.Attrs}
	}
	return e
}

// Values reads an entry's fields from its backend, applying type defaults.
// The caller must Wipe the result.
func (c *Catalog) Values(ctx context.Context, e *Entry) (secret.Fields, error) {
	b, ok := c.Backends[e.Backend]
	if !ok {
		return nil, fmt.Errorf("entry %s: backend %q isn't configured", e.ID, e.Backend)
	}
	out := secret.Fields{}
	for name, src := range e.Fields {
		if src.IsLiteral {
			out[name] = secret.FromString(src.Literal)
			continue
		}
		v, err := b.Get(ctx, src.Ref)
		if err != nil {
			out.Wipe()
			return nil, fmt.Errorf("entry %s field %s: %w", e.ID, name, err)
		}
		out[name] = v
	}
	if def, ok := c.Types.Get(e.Type); ok {
		for name, f := range def.Fields {
			if _, have := out[name]; !have && f.Default != "" {
				out[name] = secret.FromString(f.Default)
			}
		}
	}
	return out, nil
}
