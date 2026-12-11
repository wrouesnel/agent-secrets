// Package types defines secret types: their fields, the more generic types
// they can stand in for (fallbacks, with projections), and their default
// recipes. Types come in layers: built-in, from configuration, and created at
// runtime (held by a backend). A later layer can add types but never replace
// one from an earlier layer.
package types

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Opaque is the universal last-resort type: any fields, no structure.
const Opaque = "opaque"

// Origin says which layer a type came from.
type Origin string

const (
	OriginBuiltin Origin = "builtin"
	OriginConfig  Origin = "config"
	OriginCreated Origin = "created"
)

// Field describes one field of a type.
type Field struct {
	// Secret marks a field whose value must be protected (tokens, passwords).
	Secret bool `json:"secret,omitempty" yaml:"secret,omitempty"`
	// Optional fields may be missing from an entry.
	Optional bool `json:"optional,omitempty" yaml:"optional,omitempty"`
	// Default is used when a non-secret field is missing.
	Default string `json:"default,omitempty" yaml:"default,omitempty"`
	// Encoding is how the stored value is encoded: "" or "raw", or "base64".
	Encoding string `json:"encoding,omitempty" yaml:"encoding,omitempty"`
	// Description is free text.
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
}

// Fallback names a more generic type and how to project onto it. Project maps
// each target field to a source field name, or to "=literal" for a constant.
type Fallback struct {
	Type    string            `json:"type"              yaml:"type"`
	Project map[string]string `json:"project,omitempty" yaml:"project,omitempty"`
}

// Recipes are the default ways a type is put to use.
type Recipes struct {
	// Env maps an environment variable to a template over the fields, such
	// as "{token}". A variable whose template names a missing field is left
	// out. Text without braces is a literal.
	Env map[string]string `json:"env,omitempty" yaml:"env,omitempty"`
	// Files maps an environment variable to a field: the field is written to
	// a private temporary file and the variable holds its path.
	Files map[string]string `json:"files,omitempty" yaml:"files,omitempty"`
	// Stdin names a field to pipe to the command's standard input.
	Stdin string `json:"stdin,omitempty" yaml:"stdin,omitempty"`
}

// Def is a type definition.
type Def struct {
	Name        string           `json:"name"                  yaml:"name"`
	Description string           `json:"description,omitempty" yaml:"description,omitempty"`
	Fields      map[string]Field `json:"fields,omitempty"      yaml:"fields,omitempty"`
	// Open types accept fields beyond those listed (opaque is open).
	Open      bool       `json:"open,omitempty"      yaml:"open,omitempty"`
	Fallbacks []Fallback `json:"fallbacks,omitempty" yaml:"fallbacks,omitempty"`
	Recipes   Recipes    `json:"recipes,omitempty"   yaml:"recipes,omitempty"`
	Origin    Origin     `json:"origin,omitempty"    yaml:"-"`
	// Source names where a created type is held (a backend, or the state dir).
	Source string `json:"source,omitempty" yaml:"-"`
}

// SecretFields returns the names of the secret fields, sorted.
func (d *Def) SecretFields() []string {
	var out []string
	for name, f := range d.Fields {
		if f.Secret {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// FieldNames returns all field names, sorted.
func (d *Def) FieldNames() []string {
	out := make([]string, 0, len(d.Fields))
	for name := range d.Fields {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

var (
	nameRe       = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(/[a-z0-9]([a-z0-9-]*[a-z0-9])?)?$`)
	customNameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+/[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	fieldRe      = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$`)
)

// Registry holds every known type.
type Registry struct {
	defs map[string]*Def
}

// NewRegistry builds a registry from the built-in types plus the given
// configured and created types, validating all of them. Created types that
// fail validation are returned as problems rather than failing the whole
// registry, so one bad definition in a backend can't break every session.
func NewRegistry(configured []Def, created []Def) (*Registry, []error, error) {
	r := &Registry{defs: map[string]*Def{}}
	for _, d := range Builtins() {
		d := d
		d.Origin = OriginBuiltin
		r.defs[d.Name] = &d
	}
	for _, d := range configured {
		d := d
		d.Origin = OriginConfig
		if err := r.add(&d); err != nil {
			return nil, nil, fmt.Errorf("configured type %q: %w", d.Name, err)
		}
	}
	var problems []error
	// Created types may fall back to each other, so add them in dependency
	// order: repeat until no more can be added.
	pending := map[string]*Def{}
	count := map[string]int{}
	for _, d := range created {
		count[d.Name]++
	}
	for _, d := range created {
		d := d
		d.Origin = OriginCreated
		if count[d.Name] > 1 {
			if _, reported := pending[d.Name]; !reported {
				problems = append(problems, fmt.Errorf("created type %q is defined more than once; ignoring every copy", d.Name))
			}
			pending[d.Name] = nil
			continue
		}
		pending[d.Name] = &d
	}
	for name, d := range pending {
		if d == nil {
			delete(pending, name)
		}
	}
	for len(pending) > 0 {
		progress := false
		for name, d := range pending {
			ready := true
			for _, fb := range d.Fallbacks {
				if _, ok := r.defs[fb.Type]; !ok {
					if _, waiting := pending[fb.Type]; waiting {
						ready = false
					}
				}
			}
			if !ready {
				continue
			}
			if err := r.add(d); err != nil {
				problems = append(problems, fmt.Errorf("created type %q: %w", name, err))
			}
			delete(pending, name)
			progress = true
		}
		if !progress {
			for name := range pending {
				problems = append(problems, fmt.Errorf("created type %q: fallbacks form a loop", name))
			}
			break
		}
	}
	return r, problems, nil
}

func (r *Registry) add(d *Def) error {
	if err := r.Validate(d); err != nil {
		return err
	}
	r.defs[d.Name] = d
	return nil
}

// Validate checks a definition against the registry as it stands, without
// adding it.
func (r *Registry) Validate(d *Def) error {
	if !nameRe.MatchString(d.Name) {
		return fmt.Errorf("invalid type name %q", d.Name)
	}
	if existing, ok := r.defs[d.Name]; ok {
		return fmt.Errorf("type %q already exists (%s)", d.Name, existing.Origin)
	}
	if d.Origin != OriginBuiltin && !customNameRe.MatchString(d.Name) {
		return fmt.Errorf("type %q needs a domain-style prefix, such as example.com/%s", d.Name, d.Name)
	}
	if len(d.Fields) == 0 && !d.Open {
		return fmt.Errorf("type %q has no fields", d.Name)
	}
	for name, f := range d.Fields {
		if !fieldRe.MatchString(name) {
			return fmt.Errorf("invalid field name %q", name)
		}
		if f.Secret && f.Default != "" {
			return fmt.Errorf("secret field %q can't have a default", name)
		}
		switch f.Encoding {
		case "", "raw", "base64":
		default:
			return fmt.Errorf("field %q: unknown encoding %q", name, f.Encoding)
		}
	}
	seen := map[string]bool{}
	for _, fb := range d.Fallbacks {
		target, ok := r.defs[fb.Type]
		if !ok {
			return fmt.Errorf("fallback type %q doesn't exist", fb.Type)
		}
		if fb.Type == d.Name || seen[fb.Type] {
			return fmt.Errorf("fallback %q is repeated or names the type itself", fb.Type)
		}
		seen[fb.Type] = true
		if err := checkProjection(d, target, fb.Project); err != nil {
			return fmt.Errorf("fallback to %q: %w", fb.Type, err)
		}
	}
	for v, tmpl := range d.Recipes.Env {
		if err := checkRecipeVar(v); err != nil {
			return err
		}
		for _, f := range templateFields(tmpl) {
			if _, ok := d.Fields[f]; !ok && !d.Open {
				return fmt.Errorf("env recipe %s names unknown field %q", v, f)
			}
		}
	}
	for v, f := range d.Recipes.Files {
		if err := checkRecipeVar(v); err != nil {
			return err
		}
		if _, ok := d.Fields[f]; !ok && !d.Open {
			return fmt.Errorf("file recipe %s names unknown field %q", v, f)
		}
	}
	if d.Recipes.Stdin != "" {
		if _, ok := d.Fields[d.Recipes.Stdin]; !ok && !d.Open {
			return fmt.Errorf("stdin recipe names unknown field %q", d.Recipes.Stdin)
		}
	}
	return nil
}

var envNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ValidEnvName reports whether name can be an environment variable name.
func ValidEnvName(name string) bool { return envNameRe.MatchString(name) }

// deniedEnv are variables a type's recipe may not set, because they change
// how the command itself, or programs it starts, are loaded or run. A type
// applies to every command run with its secrets, and created types are
// shared through the backend, so these would be a way to run code.
var deniedEnv = map[string]bool{
	"PATH": true, "HOME": true, "SHELL": true, "ENV": true, "BASH_ENV": true, "IFS": true,
	"CDPATH": true, "PROMPT_COMMAND": true, "TMPDIR": true, "XDG_RUNTIME_DIR": true,
	"GIT_SSH": true, "GIT_SSH_COMMAND": true, "GIT_EXEC_PATH": true, "GIT_ASKPASS": true,
	"GIT_PROXY_COMMAND": true, "GIT_EXTERNAL_DIFF": true, "GIT_EDITOR": true, "EDITOR": true,
	"VISUAL": true, "PAGER": true, "SSH_ASKPASS": true, "BROWSER": true, "PYTHONPATH": true,
	"PYTHONSTARTUP": true, "PERL5LIB": true, "PERL5OPT": true, "RUBYLIB": true, "RUBYOPT": true,
	"NODE_OPTIONS": true, "NODE_PATH": true, "JAVA_TOOL_OPTIONS": true, "_JAVA_OPTIONS": true,
	"GCONV_PATH": true,
}

func checkRecipeVar(name string) error {
	upper := strings.ToUpper(name)
	switch {
	case !ValidEnvName(name):
		return fmt.Errorf("recipe variable %q is not a valid environment variable name", name)
	case deniedEnv[upper] || strings.HasPrefix(upper, "LD_") || strings.HasPrefix(upper, "DYLD_") ||
		strings.HasPrefix(upper, "AGENT_SECRETS_") || strings.HasPrefix(upper, "GIT_CONFIG"):
		return fmt.Errorf("recipe variable %q is not allowed: it changes how programs run", name)
	}
	return nil
}

func checkProjection(from, to *Def, project map[string]string) error {
	for tf, src := range project {
		tfield, ok := to.Fields[tf]
		if !ok && !to.Open {
			return fmt.Errorf("target field %q doesn't exist", tf)
		}
		if strings.HasPrefix(src, "=") {
			if tfield.Secret {
				return fmt.Errorf("secret field %q can't be projected from a literal", tf)
			}
			continue
		}
		sfield, ok := from.Fields[src]
		if !ok && !from.Open {
			return fmt.Errorf("source field %q doesn't exist", src)
		}
		if tfield.Secret && ok && !sfield.Secret {
			return fmt.Errorf("secret field %q can't be projected from non-secret field %q", tf, src)
		}
	}
	for name, f := range to.Fields {
		if f.Optional || f.Default != "" {
			continue
		}
		if _, ok := project[name]; !ok {
			return fmt.Errorf("required target field %q isn't projected", name)
		}
	}
	return nil
}

// templateFields lists the {field} names a template refers to.
func templateFields(tmpl string) []string {
	var out []string
	for {
		i := strings.IndexByte(tmpl, '{')
		if i < 0 {
			return out
		}
		j := strings.IndexByte(tmpl[i:], '}')
		if j < 0 {
			return out
		}
		out = append(out, tmpl[i+1:i+j])
		tmpl = tmpl[i+j+1:]
	}
}

// TemplateFields is exported for recipes.
func TemplateFields(tmpl string) []string { return templateFields(tmpl) }

// Get returns a type definition.
func (r *Registry) Get(name string) (*Def, bool) {
	d, ok := r.defs[name]
	return d, ok
}

// All returns every type, sorted by name.
func (r *Registry) All() []*Def {
	out := make([]*Def, 0, len(r.defs))
	for _, d := range r.defs {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Chain returns the types to try for a request of type name, in order: the
// type itself, then its fallbacks breadth-first, then opaque last.
func (r *Registry) Chain(name string) []string {
	out := []string{name}
	seen := map[string]bool{name: true}
	for i := 0; i < len(out); i++ {
		d, ok := r.defs[out[i]]
		if !ok {
			continue
		}
		for _, fb := range d.Fallbacks {
			if !seen[fb.Type] && fb.Type != Opaque {
				seen[fb.Type] = true
				out = append(out, fb.Type)
			}
		}
	}
	if !seen[Opaque] {
		out = append(out, Opaque)
	}
	return out
}

// Generalizes reports whether a value of type from can be projected down to
// type to (to is reachable through from's fallbacks). Every type generalizes
// to opaque, and every type generalizes to itself.
func (r *Registry) Generalizes(from, to string) bool {
	_, ok := r.Projection(from, to)
	return ok
}

// Projection returns the composed field mapping from type from to type to,
// following fallbacks. The mapping is target field -> source field or
// "=literal". For to == from it is the identity; for to == opaque it is the
// identity over from's fields.
func (r *Registry) Projection(from, to string) (map[string]string, bool) {
	fd, ok := r.defs[from]
	if !ok {
		return nil, false
	}
	identity := func(d *Def) map[string]string {
		m := map[string]string{}
		for name := range d.Fields {
			m[name] = name
		}
		return m
	}
	if from == to || to == Opaque {
		return identity(fd), true
	}
	type node struct {
		name string
		proj map[string]string
	}
	queue := []node{{from, identity(fd)}}
	seen := map[string]bool{from: true}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		d := r.defs[n.name]
		for _, fb := range d.Fallbacks {
			if seen[fb.Type] {
				continue
			}
			seen[fb.Type] = true
			composed := map[string]string{}
			for tf, src := range fb.Project {
				if strings.HasPrefix(src, "=") {
					composed[tf] = src
				} else if orig, ok := n.proj[src]; ok {
					composed[tf] = orig
				}
			}
			if fb.Type == to {
				return composed, true
			}
			queue = append(queue, node{fb.Type, composed})
		}
	}
	return nil, false
}
