// Package backend defines where secret values live. A backend reads values by
// reference, and may also enumerate metadata, store, delete and hold created
// type definitions.
package backend

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/wrouesnel/agent-secrets/pkg/secret"
	"github.com/wrouesnel/agent-secrets/pkg/types"
)

// Attribute names agent-secrets writes, so that items stored through it
// describe themselves and type definitions can be found.
const (
	AttrKind    = "agent-secrets-kind"    // "type" for a type definition, "pending" for quarantine
	AttrType    = "agent-secrets-type"    // the item's secret type
	AttrService = "agent-secrets-service" // the service or host it is for
	AttrID      = "agent-secrets-id"      // the catalog entry id
	AttrField   = "agent-secrets-field"   // the field, for multi-field types
	AttrPending = "agent-secrets-pending" // pending store id, for quarantined values
	AttrOwner   = "agent-secrets-owner"   // which state directory a quarantined value belongs to

	// ReservedPrefix starts the attributes agent-secrets manages itself;
	// requesters and reviewers can't set them.
	ReservedPrefix = "agent-secrets-"

	KindType    = "type"
	KindPending = "pending"
)

var (
	ErrNotFound    = errors.New("no matching item")
	ErrAmbiguous   = errors.New("more than one matching item")
	ErrExists      = errors.New("an item with these attributes already exists")
	ErrUnsupported = errors.New("not supported by this backend")
	ErrLocked      = errors.New("the item or collection is locked")
)

// Ref locates one value in a backend. For keyring-style backends it is the
// item's attribute set; other backends define their own keys (such as path).
type Ref map[string]string

// String renders a ref as sorted key=value pairs.
func (r Ref) String() string {
	keys := make([]string, 0, len(r))
	for k := range r {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+r[k])
	}
	return strings.Join(parts, " ")
}

// Clone copies a ref.
func (r Ref) Clone() Ref {
	out := make(Ref, len(r))
	for k, v := range r {
		out[k] = v
	}
	return out
}

// Item is the metadata of one stored value. It never holds the value.
type Item struct {
	Label  string `json:"label,omitempty"`
	Attrs  Ref    `json:"attributes"`
	Locked bool   `json:"locked,omitempty"`
}

// Caps says what a backend can do beyond Get.
type Caps struct {
	Enumerate bool `json:"enumerate"`
	Store     bool `json:"store"`
	Delete    bool `json:"delete"`
	Types     bool `json:"types"`
}

// Backend is a secret store.
type Backend interface {
	Name() string
	Kind() string
	Caps() Caps
	// Get reads the value of the one item matching ref.
	Get(ctx context.Context, ref Ref) (secret.Value, error)
	// Enumerate lists item metadata. It must never read values.
	Enumerate(ctx context.Context) ([]Item, error)
	// Store writes a value. With replace false it fails with ErrExists if an
	// item with exactly these attributes exists.
	Store(ctx context.Context, ref Ref, label string, v secret.Value, replace bool) error
	// Delete removes the items matching ref exactly.
	Delete(ctx context.Context, ref Ref) error
}

// TypeStore is implemented by backends with their own way to hold type
// definitions. Backends that can enumerate and store get the generic
// implementation in StoredTypes and DefineType instead.
type TypeStore interface {
	Types(ctx context.Context) ([]types.Def, error)
	DefineType(ctx context.Context, d types.Def) error
}

// CanHoldTypes reports whether type definitions can be kept in b.
func CanHoldTypes(b Backend) bool {
	if _, ok := b.(TypeStore); ok {
		return true
	}
	c := b.Caps()
	return c.Enumerate && c.Store
}

// StoredTypes returns the created type definitions held in b.
func StoredTypes(ctx context.Context, b Backend) ([]types.Def, []error, error) {
	if ts, ok := b.(TypeStore); ok {
		defs, err := ts.Types(ctx)
		return defs, nil, err
	}
	if !b.Caps().Enumerate {
		return nil, nil, nil
	}
	items, err := b.Enumerate(ctx)
	if err != nil {
		return nil, nil, err
	}
	var defs []types.Def
	var problems []error
	for _, it := range items {
		if it.Attrs[AttrKind] != KindType {
			continue
		}
		v, err := b.Get(ctx, it.Attrs)
		if err != nil {
			problems = append(problems, fmt.Errorf("type %q in %s: %w", it.Attrs[AttrType], b.Name(), err))
			continue
		}
		var d types.Def
		err = json.Unmarshal(v.Bytes(), &d)
		v.Wipe()
		if err != nil {
			problems = append(problems, fmt.Errorf("type %q in %s: %w", it.Attrs[AttrType], b.Name(), err))
			continue
		}
		d.Source = b.Name()
		defs = append(defs, d)
	}
	return defs, problems, nil
}

// DefineType stores a type definition in b.
func DefineType(ctx context.Context, b Backend, d types.Def) error {
	if ts, ok := b.(TypeStore); ok {
		return ts.DefineType(ctx, d)
	}
	if !CanHoldTypes(b) {
		return ErrUnsupported
	}
	d.Origin, d.Source = "", ""
	data, err := json.Marshal(d)
	if err != nil {
		return err
	}
	ref := Ref{AttrKind: KindType, AttrType: d.Name}
	return b.Store(ctx, ref, "agent-secrets type "+d.Name, secret.New(data), false)
}

// Matches reports whether attrs contains every key of want with the same
// value; a want value of "*" only requires the key to be present.
func Matches(attrs, want Ref) bool {
	for k, v := range want {
		got, ok := attrs[k]
		if !ok || (v != "*" && got != v) {
			return false
		}
	}
	return true
}
