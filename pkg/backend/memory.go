package backend

import (
	"context"
	"sync"

	"github.com/wrouesnel/agent-secrets/pkg/secret"
)

// Memory is an in-process backend, for tests and for trying configurations.
type Memory struct {
	name  string
	mu    sync.Mutex
	items []memItem
}

type memItem struct {
	Item
	value []byte
}

// NewMemory returns an empty memory backend.
func NewMemory(name string) *Memory { return &Memory{name: name} }

func (m *Memory) Name() string { return m.name }
func (m *Memory) Kind() string { return "memory" }
func (m *Memory) Caps() Caps   { return Caps{Enumerate: true, Store: true, Delete: true, Types: true} }

// Put adds an item directly, for tests.
func (m *Memory) Put(label string, attrs Ref, value string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.items = append(m.items, memItem{Item{Label: label, Attrs: attrs.Clone()}, []byte(value)})
}

func (m *Memory) find(ref Ref) []int {
	var exact, partial []int
	for i, it := range m.items {
		if !Matches(it.Attrs, ref) {
			continue
		}
		partial = append(partial, i)
		if len(it.Attrs) == len(ref) {
			exact = append(exact, i)
		}
	}
	if len(exact) == 1 {
		return exact
	}
	return partial
}

func (m *Memory) Get(_ context.Context, ref Ref) (secret.Value, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	idx := m.find(ref)
	switch len(idx) {
	case 0:
		return secret.Value{}, ErrNotFound
	case 1:
		return secret.New(append([]byte(nil), m.items[idx[0]].value...)), nil
	default:
		return secret.Value{}, ErrAmbiguous
	}
}

func (m *Memory) Enumerate(context.Context) ([]Item, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Item, 0, len(m.items))
	for _, it := range m.items {
		out = append(out, Item{Label: it.Label, Attrs: it.Attrs.Clone()})
	}
	return out, nil
}

func (m *Memory) exactIndex(ref Ref) int {
	for i, it := range m.items {
		if len(it.Attrs) == len(ref) && Matches(it.Attrs, ref) {
			return i
		}
	}
	return -1
}

func (m *Memory) Store(_ context.Context, ref Ref, label string, v secret.Value, replace bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if i := m.exactIndex(ref); i >= 0 {
		if !replace {
			return ErrExists
		}
		m.items[i].value = append([]byte(nil), v.Bytes()...)
		m.items[i].Label = label
		return nil
	}
	m.items = append(m.items, memItem{Item{Label: label, Attrs: ref.Clone()}, append([]byte(nil), v.Bytes()...)})
	return nil
}

func (m *Memory) Delete(_ context.Context, ref Ref) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := m.exactIndex(ref)
	if i < 0 {
		return ErrNotFound
	}
	m.items = append(m.items[:i], m.items[i+1:]...)
	return nil
}
