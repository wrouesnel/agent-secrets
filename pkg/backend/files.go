package backend

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/chigopher/pathlib"
	"github.com/spf13/afero"

	"github.com/wrouesnel/agent-secrets/pkg/secret"
)

// filesIndexName is the file in a files backend's directory that records
// the label and attributes of items stored through agent-secrets.
const filesIndexName = ".agent-secrets-index.json"

// filesValueLimit bounds the size of a value file; a secret is small.
const filesValueLimit = 1 << 20

// Files keeps each secret in its own file under a directory, such as
// ~/.secrets/github-token or a mounted /run/secrets. An item's key is its
// path relative to the directory, and a key pattern's named groups become
// further attributes. Files are plain, so other tools can read them too.
//
// Items stored through agent-secrets carry attributes that a path can't
// hold, such as a type definition's or a quarantined value's: the
// directory's index file records them, by key. Files added by hand need no
// index entry.
type Files struct {
	name    string
	dir     *pathlib.Path
	key     string
	pattern *regexp.Regexp
	mu      sync.Mutex
}

// NewFiles returns a files backend for dir. key, a template like the exec
// backend's, names stored items' files; without one, a name is made from
// the item's id or service and field. keyPattern's named groups become the
// attributes of every file found.
func NewFiles(name string, fsys afero.Fs, dir, key, keyPattern string) (*Files, error) {
	if dir == "" {
		return nil, fmt.Errorf("backend %s: a files backend needs path", name)
	}
	f := &Files{name: name, dir: pathlib.NewPath(dir, pathlib.PathWithAfero(fsys)), key: key}
	if keyPattern != "" {
		re, err := regexp.Compile(keyPattern)
		if err != nil {
			return nil, fmt.Errorf("backend %s: key_pattern: %w", name, err)
		}
		f.pattern = re
	}
	return f, nil
}

func (f *Files) Name() string { return f.name }
func (f *Files) Kind() string { return "files" }
func (f *Files) Caps() Caps   { return Caps{Enumerate: true, Store: true, Delete: true, Types: true} }

type filesIndexEntry struct {
	Label string `json:"label,omitempty"`
	Attrs Ref    `json:"attributes"`
}

func (f *Files) readIndex() (map[string]filesIndexEntry, error) {
	idx := map[string]filesIndexEntry{}
	data, err := f.dir.Join(filesIndexName).ReadFile()
	if errors.Is(err, fs.ErrNotExist) {
		return idx, nil
	}
	if err != nil {
		return nil, fmt.Errorf("backend %s: reading index: %w", f.name, err)
	}
	if err := json.Unmarshal(data, &idx); err != nil {
		return nil, fmt.Errorf("backend %s: index %s: %w", f.name, f.dir.Join(filesIndexName), err)
	}
	return idx, nil
}

func (f *Files) writeIndex(idx map[string]filesIndexEntry) error {
	data, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return err
	}
	return f.writeAtomic(f.dir.Join(filesIndexName), data)
}

// writeAtomic writes data (0600) through a temporary file and a rename.
func (f *Files) writeAtomic(p *pathlib.Path, data []byte) error {
	if err := p.Parent().MkdirAllMode(0o700); err != nil {
		return err
	}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	tmp := pathlib.NewPath(p.String()+".tmp-"+hex.EncodeToString(b), pathlib.PathWithAfero(p.Fs()))
	if err := tmp.WriteFileMode(data, 0o600); err != nil {
		_ = tmp.Remove()
		return err
	}
	if err := tmp.Rename(p); err != nil {
		_ = tmp.Remove()
		return err
	}
	return nil
}

// lock serialises index updates between processes with a lock file. A lock
// older than a minute is taken to be left by a process that died.
func (f *Files) lock() (func(), error) {
	f.mu.Lock()
	if err := f.dir.MkdirAllMode(0o700); err != nil {
		f.mu.Unlock()
		return nil, err
	}
	lp := f.dir.Join(filesIndexName + ".lock")
	deadline := time.Now().Add(10 * time.Second)
	for {
		h, err := lp.Fs().OpenFile(lp.String(), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_ = h.Close()
			return func() { _ = lp.Remove(); f.mu.Unlock() }, nil
		}
		if st, serr := lp.Stat(); serr == nil && time.Since(st.ModTime()) > time.Minute {
			_ = lp.Remove()
			continue
		}
		if time.Now().After(deadline) {
			f.mu.Unlock()
			return nil, fmt.Errorf("backend %s: index is locked (%s)", f.name, lp)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// attrsFromKey returns a file's attributes from its key.
func (f *Files) attrsFromKey(k string) Ref {
	attrs := Ref{AttrKey: k}
	if f.pattern == nil {
		return attrs
	}
	if m := f.pattern.FindStringSubmatch(k); m != nil {
		for i, name := range f.pattern.SubexpNames() {
			if name != "" && i < len(m) {
				attrs[name] = m[i]
			}
		}
	}
	return attrs
}

type filesItem struct {
	Item
	key string
}

// items lists the directory's files: those in the index, and every other
// file not hidden from view (no path element starting with ".").
func (f *Files) items() ([]filesItem, error) {
	idx, err := f.readIndex()
	if err != nil {
		return nil, err
	}
	var out []filesItem
	seen := map[string]bool{}
	for k, e := range idx {
		if st, err := f.dir.Join(k).Stat(); err != nil || !st.Mode().IsRegular() {
			continue
		}
		attrs := f.attrsFromKey(k)
		for a, v := range e.Attrs {
			attrs[a] = v
		}
		attrs[AttrKey] = k
		out = append(out, filesItem{Item{Label: e.Label, Attrs: attrs}, k})
		seen[k] = true
	}
	root := f.dir.String()
	err = afero.Walk(f.dir.Fs(), root, func(p string, info fs.FileInfo, err error) error {
		if err != nil {
			if p == root && errors.Is(err, fs.ErrNotExist) {
				return fs.SkipAll
			}
			return nil
		}
		rel := strings.TrimPrefix(strings.TrimPrefix(p, root), string(os.PathSeparator))
		if rel == "" {
			return nil
		}
		if strings.HasPrefix(info.Name(), ".") {
			if info.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if info.IsDir() {
			return nil
		}
		key := strings.ReplaceAll(rel, string(os.PathSeparator), "/")
		if seen[key] {
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 {
			st, err := f.dir.Join(key).Stat()
			if err != nil || !st.Mode().IsRegular() {
				return nil
			}
		} else if !info.Mode().IsRegular() {
			return nil
		}
		out = append(out, filesItem{Item{Label: key, Attrs: f.attrsFromKey(key)}, key})
		return nil
	})
	if err != nil && !errors.Is(err, fs.SkipAll) {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key < out[j].key })
	return out, nil
}

// find returns the items matching ref, preferring one with exactly ref's
// attributes.
func find(items []filesItem, ref Ref) []filesItem {
	var exact, partial []filesItem
	for _, it := range items {
		if !Matches(it.Attrs, ref) {
			continue
		}
		partial = append(partial, it)
		if sameAttrs(it.Attrs, withKey(ref, it.key)) {
			exact = append(exact, it)
		}
	}
	if len(exact) == 1 {
		return exact
	}
	return partial
}

// withKey is ref with its key attribute set, for comparing to an item's
// attributes, which always include one.
func withKey(ref Ref, key string) Ref {
	out := ref.Clone()
	out[AttrKey] = key
	return out
}

func (f *Files) Get(_ context.Context, ref Ref) (secret.Value, error) {
	items, err := f.items()
	if err != nil {
		return secret.Value{}, err
	}
	m := find(items, ref)
	switch len(m) {
	case 0:
		return secret.Value{}, ErrNotFound
	case 1:
	default:
		return secret.Value{}, ErrAmbiguous
	}
	h, err := f.dir.Join(m[0].key).Open()
	if err != nil {
		return secret.Value{}, fmt.Errorf("backend %s: %w", f.name, err)
	}
	defer h.Close()
	data, err := io.ReadAll(io.LimitReader(h, filesValueLimit+1))
	if err != nil {
		return secret.Value{}, fmt.Errorf("backend %s: %w", f.name, err)
	}
	if len(data) > filesValueLimit {
		wipeBytes(data)
		return secret.Value{}, fmt.Errorf("backend %s: %s is over %d bytes", f.name, m[0].key, filesValueLimit)
	}
	// One trailing newline, as editors and echo add, isn't part of the value.
	n := len(data)
	if n > 0 && data[n-1] == '\n' {
		n--
		if n > 0 && data[n-1] == '\r' {
			n--
		}
	}
	return secret.New(data[:n]), nil
}

func (f *Files) Enumerate(context.Context) ([]Item, error) {
	items, err := f.items()
	if err != nil {
		return nil, err
	}
	out := make([]Item, len(items))
	for i, it := range items {
		out[i] = it.Item
	}
	return out, nil
}

var unsafeKeyChars = regexp.MustCompile(`[^A-Za-z0-9._@+=-]+`)

func keySegment(s string) string {
	s = strings.Trim(unsafeKeyChars.ReplaceAllString(s, "_"), ".")
	if s == "" {
		return "_"
	}
	return s
}

// keyFor names the file for a new item: from the key template, or from the
// item's own attributes.
func (f *Files) keyFor(ref Ref) (string, error) {
	if k, ok := ref[AttrKey]; ok {
		return k, checkKey(k)
	}
	if f.key != "" {
		var missing []string
		k := placeholderRe.ReplaceAllStringFunc(f.key, func(m string) string {
			if strings.HasPrefix(m, "$") {
				return m
			}
			v, ok := ref[m[1:len(m)-1]]
			if !ok {
				missing = append(missing, m[1:len(m)-1])
			}
			return keySegment(v)
		})
		if len(missing) == 0 {
			return k, checkKey(k)
		}
	}
	return defaultKey(f.name, ref)
}

// defaultKey names an item from its own attributes, for backends without a
// key template: <id or service>[/<field>], with items only agent-secrets
// uses (type definitions, quarantined values) under .agent-secrets/.
func defaultKey(backend string, ref Ref) (string, error) {
	switch ref[AttrKind] {
	case KindType:
		return ".agent-secrets/types/" + keySegment(ref[AttrType]), nil
	case KindPending:
		return ".agent-secrets/pending/" + keySegment(ref[AttrPending]) + "/" + keySegment(orDefault(ref[AttrField], "value")), nil
	}
	name := orDefault(ref[AttrID], ref[AttrService])
	if name == "" {
		return "", fmt.Errorf("backend %s: no name for this item: give it an id or set key in the backend's configuration", backend)
	}
	var parts []string
	for _, p := range strings.Split(name, "/") {
		parts = append(parts, keySegment(p))
	}
	if fld := ref[AttrField]; fld != "" {
		parts = append(parts, keySegment(fld))
	}
	return strings.Join(parts, "/"), nil
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func (f *Files) Store(_ context.Context, ref Ref, label string, v secret.Value, replace bool) error {
	unlock, err := f.lock()
	if err != nil {
		return err
	}
	defer unlock()
	items, err := f.items()
	if err != nil {
		return err
	}
	key := ""
	for _, it := range items {
		if sameAttrs(it.Attrs, withKey(ref, it.key)) {
			if !replace {
				return ErrExists
			}
			key = it.key
		}
	}
	if key == "" {
		if key, err = f.keyFor(ref); err != nil {
			return err
		}
		taken := func(k string) bool {
			_, err := f.dir.Join(k).Stat()
			return err == nil
		}
		if taken(key) {
			// Another item already has this name: never overwrite it.
			base := key
			for i := 2; taken(key); i++ {
				key = fmt.Sprintf("%s-%d", base, i)
			}
		}
	}
	idx, err := f.readIndex()
	if err != nil {
		return err
	}
	data := append([]byte(nil), v.Bytes()...)
	defer wipeBytes(data)
	if err := f.writeAtomic(f.dir.Join(key), data); err != nil {
		return fmt.Errorf("backend %s: %w", f.name, err)
	}
	// Record what the file's name doesn't already say.
	fromKey := f.attrsFromKey(key)
	extra := Ref{}
	for a, val := range ref {
		if a != AttrKey && fromKey[a] != val {
			extra[a] = val
		}
	}
	if len(extra) == 0 && label == "" {
		delete(idx, key)
	} else {
		idx[key] = filesIndexEntry{Label: label, Attrs: extra}
	}
	return f.writeIndex(idx)
}

func (f *Files) Delete(_ context.Context, ref Ref) error {
	unlock, err := f.lock()
	if err != nil {
		return err
	}
	defer unlock()
	items, err := f.items()
	if err != nil {
		return err
	}
	var key string
	for _, it := range items {
		if sameAttrs(it.Attrs, withKey(ref, it.key)) {
			key = it.key
			break
		}
	}
	if key == "" {
		return ErrNotFound
	}
	if err := f.dir.Join(key).Remove(); err != nil {
		return fmt.Errorf("backend %s: %w", f.name, err)
	}
	f.removeEmptyParents(key)
	idx, err := f.readIndex()
	if err != nil {
		return err
	}
	if _, ok := idx[key]; ok {
		delete(idx, key)
		return f.writeIndex(idx)
	}
	return nil
}

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// removeEmptyParents removes the directories above a deleted key that are
// now empty, such as a quarantined request's, up to the store's own
// directory.
func (f *Files) removeEmptyParents(key string) {
	for dir := path.Dir(key); dir != "." && dir != "/"; dir = path.Dir(dir) {
		p := f.dir.Join(dir)
		if entries, err := p.ReadDir(); err != nil || len(entries) > 0 || p.Remove() != nil {
			return
		}
	}
}
