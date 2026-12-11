package backend

import (
	"context"
	"fmt"
	"sync"

	"github.com/godbus/dbus/v5"

	"github.com/wrouesnel/agent-secrets/pkg/secret"
)

// The freedesktop Secret Service API (gnome-keyring, KeePassXC, KWallet's
// bridge and others), spoken directly over D-Bus.
const (
	ssName        = "org.freedesktop.secrets"
	ssPath        = dbus.ObjectPath("/org/freedesktop/secrets")
	ssService     = "org.freedesktop.Secret.Service"
	ssCollection  = "org.freedesktop.Secret.Collection"
	ssItem        = "org.freedesktop.Secret.Item"
	ssSchemaAttr  = "xdg:schema"
	ssGenericType = "org.freedesktop.Secret.Generic"
)

// ssSecret is the Secret Service (oayays) secret struct.
type ssSecret struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string
}

// Libsecret is a Secret Service backend. Values cross the session bus in a
// "plain" session: the bus is private to the user, and this tool is not an
// isolation boundary.
type Libsecret struct {
	name       string
	collection string

	mu       sync.Mutex
	conn     *dbus.Conn
	session  dbus.ObjectPath
	collPath dbus.ObjectPath
}

// NewLibsecret returns a backend for the named collection: an alias such as
// "default" or "login", or a collection label. Empty means "default".
func NewLibsecret(name, collection string) *Libsecret {
	if collection == "" {
		collection = "default"
	}
	return &Libsecret{name: name, collection: collection}
}

func (l *Libsecret) Name() string { return l.name }
func (l *Libsecret) Kind() string { return "libsecret" }
func (l *Libsecret) Caps() Caps   { return Caps{Enumerate: true, Store: true, Delete: true, Types: true} }

func (l *Libsecret) connect() error {
	if l.conn != nil && l.conn.Connected() {
		return nil
	}
	l.conn = nil
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		return fmt.Errorf("connecting to the session bus: %w", err)
	}
	svc := conn.Object(ssName, ssPath)
	var out dbus.Variant
	var session dbus.ObjectPath
	if err := svc.Call(ssService+".OpenSession", 0, "plain", dbus.MakeVariant("")).Store(&out, &session); err != nil {
		conn.Close()
		return fmt.Errorf("opening a Secret Service session: %w", err)
	}
	coll, err := findCollection(conn, l.collection)
	if err != nil {
		conn.Close()
		return err
	}
	l.conn, l.session, l.collPath = conn, session, coll
	return nil
}

func findCollection(conn *dbus.Conn, name string) (dbus.ObjectPath, error) {
	svc := conn.Object(ssName, ssPath)
	var path dbus.ObjectPath
	if err := svc.Call(ssService+".ReadAlias", 0, name).Store(&path); err == nil && path != "/" {
		return path, nil
	}
	v, err := svc.GetProperty(ssService + ".Collections")
	if err != nil {
		return "", fmt.Errorf("listing collections: %w", err)
	}
	paths, _ := v.Value().([]dbus.ObjectPath)
	for _, p := range paths {
		lv, err := conn.Object(ssName, p).GetProperty(ssCollection + ".Label")
		if err == nil {
			if label, _ := lv.Value().(string); label == name {
				return p, nil
			}
		}
	}
	return "", fmt.Errorf("no Secret Service collection named %q", name)
}

// Close releases the bus connection.
func (l *Libsecret) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.conn == nil {
		return nil
	}
	_ = l.conn.Object(ssName, l.session).Call("org.freedesktop.Secret.Session.Close", 0).Err
	err := l.conn.Close()
	l.conn = nil
	return err
}

func (l *Libsecret) itemMeta(path dbus.ObjectPath) (Item, error) {
	obj := l.conn.Object(ssName, path)
	var props map[string]dbus.Variant
	if err := obj.Call("org.freedesktop.DBus.Properties.GetAll", 0, ssItem).Store(&props); err != nil {
		return Item{}, err
	}
	it := Item{Attrs: Ref{}}
	if v, ok := props["Label"]; ok {
		it.Label, _ = v.Value().(string)
	}
	if v, ok := props["Locked"]; ok {
		it.Locked, _ = v.Value().(bool)
	}
	if v, ok := props["Attributes"]; ok {
		if m, ok := v.Value().(map[string]string); ok {
			for k, val := range m {
				it.Attrs[k] = val
			}
		}
	}
	return it, nil
}

// Enumerate reads labels and attributes only; it never calls GetSecret.
func (l *Libsecret) Enumerate(context.Context) ([]Item, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.connect(); err != nil {
		return nil, err
	}
	v, err := l.conn.Object(ssName, l.collPath).GetProperty(ssCollection + ".Items")
	if err != nil {
		return nil, fmt.Errorf("listing items: %w", err)
	}
	paths, _ := v.Value().([]dbus.ObjectPath)
	out := make([]Item, 0, len(paths))
	for _, p := range paths {
		it, err := l.itemMeta(p)
		if err != nil {
			continue
		}
		delete(it.Attrs, ssSchemaAttr)
		out = append(out, it)
	}
	return out, nil
}

// search returns the items matching ref: the single item whose attributes
// equal ref exactly (ignoring xdg:schema) if there is one, else every item
// whose attributes include ref.
func (l *Libsecret) search(ref Ref) (all []dbus.ObjectPath, exact []dbus.ObjectPath, err error) {
	query := map[string]string{}
	for k, v := range ref {
		if v != "*" {
			query[k] = v
		}
	}
	var paths []dbus.ObjectPath
	if err := l.conn.Object(ssName, l.collPath).Call(ssCollection+".SearchItems", 0, query).Store(&paths); err != nil {
		return nil, nil, fmt.Errorf("searching: %w", err)
	}
	for _, p := range paths {
		it, err := l.itemMeta(p)
		if err != nil {
			continue
		}
		delete(it.Attrs, ssSchemaAttr)
		if !Matches(it.Attrs, ref) {
			continue
		}
		all = append(all, p)
		if len(it.Attrs) == len(ref) {
			exact = append(exact, p)
		}
	}
	return all, exact, nil
}

func (l *Libsecret) unlock(path dbus.ObjectPath) error {
	var unlocked []dbus.ObjectPath
	var prompt dbus.ObjectPath
	if err := l.conn.Object(ssName, ssPath).Call(ssService+".Unlock", 0, []dbus.ObjectPath{path}).Store(&unlocked, &prompt); err != nil {
		return err
	}
	if len(unlocked) == 0 {
		return ErrLocked
	}
	return nil
}

func (l *Libsecret) Get(_ context.Context, ref Ref) (secret.Value, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.connect(); err != nil {
		return secret.Value{}, err
	}
	all, exact, err := l.search(ref)
	if err != nil {
		return secret.Value{}, err
	}
	var path dbus.ObjectPath
	switch {
	case len(exact) == 1:
		path = exact[0]
	case len(all) == 1:
		path = all[0]
	case len(all) == 0:
		return secret.Value{}, ErrNotFound
	default:
		return secret.Value{}, ErrAmbiguous
	}
	var s ssSecret
	err = l.conn.Object(ssName, path).Call(ssItem+".GetSecret", 0, l.session).Store(&s)
	if err != nil {
		if uerr := l.unlock(path); uerr != nil {
			return secret.Value{}, fmt.Errorf("%w: %v", ErrLocked, err)
		}
		if err = l.conn.Object(ssName, path).Call(ssItem+".GetSecret", 0, l.session).Store(&s); err != nil {
			// The keyring daemon may have restarted, taking the session
			// with it: reconnect on the next call.
			_ = l.conn.Close()
			l.conn = nil
			return secret.Value{}, err
		}
	}
	return secret.New(s.Value), nil
}

func (l *Libsecret) Store(_ context.Context, ref Ref, label string, v secret.Value, replace bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.connect(); err != nil {
		return err
	}
	_, exact, err := l.search(ref)
	if err != nil {
		return err
	}
	if len(exact) > 0 && !replace {
		return ErrExists
	}
	attrs := map[string]string{}
	for k, val := range ref {
		attrs[k] = val
	}
	if _, ok := attrs[ssSchemaAttr]; !ok {
		attrs[ssSchemaAttr] = ssGenericType
		// CreateItem only replaces an item whose attributes match exactly,
		// schema included, so reuse the schema of the item being replaced.
		if replace && len(exact) == 1 {
			if it, err := l.itemMeta(exact[0]); err == nil && it.Attrs[ssSchemaAttr] != "" {
				attrs[ssSchemaAttr] = it.Attrs[ssSchemaAttr]
			}
		}
	}
	props := map[string]dbus.Variant{
		ssItem + ".Label":      dbus.MakeVariant(label),
		ssItem + ".Attributes": dbus.MakeVariant(attrs),
	}
	s := ssSecret{Session: l.session, Parameters: []byte{}, Value: v.Bytes(), ContentType: "text/plain"}
	var item, prompt dbus.ObjectPath
	if err := l.conn.Object(ssName, l.collPath).Call(ssCollection+".CreateItem", 0, props, s, replace).Store(&item, &prompt); err != nil {
		return fmt.Errorf("creating item: %w", err)
	}
	if prompt != "/" {
		return fmt.Errorf("%w: storing needs an interactive unlock", ErrLocked)
	}
	return nil
}

func (l *Libsecret) Delete(_ context.Context, ref Ref) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.connect(); err != nil {
		return err
	}
	_, exact, err := l.search(ref)
	if err != nil {
		return err
	}
	if len(exact) == 0 {
		return ErrNotFound
	}
	for _, p := range exact {
		var prompt dbus.ObjectPath
		if err := l.conn.Object(ssName, p).Call(ssItem+".Delete", 0).Store(&prompt); err != nil {
			return fmt.Errorf("deleting item: %w", err)
		}
		if prompt != "/" {
			return fmt.Errorf("%w: deleting needs an interactive unlock", ErrLocked)
		}
	}
	return nil
}
