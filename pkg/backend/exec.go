package backend

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/wrouesnel/agent-secrets/pkg/config"
	"github.com/wrouesnel/agent-secrets/pkg/proc"
	"github.com/wrouesnel/agent-secrets/pkg/secret"
)

// AttrKey is the attribute that holds an exec backend item's key.
const AttrKey = "key"

const (
	execDefaultTimeout = 30 * time.Second
	// execValueLimit bounds what get may print; a secret is small.
	execValueLimit = 1 << 20
	// execListLimit bounds what list may print.
	execListLimit = 16 << 20
)

// Exec runs configured commands to get, list, store and delete values, so
// that any password manager or secrets CLI can be used without new code.
// Commands run without a shell, in their own process group, with a timeout.
// Values pass only on the commands' stdin (store) and stdout (get).
type Exec struct {
	name    string
	cfg     config.ExecBackendConfig
	pattern *regexp.Regexp
}

// NewExec builds an exec backend from validated configuration.
func NewExec(name string, cfg config.ExecBackendConfig) (*Exec, error) {
	e := &Exec{name: name, cfg: cfg}
	if len(cfg.Commands.Get) == 0 && len(cfg.Commands.List) == 0 {
		return nil, fmt.Errorf("backend %s: an exec backend needs commands.get, or commands.list for one that only lists", name)
	}
	if len(cfg.Commands.Get) == 0 && len(cfg.Commands.Store) > 0 {
		return nil, fmt.Errorf("backend %s: an exec backend that stores needs commands.get", name)
	}
	if cfg.KeyPattern != "" {
		re, err := regexp.Compile(cfg.KeyPattern)
		if err != nil {
			return nil, fmt.Errorf("backend %s: key_pattern: %w", name, err)
		}
		e.pattern = re
	}
	return e, nil
}

func (e *Exec) Name() string { return e.name }
func (e *Exec) Kind() string { return "exec" }
func (e *Exec) Caps() Caps {
	c := Caps{
		Enumerate: len(e.cfg.Commands.List) > 0,
		Store:     len(e.cfg.Commands.Store) > 0,
		Delete:    len(e.cfg.Commands.Delete) > 0,
	}
	c.Types = c.Enumerate && c.Store
	return c
}

// placeholderRe matches {name}; "${...}", a shell variable, is left alone.
var placeholderRe = regexp.MustCompile(`\$?\{([A-Za-z0-9_.:-]+)\}`)

// key returns ref's key: its "key" attribute, or the key template
// expanded. Without a template, a backend listing JSON gets a key made
// from the attributes (see defaultKey), so a wrapper script can store any
// item; others get "".
func (e *Exec) key(ref Ref) (string, error) {
	if k, ok := ref[AttrKey]; ok {
		return k, checkKey(k)
	}
	if e.cfg.Key == "" {
		if e.cfg.ListFormat == "json" && len(ref) > 0 {
			if k, err := defaultKey(e.name, ref); err == nil {
				return k, nil
			}
		}
		return "", nil
	}
	var missing []string
	k := placeholderRe.ReplaceAllStringFunc(e.cfg.Key, func(m string) string {
		if strings.HasPrefix(m, "$") {
			return m
		}
		v, ok := ref[m[1:len(m)-1]]
		if !ok {
			missing = append(missing, m[1:len(m)-1])
		}
		return v
	})
	if len(missing) > 0 {
		return "", fmt.Errorf("backend %s: the key template needs attribute %s", e.name, strings.Join(missing, ", "))
	}
	return k, checkKey(k)
}

// checkKey refuses keys that could address something outside the store.
func checkKey(k string) error {
	if k == "" {
		return errors.New("empty key")
	}
	for _, part := range strings.FieldsFunc(k, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == ".." {
			return fmt.Errorf("key %q has a '..' segment", k)
		}
	}
	if strings.ContainsRune(k, 0) || strings.ContainsAny(k, "\n\r") {
		return fmt.Errorf("key %q has a control character", k)
	}
	return nil
}

// attrsFromKey returns a listed key's attributes: the key itself and the
// key pattern's named groups.
func (e *Exec) attrsFromKey(k string) Ref {
	attrs := Ref{AttrKey: k}
	if e.pattern == nil {
		return attrs
	}
	m := e.pattern.FindStringSubmatch(k)
	if m == nil {
		return attrs
	}
	for i, name := range e.pattern.SubexpNames() {
		if name != "" && i < len(m) {
			attrs[name] = m[i]
		}
	}
	return attrs
}

// args expands a command template for ref. Unknown placeholders are an
// error. Attribute values may come from a requesting agent, so an argument
// that a value turns into an option (one starting with "-" where the
// template's didn't) is refused, as are NULs.
func (e *Exec) args(tmpl []string, ref Ref, key string) ([]string, error) {
	out := make([]string, 0, len(tmpl))
	for _, a := range tmpl {
		var missing []string
		arg := placeholderRe.ReplaceAllStringFunc(a, func(m string) string {
			if strings.HasPrefix(m, "$") {
				return m
			}
			name := m[1 : len(m)-1]
			if name == AttrKey && key != "" {
				return key
			}
			v, ok := ref[name]
			if !ok {
				missing = append(missing, name)
			}
			return v
		})
		if len(missing) > 0 {
			return nil, fmt.Errorf("backend %s: command argument %q needs %s, which this item doesn't have", e.name, a, strings.Join(missing, ", "))
		}
		if strings.HasPrefix(arg, "-") && !strings.HasPrefix(a, "-") {
			return nil, fmt.Errorf("backend %s: command argument %q would start with '-' after expansion", e.name, a)
		}
		if strings.ContainsRune(arg, 0) {
			return nil, fmt.Errorf("backend %s: command argument %q has a NUL", e.name, a)
		}
		out = append(out, arg)
	}
	return out, nil
}

// limitBuffer collects up to limit bytes and fails the write past that, so
// a runaway command is stopped instead of filling memory.
type limitBuffer struct {
	buf   bytes.Buffer
	limit int
	over  bool
}

func (l *limitBuffer) Write(p []byte) (int, error) {
	if l.buf.Len()+len(p) > l.limit {
		l.over = true
		return 0, errors.New("output limit exceeded")
	}
	return l.buf.Write(p)
}

// wipe zeroes the buffer's contents.
func (l *limitBuffer) wipe() {
	b := l.buf.Bytes()
	b = b[:cap(b)]
	for i := range b {
		b[i] = 0
	}
	l.buf.Reset()
}

// execError reports a failed command with the end of its stderr. stdout is
// never included: for get it is the value.
type execError struct {
	backend, op string
	err         error
	stderr      string
}

func (e *execError) Error() string {
	if e.stderr == "" {
		return fmt.Sprintf("backend %s: %s: %v", e.backend, e.op, e.err)
	}
	return fmt.Sprintf("backend %s: %s: %v: %s", e.backend, e.op, e.err, e.stderr)
}

func (e *execError) Unwrap() error { return e.err }

// run runs one command. When it ran and exited non-zero, the exit code is
// returned along with the error.
func (e *Exec) run(ctx context.Context, op string, tmpl []string, ref Ref, label string, stdin []byte, stdout io.Writer) (int, error) {
	key, err := e.key(ref)
	if err != nil && op != "list" {
		return 0, err
	}
	argv, err := e.args(tmpl, ref, key)
	if err != nil {
		return 0, err
	}
	refJSON, err := json.Marshal(ref)
	if err != nil {
		return 0, err
	}
	timeout := time.Duration(e.cfg.Timeout)
	if timeout <= 0 {
		timeout = execDefaultTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, argv[0], argv[1:]...)
	proc.Prepare(cmd, true)
	cmd.Env = append(os.Environ(),
		"AGENT_SECRETS_OP="+op,
		"AGENT_SECRETS_KEY="+key,
		"AGENT_SECRETS_REF="+string(refJSON),
	)
	if label != "" {
		cmd.Env = append(cmd.Env, "AGENT_SECRETS_LABEL="+label)
	}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	stderr := &proc.TailBuffer{Limit: 4096}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err = cmd.Run()
	proc.Reap(cmd, true)
	tail, _ := stderr.Bytes()
	msg := strings.TrimSpace(string(tail))
	if len(msg) > 300 {
		msg = "..." + msg[len(msg)-300:]
	}
	if runCtx.Err() != nil && ctx.Err() == nil {
		return 0, &execError{e.name, op, fmt.Errorf("timed out after %s", timeout), msg}
	}
	if err == nil {
		return 0, nil
	}
	if code, ok := proc.ExitCode(err); ok && code > 0 && code < 128 {
		return code, &execError{e.name, op, fmt.Errorf("exit status %d", code), msg}
	}
	return 0, &execError{e.name, op, err, msg}
}

func (e *Exec) Get(ctx context.Context, ref Ref) (secret.Value, error) {
	if len(e.cfg.Commands.Get) == 0 {
		return secret.Value{}, fmt.Errorf("backend %s only lists: %w", e.name, ErrUnsupported)
	}
	out := &limitBuffer{limit: execValueLimit}
	defer out.wipe()
	code, err := e.run(ctx, "get", e.cfg.Commands.Get, ref, "", nil, out)
	switch {
	case out.over:
		return secret.Value{}, fmt.Errorf("backend %s: get printed more than %d bytes", e.name, execValueLimit)
	case err != nil && slices.Contains(e.cfg.NotFoundExit, code):
		return secret.Value{}, ErrNotFound
	case err != nil:
		return secret.Value{}, err
	}
	data := out.buf.Bytes()
	if !e.cfg.KeepNewline {
		data = bytes.TrimSuffix(data, []byte("\n"))
		data = bytes.TrimSuffix(data, []byte("\r"))
	}
	return secret.New(bytes.Clone(data)), nil
}

func (e *Exec) Enumerate(ctx context.Context) ([]Item, error) {
	if len(e.cfg.Commands.List) == 0 {
		return nil, ErrUnsupported
	}
	out := &limitBuffer{limit: execListLimit}
	if _, err := e.run(ctx, "list", e.cfg.Commands.List, Ref{}, "", nil, out); err != nil {
		if out.over {
			return nil, fmt.Errorf("backend %s: list printed more than %d bytes", e.name, execListLimit)
		}
		return nil, err
	}
	var items []Item
	sc := bufio.NewScanner(&out.buf)
	sc.Buffer(make([]byte, 0, 64*1024), execListLimit)
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" {
			continue
		}
		if e.cfg.ListFormat == "json" {
			var it Item
			if err := json.Unmarshal([]byte(text), &it); err != nil {
				return nil, fmt.Errorf("backend %s: list line %d: %w", e.name, line, err)
			}
			if len(it.Attrs) == 0 {
				return nil, fmt.Errorf("backend %s: list line %d has no attributes", e.name, line)
			}
			items = append(items, it)
			continue
		}
		items = append(items, Item{Label: text, Attrs: e.attrsFromKey(text)})
	}
	return items, sc.Err()
}

// exists reports whether an item with ref's key or attributes is there.
func (e *Exec) exists(ctx context.Context, ref Ref) (bool, error) {
	if e.Caps().Enumerate {
		items, err := e.Enumerate(ctx)
		if err != nil {
			return false, err
		}
		key, _ := e.key(ref)
		for _, it := range items {
			if (key != "" && it.Attrs[AttrKey] == key) || (e.cfg.ListFormat == "json" && sameAttrs(withoutKey(it.Attrs), withoutKey(ref))) {
				return true, nil
			}
		}
		return false, nil
	}
	v, err := e.Get(ctx, ref)
	v.Wipe()
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, ErrNotFound):
		return false, nil
	default:
		return false, err
	}
}

// withoutKey is r without its key attribute, which a wrapper script may
// add when listing.
func withoutKey(r Ref) Ref {
	out := r.Clone()
	delete(out, AttrKey)
	return out
}

func sameAttrs(a, b Ref) bool {
	return len(a) == len(b) && Matches(a, b)
}

func (e *Exec) Store(ctx context.Context, ref Ref, label string, v secret.Value, replace bool) error {
	if len(e.cfg.Commands.Store) == 0 {
		return ErrUnsupported
	}
	if err := e.checkRoundTrip(ref); err != nil {
		return err
	}
	if !replace {
		found, err := e.exists(ctx, ref)
		if err != nil {
			return err
		}
		if found {
			return ErrExists
		}
	}
	data := bytes.Clone(v.Bytes())
	defer func() {
		for i := range data {
			data[i] = 0
		}
	}()
	code, err := e.run(ctx, "store", e.cfg.Commands.Store, ref, label, data, io.Discard)
	if err != nil && slices.Contains(e.cfg.ExistsExit, code) {
		return ErrExists
	}
	return err
}

// checkRoundTrip refuses to store attributes that listing wouldn't give
// back, since the item couldn't then be found again by them.
func (e *Exec) checkRoundTrip(ref Ref) error {
	if e.cfg.ListFormat == "json" || !e.Caps().Enumerate {
		return nil
	}
	key, err := e.key(ref)
	if err != nil {
		return err
	}
	if key == "" {
		return fmt.Errorf("backend %s: no key for this item: set key in the backend's configuration", e.name)
	}
	back := e.attrsFromKey(key)
	var lost []string
	for k, v := range ref {
		if back[k] != v {
			lost = append(lost, k)
		}
	}
	if len(lost) > 0 {
		slices.Sort(lost)
		return fmt.Errorf("backend %s: key %q doesn't record attribute %s, so the item couldn't be found again; "+
			"include it in key and key_pattern, or use list_format json", e.name, key, strings.Join(lost, ", "))
	}
	return nil
}

func (e *Exec) Delete(ctx context.Context, ref Ref) error {
	if len(e.cfg.Commands.Delete) == 0 {
		return ErrUnsupported
	}
	code, err := e.run(ctx, "delete", e.cfg.Commands.Delete, ref, "", nil, io.Discard)
	if err != nil && slices.Contains(e.cfg.NotFoundExit, code) {
		return ErrNotFound
	}
	return err
}
