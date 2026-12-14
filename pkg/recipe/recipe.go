// Package recipe puts resolved secrets to use: as environment variables or
// private temporary files for one child process, on its standard input, or
// as answers to git's credential protocol.
package recipe

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"

	"github.com/chigopher/pathlib"
	"github.com/spf13/afero"
	"go.uber.org/zap"

	"github.com/wrouesnel/agent-secrets/pkg/proc"
	"github.com/wrouesnel/agent-secrets/pkg/secret"
	"github.com/wrouesnel/agent-secrets/pkg/types"
)

// Names of the built-in recipes.
const (
	Env           = "env"
	File          = "file"
	Stdin         = "stdin"
	GitCredential = "git-credential"
	Value         = "value"
)

// Options adjust a recipe.
type Options struct {
	// Recipe is env (default), file or stdin.
	Recipe string
	// Env adds or overrides variables: VAR -> field name or {template}.
	Env map[string]string
	// StdinField picks the field for the stdin recipe.
	StdinField string
}

// Prepared is a secret ready to hand to one child process.
type Prepared struct {
	// Env holds VAR=value entries to add to the child's environment.
	Env []string
	// Vars lists the variable names set, for telling the caller.
	Vars []string
	// Stdin is piped to the child, if set.
	Stdin []byte
	// secrets are the values to scrub from captured output.
	secrets [][]byte
	// long are the values long enough for partial matching, and fragments
	// the hashes of their random-looking runs of fragmentLen bytes.
	long      [][]byte
	fragments map[uint64]struct{}
	dir       *pathlib.Path
}

// Cleanup removes temporary files and wipes copies of the values.
func (p *Prepared) Cleanup() {
	if p.dir != nil {
		if err := p.dir.RemoveAll(); err != nil {
			zap.L().Warn("Could not remove the secret's temporary files", zap.String("dir", p.dir.String()), zap.Error(err))
		}
		p.dir = nil
	}
	for _, s := range p.secrets {
		for i := range s {
			s[i] = 0
		}
	}
	p.secrets = nil
	for _, s := range p.long {
		for i := range s {
			s[i] = 0
		}
	}
	p.long, p.fragments = nil, nil
	for i := range p.Stdin {
		p.Stdin[i] = 0
	}
}

var envNameRe = regexp.MustCompile(`[^A-Z0-9_]+`)

// FieldVar is the variable name used for a field when the type has no
// recipe for it: SECRET_<FIELD>.
func FieldVar(field string) string {
	return "SECRET_" + strings.Trim(envNameRe.ReplaceAllString(strings.ToUpper(field), "_"), "_")
}

func expand(tmpl string, vals secret.Fields) (string, bool) {
	ok := true
	out := regexp.MustCompile(`\{([^{}]+)\}`).ReplaceAllStringFunc(tmpl, func(m string) string {
		v, have := vals[m[1:len(m)-1]]
		if !have {
			ok = false
			return ""
		}
		return v.Reveal()
	})
	return out, ok
}

// Prepare builds the environment, files or stdin for one command. def is the
// issued type's definition; vals are its field values, already projected.
// The file recipe writes to fs, which must be backed by the OS, since the
// child process reads the files by path.
func Prepare(fs afero.Fs, def *types.Def, vals secret.Fields, opts Options) (*Prepared, error) {
	if err := checkEnvNames(opts.Env); err != nil {
		return nil, err
	}
	// Scrub secret fields, and every field of untyped values; leave
	// usernames, endpoints and the like readable.
	p := &Prepared{secrets: scrubForms(def, vals)}
	p.long, p.fragments = scrubFragments(def, vals)
	setVar := func(name, value string) {
		p.Env = append(p.Env, name+"="+value)
		p.Vars = append(p.Vars, name)
	}
	writeFile := func(field string) (string, error) {
		if p.dir == nil {
			dir, err := afero.TempDir(fs, TempBase(fs), tempPrefix())
			if err != nil {
				return "", err
			}
			p.dir = pathlib.NewPath(dir, pathlib.PathWithAfero(fs))
		}
		v := vals[field]
		data := v.Bytes()
		if f, ok := def.Fields[field]; ok && f.Encoding == "base64" {
			dec, err := v.DecodeBase64()
			if err != nil {
				return "", fmt.Errorf("field %s: %w", field, err)
			}
			data = dec.Bytes()
		}
		path := p.dir.Join(fileName(field))
		if err := path.WriteFileMode(data, 0o600); err != nil {
			return "", err
		}
		return path.String(), nil
	}

	switch opts.Recipe {
	case "", Env:
		names := sortedKeys(def.Recipes.Env)
		for _, name := range names {
			if val, ok := expand(def.Recipes.Env[name], vals); ok {
				setVar(name, val)
			}
		}
		for _, name := range sortedKeys(def.Recipes.Files) {
			field := def.Recipes.Files[name]
			if _, ok := vals[field]; !ok {
				continue
			}
			path, err := writeFile(field)
			if err != nil {
				p.Cleanup()
				return nil, err
			}
			setVar(name, path)
		}
		if len(def.Recipes.Env) == 0 && len(def.Recipes.Files) == 0 {
			for _, field := range sortedKeys(vals) {
				setVar(FieldVar(field), vals[field].Reveal())
			}
		}
	case File:
		covered := map[string]bool{}
		for _, name := range sortedKeys(def.Recipes.Files) {
			field := def.Recipes.Files[name]
			if _, ok := vals[field]; !ok {
				continue
			}
			path, err := writeFile(field)
			if err != nil {
				p.Cleanup()
				return nil, err
			}
			setVar(name, path)
			covered[field] = true
		}
		for _, field := range sortedKeys(vals) {
			if covered[field] {
				continue
			}
			path, err := writeFile(field)
			if err != nil {
				p.Cleanup()
				return nil, err
			}
			setVar(FieldVar(field)+"_FILE", path)
		}
	case Stdin:
		field := opts.StdinField
		if field == "" {
			field = def.Recipes.Stdin
		}
		if field == "" {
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
			return nil, fmt.Errorf("say which field to pipe to stdin (fields: %s)", strings.Join(sortedKeys(vals), ", "))
		}
		p.Stdin = append([]byte(nil), v.Bytes()...)
	default:
		return nil, fmt.Errorf("unknown recipe %q (env, file or stdin)", opts.Recipe)
	}

	for _, name := range sortedKeys(opts.Env) {
		tmpl := opts.Env[name]
		if !strings.Contains(tmpl, "{") {
			tmpl = "{" + tmpl + "}"
		}
		val, ok := expand(tmpl, vals)
		if !ok {
			p.Cleanup()
			return nil, fmt.Errorf("variable %s: no such field in %q (fields: %s)", name, tmpl, strings.Join(sortedKeys(vals), ", "))
		}
		setVar(name, val)
	}
	return p, nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Stdio is where a child's standard streams go.
type Stdio struct {
	In       io.Reader
	Out, Err io.Writer
}

// Run executes argv with the prepared secret, without a shell. It returns
// the child's exit code (128+n if it was killed by signal n); err is set
// only if the child couldn't be run. When ctx ends the child gets SIGTERM,
// then SIGKILL. With isolate (for children whose output is captured rather
// than attached to a terminal) it runs in its own process group, and
// anything left of that group is killed when it exits.
func Run(ctx context.Context, argv []string, p *Prepared, cwd string, stdio Stdio, isolate bool) (int, error) {
	if len(argv) == 0 {
		return 0, errors.New("no command given")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	proc.Prepare(cmd, isolate)
	cmd.Env = append(os.Environ(), p.Env...)
	cmd.Dir = cwd
	cmd.Stdout, cmd.Stderr = stdio.Out, stdio.Err
	switch {
	case p.Stdin != nil:
		cmd.Stdin = bytes.NewReader(p.Stdin)
	default:
		cmd.Stdin = stdio.In
	}
	err := cmd.Run()
	proc.Reap(cmd, isolate)
	code, ok := proc.ExitCode(err)
	if !ok {
		return code, err
	}
	return code, nil
}

// Scrub replaces the prepared values, and the encodings of them listed in
// scrubForms, in captured output with "[secret]". It prevents accidents,
// not deliberate leaks.
func (p *Prepared) Scrub(out []byte) []byte {
	for _, s := range p.secrets {
		out = bytes.ReplaceAll(out, s, []byte("[secret]"))
	}
	return p.scrubPartial(out)
}

// Partial matching: output often shows part of a token, such as a debug
// log's "Bearer ghp_abc...", ${T:0:20}, or one line of a multi-line value.
// Any run of fragmentLen or more bytes of a value at least longValueLen
// long, without whitespace, is replaced. No test of how random a run looks
// is applied: random tokens are often lower case only, or hex, and look no
// different from words at this length. So text inside a multi-line value,
// such as a URL in a config file, is blanked too when a command prints it;
// over-scrubbing is the safer failure.
const (
	fragmentLen  = 12
	longValueLen = 16
)

func noWhitespace(b []byte) bool {
	return !bytes.ContainsAny(b, " \t\n\r")
}

func fragmentHash(b []byte) uint64 {
	h := fnv.New64a()
	_, _ = h.Write(b)
	return h.Sum64()
}

// scrubFragments returns copies of the long secret values and the hashes
// of their runs without whitespace.
func scrubFragments(def *types.Def, vals secret.Fields) ([][]byte, map[uint64]struct{}) {
	var long [][]byte
	frags := map[uint64]struct{}{}
	for name, v := range vals {
		if f, known := def.Fields[name]; known && !f.Secret {
			continue
		}
		forms := [][]byte{bytes.TrimSpace(v.Bytes())}
		if f, known := def.Fields[name]; known && f.Encoding == "base64" {
			if dec, err := v.DecodeBase64(); err == nil {
				forms = append(forms, bytes.TrimSpace(dec.Bytes()))
			}
		}
		for _, b := range forms {
			if len(b) < longValueLen {
				continue
			}
			long = append(long, append([]byte(nil), b...))
			for i := 0; i+fragmentLen <= len(b); i++ {
				if w := b[i : i+fragmentLen]; noWhitespace(w) {
					frags[fragmentHash(w)] = struct{}{}
				}
			}
		}
	}
	if len(frags) == 0 {
		return nil, nil
	}
	return long, frags
}

// scrubPartial replaces runs of output made of value fragments.
func (p *Prepared) scrubPartial(out []byte) []byte {
	if len(p.fragments) == 0 || len(out) < fragmentLen {
		return out
	}
	var spans [][2]int
	for i := 0; i+fragmentLen <= len(out); i++ {
		if _, ok := p.fragments[fragmentHash(out[i:i+fragmentLen])]; !ok {
			continue
		}
		if n := len(spans); n > 0 && spans[n-1][1] >= i {
			spans[n-1][1] = i + fragmentLen
		} else {
			spans = append(spans, [2]int{i, i + fragmentLen})
		}
	}
	if spans == nil {
		return out
	}
	res := make([]byte, 0, len(out))
	last := 0
	for _, sp := range spans {
		res = append(res, out[last:sp[0]]...)
		res = append(res, "[secret]"...)
		last = sp[1]
	}
	return append(res, out[last:]...)
}

// minScrubLen is the shortest value scrubbed: shorter ones would mangle
// ordinary output, and aren't plausible secrets.
const minScrubLen = 4

// minLineValueLen is the shortest setting in a multi-line value that is
// scrubbed on its own; shorter ones are usually words like "true".
const minLineValueLen = 8

// scrubForms returns the forms of the values to look for in output, longest
// first so that a value containing another is replaced whole: each value as
// stored, without surrounding whitespace, decoded (for base64 fields),
// base64-encoded, URL-encoded and JSON-escaped, and the HTTP Basic
// credential of each user:secret pair.
func scrubForms(def *types.Def, vals secret.Fields) [][]byte {
	var raw [][]byte
	var plain []string
	for name, v := range vals {
		f, known := def.Fields[name]
		if known && !f.Secret {
			plain = append(plain, v.Reveal())
			continue
		}
		raw = append(raw, v.Bytes(), bytes.TrimSpace(v.Bytes()))
		if known && f.Encoding == "base64" {
			if dec, err := v.DecodeBase64(); err == nil {
				raw = append(raw, dec.Bytes(), bytes.TrimSpace(dec.Bytes()))
			}
		}
	}
	seen := map[string]bool{}
	var out [][]byte
	add := func(b []byte) {
		if len(b) < minScrubLen || seen[string(b)] {
			return
		}
		seen[string(b)] = true
		out = append(out, append([]byte(nil), b...))
	}
	// A multi-line value, such as a config file, is often printed a line or
	// a setting at a time: scrub each "key = value" or "key: value" line's
	// value as a value of its own.
	for _, r := range append([][]byte(nil), raw...) {
		if bytes.IndexByte(r, '\n') < 0 {
			continue
		}
		for _, line := range bytes.Split(r, []byte("\n")) {
			if i := bytes.IndexAny(line, "=:"); i > 0 {
				if v := bytes.Trim(bytes.TrimSpace(line[i+1:]), `"'`); len(v) >= minLineValueLen {
					raw = append(raw, v)
				}
			}
		}
	}
	for _, r := range raw {
		add(r)
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			add([]byte(enc.EncodeToString(r)))
		}
		add([]byte(url.QueryEscape(string(r))))
		add([]byte(url.PathEscape(string(r))))
		if j, err := json.Marshal(string(r)); err == nil {
			add(j[1 : len(j)-1])
		}
		for _, u := range plain {
			add([]byte(base64.StdEncoding.EncodeToString([]byte(u + ":" + string(r)))))
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

// ReadCredentialRequest parses git's credential protocol input: key=value
// lines up to a blank line or EOF.
func ReadCredentialRequest(r io.Reader) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			break
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[k] = v
	}
	return out, sc.Err()
}

// WriteCredential answers git with a username and password.
func WriteCredential(w io.Writer, username, password string) error {
	if strings.ContainsAny(username+password, "\n\x00") {
		return errors.New("credential contains a newline or NUL")
	}
	_, err := fmt.Fprintf(w, "username=%s\npassword=%s\n", username, password)
	return err
}

// ScrubWriter scrubs a stream as it passes through: complete values are
// replaced as in Scrub, and output that could be the start of a value is
// held back until the next write shows whether it is one. Close flushes
// what is held.
type ScrubWriter struct {
	p       *Prepared
	w       io.Writer
	pending []byte
}

// ScrubWriter returns a writer that scrubs p's values from what it passes
// to w.
func (p *Prepared) ScrubWriter(w io.Writer) *ScrubWriter { return &ScrubWriter{p: p, w: w} }

func (s *ScrubWriter) Write(b []byte) (int, error) {
	buf := s.p.Scrub(append(s.pending, b...))
	hold := s.heldSuffix(buf)
	out := buf[:len(buf)-hold]
	s.pending = append([]byte(nil), buf[len(buf)-hold:]...)
	if len(out) > 0 {
		if _, err := s.w.Write(out); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}

// heldSuffix is the length of the longest end of buf that is the start of
// a value form, or that could be the start of a run of a long value.
func (s *ScrubWriter) heldSuffix(buf []byte) int {
	longest := 0
	for _, v := range s.p.long {
		for n := min(fragmentLen-1, len(buf)); n > longest; n-- {
			if bytes.Contains(v, buf[len(buf)-n:]) {
				longest = n
				break
			}
		}
	}
	for _, form := range s.p.secrets {
		for n := min(len(form)-1, len(buf)); n > longest; n-- {
			if bytes.Equal(buf[len(buf)-n:], form[:n]) {
				longest = n
				break
			}
		}
	}
	return longest
}

// Close writes what is held back.
func (s *ScrubWriter) Close() error {
	if len(s.pending) == 0 {
		return nil
	}
	_, err := s.w.Write(s.pending)
	s.pending = nil
	return err
}
