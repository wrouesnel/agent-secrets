// Package recipe puts resolved secrets to use: as environment variables or
// private temporary files for one child process, on its standard input, or
// as answers to git's credential protocol.
package recipe

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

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
	dir     string
}

// Cleanup removes temporary files and wipes copies of the values.
func (p *Prepared) Cleanup() {
	if p.dir != "" {
		_ = os.RemoveAll(p.dir)
		p.dir = ""
	}
	for _, s := range p.secrets {
		for i := range s {
			s[i] = 0
		}
	}
	p.secrets = nil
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
func Prepare(def *types.Def, vals secret.Fields, opts Options) (*Prepared, error) {
	p := &Prepared{}
	for name, v := range vals {
		// Scrub secret fields, and every field of untyped values; leave
		// usernames, endpoints and the like readable.
		if f, known := def.Fields[name]; known && !f.Secret {
			continue
		}
		if v.Len() >= 4 {
			p.secrets = append(p.secrets, append([]byte(nil), v.Bytes()...))
		}
	}
	setVar := func(name, value string) {
		p.Env = append(p.Env, name+"="+value)
		p.Vars = append(p.Vars, name)
	}
	writeFile := func(field string) (string, error) {
		if p.dir == "" {
			dir, err := os.MkdirTemp("", "agent-secrets-*")
			if err != nil {
				return "", err
			}
			p.dir = dir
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
		path := filepath.Join(p.dir, strings.ReplaceAll(field, "/", "_"))
		if err := os.WriteFile(path, data, 0o600); err != nil {
			return "", err
		}
		return path, nil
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
// the child's exit code; err is set only if the child couldn't be run.
func Run(ctx context.Context, argv []string, p *Prepared, cwd string, stdio Stdio) (int, error) {
	if len(argv) == 0 {
		return 0, errors.New("no command given")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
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
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), nil
	}
	if err != nil {
		return 127, err
	}
	return 0, nil
}

// Scrub replaces the prepared values, and their base64 forms, in captured
// output with "[secret]". It prevents accidents, not deliberate leaks.
func (p *Prepared) Scrub(out []byte) []byte {
	for _, s := range p.secrets {
		out = bytes.ReplaceAll(out, s, []byte("[secret]"))
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
			out = bytes.ReplaceAll(out, []byte(enc.EncodeToString(s)), []byte("[secret]"))
		}
	}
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
