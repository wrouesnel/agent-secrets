// Package channel reaches a person or a delegate agent: to supply a missing
// secret, or to review a store request.
package channel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/wrouesnel/agent-secrets/pkg/config"
	"github.com/wrouesnel/agent-secrets/pkg/proc"
	"github.com/wrouesnel/agent-secrets/pkg/secret"
)

// Kinds of request.
const (
	KindSecret      = "secret"       // supply a missing secret
	KindStoreReview = "store-review" // review a pending store
	KindTypeReview  = "type-review"  // review a pending type definition
)

// Statuses a channel can report.
const (
	StatusDelegated = "delegated" // the calling agent must pass the message on
	StatusStored    = "stored"    // the channel stored the secret itself
	StatusNotified  = "notified"  // the reviewer has been told
	StatusDeclined  = "declined"
	StatusExpired   = "expired"
	StatusFailed    = "failed"
)

// Request is what a channel carries. It never holds a value.
type Request struct {
	ID         string            `json:"id"`
	Kind       string            `json:"kind"`
	Type       string            `json:"type"`
	Service    string            `json:"service,omitempty"`
	Reason     string            `json:"reason,omitempty"`
	Use        string            `json:"intended_use,omitempty"`
	Account    string            `json:"account,omitempty"`
	Scopes     []string          `json:"scopes,omitempty"`
	ProposedID string            `json:"proposed_id,omitempty"`
	Requester  string            `json:"requester,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
	// Fields lists the type's fields, marking secret ones with "*".
	Fields []string `json:"fields,omitempty"`
	// FormFields are the fields to ask a person for: every secret field and
	// every required one, as NAME, then "?" if optional, then ":secret" if
	// secret (the "{fields...}" template).
	FormFields []string `json:"form_fields,omitempty"`
	// Shapes summarise each pending value without revealing it.
	Shapes map[string]string `json:"value_shapes,omitempty"`
}

// Result is a channel's answer.
type Result struct {
	Status  string `json:"status"`
	Channel string `json:"channel"`
	// To and Message are set for delegated requests: the calling agent sends
	// Message to To.
	To      string `json:"to,omitempty"`
	How     string `json:"how,omitempty"`
	Message string `json:"message,omitempty"`
	Detail  string `json:"detail,omitempty"`
	// Values is what a returning exec channel supplied, for the caller to
	// store and wipe. Never serialised.
	Values secret.Fields `json:"-"`
}

// Channel sends a request.
type Channel interface {
	Name() string
	Send(ctx context.Context, r Request) (Result, error)
}

// New builds a channel from configuration.
func New(name string, cfg config.ChannelConfig) (Channel, error) {
	switch cfg.Kind {
	case "delegate":
		return &Delegate{name: name, cfg: cfg}, nil
	case "exec":
		if len(cfg.Command) == 0 {
			return nil, fmt.Errorf("channel %s: exec needs a command", name)
		}
		return &Exec{name: name, cfg: cfg}, nil
	default:
		return nil, fmt.Errorf("channel %s: unknown kind %q", name, cfg.Kind)
	}
}

// Delegate hands the request to the calling agent to pass on, so the server
// needs no messaging system of its own.
type Delegate struct {
	name string
	cfg  config.ChannelConfig
}

func (d *Delegate) Name() string { return d.name }

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func attrPairs(attrs map[string]string) string {
	keys := make([]string, 0, len(attrs))
	for k := range attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+" "+attrs[k])
	}
	return strings.Join(parts, " ")
}

// Message renders the text a delegate receives.
func Message(r Request) string {
	var b strings.Builder
	switch r.Kind {
	case KindSecret:
		fmt.Fprintf(&b, "agent-secrets request %s: please provide a %s secret", r.ID, r.Type)
		if r.Service != "" {
			fmt.Fprintf(&b, " for %s", r.Service)
		}
		b.WriteString(".\n")
		if r.Reason != "" {
			fmt.Fprintf(&b, "Reason: %s\n", r.Reason)
		}
		if r.Use != "" {
			fmt.Fprintf(&b, "Intended use: %s\n", r.Use)
		}
		if r.Account != "" {
			fmt.Fprintf(&b, "Account: %s\n", r.Account)
		}
		if len(r.Scopes) > 0 {
			fmt.Fprintf(&b, "Scopes or access needed: %s\n", strings.Join(r.Scopes, ", "))
		}
		if len(r.Fields) > 0 {
			fmt.Fprintf(&b, "Fields (* = secret): %s\n", strings.Join(r.Fields, ", "))
		}
		if r.Requester != "" {
			fmt.Fprintf(&b, "Requested by: %s\n", r.Requester)
		}
		fmt.Fprintf(&b, "So that every session finds it, store it with these attributes added to your usual ones: %s", attrPairs(r.Attributes))
		b.WriteString(" (one item per secret field, each also with agent-secrets-field <field>; non-secret fields as attributes agent-secrets-f-<field>).\n")
		fmt.Fprintf(&b, "When it's stored, reply with the result; the requester checks with: agent-secrets status %s", r.ID)
	case KindStoreReview, KindTypeReview:
		what := "store a secret"
		if r.Kind == KindTypeReview {
			what = "define a new secret type"
		}
		fmt.Fprintf(&b, "agent-secrets triage %s: a session asks to %s", r.ID, what)
		if r.Type != "" {
			fmt.Fprintf(&b, " (%s", r.Type)
			if r.Service != "" {
				fmt.Fprintf(&b, " for %s", r.Service)
			}
			b.WriteString(")")
		}
		b.WriteString(".\n")
		if r.Reason != "" {
			fmt.Fprintf(&b, "Reason: %s\n", r.Reason)
		}
		if r.Use != "" {
			fmt.Fprintf(&b, "Intended use: %s\n", r.Use)
		}
		if r.Requester != "" {
			fmt.Fprintf(&b, "Requested by: %s\n", r.Requester)
		}
		if len(r.Attributes) > 0 {
			fmt.Fprintf(&b, "Would be stored under: %s (plus agent-secrets-field <field> per secret field)\n", attrPairs(r.Attributes))
		}
		for _, f := range sortedKeys(r.Shapes) {
			fmt.Fprintf(&b, "Value %s: %s\n", f, r.Shapes[f])
		}
		if r.Kind == KindStoreReview {
			fmt.Fprintf(&b, "Check it against the service without seeing it: agent-secrets triage verify %s --env VAR -- <check command>\n", r.ID)
		}
		fmt.Fprintf(&b, "Review it with: agent-secrets triage show %s; then agent-secrets triage approve %s or agent-secrets triage reject %s --reason \"...\"", r.ID, r.ID, r.ID)
	}
	return b.String()
}

func (d *Delegate) Send(_ context.Context, r Request) (Result, error) {
	how := d.cfg.How
	if how == "" {
		how = "Pass this message on, then tell the user it has been requested."
	}
	return Result{Status: StatusDelegated, Channel: d.name, To: d.cfg.To, How: how, Message: Message(r)}, nil
}

// Exec runs a configured command, such as a phone or terminal prompt that
// stores the answer itself. Exit codes: 0 done, 3 declined, 4 expired or
// cancelled, anything else failed. The request is also passed as JSON in
// AGENT_SECRETS_REQUEST.
type Exec struct {
	name string
	cfg  config.ChannelConfig
}

func (e *Exec) Name() string { return e.name }

var argRe = regexp.MustCompile(`\{([a-z_.]+)\}`)

// Args expands the command template. "{attrs...}" as a whole argument
// expands to the attribute pairs as separate arguments. Values come from
// the requesting agent, so an argument that a value turns into an option
// (one starting with "-" where the template's didn't) is refused.
func (e *Exec) Args(r Request) ([]string, error) {
	label := fmt.Sprintf("%s for %s", r.Type, r.Service)
	if r.ProposedID != "" {
		label = r.ProposedID
	}
	title := fmt.Sprintf("Secret needed: %s", label)
	if r.Kind != KindSecret {
		title = fmt.Sprintf("Review agent-secrets request %s", r.ID)
	}
	vars := map[string]string{
		"id": r.ID, "kind": r.Kind, "type": r.Type, "service": r.Service, "reason": r.Reason,
		"account": r.Account, "scopes": strings.Join(r.Scopes, ","), "requester": r.Requester,
		"label": label, "title": title, "body": Message(r),
	}
	var out []string
	for _, a := range e.cfg.Command {
		if a == "{fields...}" {
			out = append(out, r.FormFields...)
			continue
		}
		if a == "{attrs...}" {
			keys := make([]string, 0, len(r.Attributes))
			for k := range r.Attributes {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if strings.HasPrefix(k, "-") || strings.HasPrefix(r.Attributes[k], "-") {
					return nil, fmt.Errorf("attribute %q: names and values may not start with '-'", k)
				}
				out = append(out, k, r.Attributes[k])
			}
			continue
		}
		arg := argRe.ReplaceAllStringFunc(a, func(m string) string { return vars[m[1:len(m)-1]] })
		if strings.HasPrefix(arg, "-") && !strings.HasPrefix(a, "-") {
			return nil, fmt.Errorf("command argument %q would start with '-' after expansion", a)
		}
		out = append(out, arg)
	}
	return out, nil
}

func (e *Exec) Send(ctx context.Context, r Request) (Result, error) {
	args, err := e.Args(r)
	if err != nil {
		return Result{Channel: e.name, Status: StatusFailed, Detail: err.Error()}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	proc.Prepare(cmd, true)
	data, _ := json.Marshal(r)
	cmd.Env = append(os.Environ(), "AGENT_SECRETS_REQUEST="+string(data))
	output := &proc.TailBuffer{Limit: 4096}
	cmd.Stdout, cmd.Stderr = output, output
	returns := e.cfg.Returns != "" && r.Kind == KindSecret
	answer := &limitBuffer{limit: returnLimit}
	defer answer.wipe()
	if returns {
		// The answer is the secret: it goes nowhere but answer, and errors
		// carry only stderr.
		cmd.Stdout = answer
	}
	err = cmd.Run()
	proc.Reap(cmd, true)
	res := Result{Channel: e.name}
	var exitErr *exec.ExitError
	switch {
	case err == nil && returns:
		vals, perr := e.parseAnswer(r, answer)
		if perr != nil {
			res.Status, res.Detail = StatusFailed, perr.Error()
			break
		}
		res.Status, res.Values = StatusStored, vals
	case err == nil:
		res.Status = StatusNotified
		if r.Kind == KindSecret && e.cfg.Stores {
			res.Status = StatusStored
		}
	case errors.As(err, &exitErr) && exitErr.ExitCode() == 3:
		res.Status = StatusDeclined
	case errors.As(err, &exitErr) && exitErr.ExitCode() == 4:
		res.Status = StatusExpired
	default:
		res.Status = StatusFailed
		tail, _ := output.Bytes()
		msg := strings.TrimSpace(string(tail))
		if len(msg) > 400 {
			msg = msg[len(msg)-400:]
		}
		res.Detail = fmt.Sprintf("%v: %s", err, msg)
	}
	return res, nil
}

// returnLimit bounds what a returning channel may print; a secret is small.
const returnLimit = 1 << 20

// parseAnswer turns a returning channel's stdout into field values: with
// returns: value, the whole output (less one trailing newline) is the type's
// one secret field; with returns: json, an object of field names to strings,
// leaving out empty ones (an optional field left blank).
func (e *Exec) parseAnswer(r Request, answer *limitBuffer) (secret.Fields, error) {
	if answer.over {
		return nil, fmt.Errorf("the answer was longer than %d bytes", returnLimit)
	}
	data := answer.buf.Bytes()
	switch e.cfg.Returns {
	case "value":
		var secretFields []string
		for _, f := range r.Fields {
			if name, ok := strings.CutSuffix(f, "*"); ok {
				secretFields = append(secretFields, name)
			}
		}
		field := "value"
		switch len(secretFields) {
		case 0:
		case 1:
			field = secretFields[0]
		default:
			return nil, fmt.Errorf("type %s has several secret fields (%s); this channel needs returns: json", r.Type, strings.Join(secretFields, ", "))
		}
		data = bytes.TrimSuffix(bytes.TrimSuffix(data, []byte("\n")), []byte("\r"))
		if len(data) == 0 {
			return nil, errors.New("the answer was empty")
		}
		return secret.Fields{field: secret.New(bytes.Clone(data))}, nil
	default:
		var obj map[string]string
		if err := json.Unmarshal(data, &obj); err != nil {
			// The error could quote the answer; say only what was wrong.
			return nil, errors.New("the answer wasn't a JSON object of field names to strings")
		}
		vals := secret.Fields{}
		for k, v := range obj {
			if v != "" {
				vals[k] = secret.FromString(v)
			}
		}
		if len(vals) == 0 {
			return nil, errors.New("the answer was empty")
		}
		return vals, nil
	}
}

// limitBuffer keeps up to limit bytes and notes whether more came.
type limitBuffer struct {
	buf   bytes.Buffer
	limit int
	over  bool
}

func (l *limitBuffer) Write(p []byte) (int, error) {
	if room := l.limit - l.buf.Len(); len(p) > room {
		l.over = true
		if room > 0 {
			l.buf.Write(p[:room])
		}
		return len(p), nil
	}
	return l.buf.Write(p)
}

// wipe zeroes what was kept.
func (l *limitBuffer) wipe() {
	b := l.buf.Bytes()
	for i := range b {
		b[i] = 0
	}
	l.buf.Reset()
}
