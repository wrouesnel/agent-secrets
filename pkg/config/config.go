// Package config loads agent-secrets configuration. It is read only from the
// user's and the system's configuration directories, never from the working
// directory, so a checked-out repository can't change how secrets are used.
package config

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/chigopher/pathlib"
	"github.com/spf13/afero"
	"go.yaml.in/yaml/v4"

	"github.com/wrouesnel/agent-secrets/pkg/types"
)

// Config is the whole configuration of one environment.
type Config struct {
	Version     int    `yaml:"version"`
	Environment string `yaml:"environment"`
	// StateDir holds pending stores, requests, the audit log and created
	// types for backends that can't hold them. Default:
	// $XDG_STATE_HOME/agent-secrets.
	StateDir string `yaml:"state_dir"`
	// IdentityEnv lists environment variables that identify the calling
	// session, tried in order. AGENT_SECRETS_SESSION is always tried first.
	IdentityEnv []string `yaml:"identity_env"`

	Types    TypesConfig              `yaml:"types"`
	Backends map[string]BackendConfig `yaml:"backends"`
	Catalog  CatalogConfig            `yaml:"catalog"`
	Channels map[string]ChannelConfig `yaml:"channels"`
	Request  RequestConfig            `yaml:"request"`
	Store    StoreConfig              `yaml:"store"`
}

// TypesConfig controls the type taxonomy.
type TypesConfig struct {
	// Supported limits the types this environment uses; empty means all.
	// Created types are always supported.
	Supported []string `yaml:"supported"`
	// Pin lists types that never fall back.
	Pin []string `yaml:"pin"`
	// Create is the policy for types created at runtime: allow, triage, deny.
	Create string `yaml:"create"`
	// Backend holds created types; default: the store backend.
	Backend string `yaml:"backend"`
	// Define adds environment-specific types.
	Define []types.Def `yaml:"define"`
}

// BackendConfig configures one backend.
type BackendConfig struct {
	Kind string `yaml:"kind"`
	// Collection is the Secret Service collection (libsecret).
	Collection string `yaml:"collection"`
	// Path is a files backend's directory; a leading ~/ is the home
	// directory. Key and KeyPattern (shared with exec) name stored files
	// and give found files attributes.
	Path string `yaml:"path"`
	// ValueAllowed lets get_secret_value return values from this backend.
	ValueAllowed bool `yaml:"value_allowed"`
	// Exec configures an exec backend.
	Exec ExecBackendConfig `yaml:",inline"`
}

// ExecBackendConfig configures the generic exec backend, which runs a
// command for each operation. Command arguments are templates: {key} is the
// item's key and {name} the value of attribute name. Each command also gets
// AGENT_SECRETS_OP, AGENT_SECRETS_KEY, AGENT_SECRETS_REF (the attributes as
// JSON) and, for store, AGENT_SECRETS_LABEL in its environment.
type ExecBackendConfig struct {
	Commands ExecCommands `yaml:"commands"`
	// Key builds an item's key from its attributes, such as
	// "agent-secrets/{agent-secrets-service}/{agent-secrets-field}".
	// A ref that already has a "key" attribute uses that instead.
	Key string `yaml:"key"`
	// KeyPattern is a regular expression whose named groups become
	// attributes of listed keys, such as "^web/(?P<service>[^/]+)$".
	KeyPattern string `yaml:"key_pattern"`
	// ListFormat is "keys" (default: one key per line) or "json" (one
	// {"label": ..., "attributes": {...}} object per line).
	ListFormat string `yaml:"list_format"`
	// Timeout bounds each command. Default 30s.
	Timeout Duration `yaml:"timeout"`
	// KeepNewline keeps a trailing newline that get prints; by default one
	// is removed.
	KeepNewline bool `yaml:"keep_newline"`
	// NotFoundExit and ExistsExit list exit codes that mean "no such item"
	// (get, delete) and "already exists" (store).
	NotFoundExit []int `yaml:"not_found_exit"`
	ExistsExit   []int `yaml:"exists_exit"`
}

// ExecCommands are the exec backend's commands. Get is required; the others
// enable listing, storing and deleting.
type ExecCommands struct {
	// Get prints the value on stdout.
	Get []string `yaml:"get"`
	// List prints items' metadata, never values.
	List []string `yaml:"list"`
	// Store reads the value on stdin.
	Store []string `yaml:"store"`
	// Delete removes one item.
	Delete []string `yaml:"delete"`
}

// CatalogConfig builds the catalog.
type CatalogConfig struct {
	Discover []Rule        `yaml:"discover"`
	Entries  []EntryConfig `yaml:"entries"`
	Hide     []MatchRule   `yaml:"hide"`
	AskOnly  []AskOnlyRule `yaml:"ask_only"`
	// Status marks entries as broken or adds a note to them, such as for a
	// revoked token that hasn't been replaced.
	Status []StatusRule `yaml:"status"`
	// Unmatched is what happens to enumerated items that no rule matches:
	// "opaque" (default) lists them as opaque entries, "ignore" drops them.
	Unmatched string `yaml:"unmatched"`
}

// MatchRule selects items of one backend (or any, if Backend is empty).
type MatchRule struct {
	Backend string            `yaml:"backend"`
	Match   map[string]string `yaml:"match"`
}

// StatusRule selects entries by id (a path.Match pattern, such as
// "android-keystore/*") or by their items' attributes, and marks them.
type StatusRule struct {
	MatchRule `yaml:",inline"`
	ID        string `yaml:"id"`
	// Broken says the secret is known not to work. It is still listed and
	// usable, with a warning, but loses to a working entry when a request
	// matches both.
	Broken bool `yaml:"broken"`
	// Note is shown with the entry in list and find, and on exec.
	Note string `yaml:"note"`
}

// AskOnlyRule lists matching items without any way to use them.
type AskOnlyRule struct {
	MatchRule `yaml:",inline"`
	Note      string `yaml:"note"`
}

// Rule turns enumerated items into catalog entries. String values are
// templates over the item's attributes: "{server}" is replaced by the value
// of attribute server.
type Rule struct {
	MatchRule `yaml:",inline"`
	// GroupBy lists the attributes that identify one entry; items sharing
	// them become one multi-field entry. Default: every attribute except
	// FieldAttr.
	GroupBy []string `yaml:"group_by"`
	// FieldAttr names the attribute that says which field an item is.
	// Default "field".
	FieldAttr   string   `yaml:"field_attr"`
	Type        string   `yaml:"type"`
	Service     string   `yaml:"service"`
	ID          string   `yaml:"id"`
	Aliases     []string `yaml:"aliases"`
	Description string   `yaml:"description"`
	// Fields maps type fields to sources: "secret" (the item's value, for
	// single-item entries), "secret:<name>" (the value of the item whose
	// FieldAttr is name), "attr:<name>" (an attribute), or "=literal".
	// Default: each grouped item's FieldAttr value names its field, and a
	// single item's value fills the type's only secret field.
	Fields       map[string]string `yaml:"fields"`
	ValueAllowed *bool             `yaml:"value_allowed"`
	// AskOnly, a template like Description, makes the entries listed but
	// not usable: the note says what to do instead, such as using a proxy
	// that adds the credential itself.
	AskOnly string `yaml:"ask_only"`
}

// EntryConfig declares an entry by hand.
type EntryConfig struct {
	ID           string              `yaml:"id"`
	Type         string              `yaml:"type"`
	Service      string              `yaml:"service"`
	Aliases      []string            `yaml:"aliases"`
	Description  string              `yaml:"description"`
	Backend      string              `yaml:"backend"`
	Fields       map[string]FieldRef `yaml:"fields"`
	ValueAllowed *bool               `yaml:"value_allowed"`
	// AskOnly makes the entry listed but not usable here, with this note
	// on what to do instead.
	AskOnly string `yaml:"ask_only"`
}

// FieldRef locates one field of a hand-declared entry: either the backend
// item with these attributes, or a literal (non-secret) value.
type FieldRef struct {
	Attributes map[string]string `yaml:"attributes"`
	Value      string            `yaml:"value"`
}

// ChannelConfig configures a way to reach a person or delegate.
type ChannelConfig struct {
	// Kind is delegate or exec.
	Kind string `yaml:"kind"`
	// To names whom a delegate channel hands requests to (an agent or "the user").
	To string `yaml:"to"`
	// How tells the calling agent how to reach To, such as "send it with
	// your SendMessage tool".
	How string `yaml:"how"`
	// Command is the exec channel's argv; elements are templates (see docs).
	Command []string `yaml:"command"`
	// Stores says the exec command stores the secret itself.
	Stores bool `yaml:"stores"`
	// Returns says the exec command prints the secret on stdout for
	// agent-secrets to store in store.backend: "value" (the type's one secret
	// field) or "json" (an object of field names to values).
	Returns string `yaml:"returns"`
}

// RequestConfig chooses channels for request_secret.
type RequestConfig struct {
	Channels []string            `yaml:"channels"`
	ByType   map[string][]string `yaml:"by_type"`
}

// StoreConfig sets the store policy and triage.
type StoreConfig struct {
	// Policy is triage (default), deny or direct.
	Policy        string   `yaml:"policy"`
	Backend       string   `yaml:"backend"`
	QuarantineTTL Duration `yaml:"quarantine_ttl"`
	Reviewer      struct {
		Channel string `yaml:"channel"`
	} `yaml:"reviewer"`
}

// Duration parses Go durations plus a "d" suffix for days.
type Duration time.Duration

// UnmarshalYAML parses "7d", "36h" and so on.
func (d *Duration) UnmarshalYAML(node *yaml.Node) error {
	s := node.Value
	if strings.HasSuffix(s, "d") {
		n, err := strconv.ParseFloat(strings.TrimSuffix(s, "d"), 64)
		if err != nil || n < 0 {
			return fmt.Errorf("invalid duration %q", s)
		}
		*d = Duration(time.Duration(n * float64(24*time.Hour)))
		return nil
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// SearchPaths returns the main configuration files to try, in order.
func SearchPaths() []string {
	var out []string
	if p := os.Getenv("AGENT_SECRETS_CONFIG"); p != "" {
		return []string{p}
	}
	cfgHome := os.Getenv("XDG_CONFIG_HOME")
	if cfgHome == "" {
		if home, err := os.UserHomeDir(); err == nil {
			cfgHome = filepath.Join(home, ".config")
		}
	}
	if cfgHome != "" {
		out = append(out, filepath.Join(cfgHome, "agent-secrets", "config.yaml"))
	}
	return append(out, "/etc/agent-secrets/config.yaml")
}

// Load reads the configuration. With an explicit path, only that file and
// its config.d are read. Otherwise the first existing file in SearchPaths is
// used; if none exists, the defaults apply.
func Load(fs afero.Fs, explicit string) (*Config, []string, error) {
	paths := SearchPaths()
	if explicit != "" {
		paths = []string{explicit}
	}
	cfg := &Config{}
	var loaded []string
	for _, p := range paths {
		path := pathlib.NewPath(p, pathlib.PathWithAfero(fs))
		exists, err := path.Exists()
		if err != nil {
			return nil, nil, err
		}
		if !exists {
			if explicit != "" {
				return nil, nil, fmt.Errorf("configuration file %s doesn't exist", p)
			}
			continue
		}
		if err := loadInto(path, cfg); err != nil {
			return nil, nil, err
		}
		loaded = append(loaded, p)
		dropins, err := path.Parent().Join("config.d").Glob("*.yaml")
		if err == nil {
			sort.Slice(dropins, func(i, j int) bool { return dropins[i].String() < dropins[j].String() })
			for _, d := range dropins {
				extra := &Config{}
				if err := loadInto(d, extra); err != nil {
					return nil, nil, err
				}
				cfg.merge(extra)
				loaded = append(loaded, d.String())
			}
		}
		break
	}
	cfg.applyDefaults()
	return cfg, loaded, cfg.Validate()
}

// Parse reads a configuration from YAML text, for tests.
func Parse(text string) (*Config, error) {
	cfg := &Config{}
	if err := yaml.Unmarshal([]byte(text), cfg); err != nil {
		return nil, err
	}
	cfg.applyDefaults()
	return cfg, cfg.Validate()
}

func loadInto(path *pathlib.Path, cfg *Config) error {
	data, err := path.ReadFile()
	if err != nil {
		return err
	}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// merge adds a drop-in: catalog lists and the types lists are appended,
// maps merged, and scalars and other lists (such as request.channels)
// replaced when set.
func (c *Config) merge(o *Config) {
	if o.Environment != "" {
		c.Environment = o.Environment
	}
	if o.StateDir != "" {
		c.StateDir = o.StateDir
	}
	c.IdentityEnv = append(c.IdentityEnv, o.IdentityEnv...)
	c.Types.Supported = append(c.Types.Supported, o.Types.Supported...)
	c.Types.Pin = append(c.Types.Pin, o.Types.Pin...)
	c.Types.Define = append(c.Types.Define, o.Types.Define...)
	if o.Types.Create != "" {
		c.Types.Create = o.Types.Create
	}
	if o.Types.Backend != "" {
		c.Types.Backend = o.Types.Backend
	}
	for k, v := range o.Backends {
		if c.Backends == nil {
			c.Backends = map[string]BackendConfig{}
		}
		c.Backends[k] = v
	}
	for k, v := range o.Channels {
		if c.Channels == nil {
			c.Channels = map[string]ChannelConfig{}
		}
		c.Channels[k] = v
	}
	c.Catalog.Discover = append(c.Catalog.Discover, o.Catalog.Discover...)
	c.Catalog.Entries = append(c.Catalog.Entries, o.Catalog.Entries...)
	c.Catalog.Hide = append(c.Catalog.Hide, o.Catalog.Hide...)
	c.Catalog.AskOnly = append(c.Catalog.AskOnly, o.Catalog.AskOnly...)
	if o.Catalog.Unmatched != "" {
		c.Catalog.Unmatched = o.Catalog.Unmatched
	}
	if len(o.Request.Channels) > 0 {
		c.Request.Channels = o.Request.Channels
	}
	for k, v := range o.Request.ByType {
		if c.Request.ByType == nil {
			c.Request.ByType = map[string][]string{}
		}
		c.Request.ByType[k] = v
	}
	if o.Store.Policy != "" {
		c.Store.Policy = o.Store.Policy
	}
	if o.Store.Backend != "" {
		c.Store.Backend = o.Store.Backend
	}
	if o.Store.QuarantineTTL != 0 {
		c.Store.QuarantineTTL = o.Store.QuarantineTTL
	}
	if o.Store.Reviewer.Channel != "" {
		c.Store.Reviewer.Channel = o.Store.Reviewer.Channel
	}
}

func (c *Config) applyDefaults() {
	if c.Version == 0 {
		c.Version = 1
	}
	if c.StateDir == "" {
		state := os.Getenv("XDG_STATE_HOME")
		if state == "" {
			if home, err := os.UserHomeDir(); err == nil {
				state = filepath.Join(home, ".local", "state")
			}
		}
		c.StateDir = filepath.Join(state, "agent-secrets")
	}
	if c.Types.Create == "" {
		c.Types.Create = "allow"
	}
	if c.Catalog.Unmatched == "" {
		c.Catalog.Unmatched = "opaque"
	}
	if c.Store.Policy == "" {
		c.Store.Policy = "triage"
	}
	if c.Store.QuarantineTTL == 0 {
		c.Store.QuarantineTTL = Duration(7 * 24 * time.Hour)
	}
	if c.Backends == nil {
		c.Backends = map[string]BackendConfig{}
	}
	if c.Store.Backend == "" && len(c.Backends) == 1 {
		for name := range c.Backends {
			c.Store.Backend = name
		}
	}
	if c.Types.Backend == "" {
		c.Types.Backend = c.Store.Backend
	}
}

// Validate checks cross-references.
func (c *Config) Validate() error {
	if c.Version != 1 {
		return fmt.Errorf("unsupported configuration version %d", c.Version)
	}
	for name, b := range c.Backends {
		switch b.Kind {
		case "libsecret", "memory":
		case "files":
			if b.Path == "" {
				return fmt.Errorf("backend %q: a files backend needs path", name)
			}
			if b.Exec.KeyPattern != "" {
				if _, err := regexp.Compile(b.Exec.KeyPattern); err != nil {
					return fmt.Errorf("backend %q: key_pattern: %w", name, err)
				}
			}
		case "exec":
			if err := b.Exec.validate(); err != nil {
				return fmt.Errorf("backend %q: %w", name, err)
			}
		default:
			return fmt.Errorf("backend %q: unknown kind %q", name, b.Kind)
		}
	}
	backendKnown := func(what, name string) error {
		if name == "" {
			return nil
		}
		if _, ok := c.Backends[name]; !ok {
			return fmt.Errorf("%s names unknown backend %q", what, name)
		}
		return nil
	}
	if err := backendKnown("store.backend", c.Store.Backend); err != nil {
		return err
	}
	if err := backendKnown("types.backend", c.Types.Backend); err != nil {
		return err
	}
	for i, r := range c.Catalog.Discover {
		if err := backendKnown(fmt.Sprintf("catalog.discover[%d]", i), r.Backend); err != nil {
			return err
		}
		if r.Type == "" {
			return fmt.Errorf("catalog.discover[%d] has no type", i)
		}
	}
	for i, e := range c.Catalog.Entries {
		if e.ID == "" || e.Type == "" {
			return fmt.Errorf("catalog.entries[%d] needs an id and a type", i)
		}
		if err := backendKnown("catalog.entries["+e.ID+"]", e.Backend); err != nil {
			return err
		}
	}
	for i, r := range c.Catalog.Status {
		what := fmt.Sprintf("catalog.status[%d]", i)
		if r.ID == "" && len(r.Match) == 0 {
			return fmt.Errorf("%s needs an id or a match", what)
		}
		if !r.Broken && r.Note == "" {
			return fmt.Errorf("%s needs broken or a note", what)
		}
		if _, err := path.Match(r.ID, ""); err != nil {
			return fmt.Errorf("%s: id pattern: %w", what, err)
		}
		if err := backendKnown(what, r.Backend); err != nil {
			return err
		}
	}
	for name, ch := range c.Channels {
		switch ch.Kind {
		case "delegate":
			if ch.To == "" {
				return fmt.Errorf("channel %q: a delegate channel needs to", name)
			}
		case "exec":
			if len(ch.Command) == 0 {
				return fmt.Errorf("channel %q: an exec channel needs a command", name)
			}
			switch ch.Returns {
			case "", "value", "json":
			default:
				return fmt.Errorf("channel %q: returns is value or json, not %q", name, ch.Returns)
			}
			if ch.Returns != "" && ch.Stores {
				return fmt.Errorf("channel %q: a channel either stores the secret itself or returns it, not both", name)
			}
		default:
			return fmt.Errorf("channel %q: unknown kind %q", name, ch.Kind)
		}
	}
	channelKnown := func(what, name string) error {
		if _, ok := c.Channels[name]; !ok {
			return fmt.Errorf("%s names unknown channel %q", what, name)
		}
		return nil
	}
	for _, ch := range c.Request.Channels {
		if err := channelKnown("request.channels", ch); err != nil {
			return err
		}
	}
	for t, chs := range c.Request.ByType {
		for _, ch := range chs {
			if err := channelKnown("request.by_type."+t, ch); err != nil {
				return err
			}
		}
	}
	if c.Store.Reviewer.Channel != "" {
		if err := channelKnown("store.reviewer.channel", c.Store.Reviewer.Channel); err != nil {
			return err
		}
	}
	switch c.Store.Policy {
	case "triage", "deny", "direct":
	default:
		return fmt.Errorf("store.policy: unknown policy %q", c.Store.Policy)
	}
	switch c.Types.Create {
	case "allow", "triage", "deny":
	default:
		return fmt.Errorf("types.create: unknown policy %q", c.Types.Create)
	}
	switch c.Catalog.Unmatched {
	case "opaque", "ignore":
	default:
		return fmt.Errorf("catalog.unmatched: unknown value %q", c.Catalog.Unmatched)
	}
	return nil
}

func (e *ExecBackendConfig) validate() error {
	if len(e.Commands.Get) == 0 && len(e.Commands.List) == 0 {
		return fmt.Errorf("an exec backend needs commands.get, or commands.list for one that only lists")
	}
	if len(e.Commands.Get) == 0 && len(e.Commands.Store) > 0 {
		return fmt.Errorf("an exec backend that stores needs commands.get")
	}
	if e.KeyPattern != "" {
		if _, err := regexp.Compile(e.KeyPattern); err != nil {
			return fmt.Errorf("key_pattern: %w", err)
		}
	}
	switch e.ListFormat {
	case "", "keys":
		// Stored items are found again by listing keys, so a key must be
		// built on the way in and parsed back on the way out.
		if len(e.Commands.Store) > 0 && len(e.Commands.List) > 0 && (e.Key == "" || e.KeyPattern == "") {
			return fmt.Errorf("storing with list_format keys needs both key and key_pattern, so that stored items are listed with their attributes; or use list_format json")
		}
	case "json":
	default:
		return fmt.Errorf("list_format must be keys or json, not %q", e.ListFormat)
	}
	return nil
}
