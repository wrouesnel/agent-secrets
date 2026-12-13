package config

import (
	"strings"
	"testing"
	"time"
)

func TestFractionalDays(t *testing.T) {
	cfg, err := Parse("version: 1\nstore: {quarantine_ttl: 1.5d}\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := time.Duration(cfg.Store.QuarantineTTL); got != 36*time.Hour {
		t.Fatal(got)
	}
}

func TestExecBackendValidation(t *testing.T) {
	base := "version: 1\nbackends:\n  x:\n    kind: exec\n"
	cases := map[string]string{
		"": "commands.get",
		"    commands: {get: [a]}\n    key_pattern: '('\n":  "key_pattern",
		"    commands: {get: [a]}\n    list_format: xml\n":  "list_format",
		"    commands: {get: [a], list: [b], store: [c]}\n": "needs both key and key_pattern",
	}
	for extra, want := range cases {
		_, err := Parse(base + extra)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", extra, err, want)
		}
	}
	cfg, err := Parse(base + "    commands: {get: [a], list: [b], store: [c]}\n    list_format: json\n    timeout: 1.5d\n")
	if err != nil {
		t.Fatal(err)
	}
	if e := cfg.Backends["x"].Exec; len(e.Commands.Store) != 1 || time.Duration(e.Timeout) != 36*time.Hour {
		t.Errorf("%+v", e)
	}
}
