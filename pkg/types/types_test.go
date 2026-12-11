package types

import (
	"reflect"
	"testing"
)

func TestBuiltinsValidate(t *testing.T) {
	r := &Registry{defs: map[string]*Def{}}
	for _, d := range Builtins() {
		d := d
		d.Origin = OriginBuiltin
		if err := r.add(&d); err != nil {
			t.Fatalf("builtin %s: %v", d.Name, err)
		}
	}
}

func mustRegistry(t *testing.T, created ...Def) *Registry {
	t.Helper()
	r, problems, err := NewRegistry(nil, created)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Fatal(p)
	}
	return r
}

func TestChain(t *testing.T) {
	r := mustRegistry(t)
	got := r.Chain("github-pat")
	want := []string{"github-pat", "git-host-credential", "api-token", "username-password", "opaque"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("chain: got %v, want %v", got, want)
	}
	if got := r.Chain("opaque"); !reflect.DeepEqual(got, []string{"opaque"}) {
		t.Fatalf("opaque chain: %v", got)
	}
}

func TestProjectionComposes(t *testing.T) {
	r := mustRegistry(t)
	p, ok := r.Projection("github-pat", "username-password")
	if !ok {
		t.Fatal("no projection")
	}
	want := map[string]string{"username": "username", "password": "token"}
	if !reflect.DeepEqual(p, want) {
		t.Fatalf("got %v, want %v", p, want)
	}
	if r.Generalizes("api-token", "github-pat") {
		t.Fatal("projection must never go from generic to specific")
	}
	if !r.Generalizes("tls-client-cert", "opaque") {
		t.Fatal("everything generalizes to opaque")
	}
}

func TestCreatedTypes(t *testing.T) {
	bmc := Def{
		Name:      "example.com/bmc-login",
		Fields:    map[string]Field{"username": {}, "password": {Secret: true}, "ipmi-kg": {Secret: true}},
		Fallbacks: []Fallback{{Type: "username-password", Project: map[string]string{"username": "username", "password": "password"}}},
	}
	// Created types may depend on each other in any order.
	child := Def{
		Name:      "example.com/bmc-admin",
		Fields:    map[string]Field{"username": {}, "password": {Secret: true}, "ipmi-kg": {Secret: true}},
		Fallbacks: []Fallback{{Type: "example.com/bmc-login", Project: map[string]string{"username": "username", "password": "password", "ipmi-kg": "ipmi-kg"}}},
	}
	r := mustRegistry(t, child, bmc)
	if got := r.Chain("example.com/bmc-admin"); !reflect.DeepEqual(got, []string{"example.com/bmc-admin", "example.com/bmc-login", "username-password", "opaque"}) {
		t.Fatalf("chain: %v", got)
	}
}

func TestCreatedTypeRejections(t *testing.T) {
	cases := map[string]Def{
		"no prefix":        {Name: "my-type", Fields: map[string]Field{"x": {}}},
		"replaces builtin": {Name: "github-pat", Fields: map[string]Field{"x": {}}},
		"unknown fallback": {Name: "example.com/a", Fields: map[string]Field{"x": {}}, Fallbacks: []Fallback{{Type: "example.com/none"}}},
		"secret from literal": {Name: "example.com/b", Fields: map[string]Field{"x": {}},
			Fallbacks: []Fallback{{Type: "api-token", Project: map[string]string{"token": "=abc"}}}},
		"secret from plain": {Name: "example.com/c", Fields: map[string]Field{"x": {}},
			Fallbacks: []Fallback{{Type: "api-token", Project: map[string]string{"token": "x"}}}},
		"missing required": {Name: "example.com/d", Fields: map[string]Field{"x": {Secret: true}},
			Fallbacks: []Fallback{{Type: "username-password", Project: map[string]string{"password": "x"}}}},
	}
	for name, d := range cases {
		_, problems, err := NewRegistry(nil, []Def{d})
		if err != nil {
			t.Fatal(err)
		}
		if len(problems) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	loopA := Def{Name: "example.com/a", Fields: map[string]Field{"x": {}}, Fallbacks: []Fallback{{Type: "example.com/b", Project: map[string]string{"x": "x"}}}}
	loopB := Def{Name: "example.com/b", Fields: map[string]Field{"x": {}}, Fallbacks: []Fallback{{Type: "example.com/a", Project: map[string]string{"x": "x"}}}}
	_, problems, _ := NewRegistry(nil, []Def{loopA, loopB})
	if len(problems) != 2 {
		t.Fatalf("loop: got %v", problems)
	}
}

func TestRecipeVariablesChecked(t *testing.T) {
	reg, _, err := NewRegistry(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"LD_PRELOAD", "PATH", "GIT_SSH_COMMAND", "BASH_ENV", "A=B", "1X"} {
		d := &Def{Name: "example.com/t", Origin: OriginCreated, Fields: map[string]Field{"token": {Secret: true}},
			Recipes: Recipes{Env: map[string]string{name: "{token}"}}}
		if err := reg.Validate(d); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	ok := &Def{Name: "example.com/t", Origin: OriginCreated, Fields: map[string]Field{"token": {Secret: true}},
		Recipes: Recipes{Env: map[string]string{"EXAMPLE_TOKEN": "{token}"}}}
	if err := reg.Validate(ok); err != nil {
		t.Error(err)
	}
}

func TestCreatedTypeDefinedThreeTimes(t *testing.T) {
	d := Def{Name: "example.com/t", Fields: map[string]Field{"token": {Secret: true}}}
	reg, problems, err := NewRegistry(nil, []Def{d, d, d})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reg.Get(d.Name); ok || len(problems) != 1 {
		t.Fatalf("registered: %v, problems: %v", ok, problems)
	}
}
