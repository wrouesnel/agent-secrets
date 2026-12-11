package identity

import (
	"fmt"
	"os"
	"testing"
)

func TestWho(t *testing.T) {
	t.Setenv("AGENT_SECRETS_SESSION", "")
	t.Setenv("CLAUDE_CODE_SESSION_ID", "")
	t.Setenv("MY_SESSION", "")
	t.Setenv("USER", "alice")

	fallback := fmt.Sprintf("user:alice/ppid:%d", os.Getppid())
	if got := Who(nil, ""); got != fallback {
		t.Errorf("fallback %q, want %q", got, fallback)
	}

	t.Setenv("CLAUDE_CODE_SESSION_ID", "default-1")
	if got := Who(nil, ""); got != "session:default-1" {
		t.Errorf("default variable: %q", got)
	}

	// Configured variables come before the defaults.
	t.Setenv("MY_SESSION", "extra-1")
	if got := Who([]string{"MY_SESSION"}, "claude-code"); got != "claude-code|session:extra-1" {
		t.Errorf("extra variable with client: %q", got)
	}

	// AGENT_SECRETS_SESSION wins, unprefixed.
	t.Setenv("AGENT_SECRETS_SESSION", "named")
	if got := Who([]string{"MY_SESSION"}, ""); got != "named" {
		t.Errorf("explicit: %q", got)
	}
}

func TestSame(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"session:x", "session:x", true},
		{"claude-code|session:x", "session:x", true},
		{"claude-code|session:x", "other-client|session:x", true},
		{"claude-code|session:x", "claude-code|session:y", false},
		{"session:x", "session:y", false},
	}
	for _, c := range cases {
		if got := Same(c.a, c.b); got != c.want {
			t.Errorf("Same(%q, %q) = %v", c.a, c.b, got)
		}
	}
}
