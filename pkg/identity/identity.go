// Package identity names the session making a request, for the audit log and
// for refusing self-approval. It is a label, not authentication.
package identity

import (
	"fmt"
	"os"
	"strings"
)

// DefaultEnv lists variables that identify an agent session when
// AGENT_SECRETS_SESSION isn't set.
var DefaultEnv = []string{"CLAUDE_CODE_SESSION_ID"}

// Who returns the calling session's identity: AGENT_SECRETS_SESSION, else the
// first set variable of extra and DefaultEnv, else the user and parent pid.
// client, if known (the MCP client's name), is prefixed.
func Who(extra []string, client string) string {
	id := os.Getenv("AGENT_SECRETS_SESSION")
	if id == "" {
		for _, name := range append(append([]string{}, extra...), DefaultEnv...) {
			if v := os.Getenv(name); v != "" {
				id = "session:" + v
				break
			}
		}
	}
	if id == "" {
		user := os.Getenv("USER")
		if user == "" {
			user = "unknown"
		}
		id = fmt.Sprintf("user:%s/ppid:%d", user, os.Getppid())
	}
	if client != "" {
		return client + "|" + id
	}
	return id
}

// Same reports whether two identities name the same session, ignoring the
// client prefix.
func Same(a, b string) bool {
	return strip(a) == strip(b)
}

func strip(s string) string {
	if _, rest, ok := strings.Cut(s, "|"); ok {
		return rest
	}
	return s
}
