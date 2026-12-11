package triage

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/wrouesnel/agent-secrets/pkg/secret"
)

// Shape describes a value without revealing it, so a reviewer can catch a
// wrong paste: its length, which kinds of characters it has, and whether it
// starts with a well-known token prefix.
type Shape struct {
	Length      int      `json:"length"`
	Lines       int      `json:"lines,omitempty"`
	Classes     []string `json:"classes"`
	KnownPrefix string   `json:"known_prefix,omitempty"`
	LooksLike   string   `json:"looks_like,omitempty"`
}

// knownPrefixes are public, documented token formats. Longer prefixes come
// first so the most specific one wins.
var knownPrefixes = []struct{ prefix, meaning string }{
	{"github_pat_", "GitHub fine-grained personal access token"},
	{"ghp_", "GitHub classic personal access token"},
	{"gho_", "GitHub OAuth token"},
	{"ghu_", "GitHub user-to-server token"},
	{"ghs_", "GitHub server-to-server token"},
	{"ghr_", "GitHub refresh token"},
	{"glpat-", "GitLab personal access token"},
	{"gldt-", "GitLab deploy token"},
	{"glptt-", "GitLab pipeline trigger token"},
	{"sk-ant-", "Anthropic API key"},
	{"sk-or-", "OpenRouter API key"},
	{"sk-proj-", "OpenAI project API key"},
	{"sk-", "OpenAI-style secret key"},
	{"xoxb-", "Slack bot token"},
	{"xoxp-", "Slack user token"},
	{"AKIA", "AWS access key id"},
	{"ASIA", "AWS temporary access key id"},
	{"npm_", "npm access token"},
	{"pypi-", "PyPI API token"},
	{"hvs.", "Vault service token"},
	{"-----BEGIN OPENSSH PRIVATE KEY-----", "OpenSSH private key"},
	{"-----BEGIN PGP PRIVATE KEY BLOCK-----", "PGP private key"},
	{"-----BEGIN CERTIFICATE-----", "PEM certificate"},
	{"-----BEGIN", "PEM block"},
	{"eyJ", "JWT or base64-encoded JSON"},
}

// ShapeOf computes a value's shape.
func ShapeOf(v secret.Value) Shape {
	s := string(v.Bytes())
	sh := Shape{Length: len(s)}
	if n := strings.Count(s, "\n"); n > 0 {
		sh.Lines = n + 1
	}
	var lower, upper, digit, space, symbol, other bool
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= '0' && r <= '9':
			digit = true
		case unicode.IsSpace(r):
			space = true
		case r < 128 && unicode.IsPrint(r):
			symbol = true
		default:
			other = true
		}
	}
	for _, c := range []struct {
		on   bool
		name string
	}{{lower, "lowercase"}, {upper, "uppercase"}, {digit, "digits"}, {symbol, "symbols"}, {space, "whitespace"}, {other, "non-ASCII"}} {
		if c.on {
			sh.Classes = append(sh.Classes, c.name)
		}
	}
	for _, p := range knownPrefixes {
		if strings.HasPrefix(s, p.prefix) {
			sh.KnownPrefix, sh.LooksLike = p.prefix, p.meaning
			break
		}
	}
	return sh
}

// Summary renders a shape as one line.
func (s Shape) Summary() string {
	out := fmt.Sprintf("%d chars", s.Length)
	if s.Lines > 1 {
		out += fmt.Sprintf(", %d lines", s.Lines)
	}
	if len(s.Classes) > 0 {
		out += "; " + strings.Join(s.Classes, ", ")
	}
	if s.KnownPrefix != "" {
		out += fmt.Sprintf("; starts with %q (%s)", s.KnownPrefix, s.LooksLike)
	} else {
		out += "; no known token prefix"
	}
	return out
}
