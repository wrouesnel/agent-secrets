package types

// Builtins returns the built-in types, generic ones first so that each type's
// fallbacks are defined before it.
func Builtins() []Def {
	secret := Field{Secret: true}
	optSecret := Field{Secret: true, Optional: true}
	opt := Field{Optional: true}
	return []Def{
		{
			Name:        Opaque,
			Description: "Untyped: whatever fields were stored. The universal last resort; work out its shape from the field names and description.",
			Open:        true,
		},
		{
			Name:        "api-token",
			Description: "A bearer or API token for an HTTP API.",
			Fields: map[string]Field{
				"token":  secret,
				"header": {Optional: true, Description: "HTTP header that carries it, such as Authorization or X-API-Key"},
				"scheme": {Optional: true, Description: "Authorization scheme, such as Bearer or token"},
			},
			Recipes: Recipes{Env: map[string]string{"API_TOKEN": "{token}"}},
		},
		{
			Name:        "username-password",
			Description: "A username and password.",
			Fields:      map[string]Field{"username": {}, "password": secret},
			Recipes:     Recipes{Env: map[string]string{"USERNAME": "{username}", "PASSWORD": "{password}"}},
		},
		{
			Name:        "passphrase",
			Description: "A single passphrase, such as for a key file or disk.",
			Fields:      map[string]Field{"secret": secret},
			Recipes:     Recipes{Env: map[string]string{"PASSPHRASE": "{secret}"}, Stdin: "secret"},
		},
		{
			Name:        "git-host-credential",
			Description: "A username and password or token for git over HTTPS to one host.",
			Fields:      map[string]Field{"username": {}, "password": secret},
			Fallbacks: []Fallback{
				{Type: "username-password", Project: map[string]string{"username": "username", "password": "password"}},
			},
			Recipes: Recipes{Env: map[string]string{"GIT_USERNAME": "{username}", "GIT_PASSWORD": "{password}"}},
		},
		{
			Name:        "github-pat",
			Description: "A GitHub personal access token.",
			Fields: map[string]Field{
				"token":    secret,
				"username": {Default: "x-access-token"},
			},
			Fallbacks: []Fallback{
				{Type: "git-host-credential", Project: map[string]string{"username": "username", "password": "token"}},
				{Type: "api-token", Project: map[string]string{"token": "token", "header": "=Authorization", "scheme": "=Bearer"}},
			},
			Recipes: Recipes{Env: map[string]string{"GH_TOKEN": "{token}", "GITHUB_TOKEN": "{token}"}},
		},
		{
			Name:        "gitlab-pat",
			Description: "A GitLab personal, project or group access token (any instance).",
			Fields: map[string]Field{
				"token":    secret,
				"username": {Default: "oauth2"},
			},
			Fallbacks: []Fallback{
				{Type: "git-host-credential", Project: map[string]string{"username": "username", "password": "token"}},
				{Type: "api-token", Project: map[string]string{"token": "token", "header": "=PRIVATE-TOKEN"}},
			},
			Recipes: Recipes{Env: map[string]string{"GITLAB_TOKEN": "{token}"}},
		},
		{
			Name:        "forgejo-token",
			Description: "A Forgejo or Gitea access token.",
			Fields: map[string]Field{
				"token":    secret,
				"username": {},
			},
			Fallbacks: []Fallback{
				{Type: "git-host-credential", Project: map[string]string{"username": "username", "password": "token"}},
				{Type: "api-token", Project: map[string]string{"token": "token", "header": "=Authorization", "scheme": "=token"}},
			},
			Recipes: Recipes{Env: map[string]string{"FORGEJO_TOKEN": "{token}", "GITEA_TOKEN": "{token}"}},
		},
		{
			Name:        "aws-access-key",
			Description: "An AWS-style access key pair.",
			Fields: map[string]Field{
				"access-key-id":     secret,
				"secret-access-key": secret,
				"session-token":     optSecret,
				"region":            opt,
			},
			Recipes: Recipes{Env: map[string]string{
				"AWS_ACCESS_KEY_ID":     "{access-key-id}",
				"AWS_SECRET_ACCESS_KEY": "{secret-access-key}",
				"AWS_SESSION_TOKEN":     "{session-token}",
				"AWS_REGION":            "{region}",
				"AWS_DEFAULT_REGION":    "{region}",
			}},
		},
		{
			Name:        "s3-credentials",
			Description: "Credentials for an S3-compatible bucket, with its endpoint.",
			Fields: map[string]Field{
				"access-key-id":     secret,
				"secret-access-key": secret,
				"endpoint":          opt,
				"region":            opt,
				"bucket":            opt,
			},
			Fallbacks: []Fallback{
				{Type: "aws-access-key", Project: map[string]string{
					"access-key-id": "access-key-id", "secret-access-key": "secret-access-key", "region": "region",
				}},
			},
			Recipes: Recipes{Env: map[string]string{
				"AWS_ACCESS_KEY_ID":           "{access-key-id}",
				"AWS_SECRET_ACCESS_KEY":       "{secret-access-key}",
				"AWS_ENDPOINT_URL":            "{endpoint}",
				"AWS_REGION":                  "{region}",
				"AWS_DEFAULT_REGION":          "{region}",
				"S3_BUCKET":                   "{bucket}",
				"RCLONE_S3_PROVIDER":          "Other",
				"RCLONE_S3_ACCESS_KEY_ID":     "{access-key-id}",
				"RCLONE_S3_SECRET_ACCESS_KEY": "{secret-access-key}",
				"RCLONE_S3_ENDPOINT":          "{endpoint}",
				"RCLONE_S3_REGION":            "{region}",
				"RCLONE_S3_FORCE_PATH_STYLE":  "true",
				"RCLONE_S3_NO_CHECK_BUCKET":   "true",
			}},
		},
		{
			Name:        "oauth-token",
			Description: "An OAuth access token, perhaps with a refresh token.",
			Fields: map[string]Field{
				"access-token":  secret,
				"refresh-token": optSecret,
				"expiry":        opt,
			},
			Fallbacks: []Fallback{
				{Type: "api-token", Project: map[string]string{"token": "access-token", "header": "=Authorization", "scheme": "=Bearer"}},
			},
			Recipes: Recipes{Env: map[string]string{"OAUTH_ACCESS_TOKEN": "{access-token}"}},
		},
		{
			Name:        "oauth-client",
			Description: "OAuth client credentials.",
			Fields: map[string]Field{
				"client-id":     {},
				"client-secret": secret,
				"token-url":     opt,
				"scopes":        opt,
			},
			Recipes: Recipes{Env: map[string]string{"OAUTH_CLIENT_ID": "{client-id}", "OAUTH_CLIENT_SECRET": "{client-secret}"}},
		},
		{
			Name:        "ssh-key",
			Description: "An SSH private key, perhaps with a passphrase.",
			Fields: map[string]Field{
				"private-key": secret,
				"passphrase":  optSecret,
				"user":        opt,
			},
			Recipes: Recipes{
				Files: map[string]string{"SSH_KEY_FILE": "private-key"},
				Env:   map[string]string{"SSH_KEY_PASSPHRASE": "{passphrase}"},
			},
		},
		{
			Name:        "tls-client-cert",
			Description: "A TLS client certificate and key.",
			Fields: map[string]Field{
				"cert": {},
				"key":  secret,
				"ca":   opt,
			},
			Recipes: Recipes{Files: map[string]string{"TLS_CERT_FILE": "cert", "TLS_KEY_FILE": "key", "TLS_CA_FILE": "ca"}},
		},
	}
}
