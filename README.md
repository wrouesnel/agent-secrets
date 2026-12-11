# agent-secrets

An MCP server and CLI that give coding-agent sessions one common interface for
secrets: discover what's available, use it through a per-type recipe, request
a missing one from a human, and propose storing a new one for review.

It is an interface, not an isolation boundary: stronger protections such as
placeholder tokens or injecting proxies belong to the backends behind it.

Status: design stage. See [docs/design.md](docs/design.md).

Licence: Apache-2.0.
