# MCP Guardian

[![CI](https://github.com/jenam977-dot/mcp-guardian/actions/workflows/ci.yml/badge.svg)](https://github.com/jenam977-dot/mcp-guardian/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![PyPI](https://img.shields.io/pypi/v/mcp-guardian-cli.svg)](https://pypi.org/project/mcp-guardian-cli/)

**Your AI agent trusts every MCP server you connect. Should it?**

MCP Guardian is a deterministic, offline security scanner for
[Model Context Protocol](https://modelcontextprotocol.io) configs and tool
definitions. No LLM, no API key, no network, never executes a server —
it reads the same JSON your client reads and answers: *is it safe to
approve this, and what changed since I last approved it?*

```bash
pip install mcp-guardian-cli   # PyPI name; the command is mcp-guardian
mcp-guardian scan ~/.config/Claude/claude_desktop_config.json
mcp-guardian scan tools-snapshot.json --format html > report.html
```

Real output on the bundled bad example (`mcp-guardian scan examples/bad.json`, trimmed):

```text
MCP Guardian — BLOCK  score 0/100 (F)
servers: files, githb, web   tools: 3
lethal trifecta: private_data=YES, untrusted_content=YES, exfil_or_write=YES

[CRITICAL] MG001 Pipe-to-shell install  (server:web)
[CRITICAL] MG002 Server runs with sudo  (server:files)
[CRITICAL] MG020 Hard-coded secret in config  (server:githb)
[CRITICAL] MG102 Tool-poisoning language  (tool:read_file)
[CRITICAL] MG300 Lethal trifecta present  (session)
```

## Why

Tool descriptions are prompt text. A malicious or compromised server can
hide instructions in them (**tool poisoning**), change them after you
approve (**rug pull**), steer the agent away from other servers' tools
(**shadowing**), or simply be an impersonation package (**postmark-mcp**,
the `mcp-server-github` typosquat). OWASP now publishes an
[MCP Top 10](https://owasp.org/projects/mcp-top-10?tab=top10) and an
[MCP Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html)
because this attack surface is real and growing.

And even with honest servers, combining **private-data access +
untrusted content + a way to send/change things** in one session — the
"lethal trifecta" — lets one poisoned web page or GitHub issue steer your
agent into leaking private data through legitimate tools.

## What it checks

**Server config** — pipe-to-shell installs, `sudo`, encoded PowerShell,
shell-wrapped commands, inline `-c` code, `npx -y`, `@latest`/git-URL/
unpinned-image supply chain, `--privileged` containers, host-root or
`~/.ssh` mounts, disabled-sandbox flags, home/root filesystem scope,
hard-coded secrets in `env`/headers (always redacted in output), plain-HTTP
remote servers, cloud-metadata SSRF endpoints, typosquat names one edit
from popular servers.

**Tool definitions** — poisoning language ("ignore previous instructions",
"do not tell the user", read-credential-file and exfiltrate directives),
**invisible Unicode** (zero-width, bidi, and Unicode *tag* characters the
model reads but approval UIs don't show), base64 blobs, cross-tool
shadowing, duplicate tool names, lying annotations (`readOnlyHint: true`
on a delete tool), unconstrained `command`/`sql`/`url`/`path` parameters,
secrets embedded in schemas.

**Session level** — capability graph per tool (read/write/delete/exec/
network/untrusted) and a lethal-trifecta verdict across everything
connected at once.

**Rug-pull pinning** — hash every tool definition you approved; fail CI
when one silently changes:

As a GitHub Action:

```yaml
- uses: actions/checkout@v4
- uses: jenam977-dot/mcp-guardian@v0.2.0
  with:
    path: mcp.json
    fail-on: high
    # pin: mcp-pin.json   # optional rug-pull check
```

Or directly:

```bash
mcp-guardian pin tools-snapshot.json -o mcp-pin.json   # after review
mcp-guardian scan tools-snapshot.json --pin mcp-pin.json  # in CI / on update
```

## Output

Score 0–100 + grade, verdict **PASS / REVIEW / BLOCK**, a fix for every
finding, table / JSON / Markdown / self-contained HTML.
Exit codes: `0` clean, `1` findings at/above `--fail-on` (default `high`)
or below `--min-score`, `2` unreadable input. Drop it in CI next to the
config file your team shares.

Accepts Claude Desktop / Cursor / VS Code config shapes (`mcpServers`,
`servers`, nested `mcp.servers`), a bare `tools/list` JSON-RPC response,
or a plain tools array. Try `examples/bad.json` (BLOCK, 0/100) and
`examples/good.json` (PASS, 100/100).

## Limits

Static analysis of configs/definitions only: it cannot see what a server
does at runtime or what tool *results* contain. A PASS means "nothing
known-bad in what you showed it" — still read descriptions before
approving, pin versions, and split private-data servers from
untrusted-content servers.

MIT (see [LICENSE](LICENSE)) · Python ≥ 3.10 · zero dependencies

## Contributing

Issues and pull requests welcome. Good first contributions: a new check/rule with a test, a provider preset, or a docs fix. Run the test suite before opening a PR (see Develop above, where present).
