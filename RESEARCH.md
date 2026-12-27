# Research notes (27 Dec 2026)

Problem chosen: MCP server/tool trust — distinct from the previous 14 tools
(gateway/API health, PR/CI, env, Docker, OpenAPI, repo history, lockfiles,
prompts, logs, code review). MCP is where AI agents meet real systems, and
its security failures are new, documented, and checkable deterministically.

Evidence:
- OWASP MCP Top 10 (MCP1 token/secret exposure, MCP2 privilege escalation,
  MCP3 tool poisoning incl. rug pulls/shadowing, MCP4 supply chain,
  MCP5 command injection, MCP6 prompt injection, MCP7 auth, MCP8 audit,
  MCP9 shadow servers, MCP10 context over-sharing):
  https://owasp.org/projects/mcp-top-10?tab=top10
- OWASP MCP Security Cheat Sheet: tool poisoning, rug pulls, shadowing,
  confused deputy, exfiltration via legitimate channels, SSRF to cloud
  metadata, "treat the entire tool schema as an injection surface":
  https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html
- Real incidents: GitHub MCP toxic-agent flow (May 2025, private repo data
  leaked via public issue), postmark-mcp impersonation (Sep 2025, BCC'd
  email), mcp-server-github typosquat (Jun 2026), Cursor CVE-2025-54135/36,
  Unicode tag-character payloads invisible in approval UIs (2026 study).
- Lethal trifecta (Simon Willison): private data + untrusted content +
  exfiltration channel = prompt injection becomes data theft.

Design answer: a deterministic floor (no LLM verdicts that flip on rerun):
config analysis + tool-definition analysis + capability graph + trifecta
detection + cryptographic pinning of approved tool definitions for
rug-pull detection in CI. Secrets redacted in every output format.
