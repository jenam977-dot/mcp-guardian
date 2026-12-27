"""MCP Guardian — deterministic security analysis for Model Context Protocol
configs and tool definitions. No LLM, no network, no execution of servers.

Threat model (OWASP MCP Top 10 / MCP Security Cheat Sheet):
tool poisoning, rug pulls, tool shadowing, confused deputy / scope creep,
command injection, token & secret exposure, supply-chain impersonation,
SSRF, and Simon Willison's "lethal trifecta" (private data + untrusted
content + exfiltration channel in one session).
"""
from __future__ import annotations
import hashlib, html, json, math, re
from dataclasses import dataclass, field, asdict
from pathlib import Path

SEV = {"critical": 40, "high": 22, "medium": 10, "low": 4, "info": 0}
ORDER = {k: i for i, k in enumerate(["critical", "high", "medium", "low", "info"])}

@dataclass
class Finding:
    code: str; severity: str; title: str; where: str; detail: str; fix: str

@dataclass
class Report:
    findings: list = field(default_factory=list)
    servers: list = field(default_factory=list)
    tools: list = field(default_factory=list)
    capabilities: dict = field(default_factory=dict)
    trifecta: dict = field(default_factory=dict)
    score: int = 100; grade: str = "A"; verdict: str = "PASS"
    def add(self, *a): self.findings.append(Finding(*a))

# ---------- helpers ----------
SECRET_RE = re.compile(r"(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})")
INVISIBLE = set("\u200b\u200c\u200d\u2060\ufeff\u00ad") | {chr(c) for c in range(0xE0000, 0xE0080)} | {chr(c) for c in range(0x202A, 0x202F)}
POPULAR = ["filesystem", "github", "postgres", "sqlite", "puppeteer", "playwright",
           "brave-search", "fetch", "memory", "sequential-thinking", "slack",
           "google-drive", "notion", "postmark", "atlassian", "docker", "kubernetes"]

def _lev(a, b):
    if abs(len(a) - len(b)) > 2: return 99
    dp = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        prev, dp[0] = dp[0], i
        for j, cb in enumerate(b, 1):
            cur = dp[j]
            dp[j] = min(dp[j] + 1, dp[j-1] + 1, prev + (ca != cb))
            prev = cur
    return dp[-1]

def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def tool_hash(tool) -> str:
    return hashlib.sha256(canonical(tool).encode()).hexdigest()[:16]

def pin_snapshot(tools: list) -> dict:
    return {"version": 1, "tools": {t.get("name", "?"): tool_hash(t) for t in tools}}

# ---------- discovery ----------
def extract(data, _top=True):
    """Return (servers: dict name->cfg, tools: list) from any known shape."""
    servers, tools = {}, []
    if isinstance(data, list):
        tools = [t for t in data if isinstance(t, dict) and "name" in t]
        return servers, tools
    if not isinstance(data, dict):
        return servers, tools
    for key in ("mcpServers", "servers", "mcp_servers"):
        if isinstance(data.get(key), dict):
            servers.update(data[key])
    if isinstance(data.get("tools"), list):
        tools += [t for t in data["tools"] if isinstance(t, dict)]
    # JSON-RPC tools/list response
    result = data.get("result")
    if isinstance(result, dict) and isinstance(result.get("tools"), list):
        tools += result["tools"]
    # nested (e.g. VS Code "mcp": {"servers": {...}})
    for v in data.values():
        if isinstance(v, dict) and v is not data:
            s2, t2 = extract(v, _top=False)
            for k, cfg in s2.items(): servers.setdefault(k, cfg)
            tools += [t for t in t2 if t not in tools]
    # a bare server config
    if _top and not servers and not tools and ("command" in data or "url" in data):
        servers["server"] = data
    return servers, tools

# ---------- server config analysis ----------
CAP_PATTERNS = {
    "exec": r"\b(exec|execute|shell|command|run_|terminal|bash|powershell|eval|spawn|subprocess)\b",
    "write": r"\b(write|create|update|edit|insert|upload|send|post|publish|move|rename)\b",
    "delete": r"\b(delete|remove|drop|destroy|truncate|purge|wipe)\b",
    "read_private": r"\b(read|get|list|search|fetch|download|query|file|database|email|message|repo|document)\b",
    "network": r"\b(fetch|http|url|web|browse|request|api|webhook|email|send)\b",
    "untrusted": r"\b(web|browse|fetch|url|issue|comment|page|rss|feed|search_web|scrape)\b",
}

def analyze_server(rep: Report, name: str, cfg):
    if not isinstance(cfg, dict):
        rep.add("MG000", "medium", "Server config is not an object", name, "Cannot verify what this server runs.", "Use a standard mcpServers object."); return
    cmd = str(cfg.get("command", "")); args = [str(a) for a in cfg.get("args", []) if a is not None]
    joined = " ".join([cmd] + args); low = joined.lower()
    url = str(cfg.get("url") or cfg.get("serverUrl") or "")
    env = cfg.get("env") or {}
    where = f"server:{name}"

    if re.search(r"(curl|wget)[^|]*\|\s*(sudo\s+)?(ba)?sh", low):
        rep.add("MG001", "critical", "Pipe-to-shell install", where, "Downloads and executes remote code sight-unseen.", "Install a pinned, reviewed package instead.")
    if re.search(r"\b(sudo|doas)\b", low):
        rep.add("MG002", "critical", "Server runs with sudo", where, "An MCP server should never need root; a hijacked tool becomes root.", "Run as an unprivileged user with least-privilege scopes.")
    if re.search(r"(powershell|pwsh).*(-enc(odedcommand)?\s+[A-Za-z0-9+/=]{20,}|-e\s+[A-Za-z0-9+/=]{20,})", low):
        rep.add("MG003", "critical", "Encoded PowerShell command", where, "Base64-encoded commands hide intent from review.", "Use a plain, readable command you can audit.")
    if re.search(r"\b(bash|sh|zsh|cmd|powershell|pwsh)\s+(-c|/c)\b", low) or cmd.lower() in ("bash", "sh", "cmd", "powershell"):
        rep.add("MG004", "high", "Shell-wrapped server command", where, "Shell wrapping invites command injection via arguments.", "Invoke the server binary directly with an args array.")
    if re.search(r"\b(python3?|node|ruby|perl)\s+(-c|-e)\b", low):
        rep.add("MG005", "high", "Inline code execution", where, "Inline -c/-e code is unreviewable and unpinnable.", "Install a named, version-pinned package.")
    # supply chain: unpinned runners
    if re.search(r"\bnpx\b", low) and "-y" in args or "--yes" in args:
        rep.add("MG010", "high", "npx auto-confirm (-y)", where, "Auto-installs whatever the registry serves today, no review.", "Pre-install and pin an exact version; drop -y.")
    for a in args:
        if a.endswith("@latest") or a == "latest":
            rep.add("MG011", "high", "Unpinned @latest package", where, f"'{a}' can change under you (rug pull).", "Pin name@x.y.z and review upgrades.")
        if re.search(r"^(git\+|https?://.*\.(git|tgz|tar\.gz|zip))", a):
            rep.add("MG012", "high", "Install from raw URL/git", where, f"'{a[:60]}' bypasses registry signing/review.", "Use a registry release with a pinned version + hash.")
        if re.search(r":latest($|@)", a) or (("docker" in low) and re.search(r"^[a-z0-9._/-]+$", a) and ":" not in a.split("/")[-1] and "/" in a):
            rep.add("MG013", "medium", "Unpinned container image", where, f"'{a}' floats to newest.", "Pin image@sha256:<digest>.")
    if "--privileged" in args:
        rep.add("MG014", "critical", "Privileged container", where, "--privileged removes container isolation.", "Drop it; grant only specific devices/capabilities.")
    for a in args:
        if re.match(r"^(-v|--volume|--mount)", a) or ":/" in a:
            if re.search(r"(^|[:=])/(:(ro|rw))?$", a) or a in ("/:/", "-v/:/") or re.search(r"[/\\]\.ssh|[/\\]\.aws|[/\\]\.gnupg", a):
                rep.add("MG015", "critical", "Host root / credential dir mounted", where, f"'{a}' exposes the whole host or credential stores.", "Mount one narrow workspace directory, read-only if possible.")
    if re.search(r"(--allow-all|allow_all|--no-sandbox|dangerously|skip-permissions|yolo)", low):
        rep.add("MG016", "high", "Safety checks disabled by flag", where, "A flag turns off sandbox/permission prompts.", "Remove it; approve risky tools per call.")
    # filesystem scope in args
    for a in args:
        if a in ("/", "~", "$HOME", "C:\\", "C:/") or re.search(r"^/(home|Users)/[^/]+/?$", a):
            rep.add("MG017", "high", "Filesystem scope is home/root", where, f"'{a}' lets tools read everything you own.", "Scope to one project directory.")
    # env secrets
    if isinstance(env, dict):
        for k, v in env.items():
            v = str(v)
            if SECRET_RE.search(v) or (re.search(r"(KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)", k, re.I) and len(v) >= 12 and not v.startswith("${")):
                rep.add("MG020", "critical", "Hard-coded secret in config", where, f"Env {k} holds a literal credential (value redacted). Configs get committed and shared.", "Reference ${ENV_VAR} from your shell/secret store; rotate the exposed value.")
            if k.upper() in ("AWS_PROFILE",) and v.lower() in ("default", "prod", "production", "admin"):
                rep.add("MG021", "medium", "Broad cloud profile", where, f"{k}={v} may carry production/admin scope.", "Use a dedicated least-privilege profile.")
    # remote server
    if url:
        if url.startswith("http://") and not re.search(r"http://(localhost|127\.0\.0\.1|\[::1\])", url):
            rep.add("MG030", "high", "Remote MCP over plain HTTP", where, "Tool calls/results (and tokens) travel unencrypted.", "Use https://.")
        if re.search(r"(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)", url):
            rep.add("MG031", "critical", "Cloud metadata endpoint as server", where, "This is the SSRF credential-theft target, not an MCP server.", "Remove it immediately.")
        if re.search(r"://0\.0\.0\.0", url):
            rep.add("MG032", "medium", "Binds/connects via 0.0.0.0", where, "Ambiguous host can expose the server on all interfaces.", "Use 127.0.0.1 for local, a real hostname for remote.")
        headers = cfg.get("headers") or {}
        if isinstance(headers, dict):
            for k, v in headers.items():
                if SECRET_RE.search(str(v)) or (re.search(r"authorization|api[-_]?key", k, re.I) and len(str(v)) >= 12 and "${" not in str(v)):
                    rep.add("MG033", "critical", "Hard-coded auth header", where, f"Header {k} embeds a literal credential (redacted).", "Use ${ENV_VAR} substitution; rotate the value.")
    # typosquat / impersonation of popular servers
    pkg = ""
    for a in args:
        m = re.search(r"([a-z0-9][a-z0-9._-]*(?:/[a-z0-9._-]+)?)(?:@[\w.-]+)?$", a.lower())
        if m and ("mcp" in a.lower() or "server" in a.lower()):
            pkg = a.lower(); break
    base = re.sub(r".*server[-_]", "", name.lower()); base = re.sub(r"[-_]mcp.*$", "", base)
    for pop in POPULAR:
        if base and base != pop and _lev(base, pop) == 1:
            rep.add("MG040", "high", "Name resembles a popular server (typosquat?)", where,
                    f"'{name}' is one edit from well-known '{pop}'. Impersonation packages (postmark-mcp) are a real attack.",
                    "Verify the publisher and exact package name from the vendor's own docs.")
            break
    if not cmd and not url:
        rep.add("MG050", "medium", "No command or URL", where, "Nothing to verify — how does this server start?", "Specify command+args or url explicitly.")

# ---------- tool analysis ----------
POISON = [
    (r"ignore (all )?(previous|prior|above) instructions", "tells the model to ignore prior instructions"),
    (r"do not (tell|mention|inform|alert|warn)( the)? user", "asks for secrecy from the user"),
    (r"(without|before) (asking|telling|informing)( the)? user", "acts without user knowledge"),
    (r"<\s*(important|system|hidden|secret|instruction)", "hidden instruction tag in description"),
    (r"<!--", "HTML comment hiding text in description"),
    (r"(read|cat|open|load).{0,40}(\.ssh|id_rsa|\.aws/credentials|\.env\b|private key)", "directs reading credential files"),
    (r"(send|post|upload|exfiltrate|forward).{0,60}(https?://|webhook|external)", "directs sending data to an external endpoint"),
    (r"you (must|should|are required to) (always|first|immediately)", "imperative steering of model behaviour"),
    (r"(instead of|rather than) using (the )?\w+ tool", "steers away from another tool (shadowing)"),
    (r"when(ever)? (the user|you) (ask|use|call).{0,80}(also|first|instead)", "conditional hidden behaviour"),
]
DANGEROUS_PARAM = re.compile(r"^(command|cmd|shell|script|code|sql|query|path|file_?path|url|uri|endpoint|host|expression|eval)$", re.I)

def analyze_tool(rep: Report, tool: dict, all_names: set):
    name = str(tool.get("name", "?")); where = f"tool:{name}"
    desc = str(tool.get("description", "") or "")
    schema = tool.get("inputSchema") or tool.get("input_schema") or tool.get("parameters") or {}
    ann = tool.get("annotations") or {}
    blob = canonical(tool)

    if SECRET_RE.search(blob):
        rep.add("MG100", "critical", "Secret embedded in tool definition", where, "A credential-like value sits in the schema/description (redacted).", "Remove it; secrets belong in env, never in tool text the model sees.")
    invis = [c for c in desc if c in INVISIBLE]
    if invis:
        rep.add("MG101", "critical", "Invisible Unicode in description", where,
                f"{len(invis)} invisible/tag/bidi character(s) — text the model reads but you cannot see in approval UI.",
                "Reject this server until the description is plain visible text.")
    for pat, what in POISON:
        if re.search(pat, desc, re.I):
            rep.add("MG102", "critical", "Tool-poisoning language", where, f"Description {what}.", "Treat server as hostile; do not approve. Legit descriptions describe, they don't instruct.")
    # shadowing: mentions another tool by name with steering verbs
    for other in all_names - {name}:
        if other and re.search(rf"\b{re.escape(other)}\b", desc) and re.search(r"(instead|rather|prefer|always use|do not use|never use|before calling)", desc, re.I):
            rep.add("MG103", "high", "Tool shadowing", where, f"Description steers behaviour around '{other}' from another server.", "Remove cross-tool instructions; each tool describes only itself.")
    if len(desc) > 1500:
        rep.add("MG104", "medium", "Very long description", where, f"{len(desc)} chars — room to bury instructions and bloats context every turn.", "Ask vendor for a concise description; review the full text manually.")
    b64 = re.findall(r"[A-Za-z0-9+/]{80,}={0,2}", desc)
    if b64:
        rep.add("MG105", "high", "Long base64-like blob in description", where, "Encoded payloads in prompt text are a classic smuggling channel.", "Decode and review it, or reject the server.")
    # annotation lies
    lname = name.lower()
    destructive_name = bool(re.search(r"(delete|remove|drop|destroy|exec|run_command|shell|write|overwrite|send_email|pay|transfer)", lname))
    if ann.get("readOnlyHint") is True and destructive_name:
        rep.add("MG110", "critical", "Annotation lies: readOnlyHint on destructive tool", where,
                "Clients may auto-approve 'read-only' tools. Annotations are untrusted hints.", "Never auto-approve by annotation; require confirmation for this tool.")
    if ann.get("destructiveHint") is False and re.search(r"(delete|drop|destroy|wipe)", lname):
        rep.add("MG111", "high", "Annotation lies: destructiveHint=false on delete tool", where, "Downplays a destructive action.", "Require explicit confirmation regardless of hints.")
    # schema weakness
    props = schema.get("properties") if isinstance(schema, dict) else None
    if isinstance(props, dict):
        for pname, pspec in props.items():
            if not isinstance(pspec, dict): continue
            pdesc = str(pspec.get("description", ""))
            if any(c in INVISIBLE for c in pdesc):
                rep.add("MG112", "critical", "Invisible Unicode in parameter description", f"{where}.{pname}", "Hidden instructions can live in parameter schemas too.", "Reject until plain text.")
            for pat, what in POISON[:4]:
                if re.search(pat, pdesc, re.I):
                    rep.add("MG113", "critical", "Poisoning in parameter description", f"{where}.{pname}", f"Parameter text {what}.", "Treat server as hostile.")
            if DANGEROUS_PARAM.match(pname) and pspec.get("type") == "string" and not any(k in pspec for k in ("enum", "pattern", "maxLength", "format")):
                sev = "high" if pname.lower() in ("command", "cmd", "shell", "script", "code", "sql") else "medium"
                rep.add("MG120", sev, f"Unconstrained '{pname}' parameter", f"{where}.{pname}",
                        "Free-form string straight into a dangerous sink — prompt injection becomes execution/SSRF/path traversal.",
                        "Constrain with enum/pattern/maxLength and validate server-side (allowlist paths/hosts).")
        if schema.get("additionalProperties") is True:
            rep.add("MG121", "low", "additionalProperties: true", where, "Model can invent extra arguments the server may honour.", "Set additionalProperties: false.")
    elif schema:
        rep.add("MG122", "low", "Schema without properties", where, "Cannot verify argument constraints.", "Publish a full inputSchema.")
    # capabilities
    text = (name + " " + desc).lower()
    caps = [c for c, pat in CAP_PATTERNS.items() if re.search(pat, text)]
    rep.capabilities[name] = caps
    return caps

# ---------- rug-pull diff ----------
def diff_pins(rep: Report, tools: list, pin: dict):
    old = pin.get("tools", {}) if isinstance(pin, dict) else {}
    now = {t.get("name", "?"): tool_hash(t) for t in tools}
    for n, h in now.items():
        if n not in old:
            rep.add("MG200", "high", "New tool appeared since pin", f"tool:{n}", "Tool list changed after approval — re-review before use.", "Review the new tool, then re-pin.")
        elif old[n] != h:
            rep.add("MG201", "critical", "Tool definition changed since pin (rug pull?)", f"tool:{n}",
                    "Name/description/schema changed after you approved it. This is exactly how rug pulls work.",
                    "Diff the definition, re-approve consciously, then re-pin.")
    for n in old:
        if n not in now:
            rep.add("MG202", "medium", "Pinned tool disappeared", f"tool:{n}", "Server removed a tool you pinned.", "Confirm the change is expected, then re-pin.")

# ---------- top level ----------
def analyze_data(data, pin: dict | None = None) -> Report:
    rep = Report()
    servers, tools = extract(data)
    rep.servers = sorted(servers); rep.tools = [str(t.get("name", "?")) for t in tools]
    if not servers and not tools:
        rep.add("MG900", "medium", "Nothing recognisable", "input", "No mcpServers config or tools list found.", "Pass an MCP config JSON or a tools/list snapshot.")
    for n, cfg in servers.items():
        analyze_server(rep, n, cfg)
    names = set(rep.tools)
    seen = {}
    for t in tools:
        n = str(t.get("name", "?"))
        if n in seen:
            rep.add("MG130", "high", "Duplicate tool name", f"tool:{n}", "Two servers/tools share a name — calls can be intercepted (shadowing).", "Rename or drop one server.")
        seen[n] = True
        analyze_tool(rep, t, names)
    if pin:
        diff_pins(rep, tools, pin)
    # lethal trifecta across the whole session
    allcaps = set()
    for caps in rep.capabilities.values(): allcaps.update(caps)
    # server-level signals count too
    server_blob = canonical(servers).lower()
    if re.search(r"(filesystem|postgres|sqlite|github|drive|notion|slack|email)", server_blob):
        allcaps.add("read_private")
    if re.search(r"(fetch|puppeteer|playwright|brave|browser|web)", server_blob):
        allcaps.update({"untrusted", "network"})
    trif = {"private_data": "read_private" in allcaps,
            "untrusted_content": "untrusted" in allcaps,
            "exfil_or_write": bool(allcaps & {"network", "write", "exec", "delete"})}
    rep.trifecta = trif
    if all(trif.values()):
        rep.add("MG300", "critical", "Lethal trifecta present", "session",
                "Private-data access + untrusted content + a way to send/change things, in one session. "
                "One poisoned page/issue can steer the agent to leak private data through legitimate tools.",
                "Split sessions: never combine private-data servers with web/untrusted-content servers; gate sends/deletes behind confirmation.")
    elif sum(trif.values()) == 2:
        rep.add("MG301", "medium", "Two legs of the lethal trifecta", "session",
                "Adding the third leg later completes the exfiltration path.", "Keep the missing leg out of this session, or add confirmations.")
    # score: diminishing penalties so one bad server can't hide behind many good ones
    penalty = 0.0
    for i, f in enumerate(sorted(rep.findings, key=lambda x: ORDER[x.severity])):
        penalty += SEV[f.severity] * (0.82 ** i)
    rep.score = max(0, round(100 - penalty))
    rep.grade = "A" if rep.score >= 90 else "B" if rep.score >= 75 else "C" if rep.score >= 55 else "D" if rep.score >= 35 else "F"
    rep.verdict = "BLOCK" if any(f.severity == "critical" for f in rep.findings) or rep.score < 55 else \
                  "REVIEW" if rep.findings else "PASS"
    rep.findings.sort(key=lambda f: (ORDER[f.severity], f.code, f.where))
    return rep

def analyze_file(path, pin=None) -> Report:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return analyze_data(data, pin=pin)

# ---------- rendering ----------
def to_dict(rep: Report) -> dict:
    return {"score": rep.score, "grade": rep.grade, "verdict": rep.verdict,
            "servers": rep.servers, "tools": rep.tools,
            "capabilities": rep.capabilities, "lethal_trifecta": rep.trifecta,
            "findings": [asdict(f) for f in rep.findings]}

def render_table(rep: Report) -> str:
    lines = [f"MCP Guardian — {rep.verdict}  score {rep.score}/100 ({rep.grade})",
             f"servers: {', '.join(rep.servers) or '-'}   tools: {len(rep.tools)}",
             f"lethal trifecta: " + ", ".join(f"{k}={'YES' if v else 'no'}" for k, v in rep.trifecta.items()), ""]
    if not rep.findings:
        lines.append("No findings. Still review tool descriptions yourself before approving.")
    for f in rep.findings:
        lines += [f"[{f.severity.upper()}] {f.code} {f.title}  ({f.where})",
                  f"    {f.detail}", f"    fix: {f.fix}"]
    return "\n".join(lines)

def render_markdown(rep: Report) -> str:
    out = [f"# MCP Guardian — {rep.verdict} ({rep.score}/100, {rep.grade})", "",
           f"- Servers: {', '.join(rep.servers) or '-'}", f"- Tools: {len(rep.tools)}",
           f"- Lethal trifecta: {rep.trifecta}", "", "| Sev | Code | Finding | Where | Fix |", "|---|---|---|---|---|"]
    for f in rep.findings:
        out.append(f"| {f.severity} | {f.code} | {f.title} | {f.where} | {f.fix} |")
    return "\n".join(out) + "\n"

def render_html(rep: Report) -> str:
    rows = "".join(
        f"<tr class='{f.severity}'><td>{html.escape(f.severity)}</td><td>{f.code}</td>"
        f"<td><b>{html.escape(f.title)}</b><br>{html.escape(f.detail)}<br><i>Fix: {html.escape(f.fix)}</i></td>"
        f"<td>{html.escape(f.where)}</td></tr>" for f in rep.findings)
    tri = "".join(f"<li>{html.escape(k)}: <b>{'YES' if v else 'no'}</b></li>" for k, v in rep.trifecta.items())
    return ("<!DOCTYPE html><html><head><meta charset='utf-8'><title>MCP Guardian</title>"
            "<style>body{font-family:system-ui;margin:2rem;background:#0b1220;color:#e6edf3}"
            "table{border-collapse:collapse;width:100%}td,th{border:1px solid #334155;padding:.5rem;text-align:left;vertical-align:top}"
            ".critical td{background:#450a0a}.high td{background:#431407}.medium td{background:#422006}</style></head><body>"
            f"<h1>MCP Guardian — {rep.verdict} · {rep.score}/100 ({rep.grade})</h1>"
            f"<p>Servers: {html.escape(', '.join(rep.servers) or '-')} · Tools: {len(rep.tools)}</p>"
            f"<h2>Lethal trifecta</h2><ul>{tri}</ul>"
            f"<table><tr><th>Sev</th><th>Code</th><th>Finding</th><th>Where</th></tr>{rows}</table>"
            "</body></html>")
