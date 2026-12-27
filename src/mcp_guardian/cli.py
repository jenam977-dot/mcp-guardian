import argparse, json, sys
from pathlib import Path
from . import __version__
from .core import analyze_data, extract, pin_snapshot, render_table, render_markdown, render_html, to_dict, ORDER

def main(argv=None):
    p = argparse.ArgumentParser(prog="mcp-guardian", description="Scan MCP configs & tool definitions for poisoning, rug pulls, secret exposure and the lethal trifecta. Deterministic, offline, no LLM.")
    p.add_argument("--version", action="version", version=f"mcp-guardian {__version__}")
    sub = p.add_subparsers(dest="cmd")
    s = sub.add_parser("scan", help="scan a config / tools snapshot JSON (or - for stdin)")
    s.add_argument("path"); s.add_argument("--format", choices=["table", "json", "markdown", "html"], default="table")
    s.add_argument("--pin", help="pin file to check rug-pull changes against")
    s.add_argument("--fail-on", choices=list(ORDER), default="high")
    s.add_argument("--min-score", type=int, default=0)
    pn = sub.add_parser("pin", help="write a pin snapshot of tool definitions")
    pn.add_argument("path"); pn.add_argument("-o", "--out", default="mcp-pin.json")
    a = p.parse_args(argv)
    if not a.cmd:
        p.print_help(); return 2
    try:
        raw = sys.stdin.read() if a.path == "-" else Path(a.path).read_text(encoding="utf-8")
        data = json.loads(raw)
    except Exception as e:
        print(f"error: cannot read JSON: {e}", file=sys.stderr); return 2
    if a.cmd == "pin":
        _, tools = extract(data)
        if not tools:
            print("error: no tools found to pin", file=sys.stderr); return 2
        Path(a.out).write_text(json.dumps(pin_snapshot(tools), indent=2) + "\n", encoding="utf-8")
        print(f"pinned {len(tools)} tool(s) -> {a.out}"); return 0
    pin = None
    if a.pin:
        try: pin = json.loads(Path(a.pin).read_text(encoding="utf-8"))
        except Exception as e:
            print(f"error: cannot read pin: {e}", file=sys.stderr); return 2
    rep = analyze_data(data, pin=pin)
    print({"table": render_table, "markdown": render_markdown, "html": render_html}.get(a.format, lambda r: json.dumps(to_dict(r), indent=2))(rep))
    threshold = ORDER[a.fail_on]
    if any(ORDER[f.severity] <= threshold for f in rep.findings) or rep.score < a.min_score:
        return 1
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
