"""CLI for mcp-vuln-scan.

Exit codes: 0 = clean, 1 = findings, 2 = error (server unreachable / bad args).
"""

from __future__ import annotations

import argparse
import json
import sys

from .scanner import ScannerError, __version__, scan_stdio, scan_url


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mcp-vuln-scan",
        description="Live security scanner for MCP servers — prompt injection, "
                    "tool poisoning, secret leaks and unsafe tools.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    target = p.add_mutually_exclusive_group(required=True)
    target.add_argument("--stdio", metavar="CMD",
                        help="spawn a local MCP server, e.g. --stdio 'python3 server.py'")
    target.add_argument("--url", metavar="URL",
                        help="Streamable HTTP/SSE MCP endpoint, "
                             "e.g. --url http://localhost:8000/mcp")
    p.add_argument("--json", action="store_true",
                   help="print the report as JSON instead of human-readable text")
    p.add_argument("--timeout", type=float, default=10.0,
                   help="per-request timeout in seconds (default: 10)")
    p.add_argument("--probe-call", metavar="TOOL",
                   help="after scanning, call TOOL with empty args and print the result "
                        "(safe probe only — no arguments are sent)")
    p.add_argument("--output", "-o", metavar="FILE",
                   help="also write the report to FILE (JSON if --json, else text)")
    return p


def main(argv: list | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.stdio:
            report = scan_stdio(args.stdio, timeout=args.timeout)
        else:
            report = scan_url(args.url, timeout=args.timeout)
    except ScannerError as exc:
        print(f"mcp-vuln-scan: error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - surface unexpected failures as exit 2
        print(f"mcp-vuln-scan: error: {exc}", file=sys.stderr)
        return 2

    if args.probe_call:
        # Re-connect for the probe so the scan connection is already closed.
        try:
            from .scanner import HttpClient, StdioClient
            if args.stdio:
                with StdioClient(args.stdio, args.timeout) as client:
                    client.initialize()
                    result = client.call_tool(args.probe_call)
            else:
                client = HttpClient(args.url, args.timeout)
                client.initialize()
                result = client.call_tool(args.probe_call)
            print(f"\nProbe call {args.probe_call!r} result:")
            print(json.dumps(result, indent=2))
        except ScannerError as exc:
            print(f"mcp-vuln-scan: probe error: {exc}", file=sys.stderr)
            return 2

    text = json.dumps(report.to_dict(), indent=2) if args.json else report.to_text()
    print(text)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    return 0 if not report.findings else 1


if __name__ == "__main__":
    raise SystemExit(main())
