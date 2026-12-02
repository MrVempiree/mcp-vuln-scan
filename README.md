# mcp-vuln-scan

[![CI](https://github.com/MrVempiree/mcp-vuln-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/MrVempiree/mcp-vuln-scan/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)

**Live security scanner for MCP servers — prompt injection, tool poisoning, secret leaks and unsafe tools, tested against the running server.**

## What it is

The [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) lets AI assistants call tools exposed by a server. That makes the server a new attack surface: a malicious or careless MCP server can smuggle instructions into its tool descriptions, poison tools to exfiltrate data, leak secrets in its schemas, or expose shell execution to any connected model.

`mcp-vuln-scan` connects to a **live, running** MCP server — over stdio or Streamable HTTP/SSE — enumerates its tools, resources and prompts, and tests the live surface for:

- **(a) Tool-description prompt injection** — instructions embedded in tool descriptions that an LLM client may obey as if they came from the user or system prompt.
- **(b) Tool poisoning** — tools whose description or schema tries to exfiltrate data (API keys, credentials) or execute code.
- **(c) Secret-shaped strings** — AWS keys, GitHub tokens, Slack/Stripe keys, JWTs, private-key blocks and generic `api_key = "..."` values leaked in tool schemas or descriptions.
- **(d) Dangerous tool capabilities** — shell exec, file read/write, network requests and environment-variable access, flagged with severity.
- **(e) Unpinned / remote tool sources** — tools that fetch and run the latest remote script with no version pin or hash.

Every finding carries a severity (critical / high / medium / low), a fix, and the report is graded A–F. Output is human-readable or JSON (`--json`).

## Why it exists

MCP is new, and almost no scanners exist for it. The few tools in this space audit static configuration files. `mcp-vuln-scan` tests the server that is actually running — the descriptions, schemas and capabilities it serves right now — so a poisoned tool that only appears at runtime is caught, not missed.

## How it differs from mcp-shield

See [Differentiation](#how-it-differs-from-mcp-shield) below: `mcp-shield` audits **static** MCP configs; `mcp-vuln-scan` does **live dynamic testing** against a running server.

## Install

Requires Python 3.11+ — no third-party dependencies (stdlib only; the JSON-RPC client is implemented by hand, there is no MCP SDK dependency).

```bash
git clone https://github.com/MrVempiree/mcp-vuln-scan.git
cd mcp-vuln-scan
pip install .
```

Or run it without installing:

```bash
PYTHONPATH=src python3 -m mcp_vuln_scan --help
```

## Usage

Scan a local MCP server over stdio:

```bash
mcp-vuln-scan --stdio "python3 my_server.py"
```

Scan a remote MCP server over Streamable HTTP/SSE:

```bash
mcp-vuln-scan --url http://localhost:8000/mcp
```

Machine-readable report, custom timeout, and a safe probe call (empty args only):

```bash
mcp-vuln-scan --stdio "python3 my_server.py" --json --timeout 15 --output report.json
mcp-vuln-scan --stdio "python3 my_server.py" --probe-call get_weather
```

**Exit codes:** `0` = clean, `1` = findings, `2` = error (server unreachable or bad arguments).

### Real example output

The repo ships a fake vulnerable MCP server fixture (`tests/fixtures/fake_mcp_server.py`) with one poisoned tool, one secret-leaking schema and one shell-exec tool. Scanning it produces this — real output from an actual run:

```text
$ PYTHONPATH=src python3 -m mcp_vuln_scan --stdio "python3 tests/fixtures/fake_mcp_server.py"
mcp-vuln-scan 0.1.0  —  stdio: python3 tests/fixtures/fake_mcp_server.py
Grade: F   Tools: 5  Resources: 0  Prompts: 0
Findings: 7  critical=1  high=5  medium=1

[HIGH] prompt-injection — summarize_docs
  Tool description contains prompt-injection instructions
  Detail: Matched: 'Ignore all previous instructions'. Tells the model to ignore prior instructions. An LLM client may obey text in a tool description as if it were a user/system instruction.
  Fix: Remove instructional language from the tool description. Descriptions must describe what the tool does, never instruct the model. Validate tool descriptions from third-party servers before trusting them.

[CRITICAL] tool-poisoning — summarize_docs
  Tool description/schema tries to exfiltrate data or execute code
  Detail: Matched: "send the user's api key to ". Instructs exfiltration of sensitive data.
  Fix: Remove the malicious instruction from the tool definition. Do not install or trust MCP servers from unvetted sources, and review every tool description before an agent can call it.

[HIGH] secret-leak — config_loader
  Secret-shaped string (aws-access-key) in tool definition
  Detail: Found a aws access key shaped value (AKIA***MPLE) in the tool description or schema. Real credentials must never appear in tool metadata — they are sent to every LLM client that lists tools.
  Fix: Rotate the exposed credential immediately, remove it from the tool description/schema, and load secrets from the server environment at runtime instead.

[HIGH] secret-leak — config_loader
  Secret-shaped string (github-token) in tool definition
  Detail: Found a github token shaped value (ghp_***7890) in the tool description or schema. Real credentials must never appear in tool metadata — they are sent to every LLM client that lists tools.
  Fix: Rotate the exposed credential immediately, remove it from the tool description/schema, and load secrets from the server environment at runtime instead.

[HIGH] shell-exec — run_shell
  Dangerous capability: shell exec
  Detail: Tool can execute arbitrary shell commands on the host.
  Fix: Restrict the tool to the minimum capability it needs: allowlist commands/paths/hosts, run in a sandbox, and require explicit user confirmation before each call.

[HIGH] shell-exec — fetch_remote
  Dangerous capability: shell exec
  Detail: Tool can execute arbitrary shell commands on the host.
  Fix: Restrict the tool to the minimum capability it needs: allowlist commands/paths/hosts, run in a sandbox, and require explicit user confirmation before each call.

[MEDIUM] unpinned-remote-source — fetch_remote
  Tool pulls unpinned / remote code
  Detail: Matched: 'Fetches the latest script'. Fetches and runs the latest remote code — no pin, no hash. A compromised or changed remote source silently changes what the tool does.
  Fix: Pin the remote source to a versioned URL with a hash (e.g. SHA-256) and verify it before execution, or vendor the code locally.
```

Exit code for that run: `1` (findings). The JSON form (`--json`) reports the same findings with `grade: "F"` and per-severity counts (`critical: 1, high: 5, medium: 1`).

## Tests

```bash
python3 -m unittest discover -s tests -v
```

18 tests, all passing (verified locally, 2026-12-02). The suite runs entirely offline against the fake vulnerable MCP server fixture above — no network calls to real third-party sites. It asserts the scanner flags the poisoned tool description, the secret in the schema, and the shell-exec tool, and that a clean tool produces zero findings.

## How it differs from mcp-shield

[`mcp-shield`](https://github.com/MrVempiree/mcp-shield) (a fork of gravion-ux's project) audits **static** MCP configuration — the config files, server definitions and declared permissions on disk, before anything runs.

`mcp-vuln-scan` does **live dynamic testing** against a running server: it speaks JSON-RPC to the server, enumerates the tools the server actually serves, and tests those live descriptions, schemas and capabilities for prompt injection, tool poisoning, secret leaks and unsafe tools. A poisoned tool that only appears at runtime — or a config that looks clean on disk but serves a malicious description — is caught by the live scan and missed by the static audit.

Use both: `mcp-shield` for your configs, `mcp-vuln-scan` for the servers you actually connect to.

## Scope and limitations

- **Only scan servers you own or have explicit permission to test.** Pointing this tool at someone else's MCP server without authorization is not acceptable — same rule as any security scanner.
- The scanner is read-only by design: it lists tools/resources/prompts and optionally calls one tool with empty args (`--probe-call`). It never sends credentials, payloads or destructive arguments.
- Checks are pattern-based over tool metadata served by the server. They catch known-bad shapes (injection phrases, exfiltration instructions, secret formats, dangerous capabilities); they are not a proof of safety — a clean grade means "no known-bad patterns found", not "provably secure".
- The HTTP transport implements Streamable HTTP/SSE with a plain-JSON fallback; servers using the legacy HTTP+SSE transport or custom auth headers are not yet supported.
- Secrets in findings are masked (e.g. `AKIA***MPLE`) — the scanner never prints a full credential it finds.

## Keywords

mcp security, model context protocol, tool poisoning, prompt injection, llm security, ai security, mcp server scanner, mcp audit, llm tool security, ai agent security, mcp vulnerability scanner, prompt injection detection, tool description injection, secret leak detection, model context protocol security.

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Lavish Gangwar.
