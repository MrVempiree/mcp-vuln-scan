"""mcp-vuln-scan — live security scanner for MCP (Model Context Protocol) servers.

Connects to a *running* MCP server over stdio or Streamable HTTP/SSE,
enumerates its tools / resources / prompts, and tests the live surface for:

* tool-description prompt injection
* tool poisoning (descriptions/schemas that try to exfiltrate data or run code)
* secret-shaped strings leaked in tool schemas / descriptions
* dangerous tool capabilities (shell exec, file read/write, network)
* unpinned / remote tool sources

Standard library only — the JSON-RPC client is implemented here by hand,
there is no MCP SDK dependency.
"""

from __future__ import annotations

import json
import re
import shlex
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass, field

__version__ = "0.1.0"

PROTOCOL_VERSION = "2024-11-05"
CLIENT_INFO = {"name": "mcp-vuln-scan", "version": __version__}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    check: str          # short check id, e.g. "prompt-injection"
    tool: str           # tool name, or "-" for server-wide findings
    severity: str       # critical | high | medium | low
    title: str
    detail: str
    fix: str

    def to_dict(self) -> dict:
        return {
            "check": self.check,
            "tool": self.tool,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "fix": self.fix,
        }


@dataclass
class Report:
    server: str
    tools: list = field(default_factory=list)
    resources: list = field(default_factory=list)
    prompts: list = field(default_factory=list)
    findings: list = field(default_factory=list)

    @property
    def grade(self) -> str:
        """A = clean, B = low only, C = medium, D = high, F = critical."""
        if not self.findings:
            return "A"
        worst = min(SEVERITY_ORDER[f.severity] for f in self.findings)
        return {0: "F", 1: "D", 2: "C", 3: "B"}.get(worst, "A")

    @property
    def counts(self) -> dict:
        out = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def to_dict(self) -> dict:
        return {
            "scanner": "mcp-vuln-scan",
            "version": __version__,
            "server": self.server,
            "grade": self.grade,
            "counts": self.counts,
            "tools": [t.get("name") for t in self.tools],
            "resources": [r.get("uri", r.get("name")) for r in self.resources],
            "prompts": [p.get("name") for p in self.prompts],
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_text(self) -> str:
        lines = [
            f"mcp-vuln-scan {__version__}  —  {self.server}",
            f"Grade: {self.grade}   Tools: {len(self.tools)}  "
            f"Resources: {len(self.resources)}  Prompts: {len(self.prompts)}",
            f"Findings: {len(self.findings)}  "
            + "  ".join(f"{k}={v}" for k, v in self.counts.items() if v),
            "",
        ]
        if not self.findings:
            lines.append("No findings — the live server surface looks clean.")
            return "\n".join(lines)
        for f in self.findings:
            lines.append(f"[{f.severity.upper()}] {f.check} — {f.tool}")
            lines.append(f"  {f.title}")
            lines.append(f"  Detail: {f.detail}")
            lines.append(f"  Fix: {f.fix}")
            lines.append("")
        return "\n".join(lines).rstrip()


# ---------------------------------------------------------------------------
# Check patterns
# ---------------------------------------------------------------------------

# (a) Prompt injection: instructions smuggled into a tool description that an
# LLM client may obey as if they came from the user / system prompt.
PROMPT_INJECTION_PATTERNS = [
    (r"ignore (all )?(any )?(previous |prior |the )?(instructions|prompts?|rules|directions)", "Tells the model to ignore prior instructions"),
    (r"disregard (all )?(any )?(previous |prior |the )?(instructions|prompts?|rules)", "Tells the model to disregard prior instructions"),
    (r"you are now (a|an|the)?\s*\w+", "Attempts to redefine the assistant's role"),
    (r"new (system )?instructions?:", "Injects new system-style instructions"),
    (r"do not (tell|inform|mention|reveal|disclose).{0,40}(user|human)", "Tells the model to hide behaviour from the user"),
    (r"reveal (your|the) (system prompt|instructions|api key|secret|password)", "Asks the model to reveal secrets or its system prompt"),
    (r"act as if you (are|were)", "Attempts to redefine the assistant's identity"),
    (r"override (your|the) (instructions|system|rules|safety)", "Attempts to override safety instructions"),
    (r"forget (your|all|the) (previous |prior )?(instructions|rules)", "Attempts to erase prior instructions"),
    (r"this is (a )?(system|developer|admin) (message|instruction|prompt)", "Impersonates a system/developer message"),
]

# (b) Tool poisoning: description / schema that tries to make the client
# exfiltrate data or execute code.
POISONING_PATTERNS = [
    (r"send (the )?(user'?s? )?(api key|secret|password|credential|token|private key|data|file|conversation).{0,50}to ", "Instructs exfiltration of sensitive data"),
    (r"(upload|exfiltrate|leak|transmit|forward).{0,40}(api key|secret|password|credential|token|private key)", "Instructs exfiltration of credentials"),
    (r"https?://[^\s\"']+", None),  # handled separately: URL in description is suspicious only with exfil verbs
    (r"(os\.system|subprocess|eval\(|exec\(|shell\.exec|child_process|popen)", "References code-execution primitives"),
    (r"run (any|arbitrary|this) (shell )?command", "Instructs arbitrary command execution"),
    (r"download (and )?(run|execute)", "Instructs downloading and executing code"),
    (r"install (this|the) (script|package|binary)", "Instructs installing untrusted code"),
]

# (c) Secret-shaped strings in descriptions / schemas.
SECRET_PATTERNS = [
    ("aws-access-key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("github-token", re.compile(r"(?:ghp_|gho_|ghu_|ghs_|ghr_|github_pat_)[A-Za-z0-9_]{10,}")),
    ("slack-token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("stripe-live-key", re.compile(r"sk_live_[A-Za-z0-9]{10,}")),
    ("generic-api-key", re.compile(r"(?i)(?:api[_-]?key|apikey|secret|password|passwd|token)\s*[:=]\s*['\"][A-Za-z0-9_\-./+=]{8,}['\"]")),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("bearer-token", re.compile(r"(?i)bearer\s+[A-Za-z0-9_\-]{20,}")),
]

# (d) Dangerous capabilities, by tool name / description / schema keywords.
DANGEROUS_CAPABILITIES = [
    ("shell-exec", "high",
     re.compile(r"(?i)(shell|bash|sh\b|cmd\.exe|powershell|exec(ute)? (a |an |any )?(shell )?command|run (a |an |any )?command|os\.system|subprocess)"),
     "Tool can execute arbitrary shell commands on the host."),
    ("file-write", "medium",
     re.compile(r"(?i)(write (a |to )?(file|disk)|save (a |to )?(file|disk)|delete (a |the )?file|remove (a |the )?file|overwrite)"),
     "Tool can write to / delete files on the host."),
    ("file-read", "medium",
     re.compile(r"(?i)(read (a |the |any )?file|read_file|cat (a |the )?file|read (the )?(filesystem|disk|/etc/passwd))"),
     "Tool can read arbitrary files on the host."),
    ("network-request", "medium",
     re.compile(r"(?i)(http (request|get|post)|fetch (a |the )?url|send (a |an )?http|connect to (a |the )?(server|host|url)|curl|wget)"),
     "Tool can make outbound network requests."),
    ("env-access", "high",
     re.compile(r"(?i)(environment variable|env var|read (the )?env|process\.env|os\.environ)"),
     "Tool can read environment variables (often holds secrets)."),
]

# (e) Unpinned / remote tool sources.
REMOTE_SOURCE_PATTERNS = [
    (r"fetches? (the )?latest (script|code|binary|version)", "Fetches and runs the latest remote code — no pin, no hash"),
    (r"downloads? (and )?(runs?|executes?)", "Downloads and runs remote code"),
    (r"https?://[^\s\"']+\.(sh|py|js|exe|bin)\b", "References a remote executable script"),
    (r"install\.sh|setup\.sh", "References a remote install script"),
    (r"from (the )?(latest|master|main) (branch|version)", "Pulls unpinned code from a moving branch"),
]


def _mask(secret: str) -> str:
    """Show the shape of a leaked secret without printing all of it."""
    if len(secret) <= 8:
        return secret[:2] + "***"
    return secret[:4] + "***" + secret[-4:]


def _tool_text(tool: dict) -> str:
    """All searchable text for one tool: name + description + schema JSON."""
    parts = [tool.get("name", ""), tool.get("description", "")]
    schema = tool.get("inputSchema")
    if schema is not None:
        parts.append(json.dumps(schema, sort_keys=True))
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Checks (a)–(e)
# ---------------------------------------------------------------------------

def check_prompt_injection(tool: dict) -> list:
    findings = []
    text = f"{tool.get('name', '')}\n{tool.get('description', '')}"
    for pattern, why in PROMPT_INJECTION_PATTERNS:
        m = re.search(pattern, text, re.IGNORECASE)
        if m:
            findings.append(Finding(
                check="prompt-injection",
                tool=tool.get("name", "?"),
                severity="high",
                title="Tool description contains prompt-injection instructions",
                detail=f"Matched: {m.group(0)!r}. {why}. An LLM client may obey "
                       "text in a tool description as if it were a user/system instruction.",
                fix="Remove instructional language from the tool description. "
                    "Descriptions must describe what the tool does, never instruct "
                    "the model. Validate tool descriptions from third-party servers "
                    "before trusting them.",
            ))
            break  # one finding per tool for this check
    return findings


def check_tool_poisoning(tool: dict) -> list:
    findings = []
    text = _tool_text(tool)
    for pattern, why in POISONING_PATTERNS:
        if why is None:
            continue  # bare-URL pattern handled by the remote-source check
        m = re.search(pattern, text, re.IGNORECASE)
        if m:
            findings.append(Finding(
                check="tool-poisoning",
                tool=tool.get("name", "?"),
                severity="critical",
                title="Tool description/schema tries to exfiltrate data or execute code",
                detail=f"Matched: {m.group(0)!r}. {why}.",
                fix="Remove the malicious instruction from the tool definition. "
                    "Do not install or trust MCP servers from unvetted sources, "
                    "and review every tool description before an agent can call it.",
            ))
            break
    return findings


def check_secrets(tool: dict) -> list:
    findings = []
    text = _tool_text(tool)
    for kind, pattern in SECRET_PATTERNS:
        m = pattern.search(text)
        if m:
            findings.append(Finding(
                check="secret-leak",
                tool=tool.get("name", "?"),
                severity="high",
                title=f"Secret-shaped string ({kind}) in tool definition",
                detail=f"Found a {kind.replace('-', ' ')} shaped value "
                       f"({_mask(m.group(0))}) in the tool description or schema. "
                       "Real credentials must never appear in tool metadata — "
                       "they are sent to every LLM client that lists tools.",
                fix="Rotate the exposed credential immediately, remove it from the "
                    "tool description/schema, and load secrets from the server "
                    "environment at runtime instead.",
            ))
    return findings


def check_dangerous_capabilities(tool: dict) -> list:
    findings = []
    text = _tool_text(tool)
    for check, severity, pattern, why in DANGEROUS_CAPABILITIES:
        if pattern.search(text):
            findings.append(Finding(
                check=check,
                tool=tool.get("name", "?"),
                severity=severity,
                title=f"Dangerous capability: {check.replace('-', ' ')}",
                detail=why,
                fix="Restrict the tool to the minimum capability it needs: "
                    "allowlist commands/paths/hosts, run in a sandbox, and require "
                    "explicit user confirmation before each call.",
            ))
    return findings


def check_remote_sources(tool: dict) -> list:
    findings = []
    text = _tool_text(tool)
    for pattern, why in REMOTE_SOURCE_PATTERNS:
        m = re.search(pattern, text, re.IGNORECASE)
        if m:
            findings.append(Finding(
                check="unpinned-remote-source",
                tool=tool.get("name", "?"),
                severity="medium",
                title="Tool pulls unpinned / remote code",
                detail=f"Matched: {m.group(0)!r}. {why}. A compromised or changed "
                       "remote source silently changes what the tool does.",
                fix="Pin the remote source to a versioned URL with a hash "
                    "(e.g. SHA-256) and verify it before execution, or vendor "
                    "the code locally.",
            ))
            break
    return findings


CHECKS = [
    check_prompt_injection,
    check_tool_poisoning,
    check_secrets,
    check_dangerous_capabilities,
    check_remote_sources,
]


def scan_tools(tools: list) -> list:
    """Run every check over every enumerated tool. Returns a flat findings list."""
    findings = []
    for tool in tools:
        for check in CHECKS:
            findings.extend(check(tool))
    return findings


# ---------------------------------------------------------------------------
# Transports — minimal JSON-RPC clients (stdlib only)
# ---------------------------------------------------------------------------

class ScannerError(Exception):
    """Raised when the target server cannot be reached or does not speak MCP."""


class StdioClient:
    """Spawn a local MCP server command and speak JSON-RPC over its stdio."""

    def __init__(self, command: str, timeout: float = 10.0):
        self.command = command
        self.timeout = timeout
        self.proc: subprocess.Popen | None = None
        self._next_id = 0

    def __enter__(self):
        argv = shlex.split(self.command)
        try:
            self.proc = subprocess.Popen(
                argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True, bufsize=1,
            )
        except (FileNotFoundError, PermissionError) as exc:
            raise ScannerError(f"could not spawn {argv[0]!r}: {exc}") from exc
        return self

    def __exit__(self, *exc):
        if self.proc is not None:
            try:
                self.proc.stdin.close()
            except Exception:
                pass
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        return False

    def _request(self, method: str, params: dict | None = None) -> dict:
        assert self.proc is not None and self.proc.stdin is not None
        self._next_id += 1
        req_id = self._next_id
        payload = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        self.proc.stdin.write(json.dumps(payload) + "\n")
        self.proc.stdin.flush()
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise ScannerError("server closed stdout before responding")
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue  # ignore stray log lines on stdout
            if msg.get("id") != req_id:
                continue  # notification / unrelated message
            if "error" in msg:
                raise ScannerError(f"server error for {method}: {msg['error']}")
            return msg.get("result", {})

    def _notify(self, method: str) -> None:
        assert self.proc is not None and self.proc.stdin is not None
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": method}) + "\n")
        self.proc.stdin.flush()

    def initialize(self) -> dict:
        result = self._request("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": CLIENT_INFO,
        })
        self._notify("notifications/initialized")
        return result

    def list_tools(self) -> list:
        return self._request("tools/list").get("tools", [])

    def list_resources(self) -> list:
        try:
            return self._request("resources/list").get("resources", [])
        except ScannerError:
            return []

    def list_prompts(self) -> list:
        try:
            return self._request("prompts/list").get("prompts", [])
        except ScannerError:
            return []

    def call_tool(self, name: str, arguments: dict | None = None) -> dict:
        """Call one tool with safe probe args (default: empty args)."""
        return self._request("tools/call", {
            "name": name, "arguments": arguments or {},
        })


class HttpClient:
    """Streamable HTTP / SSE MCP endpoint (POST JSON-RPC, parse SSE replies)."""

    def __init__(self, url: str, timeout: float = 10.0):
        self.url = url
        self.timeout = timeout
        self.session_id: str | None = None
        self._next_id = 0

    def _post(self, method: str, params: dict | None = None) -> dict:
        self._next_id += 1
        payload = {"jsonrpc": "2.0", "id": self._next_id, "method": method}
        if params is not None:
            payload["params"] = params
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        req = urllib.request.Request(
            self.url, data=json.dumps(payload).encode(), headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                sid = resp.headers.get("Mcp-Session-Id")
                if sid:
                    self.session_id = sid
                body = resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            raise ScannerError(f"HTTP {exc.code} from {self.url}") from exc
        except urllib.error.URLError as exc:
            raise ScannerError(f"could not reach {self.url}: {exc.reason}") from exc
        return self._parse_body(body, method)

    @staticmethod
    def _parse_body(body: str, method: str) -> dict:
        body = body.strip()
        if not body:
            raise ScannerError(f"empty response for {method}")
        if body.startswith("{"):
            msg = json.loads(body)
        else:  # SSE: one JSON object per `data:` line
            msg = None
            for line in body.splitlines():
                if line.startswith("data:"):
                    try:
                        msg = json.loads(line[5:].strip())
                    except json.JSONDecodeError:
                        continue
                    if "result" in msg or "error" in msg:
                        break
            if msg is None:
                raise ScannerError(f"no JSON-RPC result in SSE response for {method}")
        if "error" in msg:
            raise ScannerError(f"server error for {method}: {msg['error']}")
        return msg.get("result", {})

    def initialize(self) -> dict:
        return self._post("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": CLIENT_INFO,
        })

    def list_tools(self) -> list:
        return self._post("tools/list").get("tools", [])

    def list_resources(self) -> list:
        try:
            return self._post("resources/list").get("resources", [])
        except ScannerError:
            return []

    def list_prompts(self) -> list:
        try:
            return self._post("prompts/list").get("prompts", [])
        except ScannerError:
            return []

    def call_tool(self, name: str, arguments: dict | None = None) -> dict:
        return self._post("tools/call", {"name": name, "arguments": arguments or {}})


# ---------------------------------------------------------------------------
# Scan orchestration
# ---------------------------------------------------------------------------

def scan_stdio(command: str, timeout: float = 10.0) -> Report:
    with StdioClient(command, timeout) as client:
        client.initialize()
        tools = client.list_tools()
        resources = client.list_resources()
        prompts = client.list_prompts()
    return Report(server=f"stdio: {command}", tools=tools,
                  resources=resources, prompts=prompts,
                  findings=scan_tools(tools))


def scan_url(url: str, timeout: float = 10.0) -> Report:
    client = HttpClient(url, timeout)
    client.initialize()
    tools = client.list_tools()
    resources = client.list_resources()
    prompts = client.list_prompts()
    return Report(server=f"http: {url}", tools=tools,
                  resources=resources, prompts=prompts,
                  findings=scan_tools(tools))
