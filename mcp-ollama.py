"""VectorLedger MCP agent backed by local Ollama models.

Connects a locally running Ollama model to the VectorLedger MCP server so the
model can call ledger tools. Prompts, tool results, and ledger data stay on
this machine: the Ollama endpoint must be a loopback address and only the
approved local models below can be selected.

Approved models (pull them first with `ollama pull <model>`):
  qwen3.5:9b (default)  granite4.2:8b  gemma4:e4b  gpt-oss:20b

Prerequisites:
  - Ollama running locally (`ollama serve`)
  - VectorLedger MCP server running (`vledger mcp --bind 127.0.0.1:3000`)
  - Python 3.10+ (standard library only, no packages to install)

Usage:
  python3 mcp-ollama.py --model qwen3.5:9b "What is the balance of CASH?"
  python3 mcp-ollama.py --model gpt-oss:20b          # interactive session
"""

import argparse
import ipaddress
import json
import sys
import urllib.error
import urllib.parse
import urllib.request

APPROVED_MODELS = ("qwen3.5:9b", "granite4.2:8b", "gemma4:e4b", "gpt-oss:20b")
DEFAULT_MODEL = "qwen3.5:9b"
DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
DEFAULT_MCP_URL = "http://127.0.0.1:3000/message"
MAX_TOOL_ROUNDS = 16
HTTP_TIMEOUT_SECS = 600


class AgentError(Exception):
    """Raised for configuration, transport, or protocol failures."""


def is_loopback_url(url: str) -> bool:
    """Return True when the URL's host is localhost or a loopback IP."""
    host = urllib.parse.urlparse(url).hostname
    if host is None:
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def post_json(url: str, payload: dict) -> dict | None:
    """POST a JSON payload and return the decoded response (None for HTTP 204)."""
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT_SECS) as response:
            body = response.read()
    except urllib.error.HTTPError as err:
        detail = err.read().decode("utf-8", errors="replace")
        raise AgentError(f"POST {url} returned HTTP {err.code}: {detail}") from err
    except urllib.error.URLError as err:
        raise AgentError(f"Cannot reach {url}: {err.reason}. Is the service running?") from err
    if not body:
        return None
    return json.loads(body)


def get_json(url: str) -> dict:
    """GET a URL and return the decoded JSON response."""
    try:
        with urllib.request.urlopen(url, timeout=HTTP_TIMEOUT_SECS) as response:
            return json.loads(response.read())
    except urllib.error.URLError as err:
        raise AgentError(f"Cannot reach {url}: {err}. Is the service running?") from err


class McpClient:
    """Minimal JSON-RPC client for the VectorLedger MCP `/message` endpoint."""

    def __init__(self, url: str) -> None:
        self.url = url
        self.next_id = 1

    def request(self, method: str, params: dict | None = None) -> dict:
        """Send a JSON-RPC request and return its `result`, raising on `error`."""
        payload = {"jsonrpc": "2.0", "id": self.next_id, "method": method}
        if params is not None:
            payload["params"] = params
        self.next_id += 1
        response = post_json(self.url, payload)
        if response is None:
            raise AgentError(f"MCP server returned no body for '{method}'")
        if response.get("error"):
            raise AgentError(f"MCP '{method}' failed: {response['error'].get('message')}")
        return response["result"]

    def notify(self, method: str) -> None:
        """Send a JSON-RPC notification (no response expected)."""
        post_json(self.url, {"jsonrpc": "2.0", "method": method})

    def call_tool(self, name: str, arguments: dict) -> str:
        """Call an MCP tool and return its text output, including tool errors."""
        try:
            result = self.request("tools/call", {"name": name, "arguments": arguments})
        except AgentError as err:
            return f"ERROR: {err}"
        text = "\n".join(
            part.get("text", "") for part in result.get("content", []) if part.get("type") == "text"
        )
        return f"ERROR: {text}" if result.get("isError") else text


class OllamaClient:
    """Chat client for a local Ollama server restricted to approved models."""

    def __init__(self, base_url: str, model: str) -> None:
        if not is_loopback_url(base_url):
            raise AgentError(
                f"Ollama URL '{base_url}' is not a loopback address. Only a local Ollama "
                "server (127.0.0.1, ::1, or localhost) may be used so client data stays "
                "on this machine."
            )
        if model not in APPROVED_MODELS:
            raise AgentError(
                f"Model '{model}' is not approved. Choose one of: {', '.join(APPROVED_MODELS)}"
            )
        self.base_url = base_url.rstrip("/")
        self.model = model

    def ensure_model_installed(self) -> None:
        """Fail fast when the selected model has not been pulled locally."""
        tags = get_json(f"{self.base_url}/api/tags")
        installed = {entry.get("name") for entry in tags.get("models", [])}
        if self.model not in installed:
            raise AgentError(
                f"Model '{self.model}' is not installed in Ollama. Run: ollama pull {self.model}"
            )

    def chat(self, messages: list[dict], tools: list[dict]) -> dict:
        """Send the conversation to Ollama and return the assistant message."""
        payload = {"model": self.model, "messages": messages, "tools": tools, "stream": False}
        response = post_json(f"{self.base_url}/api/chat", payload)
        if response is None or "message" not in response:
            raise AgentError(f"Unexpected Ollama response: {response}")
        return response["message"]


def to_ollama_tools(mcp_tools: list[dict]) -> list[dict]:
    """Convert MCP tool definitions to Ollama function-calling definitions."""
    converted = []
    for tool in mcp_tools:
        converted.append(
            {
                "type": "function",
                "function": {
                    "name": tool["name"],
                    "description": tool.get("description", ""),
                    "parameters": tool.get("inputSchema", {"type": "object", "properties": {}}),
                },
            }
        )
    return converted


def parse_arguments(raw: object) -> dict:
    """Normalise tool-call arguments, which models emit as a dict or a JSON string."""
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return parsed
    return {}


class LedgerAgent:
    """Runs the tool-calling loop between a local model and the MCP server."""

    def __init__(self, ollama: OllamaClient, mcp: McpClient) -> None:
        self.ollama = ollama
        self.mcp = mcp
        init = mcp.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "vledger-ollama-agent", "version": "1.0.0"},
            },
        )
        mcp.notify("notifications/initialized")
        self.tools = to_ollama_tools(mcp.request("tools/list")["tools"])
        self.messages = [{"role": "system", "content": init.get("instructions", "")}]

    def ask(self, question: str) -> str:
        """Answer one question, letting the model call ledger tools as needed."""
        self.messages.append({"role": "user", "content": question})
        for _ in range(MAX_TOOL_ROUNDS):
            reply = self.ollama.chat(self.messages, self.tools)
            self.messages.append(reply)
            tool_calls = reply.get("tool_calls") or []
            if not tool_calls:
                return reply.get("content", "")
            for call in tool_calls:
                function = call.get("function", {})
                name = function.get("name", "")
                print(f"→ tool: {name}", file=sys.stderr)
                try:
                    arguments = parse_arguments(function.get("arguments"))
                    output = self.mcp.call_tool(name, arguments)
                except json.JSONDecodeError as err:
                    output = f"ERROR: tool arguments were not valid JSON: {err}"
                self.messages.append({"role": "tool", "tool_name": name, "content": output})
        raise AgentError(
            f"Model made more than {MAX_TOOL_ROUNDS} rounds of tool calls without answering. "
            "Rephrase the question or try a different approved model."
        )


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line interface."""
    parser = argparse.ArgumentParser(
        description="Ask VectorLedger questions using an approved local Ollama model."
    )
    parser.add_argument(
        "prompt", nargs="?", help="Question to ask. Omit for an interactive session."
    )
    parser.add_argument("--model", choices=APPROVED_MODELS, default=DEFAULT_MODEL)
    parser.add_argument("--ollama-url", default=DEFAULT_OLLAMA_URL, help="Local Ollama base URL.")
    parser.add_argument("--mcp-url", default=DEFAULT_MCP_URL, help="VectorLedger MCP message URL.")
    return parser


def interactive(agent: LedgerAgent) -> None:
    """Read questions from stdin until EOF or 'exit'."""
    print(f"VectorLedger agent ({agent.ollama.model}, local). Type 'exit' to quit.")
    while True:
        try:
            question = input("> ").strip()
        except EOFError:
            return
        if question in ("exit", "quit"):
            return
        if question:
            print(agent.ask(question))


def main() -> int:
    """Entry point."""
    args = build_parser().parse_args()
    try:
        ollama = OllamaClient(args.ollama_url, args.model)
        ollama.ensure_model_installed()
        agent = LedgerAgent(ollama, McpClient(args.mcp_url))
        if args.prompt:
            print(agent.ask(args.prompt))
        else:
            interactive(agent)
    except AgentError as err:
        print(f"error: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
