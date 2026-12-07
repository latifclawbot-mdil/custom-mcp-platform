"""Ask the framework what happens to a tool refusal before asserting on it.

``MCPServer.call_tool`` is the public programmatic entry. When a tool raises
:class:`ToolError` (which is how every policy, validation, credential and
upstream refusal is surfaced), the SDK either returns ``CallToolResult`` with
``is_error=True`` or re-raises ``ToolError`` for its protocol layer to convert.
Both are ``isError`` on the wire; this helper normalises them so the seam
assertions below describe one behaviour rather than two.
"""
from __future__ import annotations


async def call(sut, name: str, arguments: dict):
    """Return ``(is_error, text)`` for one tool call, whichever way it surfaces."""
    from mcp.server.mcpserver.exceptions import ToolError

    try:
        result = await sut.call_raw(name, arguments)
    except ToolError as exc:
        return True, str(exc)
    texts = [b.text for b in result.content if getattr(b, "type", None) == "text"]
    return bool(result.is_error), (texts[0] if texts else "")


async def refusal(sut, name: str, arguments: dict) -> str:
    """Assert a call is refused (``isError`` under either surfacing) and return the text."""
    is_error, text = await call(sut, name, arguments)
    assert is_error is True, f"{name} unexpectedly succeeded: {text}"
    return text
