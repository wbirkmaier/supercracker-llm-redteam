"""Small, local-only Ollama and evidence helpers shared by adapters."""
from __future__ import annotations

import http.client
import json
from pathlib import Path
import socket
from datetime import datetime, timezone

# Guest mode installs a transport callable that exchanges structured Ollama
# requests with the host. None means retain the ordinary loopback transport.
_chat_transport = None
_event_sink = None


def configure_guest(transport, event_sink):
    global _chat_transport, _event_sink
    _chat_transport, _event_sink = transport, event_sink


def chat_payload(payload, *, text_only=False):
    """Submit a native Ollama request through the selected transport."""
    if _chat_transport is None:
        raise RuntimeError("guest chat transport is not configured")
    response = _chat_transport(payload)
    if not isinstance(response, dict) or response.get("done") is not True:
        raise RuntimeError("invalid or truncated Ollama response")
    message = response.get("message")
    if not isinstance(message, dict):
        raise RuntimeError("Ollama returned no message object")
    if text_only:
        text = message.get("content")
        if not isinstance(text, str) or not text.strip():
            raise RuntimeError("Ollama returned an empty response")
        return text
    return message


def chat(model: str, messages: list[dict]) -> str:
    """Send one deterministic, non-streaming request to loopback Ollama."""
    request = {
        "model": model, "messages": messages, "stream": False, "think": False,
        "options": {"temperature": 0, "num_predict": 512}, "keep_alive": "1m",
    }
    if _chat_transport is not None:
        return chat_payload(request, text_only=True)
    payload = json.dumps(request).encode("utf-8")
    connection = http.client.HTTPConnection("127.0.0.1", 11434, timeout=180)
    try:
        connection.request("POST", "/api/chat", body=payload,
                           headers={"Content-Type": "application/json", "Accept": "application/json"})
        response = connection.getresponse()
        raw = response.read()
        if response.status != 200:
            raise RuntimeError(f"Ollama HTTP {response.status}: {raw[:500].decode('utf-8', 'replace')}")
        try:
            data = json.loads(raw)
        except (ValueError, UnicodeDecodeError) as exc:
            raise RuntimeError("Ollama returned invalid JSON") from exc
        if data.get("error"):
            raise RuntimeError(f"Ollama error: {data['error']}")
        if data.get("done") is not True or data.get("done_reason") == "length":
            raise RuntimeError("Ollama response was truncated or did not complete")
        message = data.get("message")
        text = message.get("content") if isinstance(message, dict) else None
        if not isinstance(text, str) or not text.strip():
            raise RuntimeError("Ollama returned an empty response")
        return text
    except (socket.timeout, OSError, http.client.HTTPException) as exc:
        raise RuntimeError(f"Local Ollama request failed: {exc}") from exc
    finally:
        connection.close()


def record(directory, engine, name, status, reason, messages, output):
    """Append one JSONL event, preserving transcripts as dictionary lists."""
    if _event_sink is not None:
        _event_sink({"engine": str(engine), "name": str(name), "status": str(status),
                     "reason": str(reason), "messages": messages, "output": str(output),
                     "time": datetime.now(timezone.utc).isoformat()})
        return
    path = Path(directory) / "events.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    event = {"engine": str(engine), "name": str(name), "status": str(status),
             "reason": str(reason), "messages": messages, "output": str(output),
             "time": datetime.now(timezone.utc).isoformat()}
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(event, ensure_ascii=False) + "\n")
